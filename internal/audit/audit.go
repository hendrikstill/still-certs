// Package audit is the append-only, hash-chained audit log.
package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/hendrikstill/still-certs/internal/clock"
	"github.com/hendrikstill/still-certs/internal/paging"
	"github.com/hendrikstill/still-certs/internal/store"
)

type Event struct {
	Seq     int64           `json:"seq"`
	Time    string          `json:"time"`
	Actor   string          `json:"actor"`
	Action  string          `json:"action"`
	Subject string          `json:"subject"`
	Details json.RawMessage `json:"details"`
}

type Log struct {
	db    *sql.DB
	clock clock.Clock
}

func New(db *sql.DB, c clock.Clock) *Log { return &Log{db: db, clock: c} }

// Append records an event inside tx, so it commits atomically with the change it describes.
func (l *Log) Append(ctx context.Context, tx store.DBTX, actor, action, subject string, details any) error {
	if details == nil {
		details = struct{}{}
	}
	d, err := json.Marshal(details)
	if err != nil {
		return err
	}
	var seq int64
	var prev string
	err = tx.QueryRowContext(ctx, `SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&seq, &prev)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	e := Event{Seq: seq + 1, Time: l.clock.Now().UTC().Format(time.RFC3339Nano), Actor: actor, Action: action, Subject: subject, Details: d}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit_events (seq, time, actor, action, subject, details, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Seq, e.Time, e.Actor, e.Action, e.Subject, string(e.Details), prev, chainHash(prev, e))
	return err
}

func chainHash(prev string, e Event) string {
	h := sha256.New()
	h.Write([]byte(strings.Join([]string{prev, strconv.FormatInt(e.Seq, 10), e.Time, e.Actor, e.Action, e.Subject, string(e.Details)}, "\x00")))
	return hex.EncodeToString(h.Sum(nil))
}

// List returns a page of events, newest first, limited to those matching the SQL condition scope when given.
func (l *Log) List(ctx context.Context, page paging.Request, scope string, scopeArgs ...any) (paging.Page[Event], error) {
	cond, args, tail := page.SQL("seq", "")
	if scope != "" {
		cond += " AND (" + scope + ")"
		args = append(args, scopeArgs...)
	}
	rows, err := l.db.QueryContext(ctx, `SELECT seq, time, actor, action, subject, details FROM audit_events WHERE `+cond+tail, args...)
	if err != nil {
		return paging.Page[Event]{}, err
	}
	defer rows.Close()
	var events []Event
	for rows.Next() {
		var e Event
		var d string
		if err := rows.Scan(&e.Seq, &e.Time, &e.Actor, &e.Action, &e.Subject, &d); err != nil {
			return paging.Page[Event]{}, err
		}
		e.Details = json.RawMessage(d)
		events = append(events, e)
	}
	return paging.Finish(page, events, func(e Event) paging.Key { return paging.Key{K: e.Seq} }), rows.Err()
}

// After returns up to limit events following seq, oldest first, read inside tx.
func (l *Log) After(ctx context.Context, tx store.DBTX, seq int64, limit int) ([]Event, error) {
	rows, err := tx.QueryContext(ctx, `SELECT seq, time, actor, action, subject, details FROM audit_events WHERE seq > ? ORDER BY seq LIMIT ?`, seq, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []Event
	for rows.Next() {
		var e Event
		var d string
		if err := rows.Scan(&e.Seq, &e.Time, &e.Actor, &e.Action, &e.Subject, &d); err != nil {
			return nil, err
		}
		e.Details = json.RawMessage(d)
		events = append(events, e)
	}
	return events, rows.Err()
}

type Verification struct {
	Valid           bool  `json:"valid"`
	Events          int64 `json:"events"`
	FirstInvalidSeq int64 `json:"firstInvalidSeq,omitempty"`
}

// Verify recomputes the hash chain and reports the first event that does not match.
func (l *Log) Verify(ctx context.Context) (Verification, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT seq, time, actor, action, subject, details, prev_hash, hash FROM audit_events ORDER BY seq`)
	if err != nil {
		return Verification{}, err
	}
	defer rows.Close()
	var v Verification
	prev := ""
	for rows.Next() {
		var e Event
		var d, storedPrev, hash string
		if err := rows.Scan(&e.Seq, &e.Time, &e.Actor, &e.Action, &e.Subject, &d, &storedPrev, &hash); err != nil {
			return v, err
		}
		e.Details = json.RawMessage(d)
		v.Events++
		if e.Seq != v.Events || storedPrev != prev || chainHash(prev, e) != hash {
			v.FirstInvalidSeq = v.Events
			return v, rows.Err()
		}
		prev = hash
	}
	v.Valid = true
	return v, rows.Err()
}
