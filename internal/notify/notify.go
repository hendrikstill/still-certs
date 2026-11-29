// Package notify delivers domain events as e-mails. It tails the audit log, which commits atomically
// with every change, so the log doubles as the transactional outbox: no event is lost or invented.
package notify

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hendrikstill/still-certs/internal/audit"
	"github.com/hendrikstill/still-certs/internal/clock"
	"github.com/hendrikstill/still-certs/internal/store"
)

const (
	// claimLease is how long a node owns a delivery it is sending; after a crash another node retries it then.
	claimLease = 5 * time.Minute
	// GiveUp is how long a delivery is retried before it is reported as failed.
	GiveUp      = 24 * time.Hour
	maxBackoff  = time.Hour
	batchEvents = 100
	batchSends  = 50
)

const (
	statusPending = "pending"
	statusSent    = "sent"
	statusFailed  = "failed"
	channelEmail  = "email"
)

type Config struct {
	// BaseURL is the external URL of still-certs, for deep links into the UI.
	BaseURL      string
	PollInterval time.Duration
	// HTTPClient sends webhooks; the default has a 10s timeout.
	HTTPClient *http.Client
	// Live returns the settings an Admin can change while still-certs runs (ADR 0006).
	Live func() Live
}

// Live are the notification settings in effect right now.
type Live struct {
	// Mailer sends e-mail; nil disables it.
	Mailer Mailer
	// ITSecurityMailbox receives waiting requests, escalations and 7-day Grant expiry warnings.
	ITSecurityMailbox string
	// TimeZone is where Digests go out at 08:00 and working days are counted, unless a user overrides it.
	TimeZone *time.Location
	// Webhooks receive the events of all Teams in their categories.
	Webhooks []WebhookConfig
}

type Notifier struct {
	db    *sql.DB
	audit *audit.Log
	clock clock.Clock
	teams TeamWebhooks
	cfg   Config
	// nextScan is when the warnings scan runs next; only the worker goroutine uses it.
	nextScan time.Time
	stop     context.CancelFunc
	wg       sync.WaitGroup
}

func New(db *sql.DB, log *audit.Log, c clock.Clock, teams TeamWebhooks, cfg Config) *Notifier {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.Live == nil {
		cfg.Live = func() Live { return Live{} }
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: webhookTimeout}
	}
	cfg.BaseURL = strings.TrimSuffix(cfg.BaseURL, "/")
	return &Notifier{db: db, audit: log, clock: c, teams: teams, cfg: cfg}
}

func (n *Notifier) live() Live {
	l := n.cfg.Live()
	if l.TimeZone == nil {
		l.TimeZone = time.UTC
	}
	return l
}

// Start runs the delivery loop until Close.
func (n *Notifier) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	n.stop = cancel
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		t := time.NewTicker(n.cfg.PollInterval)
		defer t.Stop()
		for {
			n.tick(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

func (n *Notifier) Close() {
	if n.stop != nil {
		n.stop()
		n.wg.Wait()
	}
}

func (n *Notifier) tick(ctx context.Context) {
	if err := n.scan(ctx); err != nil && ctx.Err() == nil {
		slog.Error("notify: scan for warnings", "err", err)
	}
	if err := n.fanOut(ctx); err != nil && ctx.Err() == nil {
		slog.Error("notify: route events", "err", err)
	}
	if err := n.deliver(ctx); err != nil && ctx.Err() == nil {
		slog.Error("notify: deliver", "err", err)
	}
}

// delivery is one message to one recipient, rendered when its event is routed.
type delivery struct {
	channel, recipient, category, grantID, subject string
	dedupeKey                                      string
	payload                                        any
}

// fanOut turns new audit events into deliveries and advances the cursor in one transaction.
func (n *Notifier) fanOut(ctx context.Context) error {
	return store.InTx(ctx, n.db, func(tx *sql.Tx) error {
		var cursor int64
		if err := tx.QueryRowContext(ctx, `SELECT seq FROM notify_cursor WHERE id = 1`).Scan(&cursor); err != nil {
			return err
		}
		events, err := n.audit.After(ctx, tx, cursor, batchEvents)
		if err != nil || len(events) == 0 {
			return err
		}
		now := n.clock.Now().UnixNano()
		for _, ev := range events {
			ds, err := n.route(ctx, tx, ev)
			if err != nil {
				return err
			}
			for _, d := range ds {
				if err := insertDelivery(ctx, tx, ev.Seq, d, now); err != nil {
					return err
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE notify_cursor SET seq = ? WHERE id = 1`, events[len(events)-1].Seq); err != nil {
			return err
		}
		return nil
	})
}

// insertDelivery queues d; eventSeq is 0 for deliveries that bundle several events, such as Digests.
func insertDelivery(ctx context.Context, tx *sql.Tx, eventSeq int64, d delivery, now int64) error {
	p, err := json.Marshal(d.payload)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO deliveries (id, event_seq, channel, recipient, category, grant_id, subject, payload, status, created_at, next_attempt_at, dedupe_key)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, newID(), eventSeq, d.channel, d.recipient, d.category, d.grantID, d.subject, string(p), statusPending, now, now, d.dedupeKey)
	return err
}

type due struct {
	id, channel, recipient, grantID, payload string
	eventSeq                                 int64
	attempts                                 int
	created, nextAttempt                     int64
}

// deliver sends due deliveries outside any transaction, so slow servers never block the database.
func (n *Notifier) deliver(ctx context.Context) error {
	now := n.clock.Now()
	rows, err := n.db.QueryContext(ctx, `SELECT id, channel, recipient, grant_id, payload, event_seq, attempts, created_at, next_attempt_at FROM deliveries
		WHERE status = ? AND next_attempt_at <= ? ORDER BY created_at LIMIT ?`, statusPending, now.UnixNano(), batchSends)
	if err != nil {
		return err
	}
	var batch []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.channel, &d.recipient, &d.grantID, &d.payload, &d.eventSeq, &d.attempts, &d.created, &d.nextAttempt); err != nil {
			rows.Close()
			return err
		}
		batch = append(batch, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range batch {
		if ctx.Err() != nil {
			return nil
		}
		// Claim the delivery, so another node polling the same database skips it while it is sent.
		claim, err := n.db.ExecContext(ctx, `UPDATE deliveries SET next_attempt_at = ? WHERE id = ? AND status = ? AND next_attempt_at = ?`,
			n.clock.Now().Add(claimLease).UnixNano(), d.id, statusPending, d.nextAttempt)
		if err != nil {
			return err
		}
		won, err := claim.RowsAffected()
		if err != nil {
			return err
		}
		if won == 0 {
			continue
		}
		if err := n.record(ctx, d, n.send(ctx, d)); err != nil {
			return err
		}
	}
	return nil
}

func (n *Notifier) send(ctx context.Context, d due) error {
	switch d.channel {
	case channelWebhook:
		return n.post(ctx, d.id, d.recipient, []byte(d.payload))
	case channelEmail:
		var m Mail
		if err := json.Unmarshal([]byte(d.payload), &m); err != nil {
			return err
		}
		mailer := n.live().Mailer
		if mailer == nil {
			return errNoMailer
		}
		return mailer.Send(m)
	}
	return errUnknownChannel
}

// record stores the outcome of an attempt: sent, retried with backoff, or given up and audited.
func (n *Notifier) record(ctx context.Context, d due, sendErr error) error {
	now := n.clock.Now()
	attempts := d.attempts + 1
	if sendErr == nil {
		_, err := n.db.ExecContext(ctx, `UPDATE deliveries SET status = ?, attempts = ?, last_error = '', sent_at = ? WHERE id = ?`, statusSent, attempts, now.UnixNano(), d.id)
		return err
	}
	if now.Sub(time.Unix(0, d.created)) < GiveUp && !errors.Is(sendErr, errPermanent) {
		_, err := n.db.ExecContext(ctx, `UPDATE deliveries SET attempts = ?, last_error = ?, next_attempt_at = ? WHERE id = ?`,
			attempts, sendErr.Error(), now.Add(backoff(attempts)).UnixNano(), d.id)
		return err
	}
	return store.InTx(ctx, n.db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE deliveries SET status = ?, attempts = ?, last_error = ? WHERE id = ?`, statusFailed, attempts, sendErr.Error(), d.id); err != nil {
			return err
		}
		subject := auditSubject(d.id, d.grantID)
		if err := n.audit.Append(ctx, tx, "system:notifier", "notification.failed", subject, map[string]any{
			"deliveryId": d.id, "channel": d.channel, "recipient": d.recipient, "eventSeq": d.eventSeq, "attempts": attempts, "error": sendErr.Error(),
		}); err != nil {
			return err
		}
		return nil
	})
}

// backoff doubles from one minute up to an hour.
func backoff(attempts int) time.Duration {
	d := time.Minute
	for i := 1; i < attempts && d < maxBackoff; i++ {
		d *= 2
	}
	return min(d, maxBackoff)
}

func newID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return "dlv_" + hex.EncodeToString(b)
}

// auditSubject names the Grant a delivery is about, or the delivery itself.
func auditSubject(deliveryID, grantID string) string {
	if grantID != "" {
		return "grant:" + grantID
	}
	return "delivery:" + deliveryID
}
