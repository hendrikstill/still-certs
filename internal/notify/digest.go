package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	htmltemplate "html/template"
	"strings"
	"text/template"
	"time"

	"github.com/hendrikstill/still-certs/internal/governance"
)

const (
	// DigestHour is the local hour Digests go out; weekly Digests go out on Mondays.
	DigestHour = 8
	// EscalateAfterWorkingDays is how long a request may wait before the IT-Security mailbox hears of it.
	EscalateAfterWorkingDays = 3
)

// lastSlot is the most recent time a Digest of rhythm was due at or before now.
func lastSlot(now time.Time, loc *time.Location, rhythm string) time.Time {
	t := now.In(loc)
	slot := time.Date(t.Year(), t.Month(), t.Day(), DigestHour, 0, 0, 0, loc)
	if t.Before(slot) {
		slot = slot.AddDate(0, 0, -1)
	}
	for rhythm == governance.RhythmWeekly && slot.Weekday() != time.Monday {
		slot = slot.AddDate(0, 0, -1)
	}
	return slot
}

// addWorkingDays counts days from Monday to Friday; public holidays are not known.
func addWorkingDays(t time.Time, days int, loc *time.Location) time.Time {
	t = t.In(loc)
	for days > 0 {
		t = t.AddDate(0, 0, 1)
		if t.Weekday() != time.Saturday && t.Weekday() != time.Sunday {
			days--
		}
	}
	return t
}

type digestItem struct {
	Category, Summary, Team, Link string
}

type waitingRequest struct {
	Names, Team, Age, Link string
}

type digest struct {
	Title    string
	Waiting  []waitingRequest
	Sections []digestSection
	Footer   string
}

type digestSection struct {
	Category string
	Items    []digestItem
}

// sendDigests queues the Digests that are due. A user's first Digest of a rhythm only starts the clock.
func (n *Notifier) sendDigests(ctx context.Context, tx *sql.Tx, now time.Time) error {
	live := n.live()
	if live.Mailer == nil {
		return nil
	}
	subs, err := governance.Subscribers(ctx, tx, now)
	if err != nil {
		return err
	}
	for _, s := range subs {
		loc := live.TimeZone
		if s.TimeZone != "" {
			if l, err := time.LoadLocation(s.TimeZone); err == nil {
				loc = l
			}
		}
		for _, r := range []string{governance.RhythmDaily, governance.RhythmWeekly} {
			if err := n.sendDigest(ctx, tx, s, r, lastSlot(now, loc, r), now); err != nil {
				return err
			}
		}
	}
	return nil
}

func (n *Notifier) sendDigest(ctx context.Context, tx *sql.Tx, s governance.Subscriber, rhythm string, slot, now time.Time) error {
	wantsWaiting := s.Approver && s.Rhythm(Decisions) == rhythm
	uses := wantsWaiting
	for _, r := range s.Categories {
		uses = uses || r == rhythm
	}
	if !uses {
		return nil
	}
	var sent int64
	err := tx.QueryRowContext(ctx, `SELECT sent_at FROM digests_sent WHERE subject = ? AND rhythm = ?`, s.Subject, rhythm).Scan(&sent)
	if err == sql.ErrNoRows {
		_, err = tx.ExecContext(ctx, `INSERT INTO digests_sent (subject, rhythm, sent_at) VALUES (?, ?, ?)`, s.Subject, rhythm, now.UnixNano())
		return err
	}
	if err != nil || !time.Unix(0, sent).Before(slot) {
		return err
	}
	d := digest{Title: "Daily digest"}
	if rhythm == governance.RhythmWeekly {
		d.Title = "Weekly digest"
	}
	d.Footer = fmt.Sprintf("You receive this %s through your Personal Subscription. Change it under My notifications: %s/#/me/notifications", strings.ToLower(d.Title), n.cfg.BaseURL)
	if err := n.digestItems(ctx, tx, s.Subject, rhythm, now, &d); err != nil {
		return err
	}
	if wantsWaiting {
		if d.Waiting, err = n.waitingRequests(ctx, tx, s, now); err != nil {
			return err
		}
	}
	if len(d.Waiting) > 0 || len(d.Sections) > 0 {
		mail, err := renderDigest(s.Email, d)
		if err != nil {
			return err
		}
		if err := insertDelivery(ctx, tx, 0, delivery{channel: channelEmail, recipient: s.Email, category: "digest", subject: mail.Subject, payload: mail}, now.UnixNano()); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM digest_items WHERE subject = ? AND rhythm = ? AND created_at <= ?`, s.Subject, rhythm, now.UnixNano()); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE digests_sent SET sent_at = ? WHERE subject = ? AND rhythm = ?`, now.UnixNano(), s.Subject, rhythm)
	return err
}

// digestItems groups the queued items by category, in the order of policy.Categories.
func (n *Notifier) digestItems(ctx context.Context, tx *sql.Tx, subject, rhythm string, now time.Time, d *digest) error {
	rows, err := tx.QueryContext(ctx, `SELECT category, summary, team, link FROM digest_items WHERE subject = ? AND rhythm = ? AND created_at <= ? ORDER BY id`,
		subject, rhythm, now.UnixNano())
	if err != nil {
		return err
	}
	defer rows.Close()
	byCat := map[string][]digestItem{}
	for rows.Next() {
		var it digestItem
		if err := rows.Scan(&it.Category, &it.Summary, &it.Team, &it.Link); err != nil {
			return err
		}
		byCat[it.Category] = append(byCat[it.Category], it)
	}
	for _, c := range []string{Decisions, Security, Warnings, Failures} {
		if len(byCat[c]) > 0 {
			d.Sections = append(d.Sections, digestSection{strings.ToUpper(c[:1]) + c[1:], byCat[c]})
		}
	}
	return rows.Err()
}

func (n *Notifier) waitingRequests(ctx context.Context, tx *sql.Tx, s governance.Subscriber, now time.Time) ([]waitingRequest, error) {
	rows, err := tx.QueryContext(ctx, `SELECT g.id, g.team, t.display_name, g.names, g.created_at FROM grants g JOIN teams t ON t.id = g.team
		WHERE g.status = 'pending' ORDER BY g.created_at, g.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []waitingRequest
	for rows.Next() {
		var id, team, teamName, names string
		var created int64
		if err := rows.Scan(&id, &team, &teamName, &names, &created); err != nil {
			return nil, err
		}
		if s.RhythmFor(team, Decisions) == governance.RhythmOff {
			continue
		}
		var list []string
		json.Unmarshal([]byte(names), &list)
		out = append(out, waitingRequest{Names: shortNames(list), Team: teamName, Age: age(now.Sub(time.Unix(0, created))), Link: n.link("grant", id)})
	}
	return out, rows.Err()
}

func age(d time.Duration) string {
	h := int(d / time.Hour)
	switch {
	case h == 1:
		return "1 hour"
	case h < 48:
		return fmt.Sprintf("%d hours", h)
	}
	return fmt.Sprintf("%d days", h/24)
}

func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}

var digestText = template.Must(template.New("digest").Parse(`Your {{.Title}} from still-certs.
{{if .Waiting}}
Waiting requests
{{range .Waiting}}- {{.Names}} ({{.Team}}), waiting {{.Age}}
  {{.Link}}
{{end}}{{end}}{{range .Sections}}
{{.Category}}
{{range .Items}}- {{.Summary}} ({{.Team}})
  {{.Link}}
{{end}}{{end}}
--
{{.Footer}}
`))

var digestHTML = htmltemplate.Must(htmltemplate.New("digest").Parse(`<!doctype html>
<html><body style="font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#1f2937;font-size:14px;line-height:1.5">
<p>Your {{.Title}} from still-certs.</p>
{{if .Waiting}}<h3 style="font-size:15px;margin:16px 0 4px">Waiting requests</h3><ul>{{range .Waiting}}<li><a href="{{.Link}}" style="color:#2563eb">{{.Names}}</a> ({{.Team}}), waiting {{.Age}}</li>{{end}}</ul>{{end}}
{{range .Sections}}<h3 style="font-size:15px;margin:16px 0 4px">{{.Category}}</h3><ul>{{range .Items}}<li><a href="{{.Link}}" style="color:#2563eb">{{.Summary}}</a> ({{.Team}})</li>{{end}}</ul>{{end}}
<p style="color:#9ca3af;font-size:12px">{{.Footer}}</p>
</body></html>
`))

func renderDigest(to string, d digest) (Mail, error) {
	var text, html bytes.Buffer
	if err := digestText.Execute(&text, d); err != nil {
		return Mail{}, err
	}
	if err := digestHTML.Execute(&html, d); err != nil {
		return Mail{}, err
	}
	events := 0
	for _, s := range d.Sections {
		events += len(s.Items)
	}
	var parts []string
	if len(d.Waiting) > 0 {
		parts = append(parts, plural(len(d.Waiting), "waiting request"))
	}
	if events > 0 {
		parts = append(parts, plural(events, "notification"))
	}
	return Mail{To: to, Subject: "[still-certs] " + d.Title + ": " + strings.Join(parts, ", "), Text: text.String(), HTML: html.String()}, nil
}

// escalate raises grant.request_escalated once for each request waiting longer than EscalateAfterWorkingDays.
func (n *Notifier) escalate(ctx context.Context, tx *sql.Tx, now time.Time) error {
	tz := n.live().TimeZone
	rows, err := tx.QueryContext(ctx, `SELECT id, created_at FROM grants g WHERE status = 'pending'
		AND NOT EXISTS (SELECT 1 FROM escalations e WHERE e.grant_id = g.id)`)
	if err != nil {
		return err
	}
	type req struct {
		id      string
		created time.Time
	}
	var due []req
	for rows.Next() {
		var r req
		var created int64
		if err := rows.Scan(&r.id, &created); err != nil {
			rows.Close()
			return err
		}
		r.created = time.Unix(0, created).UTC()
		if !now.Before(addWorkingDays(r.created, EscalateAfterWorkingDays, tz)) {
			due = append(due, r)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, r := range due {
		if _, err := tx.ExecContext(ctx, `INSERT INTO escalations (grant_id, escalated_at) VALUES (?, ?)`, r.id, now.UnixNano()); err != nil {
			return err
		}
		if err := n.audit.Append(ctx, tx, "system:notifier", "grant.request_escalated", "grant:"+r.id,
			map[string]any{"waitingSince": r.created, "workingDays": EscalateAfterWorkingDays}); err != nil {
			return err
		}
	}
	return nil
}
