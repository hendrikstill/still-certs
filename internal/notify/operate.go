package notify

import (
	"context"
	"database/sql"
	"fmt"
	"net/mail"
	"time"

	"github.com/hendrikstill/still-certs/internal/governance"
	"github.com/hendrikstill/still-certs/internal/paging"
	"github.com/hendrikstill/still-certs/internal/store"
)

// DeliveryView is a delivery's metadata; the rendered message is never shown.
type DeliveryView struct {
	ID        string     `json:"id"`
	EventSeq  int64      `json:"eventSeq"`
	Channel   string     `json:"channel"`
	Recipient string     `json:"recipient"`
	Category  string     `json:"category"`
	Subject   string     `json:"subject"`
	GrantID   string     `json:"grantId,omitempty"`
	Status    string     `json:"status"`
	Attempts  int        `json:"attempts"`
	LastError string     `json:"lastError,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	SentAt    *time.Time `json:"sentAt,omitempty"`
}

// Deliveries lists deliveries, newest first, optionally only those with status.
func (n *Notifier) Deliveries(ctx context.Context, status string, page paging.Request) (paging.Page[DeliveryView], error) {
	cond, args, tail := page.SQL("created_at", "id")
	if status != "" {
		if status != statusPending && status != statusSent && status != statusFailed {
			return paging.Page[DeliveryView]{}, &governance.Error{Kind: governance.KindInvalid, Msg: "status must be pending, sent or failed"}
		}
		cond += " AND status = ?"
		args = append(args, status)
	}
	rows, err := n.db.QueryContext(ctx, `SELECT id, event_seq, channel, recipient, category, subject, grant_id, status, attempts, last_error, created_at, sent_at
		FROM deliveries WHERE `+cond+tail, args...)
	if err != nil {
		return paging.Page[DeliveryView]{}, err
	}
	defer rows.Close()
	var out []DeliveryView
	for rows.Next() {
		var d DeliveryView
		var created int64
		var sent sql.NullInt64
		if err := rows.Scan(&d.ID, &d.EventSeq, &d.Channel, &d.Recipient, &d.Category, &d.Subject, &d.GrantID, &d.Status, &d.Attempts, &d.LastError, &created, &sent); err != nil {
			return paging.Page[DeliveryView]{}, err
		}
		d.CreatedAt = time.Unix(0, created).UTC()
		if sent.Valid {
			t := time.Unix(0, sent.Int64).UTC()
			d.SentAt = &t
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return paging.Page[DeliveryView]{}, err
	}
	return paging.Finish(page, out, func(d DeliveryView) paging.Key { return paging.Key{K: d.CreatedAt.UnixNano(), ID: d.ID} }), nil
}

// Resend queues a failed delivery again, as if new: fresh backoff and 24h until it is given up.
func (n *Notifier) Resend(ctx context.Context, actor, id string) error {
	return store.InTx(ctx, n.db, func(tx *sql.Tx) error {
		var status, channel, recipient, grantID string
		err := tx.QueryRowContext(ctx, `SELECT status, channel, recipient, grant_id FROM deliveries WHERE id = ?`, id).Scan(&status, &channel, &recipient, &grantID)
		if err == sql.ErrNoRows {
			return &governance.Error{Kind: governance.KindNotFound, Msg: fmt.Sprintf("delivery %q not found", id)}
		}
		if err != nil {
			return err
		}
		if status != statusFailed {
			return &governance.Error{Kind: governance.KindConflict, Msg: fmt.Sprintf("delivery is %s; only failed deliveries can be resent", status)}
		}
		now := n.clock.Now().UnixNano()
		if _, err := tx.ExecContext(ctx, `UPDATE deliveries SET status = ?, attempts = 0, created_at = ?, next_attempt_at = ? WHERE id = ?`, statusPending, now, now, id); err != nil {
			return err
		}
		if err := n.audit.Append(ctx, tx, actor, "notification.resent", auditSubject(id, grantID), map[string]any{"deliveryId": id, "channel": channel, "recipient": recipient}); err != nil {
			return err
		}
		return nil
	})
}

// ErrMailFailed wraps the mail server's answer to a test mail.
var ErrMailFailed = fmt.Errorf("test mail failed")

// SendTestMail sends a test mail right away, so an Admin sees the mail server's answer.
func (n *Notifier) SendTestMail(ctx context.Context, actor, to string) error {
	addr, err := mail.ParseAddress(to)
	if err != nil || addr.Name != "" {
		return &governance.Error{Kind: governance.KindInvalid, Msg: fmt.Sprintf("%q is not an e-mail address", to)}
	}
	mailer := n.live().Mailer
	if mailer == nil {
		return &governance.Error{Kind: governance.KindConflict, Msg: "e-mail is not configured: set up SMTP on the Settings page"}
	}
	m := message{Category: "test", Subject: "Test mail", Intro: "This is a test mail from still-certs. If you can read it, e-mail notifications work.",
		Link: n.cfg.BaseURL + "/", LinkText: "Open still-certs"}
	msg, err := render(addr.Address, m, "Sent by "+actor+" from the Notifications page.")
	if err != nil {
		return err
	}
	if err := mailer.Send(msg); err != nil {
		return fmt.Errorf("%w: %v", ErrMailFailed, err)
	}
	return n.audit.Append(ctx, n.db, actor, "notification.test_sent", actor, map[string]any{"to": addr.Address})
}
