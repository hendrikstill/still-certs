package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hendrikstill/still-certs/internal/store"
)

const (
	scanInterval = time.Hour
	// bundleInterval is the least time between two warning bundles for one Grant.
	bundleInterval = 24 * time.Hour
)

var (
	// GrantExpiryWarnings and CertificateExpiryWarnings are how long before expiry a warning is raised, farthest first.
	GrantExpiryWarnings       = []time.Duration{30 * 24 * time.Hour, 7 * 24 * time.Hour}
	CertificateExpiryWarnings = []time.Duration{7 * 24 * time.Hour, 24 * time.Hour}
)

const (
	warnGrantExpiry       = "grant_expiry"
	warnCertificateExpiry = "certificate_expiry"
	warnRenewalOverdue    = "renewal_overdue"
)

// warning is one time-based warning, as listed in the details of a grant.warnings_raised event.
type warning struct {
	Kind      string    `json:"kind"`
	Days      int       `json:"days,omitempty"`
	Serial    string    `json:"serial,omitempty"`
	Machine   string    `json:"machine,omitempty"`
	Names     []string  `json:"names,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (w warning) title() string {
	switch w.Kind {
	case warnGrantExpiry:
		return fmt.Sprintf("Grant expires in %s", days(w.Days))
	case warnCertificateExpiry:
		return fmt.Sprintf("Certificate expires in %s", days(w.Days))
	}
	return "Renewal overdue"
}

func (w warning) detail() string {
	on := w.ExpiresAt.Format("2 Jan 2006 15:04 MST")
	switch w.Kind {
	case warnGrantExpiry:
		return "valid until " + on + ". Its Machines cannot renew after that; request a Re-approval in time."
	case warnCertificateExpiry:
		return fmt.Sprintf("Certificate %s (%s) on Machine %s expires %s and has not been renewed.", w.Serial, strings.Join(w.Names, ", "), w.Machine, on)
	}
	return fmt.Sprintf("Certificate %s (%s) on Machine %s is past 2/3 of its lifetime and has not been renewed; it expires %s. Check the Machine's ACME client.", w.Serial, strings.Join(w.Names, ", "), w.Machine, on)
}

func days(n int) string {
	if n == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}

// raised is a warning found by a scan, keyed so that each threshold is raised once.
type raised struct {
	key, grantID string
	deadline     time.Time
	w            warning
	superseded   bool
}

// scan raises the time-based warnings whose thresholds have been crossed and sends the due bundles as
// grant.warnings_raised audit events, which the notifier then routes like any other event. It also
// escalates long-waiting requests and queues the due Digests.
func (n *Notifier) scan(ctx context.Context) error {
	now := n.clock.Now()
	if now.Before(n.nextScan) {
		return nil
	}
	err := store.InTx(ctx, n.db, func(tx *sql.Tx) error {
		found, err := grantExpiries(ctx, tx, now)
		if err != nil {
			return err
		}
		certs, err := certificateWarnings(ctx, tx, now)
		if err != nil {
			return err
		}
		found = append(found, certs...)
		if err := dropStale(ctx, tx, found, now); err != nil {
			return err
		}
		for _, r := range found {
			item, _ := json.Marshal(r.w)
			var sent any
			if r.superseded {
				sent = now.UnixNano()
			}
			superseded := 0
			if r.superseded {
				superseded = 1
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO warnings (key, grant_id, item, deadline, raised_at, sent_at, superseded) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (key) DO NOTHING`,
				r.key, r.grantID, string(item), r.deadline.UnixNano(), now.UnixNano(), sent, superseded); err != nil {
				return err
			}
		}
		if err := n.sendBundles(ctx, tx, now); err != nil {
			return err
		}
		if err := n.escalate(ctx, tx, now); err != nil {
			return err
		}
		if err := n.sendDigests(ctx, tx, now); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	n.nextScan = now.Add(scanInterval)
	return nil
}

// dropStale supersedes pending warnings the scan no longer finds, e.g. because the Certificate was renewed meanwhile.
func dropStale(ctx context.Context, tx *sql.Tx, found []raised, now time.Time) error {
	current := map[string]bool{}
	for _, r := range found {
		current[r.key] = true
	}
	rows, err := tx.QueryContext(ctx, `SELECT key FROM warnings WHERE sent_at IS NULL`)
	if err != nil {
		return err
	}
	var stale []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			rows.Close()
			return err
		}
		if !current[key] {
			stale = append(stale, key)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, key := range stale {
		if _, err := tx.ExecContext(ctx, `UPDATE warnings SET sent_at = ?, superseded = 1 WHERE key = ?`, now.UnixNano(), key); err != nil {
			return err
		}
	}
	return nil
}

// crossed returns the nearest threshold before deadline that now has reached, and the farther ones it supersedes.
func crossed(thresholds []time.Duration, deadline, now time.Time) (nearest time.Duration, farther []time.Duration, ok bool) {
	for _, th := range thresholds {
		if !now.Before(deadline.Add(-th)) {
			if ok {
				farther = append(farther, nearest)
			}
			nearest, ok = th, true
		}
	}
	return nearest, farther, ok
}

func grantExpiries(ctx context.Context, tx store.DBTX, now time.Time) ([]raised, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, expires_at FROM grants WHERE status = 'approved' AND expires_at > ? AND expires_at <= ?`,
		now.UnixNano(), now.Add(GrantExpiryWarnings[0]).UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []raised
	for rows.Next() {
		var id string
		var exp int64
		if err := rows.Scan(&id, &exp); err != nil {
			return nil, err
		}
		expires := time.Unix(0, exp).UTC()
		nearest, farther, _ := crossed(GrantExpiryWarnings, expires, now)
		for _, th := range append(farther, nearest) {
			out = append(out, raised{key: fmt.Sprintf("grant:%s:expiry:%d:%s", id, expires.UnixNano(), th), grantID: id, deadline: expires, superseded: th != nearest,
				w: warning{Kind: warnGrantExpiry, Days: int(th / (24 * time.Hour)), ExpiresAt: expires}})
		}
	}
	return out, rows.Err()
}

// certificateWarnings covers the valid, unrenewed Certificates of active Machines on approved Grants.
func certificateWarnings(ctx context.Context, tx store.DBTX, now time.Time) ([]raised, error) {
	rows, err := tx.QueryContext(ctx, `SELECT c.serial, c.grant_id, c.account_id, c.names, c.not_before, c.not_after
		FROM certificates c JOIN grants g ON g.id = c.grant_id JOIN acme_accounts a ON a.id = c.account_id
		WHERE c.revoked_at IS NULL AND c.not_after > ?1 AND g.status = 'approved' AND a.status = 'valid'
		  AND (3 * (?1 - c.not_before) >= 2 * (c.not_after - c.not_before) OR c.not_after - ?1 <= ?2)
		  AND NOT EXISTS (SELECT 1 FROM certificates r WHERE r.renewal_of = c.serial)`,
		now.UnixNano(), int64(CertificateExpiryWarnings[0]))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []raised
	for rows.Next() {
		var serial, grantID, machine, names string
		var nb, na int64
		if err := rows.Scan(&serial, &grantID, &machine, &names, &nb, &na); err != nil {
			return nil, err
		}
		notBefore, notAfter := time.Unix(0, nb).UTC(), time.Unix(0, na).UTC()
		w := warning{Serial: serial, Machine: machine, ExpiresAt: notAfter}
		json.Unmarshal([]byte(names), &w.Names)
		lifetime := notAfter.Sub(notBefore)
		if !now.Before(notBefore.Add(lifetime * 2 / 3)) {
			w := w
			w.Kind = warnRenewalOverdue
			out = append(out, raised{key: "certificate:" + serial + ":overdue", grantID: grantID, deadline: notAfter, w: w})
		}
		// Expiry thresholds before the renewal point would warn about fresh, short-lived Certificates.
		var thresholds []time.Duration
		for _, th := range CertificateExpiryWarnings {
			if th <= lifetime/3 {
				thresholds = append(thresholds, th)
			}
		}
		nearest, farther, ok := crossed(thresholds, notAfter, now)
		if !ok {
			continue
		}
		for _, th := range append(farther, nearest) {
			w := w
			w.Kind, w.Days = warnCertificateExpiry, int(th/(24*time.Hour))
			out = append(out, raised{key: fmt.Sprintf("certificate:%s:expiry:%s", serial, th), grantID: grantID, deadline: notAfter, w: w, superseded: th != nearest})
		}
	}
	return out, rows.Err()
}

// sendBundles sends each Grant's pending warnings at most once per bundleInterval, unless one would
// otherwise only arrive after its deadline.
func (n *Notifier) sendBundles(ctx context.Context, tx *sql.Tx, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT p.grant_id, MIN(p.deadline),
		(SELECT MAX(s.sent_at) FROM warnings s WHERE s.grant_id = p.grant_id AND s.superseded = 0 AND s.sent_at IS NOT NULL)
		FROM warnings p WHERE p.sent_at IS NULL GROUP BY p.grant_id`)
	if err != nil {
		return err
	}
	var due []string
	for rows.Next() {
		var grantID string
		var deadline int64
		var last sql.NullInt64
		if err := rows.Scan(&grantID, &deadline, &last); err != nil {
			rows.Close()
			return err
		}
		next := time.Unix(0, last.Int64).Add(bundleInterval)
		if !last.Valid || !now.Before(next) || time.Unix(0, deadline).Before(next) {
			due = append(due, grantID)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, grantID := range due {
		var ws []warning
		items, err := tx.QueryContext(ctx, `SELECT item FROM warnings WHERE grant_id = ? AND sent_at IS NULL ORDER BY deadline, key`, grantID)
		if err != nil {
			return err
		}
		for items.Next() {
			var item string
			var w warning
			if err := items.Scan(&item); err != nil {
				items.Close()
				return err
			}
			json.Unmarshal([]byte(item), &w)
			ws = append(ws, w)
		}
		items.Close()
		if _, err := tx.ExecContext(ctx, `UPDATE warnings SET sent_at = ? WHERE grant_id = ? AND sent_at IS NULL`, now.UnixNano(), grantID); err != nil {
			return err
		}
		if err := n.audit.Append(ctx, tx, "system:notifier", "grant.warnings_raised", "grant:"+grantID, map[string]any{"warnings": ws}); err != nil {
			return err
		}
	}
	return nil
}
