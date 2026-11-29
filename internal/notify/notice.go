package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/hendrikstill/still-certs/internal/audit"
	"github.com/hendrikstill/still-certs/internal/policy"
	"github.com/hendrikstill/still-certs/internal/store"
)

// noticeDeliveries sends a Team notice: each Notification Address in category Warnings gets one
// mail covering all of the notice's Grants it is on, created when the notice's first event for
// it is routed. Team webhooks get one event per Grant.
func (n *Notifier) noticeDeliveries(ctx context.Context, tx store.DBTX, ev audit.Event, g grantInfo, m message, noticeID string) ([]delivery, error) {
	out, err := n.webhooks(ctx, tx, ev, g, n.aboutGrant(m, g))
	if err != nil || n.live().Mailer == nil {
		return out, err
	}
	var grants []grantInfo
	for _, na := range g.Addresses {
		if !na.Receives(m.Category) {
			continue
		}
		key := "notice:" + noticeID + ":" + na.Address
		var sent int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM deliveries WHERE dedupe_key = ?`, key).Scan(&sent); err != nil {
			return nil, err
		}
		if sent > 0 {
			continue
		}
		if grants == nil {
			if grants, err = noticeGrants(ctx, tx, noticeID); err != nil {
				return nil, err
			}
		}
		bundle := m
		bundle.Link, bundle.LinkText = n.link("grant", g.ID), "Open the Grant"
		var ids []string
		for _, ng := range grants {
			if slices.ContainsFunc(ng.Addresses, func(a policy.NotificationAddress) bool { return a.Address == na.Address && a.Receives(m.Category) }) {
				bundle.Fields = append(bundle.Fields, [2]string{strings.Join(ng.Names, ", "), fmt.Sprintf("Team %s, %s", ng.TeamName, n.link("grant", ng.ID))})
				ids = append(ids, ng.ID)
			}
		}
		if len(ids) > 1 {
			bundle.Link, bundle.LinkText = n.cfg.BaseURL+"/#/grants", "Open still-certs"
		}
		mail, err := render(na.Address, bundle, fmt.Sprintf("IT-Security sent this notice about %d Grant(s). You receive it as a Notification Address (%s) in category %s.", len(ids), na.Address, m.Category))
		if err != nil {
			return nil, err
		}
		out = append(out, delivery{channel: channelEmail, recipient: na.Address, category: m.Category, grantID: g.ID, subject: mail.Subject, dedupeKey: key, payload: mail})
	}
	return out, nil
}

// noticeGrants loads every Grant a notice was sent about, in the order of its events.
func noticeGrants(ctx context.Context, tx store.DBTX, noticeID string) ([]grantInfo, error) {
	// details is json.Marshal output (no spaces), so matching its text works in every dialect.
	id, _ := json.Marshal(noticeID)
	like := `%"noticeId":` + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(string(id)) + "%"
	rows, err := tx.QueryContext(ctx, `SELECT subject FROM audit_events WHERE action = 'grant.notice_sent' AND details LIKE ? ESCAPE '\' ORDER BY seq`, like)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, strings.TrimPrefix(s, "grant:"))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]grantInfo, 0, len(ids))
	for _, id := range ids {
		g, err := loadGrant(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, nil
}
