package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"slices"
	"strings"
	"text/template"
	"time"

	"github.com/hendrikstill/still-certs/internal/audit"
	"github.com/hendrikstill/still-certs/internal/governance"
	"github.com/hendrikstill/still-certs/internal/policy"
	"github.com/hendrikstill/still-certs/internal/store"
)

// Notification Categories, see policy.Categories.
const (
	Decisions = "decisions"
	Security  = policy.CategorySecurity
	Warnings  = "warnings"
	Failures  = "failures"
)

// grantInfo is what messages about a Grant show and whom they reach.
type grantInfo struct {
	ID, Team, TeamName string
	Names              []string
	Addresses          []policy.NotificationAddress
	ExpiresAt          *time.Time
}

func loadGrant(ctx context.Context, tx store.DBTX, id string) (grantInfo, error) {
	g := grantInfo{ID: id}
	var names, contacts string
	var expires sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT g.team, COALESCE(t.display_name, g.team), g.names, g.contacts, g.expires_at
		FROM grants g LEFT JOIN teams t ON t.id = g.team WHERE g.id = ?`, id).Scan(&g.Team, &g.TeamName, &names, &contacts, &expires)
	if err != nil {
		return g, err
	}
	json.Unmarshal([]byte(names), &g.Names)
	json.Unmarshal([]byte(contacts), &g.Addresses)
	if expires.Valid {
		t := time.Unix(0, expires.Int64).UTC()
		g.ExpiresAt = &t
	}
	return g, nil
}

// message is the content of a notification, independent of how it is rendered.
type message struct {
	Category string
	Subject  string
	Intro    string
	Fields   [][2]string
	Quote    string // a comment or reason, shown verbatim
	Link     string
	LinkText string
	// Once, if set, suppresses the message when one with the same key was created within a day.
	Once string
	// Data is structured detail for webhooks, e.g. the list of warnings.
	Data any
	// Approvers marks messages for Approvers and the IT-Security mailbox only, such as waiting requests.
	Approvers bool
}

// failureNoticeInterval is how often one Machine's failed issuance is reported.
const failureNoticeInterval = 24 * time.Hour

// eventDetails holds the audit details fields notifications use.
type eventDetails struct {
	Comment       string    `json:"comment"`
	Cause         string    `json:"cause"`
	AccountID     string    `json:"accountId"`
	KeyID         string    `json:"keyId"`
	EABKeyID      string    `json:"eabKeyId"`
	Reason        any       `json:"reason"`
	Warnings      []warning `json:"warnings"`
	Justification string    `json:"justification"`
	WorkingDays   int       `json:"workingDays"`
	NoticeID      string    `json:"noticeId"`
	Subject       string    `json:"subject"`
	Text          string    `json:"text"`
}

// route maps an audit event to the deliveries it causes; most events cause none.
func (n *Notifier) route(ctx context.Context, tx store.DBTX, ev audit.Event) ([]delivery, error) {
	var d eventDetails
	json.Unmarshal(ev.Details, &d)
	m, ok := n.compose(ev, d)
	if !ok {
		return nil, nil
	}
	if m.Once != "" {
		var recent int
		since := n.clock.Now().Add(-failureNoticeInterval).UnixNano()
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM deliveries WHERE dedupe_key = ? AND created_at > ?`, m.Once, since).Scan(&recent); err != nil {
			return nil, err
		}
		if recent > 0 {
			return nil, nil
		}
	}
	kind, id, _ := strings.Cut(ev.Subject, ":")
	grantID := id
	if kind == "certificate" {
		if err := tx.QueryRowContext(ctx, `SELECT grant_id FROM certificates WHERE serial = ?`, id).Scan(&grantID); errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
	}
	g, err := loadGrant(ctx, tx, grantID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if d.NoticeID != "" && ev.Action == "grant.notice_sent" {
		return n.noticeDeliveries(ctx, tx, ev, g, m, d.NoticeID)
	}
	if ev.Action == "grant.approved" && g.ExpiresAt != nil {
		m.Fields = append(m.Fields, [2]string{"Valid until", g.ExpiresAt.Format("2 Jan 2006")})
	}
	mailbox, forMailbox := n.mailboxMessage(m, d)
	m, forMailbox = n.aboutGrant(m, g), n.aboutGrant(forMailbox, g)
	var out []delivery
	if !m.Approvers {
		if out, err = n.mailAll(g.Addresses, g.ID, m); err != nil {
			return nil, err
		}
	}
	hooks, err := n.webhooks(ctx, tx, ev, g, m)
	if err != nil {
		return nil, err
	}
	out = append(out, hooks...)
	if mailbox != "" && !mailedTo(out, mailbox) {
		mail, err := render(mailbox, forMailbox, "You receive this as the IT-Security mailbox.")
		if err != nil {
			return nil, err
		}
		out = append(out, delivery{channel: channelEmail, recipient: mail.To, category: m.Category, grantID: g.ID, subject: mail.Subject, payload: mail})
	}
	subs, err := n.subscriptions(ctx, tx, g, m, out)
	return append(out, subs...), err
}

// aboutGrant adds the Grant's names, Team and link to m.
func (n *Notifier) aboutGrant(m message, g grantInfo) message {
	m.Subject += ": " + shortNames(g.Names)
	m.Fields = append([][2]string{{"Names", strings.Join(g.Names, ", ")}, {"Team", g.TeamName}}, m.Fields...)
	if m.Link == "" {
		m.Link, m.LinkText = n.link("grant", g.ID), "Open the Grant"
	}
	return m
}

// mailboxMessage returns the IT-Security mailbox's address if it gets m ("" otherwise): waiting and
// escalated requests, and of warnings only the 7-day Grant expiry ones.
func (n *Notifier) mailboxMessage(m message, d eventDetails) (string, message) {
	l := n.live()
	if l.ITSecurityMailbox == "" || l.Mailer == nil {
		return "", m
	}
	if m.Approvers {
		return l.ITSecurityMailbox, m
	}
	for _, w := range d.Warnings {
		if w.Kind == warnGrantExpiry && w.Days == 7 {
			return l.ITSecurityMailbox, message{Category: Warnings, Subject: w.title(), Intro: "A Grant expires in a week; its Team may need a new one.",
				Fields: [][2]string{{w.title(), w.detail()}}}
		}
	}
	return "", m
}

func mailedTo(ds []delivery, addr string) bool {
	return slices.ContainsFunc(ds, func(d delivery) bool { return d.channel == channelEmail && d.recipient == addr })
}

// subscriptions delivers m to the Personal Subscriptions that want it now and queues it for those that
// want it in a Digest. Waiting requests are listed in Digests from the Grants themselves, not queued.
func (n *Notifier) subscriptions(ctx context.Context, tx store.DBTX, g grantInfo, m message, already []delivery) ([]delivery, error) {
	if n.live().Mailer == nil {
		return nil, nil
	}
	subs, err := governance.Subscribers(ctx, tx, n.clock.Now())
	if err != nil {
		return nil, err
	}
	var out []delivery
	for _, s := range subs {
		if (m.Approvers && !s.Approver) || mailedTo(already, s.Email) || mailedTo(out, s.Email) {
			continue
		}
		switch r := s.RhythmFor(g.Team, m.Category); r {
		case governance.RhythmImmediate:
			mail, err := render(s.Email, m, n.subscriptionFooter(m.Category))
			if err != nil {
				return nil, err
			}
			out = append(out, delivery{channel: channelEmail, recipient: s.Email, category: m.Category, grantID: g.ID, subject: mail.Subject, payload: mail})
		case governance.RhythmDaily, governance.RhythmWeekly:
			if m.Approvers {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO digest_items (subject, rhythm, category, summary, team, link, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				s.Subject, r, m.Category, m.Subject, g.TeamName, m.Link, n.clock.Now().UnixNano()); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (n *Notifier) subscriptionFooter(category string) string {
	return fmt.Sprintf("You receive this through your Personal Subscription (category %s). Change it under My notifications: %s/#/me/notifications", category, n.cfg.BaseURL)
}

// compose writes the message for an event about a Grant, its Machines or Certificates.
// Revocations caused by revoking a Grant or deactivating a Machine are covered by that event's message.
func (n *Notifier) compose(ev audit.Event, d eventDetails) (message, bool) {
	who := actorName(ev.Actor)
	_, subjectID, _ := strings.Cut(ev.Subject, ":")
	switch ev.Action {
	case "grant.requested":
		return message{Category: Decisions, Approvers: true, Subject: "Grant request waiting", Quote: d.Justification,
			Intro: fmt.Sprintf("%s requested a Grant. It waits for an Approver.", who), LinkText: "Review the request"}, true
	case "grant.request_escalated":
		return message{Category: Decisions, Approvers: true, Subject: "Grant request escalated",
			Intro: fmt.Sprintf("This Grant request has been waiting for an Approver for %d working days.", d.WorkingDays), LinkText: "Review the request"}, true
	case "grant.approved":
		return message{Category: Decisions, Subject: "Grant approved", Quote: d.Comment,
			Intro: fmt.Sprintf("Your Grant was approved by %s. Machines can now be enrolled with an EAB Token.", who)}, true
	case "grant.rejected":
		return message{Category: Decisions, Subject: "Grant rejected", Quote: d.Comment,
			Intro: fmt.Sprintf("Your Grant request was rejected by %s.", who)}, true
	case "grant.revoked":
		return message{Category: Security, Subject: "Grant revoked", Quote: d.Comment,
			Intro: fmt.Sprintf("The Grant was revoked by %s. Its Machines were deactivated and can no longer obtain Certificates.", who)}, true
	case "eab_token.created":
		return message{Category: Security, Subject: "EAB Token created", Fields: [][2]string{{"EAB key ID", d.KeyID}},
			Intro: fmt.Sprintf("%s created an EAB Token to enroll a Machine. If you did not expect this, revoke the token.", who)}, true
	case "acme_account.registered":
		machine := strings.TrimPrefix(ev.Actor, "acme-account:")
		return message{Category: Security, Subject: "Machine enrolled", Fields: [][2]string{{"Machine", machine}, {"EAB key ID", d.EABKeyID}},
			Intro: "A Machine enrolled with an EAB Token. If you did not expect this, deactivate the Machine.", Link: n.link("machine", machine), LinkText: "Open the Machine"}, true
	case "acme_account.deactivated":
		if d.Cause != "" {
			return message{}, false
		}
		machine := d.AccountID
		if machine == "" {
			machine = strings.TrimPrefix(ev.Actor, "acme-account:")
		}
		return message{Category: Security, Subject: "Machine deactivated", Quote: d.Comment, Fields: [][2]string{{"Machine", machine}},
			Intro: fmt.Sprintf("Machine %s was deactivated by %s. It can no longer obtain Certificates.", machine, who), Link: n.link("machine", machine), LinkText: "Open the Machine"}, true
	case "certificate.revoked":
		if d.Cause != "" {
			return message{}, false
		}
		code, _ := d.Reason.(float64)
		return message{Category: Security, Subject: "Certificate revoked", Fields: [][2]string{{"Serial", subjectID}, {"Reason", governance.ReasonName(int(code))}},
			Intro: fmt.Sprintf("Certificate %s was revoked by %s.", subjectID, who), Link: n.link("cert", subjectID), LinkText: "Open the Certificate"}, true
	case "grant.warnings_raised":
		if len(d.Warnings) == 0 {
			return message{}, false
		}
		m := message{Category: Warnings, Subject: d.Warnings[0].title(), Data: d.Warnings,
			Intro: "Act on this warning to avoid an outage."}
		if len(d.Warnings) > 1 {
			m.Subject, m.Intro = fmt.Sprintf("%d warnings", len(d.Warnings)), "Act on these warnings to avoid an outage."
		}
		for _, w := range d.Warnings {
			m.Fields = append(m.Fields, [2]string{w.title(), w.detail()})
		}
		return m, true
	case "grant.notice_sent":
		return message{Category: Warnings, Subject: d.Subject, Intro: d.Text}, true
	case "issuance.rejected":
		machine := strings.TrimPrefix(ev.Actor, "acme-account:")
		reason, _ := d.Reason.(string)
		return message{Category: Failures, Subject: "Certificate request rejected", Quote: reason, Fields: [][2]string{{"Machine", machine}},
			Intro: fmt.Sprintf("Machine %s requested a Certificate that was rejected. It will keep failing until its client configuration is fixed. Further rejections of this Machine are reported at most once a day.", machine),
			Link:  n.link("machine", machine), LinkText: "Open the Machine", Once: "issuance.rejected:" + machine}, true
	}
	return message{}, false
}

// link deep-links into the console, e.g. link("grant", id) opens the Grant's drawer.
func (n *Notifier) link(kind, id string) string { return n.cfg.BaseURL + "/#/" + kind + "/" + id }

// mailAll renders m for each address subscribed to its category.
func (n *Notifier) mailAll(addresses []policy.NotificationAddress, grantID string, m message) ([]delivery, error) {
	if n.live().Mailer == nil {
		return nil, nil
	}
	var out []delivery
	for _, na := range addresses {
		if !na.Receives(m.Category) {
			continue
		}
		a := na.Address
		mail, err := render(a, m, fmt.Sprintf("You receive this as a Notification Address (%s) in category %s.", a, m.Category))
		if err != nil {
			return nil, err
		}
		out = append(out, delivery{channel: channelEmail, recipient: a, category: m.Category, grantID: grantID, subject: mail.Subject, dedupeKey: m.Once, payload: mail})
	}
	return out, nil
}

func actorName(actor string) string {
	kind, name, ok := strings.Cut(actor, ":")
	switch {
	case !ok:
		return actor
	case kind == "acme-account":
		return "Machine " + name
	}
	return name
}

// shortNames lists up to two names and counts the rest, for subjects.
func shortNames(names []string) string {
	if len(names) <= 2 {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s, %s and %d more", names[0], names[1], len(names)-2)
}

var textTmpl = template.Must(template.New("text").Parse(`{{.M.Intro}}
{{range .M.Fields}}
{{index . 0}}: {{index . 1}}{{end}}
{{if .M.Quote}}
"{{.M.Quote}}"
{{end}}
{{.M.LinkText}}: {{.M.Link}}

--
{{.Footer}}
`))

var htmlTmpl = htmltemplate.Must(htmltemplate.New("html").Parse(`<!doctype html>
<html><body style="font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#1f2937;font-size:14px;line-height:1.5">
<p>{{.M.Intro}}</p>
<table style="border-collapse:collapse">{{range .M.Fields}}<tr><td style="color:#6b7280;padding:2px 16px 2px 0">{{index . 0}}</td><td>{{index . 1}}</td></tr>{{end}}</table>
{{if .M.Quote}}<blockquote style="border-left:3px solid #d1d5db;margin:12px 0;padding:2px 12px;color:#374151">{{.M.Quote}}</blockquote>{{end}}
<p><a href="{{.M.Link}}" style="color:#2563eb">{{.M.LinkText}}</a><br><span style="color:#6b7280;font-size:12px">{{.M.Link}}</span></p>
<p style="color:#9ca3af;font-size:12px">{{.Footer}}</p>
</body></html>
`))

// render writes m for one recipient; footer says why they receive it.
func render(to string, m message, footer string) (Mail, error) {
	data := struct {
		M      message
		Footer string
	}{m, footer}
	var text, html bytes.Buffer
	if err := textTmpl.Execute(&text, data); err != nil {
		return Mail{}, err
	}
	if err := htmlTmpl.Execute(&html, data); err != nil {
		return Mail{}, err
	}
	return Mail{To: to, Subject: "[still-certs] " + m.Subject, Text: text.String(), HTML: html.String()}, nil
}
