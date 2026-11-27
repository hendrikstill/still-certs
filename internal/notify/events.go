package notify

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"strings"
	"text/template"
	"time"

	"github.com/hendrikstill/still-certs/internal/audit"
	"github.com/hendrikstill/still-certs/internal/store"
)

// Notification Categories.
const (
	Decisions = "decisions"
	Security  = "security"
	Warnings  = "warnings"
	Failures  = "failures"
)

// grantInfo is what messages about a Grant show and whom they reach.
type grantInfo struct {
	ID, Team, TeamName string
	Names              []string
	Addresses          []string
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
}

// route maps an audit event to the deliveries it causes; most events cause none.
func (n *Notifier) route(ctx context.Context, tx store.DBTX, ev audit.Event) ([]delivery, error) {
	kind, id, _ := strings.Cut(ev.Subject, ":")
	var details struct {
		Comment string `json:"comment"`
	}
	json.Unmarshal(ev.Details, &details)
	switch ev.Action {
	case "grant.approved", "grant.rejected":
		if kind != "grant" {
			return nil, nil
		}
		g, err := loadGrant(ctx, tx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		m := message{Category: Decisions, Link: n.cfg.BaseURL + "/#/grant/" + g.ID, LinkText: "Open the Grant", Quote: details.Comment,
			Fields: [][2]string{{"Names", strings.Join(g.Names, ", ")}, {"Team", g.TeamName}}}
		if ev.Action == "grant.approved" {
			m.Subject = "Grant approved: " + shortNames(g.Names)
			m.Intro = fmt.Sprintf("Your Grant was approved by %s. Machines can now be enrolled with an EAB Token.", actorName(ev.Actor))
			if g.ExpiresAt != nil {
				m.Fields = append(m.Fields, [2]string{"Valid until", g.ExpiresAt.Format("2 Jan 2006")})
			}
		} else {
			m.Subject = "Grant rejected: " + shortNames(g.Names)
			m.Intro = fmt.Sprintf("Your Grant request was rejected by %s.", actorName(ev.Actor))
		}
		return n.mailAll(g.Addresses, g.ID, m)
	}
	return nil, nil
}

// mailAll renders m for each address.
func (n *Notifier) mailAll(addresses []string, grantID string, m message) ([]delivery, error) {
	if n.mailer == nil {
		return nil, nil
	}
	var out []delivery
	for _, a := range addresses {
		mail, err := render(a, m)
		if err != nil {
			return nil, err
		}
		out = append(out, delivery{channel: channelEmail, recipient: a, category: m.Category, grantID: grantID, subject: mail.Subject, payload: mail})
	}
	return out, nil
}

func actorName(actor string) string {
	if _, name, ok := strings.Cut(actor, ":"); ok {
		return name
	}
	return actor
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
You receive this as a Notification Address ({{.To}}) in category {{.M.Category}}.
`))

var htmlTmpl = htmltemplate.Must(htmltemplate.New("html").Parse(`<!doctype html>
<html><body style="font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#1f2937;font-size:14px;line-height:1.5">
<p>{{.M.Intro}}</p>
<table style="border-collapse:collapse">{{range .M.Fields}}<tr><td style="color:#6b7280;padding:2px 16px 2px 0">{{index . 0}}</td><td>{{index . 1}}</td></tr>{{end}}</table>
{{if .M.Quote}}<blockquote style="border-left:3px solid #d1d5db;margin:12px 0;padding:2px 12px;color:#374151">{{.M.Quote}}</blockquote>{{end}}
<p><a href="{{.M.Link}}" style="color:#2563eb">{{.M.LinkText}}</a><br><span style="color:#6b7280;font-size:12px">{{.M.Link}}</span></p>
<p style="color:#9ca3af;font-size:12px">You receive this as a Notification Address ({{.To}}) in category {{.M.Category}}.</p>
</body></html>
`))

func render(to string, m message) (Mail, error) {
	data := struct {
		To string
		M  message
	}{to, m}
	var text, html bytes.Buffer
	if err := textTmpl.Execute(&text, data); err != nil {
		return Mail{}, err
	}
	if err := htmlTmpl.Execute(&html, data); err != nil {
		return Mail{}, err
	}
	return Mail{To: to, Subject: "[still-certs] " + m.Subject, Text: text.String(), HTML: html.String()}, nil
}
