package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hendrikstill/still-certs/internal/audit"
	"github.com/hendrikstill/still-certs/internal/governance"
	"github.com/hendrikstill/still-certs/internal/store"
)

const (
	channelWebhook = "webhook"
	webhookTimeout = 10 * time.Second
)

// WebhookConfig is a global webhook from the config file; it receives the events of all Teams.
type WebhookConfig struct {
	Name       string   `yaml:"name"`
	URL        string   `yaml:"url"`
	Secret     string   `yaml:"secret"`
	Categories []string `yaml:"categories"`
}

// TeamWebhooks looks up a Team's webhook at delivery time, so URL changes and rotations apply to retries.
type TeamWebhooks interface {
	TeamWebhookTarget(ctx context.Context, db store.DBTX, team string) (governance.WebhookTarget, bool, error)
}

// webhookEvent is the JSON body a webhook receives. It never contains secrets.
type webhookEvent struct {
	Type     string            `json:"type"`
	Category string            `json:"category"`
	Time     string            `json:"time"`
	Actor    string            `json:"actor"`
	Summary  string            `json:"summary"`
	Text     string            `json:"text"`
	Comment  string            `json:"comment,omitempty"`
	Link     string            `json:"link"`
	Team     webhookTeam       `json:"team"`
	Grant    webhookGrant      `json:"grant"`
	Fields   map[string]string `json:"fields,omitempty"`
	Data     any               `json:"data,omitempty"`
}

type webhookTeam struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type webhookGrant struct {
	ID    string   `json:"id"`
	Names []string `json:"names"`
}

// errPermanent marks failures that retrying cannot fix.
var errPermanent = errors.New("permanent")

// webhooks returns the deliveries of m to the Team's webhook and the global webhooks subscribed to its category.
func (n *Notifier) webhooks(ctx context.Context, tx store.DBTX, ev audit.Event, g grantInfo, m message) ([]delivery, error) {
	body := webhookEvent{Type: ev.Action, Category: m.Category, Time: ev.Time, Actor: ev.Actor, Summary: m.Subject, Text: m.Intro, Comment: m.Quote, Link: m.Link,
		Team: webhookTeam{g.Team, g.TeamName}, Grant: webhookGrant{g.ID, g.Names}, Fields: map[string]string{}, Data: m.Data}
	for _, f := range m.Fields {
		body.Fields[f[0]] = f[1]
	}
	d := delivery{channel: channelWebhook, category: m.Category, grantID: g.ID, subject: m.Subject, dedupeKey: m.Once, payload: body}
	var out []delivery
	// Waiting requests are for Approvers, never for the Team; global webhooks still see them.
	if n.teams != nil && !m.Approvers {
		t, ok, err := n.teams.TeamWebhookTarget(ctx, tx, g.Team)
		if err != nil {
			return nil, err
		}
		if ok && slices.Contains(t.Categories, m.Category) {
			d.recipient = "team:" + g.Team
			out = append(out, d)
		}
	}
	for _, w := range n.live().Webhooks {
		if slices.Contains(w.Categories, m.Category) {
			d.recipient = "global:" + w.Name
			out = append(out, d)
		}
	}
	return out, nil
}

// target resolves a webhook recipient to its URL and signing secrets.
func (n *Notifier) target(ctx context.Context, recipient string) (string, []string, error) {
	kind, name, _ := strings.Cut(recipient, ":")
	switch kind {
	case "team":
		if n.teams != nil {
			t, ok, err := n.teams.TeamWebhookTarget(ctx, n.db, name)
			if err != nil {
				return "", nil, err
			}
			if ok {
				return t.URL, t.Secrets, nil
			}
		}
	case "global":
		for _, w := range n.live().Webhooks {
			if w.Name == name {
				return w.URL, []string{w.Secret}, nil
			}
		}
	}
	return "", nil, fmt.Errorf("%w: webhook %s no longer exists", errPermanent, recipient)
}

// post sends a signed webhook request. The signature header is "t=<unix time>,v1=<hex HMAC-SHA256 of "<t>.<body>">",
// with one v1 per valid secret, so receivers can rotate without downtime.
func (n *Notifier) post(ctx context.Context, deliveryID, recipient string, body []byte) error {
	url, secrets, err := n.target(ctx, recipient)
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(n.clock.Now().Unix(), 10)
	sig := "t=" + ts
	for _, s := range secrets {
		mac := hmac.New(sha256.New, []byte(s))
		mac.Write([]byte(ts + "."))
		mac.Write(body)
		sig += ",v1=" + hex.EncodeToString(mac.Sum(nil))
	}
	ctx, cancel := context.WithTimeout(ctx, webhookTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: %v", errPermanent, err)
	}
	var ev struct {
		Type string `json:"type"`
	}
	json.Unmarshal(body, &ev)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "still-certs")
	req.Header.Set("X-Still-Certs-Event", ev.Type)
	req.Header.Set("X-Still-Certs-Delivery", deliveryID)
	req.Header.Set("X-Still-Certs-Signature", sig)
	resp, err := n.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook answered HTTP %d", resp.StatusCode)
	}
	return nil
}
