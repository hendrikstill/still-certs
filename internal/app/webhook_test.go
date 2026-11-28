package app_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hendrikstill/still-certs/internal/app"
)

// hookReceiver is a TLS endpoint recording webhook requests.
type hookReceiver struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []hookRequest
}

type hookRequest struct {
	Path   string
	Header http.Header
	Body   []byte
	Event  struct {
		Type     string `json:"type"`
		Category string `json:"category"`
		Summary  string `json:"summary"`
		Link     string `json:"link"`
		Actor    string `json:"actor"`
		Team     struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"team"`
		Grant struct {
			ID    string   `json:"id"`
			Names []string `json:"names"`
		} `json:"grant"`
	}
}

func newHookReceiver(t *testing.T) *hookReceiver {
	r := &hookReceiver{}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		h := hookRequest{Path: req.URL.Path, Header: req.Header, Body: b}
		json.Unmarshal(b, &h.Event)
		r.mu.Lock()
		r.reqs = append(r.reqs, h)
		r.mu.Unlock()
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *hookReceiver) url(path string) string { return r.srv.URL + path }

func (r *hookReceiver) find(path, typ string) []hookRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []hookRequest
	for _, h := range r.reqs {
		if h.Path == path && h.Event.Type == typ {
			out = append(out, h)
		}
	}
	return out
}

// await returns the nth (1-based) request of type typ to path.
func (r *hookReceiver) await(t *testing.T, path, typ string, nth int) hookRequest {
	t.Helper()
	eventually(t, "webhook "+typ+" to "+path, func() bool { return len(r.find(path, typ)) >= nth })
	return r.find(path, typ)[nth-1]
}

// signedWith reports whether one of the request's signatures is valid for secret.
func (h hookRequest) signedWith(secret string) bool {
	var ts string
	var sigs []string
	for _, part := range strings.Split(h.Header.Get("X-Still-Certs-Signature"), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			sigs = append(sigs, v)
		}
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "." + string(h.Body)))
	want := hex.EncodeToString(mac.Sum(nil))
	for _, s := range sigs {
		if hmac.Equal([]byte(s), []byte(want)) {
			return true
		}
	}
	return false
}

type teamWebhook struct {
	URL                     string     `json:"url"`
	Categories              []string   `json:"categories"`
	Secret                  string     `json:"secret"`
	PreviousSecretExpiresAt *time.Time `json:"previousSecretExpiresAt"`
}

func (e *env) setWebhook(team, url string, categories ...string) teamWebhook {
	e.t.Helper()
	var w teamWebhook
	e.call(e.teamAdmin(team), "PUT", "/api/v1/teams/"+team+"/webhook", map[string]any{"url": url, "categories": categories}, http.StatusOK, &w)
	return w
}

func TestTeamWebhookReceivesSignedEventsOfItsCategories(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	path := "/api/v1/teams/shop/webhook"
	url := e.hooks.url("/shop")

	e.call(e.member("shop"), "PUT", path, map[string]any{"url": url, "categories": []string{"security"}}, http.StatusForbidden, nil)
	e.call(e.teamAdmin("shop"), "PUT", path, map[string]any{"url": "http://chat.example.corp/hook", "categories": []string{"security"}}, http.StatusUnprocessableEntity, nil)
	e.call(e.teamAdmin("shop"), "PUT", path, map[string]any{"url": url, "categories": []string{}}, http.StatusUnprocessableEntity, nil)
	w := e.setWebhook("shop", url, "security", "failures")
	if w.Secret == "" || w.URL != url {
		t.Fatalf("created webhook %+v, want URL and a secret shown once", w)
	}
	if again := e.setWebhook("shop", url, "security"); again.Secret != "" {
		t.Error("changing categories must not show or change the secret")
	}
	var view struct {
		Webhook *teamWebhook `json:"webhook"`
	}
	e.call(e.member("shop"), "GET", "/api/v1/teams/shop", nil, http.StatusOK, &view)
	if view.Webhook == nil || view.Webhook.URL != url || view.Webhook.Secret != "" || len(view.Webhook.Categories) != 1 {
		t.Errorf("team view webhook %+v, want URL and categories without secret", view.Webhook)
	}

	tok := e.eab("shop", g.ID)
	h := e.hooks.await(t, "/shop", "eab_token.created", 1)
	if !h.signedWith(w.Secret) {
		t.Errorf("signature %q does not verify", h.Header.Get("X-Still-Certs-Signature"))
	}
	ev := h.Event
	if ev.Category != "security" || ev.Team.ID != "shop" || ev.Grant.ID != g.ID || ev.Actor != "user:alice-shop" || !strings.HasSuffix(ev.Link, "/#/grant/"+g.ID) || !strings.Contains(ev.Summary, "www.shop.corp") {
		t.Errorf("event %+v", ev)
	}
	if strings.Contains(string(h.Body), tok.HMACKey) {
		t.Error("webhook body must never contain the EAB HMAC key")
	}

	e.approve(e.requestGrant("shop", "web", "api.shop.corp").ID)
	time.Sleep(50 * time.Millisecond)
	if n := len(e.hooks.find("/shop", "grant.approved")); n != 0 {
		t.Errorf("%d decisions sent to a webhook subscribed to security only", n)
	}
	for _, ev := range e.audited("team.webhook_set", "team:shop") {
		if strings.Contains(ev.Details["url"].(string), w.Secret) || ev.Details["secret"] != nil {
			t.Errorf("audit leaks secret: %+v", ev)
		}
	}
}

func TestRotatedWebhookSecretIsAcceptedFor24Hours(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	old := e.setWebhook("shop", e.hooks.url("/shop"), "security").Secret

	e.call(e.member("shop"), "POST", "/api/v1/teams/shop/webhook/rotate", nil, http.StatusForbidden, nil)
	var rot teamWebhook
	e.call(e.teamAdmin("shop"), "POST", "/api/v1/teams/shop/webhook/rotate", nil, http.StatusOK, &rot)
	if rot.Secret == "" || rot.Secret == old || rot.PreviousSecretExpiresAt == nil || !rot.PreviousSecretExpiresAt.Equal(e.clock.Now().Add(24*time.Hour)) {
		t.Fatalf("rotation %+v", rot)
	}
	if len(e.audited("team.webhook_secret_rotated", "team:shop")) != 1 {
		t.Error("rotation not audited")
	}

	e.eab("shop", g.ID)
	if h := e.hooks.await(t, "/shop", "eab_token.created", 1); !h.signedWith(rot.Secret) || !h.signedWith(old) {
		t.Error("during the overlap, deliveries must be signed with the new and the previous secret")
	}
	e.clock.Advance(25 * time.Hour)
	e.eab("shop", g.ID)
	if h := e.hooks.await(t, "/shop", "eab_token.created", 2); !h.signedWith(rot.Secret) || h.signedWith(old) {
		t.Error("after 24h only the new secret may sign")
	}

	e.call(e.teamAdmin("shop"), "DELETE", "/api/v1/teams/shop/webhook", nil, http.StatusOK, nil)
	e.eab("shop", g.ID)
	time.Sleep(50 * time.Millisecond)
	if n := len(e.hooks.find("/shop", "eab_token.created")); n != 2 {
		t.Errorf("%d deliveries, want none after removal", n)
	}
}

func TestGlobalWebhooksReceiveEventsOfAllTeams(t *testing.T) {
	siem := newHookReceiver(t)
	e := newEnv(t, func(c *app.Config) {
		c.Notifications.Webhooks = []app.WebhookConfig{{Name: "siem", URL: siem.url("/in"), Secret: "s3cret", Categories: []string{"security"}}}
	})
	shop := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	e.zone("blog.corp", "blog")
	blog := e.approve(e.requestGrant("blog", "web", "www.blog.corp").ID)

	e.eab("shop", shop.ID)
	e.call(e.approver(), "POST", "/api/v1/grants/"+blog.ID+"/revoke", nil, http.StatusOK, nil)
	if h := siem.await(t, "/in", "eab_token.created", 1); !h.signedWith("s3cret") || h.Event.Team.ID != "shop" {
		t.Errorf("shop event %+v", h.Event)
	}
	if h := siem.await(t, "/in", "grant.revoked", 1); h.Event.Team.ID != "blog" {
		t.Errorf("blog event %+v", h.Event)
	}
}

func TestGlobalWebhooksReceiveWaitingRequestsButTeamWebhooksDoNot(t *testing.T) {
	siem := newHookReceiver(t)
	e := newEnv(t, func(c *app.Config) {
		c.Notifications.Webhooks = []app.WebhookConfig{{Name: "siem", URL: siem.url("/siem"), Secret: "s3cret", Categories: []string{"decisions"}}}
	})
	e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	e.zone("blog.corp", "blog")
	e.setWebhook("blog", siem.url("/blog"), "decisions")

	g := e.requestGrant("blog", "web", "www.blog.corp")
	if h := siem.await(t, "/siem", "grant.requested", 2); h.Event.Grant.ID != g.ID {
		t.Errorf("global webhook got %+v", h.Event)
	}
	e.approve(g.ID)
	siem.await(t, "/blog", "grant.approved", 1)
	if got := siem.find("/blog", "grant.requested"); len(got) != 0 {
		t.Errorf("Team webhook got the waiting request: %+v", got)
	}
}
