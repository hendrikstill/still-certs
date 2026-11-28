package app_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hendrikstill/still-certs/internal/app"
)

type mySubscription struct {
	Email      string            `json:"email"`
	Teams      []string          `json:"teams"`
	Categories map[string]string `json:"categories"`
	TimeZone   string            `json:"timeZone"`
	Default    bool              `json:"default"`
	Paused     bool              `json:"paused"`
}

func (e *env) subscribe(token string, body map[string]any) {
	e.t.Helper()
	e.call(token, "PUT", "/api/v1/me/notifications", body, http.StatusOK, nil)
}

func withMailbox(c *app.Config) { c.Notifications.ITSecurityMailbox = "itsec@example.corp" }

func TestPersonalSubscriptionDeliversImmediatelyOrInADigest(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	e.team("blog")
	e.call(e.member("shop"), "PUT", "/api/v1/me/notifications", map[string]any{"teams": []string{"blog"}, "categories": map[string]string{"security": "immediate"}}, http.StatusUnprocessableEntity, nil)
	e.call(e.member("shop"), "PUT", "/api/v1/me/notifications", map[string]any{"categories": map[string]string{"security": "hourly"}}, http.StatusUnprocessableEntity, nil)
	// 08:00 in Tokyo is 23:00 UTC.
	e.subscribe(e.member("shop"), map[string]any{"categories": map[string]string{"security": "immediate", "decisions": "daily"}, "timeZone": "Asia/Tokyo"})

	e.eab("shop", g.ID)
	m := e.mailTo("alice-shop@example.corp", "EAB Token created")
	if !strings.Contains(m.Text, "Personal Subscription") {
		t.Errorf("mail should say why it was received:\n%s", m.Text)
	}

	e.approve(e.requestGrant("shop", "web", "api.shop.corp").ID)
	e.noMailTo("alice-shop@example.corp", "Grant approved")

	e.advance(13 * time.Hour)
	if n := e.mailsTo("alice-shop@example.corp", "Daily digest"); n != 0 {
		t.Fatalf("digest sent before 08:00 local time")
	}
	e.advance(time.Hour)
	d := e.mailTo("alice-shop@example.corp", "Daily digest")
	if !strings.Contains(d.Text, "Grant approved: api.shop.corp") || strings.Contains(d.Text, "EAB Token created") {
		t.Errorf("digest should list the decision only:\n%s", d.Text)
	}
	e.advance(24 * time.Hour)
	if n := e.mailsTo("alice-shop@example.corp", "Daily digest"); n != 1 {
		t.Errorf("empty digest sent; got %d digests", n)
	}
}

func TestApproversDefaultToADailyDigestWithWaitingRequests(t *testing.T) {
	e := newEnv(t, withMailbox)
	var sub mySubscription
	e.call(e.approver(), "GET", "/api/v1/me/notifications", nil, http.StatusOK, &sub)
	want := map[string]string{"decisions": "daily", "security": "immediate", "warnings": "daily", "failures": "daily"}
	if !sub.Default || sub.Email != "ivy@example.corp" || len(sub.Categories) != 4 {
		t.Fatalf("approver default: %+v", sub)
	}
	for c, r := range want {
		if sub.Categories[c] != r {
			t.Errorf("default %s = %q, want %q", c, sub.Categories[c], r)
		}
	}

	e.webProfile()
	e.zone("shop.corp", "shop")
	g := e.requestGrant("shop", "web", "www.shop.corp")
	e.mailTo("itsec@example.corp", "Grant request waiting: www.shop.corp")
	e.noMailTo("ivy@example.corp", "Grant request waiting")
	e.noMailTo("shop-ops@example.corp", "Grant request waiting")

	e.advance(23 * time.Hour) // 08:00 UTC
	d := e.mailTo("ivy@example.corp", "Daily digest")
	if !strings.Contains(d.Text, "Waiting requests") || !strings.Contains(d.Text, "www.shop.corp") || !strings.Contains(d.Text, "waiting 23 hours") {
		t.Errorf("digest should list the waiting request with its age:\n%s", d.Text)
	}

	e.approve(g.ID)
	e.eab("shop", g.ID)
	e.mailTo("ivy@example.corp", "EAB Token created")
}

func TestWaitingRequestsEscalateAfterThreeWorkingDays(t *testing.T) {
	e := newEnv(t, withMailbox)
	e.webProfile()
	e.zone("shop.corp", "shop")
	e.clock.Advance(4 * day) // Friday 09:00
	g := e.requestGrant("shop", "web", "www.shop.corp")

	e.clock.Advance(4*day + 22*time.Hour) // Wednesday 07:00
	e.advance(time.Hour)
	if n := e.mailsTo("itsec@example.corp", "escalated"); n != 0 {
		t.Fatal("escalated before 3 working days")
	}
	e.advance(2 * time.Hour)
	m := e.mailTo("itsec@example.corp", "Grant request escalated: www.shop.corp")
	if !strings.Contains(m.Text, "3 working days") {
		t.Errorf("escalation text:\n%s", m.Text)
	}
	e.advance(2 * time.Hour)
	if n := e.mailsTo("itsec@example.corp", "escalated"); n != 1 {
		t.Errorf("escalated %d times", n)
	}
	if len(e.audited("grant.request_escalated", "grant:"+g.ID)) != 1 {
		t.Error("escalation not audited")
	}
}

// Roles are only known from the last sign-in, so they are trusted for a week (ADR 0004).
func TestPersonalSubscriptionsPauseAWeekAfterTheLastSignIn(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	e.subscribe(e.member("shop"), map[string]any{"categories": map[string]string{"security": "immediate"}})
	createEAB := func() {
		e.call(e.teamAdmin("shop"), "POST", "/api/v1/grants/"+g.ID+"/eab-tokens", nil, http.StatusCreated, nil)
	}

	e.clock.Advance(6 * day)
	createEAB()
	e.mailTo("alice-shop@example.corp", "EAB Token created")

	e.clock.Advance(2 * day)
	createEAB()
	eventually(t, "second mail to shop-ops", func() bool { return e.mailsTo("shop-ops@example.corp", "EAB Token created") == 2 })
	time.Sleep(50 * time.Millisecond)
	if n := e.mailsTo("alice-shop@example.corp", "EAB Token created"); n != 1 {
		t.Errorf("alice got %d mails, want only the one before the pause", n)
	}

	e.call(e.member("shop"), "GET", "/api/v1/me/notifications", nil, http.StatusOK, nil) // signing in resumes it
	createEAB()
	eventually(t, "mail to alice after sign-in", func() bool { return e.mailsTo("alice-shop@example.corp", "EAB Token created") == 2 })
}
