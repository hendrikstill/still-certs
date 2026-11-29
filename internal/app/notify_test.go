package app_test

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hendrikstill/still-certs/internal/notify"
)

// fakeMailer records sent e-mails; fail, when set, decides whether a send attempt fails.
type fakeMailer struct {
	mu       sync.Mutex
	sent     []notify.Mail
	attempts int
	fail     func(notify.Mail) bool
	delay    time.Duration
}

func (f *fakeMailer) Send(m notify.Mail) error {
	time.Sleep(f.delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attempts++
	if f.fail != nil && f.fail(m) {
		return errors.New("smtp: 451 try again later")
	}
	f.sent = append(f.sent, m)
	return nil
}

func (f *fakeMailer) setFail(fn func(notify.Mail) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = fn
}

func (f *fakeMailer) snapshot() ([]notify.Mail, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]notify.Mail(nil), f.sent...), f.attempts
}

// eventually polls cond until it holds or two seconds pass; delivery runs in the background.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

// mailTo waits for an e-mail to addr whose subject contains subject.
func (e *env) mailTo(addr, subject string) notify.Mail {
	e.t.Helper()
	var found notify.Mail
	eventually(e.t, "mail to "+addr+" about "+subject, func() bool {
		sent, _ := e.mail.snapshot()
		for _, m := range sent {
			if m.To == addr && strings.Contains(m.Subject, subject) {
				found = m
				return true
			}
		}
		return false
	})
	return found
}

func TestGrantDecisionsAreMailedToNotificationAddresses(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")

	m := e.mailTo("shop-ops@example.corp", "approved")
	link := e.url + "/#/grant/" + g.ID
	if !strings.HasPrefix(m.Subject, "[still-certs] ") || !strings.Contains(m.Subject, "www.shop.corp") {
		t.Errorf("subject %q, want the [still-certs] prefix and the Grant's names", m.Subject)
	}
	for _, part := range []string{m.Text, m.HTML} {
		if !strings.Contains(part, link) || !strings.Contains(part, "www.shop.corp") || !strings.Contains(part, "ivy") {
			t.Errorf("approval mail part lacks link, names or approver:\n%s", part)
		}
	}

	r := e.requestGrant("shop", "web", "api.shop.corp")
	e.call(e.approver(), "POST", "/api/v1/grants/"+r.ID+"/reject", map[string]string{"comment": "use the shared gateway"}, http.StatusOK, nil)
	m = e.mailTo("shop-ops@example.corp", "rejected")
	if !strings.Contains(m.Text, "use the shared gateway") || !strings.Contains(m.Text, e.url+"/#/grant/"+r.ID) {
		t.Errorf("rejection mail lacks the reason or link:\n%s", m.Text)
	}
}

func TestFailedMailIsRetriedThenGivenUpAfter24Hours(t *testing.T) {
	e := newEnv(t)
	e.mail.setFail(func(notify.Mail) bool { return true })
	e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	eventually(t, "a first failed attempt", func() bool { _, n := e.mail.snapshot(); return n >= 1 })

	e.mail.setFail(nil)
	e.clock.Advance(10 * time.Minute)
	e.mailTo("shop-ops@example.corp", "approved")

	e.mail.setFail(func(notify.Mail) bool { return true })
	pending := e.requestGrant("shop", "web", "b.shop.corp")
	e.call(e.approver(), "POST", "/api/v1/grants/"+pending.ID+"/reject", map[string]string{"comment": "no"}, http.StatusOK, nil)
	for i := 0; i < 30; i++ {
		e.clock.Advance(time.Hour)
		time.Sleep(20 * time.Millisecond)
	}
	var events []struct {
		Action  string         `json:"action"`
		Details map[string]any `json:"details"`
	}
	eventually(t, "a notification.failed audit event", func() bool {
		e.list(e.auditor(), "/api/v1/audit", &events)
		for _, ev := range events {
			if ev.Action == "notification.failed" {
				return true
			}
		}
		return false
	})
	for _, ev := range events {
		if ev.Action != "notification.failed" {
			continue
		}
		if ev.Details["recipient"] != "shop-ops@example.corp" || ev.Details["channel"] != "email" || ev.Details["error"] == nil {
			t.Errorf("failed delivery audit %v, want recipient, channel and error", ev.Details)
		}
		for _, k := range []string{"subject", "text", "html", "body"} {
			if _, ok := ev.Details[k]; ok {
				t.Errorf("failed delivery audit %v carries content %q, want metadata only", ev.Details, k)
			}
		}
	}
	if sent, _ := e.mail.snapshot(); len(sent) != 1 {
		t.Errorf("sent %d mails, want only the retried approval", len(sent))
	}
}

type notificationAddress struct {
	Address    string   `json:"address"`
	Categories []string `json:"categories"`
}

// noMailTo checks, after the worker had time to deliver, that addr got no mail about subject.
func (e *env) noMailTo(addr, subject string) {
	e.t.Helper()
	time.Sleep(50 * time.Millisecond)
	sent, _ := e.mail.snapshot()
	for _, m := range sent {
		if m.To == addr && strings.Contains(m.Subject, subject) {
			e.t.Errorf("unexpected mail to %s: %q", addr, m.Subject)
		}
	}
}

func TestNotificationAddressesReceiveOnlyTheirCategories(t *testing.T) {
	e := newEnv(t)
	e.webProfile()
	e.zone("shop.corp", "shop")
	req := grantReq("shop", "web", "www.shop.corp")
	req["notificationAddresses"] = []any{
		map[string]any{"address": "shop-ops@example.corp", "categories": []string{"failures", "decisions", "warnings"}},
		map[string]any{"address": "Sec@Example.corp", "categories": []string{}},
	}
	var g struct {
		ID        string                `json:"id"`
		Addresses []notificationAddress `json:"notificationAddresses"`
	}
	e.call(e.member("shop"), "POST", "/api/v1/grants", req, http.StatusCreated, &g)
	want := []notificationAddress{
		{"shop-ops@example.corp", []string{"decisions", "security", "warnings", "failures"}},
		{"sec@example.corp", []string{"security"}},
	}
	if !reflect.DeepEqual(g.Addresses, want) {
		t.Errorf("addresses %+v, want %+v (Security cannot be unsubscribed)", g.Addresses, want)
	}

	e.approve(g.ID)
	e.mailTo("shop-ops@example.corp", "Grant approved")
	e.noMailTo("sec@example.corp", "Grant approved")

	e.call(e.approver(), "POST", "/api/v1/grants/"+g.ID+"/revoke", nil, http.StatusOK, nil)
	for _, a := range []string{"shop-ops@example.corp", "sec@example.corp"} {
		m := e.mailTo(a, "Grant revoked: www.shop.corp")
		if !strings.Contains(m.Text, "ivy") || !strings.Contains(m.Text, "security") {
			t.Errorf("revocation mail to %s:\n%s", a, m.Text)
		}
	}
}

func TestTeamMembersChangeAddressCategoriesWithoutApproval(t *testing.T) {
	e := newEnv(t)
	e.webProfile()
	e.zone("shop.corp", "shop")
	e.team("blog")
	req := grantReq("shop", "web", "www.shop.corp")
	req["notificationAddresses"] = []string{"ops@shop.corp", "lead@shop.corp"}
	var g grant
	e.call(e.member("shop"), "POST", "/api/v1/grants", req, http.StatusCreated, &g)
	path := "/api/v1/grants/" + g.ID + "/notification-addresses"
	body := func(addrs ...notificationAddress) map[string]any {
		return map[string]any{"notificationAddresses": addrs}
	}
	change := body(
		notificationAddress{"ops@shop.corp", []string{"decisions", "failures"}},
		notificationAddress{"Lead@Shop.corp", []string{"warnings"}},
	)

	e.call(e.member("blog"), "PATCH", path, change, http.StatusNotFound, nil)
	e.call(e.member("shop"), "PATCH", path, body(notificationAddress{"ops@shop.corp", nil}, notificationAddress{"new@shop.corp", nil}), http.StatusUnprocessableEntity, nil)
	e.call(e.member("shop"), "PATCH", path, body(notificationAddress{"ops@shop.corp", nil}), http.StatusUnprocessableEntity, nil)
	e.call(e.member("shop"), "PATCH", path, body(
		notificationAddress{"ops@shop.corp", []string{"decisions"}},
		notificationAddress{"lead@shop.corp", []string{"warnings"}},
	), http.StatusUnprocessableEntity, nil)

	var got struct {
		Addresses []notificationAddress `json:"notificationAddresses"`
	}
	e.call(e.member("shop"), "PATCH", path, change, http.StatusOK, &got)
	want := []notificationAddress{
		{"ops@shop.corp", []string{"decisions", "security", "failures"}},
		{"lead@shop.corp", []string{"security", "warnings"}},
	}
	if !reflect.DeepEqual(got.Addresses, want) {
		t.Errorf("addresses %+v, want %+v", got.Addresses, want)
	}

	if ev := e.audited("grant.notification_categories_changed", "grant:"+g.ID); len(ev) != 1 || ev[0].Actor != "user:alice-shop" {
		t.Errorf("audit %+v, want one change by alice-shop", ev)
	}

	e.approve(g.ID)
	e.mailTo("ops@shop.corp", "Grant approved")
	e.noMailTo("lead@shop.corp", "Grant approved")
}

type auditEvent struct {
	Actor   string         `json:"actor"`
	Action  string         `json:"action"`
	Subject string         `json:"subject"`
	Details map[string]any `json:"details"`
}

// audited returns the audit events with action about subject.
func (e *env) audited(action, subject string) []auditEvent {
	e.t.Helper()
	var all, out []auditEvent
	e.list(e.auditor(), "/api/v1/audit", &all)
	for _, ev := range all {
		if ev.Action == action && ev.Subject == subject {
			out = append(out, ev)
		}
	}
	return out
}

func TestSecurityEventsAreMailedToEveryNotificationAddress(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	ops := "shop-ops@example.corp"

	tok := e.eab("shop", g.ID)
	m := e.mailTo(ops, "EAB Token created: www.shop.corp")
	if !strings.Contains(m.Text, "alice-shop") || !strings.Contains(m.Text, tok.KeyID) || strings.Contains(m.Text, tok.HMACKey) || strings.Contains(m.HTML, tok.HMACKey) {
		t.Errorf("EAB mail must name creator and key ID but never the HMAC key:\n%s", m.Text)
	}

	c := e.acmeClient()
	acct, err := c.Register(t.Context(), eabAccount(t, tok), nil)
	if err != nil {
		t.Fatal(err)
	}
	machineID := acct.URI[strings.LastIndex(acct.URI, "/")+1:]
	m = e.mailTo(ops, "Machine enrolled: www.shop.corp")
	if !strings.Contains(m.Text, tok.KeyID) || !strings.Contains(m.Text, "/#/machine/"+machineID) {
		t.Errorf("enrollment mail must name the EAB Token and link the Machine:\n%s", m.Text)
	}

	chain, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatal(err)
	}
	serial := e.verify(chain, e.rootPool()).SerialNumber.Text(16)
	e.call(e.member("shop"), "POST", "/api/v1/certificates/"+serial+"/revoke", map[string]string{"reason": "keyCompromise"}, http.StatusOK, nil)
	m = e.mailTo(ops, "Certificate revoked: www.shop.corp")
	if !strings.Contains(m.Text, "alice-shop") || !strings.Contains(m.Text, "keyCompromise") || !strings.Contains(m.Text, "/#/cert/"+serial) {
		t.Errorf("revocation mail:\n%s", m.Text)
	}

	e.call(e.member("shop"), "POST", "/api/v1/machines/"+machineID+"/deactivate", map[string]any{"comment": "host decommissioned"}, http.StatusOK, nil)
	m = e.mailTo(ops, "Machine deactivated: www.shop.corp")
	if !strings.Contains(m.Text, "host decommissioned") || !strings.Contains(m.Text, "alice-shop") {
		t.Errorf("deactivation mail:\n%s", m.Text)
	}
}

func (e *env) mailsTo(addr, subject string) int {
	sent, _ := e.mail.snapshot()
	n := 0
	for _, m := range sent {
		if m.To == addr && strings.Contains(m.Subject, subject) {
			n++
		}
	}
	return n
}

func TestRejectedIssuanceIsAuditedAndMailedOncePerMachinePerDay(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	ops := "shop-ops@example.corp"
	c := e.enroll("shop", g.ID)
	acct, err := c.GetReg(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	machineID := acct.URI[strings.LastIndex(acct.URI, "/")+1:]
	reject := func() {
		t.Helper()
		if _, err := obtain(t.Context(), c, ecKey(), t, "evil.shop.corp"); err == nil {
			t.Fatal("evil.shop.corp must be rejected")
		}
	}

	reject()
	m := e.mailTo(ops, "Certificate request rejected: www.shop.corp")
	if !strings.Contains(m.Text, "evil.shop.corp is not covered") || !strings.Contains(m.Text, "/#/machine/"+machineID) {
		t.Errorf("failure mail must give the reason and link the Machine:\n%s", m.Text)
	}
	reject()
	if ev := e.audited("issuance.rejected", "grant:"+g.ID); len(ev) != 2 || ev[0].Actor != "acme-account:"+machineID {
		t.Errorf("audit %+v, want every rejection by the Machine", ev)
	}
	e.noMailTo("nobody", "")
	if n := e.mailsTo(ops, "Certificate request rejected"); n != 1 {
		t.Errorf("%d failure mails within 24h, want 1", n)
	}

	e.clock.Advance(25 * time.Hour)
	reject()
	eventually(t, "second failure mail after 24h", func() bool { return e.mailsTo(ops, "Certificate request rejected") == 2 })
}

func TestTwoNodesSendEachMailOnce(t *testing.T) {
	e := newEnv(t)
	e.mail.delay = 20 * time.Millisecond
	e.secondNode()
	names := []string{"a.shop.corp", "b.shop.corp", "c.shop.corp", "d.shop.corp", "e.shop.corp"}
	e.approvedGrant("shop", "shop.corp", names[0])
	for _, n := range names[1:] {
		e.approve(e.requestGrant("shop", "web", n).ID)
	}
	for _, n := range names {
		e.mailTo("shop-ops@example.corp", n)
	}
	time.Sleep(200 * time.Millisecond)
	sent, _ := e.mail.snapshot()
	seen := map[string]int{}
	for _, m := range sent {
		seen[m.To+" "+m.Subject]++
	}
	for k, n := range seen {
		if n > 1 {
			t.Errorf("%q sent %d times", k, n)
		}
	}
}
