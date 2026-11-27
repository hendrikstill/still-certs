package app_test

import (
	"errors"
	"net/http"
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
}

func (f *fakeMailer) Send(m notify.Mail) error {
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
