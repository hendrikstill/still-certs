package app_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hendrikstill/still-certs/internal/notify"
)

type deliveryView struct {
	ID        string `json:"id"`
	Channel   string `json:"channel"`
	Recipient string `json:"recipient"`
	Category  string `json:"category"`
	Subject   string `json:"subject"`
	GrantID   string `json:"grantId"`
	Status    string `json:"status"`
	Attempts  int    `json:"attempts"`
	LastError string `json:"lastError"`
}

func TestAdminsListDeliveriesAndResendFailedOnes(t *testing.T) {
	e := newEnv(t)
	e.mail.setFail(func(m notify.Mail) bool { return m.To == "shop-ops@example.corp" })
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	e.call(e.member("shop"), "GET", "/api/v1/notifications/deliveries", nil, http.StatusForbidden, nil)
	for i := 0; i < 25; i++ {
		e.clock.Advance(time.Hour)
		time.Sleep(20 * time.Millisecond)
	}

	var failed []deliveryView
	eventually(t, "a failed delivery", func() bool {
		e.list(e.admin(), "/api/v1/notifications/deliveries?status=failed", &failed)
		return len(failed) == 1
	})
	d := failed[0]
	if d.Channel != "email" || d.Recipient != "shop-ops@example.corp" || !strings.Contains(d.Subject, "Grant approved") ||
		d.GrantID != g.ID || d.Attempts < 2 || !strings.Contains(d.LastError, "451") {
		t.Errorf("failed delivery: %+v", d)
	}
	var all []deliveryView
	e.list(e.auditor(), "/api/v1/notifications/deliveries", &all)
	if len(all) < 2 {
		t.Errorf("auditors should see all deliveries, got %d", len(all))
	}

	resend := "/api/v1/notifications/deliveries/" + d.ID + "/resend"
	e.call(e.auditor(), "POST", resend, nil, http.StatusForbidden, nil)
	e.mail.setFail(nil)
	e.call(e.admin(), "POST", resend, nil, http.StatusOK, nil)
	e.call(e.admin(), "POST", resend, nil, http.StatusConflict, nil)
	e.mailTo("shop-ops@example.corp", "Grant approved")
	eventually(t, "the delivery to be sent", func() bool {
		var sent []deliveryView
		e.list(e.admin(), "/api/v1/notifications/deliveries?status=sent", &sent)
		for _, s := range sent {
			if s.ID == d.ID {
				return true
			}
		}
		return false
	})
	if len(e.audited("notification.resent", "grant:"+g.ID)) != 1 {
		t.Error("resend not audited")
	}
}

func TestAdminsCanSendATestMail(t *testing.T) {
	e := newEnv(t)
	e.call(e.approver(), "POST", "/api/v1/notifications/test-mail", map[string]string{}, http.StatusForbidden, nil)

	var res struct {
		To string `json:"to"`
	}
	e.call(e.admin(), "POST", "/api/v1/notifications/test-mail", map[string]string{}, http.StatusOK, &res)
	if res.To != "adam@example.corp" {
		t.Errorf("test mail defaults to the admin's address, got %q", res.To)
	}
	e.mailTo("adam@example.corp", "Test mail")
	if len(e.audited("notification.test_sent", "user:adam")) != 1 {
		t.Error("test mail not audited")
	}

	e.mail.setFail(func(notify.Mail) bool { return true })
	var body struct {
		Error string `json:"error"`
	}
	e.call(e.admin(), "POST", "/api/v1/notifications/test-mail", map[string]string{"to": "ops@example.corp"}, http.StatusBadGateway, &body)
	if !strings.Contains(body.Error, "451") {
		t.Errorf("SMTP error should be shown, got %q", body.Error)
	}
	e.call(e.admin(), "POST", "/api/v1/notifications/test-mail", map[string]string{"to": "not an address"}, http.StatusUnprocessableEntity, nil)
}
