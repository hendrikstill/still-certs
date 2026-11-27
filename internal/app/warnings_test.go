package app_test

import (
	"strings"
	"testing"
	"time"
)

// advance moves the clock in hourly steps, so the hourly warnings scan runs as it would in production.
func (e *env) advance(d time.Duration) {
	e.t.Helper()
	for ; d > 0; d -= time.Hour {
		step := min(d, time.Hour)
		e.clock.Advance(step)
		time.Sleep(10 * time.Millisecond)
	}
}

func TestGrantExpiryIsWarnedOnce30And7DaysBefore(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	e.clock.Advance(334 * day)
	e.advance(2 * day) // crosses 30 days before expiry

	m := e.mailTo("shop-ops@example.corp", "Grant expires in 30 days")
	if !strings.Contains(m.Text, "www.shop.corp") || !strings.Contains(m.Text, "/#/grant/"+g.ID) {
		t.Errorf("warning lacks names or link:\n%s", m.Text)
	}
	if ev := e.audited("grant.warnings_raised", "grant:"+g.ID); len(ev) != 1 {
		t.Fatalf("want one grant.warnings_raised, got %d", len(ev))
	}

	e.advance(2 * day)
	if n := e.mailsTo("shop-ops@example.corp", "expires in"); n != 1 {
		t.Errorf("30-day warning sent %d times", n)
	}

	e.clock.Advance(21 * day)
	e.advance(2 * day) // crosses 7 days before expiry
	e.mailTo("shop-ops@example.corp", "Grant expires in 7 days")
}

func TestCertificatesAreWarnedWhenRenewalIsOverdueAndBeforeExpiry(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	c := e.enroll("shop", g.ID)
	der, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatal(err)
	}
	serial := e.verify(der, e.rootPool()).SerialNumber.Text(16)

	// Certificates live 30 days, so renewal is overdue after 20.
	e.clock.Advance(19 * day)
	e.advance(2 * day)
	m := e.mailTo("shop-ops@example.corp", "Renewal overdue")
	if !strings.Contains(m.Text, serial) {
		t.Errorf("overdue warning lacks the serial %s:\n%s", serial, m.Text)
	}

	e.advance(3 * day) // crosses 7 days before expiry
	e.mailTo("shop-ops@example.corp", "Certificate expires in 7 days")

	// Once renewed, the old Certificate is no longer warned about.
	if _, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp"); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(4 * day)
	e.advance(2 * day)
	e.noMailTo("shop-ops@example.corp", "Certificate expires in 1 day")
}

func TestWarningsAreBundledPerGrantPerDay(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp", "api.shop.corp")
	c := e.enroll("shop", g.ID)
	for _, name := range []string{"www.shop.corp", "api.shop.corp"} {
		if _, err := obtain(t.Context(), c, ecKey(), t, name); err != nil {
			t.Fatal(err)
		}
	}
	e.clock.Advance(10 * time.Hour)
	if _, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp", "api.shop.corp"); err != nil {
		t.Fatal(err)
	}

	// The first two cross the overdue threshold in the same scan: one mail for both.
	e.clock.Advance(20*day - 10*time.Hour)
	e.advance(2 * time.Hour)
	m := e.mailTo("shop-ops@example.corp", "2 warnings")
	if strings.Count(m.Text, "Renewal overdue") != 2 {
		t.Errorf("bundle should list both Certificates:\n%s", m.Text)
	}

	// The third crosses 10 hours later; it waits until a day has passed since the bundle.
	e.advance(12 * time.Hour)
	if n := len(mailsOf(e, "shop-ops@example.corp")); n != 1 {
		t.Fatalf("want the second bundle held back, got %d mails", n)
	}
	e.advance(13 * time.Hour)
	e.mailTo("shop-ops@example.corp", "Renewal overdue")
	if n := len(mailsOf(e, "shop-ops@example.corp")); n != 2 {
		t.Errorf("want 2 mails after a day, got %d", n)
	}
}

func TestHeldBackWarningIsDroppedWhenRenewedMeanwhile(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp", "api.shop.corp")
	c := e.enroll("shop", g.ID)
	if _, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp"); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(10 * time.Hour)
	if _, err := obtain(t.Context(), c, ecKey(), t, "api.shop.corp"); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(20*day - 10*time.Hour)
	e.advance(2 * time.Hour)
	e.mailTo("shop-ops@example.corp", "Renewal overdue")

	e.advance(12 * time.Hour) // api's warning is raised and held back
	if _, err := obtain(t.Context(), c, ecKey(), t, "api.shop.corp"); err != nil {
		t.Fatal(err)
	}
	e.advance(14 * time.Hour)
	if n := len(mailsOf(e, "shop-ops@example.corp")); n != 1 {
		t.Errorf("want only the first warning, got %v", mailsOf(e, "shop-ops@example.corp"))
	}
}

// mailsOf returns the subjects of the warning mails sent to addr.
func mailsOf(e *env, addr string) []string {
	sent, _ := e.mail.snapshot()
	var out []string
	for _, m := range sent {
		if m.To == addr && (strings.Contains(m.Subject, "warnings") || strings.Contains(m.Subject, "overdue") || strings.Contains(m.Subject, "expires in")) {
			out = append(out, m.Subject)
		}
	}
	return out
}
