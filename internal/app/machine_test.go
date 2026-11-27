package app_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

type issuance struct {
	AccountID      string    `json:"accountId"`
	OrderID        string    `json:"orderId"`
	OrderCreatedAt time.Time `json:"orderCreatedAt"`
	IssuedAt       time.Time `json:"issuedAt"`
	RenewalOf      string    `json:"renewalOf"`
	ReplacedBy     string    `json:"replacedBy"`
	SourceIP       string    `json:"sourceIp"`
	UserAgent      string    `json:"userAgent"`
	AuthorizedBy   string    `json:"authorizedBy"`
}

type machine struct {
	ID           string    `json:"id"`
	GrantID      string    `json:"grantId"`
	Team         string    `json:"team"`
	Status       string    `json:"status"`
	EnrolledAt   time.Time `json:"enrolledAt"`
	EnrolledBy   string    `json:"enrolledBy"`
	EABKeyID     string    `json:"eabKeyId"`
	EABCreatedAt time.Time `json:"eabCreatedAt"`
	Thumbprint   string    `json:"thumbprint"`
	Contact      []string  `json:"contact"`
	LastSeenAt   time.Time `json:"lastSeenAt"`
	LastIP       string    `json:"lastIp"`
	UserAgent    string    `json:"userAgent"`
	Certificates []struct {
		Serial string `json:"serial"`
	} `json:"certificates"`
}

func TestIssuanceAndMachinesAreTraceable(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	tok := e.eab("shop", g.ID)
	tokenAt := e.clock.Now()

	e.clock.Advance(time.Hour)
	c := e.acmeClient()
	c.UserAgent = "lego/4.17"
	acct := eabAccount(t, tok)
	acct.Contact = []string{"mailto:ops@shop.corp"}
	if _, err := c.Register(t.Context(), acct, nil); err != nil {
		t.Fatal(err)
	}
	enrolledAt := e.clock.Now()
	first, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(25 * 24 * time.Hour)
	renewedAt := e.clock.Now()
	second, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatal(err)
	}
	s1, s2 := e.verify(first, e.rootPool()).SerialNumber.Text(16), e.verify(second, e.rootPool()).SerialNumber.Text(16)

	detail := func(serial string) issuance {
		var d struct {
			Issuance issuance `json:"issuance"`
		}
		e.call(e.member("shop"), "GET", "/api/v1/certificates/"+serial, nil, http.StatusOK, &d)
		return d.Issuance
	}
	i1, i2 := detail(s1), detail(s2)
	if i1.RenewalOf != "" || i1.ReplacedBy != s2 || i2.RenewalOf != s1 || i2.ReplacedBy != "" {
		t.Errorf("renewal links: first %+v, second %+v", i1, i2)
	}
	if i2.OrderID == "" || i2.OrderID == i1.OrderID || !i2.IssuedAt.Equal(renewedAt) || !i2.OrderCreatedAt.Equal(renewedAt) {
		t.Errorf("order/time %+v, want issued at %v", i2, renewedAt)
	}
	if i2.SourceIP != "127.0.0.1" || !strings.Contains(i2.UserAgent, "lego/4.17") || i2.AuthorizedBy != "ivy" || i2.AccountID == "" {
		t.Errorf("client %+v", i2)
	}

	var ms []machine
	e.list(e.member("shop"), "/api/v1/machines?grant="+g.ID, &ms)
	if len(ms) != 1 || ms[0].ID != i2.AccountID {
		t.Fatalf("machines %+v", ms)
	}
	var m machine
	e.call(e.member("shop"), "GET", "/api/v1/machines/"+i2.AccountID, nil, http.StatusOK, &m)
	thumb, _ := acme.JWKThumbprint(c.Key.Public())
	switch {
	case m.GrantID != g.ID || m.Team != "shop" || m.Status != "valid":
		t.Errorf("binding %+v", m)
	case m.EnrolledBy != "alice-shop" || m.EABKeyID != tok.KeyID || !m.EABCreatedAt.Equal(tokenAt) || !m.EnrolledAt.Equal(enrolledAt):
		t.Errorf("enrollment %+v", m)
	case m.Thumbprint != thumb || !slices.Equal(m.Contact, []string{"mailto:ops@shop.corp"}):
		t.Errorf("key/contact %+v, want thumbprint %s", m, thumb)
	case !m.LastSeenAt.Equal(renewedAt) || m.LastIP != "127.0.0.1" || !strings.Contains(m.UserAgent, "lego/4.17"):
		t.Errorf("last contact %+v", m)
	case len(m.Certificates) != 2 || m.Certificates[0].Serial != s2 || m.Certificates[1].Serial != s1:
		t.Errorf("certificate history %+v, want newest first [%s %s]", m.Certificates, s2, s1)
	}
	e.call(e.member("other"), "GET", "/api/v1/machines/"+m.ID, nil, http.StatusNotFound, nil)
	if e.list(e.member("other"), "/api/v1/machines?grant="+g.ID, &ms); len(ms) != 0 {
		t.Errorf("other team sees machines %+v", ms)
	}
}

func TestACertificateForOtherNamesIsNotARenewal(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp", "api.shop.corp")
	c := e.enroll("shop", g.ID)
	serial := func(names ...string) string {
		chain, err := obtain(t.Context(), c, ecKey(), t, names...)
		if err != nil {
			t.Fatal(err)
		}
		return e.verify(chain, e.rootPool()).SerialNumber.Text(16)
	}
	www := serial("www.shop.corp")
	e.clock.Advance(time.Hour)
	api := serial("api.shop.corp")
	e.clock.Advance(time.Hour)
	renewed := serial("www.shop.corp")

	detail := func(serial string) issuance {
		var d struct {
			Issuance issuance `json:"issuance"`
		}
		e.call(e.member("shop"), "GET", "/api/v1/certificates/"+serial, nil, http.StatusOK, &d)
		return d.Issuance
	}
	if got := detail(api); got.RenewalOf != "" || got.ReplacedBy != "" {
		t.Errorf("api certificate linked as renewal: %+v", got)
	}
	if got := detail(renewed); got.RenewalOf != www {
		t.Errorf("renewed www certificate renewalOf %q, want %s", got.RenewalOf, www)
	}
}

func TestTeamMembersLabelMachinesAndSeeTheirAccountKey(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	e.enroll("shop", g.ID)
	var ms []struct {
		ID    string         `json:"id"`
		Label string         `json:"label"`
		JWK   map[string]any `json:"jwk"`
	}
	e.list(e.member("shop"), "/api/v1/machines?grant="+g.ID, &ms)
	if len(ms) != 1 || ms[0].JWK["kty"] != "EC" || ms[0].JWK["x"] == nil {
		t.Fatalf("machine key not shown: %+v", ms)
	}
	path := "/api/v1/machines/" + ms[0].ID

	e.call(e.member("other"), "PATCH", path, map[string]string{"label": "x"}, http.StatusNotFound, nil)
	e.call(e.approver(), "PATCH", path, map[string]string{"label": "x"}, http.StatusForbidden, nil)
	e.call(e.member("shop"), "PATCH", path, map[string]string{"label": strings.Repeat("x", 201)}, http.StatusUnprocessableEntity, nil)
	var m struct {
		Label string `json:"label"`
	}
	e.call(e.member("shop"), "PATCH", path, map[string]string{"label": "  web-01 (rack 4) "}, http.StatusOK, &m)
	e.call(e.member("shop"), "GET", path, nil, http.StatusOK, &m)
	if m.Label != "web-01 (rack 4)" {
		t.Errorf("label = %q", m.Label)
	}
	var events []struct {
		Action  string `json:"action"`
		Subject string `json:"subject"`
	}
	e.list(e.auditor(), "/api/v1/audit?limit=1", &events)
	if events[0].Action != "acme_account.labelled" || events[0].Subject != "grant:"+g.ID {
		t.Errorf("label not audited: %+v", events)
	}
}

func TestDeactivatingAMachineStopsItAndCanRevokeItsCertificates(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	keep, gone := e.enroll("shop", g.ID), e.enroll("shop", g.ID)
	if _, err := obtain(t.Context(), keep, ecKey(), t, "www.shop.corp"); err != nil {
		t.Fatal(err)
	}
	chain, err := obtain(t.Context(), gone, ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatal(err)
	}
	serial := e.verify(chain, e.rootPool()).SerialNumber.Text(16)
	var certs []struct {
		Serial    string `json:"serial"`
		AccountID string `json:"accountId"`
	}
	e.list(e.member("shop"), "/api/v1/certificates?grant="+g.ID, &certs)
	var goneID string
	for _, c := range certs {
		if c.Serial == serial {
			goneID = c.AccountID
		}
	}
	path := "/api/v1/machines/" + goneID + "/deactivate"
	body := map[string]any{"revokeCertificates": true, "comment": "host decommissioned"}

	e.call(e.member("other"), "POST", path, body, http.StatusNotFound, nil)
	e.call(e.member("shop"), "POST", path, body, http.StatusOK, nil)
	e.call(e.approver(), "POST", path, body, http.StatusConflict, nil)

	var m machine
	e.call(e.member("shop"), "GET", "/api/v1/machines/"+goneID, nil, http.StatusOK, &m)
	if m.Status != "deactivated" {
		t.Errorf("status = %q", m.Status)
	}
	if _, err := obtain(t.Context(), gone, ecKey(), t, "www.shop.corp"); err == nil {
		t.Error("deactivated machine still obtains certificates")
	}
	if _, err := obtain(t.Context(), keep, ecKey(), t, "www.shop.corp"); err != nil {
		t.Errorf("other machine of the grant stopped: %v", err)
	}
	var revoked []struct {
		Serial    string `json:"serial"`
		RevokedAt string `json:"revokedAt"`
		Reason    string `json:"reason"`
	}
	e.list(e.member("shop"), "/api/v1/certificates?machine="+goneID, &revoked)
	if len(revoked) != 1 || revoked[0].RevokedAt == "" || revoked[0].Reason != "cessationOfOperation" {
		t.Errorf("machine certificates not revoked: %+v", revoked)
	}
	var events []struct {
		Action  string         `json:"action"`
		Details map[string]any `json:"details"`
	}
	e.list(e.auditor(), "/api/v1/audit", &events)
	if !slices.ContainsFunc(events, func(ev struct {
		Action  string         `json:"action"`
		Details map[string]any `json:"details"`
	}) bool {
		return ev.Action == "acme_account.deactivated" && ev.Details["accountId"] == goneID && ev.Details["comment"] == "host decommissioned"
	}) {
		t.Errorf("deactivation not audited: %+v", events)
	}
}
