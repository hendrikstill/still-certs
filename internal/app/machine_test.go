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
	e.call(e.member("shop"), "GET", "/api/v1/grants/"+g.ID+"/accounts", nil, http.StatusOK, &ms)
	if len(ms) != 1 || ms[0].ID != i2.AccountID {
		t.Fatalf("machines %+v", ms)
	}
	var m machine
	e.call(e.member("shop"), "GET", "/api/v1/accounts/"+i2.AccountID, nil, http.StatusOK, &m)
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
	e.call(e.member("other"), "GET", "/api/v1/accounts/"+m.ID, nil, http.StatusNotFound, nil)
	e.call(e.member("other"), "GET", "/api/v1/grants/"+g.ID+"/accounts", nil, http.StatusNotFound, nil)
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
