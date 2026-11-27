package app_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/hendrikstill/still-certs/internal/app"
)

func withJira(required bool) envOption {
	return func(c *app.Config) {
		c.Tickets = app.TicketConfig{
			System:      "Jira",
			URLTemplate: "https://jira.example.corp/browse/{key}",
			KeyPattern:  `^[A-Z][A-Z0-9]+-[0-9]+$`,
			Required:    required,
		}
	}
}

func (e *env) shopProfile() {
	e.call(e.approver(), "POST", "/api/v1/profiles", map[string]any{
		"name":            "shop-web",
		"description":     "Public shop endpoints",
		"keyAlgorithms":   []keyRule{{"ECDSA", 256}},
		"allowedSuffixes": []string{"shop.corp"},
		"organizations":   []string{"Example Corp", "Example Shop GmbH"},
	}, http.StatusCreated, nil)
}

func TestGrantSubjectAndMetadataAreRecordedAndIssued(t *testing.T) {
	e := newEnv(t, withJira(false))
	e.shopProfile()
	e.zone("shop.corp", "shop")

	var g struct {
		grant
		CommonName    string                `json:"commonName"`
		Organization  string                `json:"organization"`
		Justification string                `json:"justification"`
		Addresses     []notificationAddress `json:"notificationAddresses"`
		Tickets       []struct {
			Key string `json:"key"`
			URL string `json:"url"`
		} `json:"tickets"`
	}
	e.call(e.member("shop"), "POST", "/api/v1/grants", map[string]any{
		"team": "shop", "profile": "shop-web",
		"names":                 []string{"www.shop.corp", "api.shop.corp"},
		"commonName":            "api.shop.corp",
		"organization":          "Example Shop GmbH",
		"notificationAddresses": []string{"ops@shop.corp", "Lead@Shop.corp"},
		"tickets":               []string{"shop-123"},
		"justification":         "Checkout API goes public",
	}, http.StatusCreated, &g)
	if g.Justification != "Checkout API goes public" {
		t.Errorf("justification %q", g.Justification)
	}
	if g.CommonName != "api.shop.corp" || g.Organization != "Example Shop GmbH" {
		t.Errorf("subject CN=%q O=%q", g.CommonName, g.Organization)
	}
	if len(g.Addresses) != 2 || g.Addresses[0].Address != "ops@shop.corp" || g.Addresses[1].Address != "lead@shop.corp" {
		t.Errorf("notification addresses %v", g.Addresses)
	}
	if len(g.Tickets) != 1 || g.Tickets[0].Key != "SHOP-123" || g.Tickets[0].URL != "https://jira.example.corp/browse/SHOP-123" {
		t.Errorf("tickets %+v", g.Tickets)
	}

	e.approve(g.ID)
	c := e.enroll("shop", g.ID)
	chain, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp", "api.shop.corp")
	if err != nil {
		t.Fatal(err)
	}
	leaf := e.verify(chain, e.rootPool())
	if leaf.Subject.CommonName != "api.shop.corp" || !slices.Equal(leaf.Subject.Organization, []string{"Example Shop GmbH"}) {
		t.Errorf("leaf subject %v", leaf.Subject)
	}
	if leaf.Issuer.String() != e.issuingCA().Subject.String() {
		t.Errorf("issuer %v", leaf.Issuer)
	}
	// An order without the Grant's CN falls back to the first ordered name.
	chain, err = obtain(t.Context(), c, ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatal(err)
	}
	if leaf := e.verify(chain, e.rootPool()); leaf.Subject.CommonName != "www.shop.corp" {
		t.Errorf("fallback CN %q", leaf.Subject.CommonName)
	}
}

func TestGrantRequestsViolatingSubjectContactOrTicketRulesAreRejected(t *testing.T) {
	e := newEnv(t, withJira(true))
	e.shopProfile()
	e.zone("shop.corp", "shop")
	e.zone("blog.corp", "shop")

	valid := func() map[string]any {
		return map[string]any{
			"team": "shop", "profile": "shop-web", "names": []string{"www.shop.corp"},
			"organization": "Example Corp", "notificationAddresses": []string{"ops@shop.corp"}, "tickets": []string{"SHOP-1"},
		}
	}
	e.call(e.member("shop"), "POST", "/api/v1/grants", valid(), http.StatusCreated, nil)

	cases := map[string]func(m map[string]any){
		"CN not among names":       func(m map[string]any) { m["commonName"] = "api.shop.corp" },
		"organization not allowed": func(m map[string]any) { m["organization"] = "Evil Inc" },
		"no addresses":             func(m map[string]any) { delete(m, "notificationAddresses") },
		"invalid e-mail":           func(m map[string]any) { m["notificationAddresses"] = []string{"not-an-email"} },
		"unknown category": func(m map[string]any) {
			m["notificationAddresses"] = []map[string]any{{"address": "ops@shop.corp", "categories": []string{"gossip"}}}
		},
		"category reaching nobody": func(m map[string]any) {
			m["notificationAddresses"] = []map[string]any{{"address": "ops@shop.corp", "categories": []string{"decisions", "warnings"}}}
		},
		"malformed ticket key":  func(m map[string]any) { m["tickets"] = []string{"123"} },
		"ticket required":       func(m map[string]any) { delete(m, "tickets") },
		"name outside suffixes": func(m map[string]any) { m["names"] = []string{"www.blog.corp"} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			m := valid()
			mutate(m)
			e.call(e.member("shop"), "POST", "/api/v1/grants", m, http.StatusUnprocessableEntity, nil)
		})
	}
}

func TestProfilesExposeDescriptionSuffixesAndOrganizations(t *testing.T) {
	e := newEnv(t)
	e.shopProfile()
	var profs []struct {
		Description     string   `json:"description"`
		AllowedSuffixes []string `json:"allowedSuffixes"`
		Organizations   []string `json:"organizations"`
	}
	e.list(e.member("shop"), "/api/v1/profiles", &profs)
	if len(profs) != 1 || profs[0].Description != "Public shop endpoints" ||
		!slices.Equal(profs[0].AllowedSuffixes, []string{"shop.corp"}) || len(profs[0].Organizations) != 2 {
		t.Errorf("profiles %+v", profs)
	}
}

func TestUIConfigDescribesTheTicketSystem(t *testing.T) {
	e := newEnv(t, withJira(true))
	var cfg struct {
		Tickets struct {
			System      string `json:"system"`
			URLTemplate string `json:"urlTemplate"`
			KeyPattern  string `json:"keyPattern"`
			Required    bool   `json:"required"`
		} `json:"tickets"`
	}
	e.call("", "GET", "/ui/config.json", nil, http.StatusOK, &cfg)
	if cfg.Tickets.System != "Jira" || !cfg.Tickets.Required || cfg.Tickets.URLTemplate == "" {
		t.Errorf("ticket config %+v", cfg.Tickets)
	}
}
