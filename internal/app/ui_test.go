package app_test

import (
	"net/http"
	"strings"
	"testing"
)

func TestUIIsServedWithItsSignInConfig(t *testing.T) {
	e := newEnv(t)
	if page := string(e.get("/")); !strings.Contains(page, "still-certs") {
		t.Error("UI page not served at /")
	}
	var cfg struct {
		Issuer   string `json:"issuer"`
		ClientID string `json:"clientId"`
		Version  string `json:"version"`
	}
	e.call("", "GET", "/ui/config.json", nil, http.StatusOK, &cfg)
	if cfg.Issuer != e.oidc.srv.URL || cfg.ClientID != clientID || cfg.Version == "" {
		t.Errorf("ui config %+v", cfg)
	}
}

func TestUIMayOnlyConnectToItselfAndTheIdentityProvider(t *testing.T) {
	e := newEnv(t)
	res, err := http.Get(e.url + "/")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	csp := res.Header.Get("Content-Security-Policy")
	if want := "connect-src 'self' " + e.oidc.srv.URL + ";"; !strings.Contains(csp, want) {
		t.Errorf("CSP %q, want it to contain %q", csp, want)
	}
}

func TestUsersSeeWhoTheyAreAndTheGrantsTheyMayRead(t *testing.T) {
	e := newEnv(t)
	e.webProfile()
	e.zone("shop.corp", "shop")
	e.zone("blog.corp", "blog")
	shop := e.requestGrant("shop", "web", "www.shop.corp")
	blog := e.approve(e.requestGrant("blog", "web", "www.blog.corp").ID)

	var me struct {
		Subject  string   `json:"subject"`
		Teams    []string `json:"teams"`
		Approver bool     `json:"approver"`
	}
	e.call(e.member("shop"), "GET", "/api/v1/me", nil, http.StatusOK, &me)
	if me.Subject != "alice-shop" || len(me.Teams) != 1 || me.Teams[0] != "shop" || me.Approver {
		t.Errorf("me %+v", me)
	}

	ids := func(token, query string) []string {
		var gs []grant
		e.list(token, "/api/v1/grants"+query, &gs)
		var out []string
		for _, g := range gs {
			out = append(out, g.ID)
		}
		return out
	}
	if got := ids(e.member("shop"), ""); len(got) != 1 || got[0] != shop.ID {
		t.Errorf("shop member sees %v, want only %s", got, shop.ID)
	}
	if got := ids(e.approver(), "?status=pending"); len(got) != 1 || got[0] != shop.ID {
		t.Errorf("approver pending queue %v, want %s", got, shop.ID)
	}
	if got := ids(e.approver(), ""); len(got) != 2 {
		t.Errorf("approver sees %v, want both grants (%s)", got, blog.ID)
	}

	var profiles []profileReq
	e.list(e.member("shop"), "/api/v1/profiles", &profiles)
	if len(profiles) != 1 || profiles[0].Name != "web" {
		t.Errorf("profiles %+v", profiles)
	}
}
