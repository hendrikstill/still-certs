package app_test

import (
	"net/http"
	"slices"
	"testing"
	"time"
)

func TestGrantNamesMustLieInTeamsMostSpecificZone(t *testing.T) {
	e := newEnv(t)
	e.webProfile()
	e.zone("corp", "platform")
	e.zone("shop.corp", "shop")

	req := func(team string, names ...string) map[string]any { return grantReq(team, "web", names...) }
	e.call(e.member("shop"), "POST", "/api/v1/grants", req("shop", "www.shop.corp"), http.StatusCreated, nil)
	// shop.corp is nested in corp, but belongs to shop: platform may not claim names in it.
	e.call(e.member("platform"), "POST", "/api/v1/grants", req("platform", "api.shop.corp"), http.StatusUnprocessableEntity, nil)
	e.call(e.member("platform"), "POST", "/api/v1/grants", req("platform", "git.corp"), http.StatusCreated, nil)
	e.call(e.member("shop"), "POST", "/api/v1/grants", req("shop", "git.corp"), http.StatusUnprocessableEntity, nil)
	// Members can only request for their own Team.
	e.call(e.member("shop"), "POST", "/api/v1/grants", req("platform", "git.corp"), http.StatusForbidden, nil)
}

func TestZoneCanOnlyBeAssignedOnceAndOnlyByITSecurity(t *testing.T) {
	e := newEnv(t)
	e.zone("shop.corp", "shop")
	e.team("other")
	e.call(e.approver(), "POST", "/api/v1/zones", map[string]string{"name": "shop.corp", "team": "other"}, http.StatusConflict, nil)
	e.call(e.member("shop"), "POST", "/api/v1/zones", map[string]string{"name": "x.corp", "team": "shop"}, http.StatusForbidden, nil)
}

func TestOnlyITSecurityApprovesGrantsAndNeverTheirOwn(t *testing.T) {
	e := newEnv(t)
	e.webProfile()
	e.zone("shop.corp", "shop")
	g := e.requestGrant("shop", "web", "www.shop.corp")
	if g.Status != "pending" {
		t.Fatalf("status %q, want pending", g.Status)
	}
	e.call(e.member("shop"), "POST", "/api/v1/grants/"+g.ID+"/approve", nil, http.StatusForbidden, nil)

	// An IT-Security member who is also in the team requests a Grant: they may not approve it themselves.
	both := e.oidc.token(t, "ivy", approverGroup, teamPrefix+"shop")
	var own grant
	e.call(both, "POST", "/api/v1/grants", grantReq("shop", "web", "api.shop.corp"), http.StatusCreated, &own)
	e.call(both, "POST", "/api/v1/grants/"+own.ID+"/approve", nil, http.StatusForbidden, nil)

	// Pending Grants cannot be used for enrollment.
	e.call(e.member("shop"), "POST", "/api/v1/grants/"+g.ID+"/eab-tokens", nil, http.StatusConflict, nil)
}

func TestWildcardsNeedAProfileThatAllowsThem(t *testing.T) {
	e := newEnv(t)
	e.webProfile()
	e.call(e.approver(), "POST", "/api/v1/profiles", profileReq{
		Name: "wild", KeyAlgorithms: []keyRule{{"ECDSA", 256}}, AllowWildcards: true,
	}, http.StatusCreated, nil)
	e.zone("shop.corp", "shop")
	e.call(e.member("shop"), "POST", "/api/v1/grants", grantReq("shop", "web", "*.shop.corp"), http.StatusUnprocessableEntity, nil)
	g := e.approve(e.requestGrant("shop", "wild", "*.shop.corp").ID)

	c := e.enroll("shop", g.ID)
	chain, err := obtain(t.Context(), c, ecKey(), t, "a.shop.corp")
	if err != nil {
		t.Fatalf("wildcard grant should cover a.shop.corp: %v", err)
	}
	e.verify(chain, e.rootPool())
	if _, err := obtain(t.Context(), c, ecKey(), t, "a.b.shop.corp"); err == nil {
		t.Error("wildcard covers only one label")
	}
}

func TestUnauthenticatedRequestsAreRejected(t *testing.T) {
	e := newEnv(t)
	e.call("", "GET", "/api/v1/zones", nil, http.StatusUnauthorized, nil)
	e.call("not-a-token", "GET", "/api/v1/zones", nil, http.StatusUnauthorized, nil)
}

func TestWildcardMayNotCoverAnotherTeamsZone(t *testing.T) {
	e := newEnv(t)
	e.call(e.approver(), "POST", "/api/v1/profiles", profileReq{
		Name: "wild", KeyAlgorithms: []keyRule{{"ECDSA", 256}}, AllowWildcards: true,
	}, http.StatusCreated, nil)
	e.zone("corp", "platform")
	e.zone("shop.corp", "shop")
	// *.corp would be valid for shop.corp, which belongs to shop.
	e.call(e.member("platform"), "POST", "/api/v1/grants", grantReq("platform", "wild", "*.corp"), http.StatusUnprocessableEntity, nil)
	e.call(e.member("shop"), "POST", "/api/v1/grants", grantReq("shop", "wild", "*.shop.corp"), http.StatusCreated, nil)
}

func TestGrantRecordsJustificationAndWhenItWasDecidedAndRevoked(t *testing.T) {
	e := newEnv(t)
	e.webProfile()
	e.zone("shop.corp", "shop")
	type timeline struct {
		Justification string     `json:"justification"`
		DecidedAt     *time.Time `json:"decidedAt"`
		RevokedAt     *time.Time `json:"revokedAt"`
	}
	req := grantReq("shop", "web", "www.shop.corp")
	req["justification"] = "checkout needs TLS"
	var g struct {
		grant
		timeline
	}
	e.call(e.member("shop"), "POST", "/api/v1/grants", req, http.StatusCreated, &g)
	if g.Justification != "checkout needs TLS" || g.DecidedAt != nil {
		t.Errorf("requested %+v", g.timeline)
	}
	e.clock.Advance(time.Hour)
	decided := e.clock.Now()
	e.call(e.approver(), "POST", "/api/v1/grants/"+g.ID+"/approve", nil, http.StatusOK, &g)
	e.clock.Advance(time.Hour)
	e.call(e.approver(), "POST", "/api/v1/grants/"+g.ID+"/revoke", nil, http.StatusOK, nil)
	e.call(e.member("shop"), "GET", "/api/v1/grants/"+g.ID, nil, http.StatusOK, &g)
	if g.DecidedAt == nil || !g.DecidedAt.Equal(decided) || g.RevokedAt == nil || !g.RevokedAt.Equal(e.clock.Now()) {
		t.Errorf("timeline %+v, want decided %v and revoked %v", g.timeline, decided, e.clock.Now())
	}

	var rejected struct {
		timeline
	}
	other := e.requestGrant("shop", "web", "api.shop.corp")
	e.call(e.approver(), "POST", "/api/v1/grants/"+other.ID+"/reject", map[string]string{"comment": "no"}, http.StatusOK, &rejected)
	if rejected.DecidedAt == nil || !rejected.DecidedAt.Equal(e.clock.Now()) {
		t.Errorf("rejected decidedAt %v", rejected.DecidedAt)
	}
}

func TestGrantActivityShowsWhatHappenedToIt(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	other := e.approve(e.requestGrant("shop", "web", "api.shop.corp").ID)
	c := e.enroll("shop", g.ID)
	e.enroll("shop", other.ID)
	chain, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatal(err)
	}
	serial := e.verify(chain, e.rootPool()).SerialNumber.Text(16)
	e.call(e.member("shop"), "POST", "/api/v1/certificates/"+serial+"/revoke", map[string]string{"reason": "superseded"}, http.StatusOK, nil)

	var events []struct {
		Action  string `json:"action"`
		Subject string `json:"subject"`
	}
	e.list(e.member("shop"), "/api/v1/grants/"+g.ID+"/activity", &events)
	var actions []string
	for _, ev := range events {
		actions = append(actions, ev.Action)
	}
	want := []string{"certificate.revoked", "certificate.issued", "acme_account.registered", "eab_token.created", "grant.approved", "grant.requested"}
	if !slices.Equal(actions, want) {
		t.Errorf("activity = %v, want %v", actions, want)
	}
	if next := e.list(e.member("shop"), "/api/v1/grants/"+g.ID+"/activity?limit=2", &events); len(events) != 2 || next == "" {
		t.Errorf("activity not paged: %d events, next %q", len(events), next)
	}
	e.call(e.member("other"), "GET", "/api/v1/grants/"+g.ID+"/activity", nil, http.StatusNotFound, nil)
}
