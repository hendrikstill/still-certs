package app_test

import (
	"net/http"
	"testing"
)

func TestGrantNamesMustLieInTeamsMostSpecificZone(t *testing.T) {
	e := newEnv(t)
	e.webProfile()
	e.zone("corp", "platform")
	e.zone("shop.corp", "shop")

	req := func(team string, names ...string) map[string]any {
		return map[string]any{"team": team, "names": names, "profile": "web"}
	}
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
	e.call(both, "POST", "/api/v1/grants", map[string]any{"team": "shop", "names": []string{"api.shop.corp"}, "profile": "web"}, http.StatusCreated, &own)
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
	e.call(e.member("shop"), "POST", "/api/v1/grants", map[string]any{"team": "shop", "names": []string{"*.shop.corp"}, "profile": "web"}, http.StatusUnprocessableEntity, nil)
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
	e.call(e.member("platform"), "POST", "/api/v1/grants", map[string]any{"team": "platform", "names": []string{"*.corp"}, "profile": "wild"}, http.StatusUnprocessableEntity, nil)
	e.call(e.member("shop"), "POST", "/api/v1/grants", map[string]any{"team": "shop", "names": []string{"*.shop.corp"}, "profile": "wild"}, http.StatusCreated, nil)
}
