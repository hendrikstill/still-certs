package app_test

import (
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type me struct {
	Subject    string   `json:"subject"`
	Teams      []string `json:"teams"`
	AdminTeams []string `json:"adminTeams"`
	Approver   bool     `json:"approver"`
}

func (e *env) me(token string) me {
	e.t.Helper()
	var m me
	e.call(token, "GET", "/api/v1/me", nil, http.StatusOK, &m)
	return m
}

func TestTeamMembershipComesFromTheRegisteredGroupValue(t *testing.T) {
	e := newEnv(t)
	// Entra ID puts group object IDs, not names, into the token.
	const shopGroup = "6f1c2a4e-0b7d-4c55-9a51-2f0d3c8e9b11"
	e.call(e.approver(), "POST", "/api/v1/teams", map[string]string{"id": "shop", "displayName": "Team Shop", "memberGroup": shopGroup}, http.StatusCreated, nil)
	e.call(e.approver(), "POST", "/api/v1/teams", map[string]string{"id": "shop", "displayName": "Again", "memberGroup": "other"}, http.StatusConflict, nil)
	e.call(e.approver(), "POST", "/api/v1/teams", map[string]string{"id": "copy", "displayName": "Copy", "memberGroup": shopGroup}, http.StatusConflict, nil)
	e.call(e.member("shop"), "POST", "/api/v1/teams", map[string]string{"id": "mine", "displayName": "Mine", "memberGroup": "x"}, http.StatusForbidden, nil)

	sam := e.oidc.token(t, "sam", shopGroup)
	if got := e.me(sam).Teams; !slices.Equal(got, []string{"shop"}) {
		t.Errorf("member of the registered group has teams %v, want [shop]", got)
	}
	// A group that merely looks like the Team's name grants nothing.
	if got := e.me(e.oidc.token(t, "mallory", "shop")).Teams; len(got) != 0 {
		t.Errorf("unregistered group gave teams %v", got)
	}

	e.call(e.approver(), "POST", "/api/v1/zones", map[string]string{"name": "blog.corp", "team": "blog"}, http.StatusUnprocessableEntity, nil)
	e.call(e.approver(), "POST", "/api/v1/zones", map[string]string{"name": "shop.corp", "team": "shop"}, http.StatusCreated, nil)
	e.webProfile()
	e.call(sam, "POST", "/api/v1/grants", grantReq("shop", "web", "www.shop.corp"), http.StatusCreated, nil)
}

func TestTeamGroupsCanBeRemappedWhenTheDirectoryChanges(t *testing.T) {
	e := newEnv(t)
	e.team("blog")
	e.call(e.approver(), "POST", "/api/v1/teams", map[string]string{"id": "shop", "displayName": "Shop", "memberGroup": "old-shop"}, http.StatusCreated, nil)
	update := map[string]string{"displayName": "Online Shop", "memberGroup": "new-shop", "adminGroup": "new-shop-admins"}

	e.call(e.member("shop"), "PUT", "/api/v1/teams/shop", update, http.StatusForbidden, nil)
	e.call(e.approver(), "PUT", "/api/v1/teams/missing", update, http.StatusNotFound, nil)
	e.call(e.approver(), "PUT", "/api/v1/teams/shop", map[string]string{"displayName": "x", "memberGroup": "still-certs-team-blog"}, http.StatusConflict, nil)
	var team struct {
		DisplayName string `json:"displayName"`
		MemberGroup string `json:"memberGroup"`
	}
	e.call(e.approver(), "PUT", "/api/v1/teams/shop", update, http.StatusOK, &team)
	if team.DisplayName != "Online Shop" || team.MemberGroup != "new-shop" {
		t.Errorf("team after update %+v", team)
	}
	if got := e.me(e.oidc.token(t, "sam", "old-shop")).Teams; len(got) != 0 {
		t.Errorf("old group still grants %v", got)
	}
	if got := e.me(e.oidc.token(t, "sue", "new-shop-admins")).AdminTeams; !slices.Equal(got, []string{"shop"}) {
		t.Errorf("new admin group gives admin teams %v", got)
	}
	var events []struct {
		Action string `json:"action"`
	}
	e.list(e.auditor(), "/api/v1/audit?limit=1", &events)
	if events[0].Action != "team.updated" {
		t.Errorf("update not audited: %+v", events)
	}
}

func TestTeamAdminIsAMemberAndMayRevokeTheTeamsGrants(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	e.team("blog")

	if m := e.me(e.teamAdmin("shop")); !slices.Equal(m.Teams, []string{"shop"}) || !slices.Equal(m.AdminTeams, []string{"shop"}) {
		t.Errorf("team admin me %+v, want member and admin of shop", m)
	}
	e.call(e.teamAdmin("shop"), "POST", "/api/v1/grants/"+g.ID+"/eab-tokens", nil, http.StatusCreated, nil)

	revoke := map[string]any{"revokeCertificates": false, "comment": "service retired"}
	e.call(e.member("shop"), "POST", "/api/v1/grants/"+g.ID+"/revoke", revoke, http.StatusForbidden, nil)
	e.call(e.teamAdmin("blog"), "POST", "/api/v1/grants/"+g.ID+"/revoke", revoke, http.StatusNotFound, nil)
	var revoked grant
	e.call(e.teamAdmin("shop"), "POST", "/api/v1/grants/"+g.ID+"/revoke", revoke, http.StatusOK, &revoked)
	if revoked.Status != "revoked" {
		t.Errorf("status %q, want revoked", revoked.Status)
	}
}

type teamView struct {
	ID                           string                `json:"id"`
	DisplayName                  string                `json:"displayName"`
	DefaultNotificationAddresses []notificationAddress `json:"defaultNotificationAddresses"`
	Archived                     bool                  `json:"archived"`
	Orphaned                     bool                  `json:"orphaned"`
	MembersSeen                  []struct {
		Subject    string    `json:"subject"`
		LastSeenAt time.Time `json:"lastSeenAt"`
	} `json:"membersSeen"`
}

func (e *env) teamView(token, id string) teamView {
	e.t.Helper()
	var v teamView
	e.call(token, "GET", "/api/v1/teams/"+id, nil, http.StatusOK, &v)
	return v
}

func TestTeamAdminMaintainsDefaultNotificationAddresses(t *testing.T) {
	e := newEnv(t)
	e.team("shop")
	path := "/api/v1/teams/shop/notification-addresses"
	addrs := map[string]any{"addresses": []any{
		"shop-ops@example.corp",
		map[string]any{"address": "Shop-Lead@Example.corp", "categories": []string{"warnings"}},
	}}
	e.call(e.member("shop"), "PUT", path, addrs, http.StatusForbidden, nil)
	e.call(e.teamAdmin("shop"), "PUT", path, map[string]any{"addresses": []string{"nope"}}, http.StatusUnprocessableEntity, nil)
	e.call(e.teamAdmin("shop"), "PUT", path, map[string]any{"addresses": []any{map[string]any{"address": "a@shop.corp", "categories": []string{"warnings"}}}}, http.StatusUnprocessableEntity, nil)
	e.call(e.teamAdmin("shop"), "PUT", path, addrs, http.StatusOK, nil)
	want := []notificationAddress{
		{"shop-ops@example.corp", []string{"decisions", "security", "warnings", "failures"}},
		{"shop-lead@example.corp", []string{"security", "warnings"}},
	}
	if got := e.teamView(e.member("shop"), "shop").DefaultNotificationAddresses; !reflect.DeepEqual(got, want) {
		t.Errorf("default addresses %+v, want %+v", got, want)
	}
	e.call(e.teamAdmin("shop"), "PUT", path, map[string]any{"addresses": []string{}}, http.StatusOK, nil)
	e.call(e.member("blog"), "GET", "/api/v1/teams/shop", nil, http.StatusNotFound, nil)
}

func TestApproversSeeWhichMembersSignedInAndWhichTeamsAreOrphaned(t *testing.T) {
	e := newEnv(t)
	e.team("shop")
	e.team("blog")
	e.me(e.member("shop"))
	e.me(e.approver())

	shop := e.teamView(e.approver(), "shop")
	if len(shop.MembersSeen) != 1 || shop.MembersSeen[0].Subject != "alice-shop" || !shop.MembersSeen[0].LastSeenAt.Equal(e.clock.Now()) {
		t.Errorf("members seen %+v, want alice-shop now", shop.MembersSeen)
	}
	if len(e.teamView(e.approver(), "blog").MembersSeen) != 0 {
		t.Error("blog has no members signed in")
	}

	e.clock.Advance(91 * 24 * time.Hour)
	e.me(e.member("blog"))
	var teams struct {
		Items []teamView `json:"items"`
	}
	e.call(e.approver(), "GET", "/api/v1/teams", nil, http.StatusOK, &teams)
	orphaned := map[string]bool{}
	for _, v := range teams.Items {
		orphaned[v.ID] = v.Orphaned
	}
	if !orphaned["shop"] || orphaned["blog"] || len(orphaned) != 2 {
		t.Errorf("orphaned %v, want only shop", orphaned)
	}
	e.call(e.member("shop"), "GET", "/api/v1/teams", nil, http.StatusOK, &teams)
	if len(teams.Items) != 1 || teams.Items[0].ID != "shop" {
		t.Errorf("member sees teams %+v, want only shop", teams.Items)
	}
}

func TestTeamsAreArchivedNeverDeleted(t *testing.T) {
	e := newEnv(t)
	e.zone("shop.corp", "shop")
	e.team("old")
	e.call(e.approver(), "POST", "/api/v1/teams/shop/archive", nil, http.StatusConflict, nil)
	e.call(e.member("old"), "POST", "/api/v1/teams/old/archive", nil, http.StatusForbidden, nil)
	e.call(e.admin(), "POST", "/api/v1/teams/old/archive", nil, http.StatusOK, nil)

	if !e.teamView(e.approver(), "old").Archived {
		t.Error("archived team should still be readable and marked archived")
	}
	if got := e.me(e.member("old")).Teams; len(got) != 0 {
		t.Errorf("archived team still grants membership: %v", got)
	}
	e.call(e.approver(), "POST", "/api/v1/zones", map[string]string{"name": "old.corp", "team": "old"}, http.StatusUnprocessableEntity, nil)
}

func TestSignInIsRefusedWhenEntraIDSendsAGroupOverageClaim(t *testing.T) {
	e := newEnv(t)
	// With too many groups Entra ID omits the groups claim and points to Microsoft Graph instead.
	overage := e.oidc.tokenWithClaims(t, "olga", map[string]any{
		"_claim_names":   map[string]string{"groups": "src1"},
		"_claim_sources": map[string]any{"src1": map[string]string{"endpoint": "https://graph.microsoft.com/v1.0/users/olga/getMemberObjects"}},
	})
	var body struct {
		Error string `json:"error"`
	}
	e.call(overage, "GET", "/api/v1/me", nil, http.StatusUnauthorized, &body)
	if !strings.Contains(body.Error, "groups assigned to the application") {
		t.Errorf("error %q should explain how to fix the overage", body.Error)
	}
}
