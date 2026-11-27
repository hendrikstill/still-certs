package app_test

import (
	"net/http"
	"slices"
	"testing"
	"time"
)

const day = 24 * time.Hour

func TestApproverTriagesGrantsInQueues(t *testing.T) {
	e := newEnv(t)
	e.webProfile()
	e.call(e.approver(), "POST", "/api/v1/profiles", profileReq{Name: "wild", KeyAlgorithms: []keyRule{{"ECDSA", 256}}, AllowWildcards: true}, http.StatusCreated, nil)
	e.call(e.approver(), "POST", "/api/v1/profiles", profileReq{Name: "short", KeyAlgorithms: []keyRule{{"ECDSA", 256}}, GrantLifetime: "480h"}, http.StatusCreated, nil)
	e.zone("shop.corp", "shop")

	idle := e.approve(e.requestGrant("shop", "web", "www.shop.corp").ID)
	e.issue("shop", idle.ID)
	wildcard := e.approve(e.requestGrant("shop", "wild", "*.img.shop.corp").ID)
	silent := e.approve(e.requestGrant("shop", "web", "api.shop.corp").ID)
	e.enroll("shop", silent.ID)
	stale := e.requestGrant("shop", "web", "old.shop.corp")
	e.clock.Advance(100 * day)
	ending := e.approve(e.requestGrant("shop", "short", "promo.shop.corp").ID)
	fresh := e.requestGrant("shop", "web", "new.shop.corp")

	ids := func(token, query string) []string {
		var gs []grant
		e.list(token, "/api/v1/grants?"+query, &gs)
		var out []string
		for _, g := range gs {
			out = append(out, g.ID)
		}
		slices.Sort(out)
		return out
	}
	sorted := func(gs ...grant) []string {
		var out []string
		for _, g := range gs {
			out = append(out, g.ID)
		}
		slices.Sort(out)
		return out
	}
	for _, c := range []struct {
		query string
		want  []string
	}{
		{"queue=pending", sorted(stale, fresh)},
		{"queue=stale", sorted(stale)},
		{"queue=ending", sorted(ending)},
		{"queue=wildcard", sorted(wildcard)},
		{"queue=unused", sorted(wildcard)},
		{"queue=idle", sorted(idle, silent)},
		{"queue=active", sorted(idle, wildcard, silent, ending)},
		{"queue=all", sorted(idle, wildcard, silent, stale, ending, fresh)},
		{"queue=all&q=WWW.shop", sorted(idle)},
		{"queue=pending&q=new", sorted(fresh)},
		{"queue=pending&q=team%20SH", sorted(stale, fresh)},
	} {
		if got := ids(e.approver(), c.query); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.query, got, c.want)
		}
	}
	e.call(e.approver(), "GET", "/api/v1/grants?queue=bogus", nil, http.StatusUnprocessableEntity, nil)

	var signals []struct {
		ID           string     `json:"id"`
		Machines     int        `json:"machines"`
		LastIssuedAt *time.Time `json:"lastIssuedAt"`
	}
	e.list(e.approver(), "/api/v1/grants?queue=active", &signals)
	for _, g := range signals {
		enrolled, issued := g.ID == idle.ID || g.ID == silent.ID, g.ID == idle.ID
		if (g.Machines == 1) != enrolled || (g.LastIssuedAt != nil) != issued {
			t.Errorf("grant %s has %d machines, last issued %v; want machines on %s and %s, issuance only on %s", g.ID, g.Machines, g.LastIssuedAt, idle.ID, silent.ID, idle.ID)
		}
	}

	var queues struct {
		Counts     map[string]int `json:"counts"`
		Thresholds map[string]int `json:"thresholds"`
	}
	e.call(e.approver(), "GET", "/api/v1/grants/queues", nil, http.StatusOK, &queues)
	want := map[string]int{"pending": 2, "stale": 1, "ending": 1, "wildcard": 1, "unused": 1, "idle": 2, "active": 4, "all": 6}
	for k, n := range want {
		if queues.Counts[k] != n {
			t.Errorf("queue counts %v, want %v", queues.Counts, want)
			break
		}
	}
	if th := queues.Thresholds; th["staleDays"] != 3 || th["endingDays"] != 30 || th["unusedDays"] != 14 || th["idleDays"] != 90 {
		t.Errorf("thresholds %v, want the defaults 3/30/14/90 days", th)
	}
}

type bulkResult struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

func TestApproverDecidesGrantsInBulk(t *testing.T) {
	e := newEnv(t)
	done := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	a, b := e.requestGrant("shop", "web", "a.shop.corp"), e.requestGrant("shop", "web", "b.shop.corp")
	bulk := func(token string, body map[string]any, status int) []bulkResult {
		var res struct {
			Results []bulkResult `json:"results"`
		}
		e.call(token, "POST", "/api/v1/grants/bulk", body, status, &res)
		return res.Results
	}

	e.call(e.approver(), "POST", "/api/v1/grants/bulk", map[string]any{"action": "approve", "ids": []string{a.ID}}, http.StatusUnprocessableEntity, nil)
	e.call(e.approver(), "POST", "/api/v1/grants/bulk", map[string]any{"action": "notify", "ids": []string{a.ID}, "comment": "x"}, http.StatusUnprocessableEntity, nil)
	e.call(e.approver(), "POST", "/api/v1/grants/bulk", map[string]any{"action": "approve", "ids": make([]string, 501), "comment": "x"}, http.StatusUnprocessableEntity, nil)

	got := bulk(e.approver(), map[string]any{"action": "approve", "ids": []string{a.ID, done.ID, "grt_missing", b.ID}, "comment": "batch ok"}, http.StatusOK)
	ok := map[string]bool{}
	for _, r := range got {
		ok[r.ID] = r.OK
		if !r.OK && r.Error == "" {
			t.Errorf("failed result %+v lacks a reason", r)
		}
	}
	if len(got) != 4 || !ok[a.ID] || !ok[b.ID] || ok[done.ID] || ok["grt_missing"] {
		t.Fatalf("bulk approve results %+v, want a and b approved, the approved and missing Grants failed", got)
	}
	var activity []struct {
		Action  string         `json:"action"`
		Details map[string]any `json:"details"`
	}
	e.list(e.approver(), "/api/v1/grants/"+b.ID+"/activity", &activity)
	if activity[0].Action != "grant.approved" || activity[0].Details["comment"] != "batch ok" {
		t.Errorf("activity of b %+v, want its own grant.approved with the shared comment", activity)
	}

	for _, token := range []string{e.member("shop"), e.teamAdmin("shop")} {
		e.call(token, "POST", "/api/v1/grants/bulk", map[string]any{"action": "revoke", "ids": []string{a.ID}, "comment": "cleanup"}, http.StatusForbidden, nil)
	}
	got = bulk(e.approver(), map[string]any{"action": "revoke", "ids": []string{a.ID, b.ID}, "comment": "cleanup"}, http.StatusOK)
	var g grant
	e.call(e.approver(), "GET", "/api/v1/grants/"+a.ID, nil, http.StatusOK, &g)
	if len(got) != 2 || !got[0].OK || !got[1].OK || g.Status != "revoked" {
		t.Errorf("bulk revoke %+v, grant status %s; want both revoked", got, g.Status)
	}
}
