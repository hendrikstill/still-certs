package app_test

import (
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"
)

func TestListsArePagedNewestFirst(t *testing.T) {
	e := newEnv(t)
	e.webProfile()
	e.zone("shop.corp", "shop")
	var want []string
	for _, n := range []string{"a.shop.corp", "b.shop.corp", "c.shop.corp"} {
		want = append([]string{e.requestGrant("shop", "web", n).ID}, want...)
		e.clock.Advance(time.Minute)
	}

	var got []string
	next := ""
	for page := 0; page == 0 || next != ""; page++ {
		var gs []grant
		next = e.list(e.member("shop"), "/api/v1/grants?limit=2&cursor="+url.QueryEscape(next), &gs)
		if page == 0 && len(gs) != 2 {
			t.Fatalf("first page has %d grants, want 2", len(gs))
		}
		for _, g := range gs {
			got = append(got, g.ID)
		}
		if page > 2 {
			t.Fatal("paging does not end")
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("paged grants %v, want newest first %v", got, want)
	}
	e.call(e.member("shop"), "GET", "/api/v1/grants?limit=501", nil, http.StatusUnprocessableEntity, nil)
	e.call(e.member("shop"), "GET", "/api/v1/grants?cursor=garbage", nil, http.StatusUnprocessableEntity, nil)

	var events []struct {
		Seq int64 `json:"seq"`
	}
	if next := e.list(e.auditor(), "/api/v1/audit?limit=3", &events); len(events) != 3 || events[0].Seq < events[1].Seq || next == "" {
		t.Errorf("audit page %v next %q, want 3 newest first with a next cursor", events, next)
	}
}

func TestCertificatesAndMachinesAreListedAcrossGrants(t *testing.T) {
	e := newEnv(t)
	www := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	api := e.approve(e.requestGrant("shop", "web", "api.shop.corp").ID)
	e.zone("blog.corp", "blog")
	blog := e.approve(e.requestGrant("blog", "web", "www.blog.corp").ID)
	serial := map[string]string{}
	for _, g := range []grant{www, api, blog} {
		serial[g.ID] = e.issue(g.Team, g.ID).SerialNumber.Text(16)
		e.clock.Advance(time.Minute)
	}

	type item struct {
		Serial  string `json:"serial"`
		ID      string `json:"id"`
		GrantID string `json:"grantId"`
		Team    string `json:"team"`
	}
	keys := func(token, path string) []string {
		var items []item
		e.list(token, path, &items)
		var out []string
		for _, it := range items {
			if it.Team == "" {
				t.Errorf("%s: item %+v lacks its team", path, it)
			}
			out = append(out, it.GrantID)
		}
		return out
	}
	newestShop := []string{api.ID, www.ID}
	if got := keys(e.member("shop"), "/api/v1/certificates"); !slices.Equal(got, newestShop) {
		t.Errorf("shop certificates by grant %v, want %v", got, newestShop)
	}
	if got := keys(e.member("shop"), "/api/v1/machines"); !slices.Equal(got, newestShop) {
		t.Errorf("shop machines by grant %v, want %v", got, newestShop)
	}
	if got := keys(e.member("shop"), "/api/v1/certificates?grant="+www.ID); !slices.Equal(got, []string{www.ID}) {
		t.Errorf("certificates of one grant %v", got)
	}
	if got := keys(e.member("shop"), "/api/v1/machines?team=shop&grant="+api.ID); !slices.Equal(got, []string{api.ID}) {
		t.Errorf("machines of one grant %v", got)
	}
	if got := keys(e.member("shop"), "/api/v1/machines?grant="+blog.ID); len(got) != 0 {
		t.Errorf("shop member sees blog machines %v", got)
	}
	if got := keys(e.auditor(), "/api/v1/certificates"); len(got) != 3 {
		t.Errorf("auditor sees %d certificates, want 3", len(got))
	}
}
