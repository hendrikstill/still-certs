package app_test

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestApproverNotifiesTeamsOfSelectedGrants(t *testing.T) {
	hooks := newHookReceiver(t)
	e := newEnv(t)
	www := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	req := grantReq("shop", "web", "api.shop.corp")
	req["notificationAddresses"] = []map[string]any{
		{"address": "shop-ops@example.corp", "categories": []string{"decisions", "security", "warnings", "failures"}},
		{"address": "shop-dev@example.corp", "categories": []string{"decisions"}},
	}
	var api grant
	e.call(e.member("shop"), "POST", "/api/v1/grants", req, http.StatusCreated, &api)
	e.approve(api.ID)
	e.zone("blog.corp", "blog")
	blog := e.approve(e.requestGrant("blog", "web", "www.blog.corp").ID)
	pending := e.requestGrant("shop", "web", "new.shop.corp")
	e.setWebhook("shop", hooks.url("/shop"), "warnings")

	notice := map[string]any{"ids": []string{www.ID, api.ID, blog.ID, pending.ID}, "subject": "Please renew your Grants", "text": "These Grants end soon. Request a Re-approval."}
	e.call(e.member("shop"), "POST", "/api/v1/grants/notice", notice, http.StatusForbidden, nil)
	e.call(e.approver(), "POST", "/api/v1/grants/notice", map[string]any{"ids": []string{www.ID}, "subject": " ", "text": "x"}, http.StatusUnprocessableEntity, nil)

	var res struct {
		Results []struct {
			ID    string `json:"id"`
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		} `json:"results"`
	}
	e.call(e.approver(), "POST", "/api/v1/grants/notice", notice, http.StatusOK, &res)
	for _, r := range res.Results {
		if r.OK == (r.ID == pending.ID) {
			t.Errorf("result %+v; only the pending Grant should fail", r)
		}
	}

	shopMail := e.mailTo("shop-ops@example.corp", "Please renew your Grants")
	for _, want := range []string{"These Grants end soon.", "www.shop.corp", "api.shop.corp", "/#/grant/" + api.ID} {
		if !strings.Contains(shopMail.Text, want) {
			t.Errorf("shop mail lacks %q:\n%s", want, shopMail.Text)
		}
	}
	blogMail := e.mailTo("blog-ops@example.corp", "Please renew your Grants")
	if !strings.Contains(blogMail.Text, "www.blog.corp") || strings.Contains(blogMail.Text, "shop.corp") {
		t.Errorf("blog mail should list only the blog Grant:\n%s", blogMail.Text)
	}
	if h := hooks.await(t, "/shop", "grant.notice_sent", 2); h.Event.Team.ID != "shop" {
		t.Errorf("webhook event %+v", h.Event)
	}
	time.Sleep(50 * time.Millisecond)
	if n := e.mailsTo("shop-ops@example.corp", "Please renew"); n != 1 {
		t.Errorf("shop-ops got %d notices, want one for both Grants", n)
	}
	e.noMailTo("shop-dev@example.corp", "Please renew")
	if ev := e.audited("grant.notice_sent", "grant:"+api.ID); len(ev) != 1 || ev[0].Details["subject"] != "Please renew your Grants" {
		t.Errorf("notice audit %+v", ev)
	}
	if ev := e.audited("grant.notice_sent", "grant:"+pending.ID); len(ev) != 0 {
		t.Errorf("pending Grant was noticed: %+v", ev)
	}
}

func TestNoticeSkipsExpiredGrants(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	e.clock.Advance(366 * 24 * time.Hour)

	var res struct {
		Results []struct {
			OK bool `json:"ok"`
		} `json:"results"`
	}
	e.call(e.approver(), "POST", "/api/v1/grants/notice", map[string]any{"ids": []string{g.ID}, "subject": "Renew", "text": "Please renew."}, http.StatusOK, &res)
	if len(res.Results) != 1 || res.Results[0].OK {
		t.Fatalf("expired Grant was noticed: %+v", res.Results)
	}
}
