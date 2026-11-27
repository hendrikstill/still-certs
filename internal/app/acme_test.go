package app_test

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

func TestRegistrationRequiresAFreshSingleUseEABToken(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")

	if _, err := e.acmeClient().Register(t.Context(), &acme.Account{}, nil); acmeProblem(t, err) != "urn:ietf:params:acme:error:externalAccountRequired" {
		t.Errorf("registration without EAB: %v", err)
	}

	tok := e.eab("shop", g.ID)
	if _, err := e.acmeClient().Register(t.Context(), eabAccount(t, tok), nil); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if _, err := e.acmeClient().Register(t.Context(), eabAccount(t, tok), nil); err == nil {
		t.Error("EAB token was accepted twice")
	}

	stale := e.eab("shop", g.ID)
	e.clock.Advance(25 * time.Hour)
	if _, err := e.acmeClient().Register(t.Context(), eabAccount(t, stale), nil); err == nil {
		t.Error("expired EAB token was accepted")
	}

	forged := e.eab("shop", g.ID)
	forged.HMACKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := e.acmeClient().Register(t.Context(), eabAccount(t, forged), nil); err == nil {
		t.Error("EAB with wrong HMAC key was accepted")
	}
}

func TestAccountCanOnlyObtainNamesOfItsGrantWithinItsProfile(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	c := e.enroll("shop", g.ID)

	_, err := c.AuthorizeOrder(t.Context(), []acme.AuthzID{{Type: "dns", Value: "api.shop.corp"}})
	if acmeProblem(t, err) != "urn:ietf:params:acme:error:rejectedIdentifier" {
		t.Errorf("order outside Grant: %v", err)
	}

	weak, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, err = obtain(t.Context(), c, weak, t, "www.shop.corp")
	if acmeProblem(t, err) != "urn:ietf:params:acme:error:badCSR" {
		t.Errorf("RSA-2048 under a 3072-minimum Profile: %v", err)
	}
}

func TestExpiredGrantStopsIssuance(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	if want := e.clock.Now().Add(365 * 24 * time.Hour); !g.ExpiresAt.Equal(want) {
		t.Errorf("grant expires %v, want %v (12 months default)", g.ExpiresAt, want)
	}
	c := e.enroll("shop", g.ID)
	e.clock.Advance(366 * 24 * time.Hour)
	if _, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp"); acmeProblem(t, err) != "urn:ietf:params:acme:error:unauthorized" {
		t.Errorf("issuance under expired Grant: %v", err)
	}
}

func TestAccountKeyRollover(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	c := e.enroll("shop", g.ID)
	if _, err := c.GetReg(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	newKey := ecKey()
	if err := c.AccountKeyRollover(t.Context(), newKey); err != nil {
		t.Fatalf("rollover: %v", err)
	}
	chain, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatalf("issuance with new account key: %v", err)
	}
	e.verify(chain, e.rootPool())
}

func TestConcurrentFinalizeIssuesOneCertificate(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	c := e.enroll("shop", g.ID)
	order, err := c.AuthorizeOrder(t.Context(), []acme.AuthzID{{Type: "dns", Value: "www.shop.corp"}})
	if err != nil {
		t.Fatal(err)
	}
	csr := csrFor(t, ecKey(), "www.shop.corp")
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { c.CreateCertFromOrder(t.Context(), order, csr, false) })
	}
	wg.Wait()
	var certs []struct{}
	e.list(e.member("shop"), "/api/v1/certificates?grant="+g.ID, &certs)
	if len(certs) != 1 {
		t.Errorf("one order produced %d certificates", len(certs))
	}
}

func TestKeyRolloverToAnotherAccountsKeyConflicts(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	a, b := e.enroll("shop", g.ID), e.enroll("shop", g.ID)
	if _, err := a.GetReg(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	err := a.AccountKeyRollover(t.Context(), b.Key)
	var ae *acme.Error
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusConflict {
		t.Errorf("rollover to an existing account's key: %v, want 409", err)
	}
}

func TestUnusedEABTokensCanBeListedAndRevoked(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	lost, used, other := e.eab("shop", g.ID), e.eab("shop", g.ID), e.eab("shop", g.ID)
	if _, err := e.acmeClient().Register(t.Context(), eabAccount(t, used), nil); err != nil {
		t.Fatal(err)
	}
	type outstanding struct {
		KeyID     string    `json:"keyId"`
		CreatedBy string    `json:"createdBy"`
		CreatedAt time.Time `json:"createdAt"`
		ExpiresAt time.Time `json:"expiresAt"`
		HMACKey   string    `json:"hmacKey"`
	}
	tokens := "/api/v1/grants/" + g.ID + "/eab-tokens"
	var open []outstanding
	e.list(e.member("shop"), tokens, &open)
	if len(open) != 2 || open[0].KeyID != other.KeyID || open[1].KeyID != lost.KeyID {
		t.Fatalf("outstanding tokens = %+v, want %s and %s", open, other.KeyID, lost.KeyID)
	}
	if open[0].CreatedBy != "alice-shop" || open[0].CreatedAt.IsZero() || open[0].HMACKey != "" {
		t.Errorf("token = %+v, want creator and time but no HMAC key", open[0])
	}
	e.call(e.member("other"), "GET", tokens, nil, http.StatusNotFound, nil)

	revoke := func(keyID string) string { return tokens + "/" + keyID + "/revoke" }
	body := map[string]string{"comment": "lost in a ticket"}
	e.call(e.member("other"), "POST", revoke(lost.KeyID), body, http.StatusNotFound, nil)
	e.call(e.auditor(), "POST", revoke(lost.KeyID), body, http.StatusForbidden, nil)
	e.call(e.member("shop"), "POST", revoke("eab_unknown"), body, http.StatusNotFound, nil)
	e.call(e.member("shop"), "POST", revoke(used.KeyID), body, http.StatusConflict, nil)
	e.call(e.member("shop"), "POST", revoke(lost.KeyID), body, http.StatusNoContent, nil)
	e.call(e.member("shop"), "POST", revoke(lost.KeyID), body, http.StatusConflict, nil)
	e.call(e.teamAdmin("shop"), "POST", revoke(other.KeyID), body, http.StatusNoContent, nil)

	if _, err := e.acmeClient().Register(t.Context(), eabAccount(t, lost), nil); err == nil {
		t.Error("revoked EAB token was accepted")
	}
	e.list(e.member("shop"), tokens, &open)
	if len(open) != 0 {
		t.Errorf("outstanding after revocation = %+v", open)
	}

	expiring := e.eab("shop", g.ID)
	e.clock.Advance(25 * time.Hour)
	e.list(e.member("shop"), tokens, &open)
	if len(open) != 0 {
		t.Errorf("expired token %s still outstanding: %+v", expiring.KeyID, open)
	}

	var events []struct {
		Actor   string         `json:"actor"`
		Action  string         `json:"action"`
		Details map[string]any `json:"details"`
	}
	e.list(e.member("shop"), "/api/v1/grants/"+g.ID+"/activity", &events)
	i := slices.IndexFunc(events, func(ev struct {
		Actor   string         `json:"actor"`
		Action  string         `json:"action"`
		Details map[string]any `json:"details"`
	}) bool {
		return ev.Action == "eab_token.revoked" && ev.Details["keyId"] == lost.KeyID
	})
	if i < 0 || events[i].Actor != "user:alice-shop" || events[i].Details["comment"] != "lost in a ticket" {
		t.Errorf("no revocation of %s by alice-shop in %+v", lost.KeyID, events)
	}
}
