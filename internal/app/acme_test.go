package app_test

import (
	"crypto/rand"
	"crypto/rsa"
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
