package app_test

import (
	"slices"
	"testing"
	"time"
)

func TestTeamObtainsAndRenewsCertificateThroughApprovedGrant(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	if g.Status != "approved" {
		t.Fatalf("grant status %q, want approved", g.Status)
	}
	c := e.enroll("shop", g.ID)

	chain, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatalf("issuance: %v", err)
	}
	leaf := e.verify(chain, e.rootPool())
	if !slices.Equal(leaf.DNSNames, []string{"www.shop.corp"}) {
		t.Errorf("DNS names %v", leaf.DNSNames)
	}
	if got := leaf.NotAfter.Sub(leaf.NotBefore); got != 30*24*time.Hour {
		t.Errorf("lifetime %v, want 30 days (profile default)", got)
	}
	if !slices.Equal(leaf.CRLDistributionPoints, []string{e.url + "/crl"}) {
		t.Errorf("CRL distribution points %v", leaf.CRLDistributionPoints)
	}

	// Renewal 25 days later: no human involvement, fresh key.
	e.clock.Advance(25 * 24 * time.Hour)
	renewed, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp")
	if err != nil {
		t.Fatalf("renewal: %v", err)
	}
	if next := e.verify(renewed, e.rootPool()); next.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
		t.Error("renewal returned the same certificate")
	}
}
