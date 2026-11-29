package app_test

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/hendrikstill/still-certs/internal/store"
)

func (e *env) crlSerials() map[string]bool {
	e.t.Helper()
	crl, err := x509.ParseRevocationList(e.get("/crl"))
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]bool{}
	for _, r := range crl.RevokedCertificateEntries {
		out[r.SerialNumber.Text(16)] = true
	}
	return out
}

func (e *env) issue(team, grantID string) *x509.Certificate {
	e.t.Helper()
	c := e.enroll(team, grantID)
	var g grant
	e.call(e.member(team), "GET", "/api/v1/grants/"+grantID, nil, http.StatusOK, &g)
	chain, err := obtain(e.t.Context(), c, ecKey(), e.t, g.Names...)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.verify(chain, e.rootPool())
}

func TestTeamRevokesOwnCertificateAndItAppearsOnTheCRL(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	leaf := e.issue("shop", g.ID)
	serial := leaf.SerialNumber.Text(16)

	var certs []struct {
		Serial string `json:"serial"`
	}
	e.list(e.member("shop"), "/api/v1/certificates?grant="+g.ID, &certs)
	if len(certs) != 1 || certs[0].Serial != serial {
		t.Fatalf("certificates %+v, want serial %s", certs, serial)
	}
	if e.crlSerials()[serial] {
		t.Fatal("serial on CRL before revocation")
	}
	e.call(e.member("other"), "POST", "/api/v1/certificates/"+serial+"/revoke", map[string]string{"reason": "keyCompromise"}, http.StatusForbidden, nil)
	e.call(e.member("shop"), "POST", "/api/v1/certificates/"+serial+"/revoke", map[string]string{"reason": "keyCompromise"}, http.StatusOK, nil)
	if !e.crlSerials()[serial] {
		t.Error("revoked serial missing from CRL")
	}
	var listed []struct {
		Reason string `json:"reason"`
	}
	e.list(e.member("shop"), "/api/v1/certificates?grant="+g.ID, &listed)
	if len(listed) != 1 || listed[0].Reason != "keyCompromise" {
		t.Errorf("listed revocation reason %+v, want keyCompromise", listed)
	}
}

func TestRevokingAGrantDeactivatesAccountsAndOptionallyRevokesCertificates(t *testing.T) {
	for _, revokeCerts := range []bool{false, true} {
		e := newEnv(t)
		g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
		leaf := e.issue("shop", g.ID)
		c := e.enroll("shop", g.ID)

		e.call(e.member("shop"), "POST", "/api/v1/grants/"+g.ID+"/revoke", map[string]bool{"revokeCertificates": revokeCerts}, http.StatusForbidden, nil)
		e.call(e.approver(), "POST", "/api/v1/grants/"+g.ID+"/revoke", map[string]bool{"revokeCertificates": revokeCerts}, http.StatusOK, nil)

		if _, err := obtain(t.Context(), c, ecKey(), t, "www.shop.corp"); err == nil {
			t.Errorf("revokeCertificates=%v: account still issues after Grant revocation", revokeCerts)
		}
		if got := e.crlSerials()[leaf.SerialNumber.Text(16)]; got != revokeCerts {
			t.Errorf("revokeCertificates=%v: serial on CRL = %v", revokeCerts, got)
		}
	}
}

func TestAuditLogIsReadableByAuditorsAndDetectsTampering(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	e.issue("shop", g.ID)

	var events []struct {
		Action string `json:"action"`
	}
	e.list(e.auditor(), "/api/v1/audit", &events)
	seen := map[string]bool{}
	for _, ev := range events {
		seen[ev.Action] = true
	}
	for _, want := range []string{"grant.requested", "grant.approved", "certificate.issued"} {
		if !seen[want] {
			t.Errorf("audit log lacks %q: %v", want, seen)
		}
	}
	e.call(e.member("shop"), "GET", "/api/v1/audit", nil, http.StatusForbidden, nil)

	type verification struct {
		Valid bool `json:"valid"`
	}
	var v verification
	e.call(e.auditor(), "GET", "/api/v1/audit/verify", nil, http.StatusOK, &v)
	if !v.Valid {
		t.Fatal("untampered audit chain reported invalid")
	}

	db, err := store.Open(t.Context(), store.Config{Path: e.cfg.DatabasePath, URL: e.cfg.DatabaseURL})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE audit_events SET actor = 'user:mallory' WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}
	e.call(e.auditor(), "GET", "/api/v1/audit/verify", nil, http.StatusOK, &v)
	if v.Valid {
		t.Error("tampered audit chain reported valid")
	}
}

func TestGrantRevocationAuditsEachCertificateAndAccount(t *testing.T) {
	e := newEnv(t)
	g := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	leaf := e.issue("shop", g.ID)
	e.call(e.approver(), "POST", "/api/v1/grants/"+g.ID+"/revoke", map[string]bool{"revokeCertificates": true}, http.StatusOK, nil)

	var events []struct {
		Action  string `json:"action"`
		Subject string `json:"subject"`
	}
	e.list(e.auditor(), "/api/v1/audit", &events)
	var certRevoked, accountDeactivated bool
	for _, ev := range events {
		certRevoked = certRevoked || (ev.Action == "certificate.revoked" && ev.Subject == "certificate:"+leaf.SerialNumber.Text(16))
		accountDeactivated = accountDeactivated || ev.Action == "acme_account.deactivated"
	}
	if !certRevoked || !accountDeactivated {
		t.Errorf("certificate.revoked=%v acme_account.deactivated=%v, want both audited", certRevoked, accountDeactivated)
	}
}

func TestConcurrentChangesKeepTheAuditChainValid(t *testing.T) {
	e := newEnv(t)
	token := e.approver()
	var wg sync.WaitGroup
	statuses := make([]int, 12)
	for i := range statuses {
		wg.Go(func() {
			b, _ := json.Marshal(map[string]string{"id": fmt.Sprintf("team%d", i), "displayName": "Team", "memberGroup": fmt.Sprintf("g%d", i)})
			req, _ := http.NewRequest("POST", e.url+"/api/v1/teams", bytes.NewReader(b))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			if res, err := http.DefaultClient.Do(req); err == nil {
				statuses[i] = res.StatusCode
				res.Body.Close()
			}
		})
	}
	wg.Wait()
	for i, s := range statuses {
		if s != http.StatusCreated {
			t.Errorf("request %d: status %d, want 201", i, s)
		}
	}
	var v struct {
		Valid bool `json:"valid"`
	}
	e.call(e.auditor(), "GET", "/api/v1/audit/verify", nil, http.StatusOK, &v)
	if !v.Valid {
		t.Error("audit chain invalid after concurrent changes")
	}
}
