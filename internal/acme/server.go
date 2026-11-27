// Package acme implements the RFC 8555 ACME server endpoint used by certbot, cert-manager and Traefik.
// Accounts must be created with External Account Binding; the account's approved Grant is the proof of
// control, so authorizations are valid without challenges (ADR 0003).
package acme

import (
	"context"
	"crypto"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/hendrikstill/still-certs/internal/clock"
	"github.com/hendrikstill/still-certs/internal/governance"
	"github.com/hendrikstill/still-certs/internal/store"
)

const (
	errPrefix      = "urn:ietf:params:acme:error:"
	nonceTTL       = time.Hour
	orderTTL       = 24 * time.Hour
	maxRequestSize = 64 << 10
)

var signatureAlgs = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.ES512, jose.RS256, jose.PS256, jose.EdDSA}

type Server struct {
	gov   *governance.Service
	db    *sql.DB
	clock clock.Clock
	base  string
	mux   *http.ServeMux
}

func New(gov *governance.Service, db *sql.DB, c clock.Clock, externalURL string) *Server {
	s := &Server{gov: gov, db: db, clock: c, base: strings.TrimSuffix(externalURL, "/"), mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /acme/directory", s.directory)
	s.mux.HandleFunc("HEAD /acme/new-nonce", s.newNonceHandler)
	s.mux.HandleFunc("GET /acme/new-nonce", s.newNonceHandler)
	s.mux.HandleFunc("POST /acme/new-account", s.newAccount)
	s.mux.HandleFunc("POST /acme/account/{id}", s.account)
	s.mux.HandleFunc("POST /acme/new-order", s.newOrder)
	s.mux.HandleFunc("POST /acme/order/{id}", s.order)
	s.mux.HandleFunc("POST /acme/order/{id}/finalize", s.finalize)
	s.mux.HandleFunc("POST /acme/authz/{order}/{idx}", s.authz)
	s.mux.HandleFunc("POST /acme/cert/{serial}", s.cert)
	s.mux.HandleFunc("POST /acme/revoke-cert", s.revokeCert)
	s.mux.HandleFunc("POST /acme/key-change", s.keyChange)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

func (s *Server) url(path string) string { return s.base + "/acme/" + path }

func (s *Server) directory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"newNonce":   s.url("new-nonce"),
		"newAccount": s.url("new-account"),
		"newOrder":   s.url("new-order"),
		"revokeCert": s.url("revoke-cert"),
		"keyChange":  s.url("key-change"),
		"meta":       map[string]any{"externalAccountRequired": true},
	})
}

// ---- nonces ----

func (s *Server) issueNonce(ctx context.Context) (string, error) {
	b := make([]byte, 16)
	rand.Read(b)
	n := base64.RawURLEncoding.EncodeToString(b)
	now := s.clock.Now()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM acme_nonces WHERE expires_at <= ?`, now.UnixNano()); err != nil {
		return "", err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO acme_nonces (value, expires_at) VALUES (?, ?)`, n, now.Add(nonceTTL).UnixNano())
	return n, err
}

func (s *Server) consumeNonce(ctx context.Context, n string) bool {
	res, err := s.db.ExecContext(ctx, `DELETE FROM acme_nonces WHERE value = ? AND expires_at > ?`, n, s.clock.Now().UnixNano())
	if err != nil {
		return false
	}
	c, _ := res.RowsAffected()
	return c == 1
}

func (s *Server) newNonceHandler(w http.ResponseWriter, r *http.Request) {
	s.setNonce(w, r)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) setNonce(w http.ResponseWriter, r *http.Request) {
	if n, err := s.issueNonce(r.Context()); err == nil {
		w.Header().Set("Replay-Nonce", n)
	} else {
		slog.Error("issue nonce", "err", err)
	}
	w.Header().Set("Link", "<"+s.url("directory")+`>;rel="index"`)
}

// ---- problems ----

type problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (s *Server) problem(w http.ResponseWriter, r *http.Request, status int, typ, detail string) {
	s.setNonce(w, r)
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(problem{Type: errPrefix + typ, Detail: detail, Status: status})
}

// fail maps a governance error to an ACME problem.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	switch governance.KindOf(err) {
	case governance.KindUnauthorized, governance.KindForbidden:
		s.problem(w, r, http.StatusForbidden, "unauthorized", err.Error())
	case governance.KindRejectedIdentifier:
		s.problem(w, r, http.StatusBadRequest, "rejectedIdentifier", err.Error())
	case governance.KindBadCSR:
		s.problem(w, r, http.StatusBadRequest, "badCSR", err.Error())
	case governance.KindNotFound:
		s.problem(w, r, http.StatusNotFound, "malformed", err.Error())
	case governance.KindInvalid:
		s.problem(w, r, http.StatusBadRequest, "malformed", err.Error())
	case governance.KindConflict:
		s.problem(w, r, http.StatusBadRequest, "alreadyRevoked", err.Error())
	default:
		slog.Error("acme request failed", "path", r.URL.Path, "err", err)
		s.problem(w, r, http.StatusInternalServerError, "serverInternal", "internal error")
	}
}

// ---- JWS request authentication ----

type request struct {
	payload []byte
	account governance.Account // set for kid-authenticated requests
	jwk     *jose.JSONWebKey   // set for jwk-authenticated requests
}

type keyMode int

const (
	byKID keyMode = iota
	byJWK
)

// authenticate verifies the JWS envelope (signature, nonce, url) and resolves the signing key.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, mode keyMode) (*request, bool) {
	if ct := r.Header.Get("Content-Type"); ct != "application/jose+json" {
		s.problem(w, r, http.StatusUnsupportedMediaType, "malformed", "content type must be application/jose+json")
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestSize))
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed", "cannot read body")
		return nil, false
	}
	jws, err := jose.ParseSigned(string(body), signatureAlgs)
	if err != nil || len(jws.Signatures) != 1 {
		s.problem(w, r, http.StatusBadRequest, "malformed", "invalid JWS")
		return nil, false
	}
	h := jws.Signatures[0].Protected
	if u, _ := h.ExtraHeaders["url"].(string); u != s.base+r.URL.Path {
		s.problem(w, r, http.StatusUnauthorized, "unauthorized", "JWS url header does not match request URL")
		return nil, false
	}
	if h.Nonce == "" || !s.consumeNonce(r.Context(), h.Nonce) {
		s.problem(w, r, http.StatusBadRequest, "badNonce", "invalid or reused nonce")
		return nil, false
	}
	req := &request{}
	var key any
	switch {
	case mode == byJWK && h.JSONWebKey != nil && h.KeyID == "":
		if !h.JSONWebKey.IsPublic() || !h.JSONWebKey.Valid() {
			s.problem(w, r, http.StatusBadRequest, "badPublicKey", "jwk must be a valid public key")
			return nil, false
		}
		req.jwk, key = h.JSONWebKey, h.JSONWebKey
	case mode == byKID && h.KeyID != "" && h.JSONWebKey == nil:
		id, ok := strings.CutPrefix(h.KeyID, s.url("account/"))
		if !ok {
			s.problem(w, r, http.StatusBadRequest, "accountDoesNotExist", "unknown account")
			return nil, false
		}
		acct, err := s.gov.AccountByID(r.Context(), id)
		if err != nil {
			s.problem(w, r, http.StatusBadRequest, "accountDoesNotExist", "unknown account")
			return nil, false
		}
		if acct.Status != governance.AccountValid {
			s.problem(w, r, http.StatusUnauthorized, "unauthorized", "account is "+acct.Status)
			return nil, false
		}
		var jwk jose.JSONWebKey
		if err := json.Unmarshal([]byte(acct.JWK), &jwk); err != nil {
			s.fail(w, r, err)
			return nil, false
		}
		req.account, key = acct, &jwk
	default:
		s.problem(w, r, http.StatusBadRequest, "malformed", "JWS must use exactly one of jwk or kid as required by this endpoint")
		return nil, false
	}
	payload, err := jws.Verify(key)
	if err != nil {
		s.problem(w, r, http.StatusUnauthorized, "unauthorized", "JWS signature verification failed")
		return nil, false
	}
	req.payload = payload
	if req.account.ID != "" {
		if err := s.gov.TouchAccount(r.Context(), req.account.ID, originOf(r)); err != nil {
			s.fail(w, r, err)
			return nil, false
		}
	}
	return req, true
}

func originOf(r *http.Request) governance.Origin {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	return governance.Origin{IP: ip, UserAgent: r.UserAgent()}
}

func thumbprint(jwk *jose.JSONWebKey) (string, error) {
	t, err := jwk.Thumbprint(crypto.SHA256)
	return base64.RawURLEncoding.EncodeToString(t), err
}

// ---- accounts ----

type accountJSON struct {
	Status string `json:"status"`
	Orders string `json:"orders"`
}

func (s *Server) writeAccount(w http.ResponseWriter, r *http.Request, status int, a governance.Account) {
	s.setNonce(w, r)
	w.Header().Set("Location", s.url("account/"+a.ID))
	writeJSON(w, status, accountJSON{Status: a.Status, Orders: s.url("account/" + a.ID + "/orders")})
}

func (s *Server) newAccount(w http.ResponseWriter, r *http.Request) {
	req, ok := s.authenticate(w, r, byJWK)
	if !ok {
		return
	}
	var p struct {
		OnlyReturnExisting     bool            `json:"onlyReturnExisting"`
		Contact                []string        `json:"contact"`
		ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(req.payload, &p); err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed", "invalid payload")
		return
	}
	thumb, err := thumbprint(req.jwk)
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "badPublicKey", err.Error())
		return
	}
	if existing, err := s.gov.AccountByThumbprint(r.Context(), thumb); err == nil {
		s.writeAccount(w, r, http.StatusOK, existing)
		return
	} else if governance.KindOf(err) != governance.KindNotFound {
		s.fail(w, r, err)
		return
	}
	if p.OnlyReturnExisting {
		s.problem(w, r, http.StatusBadRequest, "accountDoesNotExist", "no account for this key")
		return
	}
	if len(p.ExternalAccountBinding) == 0 {
		s.problem(w, r, http.StatusUnauthorized, "externalAccountRequired", "an EAB Token from still-certs is required")
		return
	}
	eab, err := jose.ParseSigned(string(p.ExternalAccountBinding), []jose.SignatureAlgorithm{jose.HS256})
	if err != nil || len(eab.Signatures) != 1 {
		s.problem(w, r, http.StatusBadRequest, "malformed", "invalid externalAccountBinding")
		return
	}
	eh := eab.Signatures[0].Protected
	if u, _ := eh.ExtraHeaders["url"].(string); u != s.url("new-account") || eh.Nonce != "" {
		s.problem(w, r, http.StatusBadRequest, "malformed", "externalAccountBinding must target newAccount and carry no nonce")
		return
	}
	jwkJSON, _ := json.Marshal(req.jwk)
	acct, err := s.gov.RedeemEABToken(r.Context(), eh.KeyID, thumb, string(jwkJSON), p.Contact, originOf(r), func(hmacKey []byte) error {
		inner, err := eab.Verify(hmacKey)
		if err != nil {
			return errors.New("bad MAC")
		}
		var bound jose.JSONWebKey
		if err := json.Unmarshal(inner, &bound); err != nil {
			return errors.New("payload is not a JWK")
		}
		if t, err := thumbprint(&bound); err != nil || t != thumb {
			return errors.New("bound key does not match account key")
		}
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeAccount(w, r, http.StatusCreated, acct)
}

func (s *Server) account(w http.ResponseWriter, r *http.Request) {
	req, ok := s.authenticate(w, r, byKID)
	if !ok {
		return
	}
	if req.account.ID != r.PathValue("id") {
		s.problem(w, r, http.StatusForbidden, "unauthorized", "not your account")
		return
	}
	var p struct {
		Status string `json:"status"`
	}
	if len(req.payload) > 0 {
		json.Unmarshal(req.payload, &p)
	}
	acct := req.account
	if p.Status == governance.AccountDeactivated {
		var err error
		if acct, err = s.gov.DeactivateAccount(r.Context(), acct.ID); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	s.writeAccount(w, r, http.StatusOK, acct)
}

func (s *Server) keyChange(w http.ResponseWriter, r *http.Request) {
	req, ok := s.authenticate(w, r, byKID)
	if !ok {
		return
	}
	inner, err := jose.ParseSigned(string(req.payload), signatureAlgs)
	if err != nil || len(inner.Signatures) != 1 {
		s.problem(w, r, http.StatusBadRequest, "malformed", "invalid inner JWS")
		return
	}
	ih := inner.Signatures[0].Protected
	if u, _ := ih.ExtraHeaders["url"].(string); u != s.url("key-change") || ih.JSONWebKey == nil || !ih.JSONWebKey.IsPublic() {
		s.problem(w, r, http.StatusBadRequest, "malformed", "inner JWS must carry the new jwk and the keyChange url")
		return
	}
	payload, err := inner.Verify(ih.JSONWebKey)
	if err != nil {
		s.problem(w, r, http.StatusUnauthorized, "unauthorized", "inner JWS signature verification failed")
		return
	}
	var p struct {
		Account string          `json:"account"`
		OldKey  jose.JSONWebKey `json:"oldKey"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Account != s.url("account/"+req.account.ID) {
		s.problem(w, r, http.StatusBadRequest, "malformed", "inner payload must name this account")
		return
	}
	var current jose.JSONWebKey
	json.Unmarshal([]byte(req.account.JWK), &current)
	oldThumb, _ := thumbprint(&p.OldKey)
	curThumb, _ := thumbprint(&current)
	if oldThumb != curThumb {
		s.problem(w, r, http.StatusBadRequest, "malformed", "oldKey does not match the account key")
		return
	}
	newThumb, err := thumbprint(ih.JSONWebKey)
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "badPublicKey", err.Error())
		return
	}
	jwkJSON, _ := json.Marshal(ih.JSONWebKey)
	acct, err := s.gov.ChangeAccountKey(r.Context(), req.account.ID, newThumb, string(jwkJSON))
	if governance.KindOf(err) == governance.KindConflict {
		if other, err := s.gov.AccountByThumbprint(r.Context(), newThumb); err == nil {
			w.Header().Set("Location", s.url("account/"+other.ID))
		}
		s.problem(w, r, http.StatusConflict, "malformed", "new key is already in use by an account")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeAccount(w, r, http.StatusOK, acct)
}

// ---- orders ----

type identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type orderRecord struct {
	ID         string
	AccountID  string
	Names      []string
	Status     string
	ExpiresAt  time.Time
	CertSerial string
	CreatedAt  time.Time
}

func (s *Server) loadOrder(ctx context.Context, id, accountID string) (orderRecord, error) {
	var o orderRecord
	var names string
	var exp, created int64
	err := s.db.QueryRowContext(ctx, `SELECT id, account_id, names, status, expires_at, cert_serial, created_at FROM acme_orders WHERE id = ?`, id).
		Scan(&o.ID, &o.AccountID, &names, &o.Status, &exp, &o.CertSerial, &created)
	if err == sql.ErrNoRows || (err == nil && o.AccountID != accountID) {
		return o, &governance.Error{Kind: governance.KindNotFound, Msg: "order not found"}
	}
	if err != nil {
		return o, err
	}
	json.Unmarshal([]byte(names), &o.Names)
	o.ExpiresAt, o.CreatedAt = time.Unix(0, exp).UTC(), time.Unix(0, created).UTC()
	return o, nil
}

func (s *Server) writeOrder(w http.ResponseWriter, r *http.Request, status int, o orderRecord) {
	body := map[string]any{
		"status":   o.Status,
		"expires":  o.ExpiresAt.Format(time.RFC3339),
		"finalize": s.url("order/" + o.ID + "/finalize"),
	}
	ids := []identifier{}
	authzs := []string{}
	for i, n := range o.Names {
		ids = append(ids, identifier{Type: "dns", Value: n})
		authzs = append(authzs, s.url(fmt.Sprintf("authz/%s/%d", o.ID, i)))
	}
	body["identifiers"], body["authorizations"] = ids, authzs
	if o.CertSerial != "" {
		body["certificate"] = s.url("cert/" + o.CertSerial)
	}
	s.setNonce(w, r)
	w.Header().Set("Location", s.url("order/"+o.ID))
	writeJSON(w, status, body)
}

func (s *Server) newOrder(w http.ResponseWriter, r *http.Request) {
	req, ok := s.authenticate(w, r, byKID)
	if !ok {
		return
	}
	var p struct {
		Identifiers []identifier `json:"identifiers"`
	}
	if err := json.Unmarshal(req.payload, &p); err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed", "invalid payload")
		return
	}
	var names []string
	for _, id := range p.Identifiers {
		if id.Type != "dns" {
			s.problem(w, r, http.StatusBadRequest, "unsupportedIdentifier", "only dns identifiers are supported")
			return
		}
		names = append(names, id.Value)
	}
	names, err := s.gov.AuthorizeOrder(r.Context(), req.account.ID, names)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	b := make([]byte, 12)
	rand.Read(b)
	now := s.clock.Now().UTC()
	o := orderRecord{ID: base64.RawURLEncoding.EncodeToString(b), AccountID: req.account.ID, Names: names, Status: "ready", ExpiresAt: now.Add(orderTTL), CreatedAt: now}
	namesJSON, _ := json.Marshal(names)
	if _, err := s.db.ExecContext(r.Context(), `INSERT INTO acme_orders (id, account_id, names, status, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		o.ID, o.AccountID, string(namesJSON), o.Status, o.ExpiresAt.UnixNano(), now.UnixNano()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeOrder(w, r, http.StatusCreated, o)
}

func (s *Server) order(w http.ResponseWriter, r *http.Request) {
	req, ok := s.authenticate(w, r, byKID)
	if !ok {
		return
	}
	o, err := s.loadOrder(r.Context(), r.PathValue("id"), req.account.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.writeOrder(w, r, http.StatusOK, o)
}

func (s *Server) authz(w http.ResponseWriter, r *http.Request) {
	req, ok := s.authenticate(w, r, byKID)
	if !ok {
		return
	}
	o, err := s.loadOrder(r.Context(), r.PathValue("order"), req.account.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	i, err := strconv.Atoi(r.PathValue("idx"))
	if err != nil || i < 0 || i >= len(o.Names) {
		s.problem(w, r, http.StatusNotFound, "malformed", "authorization not found")
		return
	}
	s.setNonce(w, r)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "valid",
		"expires":    o.ExpiresAt.Format(time.RFC3339),
		"identifier": identifier{Type: "dns", Value: o.Names[i]},
		"challenges": []any{},
	})
}

var errOrderNotReady = errors.New("order not ready")

func (s *Server) finalize(w http.ResponseWriter, r *http.Request) {
	req, ok := s.authenticate(w, r, byKID)
	if !ok {
		return
	}
	o, err := s.loadOrder(r.Context(), r.PathValue("id"), req.account.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if o.Status != "ready" || !s.clock.Now().Before(o.ExpiresAt) {
		s.problem(w, r, http.StatusForbidden, "orderNotReady", "order is not ready for finalization")
		return
	}
	var p struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(req.payload, &p); err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed", "invalid payload")
		return
	}
	csr, err := base64.RawURLEncoding.DecodeString(p.CSR)
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "badCSR", "csr is not base64url")
		return
	}
	cert, err := s.gov.Issue(r.Context(), req.account.ID, o.Names, csr, governance.Order{ID: o.ID, CreatedAt: o.CreatedAt}, originOf(r), func(tx store.DBTX, serial string) error {
		res, err := tx.ExecContext(r.Context(), `UPDATE acme_orders SET status = 'valid', cert_serial = ? WHERE id = ? AND status = 'ready'`, serial, o.ID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return errOrderNotReady
		}
		return nil
	})
	if errors.Is(err, errOrderNotReady) {
		s.problem(w, r, http.StatusForbidden, "orderNotReady", "order is not ready for finalization")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	o.Status, o.CertSerial = "valid", governance.SerialString(cert.SerialNumber)
	s.writeOrder(w, r, http.StatusOK, o)
}

func (s *Server) cert(w http.ResponseWriter, r *http.Request) {
	req, ok := s.authenticate(w, r, byKID)
	if !ok {
		return
	}
	chain, err := s.gov.CertificateChain(r.Context(), req.account.ID, r.PathValue("serial"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.setNonce(w, r)
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	for _, der := range chain {
		pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
}

func (s *Server) revokeCert(w http.ResponseWriter, r *http.Request) {
	req, ok := s.authenticate(w, r, byKID)
	if !ok {
		return
	}
	var p struct {
		Certificate string `json:"certificate"`
		Reason      int    `json:"reason"`
	}
	if err := json.Unmarshal(req.payload, &p); err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed", "invalid payload")
		return
	}
	der, err := base64.RawURLEncoding.DecodeString(p.Certificate)
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed", "certificate is not base64url")
		return
	}
	if err := s.gov.RevokeCertificateAsAccount(r.Context(), req.account.ID, der, p.Reason); err != nil {
		s.fail(w, r, err)
		return
	}
	s.setNonce(w, r)
	w.WriteHeader(http.StatusOK)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
