// Package api is the REST API used by the web UI, the CLI and automation.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/hendrikstill/still-certs/internal/audit"
	"github.com/hendrikstill/still-certs/internal/governance"
	"github.com/hendrikstill/still-certs/internal/identity"
	"github.com/hendrikstill/still-certs/internal/policy"
)

type API struct {
	gov   *governance.Service
	auth  *identity.Authenticator
	audit *audit.Log
	mux   *http.ServeMux
}

type handlerFunc func(r *http.Request, p identity.Principal) (int, any, error)

func New(gov *governance.Service, auth *identity.Authenticator, log *audit.Log) *API {
	a := &API{gov: gov, auth: auth, audit: log, mux: http.NewServeMux()}
	a.handle("GET /api/v1/me", a.me)
	a.handle("GET /api/v1/profiles", a.listProfiles)
	a.handle("POST /api/v1/profiles", a.createProfile)
	a.handle("POST /api/v1/zones", a.assignZone)
	a.handle("GET /api/v1/zones", a.listZones)
	a.handle("GET /api/v1/grants", a.listGrants)
	a.handle("POST /api/v1/grants", a.requestGrant)
	a.handle("GET /api/v1/grants/{id}", a.getGrant)
	a.handle("POST /api/v1/grants/{id}/approve", a.approveGrant)
	a.handle("POST /api/v1/grants/{id}/reject", a.rejectGrant)
	a.handle("POST /api/v1/grants/{id}/revoke", a.revokeGrant)
	a.handle("POST /api/v1/grants/{id}/eab-tokens", a.createEABToken)
	a.handle("GET /api/v1/grants/{id}/certificates", a.listCertificates)
	a.handle("GET /api/v1/grants/{id}/accounts", a.listMachines)
	a.handle("GET /api/v1/accounts/{id}", a.getMachine)
	a.handle("GET /api/v1/certificates/{serial}", a.getCertificate)
	a.mux.HandleFunc("GET /api/v1/certificates/{serial}/download", a.downloadCertificate)
	a.handle("POST /api/v1/certificates/{serial}/revoke", a.revokeCertificate)
	a.handle("GET /api/v1/audit", a.listAudit)
	a.handle("GET /api/v1/audit/verify", a.verifyAudit)
	return a
}

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) { a.mux.ServeHTTP(w, r) }

func (a *API) handle(pattern string, h handlerFunc) {
	a.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		p, ok := a.authenticate(w, r)
		if !ok {
			return
		}
		status, body, err := h(r, p)
		if err != nil {
			writeError(w, r, err)
			return
		}
		writeJSON(w, status, body)
	})
}

// authenticate answers 401 itself when the request carries no valid ID token.
func (a *API) authenticate(w http.ResponseWriter, r *http.Request) (identity.Principal, bool) {
	p, err := a.auth.Authenticate(r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, errorBody{"authentication required"})
		return p, false
	}
	return p, true
}

type errorBody struct {
	Error string `json:"error"`
}

var errBadBody = errors.New("invalid JSON body")

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status := map[governance.Kind]int{
		governance.KindInvalid:   http.StatusUnprocessableEntity,
		governance.KindNotFound:  http.StatusNotFound,
		governance.KindForbidden: http.StatusForbidden,
		governance.KindConflict:  http.StatusConflict,
	}[governance.KindOf(err)]
	switch {
	case errors.Is(err, errBadBody):
		status = http.StatusBadRequest
	case status == 0:
		slog.Error("api request failed", "path", r.URL.Path, "err", err)
		writeJSON(w, http.StatusInternalServerError, errorBody{"internal error"})
		return
	}
	writeJSON(w, status, errorBody{err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// decode reads an optional JSON body into v.
func decode(r *http.Request, v any) error {
	err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(v)
	if err != nil && !errors.Is(err, io.EOF) {
		return errBadBody
	}
	return nil
}

type me struct {
	Subject  string   `json:"subject"`
	Teams    []string `json:"teams"`
	Approver bool     `json:"approver"`
	Auditor  bool     `json:"auditor"`
	Admin    bool     `json:"admin"`
}

func (a *API) me(r *http.Request, p identity.Principal) (int, any, error) {
	teams := p.Teams
	if teams == nil {
		teams = []string{}
	}
	return http.StatusOK, me{p.Subject, teams, p.Approver, p.Auditor, p.Admin}, nil
}

func (a *API) listProfiles(r *http.Request, p identity.Principal) (int, any, error) {
	profs, err := a.gov.ListProfiles(r.Context())
	return http.StatusOK, profs, err
}

func (a *API) listGrants(r *http.Request, p identity.Principal) (int, any, error) {
	gs, err := a.gov.ListGrants(r.Context(), p, r.URL.Query().Get("status"))
	return http.StatusOK, gs, err
}

func (a *API) createProfile(r *http.Request, p identity.Principal) (int, any, error) {
	var prof policy.Profile
	if err := decode(r, &prof); err != nil {
		return 0, nil, err
	}
	prof, err := a.gov.CreateProfile(r.Context(), p, prof)
	return http.StatusCreated, prof, err
}

func (a *API) assignZone(r *http.Request, p identity.Principal) (int, any, error) {
	var z governance.Zone
	if err := decode(r, &z); err != nil {
		return 0, nil, err
	}
	z, err := a.gov.AssignZone(r.Context(), p, z.Name, z.Team)
	return http.StatusCreated, z, err
}

func (a *API) listZones(r *http.Request, p identity.Principal) (int, any, error) {
	zones, err := a.gov.ListZones(r.Context(), p)
	return http.StatusOK, zones, err
}

func (a *API) requestGrant(r *http.Request, p identity.Principal) (int, any, error) {
	var req governance.GrantRequest
	if err := decode(r, &req); err != nil {
		return 0, nil, err
	}
	g, err := a.gov.RequestGrant(r.Context(), p, req)
	return http.StatusCreated, g, err
}

func (a *API) getGrant(r *http.Request, p identity.Principal) (int, any, error) {
	g, err := a.gov.GetGrant(r.Context(), p, r.PathValue("id"))
	return http.StatusOK, g, err
}

func (a *API) approveGrant(r *http.Request, p identity.Principal) (int, any, error) {
	var d governance.Decision
	if err := decode(r, &d); err != nil {
		return 0, nil, err
	}
	g, err := a.gov.ApproveGrant(r.Context(), p, r.PathValue("id"), d)
	return http.StatusOK, g, err
}

func (a *API) rejectGrant(r *http.Request, p identity.Principal) (int, any, error) {
	var d governance.Decision
	if err := decode(r, &d); err != nil {
		return 0, nil, err
	}
	g, err := a.gov.RejectGrant(r.Context(), p, r.PathValue("id"), d)
	return http.StatusOK, g, err
}

func (a *API) revokeGrant(r *http.Request, p identity.Principal) (int, any, error) {
	var rev governance.GrantRevocation
	if err := decode(r, &rev); err != nil {
		return 0, nil, err
	}
	g, err := a.gov.RevokeGrant(r.Context(), p, r.PathValue("id"), rev)
	return http.StatusOK, g, err
}

func (a *API) createEABToken(r *http.Request, p identity.Principal) (int, any, error) {
	tok, err := a.gov.CreateEABToken(r.Context(), p, r.PathValue("id"))
	return http.StatusCreated, tok, err
}

func (a *API) listCertificates(r *http.Request, p identity.Principal) (int, any, error) {
	certs, err := a.gov.ListCertificates(r.Context(), p, r.PathValue("id"))
	return http.StatusOK, certs, err
}

func (a *API) listMachines(r *http.Request, p identity.Principal) (int, any, error) {
	ms, err := a.gov.ListMachines(r.Context(), p, r.PathValue("id"))
	return http.StatusOK, ms, err
}

func (a *API) getMachine(r *http.Request, p identity.Principal) (int, any, error) {
	m, err := a.gov.GetMachine(r.Context(), p, r.PathValue("id"))
	return http.StatusOK, m, err
}

func (a *API) getCertificate(r *http.Request, p identity.Principal) (int, any, error) {
	c, err := a.gov.GetCertificate(r.Context(), p, r.PathValue("serial"))
	return http.StatusOK, c, err
}

func (a *API) downloadCertificate(w http.ResponseWriter, r *http.Request) {
	p, ok := a.authenticate(w, r)
	if !ok {
		return
	}
	d, err := a.gov.DownloadCertificate(r.Context(), p, r.PathValue("serial"), r.URL.Query().Get("format"))
	if err != nil {
		writeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", d.ContentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+d.Filename+`"`)
	w.Write(d.Body)
}

func (a *API) revokeCertificate(r *http.Request, p identity.Principal) (int, any, error) {
	var rev governance.CertificateRevocation
	if err := decode(r, &rev); err != nil {
		return 0, nil, err
	}
	c, err := a.gov.RevokeCertificateAsUser(r.Context(), p, r.PathValue("serial"), rev)
	return http.StatusOK, c, err
}

func canAudit(p identity.Principal) bool { return p.Auditor || p.Approver || p.Admin }

func (a *API) listAudit(r *http.Request, p identity.Principal) (int, any, error) {
	if !canAudit(p) {
		return 0, nil, &governance.Error{Kind: governance.KindForbidden, Msg: "audit log is restricted to Auditors, IT-Security and Admins"}
	}
	events, err := a.audit.List(r.Context())
	return http.StatusOK, events, err
}

func (a *API) verifyAudit(r *http.Request, p identity.Principal) (int, any, error) {
	if !canAudit(p) {
		return 0, nil, &governance.Error{Kind: governance.KindForbidden, Msg: "audit log is restricted to Auditors, IT-Security and Admins"}
	}
	v, err := a.audit.Verify(r.Context())
	return http.StatusOK, v, err
}
