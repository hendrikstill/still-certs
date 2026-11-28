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
	"github.com/hendrikstill/still-certs/internal/notify"
	"github.com/hendrikstill/still-certs/internal/paging"
	"github.com/hendrikstill/still-certs/internal/policy"
	"github.com/hendrikstill/still-certs/internal/settings"
)

type API struct {
	gov      *governance.Service
	settings *settings.Service
	notify   *notify.Notifier
	auth     *identity.Authenticator
	audit    *audit.Log
	mux      *http.ServeMux
}

type handlerFunc func(r *http.Request, p identity.Principal) (int, any, error)

func New(gov *governance.Service, auth *identity.Authenticator, log *audit.Log, n *notify.Notifier, set *settings.Service) *API {
	a := &API{gov: gov, settings: set, notify: n, auth: auth, audit: log, mux: http.NewServeMux()}
	a.handle("GET /api/v1/settings", a.getSettings)
	a.handle("PATCH /api/v1/settings", a.updateSettings)
	a.handle("GET /api/v1/settings/export", a.exportSettings)
	a.handle("GET /api/v1/notifications/deliveries", a.listDeliveries)
	a.handle("POST /api/v1/notifications/deliveries/{id}/resend", a.resendDelivery)
	a.handle("POST /api/v1/notifications/test-mail", a.sendTestMail)
	a.handle("GET /api/v1/me", a.me)
	a.handle("GET /api/v1/me/notifications", a.mySubscription)
	a.handle("PUT /api/v1/me/notifications", a.setMySubscription)
	a.handle("GET /api/v1/profiles", a.listProfiles)
	a.handle("POST /api/v1/profiles", a.createProfile)
	a.handle("GET /api/v1/teams", a.listTeams)
	a.handle("POST /api/v1/teams", a.registerTeam)
	a.handle("GET /api/v1/teams/{id}", a.getTeam)
	a.handle("PUT /api/v1/teams/{id}", a.updateTeam)
	a.handle("PUT /api/v1/teams/{id}/notification-addresses", a.setTeamAddresses)
	a.handle("PUT /api/v1/teams/{id}/webhook", a.setTeamWebhook)
	a.handle("POST /api/v1/teams/{id}/webhook/rotate", a.rotateTeamWebhook)
	a.handle("DELETE /api/v1/teams/{id}/webhook", a.removeTeamWebhook)
	a.handle("POST /api/v1/teams/{id}/archive", a.archiveTeam)
	a.handle("POST /api/v1/zones", a.assignZone)
	a.handle("GET /api/v1/zones", a.listZones)
	a.handle("GET /api/v1/grants", a.listGrants)
	a.handle("POST /api/v1/grants", a.requestGrant)
	a.handle("GET /api/v1/grants/queues", a.grantQueues)
	a.handle("POST /api/v1/grants/bulk", a.bulkGrants)
	a.handle("POST /api/v1/grants/notice", a.notifyTeams)
	a.handle("GET /api/v1/grants/{id}", a.getGrant)
	a.handle("PATCH /api/v1/grants/{id}/notification-addresses", a.setNotificationCategories)
	a.handle("POST /api/v1/grants/{id}/approve", a.approveGrant)
	a.handle("POST /api/v1/grants/{id}/reject", a.rejectGrant)
	a.handle("POST /api/v1/grants/{id}/revoke", a.revokeGrant)
	a.handle("POST /api/v1/grants/{id}/eab-tokens", a.createEABToken)
	a.handle("GET /api/v1/grants/{id}/eab-tokens", a.listEABTokens)
	a.handle("POST /api/v1/grants/{id}/eab-tokens/{keyId}/revoke", a.revokeEABToken)
	a.handle("GET /api/v1/grants/{id}/activity", a.grantActivity)
	a.handle("GET /api/v1/certificates", a.listCertificates)
	a.handle("GET /api/v1/machines", a.listMachines)
	a.handle("GET /api/v1/machines/{id}", a.getMachine)
	a.handle("PATCH /api/v1/machines/{id}", a.labelMachine)
	a.handle("POST /api/v1/machines/{id}/deactivate", a.deactivateMachine)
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
	switch {
	case errors.Is(err, identity.ErrGroupOverage):
		writeJSON(w, http.StatusUnauthorized, errorBody{err.Error()})
		return p, false
	case errors.Is(err, identity.ErrUnauthenticated):
		writeJSON(w, http.StatusUnauthorized, errorBody{"authentication required"})
		return p, false
	case err != nil:
		writeError(w, r, err)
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
	case errors.Is(err, paging.ErrInvalid):
		status = http.StatusUnprocessableEntity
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

func pageOf(r *http.Request) (paging.Request, error) {
	return paging.Parse(r.URL.Query().Get("limit"), r.URL.Query().Get("cursor"))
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
	Subject    string   `json:"subject"`
	Teams      []string `json:"teams"`
	AdminTeams []string `json:"adminTeams"`
	Approver   bool     `json:"approver"`
	Auditor    bool     `json:"auditor"`
	Admin      bool     `json:"admin"`
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (a *API) me(r *http.Request, p identity.Principal) (int, any, error) {
	return http.StatusOK, me{p.Subject, nonNil(p.Teams), nonNil(p.AdminTeams), p.Approver, p.Auditor, p.Admin}, nil
}

func (a *API) registerTeam(r *http.Request, p identity.Principal) (int, any, error) {
	var t governance.Team
	if err := decode(r, &t); err != nil {
		return 0, nil, err
	}
	t, err := a.gov.RegisterTeam(r.Context(), p, t)
	return http.StatusCreated, t, err
}

func (a *API) updateTeam(r *http.Request, p identity.Principal) (int, any, error) {
	var t governance.Team
	if err := decode(r, &t); err != nil {
		return 0, nil, err
	}
	t, err := a.gov.UpdateTeam(r.Context(), p, r.PathValue("id"), t)
	return http.StatusOK, t, err
}

func (a *API) listTeams(r *http.Request, p identity.Principal) (int, any, error) {
	teams, err := a.gov.ListTeams(r.Context(), p)
	return http.StatusOK, paging.All(teams), err
}

func (a *API) getTeam(r *http.Request, p identity.Principal) (int, any, error) {
	t, err := a.gov.GetTeam(r.Context(), p, r.PathValue("id"))
	return http.StatusOK, t, err
}

func (a *API) setTeamAddresses(r *http.Request, p identity.Principal) (int, any, error) {
	var body struct {
		Addresses []policy.NotificationAddress `json:"addresses"`
	}
	if err := decode(r, &body); err != nil {
		return 0, nil, err
	}
	t, err := a.gov.SetDefaultNotificationAddresses(r.Context(), p, r.PathValue("id"), body.Addresses)
	return http.StatusOK, t, err
}

func (a *API) listDeliveries(r *http.Request, p identity.Principal) (int, any, error) {
	if !p.Admin && !p.Auditor {
		return 0, nil, &governance.Error{Kind: governance.KindForbidden, Msg: "deliveries are restricted to Admins and Auditors"}
	}
	page, err := pageOf(r)
	if err != nil {
		return 0, nil, err
	}
	ds, err := a.notify.Deliveries(r.Context(), r.URL.Query().Get("status"), page)
	return http.StatusOK, ds, err
}

func (a *API) resendDelivery(r *http.Request, p identity.Principal) (int, any, error) {
	if !p.Admin {
		return 0, nil, &governance.Error{Kind: governance.KindForbidden, Msg: "only Admins may resend deliveries"}
	}
	return http.StatusOK, struct{}{}, a.notify.Resend(r.Context(), "user:"+p.Subject, r.PathValue("id"))
}

func (a *API) getSettings(r *http.Request, p identity.Principal) (int, any, error) {
	v, err := a.settings.View(p)
	return http.StatusOK, v, err
}

func (a *API) updateSettings(r *http.Request, p identity.Principal) (int, any, error) {
	var patch map[string]json.RawMessage
	if err := decode(r, &patch); err != nil {
		return 0, nil, err
	}
	v, err := a.settings.Update(r.Context(), p, patch)
	return http.StatusOK, v, err
}

func (a *API) exportSettings(r *http.Request, p identity.Principal) (int, any, error) {
	y, err := a.settings.Export(p)
	return http.StatusOK, map[string]string{"yaml": y}, err
}

func (a *API) sendTestMail(r *http.Request, p identity.Principal) (int, any, error) {
	if !p.Admin {
		return 0, nil, &governance.Error{Kind: governance.KindForbidden, Msg: "only Admins may send test mails"}
	}
	var body struct {
		To string `json:"to"`
	}
	if err := decode(r, &body); err != nil {
		return 0, nil, err
	}
	if body.To == "" {
		body.To = p.Email
	}
	err := a.notify.SendTestMail(r.Context(), "user:"+p.Subject, body.To)
	if errors.Is(err, notify.ErrMailFailed) {
		return http.StatusBadGateway, errorBody{err.Error()}, nil
	}
	return http.StatusOK, map[string]string{"to": body.To}, err
}

func (a *API) mySubscription(r *http.Request, p identity.Principal) (int, any, error) {
	sub, err := a.gov.MySubscription(r.Context(), p)
	return http.StatusOK, sub, err
}

func (a *API) setMySubscription(r *http.Request, p identity.Principal) (int, any, error) {
	var body governance.Subscription
	if err := decode(r, &body); err != nil {
		return 0, nil, err
	}
	sub, err := a.gov.SetMySubscription(r.Context(), p, body)
	return http.StatusOK, sub, err
}

func (a *API) setTeamWebhook(r *http.Request, p identity.Principal) (int, any, error) {
	var body struct {
		URL        string   `json:"url"`
		Categories []string `json:"categories"`
	}
	if err := decode(r, &body); err != nil {
		return 0, nil, err
	}
	w, err := a.gov.SetTeamWebhook(r.Context(), p, r.PathValue("id"), body.URL, body.Categories)
	return http.StatusOK, w, err
}

func (a *API) rotateTeamWebhook(r *http.Request, p identity.Principal) (int, any, error) {
	w, err := a.gov.RotateTeamWebhookSecret(r.Context(), p, r.PathValue("id"))
	return http.StatusOK, w, err
}

func (a *API) removeTeamWebhook(r *http.Request, p identity.Principal) (int, any, error) {
	if err := a.gov.RemoveTeamWebhook(r.Context(), p, r.PathValue("id")); err != nil {
		return 0, nil, err
	}
	return a.getTeam(r, p)
}

func (a *API) archiveTeam(r *http.Request, p identity.Principal) (int, any, error) {
	t, err := a.gov.ArchiveTeam(r.Context(), p, r.PathValue("id"))
	return http.StatusOK, t, err
}

func (a *API) listProfiles(r *http.Request, p identity.Principal) (int, any, error) {
	profs, err := a.gov.ListProfiles(r.Context())
	return http.StatusOK, paging.All(profs), err
}

func (a *API) listGrants(r *http.Request, p identity.Principal) (int, any, error) {
	page, err := pageOf(r)
	if err != nil {
		return 0, nil, err
	}
	q := r.URL.Query()
	gs, err := a.gov.ListGrants(r.Context(), p, governance.GrantFilter{Status: q.Get("status"), Team: q.Get("team"), Queue: q.Get("queue"), Q: q.Get("q")}, page)
	return http.StatusOK, gs, err
}

func (a *API) grantQueues(r *http.Request, p identity.Principal) (int, any, error) {
	counts, err := a.gov.GrantQueueCounts(r.Context(), p)
	return http.StatusOK, counts, err
}

func (a *API) bulkGrants(r *http.Request, p identity.Principal) (int, any, error) {
	var b governance.BulkAction
	if err := decode(r, &b); err != nil {
		return 0, nil, err
	}
	results, err := a.gov.BulkGrants(r.Context(), p, b)
	return http.StatusOK, map[string]any{"results": results}, err
}

func (a *API) notifyTeams(r *http.Request, p identity.Principal) (int, any, error) {
	var n governance.Notice
	if err := decode(r, &n); err != nil {
		return 0, nil, err
	}
	results, err := a.gov.NotifyTeams(r.Context(), p, n)
	return http.StatusOK, map[string]any{"results": results}, err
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
	return http.StatusOK, paging.All(zones), err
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

func (a *API) setNotificationCategories(r *http.Request, p identity.Principal) (int, any, error) {
	var body struct {
		Addresses []policy.NotificationAddress `json:"notificationAddresses"`
	}
	if err := decode(r, &body); err != nil {
		return 0, nil, err
	}
	g, err := a.gov.SetNotificationCategories(r.Context(), p, r.PathValue("id"), body.Addresses)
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

func (a *API) grantActivity(r *http.Request, p identity.Principal) (int, any, error) {
	page, err := pageOf(r)
	if err != nil {
		return 0, nil, err
	}
	events, err := a.gov.GrantActivity(r.Context(), p, r.PathValue("id"), page)
	return http.StatusOK, events, err
}

func (a *API) listEABTokens(r *http.Request, p identity.Principal) (int, any, error) {
	tokens, err := a.gov.OutstandingEABTokens(r.Context(), p, r.PathValue("id"))
	return http.StatusOK, paging.All(tokens), err
}

func (a *API) revokeEABToken(r *http.Request, p identity.Principal) (int, any, error) {
	var body struct {
		Comment string `json:"comment"`
	}
	if err := decode(r, &body); err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, a.gov.RevokeEABToken(r.Context(), p, r.PathValue("id"), r.PathValue("keyId"), body.Comment)
}

func (a *API) createEABToken(r *http.Request, p identity.Principal) (int, any, error) {
	tok, err := a.gov.CreateEABToken(r.Context(), p, r.PathValue("id"))
	return http.StatusCreated, tok, err
}

func (a *API) listCertificates(r *http.Request, p identity.Principal) (int, any, error) {
	page, err := pageOf(r)
	if err != nil {
		return 0, nil, err
	}
	q := r.URL.Query()
	certs, err := a.gov.ListCertificates(r.Context(), p, governance.CertificateFilter{Grant: q.Get("grant"), Machine: q.Get("machine"), Team: q.Get("team")}, page)
	return http.StatusOK, certs, err
}

func (a *API) listMachines(r *http.Request, p identity.Principal) (int, any, error) {
	page, err := pageOf(r)
	if err != nil {
		return 0, nil, err
	}
	q := r.URL.Query()
	ms, err := a.gov.ListMachines(r.Context(), p, governance.MachineFilter{Grant: q.Get("grant"), Team: q.Get("team")}, page)
	return http.StatusOK, ms, err
}

func (a *API) getMachine(r *http.Request, p identity.Principal) (int, any, error) {
	m, err := a.gov.GetMachine(r.Context(), p, r.PathValue("id"))
	return http.StatusOK, m, err
}

func (a *API) labelMachine(r *http.Request, p identity.Principal) (int, any, error) {
	var body struct {
		Label string `json:"label"`
	}
	if err := decode(r, &body); err != nil {
		return 0, nil, err
	}
	m, err := a.gov.LabelMachine(r.Context(), p, r.PathValue("id"), body.Label)
	return http.StatusOK, m, err
}

func (a *API) deactivateMachine(r *http.Request, p identity.Principal) (int, any, error) {
	var d governance.MachineDeactivation
	if err := decode(r, &d); err != nil {
		return 0, nil, err
	}
	m, err := a.gov.DeactivateMachine(r.Context(), p, r.PathValue("id"), d)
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
	page, err := pageOf(r)
	if err != nil {
		return 0, nil, err
	}
	events, err := a.audit.List(r.Context(), page, "")
	return http.StatusOK, events, err
}

func (a *API) verifyAudit(r *http.Request, p identity.Principal) (int, any, error) {
	if !canAudit(p) {
		return 0, nil, &governance.Error{Kind: governance.KindForbidden, Msg: "audit log is restricted to Auditors, IT-Security and Admins"}
	}
	v, err := a.audit.Verify(r.Context())
	return http.StatusOK, v, err
}
