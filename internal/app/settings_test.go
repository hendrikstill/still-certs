package app_test

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hendrikstill/still-certs/internal/app"
)

type settingsView struct {
	ReadOnly bool `json:"readOnly"`
	Settings map[string]struct {
		Source string `json:"source"`
		Locked bool   `json:"locked"`
		Value  any    `json:"value"`
	} `json:"settings"`
}

func (e *env) settings() settingsView {
	e.t.Helper()
	var v settingsView
	e.call(e.admin(), "GET", "/api/v1/settings", nil, http.StatusOK, &v)
	return v
}

func TestAdminSetsTheITSecurityMailboxInTheConsole(t *testing.T) {
	e := newEnv(t)
	if s := e.settings().Settings["itSecurityMailbox"]; s.Source != "default" || s.Value != "" {
		t.Fatalf("mailbox before: %+v", s)
	}
	change := map[string]any{"itSecurityMailbox": "itsec@example.corp"}
	e.call(e.approver(), "PATCH", "/api/v1/settings", change, http.StatusForbidden, nil)
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"itSecurityMailbox": "not a mailbox"}, http.StatusUnprocessableEntity, nil)
	e.call(e.admin(), "PATCH", "/api/v1/settings", change, http.StatusOK, nil)

	e.webProfile()
	e.zone("shop.corp", "shop")
	e.requestGrant("shop", "web", "www.shop.corp")
	e.mailTo("itsec@example.corp", "www.shop.corp")

	ev := e.audited("settings.changed", "settings")
	if len(ev) != 1 || ev[0].Actor != "user:adam" {
		t.Fatalf("settings change audit: %+v", ev)
	}
	changes, _ := ev[0].Details["changes"].([]any)
	if len(changes) != 1 || changes[0].(map[string]any)["new"] != "itsec@example.corp" || changes[0].(map[string]any)["old"] != "" {
		t.Errorf("audited changes: %+v", ev[0].Details)
	}

	e.restart()
	if s := e.settings().Settings["itSecurityMailbox"]; s.Source != "console" || s.Value != "itsec@example.corp" {
		t.Errorf("mailbox after restart: %+v", s)
	}
	var auditorView settingsView
	e.call(e.auditor(), "GET", "/api/v1/settings", nil, http.StatusOK, &auditorView)
	e.call(e.member("shop"), "GET", "/api/v1/settings", nil, http.StatusForbidden, nil)
}

func TestSettingsInTheConfigFileAreLockedInTheConsole(t *testing.T) {
	e := newEnv(t, withMailbox)
	if s := e.settings().Settings["itSecurityMailbox"]; s.Source != "file" || !s.Locked || s.Value != "itsec@example.corp" {
		t.Fatalf("file mailbox: %+v", s)
	}
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"itSecurityMailbox": "other@example.corp"}, http.StatusConflict, nil)
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"timeZone": "Europe/Berlin"}, http.StatusOK, nil)
	if s := e.settings().Settings["timeZone"]; s.Source != "console" || s.Locked || s.Value != "Europe/Berlin" {
		t.Errorf("console time zone: %+v", s)
	}

	e.cfg.Console.SettingsReadOnly = true
	e.restart()
	v := e.settings()
	if !v.ReadOnly || !v.Settings["triage"].Locked || v.Settings["timeZone"].Value != "Europe/Berlin" {
		t.Errorf("read-only view: %+v", v)
	}
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"triage": map[string]int{"staleDays": 5}}, http.StatusConflict, nil)
}

// smtpServer is a minimal SMTP server that records the mails it accepts.
type smtpServer struct {
	host string
	port int
	mu   sync.Mutex
	got  []smtpMail
}

type smtpMail struct{ From, To, Data string }

func newSMTPServer(t *testing.T) *smtpServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	a := ln.Addr().(*net.TCPAddr)
	s := &smtpServer{host: a.IP.String(), port: a.Port}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *smtpServer) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	fmt.Fprint(c, "220 fake ESMTP\r\n")
	var m smtpMail
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			m.From = strings.Trim(strings.TrimSpace(line)[10:], "<>")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			m.To = strings.Trim(strings.TrimSpace(line)[8:], "<>")
		case cmd == "DATA":
			fmt.Fprint(c, "354 go ahead\r\n")
			var data strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				data.WriteString(l)
			}
			m.Data = data.String()
			s.mu.Lock()
			s.got = append(s.got, m)
			s.mu.Unlock()
		case cmd == "QUIT":
			fmt.Fprint(c, "221 bye\r\n")
			return
		}
		fmt.Fprint(c, "250 ok\r\n")
	}
}

func (s *smtpServer) mails() []smtpMail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.got)
}

func TestAdminSetsUpSMTPInTheConsoleWithAWriteOnlyPassword(t *testing.T) {
	srv := newSMTPServer(t)
	e := newEnv(t)
	e.mail = nil
	e.restart()
	testMail := map[string]string{"to": "ops@example.corp"}
	e.call(e.admin(), "POST", "/api/v1/notifications/test-mail", testMail, http.StatusConflict, nil)

	smtp := map[string]any{"host": srv.host, "port": srv.port, "from": "still-certs@example.corp", "password": "hunter2"}
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"smtp": map[string]any{"host": srv.host, "port": srv.port}}, http.StatusUnprocessableEntity, nil)
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"smtp": smtp}, http.StatusOK, nil)
	e.call(e.admin(), "POST", "/api/v1/notifications/test-mail", testMail, http.StatusOK, nil)
	if got := srv.mails(); len(got) != 1 || got[0].From != "still-certs@example.corp" || got[0].To != "ops@example.corp" || !strings.Contains(got[0].Data, "Test mail") {
		t.Fatalf("SMTP server got %+v", got)
	}

	// Changing the sender without a password keeps the password.
	delete(smtp, "password")
	smtp["from"] = "certs@example.corp"
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"smtp": smtp}, http.StatusOK, nil)
	e.restart()
	v := e.settings().Settings["smtp"]
	if val := v.Value.(map[string]any); v.Source != "console" || val["passwordSet"] != true || val["from"] != "certs@example.corp" {
		t.Errorf("smtp after restart: %+v", v)
	}
	e.call(e.admin(), "POST", "/api/v1/notifications/test-mail", testMail, http.StatusOK, nil)
	if got := srv.mails(); len(got) != 2 || got[1].From != "certs@example.corp" {
		t.Errorf("SMTP server got %+v", got)
	}

	ev := e.audited("settings.changed", "settings")
	raw, _ := json.Marshal(ev)
	if len(ev) != 2 || strings.Contains(string(raw), "hunter2") || !strings.Contains(string(raw), `"secretChanged":true`) {
		t.Errorf("audit must record the change but not the password: %s", raw)
	}
	var body bytes.Buffer
	json.NewEncoder(&body).Encode(e.settings())
	if strings.Contains(body.String(), "hunter2") {
		t.Error("settings view shows the password")
	}
}

func TestAdminAddsAGlobalWebhookInTheConsole(t *testing.T) {
	siem := newHookReceiver(t)
	e := newEnv(t)
	shop := e.approvedGrant("shop", "shop.corp", "www.shop.corp")
	hook := map[string]any{"name": "siem", "url": siem.url("/in"), "categories": []string{"security"}}
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"webhooks": []any{hook}}, http.StatusUnprocessableEntity, nil)
	hook["secret"] = "s3cret"
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"webhooks": []any{hook}}, http.StatusOK, nil)

	e.eab("shop", shop.ID)
	if h := siem.await(t, "/in", "eab_token.created", 1); !h.signedWith("s3cret") {
		t.Errorf("event not signed with the console secret")
	}

	// Editing the webhook without a secret keeps it.
	delete(hook, "secret")
	hook["categories"] = []string{"security", "warnings"}
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"webhooks": []any{hook}}, http.StatusOK, nil)
	e.restart()
	e.eab("shop", shop.ID)
	if h := siem.await(t, "/in", "eab_token.created", 2); !h.signedWith("s3cret") {
		t.Errorf("secret lost after editing the webhook")
	}
	if w := e.settings().Settings["webhooks"].Value.([]any)[0].(map[string]any); w["secretSet"] != true || w["secret"] != nil {
		t.Errorf("webhook view: %+v", w)
	}
}

func TestTicketsAndTriageThresholdsFromTheConsoleApplyLive(t *testing.T) {
	e := newEnv(t)
	jira := map[string]any{"system": "Jira", "urlTemplate": "https://jira.example.corp/browse/{key}", "keyPattern": "^[A-Z]+-[0-9]+$", "required": true}
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{
		"tickets": jira,
		"triage":  map[string]int{"staleDays": 7, "endingDays": 45},
	}, http.StatusOK, nil)

	var cfg struct {
		Tickets struct {
			System   string `json:"system"`
			Required bool   `json:"required"`
		} `json:"tickets"`
	}
	e.call("", "GET", "/ui/config.json", nil, http.StatusOK, &cfg)
	if cfg.Tickets.System != "Jira" || !cfg.Tickets.Required {
		t.Errorf("ticket config %+v", cfg.Tickets)
	}
	var queues struct {
		Thresholds map[string]int `json:"thresholds"`
	}
	e.call(e.approver(), "GET", "/api/v1/grants/queues", nil, http.StatusOK, &queues)
	if th := queues.Thresholds; th["staleDays"] != 7 || th["endingDays"] != 45 || th["unusedDays"] != 14 || th["idleDays"] != 90 {
		t.Errorf("thresholds %v, want 7/45 and the defaults 14/90", th)
	}

	// Resetting a setting returns it to its default.
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"triage": nil}, http.StatusOK, nil)
	e.call(e.approver(), "GET", "/api/v1/grants/queues", nil, http.StatusOK, &queues)
	if th := queues.Thresholds; th["staleDays"] != 3 || th["endingDays"] != 30 {
		t.Errorf("thresholds after reset %v, want the defaults", th)
	}
	if s := e.settings().Settings["triage"]; s.Source != "default" {
		t.Errorf("triage source after reset %q", s.Source)
	}
}

func TestSettingsExportAsYAMLWithoutSecrets(t *testing.T) {
	e := newEnv(t, withMailbox)
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{
		"timeZone": "Europe/Berlin",
		"smtp":     map[string]any{"host": "mail.example.corp", "port": 25, "from": "certs@example.corp", "password": "hunter2"},
	}, http.StatusOK, nil)
	e.call(e.member("shop"), "GET", "/api/v1/settings/export", nil, http.StatusForbidden, nil)
	var out struct{ YAML string }
	e.call(e.auditor(), "GET", "/api/v1/settings/export", nil, http.StatusOK, &out)
	for _, want := range []string{"timeZone: Europe/Berlin", "host: mail.example.corp", "itSecurityMailbox: itsec@example.corp"} {
		if !strings.Contains(out.YAML, want) {
			t.Errorf("export lacks %q:\n%s", want, out.YAML)
		}
	}
	if strings.Contains(out.YAML, "hunter2") {
		t.Errorf("export contains a secret:\n%s", out.YAML)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte(out.YAML+"keyEncryptionKey: "+base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600)
	cfg, err := app.LoadConfig(path)
	if n := cfg.Notifications; err != nil || n.TimeZone != "Europe/Berlin" || n.SMTP.Host != "mail.example.corp" || n.SMTP.Port != 25 {
		t.Errorf("exported YAML does not load as a config file: %v %+v", err, n)
	}
	// Every setting is exported, so the console can change none once the file is in use.
	if want := []string{"notifications.smtp", "notifications.itSecurityMailbox", "notifications.timeZone", "notifications.webhooks", "tickets", "triage"}; !slices.Equal(cfg.FileSettings, want) {
		t.Errorf("settings in the exported file %v, want %v", cfg.FileSettings, want)
	}
}

func TestASettingPresentButEmptyInTheConfigFileIsLocked(t *testing.T) {
	e := newEnv(t)
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte("notifications:\n  webhooks: []\nkeyEncryptionKey: "+base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0o600)
	file, err := app.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	e.cfg.FileSettings = file.FileSettings
	e.restart()
	if s := e.settings().Settings["webhooks"]; !s.Locked || s.Source != "file" {
		t.Errorf("webhooks %+v, want locked from the file", s)
	}
	hook := map[string]any{"name": "siem", "url": "https://siem.example.corp/in", "secret": "s", "categories": []string{"security"}}
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"webhooks": []any{hook}}, http.StatusConflict, nil)
}

func TestSettingTheDefaultValueInTheConsoleIsKeptAndResetIsAudited(t *testing.T) {
	e := newEnv(t)
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"timeZone": "UTC"}, http.StatusOK, nil)
	e.restart()
	if s := e.settings().Settings["timeZone"]; s.Source != "console" {
		t.Fatalf("time zone source %q, want console", s.Source)
	}
	e.call(e.admin(), "PATCH", "/api/v1/settings", map[string]any{"timeZone": nil}, http.StatusOK, nil)
	e.restart()
	if s := e.settings().Settings["timeZone"]; s.Source != "default" {
		t.Errorf("time zone source after reset %q, want default", s.Source)
	}
	ev := e.audited("settings.changed", "settings")
	raw, _ := json.Marshal(ev)
	if len(ev) != 2 || !strings.Contains(string(raw), `"reset":true`) {
		t.Errorf("want two audited changes, the second a reset: %s", raw)
	}
}
