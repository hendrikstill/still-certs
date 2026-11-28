package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/hendrikstill/still-certs/internal/governance"
	"github.com/hendrikstill/still-certs/internal/notify"
	"github.com/hendrikstill/still-certs/internal/policy"
	"github.com/hendrikstill/still-certs/internal/seal"
)

// setting describes how one setting is read from the file, shown, changed and stored.
// Each function only looks at its own setting's part of Values.
type setting struct {
	key string
	// notification settings live under notifications: in the config file.
	notification bool
	inFile       func(Values) bool
	take         func(dst *Values, src Values)
	view         func(Values) any
	export       func(Values) any
	// secret returns the setting's secrets, to notice that they changed without showing them.
	secret   func(Values) string
	parse    func(raw json.RawMessage, cur Values) (Values, error)
	validate func(Values) (Values, error)
	seal     func(Values, *seal.Sealer) any
	unseal   func([]byte, *seal.Sealer) (Values, error)
}

func (s setting) configPath() string {
	if s.notification {
		return "notifications." + s.key
	}
	return s.key
}

var all = []setting{
	smtpSetting,
	plain("itSecurityMailbox", true, func(v *Values) *string { return &v.ITSecurityMailbox }, nonEmpty, validMailbox),
	plain("timeZone", true, func(v *Values) *string { return &v.TimeZone }, nonEmpty, validTimeZone),
	webhooksSetting,
	plain("tickets", false, func(v *Values) *policy.TicketSystem { return &v.Tickets },
		func(t policy.TicketSystem) bool { return t != policy.TicketSystem{} }, validTickets),
	plain("triage", false, func(v *Values) *governance.Triage { return &v.Triage },
		func(t governance.Triage) bool { return t != governance.Triage{} }, validTriage),
}

// plain is a setting without secrets, stored and shown as its own JSON.
func plain[T any](key string, notification bool, field func(*Values) *T, inFile func(T) bool, validate func(T) (T, error)) setting {
	get := func(v Values) T { return *field(&v) }
	put := func(t T) Values {
		var v Values
		*field(&v) = t
		return v
	}
	decode := func(b []byte) (Values, error) {
		var t T
		err := strictJSON(b, &t)
		return put(t), err
	}
	return setting{
		key:          key,
		notification: notification,
		inFile:       func(v Values) bool { return inFile(get(v)) },
		take:         func(dst *Values, src Values) { *field(dst) = get(src) },
		view:         func(v Values) any { return get(v) },
		export:       func(v Values) any { return get(v) },
		secret:       func(Values) string { return "" },
		parse:        func(raw json.RawMessage, _ Values) (Values, error) { return decode(raw) },
		validate: func(v Values) (Values, error) {
			t, err := validate(get(v))
			return put(t), err
		},
		seal:   func(v Values, _ *seal.Sealer) any { return get(v) },
		unseal: func(b []byte, _ *seal.Sealer) (Values, error) { return decode(b) },
	}
}

func strictJSON(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

func nonEmpty(s string) bool { return s != "" }

func validMailbox(s string) (string, error) {
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" {
		return "", fmt.Errorf("%q is not an e-mail address", s)
	}
	return strings.ToLower(a.Address), nil
}

func validTimeZone(s string) (string, error) {
	if s == "" {
		return "", errors.New("give an IANA time zone such as Europe/Berlin")
	}
	if _, err := time.LoadLocation(s); err != nil {
		return "", fmt.Errorf("unknown time zone %q", s)
	}
	return s, nil
}

func validTickets(t policy.TicketSystem) (policy.TicketSystem, error) {
	if err := t.Validate(); err != nil {
		return t, fmt.Errorf("keyPattern: %w", err)
	}
	if t.URLTemplate != "" && !strings.Contains(t.URLTemplate, "{key}") {
		return t, errors.New("urlTemplate must contain {key}")
	}
	return t, nil
}

func validTriage(t governance.Triage) (governance.Triage, error) {
	for _, d := range []int{t.StaleDays, t.EndingDays, t.UnusedDays, t.IdleDays} {
		if d < 0 || d > 3650 {
			return t, errors.New("thresholds must be between 1 and 3650 days, or 0 for the default")
		}
	}
	return t, nil
}

// ---------- SMTP ----------

type smtpView struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	From        string `json:"from"`
	PasswordSet bool   `json:"passwordSet"`
}

type smtpExport struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port,omitempty"`
	Username string `yaml:"username,omitempty"`
	From     string `yaml:"from"`
}

type smtpInput struct {
	Host     string  `json:"host"`
	Port     int     `json:"port"`
	Username string  `json:"username"`
	From     string  `json:"from"`
	Password *string `json:"password"`
}

type smtpStored struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	From     string `json:"from"`
	Password []byte `json:"password,omitempty"`
}

const (
	sealSMTPPassword = "settings-smtp-password"
	sealWebhook      = "settings-webhook-secret"
)

var smtpSetting = setting{
	key:          "smtp",
	notification: true,
	inFile:       func(v Values) bool { return v.SMTP != notify.SMTPConfig{} },
	take:         func(dst *Values, src Values) { dst.SMTP = src.SMTP },
	view: func(v Values) any {
		c := v.SMTP
		return smtpView{Host: c.Host, Port: c.Port, Username: c.Username, From: c.From, PasswordSet: c.Password != ""}
	},
	export: func(v Values) any {
		c := v.SMTP
		return smtpExport{Host: c.Host, Port: c.Port, Username: c.Username, From: c.From}
	},
	secret: func(v Values) string { return v.SMTP.Password },
	parse: func(raw json.RawMessage, cur Values) (Values, error) {
		var in smtpInput
		if err := strictJSON(raw, &in); err != nil {
			return Values{}, err
		}
		c := notify.SMTPConfig{Host: strings.TrimSpace(in.Host), Port: in.Port, Username: in.Username, From: strings.TrimSpace(in.From), Password: cur.SMTP.Password}
		if in.Password != nil {
			c.Password = *in.Password
		}
		return Values{SMTP: c}, nil
	},
	validate: func(v Values) (Values, error) {
		c := v.SMTP
		switch {
		case c.Host == "" || c.From == "":
			return v, errors.New("host and from are required")
		case c.Port < 0 || c.Port > 65535:
			return v, errors.New("port must be between 1 and 65535")
		}
		if _, err := mail.ParseAddress(c.From); err != nil {
			return v, fmt.Errorf("from %q is not an e-mail address", c.From)
		}
		return v, nil
	},
	seal: func(v Values, s *seal.Sealer) any {
		c := v.SMTP
		out := smtpStored{Host: c.Host, Port: c.Port, Username: c.Username, From: c.From}
		if c.Password != "" {
			out.Password = s.Seal([]byte(c.Password), sealSMTPPassword)
		}
		return out
	},
	unseal: func(b []byte, s *seal.Sealer) (Values, error) {
		var st smtpStored
		if err := json.Unmarshal(b, &st); err != nil {
			return Values{}, err
		}
		c := notify.SMTPConfig{Host: st.Host, Port: st.Port, Username: st.Username, From: st.From}
		if st.Password != nil {
			p, err := s.Open(st.Password, sealSMTPPassword)
			if err != nil {
				return Values{}, err
			}
			c.Password = string(p)
		}
		return Values{SMTP: c}, nil
	},
}

// ---------- global webhooks ----------

type webhookView struct {
	Name       string   `json:"name"`
	URL        string   `json:"url"`
	Categories []string `json:"categories"`
	SecretSet  bool     `json:"secretSet"`
}

type webhookExport struct {
	Name       string   `yaml:"name"`
	URL        string   `yaml:"url"`
	Categories []string `yaml:"categories,flow"`
}

type webhookInput struct {
	Name       string   `json:"name"`
	URL        string   `json:"url"`
	Categories []string `json:"categories"`
	Secret     *string  `json:"secret"`
}

type webhookStored struct {
	Name       string   `json:"name"`
	URL        string   `json:"url"`
	Categories []string `json:"categories"`
	Secret     []byte   `json:"secret"`
}

var webhooksSetting = setting{
	key:          "webhooks",
	notification: true,
	inFile:       func(v Values) bool { return len(v.Webhooks) > 0 },
	take:         func(dst *Values, src Values) { dst.Webhooks = src.Webhooks },
	view: func(v Values) any {
		out := []webhookView{}
		for _, w := range v.Webhooks {
			out = append(out, webhookView{Name: w.Name, URL: w.URL, Categories: w.Categories, SecretSet: w.Secret != ""})
		}
		return out
	},
	export: func(v Values) any {
		out := []webhookExport{}
		for _, w := range v.Webhooks {
			out = append(out, webhookExport{Name: w.Name, URL: w.URL, Categories: w.Categories})
		}
		return out
	},
	secret: func(v Values) string {
		var b strings.Builder
		for _, w := range v.Webhooks {
			b.WriteString(w.Name + "\x00" + w.Secret + "\x00")
		}
		return b.String()
	},
	parse: func(raw json.RawMessage, cur Values) (Values, error) {
		var in []webhookInput
		if err := strictJSON(raw, &in); err != nil {
			return Values{}, err
		}
		out := []notify.WebhookConfig{}
		for _, w := range in {
			c := notify.WebhookConfig{Name: strings.TrimSpace(w.Name), URL: strings.TrimSpace(w.URL), Categories: w.Categories}
			if w.Secret != nil {
				c.Secret = *w.Secret
			} else if i := slices.IndexFunc(cur.Webhooks, func(x notify.WebhookConfig) bool { return x.Name == c.Name }); i >= 0 {
				c.Secret = cur.Webhooks[i].Secret
			}
			out = append(out, c)
		}
		return Values{Webhooks: out}, nil
	},
	validate: func(v Values) (Values, error) {
		seen := map[string]bool{}
		for _, w := range v.Webhooks {
			u, err := url.Parse(w.URL)
			switch {
			case w.Name == "" || seen[w.Name]:
				return v, fmt.Errorf("each webhook needs a unique name, %q is not", w.Name)
			case err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "":
				return v, fmt.Errorf("webhook %s: %q is not an http(s) URL", w.Name, w.URL)
			case w.Secret == "":
				return v, fmt.Errorf("webhook %s needs a secret", w.Name)
			case len(w.Categories) == 0:
				return v, fmt.Errorf("webhook %s needs at least one Notification Category", w.Name)
			}
			for _, c := range w.Categories {
				if !slices.Contains(policy.Categories, c) {
					return v, fmt.Errorf("webhook %s: unknown Notification Category %q", w.Name, c)
				}
			}
			seen[w.Name] = true
		}
		return v, nil
	},
	seal: func(v Values, s *seal.Sealer) any {
		out := []webhookStored{}
		for _, w := range v.Webhooks {
			out = append(out, webhookStored{Name: w.Name, URL: w.URL, Categories: w.Categories, Secret: s.Seal([]byte(w.Secret), sealWebhook)})
		}
		return out
	},
	unseal: func(b []byte, s *seal.Sealer) (Values, error) {
		var st []webhookStored
		if err := json.Unmarshal(b, &st); err != nil {
			return Values{}, err
		}
		out := []notify.WebhookConfig{}
		for _, w := range st {
			secret, err := s.Open(w.Secret, sealWebhook)
			if err != nil {
				return Values{}, err
			}
			out = append(out, notify.WebhookConfig{Name: w.Name, URL: w.URL, Categories: w.Categories, Secret: string(secret)})
		}
		return Values{Webhooks: out}, nil
	},
}
