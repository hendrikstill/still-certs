package governance

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/hendrikstill/still-certs/internal/identity"
	"github.com/hendrikstill/still-certs/internal/paging"
	"github.com/hendrikstill/still-certs/internal/store"
)

// Machine is an ACME Account as shown to people: the enrolled workload, how it was enrolled and
// how it last talked to still-certs.
type Machine struct {
	ID           string          `json:"id"`
	Label        string          `json:"label"`
	GrantID      string          `json:"grantId"`
	Team         string          `json:"team"`
	Status       string          `json:"status"`
	EnrolledAt   time.Time       `json:"enrolledAt"`
	EnrolledBy   string          `json:"enrolledBy"`
	EABKeyID     string          `json:"eabKeyId"`
	EABCreatedAt *time.Time      `json:"eabCreatedAt,omitempty"`
	Thumbprint   string          `json:"thumbprint"`
	JWK          json.RawMessage `json:"jwk"`
	Contact      []string        `json:"contact"`
	LastSeenAt   *time.Time      `json:"lastSeenAt,omitempty"`
	LastIP       string          `json:"lastIp"`
	UserAgent    string          `json:"userAgent"`
	Certificates []Certificate   `json:"certificates,omitempty"`
}

// machineWithTeam selects a Machine's columns followed by its Grant's Team.
const machineWithTeam = machineColumns + `, g.team` + machineFrom + ` JOIN grants g ON g.id = a.grant_id`

const machineColumns = `SELECT a.id, a.label, a.jwk, a.grant_id, a.status, a.created_at, a.eab_key_id, a.thumbprint, a.contact, a.last_seen_at, a.last_ip, a.user_agent,
	COALESCE(t.created_by, ''), t.created_at`

const machineFrom = `
	FROM acme_accounts a LEFT JOIN eab_tokens t ON t.key_id = a.eab_key_id`

func scanMachine(row scanner) (Machine, error) {
	var m Machine
	var created int64
	var contact, jwk string
	var seen, tokenAt sql.NullInt64
	err := row.Scan(&m.ID, &m.Label, &jwk, &m.GrantID, &m.Status, &created, &m.EABKeyID, &m.Thumbprint, &contact, &seen, &m.LastIP, &m.UserAgent, &m.EnrolledBy, &tokenAt)
	if err != nil {
		return m, err
	}
	m.EnrolledAt, m.LastSeenAt, m.EABCreatedAt = time.Unix(0, created).UTC(), fromUnix(seen), fromUnix(tokenAt)
	m.JWK = json.RawMessage(jwk)
	m.Contact = []string{}
	json.Unmarshal([]byte(contact), &m.Contact)
	return m, nil
}

type MachineFilter struct {
	Grant string
	Team  string
}

// ListMachines returns a page of the ACME Accounts the principal may read, newest first.
func (s *Service) ListMachines(ctx context.Context, p identity.Principal, f MachineFilter, page paging.Request) (paging.Page[Machine], error) {
	var w where
	w.readableTeams(p, "g.team")
	w.addIf(f.Grant, "a.grant_id = ?")
	w.addIf(f.Team, "g.team = ?")
	cond, args, tail := page.SQL("a.created_at", "a.id")
	w.add(cond, args...)
	rows, err := s.db.QueryContext(ctx, machineWithTeam+w.String()+tail, w.args...)
	if err != nil {
		return paging.Page[Machine]{}, err
	}
	defer rows.Close()
	var out []Machine
	for rows.Next() {
		var team string
		m, err := scanMachine(rowWith(rows, &team))
		if err != nil {
			return paging.Page[Machine]{}, err
		}
		m.Team = team
		out = append(out, m)
	}
	return paging.Finish(page, out, func(m Machine) paging.Key { return paging.Key{K: unix(m.EnrolledAt), ID: m.ID} }), rows.Err()
}

// loadMachine returns an ACME Account the principal may read, without its Certificates.
func (s *Service) loadMachine(ctx context.Context, db store.DBTX, p identity.Principal, id string) (Machine, error) {
	var team string
	m, err := scanMachine(rowWith(db.QueryRowContext(ctx, machineWithTeam+` WHERE a.id = ?`, id), &team))
	if err == sql.ErrNoRows || err == nil && !canRead(p, team) {
		return Machine{}, errf(KindNotFound, "machine %q not found", id)
	}
	m.Team = team
	return m, err
}

// GetMachine returns one ACME Account with its Certificate history, newest first.
func (s *Service) GetMachine(ctx context.Context, p identity.Principal, id string) (Machine, error) {
	m, err := s.loadMachine(ctx, s.db, p, id)
	if err != nil {
		return m, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+certColumns+` FROM certificates WHERE account_id = ? ORDER BY issued_at DESC, not_before DESC`, id)
	if err != nil {
		return m, err
	}
	defer rows.Close()
	m.Certificates = []Certificate{}
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return m, err
		}
		m.Certificates = append(m.Certificates, c)
	}
	return m, rows.Err()
}

const maxLabelLength = 200

// LabelMachine sets the free-text label Team members give a Machine to recognise it.
func (s *Service) LabelMachine(ctx context.Context, p identity.Principal, id, label string) (Machine, error) {
	label = strings.TrimSpace(label)
	if len(label) > maxLabelLength {
		return Machine{}, errf(KindInvalid, "label must be at most %d characters", maxLabelLength)
	}
	var m Machine
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if m, err = s.loadMachine(ctx, tx, p, id); err != nil {
			return err
		}
		if !p.MemberOf(m.Team) {
			return errf(KindForbidden, "only members of team %q may label its machines", m.Team)
		}
		m.Label = label
		if _, err := tx.ExecContext(ctx, `UPDATE acme_accounts SET label = ? WHERE id = ?`, label, id); err != nil {
			return err
		}
		return s.audit.Append(ctx, tx, userActor(p), "acme_account.labelled", "grant:"+m.GrantID, map[string]string{"accountId": id, "label": label})
	})
	return m, err
}

type MachineDeactivation struct {
	RevokeCertificates bool   `json:"revokeCertificates"`
	Comment            string `json:"comment"`
}

// DeactivateMachine stops one ACME Account from ordering, optionally revoking its Certificates.
func (s *Service) DeactivateMachine(ctx context.Context, p identity.Principal, id string, d MachineDeactivation) (Machine, error) {
	var m Machine
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if m, err = s.loadMachine(ctx, tx, p, id); err != nil {
			return err
		}
		switch {
		case !p.Approver && !p.MemberOf(m.Team):
			return errf(KindForbidden, "only IT-Security and members of team %q may deactivate its machines", m.Team)
		case m.Status == AccountDeactivated:
			return errf(KindConflict, "machine is already deactivated")
		}
		m.Status = AccountDeactivated
		if _, err := tx.ExecContext(ctx, `UPDATE acme_accounts SET status = ? WHERE id = ?`, m.Status, id); err != nil {
			return err
		}
		if err := s.audit.Append(ctx, tx, userActor(p), "acme_account.deactivated", "grant:"+m.GrantID, map[string]string{"accountId": id, "comment": d.Comment}); err != nil {
			return err
		}
		if !d.RevokeCertificates {
			return nil
		}
		return s.revokeAll(ctx, tx, userActor(p), "machine deactivated", `account_id = ?`, id)
	})
	return m, err
}

// TouchAccount records the latest authenticated contact of an ACME Account.
func (s *Service) TouchAccount(ctx context.Context, id string, c Origin) error {
	_, err := s.db.ExecContext(ctx, `UPDATE acme_accounts SET last_seen_at = ?, last_ip = ?, user_agent = ? WHERE id = ?`, unix(s.clock.Now()), c.IP, c.UserAgent, id)
	return err
}
