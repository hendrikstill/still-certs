package governance

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/hendrikstill/still-certs/internal/identity"
)

// Machine is an ACME Account as shown to people: the enrolled workload, how it was enrolled and
// how it last talked to still-certs.
type Machine struct {
	ID           string        `json:"id"`
	GrantID      string        `json:"grantId"`
	Team         string        `json:"team"`
	Status       string        `json:"status"`
	EnrolledAt   time.Time     `json:"enrolledAt"`
	EnrolledBy   string        `json:"enrolledBy"`
	EABKeyID     string        `json:"eabKeyId"`
	EABCreatedAt *time.Time    `json:"eabCreatedAt,omitempty"`
	Thumbprint   string        `json:"thumbprint"`
	Contact      []string      `json:"contact"`
	LastSeenAt   *time.Time    `json:"lastSeenAt,omitempty"`
	LastIP       string        `json:"lastIp"`
	UserAgent    string        `json:"userAgent"`
	Certificates []Certificate `json:"certificates,omitempty"`
}

const machineQuery = `SELECT a.id, a.grant_id, a.status, a.created_at, a.eab_key_id, a.thumbprint, a.contact, a.last_seen_at, a.last_ip, a.user_agent,
	COALESCE(t.created_by, ''), t.created_at
	FROM acme_accounts a LEFT JOIN eab_tokens t ON t.key_id = a.eab_key_id`

func scanMachine(row interface{ Scan(...any) error }) (Machine, error) {
	var m Machine
	var created int64
	var contact string
	var seen, tokenAt sql.NullInt64
	err := row.Scan(&m.ID, &m.GrantID, &m.Status, &created, &m.EABKeyID, &m.Thumbprint, &contact, &seen, &m.LastIP, &m.UserAgent, &m.EnrolledBy, &tokenAt)
	if err != nil {
		return m, err
	}
	m.EnrolledAt, m.LastSeenAt, m.EABCreatedAt = time.Unix(0, created).UTC(), fromUnix(seen), fromUnix(tokenAt)
	m.Contact = []string{}
	json.Unmarshal([]byte(contact), &m.Contact)
	return m, nil
}

// ListMachines returns the ACME Accounts bound to a Grant.
func (s *Service) ListMachines(ctx context.Context, p identity.Principal, grantID string) ([]Machine, error) {
	g, err := s.GetGrant(ctx, p, grantID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, machineQuery+` WHERE a.grant_id = ? ORDER BY a.created_at`, grantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Machine{}
	for rows.Next() {
		m, err := scanMachine(rows)
		if err != nil {
			return nil, err
		}
		m.Team = g.Team
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetMachine returns one ACME Account with its Certificate history, newest first.
func (s *Service) GetMachine(ctx context.Context, p identity.Principal, id string) (Machine, error) {
	m, err := scanMachine(s.db.QueryRowContext(ctx, machineQuery+` WHERE a.id = ?`, id))
	if err == sql.ErrNoRows {
		return m, errf(KindNotFound, "machine %q not found", id)
	}
	if err != nil {
		return m, err
	}
	g, err := s.loadGrant(ctx, s.db, m.GrantID)
	if err != nil {
		return m, err
	}
	if !canRead(p, g.Team) {
		return Machine{}, errf(KindNotFound, "machine %q not found", id)
	}
	m.Team = g.Team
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

// TouchAccount records the latest authenticated contact of an ACME Account.
func (s *Service) TouchAccount(ctx context.Context, id string, c Origin) error {
	_, err := s.db.ExecContext(ctx, `UPDATE acme_accounts SET last_seen_at = ?, last_ip = ?, user_agent = ? WHERE id = ?`, unix(s.clock.Now()), c.IP, c.UserAgent, id)
	return err
}
