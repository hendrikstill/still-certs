package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func openPostgres(ctx context.Context, url string) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("database URL: %w", err)
	}
	db := sql.OpenDB(pgConnector{stdlib.GetConnector(*cfg)})
	var version string
	if err := db.QueryRowContext(ctx, `SELECT version()`).Scan(&version); err != nil {
		db.Close()
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	slog.Info("database", "server", strings.Join(strings.Fields(version)[:min(2, len(strings.Fields(version)))], " "))
	if err := migratePostgres(ctx, db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	return db, nil
}

func isPostgres(db *sql.DB) bool {
	_, ok := db.Driver().(pgDriver)
	return ok
}

// retryable reports a transaction the database aborted to keep it serializable, or a deadlock.
// Both succeed when run again.
func retryable(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && (pe.Code == "40001" || pe.Code == "40P01")
}

// pgConnector hands out pgx connections that accept ? placeholders, so queries are shared with SQLite.
type pgConnector struct{ c driver.Connector }

func (p pgConnector) Connect(ctx context.Context) (driver.Conn, error) {
	c, err := p.c.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &pgConn{c.(*stdlib.Conn)}, nil
}
func (pgConnector) Driver() driver.Driver { return pgDriver{} }

type pgDriver struct{}

func (pgDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("open PostgreSQL through store.Open")
}

type pgConn struct{ *stdlib.Conn }

func (c *pgConn) Prepare(q string) (driver.Stmt, error) { return c.Conn.Prepare(rebind(q)) }
func (c *pgConn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	return c.Conn.PrepareContext(ctx, rebind(q))
}
func (c *pgConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	return c.Conn.ExecContext(ctx, rebind(q), args)
}
func (c *pgConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	return c.Conn.QueryContext(ctx, rebind(q), args)
}

// rebind turns ? placeholders into $1, $2, … and ?N into $N, and leaves string literals, quoted identifiers and comments alone.
func rebind(q string) string {
	if !strings.Contains(q, "?") {
		return q
	}
	var b strings.Builder
	n := 0
	for i := 0; i < len(q); i++ {
		switch ch := q[i]; {
		case ch == '\'' || ch == '"':
			j := i + 1
			for j < len(q) && q[j] != ch {
				j++
			}
			b.WriteString(q[i:min(j+1, len(q))])
			i = j
		case ch == '-' && i+1 < len(q) && q[i+1] == '-':
			j := strings.IndexByte(q[i:], '\n')
			if j < 0 {
				j = len(q) - i
			}
			b.WriteString(q[i : i+j])
			i += j - 1
		case ch == '?' && i+1 < len(q) && q[i+1] >= '0' && q[i+1] <= '9':
			// numbered ?NNN keeps its number
			b.WriteByte('$')
		case ch == '?':
			n++
			b.WriteString("$" + strconv.Itoa(n))
		default:
			b.WriteByte(ch)
		}
	}
	return b.String()
}

// postgresMigrations hold the PostgreSQL and CockroachDB schema; schema_version counts the applied ones.
// Append only, never edit, and keep the tables in step with sqliteMigrations (TestSchemasMatch).
// Each step must be safe to run twice, because nodes starting together run them concurrently.
var postgresMigrations = []string{
	`CREATE TABLE IF NOT EXISTS ca_state (
		id BIGINT PRIMARY KEY CHECK (id = 1),
		root_pem TEXT NOT NULL,
		issuing_pem TEXT NOT NULL,
		issuing_key_sealed BYTEA NOT NULL
	);
	CREATE TABLE IF NOT EXISTS audit_events (
		seq BIGINT PRIMARY KEY,
		time TEXT NOT NULL,
		actor TEXT NOT NULL,
		action TEXT NOT NULL,
		subject TEXT NOT NULL,
		details TEXT NOT NULL,
		prev_hash TEXT NOT NULL,
		hash TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS profiles (
		name TEXT PRIMARY KEY,
		spec TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS zones (
		name TEXT PRIMARY KEY,
		team TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS teams (
		id TEXT PRIMARY KEY,
		display_name TEXT NOT NULL,
		member_group TEXT NOT NULL DEFAULT '',
		admin_group TEXT NOT NULL DEFAULT '',
		default_addresses TEXT NOT NULL DEFAULT '[]',
		created_at BIGINT NOT NULL,
		archived_at BIGINT
	);
	CREATE TABLE IF NOT EXISTS team_members_seen (
		team TEXT NOT NULL REFERENCES teams(id),
		subject TEXT NOT NULL,
		last_seen_at BIGINT NOT NULL,
		PRIMARY KEY (team, subject)
	);
	CREATE TABLE IF NOT EXISTS grants (
		id TEXT PRIMARY KEY,
		team TEXT NOT NULL,
		names TEXT NOT NULL,
		profile TEXT NOT NULL REFERENCES profiles(name),
		status TEXT NOT NULL,
		requested_by TEXT NOT NULL,
		decided_by TEXT NOT NULL DEFAULT '',
		comment TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL,
		approved_at BIGINT,
		expires_at BIGINT,
		common_name TEXT NOT NULL DEFAULT '',
		organization TEXT NOT NULL DEFAULT '',
		contacts TEXT NOT NULL DEFAULT '[]',
		tickets TEXT NOT NULL DEFAULT '[]',
		justification TEXT NOT NULL DEFAULT '',
		decided_at BIGINT,
		revoked_at BIGINT
	);
	CREATE TABLE IF NOT EXISTS eab_tokens (
		key_id TEXT PRIMARY KEY,
		grant_id TEXT NOT NULL REFERENCES grants(id),
		hmac_sealed BYTEA NOT NULL,
		expires_at BIGINT NOT NULL,
		used_at BIGINT,
		created_by TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0,
		revoked_at BIGINT,
		-- mirrors SQLite's implicit rowid: the tie-break for tokens created in the same instant
		rowid BIGINT GENERATED BY DEFAULT AS IDENTITY
	);
	CREATE TABLE IF NOT EXISTS acme_accounts (
		id TEXT PRIMARY KEY,
		thumbprint TEXT NOT NULL UNIQUE,
		jwk TEXT NOT NULL,
		grant_id TEXT NOT NULL REFERENCES grants(id),
		status TEXT NOT NULL,
		created_at BIGINT NOT NULL,
		eab_key_id TEXT NOT NULL DEFAULT '',
		contact TEXT NOT NULL DEFAULT '[]',
		last_seen_at BIGINT,
		last_ip TEXT NOT NULL DEFAULT '',
		user_agent TEXT NOT NULL DEFAULT '',
		label TEXT NOT NULL DEFAULT ''
	);
	CREATE TABLE IF NOT EXISTS certificates (
		serial TEXT PRIMARY KEY,
		grant_id TEXT NOT NULL REFERENCES grants(id),
		account_id TEXT NOT NULL REFERENCES acme_accounts(id),
		names TEXT NOT NULL,
		not_before BIGINT NOT NULL,
		not_after BIGINT NOT NULL,
		der BYTEA NOT NULL,
		revoked_at BIGINT,
		reason BIGINT NOT NULL DEFAULT 0,
		order_id TEXT NOT NULL DEFAULT '',
		order_created_at BIGINT NOT NULL DEFAULT 0,
		issued_at BIGINT NOT NULL DEFAULT 0,
		renewal_of TEXT NOT NULL DEFAULT '',
		source_ip TEXT NOT NULL DEFAULT '',
		user_agent TEXT NOT NULL DEFAULT ''
	);
	CREATE TABLE IF NOT EXISTS acme_orders (
		id TEXT PRIMARY KEY,
		account_id TEXT NOT NULL REFERENCES acme_accounts(id),
		names TEXT NOT NULL,
		status TEXT NOT NULL,
		expires_at BIGINT NOT NULL,
		cert_serial TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0
	);
	CREATE TABLE IF NOT EXISTS acme_nonces (
		value TEXT PRIMARY KEY,
		expires_at BIGINT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS notify_cursor (
		id BIGINT PRIMARY KEY CHECK (id = 1),
		seq BIGINT NOT NULL
	);
	INSERT INTO notify_cursor (id, seq) VALUES (1, 0) ON CONFLICT (id) DO NOTHING;
	CREATE TABLE IF NOT EXISTS deliveries (
		id TEXT PRIMARY KEY,
		event_seq BIGINT NOT NULL,
		channel TEXT NOT NULL,
		recipient TEXT NOT NULL,
		category TEXT NOT NULL,
		grant_id TEXT NOT NULL DEFAULT '',
		subject TEXT NOT NULL,
		payload TEXT NOT NULL,
		status TEXT NOT NULL,
		attempts BIGINT NOT NULL DEFAULT 0,
		last_error TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL,
		next_attempt_at BIGINT NOT NULL,
		sent_at BIGINT,
		dedupe_key TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX IF NOT EXISTS deliveries_due ON deliveries (status, next_attempt_at);
	CREATE INDEX IF NOT EXISTS deliveries_dedupe ON deliveries (dedupe_key, created_at) WHERE dedupe_key != '';
	CREATE TABLE IF NOT EXISTS team_webhooks (
		team TEXT PRIMARY KEY REFERENCES teams(id),
		url TEXT NOT NULL,
		categories TEXT NOT NULL,
		secret BYTEA NOT NULL,
		previous_secret BYTEA,
		previous_expires_at BIGINT,
		created_at BIGINT NOT NULL,
		rotated_at BIGINT
	);
	CREATE TABLE IF NOT EXISTS warnings (
		key TEXT PRIMARY KEY,
		grant_id TEXT NOT NULL REFERENCES grants(id),
		item TEXT NOT NULL,
		deadline BIGINT NOT NULL,
		raised_at BIGINT NOT NULL,
		sent_at BIGINT,
		superseded BIGINT NOT NULL DEFAULT 0
	);
	CREATE INDEX IF NOT EXISTS warnings_pending ON warnings (grant_id) WHERE sent_at IS NULL;
	CREATE TABLE IF NOT EXISTS users (
		subject TEXT PRIMARY KEY,
		email TEXT NOT NULL,
		roles TEXT NOT NULL,
		last_seen_at BIGINT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS subscriptions (
		subject TEXT PRIMARY KEY REFERENCES users(subject),
		teams TEXT NOT NULL,
		categories TEXT NOT NULL,
		time_zone TEXT NOT NULL,
		updated_at BIGINT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS digest_items (
		id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
		subject TEXT NOT NULL,
		rhythm TEXT NOT NULL,
		category TEXT NOT NULL,
		summary TEXT NOT NULL,
		team TEXT NOT NULL,
		link TEXT NOT NULL,
		created_at BIGINT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS digest_items_by_subject ON digest_items (subject, rhythm);
	CREATE TABLE IF NOT EXISTS digests_sent (
		subject TEXT NOT NULL,
		rhythm TEXT NOT NULL,
		sent_at BIGINT NOT NULL,
		PRIMARY KEY (subject, rhythm)
	);
	CREATE TABLE IF NOT EXISTS escalations (
		grant_id TEXT PRIMARY KEY REFERENCES grants(id),
		escalated_at BIGINT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_at BIGINT NOT NULL,
		updated_by TEXT NOT NULL
	);`,
}

// migratePostgres brings the schema up to date. Nodes starting together run it concurrently; the
// loser of a race on the same DDL fails with a conflict and simply runs the remaining steps again.
func migratePostgres(ctx context.Context, db *sql.DB) error {
	for attempt := 1; ; attempt++ {
		err := migratePostgresOnce(ctx, db)
		if err == nil || !migrationConflict(err) || attempt == 30 {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(50+rand.IntN(200)) * time.Millisecond):
		}
	}
}

// migrationConflict reports an error from concurrent DDL: duplicate catalog entries on PostgreSQL,
// or a table still being added by another node on CockroachDB.
func migrationConflict(err error) bool {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) {
		return false
	}
	switch pe.Code {
	case "23505", "42P07", "42710", "55000", "40001", "40P01":
		return true
	}
	return false
}

func migratePostgresOnce(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_version (id BIGINT PRIMARY KEY CHECK (id = 1), version BIGINT NOT NULL)`); err != nil {
		return err
	}
	var version int
	err := db.QueryRowContext(ctx, `SELECT version FROM schema_version WHERE id = 1`).Scan(&version)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if version > len(postgresMigrations) {
		return fmt.Errorf("database schema version %d is newer than this binary (%d); upgrade still-certs", version, len(postgresMigrations))
	}
	for i := version; i < len(postgresMigrations); i++ {
		// Without arguments pgx sends the step as one simple query, which the server runs as one transaction.
		if _, err := db.ExecContext(ctx, postgresMigrations[i]); err != nil {
			return fmt.Errorf("step %d: %w", i+1, err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO schema_version (id, version) VALUES (1, ?)
			ON CONFLICT (id) DO UPDATE SET version = excluded.version WHERE schema_version.version < excluded.version`, i+1); err != nil {
			return err
		}
	}
	return nil
}
