// Package store opens the database and applies the schema.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// DBTX is satisfied by *sql.DB and *sql.Tx.
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const schema = `
CREATE TABLE IF NOT EXISTS ca_state (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	root_pem TEXT NOT NULL,
	issuing_pem TEXT NOT NULL,
	issuing_key_sealed BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
	seq INTEGER PRIMARY KEY,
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
CREATE TABLE IF NOT EXISTS grants (
	id TEXT PRIMARY KEY,
	team TEXT NOT NULL,
	names TEXT NOT NULL,
	profile TEXT NOT NULL REFERENCES profiles(name),
	status TEXT NOT NULL,
	requested_by TEXT NOT NULL,
	decided_by TEXT NOT NULL DEFAULT '',
	comment TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	approved_at INTEGER,
	expires_at INTEGER
);
CREATE TABLE IF NOT EXISTS eab_tokens (
	key_id TEXT PRIMARY KEY,
	grant_id TEXT NOT NULL REFERENCES grants(id),
	hmac_sealed BLOB NOT NULL,
	expires_at INTEGER NOT NULL,
	used_at INTEGER
);
CREATE TABLE IF NOT EXISTS acme_accounts (
	id TEXT PRIMARY KEY,
	thumbprint TEXT NOT NULL UNIQUE,
	jwk TEXT NOT NULL,
	grant_id TEXT NOT NULL REFERENCES grants(id),
	status TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS certificates (
	serial TEXT PRIMARY KEY,
	grant_id TEXT NOT NULL REFERENCES grants(id),
	account_id TEXT NOT NULL REFERENCES acme_accounts(id),
	names TEXT NOT NULL,
	not_before INTEGER NOT NULL,
	not_after INTEGER NOT NULL,
	der BLOB NOT NULL,
	revoked_at INTEGER,
	reason INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS acme_orders (
	id TEXT PRIMARY KEY,
	account_id TEXT NOT NULL REFERENCES acme_accounts(id),
	names TEXT NOT NULL,
	status TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	cert_serial TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS acme_nonces (
	value TEXT PRIMARY KEY,
	expires_at INTEGER NOT NULL
);
`

func Open(path string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	// SQLite allows a single writer; one connection keeps transactions serialized.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	return db, nil
}

// migrations evolve databases created by earlier versions; user_version counts the applied ones.
// Append only, never edit.
var migrations = []string{
	`ALTER TABLE grants ADD COLUMN common_name TEXT NOT NULL DEFAULT '';
	 ALTER TABLE grants ADD COLUMN organization TEXT NOT NULL DEFAULT '';
	 ALTER TABLE grants ADD COLUMN contacts TEXT NOT NULL DEFAULT '[]';
	 ALTER TABLE grants ADD COLUMN tickets TEXT NOT NULL DEFAULT '[]';
	 ALTER TABLE grants ADD COLUMN reason TEXT NOT NULL DEFAULT '';`,
	`ALTER TABLE eab_tokens ADD COLUMN created_by TEXT NOT NULL DEFAULT '';
	 ALTER TABLE eab_tokens ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
	 ALTER TABLE acme_accounts ADD COLUMN eab_key_id TEXT NOT NULL DEFAULT '';
	 ALTER TABLE acme_accounts ADD COLUMN contact TEXT NOT NULL DEFAULT '[]';
	 ALTER TABLE acme_accounts ADD COLUMN last_seen_at INTEGER;
	 ALTER TABLE acme_accounts ADD COLUMN last_ip TEXT NOT NULL DEFAULT '';
	 ALTER TABLE acme_accounts ADD COLUMN user_agent TEXT NOT NULL DEFAULT '';
	 ALTER TABLE acme_orders ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
	 ALTER TABLE certificates ADD COLUMN order_id TEXT NOT NULL DEFAULT '';
	 ALTER TABLE certificates ADD COLUMN order_created_at INTEGER NOT NULL DEFAULT 0;
	 ALTER TABLE certificates ADD COLUMN issued_at INTEGER NOT NULL DEFAULT 0;
	 ALTER TABLE certificates ADD COLUMN renewal_of TEXT NOT NULL DEFAULT '';
	 ALTER TABLE certificates ADD COLUMN source_ip TEXT NOT NULL DEFAULT '';
	 ALTER TABLE certificates ADD COLUMN user_agent TEXT NOT NULL DEFAULT '';`,
	// Teams become registered; existing Team names are kept but have no group until an Approver maps one.
	`CREATE TABLE teams (
		id TEXT PRIMARY KEY,
		display_name TEXT NOT NULL,
		member_group TEXT NOT NULL DEFAULT '',
		admin_group TEXT NOT NULL DEFAULT '',
		default_addresses TEXT NOT NULL DEFAULT '[]',
		created_at INTEGER NOT NULL,
		archived_at INTEGER
	);
	 INSERT INTO teams (id, display_name, created_at) SELECT team, team, CAST(strftime('%s', 'now') AS INTEGER) * 1000000000 FROM (SELECT team FROM zones UNION SELECT team FROM grants);
	 CREATE TABLE team_members_seen (
		team TEXT NOT NULL REFERENCES teams(id),
		subject TEXT NOT NULL,
		last_seen_at INTEGER NOT NULL,
		PRIMARY KEY (team, subject)
	);
	 ALTER TABLE grants RENAME COLUMN reason TO justification;
	 ALTER TABLE grants ADD COLUMN decided_at INTEGER;
	 ALTER TABLE grants ADD COLUMN revoked_at INTEGER;
	 UPDATE grants SET
		decided_at = (SELECT CAST(strftime('%s', time) AS INTEGER) * 1000000000 FROM audit_events
			WHERE subject = 'grant:' || grants.id AND action IN ('grant.approved', 'grant.rejected') ORDER BY seq DESC LIMIT 1),
		revoked_at = (SELECT CAST(strftime('%s', time) AS INTEGER) * 1000000000 FROM audit_events
			WHERE subject = 'grant:' || grants.id AND action = 'grant.revoked' ORDER BY seq DESC LIMIT 1);
	 ALTER TABLE acme_accounts ADD COLUMN label TEXT NOT NULL DEFAULT '';`,
	`ALTER TABLE eab_tokens ADD COLUMN revoked_at INTEGER;`,
	// The notifier tails the audit log from this cursor; existing history is not replayed.
	`CREATE TABLE notify_cursor (id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL);
	 INSERT INTO notify_cursor (id, seq) SELECT 1, COALESCE(MAX(seq), 0) FROM audit_events;
	 CREATE TABLE deliveries (
		id TEXT PRIMARY KEY,
		event_seq INTEGER NOT NULL,
		channel TEXT NOT NULL,
		recipient TEXT NOT NULL,
		category TEXT NOT NULL,
		grant_id TEXT NOT NULL DEFAULT '',
		subject TEXT NOT NULL,
		payload TEXT NOT NULL,
		status TEXT NOT NULL,
		attempts INTEGER NOT NULL DEFAULT 0,
		last_error TEXT NOT NULL DEFAULT '',
		created_at INTEGER NOT NULL,
		next_attempt_at INTEGER NOT NULL,
		sent_at INTEGER
	 );
	 CREATE INDEX deliveries_due ON deliveries (status, next_attempt_at);`,
	// dedupe_key limits repeated notices, e.g. one failed-issuance notice per Machine per day.
	`ALTER TABLE deliveries ADD COLUMN dedupe_key TEXT NOT NULL DEFAULT '';
	 CREATE INDEX deliveries_dedupe ON deliveries (dedupe_key, created_at) WHERE dedupe_key != '';`,
	// One webhook per Team. Secrets are sealed; the previous one keeps signing until previous_expires_at.
	`CREATE TABLE team_webhooks (
		team TEXT PRIMARY KEY REFERENCES teams(id),
		url TEXT NOT NULL,
		categories TEXT NOT NULL,
		secret BLOB NOT NULL,
		previous_secret BLOB,
		previous_expires_at INTEGER,
		created_at INTEGER NOT NULL,
		rotated_at INTEGER
	 );`,
	// Time-based warnings, raised once per threshold (key) and bundled per Grant. sent_at is when the
	// warning went out in a bundle; superseded ones were skipped because a nearer threshold was crossed too.
	`CREATE TABLE warnings (
		key TEXT PRIMARY KEY,
		grant_id TEXT NOT NULL REFERENCES grants(id),
		item TEXT NOT NULL,
		deadline INTEGER NOT NULL,
		raised_at INTEGER NOT NULL,
		sent_at INTEGER,
		superseded INTEGER NOT NULL DEFAULT 0
	 );
	 CREATE INDEX warnings_pending ON warnings (grant_id) WHERE sent_at IS NULL;`,
	// users remembers each sign-in's e-mail and roles, so notifications can reach people between sign-ins.
	`CREATE TABLE users (
		subject TEXT PRIMARY KEY,
		email TEXT NOT NULL,
		roles TEXT NOT NULL,
		last_seen_at INTEGER NOT NULL
	 );
	 CREATE TABLE subscriptions (
		subject TEXT PRIMARY KEY REFERENCES users(subject),
		teams TEXT NOT NULL,
		categories TEXT NOT NULL,
		time_zone TEXT NOT NULL,
		updated_at INTEGER NOT NULL
	 );
	 CREATE TABLE digest_items (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		subject TEXT NOT NULL,
		rhythm TEXT NOT NULL,
		category TEXT NOT NULL,
		summary TEXT NOT NULL,
		team TEXT NOT NULL,
		link TEXT NOT NULL,
		created_at INTEGER NOT NULL
	 );
	 CREATE INDEX digest_items_by_subject ON digest_items (subject, rhythm);
	 CREATE TABLE digests_sent (
		subject TEXT NOT NULL,
		rhythm TEXT NOT NULL,
		sent_at INTEGER NOT NULL,
		PRIMARY KEY (subject, rhythm)
	 );
	 CREATE TABLE escalations (
		grant_id TEXT PRIMARY KEY REFERENCES grants(id),
		escalated_at INTEGER NOT NULL
	 );`,
	// settings holds operational settings changed in the web console (ADR 0006); secrets are sealed.
	`CREATE TABLE settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_at INTEGER NOT NULL,
		updated_by TEXT NOT NULL
	 );`,
}

func migrate(db *sql.DB) error {
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	for i := version; i < len(migrations); i++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return err
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
