// Package store opens the database and applies the schema.
//
// still-certs runs on SQLite (evaluation, single node) or on the PostgreSQL family: PostgreSQL and
// CockroachDB (production, several nodes). Queries are written once, with ? placeholders, in the
// subset of SQL all three understand; see ADR 0007.
package store

import (
	"context"
	"database/sql"
	"errors"
	"math/rand/v2"
	"time"
)

// DBTX is satisfied by *sql.DB and *sql.Tx.
type DBTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Config selects the database: URL (postgres://…) for PostgreSQL or CockroachDB, otherwise the SQLite file at Path.
type Config struct {
	Path string
	URL  string
}

func Open(ctx context.Context, c Config) (*sql.DB, error) {
	if c.URL != "" {
		return openPostgres(ctx, c.URL)
	}
	if c.Path == "" {
		return nil, errors.New("set databaseURL (PostgreSQL, CockroachDB) or databasePath (SQLite)")
	}
	return openSQLite(c.Path)
}

const maxTxAttempts = 10

// InTx runs fn in a transaction and commits it. On the PostgreSQL family the transaction is
// SERIALIZABLE, so concurrent nodes behave as if they ran one after another, and fn is run again
// when the database aborts it for a serialization conflict. fn must therefore only change the
// database, or state it overwrites on every run.
func InTx(ctx context.Context, db *sql.DB, fn func(tx *sql.Tx) error) error {
	pg := isPostgres(db)
	var opts *sql.TxOptions
	if pg {
		opts = &sql.TxOptions{Isolation: sql.LevelSerializable}
	}
	for attempt := 1; ; attempt++ {
		err := runTx(ctx, db, opts, fn)
		if err == nil || !pg || !retryable(err) || attempt == maxTxAttempts {
			return err
		}
		wait := time.Duration(attempt) * time.Duration(5+rand.IntN(20)) * time.Millisecond
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
	}
}

func runTx(ctx context.Context, db *sql.DB, opts *sql.TxOptions, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}
