package app_test

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// testDatabaseURL returns a fresh, empty PostgreSQL or CockroachDB database for one test when
// STILL_CERTS_TEST_DATABASE_URL points at a server, and "" otherwise (the test then uses SQLite).
// The database is dropped when the test ends.
func testDatabaseURL(t *testing.T) string {
	t.Helper()
	admin := os.Getenv("STILL_CERTS_TEST_DATABASE_URL")
	if admin == "" {
		return ""
	}
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatalf("STILL_CERTS_TEST_DATABASE_URL: %v", err)
	}
	db, err := sql.Open("pgx", admin)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	rand.Read(b)
	name := "still_certs_test_" + hex.EncodeToString(b)
	if _, err := db.Exec("CREATE DATABASE " + name); err != nil {
		db.Close()
		t.Fatalf("create test database: %v", err)
	}
	t.Cleanup(func() {
		defer db.Close()
		// PostgreSQL needs FORCE to end leftover connections; CockroachDB only knows CASCADE.
		if _, err := db.Exec("DROP DATABASE " + name + " WITH (FORCE)"); err != nil {
			if _, err := db.Exec("DROP DATABASE " + name + " CASCADE"); err != nil {
				t.Errorf("drop test database: %v", err)
			}
		}
	})
	u.Path = "/" + name
	return u.String()
}
