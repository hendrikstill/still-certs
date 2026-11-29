package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

// TestSchemasMatch guards the two migration lists: after migrating, SQLite and the PostgreSQL
// family must have the same tables with the same columns. It needs STILL_CERTS_TEST_DATABASE_URL.
func TestSchemasMatch(t *testing.T) {
	admin := os.Getenv("STILL_CERTS_TEST_DATABASE_URL")
	if admin == "" {
		t.Skip("STILL_CERTS_TEST_DATABASE_URL not set")
	}
	lite, err := Open(t.Context(), Config{Path: filepath.Join(t.TempDir(), "s.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer lite.Close()
	pg, err := Open(t.Context(), Config{URL: freshDatabase(t, admin)})
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()

	want := columns(t, lite, `SELECT m.name, p.name FROM sqlite_master m, pragma_table_info(m.name) p
		WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'`)
	got := columns(t, pg, `SELECT table_name, column_name FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name <> 'schema_version' AND column_name <> 'rowid'`)
	if len(want) < 10 {
		t.Fatalf("found only %d SQLite tables", len(want))
	}
	for table, cols := range want {
		if !slices.Equal(got[table], cols) {
			t.Errorf("table %s: PostgreSQL has %v, SQLite has %v", table, got[table], cols)
		}
	}
	for table := range got {
		if _, ok := want[table]; !ok {
			t.Errorf("table %s exists only in PostgreSQL", table)
		}
	}
}

func columns(t *testing.T, db *sql.DB, q string) map[string][]string {
	t.Helper()
	rows, err := db.Query(q)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var table, col string
		if err := rows.Scan(&table, &col); err != nil {
			t.Fatal(err)
		}
		out[table] = append(out[table], col)
	}
	for _, cols := range out {
		slices.Sort(cols)
	}
	return out
}

func freshDatabase(t *testing.T, admin string) string {
	t.Helper()
	db, err := sql.Open("pgx", admin)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 6)
	rand.Read(b)
	name := "still_certs_test_" + hex.EncodeToString(b)
	if _, err := db.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer db.Close()
		if _, err := db.Exec("DROP DATABASE " + name + " WITH (FORCE)"); err != nil {
			db.Exec("DROP DATABASE " + name + " CASCADE")
		}
	})
	u, _ := url.Parse(admin)
	u.Path = "/" + name
	return u.String()
}

func TestNodesStartingTogetherAllMigrate(t *testing.T) {
	admin := os.Getenv("STILL_CERTS_TEST_DATABASE_URL")
	if admin == "" {
		t.Skip("STILL_CERTS_TEST_DATABASE_URL not set")
	}
	url := freshDatabase(t, admin)
	errs := make([]error, 4)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			db, err := Open(t.Context(), Config{URL: url})
			if err == nil {
				db.Close()
			}
			errs[i] = err
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("node %d: %v", i, err)
		}
	}
}
