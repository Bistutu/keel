package dbmgr

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bistutu/keel/internal/testsim"
)

func TestDBMgrAllEnginesViaTestSimShimsAndRealSQLite(t *testing.T) {
	_, _, traceFile := testsim.ActivateShims(t)

	dir := t.TempDir()
	vault := make(map[string]string)
	m, err := New(Options{
		DataDir:      dir,
		GetSecret:    func(k string) (string, error) { return vault[k], nil },
		SetSecret:    func(k, v string) error { vault[k] = v; return nil },
		DeleteSecret: func(k string) error { delete(vault, k); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// DriverStatus reports available binaries from PATH shims.
	ds := m.DriverStatus()
	for _, bin := range []string{"mysql", "mysqldump", "psql", "pg_dump", "redis-cli"} {
		if !ds[bin] {
			t.Errorf("expected DriverStatus[%s]=true under testsim shims, got %+v", bin, ds)
		}
	}

	// Validation & constructor error paths.
	if _, err := New(Options{}); err == nil {
		t.Fatal("expected error for empty DataDir")
	}
	if err := ValidateEngine("oracle"); !errors.Is(err, ErrInvalidEngine) {
		t.Fatalf("expected ErrInvalidEngine, got %v", err)
	}
	if err := ValidateCharset("utf8mb4"); err != nil {
		t.Fatalf("unexpected ValidateCharset error: %v", err)
	}
	if err := ValidateCharset("utf8;DROP"); !errors.Is(err, ErrInvalidIdentifier) {
		t.Fatalf("expected ErrInvalidIdentifier for bad charset, got %v", err)
	}
	if _, err := m.GetConnection("missing-id"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := m.SaveConnection(Connection{Name: "", Engine: EngineMySQL}, ""); err == nil {
		t.Fatal("expected error for empty connection name")
	}
	if _, err := m.SaveConnection(Connection{Name: "bad-host", Engine: EngineMySQL, Host: "bad host;"}, ""); err == nil {
		t.Fatal("expected error for invalid host")
	}
	if _, err := m.SaveConnection(Connection{Name: "bad-port", Engine: EngineMySQL, Host: "127.0.0.1", Port: 70000}, ""); err == nil {
		t.Fatal("expected error for port > 65535")
	}
	if _, err := m.SaveConnection(Connection{Name: "bad-sqlite", Engine: EngineSQLite, FilePath: "../escape.db"}, ""); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for traversal sqlite path, got %v", err)
	}

	// ---- 1. PostgreSQL via psql & pg_dump shims ----
	pgConn, err := m.SaveConnection(Connection{
		Name: "prod-pg", Engine: EnginePostgres, Host: "127.0.0.1", Username: "postgres", Database: "app",
	}, "PgPass!123")
	if err != nil || pgConn.Port != 5432 || !pgConn.HasPassword {
		t.Fatalf("SaveConnection postgres failed: %+v err=%v", pgConn, err)
	}
	// Update existing connection in place while preserving password.
	pgConn.Notes = "updated"
	pgConn, err = m.SaveConnection(pgConn, "")
	if err != nil || pgConn.Notes != "updated" || !pgConn.HasPassword {
		t.Fatalf("update postgres connection failed: %+v err=%v", pgConn, err)
	}

	if pr, err := m.Ping(ctx, pgConn.ID); err != nil || !pr.OK || !strings.Contains(pr.Version, "PostgreSQL") {
		t.Fatalf("postgres Ping failed: %+v err=%v", pr, err)
	}
	pgDBs, err := m.ListDatabases(ctx, pgConn.ID)
	if err != nil || len(pgDBs) < 2 {
		t.Fatalf("postgres ListDatabases failed: %+v err=%v", pgDBs, err)
	}
	if ar, err := m.CreateDatabase(ctx, pgConn.ID, "analytics", "UTF8"); err != nil || !ar.OK {
		t.Fatalf("postgres CreateDatabase failed: %+v err=%v", ar, err)
	}
	pgDBsAfter, err := m.ListDatabases(ctx, pgConn.ID)
	if err != nil || len(pgDBsAfter) <= len(pgDBs) {
		t.Fatalf("expected analytics DB persisted by psql shim: before=%d after=%d", len(pgDBs), len(pgDBsAfter))
	}
	if tabs, err := m.ListTables(ctx, pgConn.ID, "app"); err != nil || len(tabs) != 2 {
		t.Fatalf("postgres ListTables failed: %+v err=%v", tabs, err)
	}
	if ar, err := m.CreateUser(ctx, pgConn.ID, "readonly_u", "StrongPass!9", "app"); err != nil || !ar.OK {
		t.Fatalf("postgres CreateUser failed: %+v err=%v", ar, err)
	}
	if _, err := m.CreateUser(ctx, pgConn.ID, "readonly_u", "", "app"); err == nil {
		t.Fatal("expected error for empty user password")
	}
	if qr, err := m.Query(ctx, pgConn.ID, "app", "-- leading comment\n/* block comment */\nSELECT id, name FROM users;", false, 10); err != nil || qr.RowCount != 2 {
		t.Fatalf("postgres Query failed: %+v err=%v", qr, err)
	}
	pgDump, err := m.DumpDatabase(ctx, pgConn.ID, "app", "")
	if err != nil || pgDump.SizeBytes == 0 {
		t.Fatalf("postgres DumpDatabase failed: %+v err=%v", pgDump, err)
	}
	if sqlText := readGzipFile(t, pgDump.Path); !strings.Contains(sqlText, "PostgreSQL database dump") {
		t.Fatalf("unexpected pg_dump content: %q", sqlText)
	}
	if ar, err := m.DropDatabase(ctx, pgConn.ID, "analytics", true); err != nil || !ar.OK {
		t.Fatalf("postgres DropDatabase failed: %+v err=%v", ar, err)
	}

	// Postgres fault injection via KEEL_SIM_FAIL.
	t.Setenv("KEEL_SIM_FAIL", "psql:ping,pg_dump:dump")
	if pr, err := m.Ping(ctx, pgConn.ID); err != nil || pr.OK || !strings.Contains(pr.Message, "connection refused") {
		t.Fatalf("expected postgres Ping failure result under fault injection, got %+v err=%v", pr, err)
	}
	if _, err := m.DumpDatabase(ctx, pgConn.ID, "app", ""); err == nil {
		t.Fatal("expected pg_dump failure under fault injection")
	}
	t.Setenv("KEEL_SIM_FAIL", "")

	// ---- 2. MySQL / MariaDB via mysql & mysqldump shims ----
	myConn, err := m.SaveConnection(Connection{
		Name: "prod-maria", Engine: EngineMariaDB, Host: "127.0.0.1", Username: "root", Database: "app", TLS: true,
	}, "MyPass!123")
	if err != nil || myConn.Port != 3306 {
		t.Fatalf("SaveConnection mariadb failed: %+v err=%v", myConn, err)
	}
	if pr, err := m.Ping(ctx, myConn.ID); err != nil || !pr.OK || !strings.Contains(pr.Version, "8.0.40") {
		t.Fatalf("mariadb Ping failed: %+v err=%v", pr, err)
	}
	if ar, err := m.CreateDatabase(ctx, myConn.ID, "shop", "utf8mb4"); err != nil || !ar.OK {
		t.Fatalf("mariadb CreateDatabase failed: %+v err=%v", ar, err)
	}
	if ar, err := m.CreateUser(ctx, myConn.ID, "shop_rw", "ShopPass!9", "shop"); err != nil || !ar.OK {
		t.Fatalf("mariadb CreateUser failed: %+v err=%v", ar, err)
	}
	myDump, err := m.DumpDatabase(ctx, myConn.ID, "app", "")
	if err != nil || myDump.SizeBytes == 0 {
		t.Fatalf("mariadb DumpDatabase failed: %+v err=%v", myDump, err)
	}
	if sqlText := readGzipFile(t, myDump.Path); !strings.Contains(sqlText, "MySQL dump") {
		t.Fatalf("unexpected mysqldump content: %q", sqlText)
	}
	if ar, err := m.DropDatabase(ctx, myConn.ID, "shop", true); err != nil || !ar.OK {
		t.Fatalf("mariadb DropDatabase failed: %+v err=%v", ar, err)
	}

	// ---- 3. Redis via redis-cli shim ----
	rdConn, err := m.SaveConnection(Connection{
		Name: "prod-redis", Engine: EngineRedis, Host: "127.0.0.1", Database: "0", TLS: true,
	}, "RedisAuth!1")
	if err != nil || rdConn.Port != 6379 {
		t.Fatalf("SaveConnection redis failed: %+v err=%v", rdConn, err)
	}
	if pr, err := m.Ping(ctx, rdConn.ID); err != nil || !pr.OK {
		t.Fatalf("redis Ping failed: %+v err=%v", pr, err)
	}
	if dbs, err := m.ListDatabases(ctx, rdConn.ID); err != nil || len(dbs) != 2 {
		t.Fatalf("redis ListDatabases failed: %+v err=%v", dbs, err)
	}
	if _, err := m.CreateDatabase(ctx, rdConn.ID, "db2", ""); err == nil {
		t.Fatal("expected error creating database on Redis")
	}
	if _, err := m.DropDatabase(ctx, rdConn.ID, "db0", true); err == nil {
		t.Fatal("expected error dropping database on Redis")
	}
	if _, err := m.CreateUser(ctx, rdConn.ID, "u1", "p1", "db0"); err == nil {
		t.Fatal("expected error creating user on Redis")
	}
	if tabs, err := m.ListTables(ctx, rdConn.ID, "db0"); err != nil || len(tabs) != 2 || tabs[0].Type != "KEYSPACE" {
		t.Fatalf("expected 2 KEYSPACE entries for Redis ListTables, got %+v err=%v", tabs, err)
	}
	if qr, err := m.Query(ctx, rdConn.ID, "", "GET session:1", false, 10); err != nil || !strings.Contains(qr.Raw, "sim-value-session:1") {
		t.Fatalf("redis GET query failed: %+v err=%v", qr, err)
	}
	if qr, err := m.Query(ctx, rdConn.ID, "", "SET k v", true, 10); err != nil || qr.Raw != "OK" {
		t.Fatalf("redis write SET query failed: %+v err=%v", qr, err)
	}
	if dr, err := m.DumpDatabase(ctx, rdConn.ID, "", ""); err != nil || !strings.Contains(dr.Message, "BGSAVE") {
		t.Fatalf("redis BGSAVE dump failed: %+v err=%v", dr, err)
	}

	// ---- 4. Real local sqlite3 binary ----
	if _, lpErr := exec.LookPath("sqlite3"); lpErr == nil {
		dbFile := filepath.Join(t.TempDir(), "real.sqlite3")
		sqConn, err := m.SaveConnection(Connection{
			Name: "local-sqlite", Engine: EngineSQLite, FilePath: dbFile,
		}, "")
		if err != nil {
			t.Fatalf("SaveConnection sqlite failed: %v", err)
		}
		if _, err := m.Query(ctx, sqConn.ID, "", "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes (body) VALUES ('hello'), ('keel');", true, 10); err != nil {
			t.Fatalf("sqlite setup write query failed: %v", err)
		}
		if pr, err := m.Ping(ctx, sqConn.ID); err != nil || !pr.OK || pr.Version == "" {
			t.Fatalf("sqlite Ping failed: %+v err=%v", pr, err)
		}
		if dbs, err := m.ListDatabases(ctx, sqConn.ID); err != nil || len(dbs) != 1 {
			t.Fatalf("sqlite ListDatabases failed: %+v err=%v", dbs, err)
		}
		if tabs, err := m.ListTables(ctx, sqConn.ID, ""); err != nil || len(tabs) != 1 || tabs[0].Name != "notes" {
			t.Fatalf("sqlite ListTables failed: %+v err=%v", tabs, err)
		}
		if qr, err := m.Query(ctx, sqConn.ID, "", "SELECT id, body FROM notes ORDER BY id;", false, 10); err != nil || qr.RowCount != 2 || qr.Rows[0][1] != "hello" {
			t.Fatalf("sqlite SELECT failed: %+v err=%v", qr, err)
		}
		if _, err := m.Query(ctx, sqConn.ID, "", "INSERT INTO notes (body) VALUES ('blocked');", false, 10); !errors.Is(err, ErrReadOnlyQuery) {
			t.Fatalf("expected ErrReadOnlyQuery on sqlite write in read-only mode, got %v", err)
		}
		sqDump, err := m.DumpDatabase(ctx, sqConn.ID, "notes", "")
		if err != nil || sqDump.SizeBytes == 0 {
			t.Fatalf("sqlite DumpDatabase failed: %+v err=%v", sqDump, err)
		}
		if sqlText := readGzipFile(t, sqDump.Path); !strings.Contains(sqlText, "CREATE TABLE notes") || !strings.Contains(sqlText, "'keel'") {
			t.Fatalf("unexpected real sqlite3 .dump output:\n%s", sqlText)
		}
	}

	// ListConnections + DeleteConnection (not found check).
	conns, err := m.ListConnections()
	if err != nil || len(conns) < 3 {
		t.Fatalf("ListConnections failed: len=%d err=%v", len(conns), err)
	}
	if err := m.DeleteConnection("no-such-conn"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting missing connection, got %v", err)
	}

	// Confirm shims traced invocations.
	entries, err := testsim.ReadTrace(traceFile)
	if err != nil || len(entries) < 10 {
		t.Fatalf("expected >=10 db shim trace entries, got %d err=%v", len(entries), err)
	}
}

func readGzipFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read gzip file %s: %v", path, err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("gzip.NewReader(%s): %v", path, err)
	}
	defer gr.Close()
	out, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("read uncompressed %s: %v", path, err)
	}
	return string(out)
}
