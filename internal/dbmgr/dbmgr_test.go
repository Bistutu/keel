package dbmgr

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConnectionsVaultAndDryRunFallback(t *testing.T) {
	dir := t.TempDir()
	vault := make(map[string]string)
	m, err := New(Options{
		DataDir:      dir,
		GetSecret:    func(k string) (string, error) { return vault[k], nil },
		SetSecret:    func(k, v string) error { vault[k] = v; return nil },
		DeleteSecret: func(k string) error { delete(vault, k); return nil },
		LookPath:     func(string) (string, error) { return "", errors.New("not found") },
	})
	if err != nil {
		t.Fatal(err)
	}

	c, err := m.SaveConnection(Connection{
		Name: "prod-mysql", Engine: EngineMySQL, Host: "127.0.0.1", Port: 3306, Username: "root", Database: "app",
	}, "SuperSecretPass!99")
	if err != nil || !c.HasPassword {
		t.Fatalf("SaveConnection failed: %+v err=%v", c, err)
	}

	// Ensure zero plaintext password leaked into connections.json.
	raw, err := os.ReadFile(filepath.Join(dir, connectionsRelPath))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "SuperSecretPass!99") {
		t.Fatal("plaintext password leaked into connections.json")
	}

	// Absent binary must return honest DryRun: true.
	pr, err := m.Ping(context.Background(), c.ID)
	if err != nil || pr.OK || !pr.DryRun {
		t.Fatalf("expected honest dryrun ping, got %+v err=%v", pr, err)
	}
	if _, err := m.ListDatabases(context.Background(), c.ID); !errors.Is(err, ErrDriverUnavailable) {
		t.Fatalf("expected ErrDriverUnavailable, got %v", err)
	}
	qr, err := m.Query(context.Background(), c.ID, "app", "SELECT 1;", false, 10)
	if err != nil || !qr.DryRun || !qr.ReadOnly {
		t.Fatalf("expected dryrun read-only query, got %+v err=%v", qr, err)
	}

	if err := m.DeleteConnection(c.ID); err != nil {
		t.Fatal(err)
	}
	if len(vault) != 0 {
		t.Fatalf("expected vaulted secret deleted with connection, got %v", vault)
	}
}

func TestValidationQueryGuardAndDropConfirm(t *testing.T) {
	dir := t.TempDir()
	vault := make(map[string]string)
	var lastEnv []string
	var lastArgs []string
	m, err := New(Options{
		DataDir:   dir,
		GetSecret: func(k string) (string, error) { return vault[k], nil },
		SetSecret: func(k, v string) error { vault[k] = v; return nil },
		LookPath:  func(string) (string, error) { return "/usr/bin/fake", nil },
		Runner: func(_ context.Context, env []string, name string, args ...string) ([]byte, error) {
			lastEnv = env
			lastArgs = append([]string{name}, args...)
			switch name {
			case "mysql":
				if strings.Contains(strings.Join(args, " "), "SCHEMATA") {
					return []byte("app\t4096\t3\tutf8mb4\n"), nil
				}
				if strings.Contains(strings.Join(args, " "), "TABLES") {
					return []byte("users\tInnoDB\t10\t16384\tBASE TABLE\n"), nil
				}
				return []byte("id\tname\n1\talice\n2\tbob\n3\tcarol\n"), nil
			case "mysqldump":
				return []byte("-- dump ok\nSELECT 1;\n"), nil
			case "redis-cli":
				return []byte("db0:keys=42,expires=1,avg_ttl=100\n"), nil
			}
			return []byte("OK\n"), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	c, err := m.SaveConnection(Connection{
		Name: "main-db", Engine: EngineMySQL, Host: "127.0.0.1", Port: 3306, Username: "admin", Database: "app",
	}, "PassW0rd!")
	if err != nil {
		t.Fatal(err)
	}

	// SQL injection identifier rejection.
	if _, err := m.CreateDatabase(context.Background(), c.ID, "app; DROP TABLE users", "utf8mb4"); !errors.Is(err, ErrInvalidIdentifier) {
		t.Fatalf("expected ErrInvalidIdentifier, got %v", err)
	}
	// Confirm gate on DropDatabase.
	if _, err := m.DropDatabase(context.Background(), c.ID, "app", false); !errors.Is(err, ErrConfirmRequired) {
		t.Fatalf("expected ErrConfirmRequired, got %v", err)
	}
	// Path traversal blocked in DumpDatabase.
	if _, err := m.DumpDatabase(context.Background(), c.ID, "app", "../../etc"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath, got %v", err)
	}

	// Read-only query guard blocks mutating/chained SQL and dangerous Redis commands.
	for _, badSQL := range []string{
		"DROP TABLE users",
		"SELECT 1; DROP TABLE users",
		"DELETE FROM users WHERE id = 1",
		"PRAGMA journal_mode = WAL",
		"SELECT * FROM users INTO OUTFILE '/tmp/x'",
	} {
		if err := ValidateQuerySafety(EngineMySQL, badSQL, false); !errors.Is(err, ErrReadOnlyQuery) {
			t.Errorf("expected ErrReadOnlyQuery for %q, got %v", badSQL, err)
		}
	}
	if err := ValidateQuerySafety(EngineMySQL, "SELECT created_at, update_time FROM users", false); err != nil {
		t.Errorf("false positive on column names: %v", err)
	}
	if err := ValidateQuerySafety(EngineRedis, "FLUSHALL", false); !errors.Is(err, ErrReadOnlyQuery) {
		t.Fatalf("expected FLUSHALL blocked in read-only mode, got %v", err)
	}
	if err := ValidateQuerySafety(EngineRedis, "SHUTDOWN", true); !errors.Is(err, ErrDangerousCommand) {
		t.Fatalf("expected SHUTDOWN always blocked, got %v", err)
	}

	// Real parsed responses + secret passed via env, never argv.
	dbs, err := m.ListDatabases(context.Background(), c.ID)
	if err != nil || len(dbs) != 1 || dbs[0].Name != "app" || dbs[0].Tables != 3 {
		t.Fatalf("unexpected ListDatabases: %+v err=%v", dbs, err)
	}
	if strings.Join(lastEnv, ",") != "MYSQL_PWD=PassW0rd!" {
		t.Fatalf("expected MYSQL_PWD env var, got %v", lastEnv)
	}
	if strings.Contains(strings.Join(lastArgs, " "), "PassW0rd!") {
		t.Fatal("password leaked into CLI argv")
	}
	tables, err := m.ListTables(context.Background(), c.ID, "app")
	if err != nil || len(tables) != 1 || tables[0].Name != "users" {
		t.Fatalf("unexpected ListTables: %+v err=%v", tables, err)
	}
	qr, err := m.Query(context.Background(), c.ID, "app", "SELECT id, name FROM users;", false, 2)
	if err != nil || len(qr.Columns) != 2 || qr.RowCount != 2 || !qr.Truncated {
		t.Fatalf("unexpected Query result: %+v err=%v", qr, err)
	}
	dump, err := m.DumpDatabase(context.Background(), c.ID, "app", "")
	if err != nil || dump.SizeBytes == 0 || len(dump.SHA256) != 64 {
		t.Fatalf("unexpected DumpDatabase: %+v err=%v", dump, err)
	}

	// Redis keyspace parsing.
	rc, err := m.SaveConnection(Connection{Name: "cache", Engine: EngineRedis, Host: "127.0.0.1", Port: 6379}, "")
	if err != nil {
		t.Fatal(err)
	}
	rdbs, err := m.ListDatabases(context.Background(), rc.ID)
	if err != nil || len(rdbs) != 1 || rdbs[0].Name != "db0" || rdbs[0].Tables != 42 {
		t.Fatalf("unexpected redis keyspace: %+v err=%v", rdbs, err)
	}
}
