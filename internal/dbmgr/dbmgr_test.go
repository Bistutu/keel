package dbmgr

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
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

func TestDumpDatabaseStreamsLargeDumpWithoutTruncation(t *testing.T) {
	dir := t.TempDir()
	binDir := t.TempDir()

	// Create a deterministic >700 KiB SQL payload (well above the old 256 KiB truncation limit).
	sqlPayload := strings.Repeat("INSERT INTO items(id, val) VALUES (1, '0123456789abcdef-keel-streaming-dump-check');\n", 9000)
	if len(sqlPayload) <= 512*1024 {
		t.Fatalf("payload too small: %d", len(sqlPayload))
	}
	payloadFile := filepath.Join(binDir, "payload.sql")
	if err := os.WriteFile(payloadFile, []byte(sqlPayload), 0o600); err != nil {
		t.Fatal(err)
	}

	// Real executable shim for mysqldump (with Runner == nil so streamDumpToWriter runs).
	shimPath := filepath.Join(binDir, "mysqldump")
	shimScript := "#!/bin/sh\necho 'mysqldump: [Warning] stderr noise must not pollute SQL stream' >&2\ncat '" + payloadFile + "'\n"
	if err := os.WriteFile(shimPath, []byte(shimScript), 0o700); err != nil {
		t.Fatal(err)
	}

	m, err := New(Options{
		DataDir: dir,
		LookPath: func(file string) (string, error) {
			if file == "mysqldump" {
				return shimPath, nil
			}
			return "", errors.New("not found")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.SaveConnection(Connection{
		Name: "large-db", Engine: EngineMySQL, Host: "127.0.0.1", Port: 3306, Username: "admin", Database: "bigapp",
	}, "")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Clean relative outDir ("backups/databases") streams full >700 KiB dump intact.
	res, err := m.DumpDatabase(context.Background(), c.ID, "bigapp", "backups/databases")
	if err != nil {
		t.Fatalf("DumpDatabase relative outDir failed: %v", err)
	}
	rawGz, err := os.ReadFile(res.Path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(rawGz)
	if gotHex := hex.EncodeToString(sum[:]); gotHex != res.SHA256 {
		t.Fatalf("SHA256 mismatch: got %s want %s", gotHex, res.SHA256)
	}
	gr, err := gzip.NewReader(bytes.NewReader(rawGz))
	if err != nil {
		t.Fatalf("gzip.NewReader failed: %v", err)
	}
	gotSQL, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil {
		t.Fatalf("gunzip read failed: %v", err)
	}
	if string(gotSQL) != sqlPayload {
		t.Fatalf("streamed SQL mismatch: got %d bytes, want %d bytes", len(gotSQL), len(sqlPayload))
	}

	// 2. Clean absolute path inside DataDir (as passed by server handlers) is accepted safely,
	//    while external absolute paths and traversal paths are rejected.
	inRootAbs := filepath.Join(dir, "backups", "databases")
	if _, err := m.DumpDatabase(context.Background(), c.ID, "bigapp", inRootAbs); err != nil {
		t.Fatalf("expected in-root absolute outDir accepted, got %v", err)
	}
	for _, badDir := range []string{"/etc", "/tmp", "../../etc", filepath.Join(dir, "..", "escape")} {
		if _, err := m.DumpDatabase(context.Background(), c.ID, "bigapp", badDir); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("expected ErrInvalidPath for outDir=%q, got %v", badDir, err)
		}
	}

	// 3. Failing dump command cleans up temp file and caps stderr at 64 KiB.
	failShim := filepath.Join(binDir, "mysqldump-fail")
	failScript := "#!/bin/sh\necho 'partial sql'\nhead -c 90000 /dev/zero | tr '\\0' 'E' >&2\nexit 2\n"
	if err := os.WriteFile(failShim, []byte(failScript), 0o700); err != nil {
		t.Fatal(err)
	}
	mFail, err := New(Options{
		DataDir: dir,
		LookPath: func(file string) (string, error) {
			if file == "mysqldump" {
				return failShim, nil
			}
			return "", errors.New("not found")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	failOutDir := filepath.Join(dir, "backups", "failcheck")
	_, dumpErr := mFail.DumpDatabase(context.Background(), c.ID, "bigapp", "backups/failcheck")
	if dumpErr == nil {
		t.Fatal("expected error from failing mysqldump shim")
	}
	if len(dumpErr.Error()) > maxDumpStderrBytes+64 {
		t.Fatalf("stderr error exceeded bounded cap: len=%d", len(dumpErr.Error()))
	}
	if entries, rErr := os.ReadDir(failOutDir); rErr == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".keel-dump-") {
				t.Fatalf("leaked temp dump file on failure: %s", e.Name())
			}
		}
	}
}
