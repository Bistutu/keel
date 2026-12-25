package dbmgr

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	EngineMySQL    = "mysql"
	EngineMariaDB  = "mariadb"
	EnginePostgres = "postgres"
	EngineRedis    = "redis"
	EngineSQLite   = "sqlite"

	connectionsRelPath = "databases/connections.json"
	defaultDumpsRelDir = "databases/dumps"
	maxOutputBytes     = 256 * 1024
	maxDumpStderrBytes = 64 * 1024
	maxQueryRows       = 500
	defaultCLITimeout  = 15 * time.Second
	defaultDumpTimeout = 5 * time.Minute
)

var (
	ErrNotFound          = errors.New("database connection not found")
	ErrInvalidEngine     = errors.New("unsupported database engine")
	ErrInvalidIdentifier = errors.New("invalid database identifier")
	ErrInvalidPath       = errors.New("path escapes allowed directory")
	ErrConfirmRequired   = errors.New("confirmation required for destructive operation")
	ErrReadOnlyQuery     = errors.New("query rejected in read-only safe mode")
	ErrDangerousCommand  = errors.New("command is permanently blocked by safety policy")
	ErrDriverUnavailable = errors.New("required database CLI binary is not installed")

	identRe   = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}$`)
	charsetRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	hostRe    = regexp.MustCompile(`^[a-zA-Z0-9.:-]+$`)
	wordRe    = regexp.MustCompile(`\b[A-Z]+\b`)
)

type SecretGetter func(key string) (string, error)
type SecretSetter func(key, value string) error
type SecretDeleter func(key string) error
type RunnerFunc func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)

// Options configures the Database Manager. Secrets are stored strictly via callbacks.
type Options struct {
	DataDir      string
	GetSecret    SecretGetter
	SetSecret    SecretSetter
	DeleteSecret SecretDeleter
	Runner       RunnerFunc
	LookPath     func(file string) (string, error)
	DumpTimeout  time.Duration
}

type Connection struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Engine       string    `json:"engine"` // mysql | mariadb | postgres | redis | sqlite
	Host         string    `json:"host,omitempty"`
	Port         int       `json:"port,omitempty"`
	Username     string    `json:"username,omitempty"`
	Database     string    `json:"database,omitempty"`
	FilePath     string    `json:"file_path,omitempty"`
	TLS          bool      `json:"tls,omitempty"`
	ManagedStack string    `json:"managed_stack,omitempty"`
	HasPassword  bool      `json:"has_password"`
	Notes        string    `json:"notes,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type PingResult struct {
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latency_ms"`
	Version   string `json:"version,omitempty"`
	DryRun    bool   `json:"dry_run,omitempty"`
	Message   string `json:"message,omitempty"`
}

type DBInfo struct {
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	Tables    int    `json:"tables,omitempty"`
	Charset   string `json:"charset,omitempty"`
}

type TableInfo struct {
	Name      string `json:"name"`
	Engine    string `json:"engine,omitempty"`
	Rows      int64  `json:"rows,omitempty"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	Type      string `json:"type,omitempty"`
}

type ActionResult struct {
	OK      bool   `json:"ok"`
	DryRun  bool   `json:"dry_run,omitempty"`
	Command string `json:"command,omitempty"`
	Output  string `json:"output,omitempty"`
	Message string `json:"message,omitempty"`
}

type DumpResult struct {
	Path      string `json:"path,omitempty"`
	Filename  string `json:"filename,omitempty"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	DryRun    bool   `json:"dry_run,omitempty"`
	Message   string `json:"message,omitempty"`
}

type QueryResult struct {
	Columns    []string   `json:"columns,omitempty"`
	Rows       [][]string `json:"rows,omitempty"`
	Raw        string     `json:"raw,omitempty"`
	RowCount   int        `json:"row_count"`
	Truncated  bool       `json:"truncated,omitempty"`
	DurationMs int64      `json:"duration_ms"`
	ReadOnly   bool       `json:"read_only"`
	DryRun     bool       `json:"dry_run,omitempty"`
	Message    string     `json:"message,omitempty"`
}

// Manager provides safe, pure-stdlib, CLI-backed management for MySQL, MariaDB,
// PostgreSQL, Redis, and SQLite with vaulted passwords and zero shell interpolation.
type Manager struct {
	mu           sync.Mutex
	root         string
	getSecret    SecretGetter
	setSecret    SecretSetter
	deleteSecret SecretDeleter
	runner       RunnerFunc
	customRunner bool
	lookPath     func(string) (string, error)
	dumpTimeout  time.Duration
}

func New(opts Options) (*Manager, error) {
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, errors.New("data directory is required")
	}
	absRoot, err := filepath.Abs(opts.DataDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(absRoot, defaultDumpsRelDir), 0o700); err != nil {
		return nil, err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, err
	}
	lp := opts.LookPath
	if lp == nil {
		lp = exec.LookPath
	}
	run := opts.Runner
	customRunner := run != nil
	if run == nil {
		run = defaultRunner
	}
	dumpTimeout := opts.DumpTimeout
	if dumpTimeout <= 0 {
		dumpTimeout = defaultDumpTimeout
	}
	return &Manager{
		root:         realRoot,
		getSecret:    opts.GetSecret,
		setSecret:    opts.SetSecret,
		deleteSecret: opts.DeleteSecret,
		runner:       run,
		customRunner: customRunner,
		lookPath:     lp,
		dumpTimeout:  dumpTimeout,
	}, nil
}

// ValidateEngine validates supported database engine identifiers.
func ValidateEngine(engine string) error {
	switch engine {
	case EngineMySQL, EngineMariaDB, EnginePostgres, EngineRedis, EngineSQLite:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrInvalidEngine, engine)
	}
}

// ValidateIdentifier strictly restricts DB names, usernames, and table identifiers.
func ValidateIdentifier(name string) error {
	if !identRe.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidIdentifier, name)
	}
	return nil
}

// ValidateCharset validates optional SQL character set names.
func ValidateCharset(cs string) error {
	if cs == "" {
		return nil
	}
	if !charsetRe.MatchString(cs) {
		return fmt.Errorf("%w: invalid charset %q", ErrInvalidIdentifier, cs)
	}
	return nil
}

// DriverStatus checks which local CLI tools are installed on PATH.
func (m *Manager) DriverStatus() map[string]bool {
	bins := []string{"mysql", "mariadb", "psql", "redis-cli", "sqlite3", "mysqldump", "pg_dump"}
	out := make(map[string]bool, len(bins))
	for _, b := range bins {
		_, err := m.lookPath(b)
		out[b] = err == nil
	}
	return out
}

func (m *Manager) hasBin(bin string) bool {
	_, err := m.lookPath(bin)
	return err == nil
}

func (m *Manager) sqlBin(engine string) string {
	switch engine {
	case EngineMySQL:
		if m.hasBin("mysql") {
			return "mysql"
		}
		if m.hasBin("mariadb") {
			return "mariadb"
		}
		return "mysql"
	case EngineMariaDB:
		if m.hasBin("mariadb") {
			return "mariadb"
		}
		if m.hasBin("mysql") {
			return "mysql"
		}
		return "mariadb"
	case EnginePostgres:
		return "psql"
	case EngineRedis:
		return "redis-cli"
	case EngineSQLite:
		return "sqlite3"
	default:
		return ""
	}
}

func (m *Manager) dumpBin(engine string) string {
	switch engine {
	case EngineMySQL:
		if m.hasBin("mysqldump") {
			return "mysqldump"
		}
		if m.hasBin("mariadb-dump") {
			return "mariadb-dump"
		}
		return "mysqldump"
	case EngineMariaDB:
		if m.hasBin("mariadb-dump") {
			return "mariadb-dump"
		}
		if m.hasBin("mysqldump") {
			return "mysqldump"
		}
		return "mariadb-dump"
	case EnginePostgres:
		return "pg_dump"
	case EngineRedis:
		return "redis-cli"
	case EngineSQLite:
		return "sqlite3"
	default:
		return ""
	}
}

// ---- Connection registry (passwords NEVER stored in JSON) ----

func secretKey(connID string) string {
	return "dbmgr_conn_" + connID
}

func (m *Manager) ListConnections() ([]Connection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list, err := m.loadConnectionsLocked()
	if err != nil {
		return nil, err
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, nil
}

func (m *Manager) GetConnection(id string) (Connection, error) {
	if err := ValidateIdentifier(id); err != nil {
		return Connection{}, ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	list, err := m.loadConnectionsLocked()
	if err != nil {
		return Connection{}, err
	}
	for _, c := range list {
		if c.ID == id {
			return c, nil
		}
	}
	return Connection{}, ErrNotFound
}

func (m *Manager) SaveConnection(c Connection, password string) (Connection, error) {
	c.Engine = strings.ToLower(strings.TrimSpace(c.Engine))
	if err := ValidateEngine(c.Engine); err != nil {
		return Connection{}, err
	}
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" || len(c.Name) > 80 {
		return Connection{}, errors.New("connection name must be 1-80 characters")
	}
	if c.Engine == EngineSQLite {
		fp := strings.TrimSpace(c.FilePath)
		if fp == "" || strings.ContainsRune(fp, 0) || strings.Contains(fp, "..") {
			return Connection{}, fmt.Errorf("%w: invalid sqlite file path", ErrInvalidPath)
		}
		c.FilePath = fp
	} else {
		if strings.TrimSpace(c.Host) == "" {
			c.Host = "127.0.0.1"
		}
		if !hostRe.MatchString(c.Host) {
			return Connection{}, errors.New("invalid host address")
		}
		if c.Port <= 0 {
			c.Port = defaultPort(c.Engine)
		}
		if c.Port < 1 || c.Port > 65535 {
			return Connection{}, errors.New("port must be between 1 and 65535")
		}
		if c.Username != "" {
			if err := ValidateIdentifier(c.Username); err != nil {
				return Connection{}, err
			}
		}
		if c.Database != "" && c.Engine != EngineRedis {
			if err := ValidateIdentifier(c.Database); err != nil {
				return Connection{}, err
			}
		}
	}

	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	list, err := m.loadConnectionsLocked()
	if err != nil {
		return Connection{}, err
	}

	idx := -1
	if c.ID != "" {
		if err := ValidateIdentifier(c.ID); err != nil {
			return Connection{}, err
		}
		for i := range list {
			if list[i].ID == c.ID {
				idx = i
				break
			}
		}
	} else {
		c.ID = newID("dbc")
	}

	if idx >= 0 {
		c.CreatedAt = list[idx].CreatedAt
		c.HasPassword = list[idx].HasPassword
	} else {
		c.CreatedAt = now
		c.HasPassword = false
	}
	c.UpdatedAt = now

	if password != "" {
		if m.setSecret == nil {
			return Connection{}, errors.New("secret vault callback is not configured")
		}
		if err := m.setSecret(secretKey(c.ID), password); err != nil {
			return Connection{}, err
		}
		c.HasPassword = true
	}

	if idx >= 0 {
		list[idx] = c
	} else {
		list = append(list, c)
	}
	if err := m.saveConnectionsLocked(list); err != nil {
		return Connection{}, err
	}
	return c, nil
}

func (m *Manager) DeleteConnection(id string) error {
	if err := ValidateIdentifier(id); err != nil {
		return ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	list, err := m.loadConnectionsLocked()
	if err != nil {
		return err
	}
	kept := make([]Connection, 0, len(list))
	found := false
	for _, c := range list {
		if c.ID == id {
			found = true
			continue
		}
		kept = append(kept, c)
	}
	if !found {
		return ErrNotFound
	}
	if err := m.saveConnectionsLocked(kept); err != nil {
		return err
	}
	if m.deleteSecret != nil {
		_ = m.deleteSecret(secretKey(id))
	}
	return nil
}

// ---- Health, Discovery & Schema Operations ----

func (m *Manager) Ping(ctx context.Context, connID string) (PingResult, error) {
	c, pw, err := m.loadConnWithSecret(connID)
	if err != nil {
		return PingResult{}, err
	}
	bin := m.sqlBin(c.Engine)
	if !m.hasBin(bin) {
		return PingResult{
			OK:      false,
			DryRun:  true,
			Message: fmt.Sprintf("dryrun: %s CLI binary not installed on host", bin),
		}, nil
	}

	env := connEnv(c, pw)
	var args []string
	switch c.Engine {
	case EngineMySQL, EngineMariaDB:
		args = append(mysqlBaseArgs(c), "-N", "-B", "-e", "SELECT VERSION();")
	case EnginePostgres:
		args = append(pgBaseArgs(c, c.Database), "-t", "-A", "-c", "SELECT version();")
	case EngineRedis:
		args = append(redisBaseArgs(c), "PING")
	case EngineSQLite:
		args = []string{c.FilePath, "SELECT sqlite_version();"}
	}

	start := time.Now()
	out, err := m.runCLI(ctx, env, bin, args...)
	lat := time.Since(start).Milliseconds()
	if err != nil {
		return PingResult{OK: false, LatencyMs: lat, Message: cleanErr(err, out)}, nil
	}
	ver := strings.TrimSpace(string(out))
	if idx := strings.IndexByte(ver, '\n'); idx > 0 {
		ver = strings.TrimSpace(ver[:idx])
	}
	return PingResult{OK: true, LatencyMs: lat, Version: ver, Message: "connected"}, nil
}

func (m *Manager) ListDatabases(ctx context.Context, connID string) ([]DBInfo, error) {
	c, pw, err := m.loadConnWithSecret(connID)
	if err != nil {
		return nil, err
	}
	bin := m.sqlBin(c.Engine)
	if !m.hasBin(bin) {
		return nil, fmt.Errorf("%w: %s", ErrDriverUnavailable, bin)
	}
	env := connEnv(c, pw)

	switch c.Engine {
	case EngineMySQL, EngineMariaDB:
		sql := "SELECT s.SCHEMA_NAME, IFNULL(SUM(t.DATA_LENGTH + t.INDEX_LENGTH), 0), COUNT(t.TABLE_NAME), s.DEFAULT_CHARACTER_SET_NAME " +
			"FROM information_schema.SCHEMATA s LEFT JOIN information_schema.TABLES t ON s.SCHEMA_NAME = t.TABLE_SCHEMA " +
			"GROUP BY s.SCHEMA_NAME, s.DEFAULT_CHARACTER_SET_NAME ORDER BY s.SCHEMA_NAME;"
		args := append(mysqlBaseArgs(c), "-N", "-B", "-e", sql)
		out, err := m.runCLI(ctx, env, bin, args...)
		if err != nil {
			return nil, errors.New(cleanErr(err, out))
		}
		return parseMySQLDBs(string(out)), nil
	case EnginePostgres:
		sql := "SELECT datname, pg_database_size(datname) FROM pg_database WHERE NOT datistemplate ORDER BY datname;"
		args := append(pgBaseArgs(c, defaultStr(c.Database, "postgres")), "-t", "-A", "-F", "\t", "-c", sql)
		out, err := m.runCLI(ctx, env, bin, args...)
		if err != nil {
			return nil, errors.New(cleanErr(err, out))
		}
		return parsePostgresDBs(string(out)), nil
	case EngineRedis:
		args := append(redisBaseArgs(c), "INFO", "keyspace")
		out, err := m.runCLI(ctx, env, bin, args...)
		if err != nil {
			return nil, errors.New(cleanErr(err, out))
		}
		return parseRedisKeyspace(string(out)), nil
	case EngineSQLite:
		info, _ := os.Stat(c.FilePath)
		var size int64
		if info != nil {
			size = info.Size()
		}
		return []DBInfo{{Name: filepath.Base(c.FilePath), SizeBytes: size}}, nil
	default:
		return nil, ErrInvalidEngine
	}
}

func (m *Manager) CreateDatabase(ctx context.Context, connID, dbName, charset string) (ActionResult, error) {
	if err := ValidateIdentifier(dbName); err != nil {
		return ActionResult{}, err
	}
	if err := ValidateCharset(charset); err != nil {
		return ActionResult{}, err
	}
	c, pw, err := m.loadConnWithSecret(connID)
	if err != nil {
		return ActionResult{}, err
	}
	if c.Engine == EngineRedis || c.Engine == EngineSQLite {
		return ActionResult{}, fmt.Errorf("%w: create database not supported for %s", ErrInvalidEngine, c.Engine)
	}
	bin := m.sqlBin(c.Engine)
	var stmt string
	if c.Engine == EnginePostgres {
		stmt = fmt.Sprintf(`CREATE DATABASE "%s"`, dbName)
		if charset != "" {
			stmt += fmt.Sprintf(` ENCODING '%s'`, charset)
		}
		stmt += ";"
	} else {
		stmt = fmt.Sprintf("CREATE DATABASE `%s`", dbName)
		if charset != "" {
			stmt += fmt.Sprintf(" CHARACTER SET %s", charset)
		}
		stmt += ";"
	}
	if !m.hasBin(bin) {
		return ActionResult{OK: false, DryRun: true, Command: bin + " -e " + stmt, Message: fmt.Sprintf("dryrun: %s not installed", bin)}, nil
	}
	env := connEnv(c, pw)
	var args []string
	if c.Engine == EnginePostgres {
		args = append(pgBaseArgs(c, defaultStr(c.Database, "postgres")), "-v", "ON_ERROR_STOP=1", "-c", stmt)
	} else {
		args = append(mysqlBaseArgs(c), "-e", stmt)
	}
	out, err := m.runCLI(ctx, env, bin, args...)
	if err != nil {
		return ActionResult{OK: false, Command: stmt, Output: cleanErr(err, out)}, err
	}
	return ActionResult{OK: true, Command: stmt, Output: strings.TrimSpace(string(out)), Message: "database created"}, nil
}

func (m *Manager) DropDatabase(ctx context.Context, connID, dbName string, confirm bool) (ActionResult, error) {
	if !confirm {
		return ActionResult{}, ErrConfirmRequired
	}
	if err := ValidateIdentifier(dbName); err != nil {
		return ActionResult{}, err
	}
	c, pw, err := m.loadConnWithSecret(connID)
	if err != nil {
		return ActionResult{}, err
	}
	if c.Engine == EngineRedis || c.Engine == EngineSQLite {
		return ActionResult{}, fmt.Errorf("%w: drop database not supported for %s", ErrInvalidEngine, c.Engine)
	}
	bin := m.sqlBin(c.Engine)
	var stmt string
	if c.Engine == EnginePostgres {
		stmt = fmt.Sprintf(`DROP DATABASE "%s";`, dbName)
	} else {
		stmt = fmt.Sprintf("DROP DATABASE `%s`;", dbName)
	}
	if !m.hasBin(bin) {
		return ActionResult{OK: false, DryRun: true, Command: bin + " -e " + stmt, Message: fmt.Sprintf("dryrun: %s not installed", bin)}, nil
	}
	env := connEnv(c, pw)
	var args []string
	if c.Engine == EnginePostgres {
		args = append(pgBaseArgs(c, defaultStr(c.Database, "postgres")), "-v", "ON_ERROR_STOP=1", "-c", stmt)
	} else {
		args = append(mysqlBaseArgs(c), "-e", stmt)
	}
	out, err := m.runCLI(ctx, env, bin, args...)
	if err != nil {
		return ActionResult{OK: false, Command: stmt, Output: cleanErr(err, out)}, err
	}
	return ActionResult{OK: true, Command: stmt, Output: strings.TrimSpace(string(out)), Message: "database dropped"}, nil
}

func (m *Manager) ListTables(ctx context.Context, connID, dbName string) ([]TableInfo, error) {
	c, pw, err := m.loadConnWithSecret(connID)
	if err != nil {
		return nil, err
	}
	if c.Engine != EngineSQLite && c.Engine != EngineRedis {
		if dbName == "" {
			dbName = c.Database
		}
		if err := ValidateIdentifier(dbName); err != nil {
			return nil, err
		}
	}
	bin := m.sqlBin(c.Engine)
	if !m.hasBin(bin) {
		return nil, fmt.Errorf("%w: %s", ErrDriverUnavailable, bin)
	}
	env := connEnv(c, pw)

	switch c.Engine {
	case EngineMySQL, EngineMariaDB:
		sql := fmt.Sprintf(
			"SELECT TABLE_NAME, IFNULL(ENGINE,''), IFNULL(TABLE_ROWS,0), IFNULL(DATA_LENGTH+INDEX_LENGTH,0), TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA='%s' ORDER BY TABLE_NAME;",
			dbName,
		)
		args := append(mysqlBaseArgs(c), "-N", "-B", "-e", sql)
		out, err := m.runCLI(ctx, env, bin, args...)
		if err != nil {
			return nil, errors.New(cleanErr(err, out))
		}
		return parseMySQLTables(string(out)), nil
	case EnginePostgres:
		sql := "SELECT tablename, '', 0, pg_total_relation_size(quote_ident(schemaname)||'.'||quote_ident(tablename)), 'BASE TABLE' FROM pg_tables WHERE schemaname='public' ORDER BY tablename;"
		args := append(pgBaseArgs(c, dbName), "-t", "-A", "-F", "\t", "-c", sql)
		out, err := m.runCLI(ctx, env, bin, args...)
		if err != nil {
			return nil, errors.New(cleanErr(err, out))
		}
		return parseMySQLTables(string(out)), nil
	case EngineSQLite:
		args := []string{c.FilePath, "-separator", "\t", "SELECT name, 'sqlite', 0, 0, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' ORDER BY name;"}
		out, err := m.runCLI(ctx, env, bin, args...)
		if err != nil {
			return nil, errors.New(cleanErr(err, out))
		}
		return parseMySQLTables(string(out)), nil
	case EngineRedis:
		args := append(redisBaseArgs(c), "INFO", "keyspace")
		out, err := m.runCLI(ctx, env, bin, args...)
		if err != nil {
			return nil, errors.New(cleanErr(err, out))
		}
		dbs := parseRedisKeyspace(string(out))
		tables := make([]TableInfo, 0, len(dbs))
		for _, d := range dbs {
			tables = append(tables, TableInfo{Name: d.Name, Engine: "redis", Rows: int64(d.Tables), Type: "KEYSPACE"})
		}
		return tables, nil
	default:
		return nil, ErrInvalidEngine
	}
}

// CreateUser creates a least-privilege database user scoped ONLY to dbName (never global SUPER).
func (m *Manager) CreateUser(ctx context.Context, connID, username, password, dbName string) (ActionResult, error) {
	if err := ValidateIdentifier(username); err != nil {
		return ActionResult{}, err
	}
	if err := ValidateIdentifier(dbName); err != nil {
		return ActionResult{}, err
	}
	if len(password) < 8 || strings.ContainsAny(password, "\x00\r\n") {
		return ActionResult{}, errors.New("password must be >= 8 chars without control characters")
	}
	c, pw, err := m.loadConnWithSecret(connID)
	if err != nil {
		return ActionResult{}, err
	}
	if c.Engine == EngineRedis || c.Engine == EngineSQLite {
		return ActionResult{}, fmt.Errorf("%w: create user not supported for %s", ErrInvalidEngine, c.Engine)
	}
	bin := m.sqlBin(c.Engine)
	var stmt, redacted string
	if c.Engine == EnginePostgres {
		escPW := strings.ReplaceAll(password, "'", "''")
		stmt = fmt.Sprintf(`CREATE USER "%s" WITH PASSWORD '%s'; GRANT ALL PRIVILEGES ON DATABASE "%s" TO "%s";`, username, escPW, dbName, username)
		redacted = fmt.Sprintf(`CREATE USER "%s" WITH PASSWORD '********'; GRANT ALL PRIVILEGES ON DATABASE "%s" TO "%s";`, username, dbName, username)
	} else {
		escPW := strings.ReplaceAll(strings.ReplaceAll(password, `\`, `\\`), "'", `\'`)
		stmt = fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%%' IDENTIFIED BY '%s'; GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP ON `%s`.* TO '%s'@'%%'; FLUSH PRIVILEGES;", username, escPW, dbName, username)
		redacted = fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%%' IDENTIFIED BY '********'; GRANT ... ON `%s`.* TO '%s'@'%%';", username, dbName, username)
	}
	if !m.hasBin(bin) {
		return ActionResult{OK: false, DryRun: true, Command: redacted, Message: fmt.Sprintf("dryrun: %s not installed", bin)}, nil
	}
	env := connEnv(c, pw)
	var args []string
	if c.Engine == EnginePostgres {
		args = append(pgBaseArgs(c, dbName), "-v", "ON_ERROR_STOP=1", "-c", stmt)
	} else {
		args = append(mysqlBaseArgs(c), "-e", stmt)
	}
	out, err := m.runCLI(ctx, env, bin, args...)
	if err != nil {
		return ActionResult{OK: false, Command: redacted, Output: cleanErr(err, out)}, err
	}
	return ActionResult{OK: true, Command: redacted, Output: strings.TrimSpace(string(out)), Message: "scoped user created"}, nil
}

// DumpDatabase streams a 0600 gzip-compressed dump inside dataDir (rejecting path traversal).
// Dump commands stream stdout directly into gzip.Writer -> tmpFile with bounded stderr
// capture (64 KiB) so large databases are never truncated or buffered in RAM.
func (m *Manager) DumpDatabase(ctx context.Context, connID, dbName, outDir string) (DumpResult, error) {
	c, pw, err := m.loadConnWithSecret(connID)
	if err != nil {
		return DumpResult{}, err
	}
	if c.Engine != EngineSQLite && c.Engine != EngineRedis {
		if dbName == "" {
			dbName = c.Database
		}
		if err := ValidateIdentifier(dbName); err != nil {
			return DumpResult{}, err
		}
	}
	targetDir, err := m.safeOutDir(outDir)
	if err != nil {
		return DumpResult{}, err
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return DumpResult{}, err
	}

	bin := m.dumpBin(c.Engine)
	ts := time.Now().UTC().Format("20060102-150405")
	safeName := dbName
	if safeName == "" || ValidateIdentifier(safeName) != nil {
		safeName = c.Engine
	}
	binPath, lpErr := m.lookPath(bin)
	if lpErr != nil {
		return DumpResult{
			DryRun:  true,
			Message: fmt.Sprintf("dryrun: %s CLI binary not installed on host", bin),
		}, nil
	}

	env := connEnv(c, pw)
	var args []string
	ext := ".sql.gz"
	switch c.Engine {
	case EngineMySQL, EngineMariaDB:
		args = append(mysqlBaseArgs(c), "--single-transaction", "--routines", "--triggers", dbName)
	case EnginePostgres:
		args = append(pgBaseArgs(c, dbName), "--no-owner", "--no-privileges")
	case EngineSQLite:
		ext = ".sql.gz"
		args = []string{c.FilePath, ".dump"}
	case EngineRedis:
		args = append(redisBaseArgs(c), "BGSAVE")
		out, err := m.runCLI(ctx, env, bin, args...)
		if err != nil {
			return DumpResult{}, errors.New(cleanErr(err, out))
		}
		return DumpResult{Message: "redis BGSAVE triggered: " + strings.TrimSpace(string(out))}, nil
	}

	filename := fmt.Sprintf("keel-db-%s-%s-%s%s", c.Engine, safeName, ts, ext)
	dest := filepath.Join(targetDir, filename)

	tmp, err := os.CreateTemp(targetDir, ".keel-dump-*")
	if err != nil {
		return DumpResult{}, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	h := sha256.New()
	mw := io.MultiWriter(tmp, h)
	gw := gzip.NewWriter(mw)

	timeout := m.dumpTimeout
	if timeout <= 0 {
		timeout = defaultDumpTimeout
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if m.customRunner {
		out, rErr := m.runner(dctx, env, bin, args...)
		if rErr != nil {
			_ = gw.Close()
			_ = tmp.Close()
			return DumpResult{}, errors.New(cleanErr(rErr, out))
		}
		if _, err := gw.Write(out); err != nil {
			_ = gw.Close()
			_ = tmp.Close()
			return DumpResult{}, err
		}
	} else {
		if err := streamDumpToWriter(dctx, env, binPath, args, gw); err != nil {
			_ = gw.Close()
			_ = tmp.Close()
			return DumpResult{}, err
		}
	}

	if err := gw.Close(); err != nil {
		_ = tmp.Close()
		return DumpResult{}, err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return DumpResult{}, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return DumpResult{}, err
	}
	if err := tmp.Close(); err != nil {
		return DumpResult{}, err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return DumpResult{}, err
	}
	cleanup = false
	info, _ := os.Stat(dest)
	var size int64
	if info != nil {
		size = info.Size()
	}
	return DumpResult{
		Path:      dest,
		Filename:  filename,
		SizeBytes: size,
		SHA256:    hex.EncodeToString(h.Sum(nil)),
		Message:   "dump created",
	}, nil
}

// ValidateQuerySafety enforces read-only safe mode by default and always blocks
// dangerous Redis administration commands.
func ValidateQuerySafety(engine, query string, allowWrite bool) error {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return errors.New("query cannot be empty")
	}
	if engine == EngineRedis {
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			return errors.New("query cannot be empty")
		}
		cmd := strings.ToUpper(fields[0])
		switch cmd {
		case "SHUTDOWN", "MODULE", "DEBUG", "SLAVEOF", "REPLICAOF":
			return fmt.Errorf("%w: %s", ErrDangerousCommand, cmd)
		}
		if allowWrite {
			return nil
		}
		switch cmd {
		case "PING", "INFO", "DBSIZE", "SCAN", "GET", "MGET", "HGET", "HGETALL", "HLEN",
			"LLEN", "LRANGE", "SMEMBERS", "SCARD", "ZRANGE", "ZCARD", "TTL", "PTTL", "TYPE", "EXISTS", "KEYS":
			return nil
		default:
			return fmt.Errorf("%w: Redis command %s requires write mode", ErrReadOnlyQuery, cmd)
		}
	}

	cleaned := stripLeadingSQLComments(trimmed)
	if cleaned == "" {
		return errors.New("query cannot be empty")
	}
	// Reject multi-statement chaining in read-only mode (allow a single trailing semicolon).
	noTrail := strings.TrimRight(cleaned, " \t\r\n;")
	if !allowWrite && strings.ContainsRune(noTrail, ';') {
		return fmt.Errorf("%w: multiple SQL statements are blocked in read-only mode", ErrReadOnlyQuery)
	}
	upper := strings.ToUpper(noTrail)
	if !allowWrite {
		first := strings.Fields(upper)[0]
		switch first {
		case "SELECT", "SHOW", "EXPLAIN", "DESC", "DESCRIBE", "PRAGMA", "WITH":
		default:
			return fmt.Errorf("%w: SQL statement %s requires write mode", ErrReadOnlyQuery, first)
		}
		if first == "PRAGMA" && strings.ContainsRune(upper, '=') {
			return fmt.Errorf("%w: mutating PRAGMA assignment requires write mode", ErrReadOnlyQuery)
		}
		for _, tok := range wordRe.FindAllString(upper, -1) {
			switch tok {
			case "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "TRUNCATE", "CREATE",
				"GRANT", "REVOKE", "ATTACH", "DETACH", "REPLACE", "CALL", "EXEC", "EXECUTE":
				return fmt.Errorf("%w: keyword %s requires write mode", ErrReadOnlyQuery, tok)
			}
		}
		if strings.Contains(upper, "INTO OUTFILE") || strings.Contains(upper, "LOAD_FILE") {
			return fmt.Errorf("%w: file I/O clauses are blocked", ErrReadOnlyQuery)
		}
	}
	return nil
}

// Query runs a bounded SQL or Redis command. Defaults strictly to read-only safe mode.
func (m *Manager) Query(ctx context.Context, connID, dbName, query string, allowWrite bool, maxRows int) (QueryResult, error) {
	if maxRows <= 0 || maxRows > maxQueryRows {
		maxRows = 100
	}
	c, pw, err := m.loadConnWithSecret(connID)
	if err != nil {
		return QueryResult{}, err
	}
	if err := ValidateQuerySafety(c.Engine, query, allowWrite); err != nil {
		return QueryResult{}, err
	}
	if c.Engine != EngineSQLite && c.Engine != EngineRedis {
		if dbName == "" {
			dbName = c.Database
		}
		if dbName != "" {
			if err := ValidateIdentifier(dbName); err != nil {
				return QueryResult{}, err
			}
		}
	}
	bin := m.sqlBin(c.Engine)
	if !m.hasBin(bin) {
		return QueryResult{
			ReadOnly: !allowWrite,
			DryRun:   true,
			Message:  fmt.Sprintf("dryrun: %s CLI binary not installed on host", bin),
		}, nil
	}

	env := connEnv(c, pw)
	var args []string
	switch c.Engine {
	case EngineMySQL, EngineMariaDB:
		args = append(mysqlBaseArgs(c), "-B")
		if dbName != "" {
			args = append(args, dbName)
		}
		args = append(args, "-e", query)
	case EnginePostgres:
		args = append(pgBaseArgs(c, dbName), "-A", "-F", "\t", "-P", "footer=off", "-c", query)
	case EngineSQLite:
		args = []string{c.FilePath, "-header", "-separator", "\t", query}
	case EngineRedis:
		args = append(redisBaseArgs(c), strings.Fields(query)...)
	}

	start := time.Now()
	out, err := m.runCLI(ctx, env, bin, args...)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return QueryResult{ReadOnly: !allowWrite, DurationMs: dur, Message: cleanErr(err, out)}, err
	}
	raw := string(out)
	if c.Engine == EngineRedis {
		return QueryResult{
			Raw:        strings.TrimSpace(raw),
			RowCount:   len(strings.Split(strings.TrimSpace(raw), "\n")),
			DurationMs: dur,
			ReadOnly:   !allowWrite,
		}, nil
	}
	cols, rows, truncated := parseTSV(raw, maxRows)
	return QueryResult{
		Columns:    cols,
		Rows:       rows,
		RowCount:   len(rows),
		Truncated:  truncated,
		DurationMs: dur,
		ReadOnly:   !allowWrite,
	}, nil
}

// ---- Helpers ----

func (m *Manager) loadConnWithSecret(connID string) (Connection, string, error) {
	c, err := m.GetConnection(connID)
	if err != nil {
		return Connection{}, "", err
	}
	var pw string
	if c.HasPassword && m.getSecret != nil {
		if val, gErr := m.getSecret(secretKey(c.ID)); gErr == nil {
			pw = val
		}
	}
	return c, pw, nil
}

func (m *Manager) runCLI(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	rctx, cancel := context.WithTimeout(ctx, defaultCLITimeout)
	defer cancel()
	return m.runner(rctx, env, name, args...)
}

func defaultRunner(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	lb := &limitBuffer{max: maxOutputBytes}
	cmd.Stdout = lb
	cmd.Stderr = lb
	err := cmd.Run()
	return lb.Bytes(), err
}

func streamDumpToWriter(ctx context.Context, env []string, bin string, args []string, dst io.Writer) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	stderr := &limitBuffer{max: maxDumpStderrBytes}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	_, copyErr := io.Copy(dst, stdout)
	waitErr := cmd.Wait()
	if waitErr != nil {
		return errors.New(cleanErr(waitErr, stderr.Bytes()))
	}
	if copyErr != nil {
		return copyErr
	}
	return nil
}

type limitBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (l *limitBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	remain := l.max - l.buf.Len()
	if remain <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > remain {
		l.buf.Write(p[:remain])
		l.truncated = true
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (l *limitBuffer) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Bytes()
}

func (m *Manager) safeOutDir(outDir string) (string, error) {
	outDir = strings.TrimSpace(outDir)
	if outDir == "" {
		return filepath.Join(m.root, defaultDumpsRelDir), nil
	}
	if strings.ContainsRune(outDir, 0) {
		return "", ErrInvalidPath
	}
	var cand string
	if filepath.IsAbs(outDir) {
		for _, seg := range strings.Split(filepath.ToSlash(outDir), "/") {
			if seg == ".." {
				return "", ErrInvalidPath
			}
		}
		cand = filepath.Clean(outDir)
	} else {
		if strings.HasPrefix(outDir, "/") || strings.HasPrefix(outDir, "\\") {
			return "", ErrInvalidPath
		}
		cleaned := filepath.Clean(filepath.FromSlash(strings.ReplaceAll(outDir, "\\", "/")))
		if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
			return "", ErrInvalidPath
		}
		cand = filepath.Join(m.root, cleaned)
		rel, err := filepath.Rel(m.root, cand)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", ErrInvalidPath
		}
	}
	probe := cand
	var tail []string
	for {
		_, lerr := os.Lstat(probe)
		if lerr == nil {
			res, eerr := filepath.EvalSymlinks(probe)
			if eerr != nil {
				return "", ErrInvalidPath
			}
			for i := len(tail) - 1; i >= 0; i-- {
				res = filepath.Join(res, tail[i])
			}
			rcheck, rerr := filepath.Rel(m.root, res)
			if rerr != nil || rcheck == ".." || strings.HasPrefix(rcheck, ".."+string(filepath.Separator)) {
				return "", ErrInvalidPath
			}
			return res, nil
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return "", lerr
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return "", ErrInvalidPath
		}
		tail = append(tail, filepath.Base(probe))
		probe = parent
	}
}

func (m *Manager) loadConnectionsLocked() ([]Connection, error) {
	abs := filepath.Join(m.root, connectionsRelPath)
	raw, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []Connection{}, nil
		}
		return nil, err
	}
	var out []Connection
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (m *Manager) saveConnectionsLocked(list []Connection) error {
	abs := filepath.Join(m.root, connectionsRelPath)
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(abs), ".keel-db-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, abs); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func connEnv(c Connection, password string) []string {
	if password == "" {
		return nil
	}
	switch c.Engine {
	case EngineMySQL, EngineMariaDB:
		return []string{"MYSQL_PWD=" + password}
	case EnginePostgres:
		return []string{"PGPASSWORD=" + password}
	case EngineRedis:
		return []string{"REDISCLI_AUTH=" + password}
	default:
		return nil
	}
}

func mysqlBaseArgs(c Connection) []string {
	args := []string{"-h", c.Host, "-P", strconv.Itoa(c.Port)}
	if c.Username != "" {
		args = append(args, "-u", c.Username)
	}
	if c.TLS {
		args = append(args, "--ssl-mode=REQUIRED")
	}
	return args
}

func pgBaseArgs(c Connection, dbName string) []string {
	args := []string{"-h", c.Host, "-p", strconv.Itoa(c.Port)}
	if c.Username != "" {
		args = append(args, "-U", c.Username)
	}
	if dbName != "" {
		args = append(args, "-d", dbName)
	}
	return args
}

func redisBaseArgs(c Connection) []string {
	args := []string{"-h", c.Host, "-p", strconv.Itoa(c.Port)}
	if c.TLS {
		args = append(args, "--tls")
	}
	if c.Database != "" {
		args = append(args, "-n", c.Database)
	}
	return args
}

func parseMySQLDBs(raw string) []DBInfo {
	var out []DBInfo
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		info := DBInfo{Name: f[0]}
		if len(f) > 1 {
			info.SizeBytes, _ = strconv.ParseInt(f[1], 10, 64)
		}
		if len(f) > 2 {
			info.Tables, _ = strconv.Atoi(f[2])
		}
		if len(f) > 3 {
			info.Charset = f[3]
		}
		out = append(out, info)
	}
	return out
}

func parsePostgresDBs(raw string) []DBInfo {
	var out []DBInfo
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		info := DBInfo{Name: f[0]}
		if len(f) > 1 {
			info.SizeBytes, _ = strconv.ParseInt(f[1], 10, 64)
		}
		out = append(out, info)
	}
	return out
}

func parseRedisKeyspace(raw string) []DBInfo {
	var out []DBInfo
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "db") {
			continue
		}
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		info := DBInfo{Name: name}
		for _, kv := range strings.Split(rest, ",") {
			if k, v, ok := strings.Cut(kv, "="); ok && k == "keys" {
				info.Tables, _ = strconv.Atoi(v)
			}
		}
		out = append(out, info)
	}
	return out
}

func parseMySQLTables(raw string) []TableInfo {
	var out []TableInfo
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		ti := TableInfo{Name: f[0]}
		if len(f) > 1 {
			ti.Engine = f[1]
		}
		if len(f) > 2 {
			ti.Rows, _ = strconv.ParseInt(f[2], 10, 64)
		}
		if len(f) > 3 {
			ti.SizeBytes, _ = strconv.ParseInt(f[3], 10, 64)
		}
		if len(f) > 4 {
			ti.Type = f[4]
		}
		out = append(out, ti)
	}
	return out
}

func parseTSV(raw string, maxRows int) ([]string, [][]string, bool) {
	lines := strings.Split(strings.TrimRight(raw, "\r\n"), "\n")
	if len(lines) == 0 || (len(lines) == 1 && strings.TrimSpace(lines[0]) == "") {
		return []string{}, [][]string{}, false
	}
	cols := strings.Split(lines[0], "\t")
	data := lines[1:]
	truncated := false
	if len(data) > maxRows {
		data = data[:maxRows]
		truncated = true
	}
	rows := make([][]string, 0, len(data))
	for _, l := range data {
		rows = append(rows, strings.Split(l, "\t"))
	}
	return cols, rows, truncated
}

func stripLeadingSQLComments(s string) string {
	for {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "--") {
			if idx := strings.IndexByte(s, '\n'); idx >= 0 {
				s = s[idx+1:]
				continue
			}
			return ""
		}
		if strings.HasPrefix(s, "/*") {
			if idx := strings.Index(s, "*/"); idx >= 0 {
				s = s[idx+2:]
				continue
			}
			return ""
		}
		return s
	}
}

func defaultPort(engine string) int {
	switch engine {
	case EngineMySQL, EngineMariaDB:
		return 3306
	case EnginePostgres:
		return 5432
	case EngineRedis:
		return 6379
	default:
		return 0
	}
}

func defaultStr(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}

func cleanErr(err error, out []byte) string {
	s := strings.TrimSpace(string(out))
	if s != "" {
		return s
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func newID(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s_%d_%s", prefix, time.Now().UTC().UnixNano(), hex.EncodeToString(b[:]))
}
