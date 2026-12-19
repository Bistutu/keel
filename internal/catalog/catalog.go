// Package catalog provides an offline-safe, embedded catalog of curated
// self-hosted Docker Compose application templates for Keel.
// It uses only the Go standard library and has no coupling to internal/model.
package catalog

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// PortHint describes a default exposed port for a template.
type PortHint struct {
	Host      int    `json:"host"`
	Container int    `json:"container"`
	Proto     string `json:"proto"`
	Label     string `json:"label"`
}

// Field describes a user-configurable form input rendered by the UI or MCP client.
type Field struct {
	Key      string   `json:"key"`
	Label    string   `json:"label"`
	Type     string   `json:"type"` // text|password|port|domain|bool|select
	Default  string   `json:"default,omitempty"`
	Required bool     `json:"required,omitempty"`
	Secret   bool     `json:"secret,omitempty"`
	Options  []string `json:"options,omitempty"`
	Help     string   `json:"help,omitempty"`
}

// Template describes an offline-safe Compose application template.
type Template struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Category    string     `json:"category"`
	Summary     string     `json:"summary"`
	Description string     `json:"description"`
	Image       string     `json:"image"`
	Arch        []string   `json:"arch"`
	Ports       []PortHint `json:"ports,omitempty"`
	Fields      []Field    `json:"fields,omitempty"`
	ProxyPort   int        `json:"proxy_port,omitempty"`
	Volumes     []string   `json:"volumes,omitempty"`
	DocsURL     string     `json:"docs_url,omitempty"`
}

// RenderedApp is the validated output produced by Render.
type RenderedApp struct {
	TemplateID        string            `json:"template_id"`
	AppName           string            `json:"app_name"`
	ComposeYAML       string            `json:"compose_yaml"`
	Env               map[string]string `json:"env"`
	DefaultSiteDomain string            `json:"default_site_domain,omitempty"`
	ProxyPort         int               `json:"proxy_port,omitempty"`
	Warnings          []string          `json:"warnings,omitempty"`
}

type templateSpec struct {
	tpl    Template
	render func(appName string, vals map[string]string) (compose string, env map[string]string, proxyPort int, warnings []string)
}

var (
	// ErrNotFound indicates the requested template ID does not exist.
	ErrNotFound = errors.New("catalog template not found")

	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	domainRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
)

// List returns curated templates filtered optionally by category and search query.
func List(category, query string) []Template {
	cat := strings.ToLower(strings.TrimSpace(category))
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]Template, 0, len(specs))
	for _, sp := range specs {
		t := sp.tpl
		if cat != "" && cat != "all" && !strings.EqualFold(t.Category, cat) {
			continue
		}
		if q != "" {
			hay := strings.ToLower(t.ID + " " + t.Name + " " + t.Category + " " + t.Summary + " " + t.Description + " " + t.Image)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, cloneTemplate(t))
	}
	return out
}

// Get returns a single template by ID.
func Get(id string) (Template, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, sp := range specs {
		if sp.tpl.ID == id {
			return cloneTemplate(sp.tpl), true
		}
	}
	return Template{}, false
}

// Categories returns the sorted list of distinct template categories.
func Categories() []string {
	seen := make(map[string]bool)
	out := make([]string, 0, 8)
	for _, sp := range specs {
		if !seen[sp.tpl.Category] {
			seen[sp.tpl.Category] = true
			out = append(out, sp.tpl.Category)
		}
	}
	sort.Strings(out)
	return out
}

// Render validates user inputs, auto-generates cryptographic secrets for empty
// secret fields, and produces a hardened Docker Compose YAML and .env map.
func Render(id string, values map[string]string) (RenderedApp, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	var spec *templateSpec
	for i := range specs {
		if specs[i].tpl.ID == id {
			spec = &specs[i]
			break
		}
	}
	if spec == nil {
		return RenderedApp{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}

	appName := spec.tpl.ID
	if values != nil {
		if rawName := strings.TrimSpace(values["app_name"]); rawName != "" {
			appName = strings.ToLower(rawName)
		}
	}
	if !nameRe.MatchString(appName) {
		return RenderedApp{}, fmt.Errorf("invalid app_name %q: must match %s", appName, nameRe.String())
	}

	resolved := make(map[string]string, len(spec.tpl.Fields))
	var autoWarnings []string

	for _, f := range spec.tpl.Fields {
		raw := ""
		if values != nil {
			raw = values[f.Key]
		}
		if hasControlChars(raw) {
			return RenderedApp{}, fmt.Errorf("field %q contains disallowed newline or control characters", f.Key)
		}
		val := strings.TrimSpace(raw)
		if val == "" {
			val = f.Default
		}

		if f.Secret && val == "" {
			secret, err := randomHexSecret(18)
			if err != nil {
				return RenderedApp{}, fmt.Errorf("generate secret for %q: %w", f.Key, err)
			}
			val = secret
			autoWarnings = append(autoWarnings, fmt.Sprintf("已为 %s 自动生成随机高强度密钥（仅保存在受保护的 .env 中）", f.Key))
		}

		if f.Required && val == "" {
			return RenderedApp{}, fmt.Errorf("field %q is required", f.Key)
		}

		switch f.Type {
		case "port":
			if val != "" {
				p, err := strconv.Atoi(val)
				if err != nil || p < 1 || p > 65535 {
					return RenderedApp{}, fmt.Errorf("field %q must be a valid TCP/UDP port (1-65535)", f.Key)
				}
				val = strconv.Itoa(p)
			}
		case "domain":
			if val != "" && !domainRe.MatchString(val) && val != "localhost" {
				return RenderedApp{}, fmt.Errorf("field %q must be a valid domain name (got %q)", f.Key, val)
			}
		case "bool":
			if val != "" {
				switch strings.ToLower(val) {
				case "true", "1", "yes", "on":
					val = "true"
				case "false", "0", "no", "off":
					val = "false"
				default:
					return RenderedApp{}, fmt.Errorf("field %q must be a boolean", f.Key)
				}
			}
		case "select":
			if val != "" && len(f.Options) > 0 {
				ok := false
				for _, opt := range f.Options {
					if val == opt {
						ok = true
						break
					}
				}
				if !ok {
					return RenderedApp{}, fmt.Errorf("field %q must be one of %v", f.Key, f.Options)
				}
			}
		}
		resolved[f.Key] = val
	}

	compose, env, proxyPort, warnings := spec.render(appName, resolved)
	if env == nil {
		env = make(map[string]string)
	}
	allWarnings := append(autoWarnings, warnings...)
	domain := resolved["domain"]

	return RenderedApp{
		TemplateID:        spec.tpl.ID,
		AppName:           appName,
		ComposeYAML:       compose,
		Env:               env,
		DefaultSiteDomain: domain,
		ProxyPort:         proxyPort,
		Warnings:          allWarnings,
	}, nil
}

func cloneTemplate(t Template) Template {
	cp := t
	if t.Arch != nil {
		cp.Arch = append([]string(nil), t.Arch...)
	}
	if t.Ports != nil {
		cp.Ports = append([]PortHint(nil), t.Ports...)
	}
	if t.Volumes != nil {
		cp.Volumes = append([]string(nil), t.Volumes...)
	}
	if t.Fields != nil {
		cp.Fields = make([]Field, len(t.Fields))
		for i, f := range t.Fields {
			cp.Fields[i] = f
			if f.Options != nil {
				cp.Fields[i].Options = append([]string(nil), f.Options...)
			}
		}
	}
	return cp
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || s[i] == '\r' || s[i] == 0 {
			return true
		}
	}
	return false
}

func randomHexSecret(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func mustPort(vals map[string]string, key string, fallback int) int {
	if v, err := strconv.Atoi(vals[key]); err == nil && v >= 1 && v <= 65535 {
		return v
	}
	return fallback
}

func yamlSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

var commonArch = []string{"amd64", "arm64"}

var specs = []templateSpec{
	{
		tpl: Template{
			ID:          "nginx",
			Name:        "Nginx",
			Category:    "web",
			Summary:     "高性能静态站点与反向代理服务器",
			Description: "基于官方 nginx:alpine 镜像的轻量 Web 服务器，默认挂载静态目录与配置目录，适合托管前端产物或作为独立网关。",
			Image:       "nginx:1.27-alpine",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 8080, Container: 80, Proto: "tcp", Label: "HTTP"}},
			ProxyPort:   8080,
			Volumes:     []string{"./html:/usr/share/nginx/html:ro", "./conf.d:/etc/nginx/conf.d:ro"},
			DocsURL:     "https://nginx.org/en/docs/",
			Fields: []Field{
				{Key: "http_port", Label: "宿主机端口", Type: "port", Default: "8080", Required: true, Help: "默认仅绑定到 127.0.0.1"},
				{Key: "domain", Label: "绑定域名（可选）", Type: "domain", Help: "用于后续生成反代站点建议"},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "http_port", 8080)
			y := fmt.Sprintf(`services:
  %s:
    image: nginx:1.27-alpine
    restart: unless-stopped
    ports:
      - "127.0.0.1:%d:80"
    volumes:
      - ./html:/usr/share/nginx/html:ro
      - ./conf.d:/etc/nginx/conf.d:ro
`, app, p)
			return y, map[string]string{"HTTP_PORT": strconv.Itoa(p)}, p, nil
		},
	},
	{
		tpl: Template{
			ID:          "caddy",
			Name:        "Caddy",
			Category:    "web",
			Summary:     "自动 HTTPS 的现代反向代理与静态服务器",
			Description: "内置 ACME 自动签发与续期 TLS 证书，语法简洁，与 Keel 导出的 Caddyfile 无缝衔接。",
			Image:       "caddy:2-alpine",
			Arch:        commonArch,
			Ports: []PortHint{
				{Host: 80, Container: 80, Proto: "tcp", Label: "HTTP"},
				{Host: 443, Container: 443, Proto: "tcp", Label: "HTTPS"},
			},
			Volumes: []string{"./Caddyfile:/etc/caddy/Caddyfile:ro", "caddy_data:/data", "caddy_config:/config"},
			DocsURL: "https://caddyserver.com/docs/",
			Fields: []Field{
				{Key: "http_port", Label: "HTTP 端口", Type: "port", Default: "80", Required: true},
				{Key: "https_port", Label: "HTTPS 端口", Type: "port", Default: "443", Required: true},
				{Key: "email", Label: "ACME 联系邮箱（可选）", Type: "text", Help: "用于证书到期通知"},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			hp := mustPort(v, "http_port", 80)
			sp := mustPort(v, "https_port", 443)
			y := fmt.Sprintf(`services:
  %s:
    image: caddy:2-alpine
    restart: unless-stopped
    ports:
      - "%d:80"
      - "%d:443"
      - "%d:443/udp"
    env_file:
      - .env
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy_data:/data
      - caddy_config:/config

volumes:
  caddy_data:
  caddy_config:
`, app, hp, sp, sp)
			env := map[string]string{"ACME_EMAIL": v["email"]}
			return y, env, hp, []string{"Caddy 需要宿主机 80/443 端口未被其他反代占用"}
		},
	},
	{
		tpl: Template{
			ID:          "postgresql",
			Name:        "PostgreSQL",
			Category:    "database",
			Summary:     "可靠的关系型数据库（默认仅本机监听）",
			Description: "官方 postgres:16-alpine 镜像，启用持久化数据卷与健康检查，密码为空时自动生成。",
			Image:       "postgres:16-alpine",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 5432, Container: 5432, Proto: "tcp", Label: "PostgreSQL"}},
			Volumes:     []string{"pgdata:/var/lib/postgresql/data"},
			DocsURL:     "https://www.postgresql.org/docs/",
			Fields: []Field{
				{Key: "db_port", Label: "宿主机端口", Type: "port", Default: "5432", Required: true},
				{Key: "db_name", Label: "初始数据库名", Type: "text", Default: "app", Required: true},
				{Key: "db_user", Label: "管理员用户名", Type: "text", Default: "keel", Required: true},
				{Key: "db_password", Label: "管理员密码", Type: "password", Secret: true, Help: "留空将自动生成高强度随机密码"},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "db_port", 5432)
			y := fmt.Sprintf(`services:
  %s:
    image: postgres:16-alpine
    restart: unless-stopped
    ports:
      - "127.0.0.1:%d:5432"
    env_file:
      - .env
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U $${POSTGRES_USER} -d $${POSTGRES_DB}"]
      interval: 15s
      timeout: 5s
      retries: 5

volumes:
  pgdata:
`, app, p)
			env := map[string]string{
				"POSTGRES_DB":       v["db_name"],
				"POSTGRES_USER":     v["db_user"],
				"POSTGRES_PASSWORD": v["db_password"],
			}
			return y, env, 0, []string{"数据库端口默认仅绑定 127.0.0.1，请勿直接暴露到公网"}
		},
	},
	{
		tpl: Template{
			ID:          "redis",
			Name:        "Redis",
			Category:    "database",
			Summary:     "内存键值缓存与队列服务",
			Description: "开启 AOF 持久化与密码认证，默认仅监听回环地址 127.0.0.1。",
			Image:       "redis:7-alpine",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 6379, Container: 6379, Proto: "tcp", Label: "Redis"}},
			Volumes:     []string{"redis_data:/data"},
			DocsURL:     "https://redis.io/docs/",
			Fields: []Field{
				{Key: "redis_port", Label: "宿主机端口", Type: "port", Default: "6379", Required: true},
				{Key: "redis_password", Label: "访问密码", Type: "password", Secret: true, Help: "留空自动生成随机密码"},
				{Key: "appendonly", Label: "开启 AOF 持久化", Type: "bool", Default: "true"},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "redis_port", 6379)
			aof := "yes"
			if v["appendonly"] == "false" {
				aof = "no"
			}
			y := fmt.Sprintf(`services:
  %s:
    image: redis:7-alpine
    restart: unless-stopped
    command: ["sh", "-c", "redis-server --appendonly %s --requirepass \"$${REDIS_PASSWORD}\""]
    ports:
      - "127.0.0.1:%d:6379"
    env_file:
      - .env
    volumes:
      - redis_data:/data
    healthcheck:
      test: ["CMD-SHELL", "REDISCLI_AUTH=\"$${REDIS_PASSWORD}\" redis-cli ping | grep -q PONG"]
      interval: 15s
      timeout: 5s
      retries: 5

volumes:
  redis_data:
`, app, aof, p)
			return y, map[string]string{"REDIS_PASSWORD": v["redis_password"]}, 0, []string{"Redis 默认仅绑定 127.0.0.1 并强制密码认证"}
		},
	},
	{
		tpl: Template{
			ID:          "mariadb",
			Name:        "MariaDB",
			Category:    "database",
			Summary:     "兼容 MySQL 的轻量开源关系型数据库",
			Description: "适合 WordPress、Gitea 及传统 PHP/Python 应用，自动生成 root 与应用密码。",
			Image:       "mariadb:11",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 3306, Container: 3306, Proto: "tcp", Label: "MariaDB"}},
			Volumes:     []string{"mariadb_data:/var/lib/mysql"},
			DocsURL:     "https://mariadb.org/documentation/",
			Fields: []Field{
				{Key: "db_port", Label: "宿主机端口", Type: "port", Default: "3306", Required: true},
				{Key: "db_name", Label: "初始数据库名", Type: "text", Default: "app", Required: true},
				{Key: "db_user", Label: "应用用户名", Type: "text", Default: "appuser", Required: true},
				{Key: "db_password", Label: "应用密码", Type: "password", Secret: true},
				{Key: "root_password", Label: "Root 密码", Type: "password", Secret: true},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "db_port", 3306)
			y := fmt.Sprintf(`services:
  %s:
    image: mariadb:11
    restart: unless-stopped
    ports:
      - "127.0.0.1:%d:3306"
    env_file:
      - .env
    volumes:
      - mariadb_data:/var/lib/mysql
    healthcheck:
      test: ["CMD", "healthcheck.sh", "--connect", "--innodb_initialized"]
      interval: 20s
      timeout: 5s
      retries: 5

volumes:
  mariadb_data:
`, app, p)
			env := map[string]string{
				"MARIADB_DATABASE":      v["db_name"],
				"MARIADB_USER":          v["db_user"],
				"MARIADB_PASSWORD":      v["db_password"],
				"MARIADB_ROOT_PASSWORD": v["root_password"],
			}
			return y, env, 0, []string{"数据库端口默认仅绑定 127.0.0.1"}
		},
	},
	{
		tpl: Template{
			ID:          "mysql",
			Name:        "MySQL",
			Category:    "database",
			Summary:     "MySQL 8.4 LTS 关系型数据库",
			Description: "适用于要求原版 MySQL 协议与特性的业务系统，启用持久化数据卷与健康检查。",
			Image:       "mysql:8.4",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 3306, Container: 3306, Proto: "tcp", Label: "MySQL"}},
			Volumes:     []string{"mysql_data:/var/lib/mysql"},
			DocsURL:     "https://dev.mysql.com/doc/",
			Fields: []Field{
				{Key: "db_port", Label: "宿主机端口", Type: "port", Default: "3306", Required: true},
				{Key: "db_name", Label: "初始数据库名", Type: "text", Default: "app", Required: true},
				{Key: "db_user", Label: "应用用户名", Type: "text", Default: "appuser", Required: true},
				{Key: "db_password", Label: "应用密码", Type: "password", Secret: true},
				{Key: "root_password", Label: "Root 密码", Type: "password", Secret: true},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "db_port", 3306)
			y := fmt.Sprintf(`services:
  %s:
    image: mysql:8.4
    restart: unless-stopped
    ports:
      - "127.0.0.1:%d:3306"
    env_file:
      - .env
    volumes:
      - mysql_data:/var/lib/mysql
    healthcheck:
      test: ["CMD-SHELL", "mysqladmin ping -h 127.0.0.1 -uroot -p\"$${MYSQL_ROOT_PASSWORD}\" --silent"]
      interval: 20s
      timeout: 5s
      retries: 5

volumes:
  mysql_data:
`, app, p)
			env := map[string]string{
				"MYSQL_DATABASE":      v["db_name"],
				"MYSQL_USER":          v["db_user"],
				"MYSQL_PASSWORD":      v["db_password"],
				"MYSQL_ROOT_PASSWORD": v["root_password"],
			}
			return y, env, 0, []string{"数据库端口默认仅绑定 127.0.0.1"}
		},
	},
	{
		tpl: Template{
			ID:          "uptime-kuma",
			Name:        "Uptime Kuma",
			Category:    "monitoring",
			Summary:     "美观轻量的服务可用性拨测与状态页",
			Description: "支持 HTTP/TCP/DNS/Ping 监控、多渠道告警与公开状态页，资源占用极低。",
			Image:       "louislam/uptime-kuma:1",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 3001, Container: 3001, Proto: "tcp", Label: "Web UI"}},
			ProxyPort:   3001,
			Volumes:     []string{"uptime_kuma_data:/app/data"},
			DocsURL:     "https://github.com/louislam/uptime-kuma",
			Fields: []Field{
				{Key: "http_port", Label: "宿主机端口", Type: "port", Default: "3001", Required: true},
				{Key: "domain", Label: "反代域名（可选）", Type: "domain"},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "http_port", 3001)
			y := fmt.Sprintf(`services:
  %s:
    image: louislam/uptime-kuma:1
    restart: unless-stopped
    ports:
      - "127.0.0.1:%d:3001"
    volumes:
      - uptime_kuma_data:/app/data

volumes:
  uptime_kuma_data:
`, app, p)
			return y, map[string]string{}, p, nil
		},
	},
	{
		tpl: Template{
			ID:          "gitea",
			Name:        "Gitea",
			Category:    "dev",
			Summary:     "自托管轻量 Git 代码仓库与 CI 平台",
			Description: "单容器内建 SQLite 支持，也可对接外部 PostgreSQL，提供 Web 与 SSH Git 访问。",
			Image:       "gitea/gitea:1.22",
			Arch:        commonArch,
			Ports: []PortHint{
				{Host: 3000, Container: 3000, Proto: "tcp", Label: "Web UI"},
				{Host: 2222, Container: 22, Proto: "tcp", Label: "Git SSH"},
			},
			ProxyPort: 3000,
			Volumes:   []string{"gitea_data:/data"},
			DocsURL:   "https://docs.gitea.com/",
			Fields: []Field{
				{Key: "http_port", Label: "Web 端口", Type: "port", Default: "3000", Required: true},
				{Key: "ssh_port", Label: "Git SSH 端口", Type: "port", Default: "2222", Required: true},
				{Key: "domain", Label: "访问域名（可选）", Type: "domain"},
				{Key: "tz", Label: "时区", Type: "text", Default: "Asia/Shanghai"},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			hp := mustPort(v, "http_port", 3000)
			sp := mustPort(v, "ssh_port", 2222)
			y := fmt.Sprintf(`services:
  %s:
    image: gitea/gitea:1.22
    restart: unless-stopped
    ports:
      - "127.0.0.1:%d:3000"
      - "%d:22"
    env_file:
      - .env
    volumes:
      - gitea_data:/data

volumes:
  gitea_data:
`, app, hp, sp)
			env := map[string]string{
				"USER_UID": "1000",
				"USER_GID": "1000",
				"TZ":       v["tz"],
			}
			if d := v["domain"]; d != "" {
				env["GITEA__server__DOMAIN"] = d
				env["GITEA__server__ROOT_URL"] = "https://" + d + "/"
			}
			return y, env, hp, nil
		},
	},
	{
		tpl: Template{
			ID:          "minio",
			Name:        "MinIO",
			Category:    "storage",
			Summary:     "兼容 S3 协议的高性能对象存储",
			Description: "适合备份归档、静态附件和私有对象存储，分离 S3 API 与管理控制台端口。",
			Image:       "minio/minio:latest",
			Arch:        commonArch,
			Ports: []PortHint{
				{Host: 9000, Container: 9000, Proto: "tcp", Label: "S3 API"},
				{Host: 9001, Container: 9001, Proto: "tcp", Label: "Console"},
			},
			ProxyPort: 9001,
			Volumes:   []string{"minio_data:/data"},
			DocsURL:   "https://min.io/docs/minio/linux/index.html",
			Fields: []Field{
				{Key: "api_port", Label: "S3 API 端口", Type: "port", Default: "9000", Required: true},
				{Key: "console_port", Label: "管理控制台端口", Type: "port", Default: "9001", Required: true},
				{Key: "root_user", Label: "Root Access Key", Type: "text", Default: "minioadmin", Required: true},
				{Key: "root_password", Label: "Root Secret Key", Type: "password", Secret: true},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			ap := mustPort(v, "api_port", 9000)
			cp := mustPort(v, "console_port", 9001)
			y := fmt.Sprintf(`services:
  %s:
    image: minio/minio:latest
    restart: unless-stopped
    command: server /data --console-address ":9001"
    ports:
      - "127.0.0.1:%d:9000"
      - "127.0.0.1:%d:9001"
    env_file:
      - .env
    volumes:
      - minio_data:/data

volumes:
  minio_data:
`, app, ap, cp)
			env := map[string]string{
				"MINIO_ROOT_USER":     v["root_user"],
				"MINIO_ROOT_PASSWORD": v["root_password"],
			}
			return y, env, cp, nil
		},
	},
	{
		tpl: Template{
			ID:          "vaultwarden",
			Name:        "Vaultwarden",
			Category:    "security",
			Summary:     "Rust 编写的轻量 Bitwarden 密码库服务端",
			Description: "内存占用极低，兼容全部 Bitwarden 客户端，自动生成管理后台 ADMIN_TOKEN。",
			Image:       "vaultwarden/server:latest",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 8081, Container: 80, Proto: "tcp", Label: "Web UI"}},
			ProxyPort:   8081,
			Volumes:     []string{"vaultwarden_data:/data"},
			DocsURL:     "https://github.com/dani-garcia/vaultwarden/wiki",
			Fields: []Field{
				{Key: "http_port", Label: "宿主机端口", Type: "port", Default: "8081", Required: true},
				{Key: "domain", Label: "HTTPS 域名", Type: "domain", Required: false},
				{Key: "signups_allowed", Label: "允许新用户注册", Type: "bool", Default: "false"},
				{Key: "admin_token", Label: "Admin Token", Type: "password", Secret: true},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "http_port", 8081)
			y := fmt.Sprintf(`services:
  %s:
    image: vaultwarden/server:latest
    restart: unless-stopped
    ports:
      - "127.0.0.1:%d:80"
    env_file:
      - .env
    volumes:
      - vaultwarden_data:/data

volumes:
  vaultwarden_data:
`, app, p)
			env := map[string]string{
				"SIGNUPS_ALLOWED": v["signups_allowed"],
				"ADMIN_TOKEN":     v["admin_token"],
			}
			if d := v["domain"]; d != "" {
				env["DOMAIN"] = "https://" + d
			}
			return y, env, p, []string{"浏览器扩展要求通过 HTTPS 访问 Vaultwarden（WebCrypto API 限制）"}
		},
	},
	{
		tpl: Template{
			ID:          "prometheus",
			Name:        "Prometheus",
			Category:    "monitoring",
			Summary:     "开源时序指标采集与告警系统",
			Description: "默认仅绑定本机地址 127.0.0.1:9090，保留 15 天时序数据并挂载本地配置。",
			Image:       "prom/prometheus:v2.54.1",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 9090, Container: 9090, Proto: "tcp", Label: "HTTP"}},
			ProxyPort:   9090,
			Volumes:     []string{"./prometheus.yml:/etc/prometheus/prometheus.yml:ro", "prometheus_data:/prometheus"},
			DocsURL:     "https://prometheus.io/docs/",
			Fields: []Field{
				{Key: "http_port", Label: "宿主机端口", Type: "port", Default: "9090", Required: true},
				{Key: "retention", Label: "数据保留时长", Type: "select", Default: "15d", Options: []string{"7d", "15d", "30d", "90d"}},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "http_port", 9090)
			ret := v["retention"]
			if ret == "" {
				ret = "15d"
			}
			y := fmt.Sprintf(`services:
  %s:
    image: prom/prometheus:v2.54.1
    restart: unless-stopped
    command:
      - "--config.file=/etc/prometheus/prometheus.yml"
      - "--storage.tsdb.path=/prometheus"
      - %s
    ports:
      - "127.0.0.1:%d:9090"
    volumes:
      - ./prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - prometheus_data:/prometheus

volumes:
  prometheus_data:
`, app, yamlSingleQuote("--storage.tsdb.retention.time="+ret), p)
			return y, map[string]string{}, p, []string{"启动前请在栈目录放置 prometheus.yml 配置文件"}
		},
	},
	{
		tpl: Template{
			ID:          "grafana",
			Name:        "Grafana",
			Category:    "monitoring",
			Summary:     "指标可视化仪表盘与告警平台",
			Description: "官方 grafana/grafana-oss 镜像，自动生成管理员初始密码。",
			Image:       "grafana/grafana-oss:11.2.2",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 3002, Container: 3000, Proto: "tcp", Label: "Web UI"}},
			ProxyPort:   3002,
			Volumes:     []string{"grafana_data:/var/lib/grafana"},
			DocsURL:     "https://grafana.com/docs/",
			Fields: []Field{
				{Key: "http_port", Label: "宿主机端口", Type: "port", Default: "3002", Required: true},
				{Key: "admin_user", Label: "管理员账号", Type: "text", Default: "admin", Required: true},
				{Key: "admin_password", Label: "管理员密码", Type: "password", Secret: true},
				{Key: "domain", Label: "反代域名（可选）", Type: "domain"},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "http_port", 3002)
			y := fmt.Sprintf(`services:
  %s:
    image: grafana/grafana-oss:11.2.2
    restart: unless-stopped
    ports:
      - "127.0.0.1:%d:3000"
    env_file:
      - .env
    volumes:
      - grafana_data:/var/lib/grafana

volumes:
  grafana_data:
`, app, p)
			env := map[string]string{
				"GF_SECURITY_ADMIN_USER":     v["admin_user"],
				"GF_SECURITY_ADMIN_PASSWORD": v["admin_password"],
			}
			if d := v["domain"]; d != "" {
				env["GF_SERVER_ROOT_URL"] = "https://" + d + "/"
			}
			return y, env, p, nil
		},
	},
	{
		tpl: Template{
			ID:          "n8n",
			Name:        "n8n",
			Category:    "automation",
			Summary:     "可视化工作流自动化与 AI Agent 编排引擎",
			Description: "支持 Webhook、定时任务、数据库与大模型节点，自动生成凭据加密密钥。",
			Image:       "docker.n8n.io/n8nio/n8n:latest",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 5678, Container: 5678, Proto: "tcp", Label: "Web UI"}},
			ProxyPort:   5678,
			Volumes:     []string{"n8n_data:/home/node/.n8n"},
			DocsURL:     "https://docs.n8n.io/",
			Fields: []Field{
				{Key: "http_port", Label: "宿主机端口", Type: "port", Default: "5678", Required: true},
				{Key: "domain", Label: "Webhook 域名（可选）", Type: "domain"},
				{Key: "tz", Label: "时区", Type: "text", Default: "Asia/Shanghai"},
				{Key: "encryption_key", Label: "加密密钥", Type: "password", Secret: true},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "http_port", 5678)
			y := fmt.Sprintf(`services:
  %s:
    image: docker.n8n.io/n8nio/n8n:latest
    restart: unless-stopped
    ports:
      - "127.0.0.1:%d:5678"
    env_file:
      - .env
    volumes:
      - n8n_data:/home/node/.n8n

volumes:
  n8n_data:
`, app, p)
			env := map[string]string{
				"GENERIC_TIMEZONE":   v["tz"],
				"TZ":                 v["tz"],
				"N8N_ENCRYPTION_KEY": v["encryption_key"],
			}
			if d := v["domain"]; d != "" {
				env["N8N_HOST"] = d
				env["N8N_PROTOCOL"] = "https"
				env["WEBHOOK_URL"] = "https://" + d + "/"
			}
			return y, env, p, []string{"请妥善备份 N8N_ENCRYPTION_KEY，丢失后无法解密已保存凭据"}
		},
	},
	{
		tpl: Template{
			ID:          "memos",
			Name:        "Memos",
			Category:    "productivity",
			Summary:     "轻快极简的开源自托管备忘录与知识流",
			Description: "单个 Go 二进制镜像 + SQLite，几乎零内存开销，支持 Markdown 与 API。",
			Image:       "neosmemo/memos:stable",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 5230, Container: 5230, Proto: "tcp", Label: "Web UI"}},
			ProxyPort:   5230,
			Volumes:     []string{"memos_data:/var/opt/memos"},
			DocsURL:     "https://www.usememos.com/docs",
			Fields: []Field{
				{Key: "http_port", Label: "宿主机端口", Type: "port", Default: "5230", Required: true},
				{Key: "domain", Label: "反代域名（可选）", Type: "domain"},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "http_port", 5230)
			y := fmt.Sprintf(`services:
  %s:
    image: neosmemo/memos:stable
    restart: unless-stopped
    ports:
      - "127.0.0.1:%d:5230"
    volumes:
      - memos_data:/var/opt/memos

volumes:
  memos_data:
`, app, p)
			return y, map[string]string{}, p, nil
		},
	},
	{
		tpl: Template{
			ID:          "wordpress",
			Name:        "WordPress",
			Category:    "web",
			Summary:     "经典博客与内容管理系统（含 MariaDB）",
			Description: "一键编排 WordPress 与独立内网 MariaDB 数据库，不对外暴露数据库端口。",
			Image:       "wordpress:6.6-apache",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 8082, Container: 80, Proto: "tcp", Label: "Web UI"}},
			ProxyPort:   8082,
			Volumes:     []string{"wp_data:/var/www/html", "wp_db_data:/var/lib/mysql"},
			DocsURL:     "https://wordpress.org/documentation/",
			Fields: []Field{
				{Key: "http_port", Label: "宿主机端口", Type: "port", Default: "8082", Required: true},
				{Key: "domain", Label: "站点域名（可选）", Type: "domain"},
				{Key: "db_password", Label: "数据库密码", Type: "password", Secret: true},
				{Key: "db_root_password", Label: "数据库 Root 密码", Type: "password", Secret: true},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "http_port", 8082)
			y := fmt.Sprintf(`services:
  %s:
    image: wordpress:6.6-apache
    restart: unless-stopped
    depends_on:
      - db
    ports:
      - "127.0.0.1:%d:80"
    environment:
      WORDPRESS_DB_HOST: db
      WORDPRESS_DB_NAME: wordpress
      WORDPRESS_DB_USER: wordpress
      WORDPRESS_DB_PASSWORD: ${MARIADB_PASSWORD}
    volumes:
      - wp_data:/var/www/html

  db:
    image: mariadb:11
    restart: unless-stopped
    env_file:
      - .env
    volumes:
      - wp_db_data:/var/lib/mysql

volumes:
  wp_data:
  wp_db_data:
`, app, p)
			env := map[string]string{
				"MARIADB_DATABASE":      "wordpress",
				"MARIADB_USER":          "wordpress",
				"MARIADB_PASSWORD":      v["db_password"],
				"MARIADB_ROOT_PASSWORD": v["db_root_password"],
			}
			return y, env, p, nil
		},
	},
	{
		tpl: Template{
			ID:          "portainer",
			Name:        "Portainer CE",
			Category:    "infra",
			Summary:     "可视化 Docker 容器与 Swarm 管理控制台",
			Description: "提供镜像、网络、数据卷与容器 Web UI 管理；需挂载宿主机 docker.sock。",
			Image:       "portainer/portainer-ce:lts",
			Arch:        commonArch,
			Ports:       []PortHint{{Host: 9443, Container: 9443, Proto: "tcp", Label: "HTTPS UI"}},
			ProxyPort:   9443,
			Volumes:     []string{"/var/run/docker.sock:/var/run/docker.sock", "portainer_data:/data"},
			DocsURL:     "https://docs.portainer.io/",
			Fields: []Field{
				{Key: "https_port", Label: "HTTPS 端口", Type: "port", Default: "9443", Required: true},
				{Key: "domain", Label: "反代域名（可选）", Type: "domain"},
			},
		},
		render: func(app string, v map[string]string) (string, map[string]string, int, []string) {
			p := mustPort(v, "https_port", 9443)
			y := fmt.Sprintf(`services:
  %s:
    image: portainer/portainer-ce:lts
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:%d:9443"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - portainer_data:/data

volumes:
  portainer_data:
`, app, p)
			return y, map[string]string{}, p, []string{"安全提示：挂载 /var/run/docker.sock 等效于宿主机 root 权限，请保持仅绑定 127.0.0.1"}
		},
	},
}
