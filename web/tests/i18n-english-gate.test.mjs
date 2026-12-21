import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_JS = path.resolve(__dirname, '../dist/js');

// Tokens that legitimately appear unlocalized across EN/ZH UIs: acronyms,
// protocols, units, CLI/regex toggles, and product/vendor brand names.
const ALLOWED_TOKENS = new Set([
  'tcp', 'udp', 'http', 'https', 'ws', 'wss', 'json', 'jsonl', 'yaml', 'yml',
  'toml', 'xml', 'html', 'css', 'js', 'csv', 'txt', 'md', 'pdf', 'svg', 'png',
  'tls', 'ssl', 'mtls', 'aes', 'aes-256-gcm', 'gcm', 'sha', 'sha-1', 'sha-256',
  'hmac', 'hmac-sha1', 'hmac-sha256', 'sigv4', 'tc3', 'tc3-hmac-sha256', 'pop',
  'cidr', 'ip', 'ipv4', 'ipv6', 'dns', 'dns-01', 'http-01', 'sni', 'mx', 'spf',
  'pid', 'ppid', 'rss', 'vsz', 'cpu', 'mem', 'ram', 'swap', 'io', 'iops', 'fd',
  'ssh', 'sshd', 'sftp', 'scp', 'tty', 'pty', 'url', 'uri', 'api', 'rest',
  'rpc', 'json-rpc', 'mcp', 'cli', 'sdk', 'tui', 'gui', 'ui', 'ux', 'spa',
  'sse', 'cors', 'csrf', 'csp', 'xss', 'ssrf', 'waf', 'lb', 'rps', 'ttl',
  'totp', '2fa', 'mfa', 'rbac', 'acl', 'pem', 'der', 'csr', 'rsa', 'ecdsa',
  'ed25519', 'pbkdf2', 'utf-8', 'ascii', 'base64', 'hex', 'gzip', 'gz', 'zip',
  'tar', 'tar.gz', 'kenc', 'keelenc1', 'keelenc2', 'cron', 'env', 'eof',
  'ok', 'id', 'ids', 'uid', 'gid', 'os', 'cn', 'us', 'en', 'zh', 'utc', 'gmt',
  'iso', 'rfc', 'acme', 's3', 'arn', 'aws', 'iam', 'r2', 'b2', 'cos', 'oss',
  'kb', 'mb', 'gb', 'tb', 'kib', 'mib', 'gib', 'ms', 'sec', 'min', 'hr', 'hrs',
  'b', 'kb/s', 'mb/s', 'gb/s', 'kbps', 'mbps', 'gbps', 'err', 'warn', 'info',
  'get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'any', 'all',
  'none', 'off', 'on', 'up', 'down', 'n/a', 'na', 'stdin', 'stdout', 'stderr',
  'sigterm', 'sigkill', 'sighup', 'sigint', 'kill', 'term', 'hup', 'int',
  'v1', 'v2', 'v3', 'v4', 'qr', 'jwt', 'oauth', 'oidc', 'ldap', 'saml', 'ftp',
  'keel', 'nginx', 'caddy', 'traefik', 'haproxy', 'docker', 'compose',
  'podman', 'kubernetes', 'k8s', 'systemd', 'journald', 'nft', 'nftables',
  'ufw', 'iptables', 'fail2ban', 'openssh', 'xterm', 'xterm.js', 'git',
  'github', 'gitlab', 'gitea', 'cloudflare', 'alidns', 'aliyun', 'dnspod',
  'tencent', 'route53', 'bark', 'ntfy', 'telegram', 'slack', 'discord',
  'dingtalk', 'feishu', 'wecom', 'webhook', 'webhooks', 'minio', 'wasabi',
  'mysql', 'mariadb', 'postgres', 'postgresql', 'pg', 'redis', 'sqlite',
  'sqlite3', 'mongodb', 'mongo', 'rabbitmq', 'nextcloud', 'alist', 'grafana',
  'prometheus', 'uptime', 'kuma', 'vaultwarden', 'n8n', 'memos', 'wordpress',
  'portainer', 'adminer', 'phpmyadmin', 'syncthing', 'claude', 'cursor',
  'codex', 'antigravity', 'desktop', 'code', 'linux', 'macos', 'darwin',
  'windows', 'amd64', 'arm64', 'armv7', 'x86_64', 'alpine', 'ubuntu', 'debian',
  'centos', 'rhel', 'fedora', 'apt', 'dnf', 'apk', 'yum', 'sh', 'bash', 'zsh',
  'vim', 'htop', 'curl', 'sql', 'nosql', 'localhost', 'example.com', 'www',
  'ascii', 'ecma', 'es2022', 'semver', 'cidr', 'cgo', 'etag', 'mime', 'http2',
]);

// Strip JS line/block comments while preserving newlines and string/template delimiters.
function stripComments(src) {
  let out = '';
  let i = 0;
  let mode = 'code'; // code | squote | dquote | template | lcomment | bcomment
  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1];
    if (mode === 'code') {
      if (ch === '/' && next === '/') {
        mode = 'lcomment';
        i += 2;
        continue;
      }
      if (ch === '/' && next === '*') {
        mode = 'bcomment';
        i += 2;
        continue;
      }
      if (ch === "'") mode = 'squote';
      else if (ch === '"') mode = 'dquote';
      else if (ch === '`') mode = 'template';
      out += ch;
      i += 1;
    } else if (mode === 'lcomment') {
      if (ch === '\n') {
        mode = 'code';
        out += '\n';
      }
      i += 1;
    } else if (mode === 'bcomment') {
      if (ch === '*' && next === '/') {
        mode = 'code';
        i += 2;
      } else {
        if (ch === '\n') out += '\n';
        i += 1;
      }
    } else {
      out += ch;
      if (ch === '\\' && i + 1 < src.length) {
        out += src[i + 1];
        i += 2;
        continue;
      }
      if ((mode === 'squote' && ch === "'") || (mode === 'dquote' && ch === '"') || (mode === 'template' && ch === '`')) {
        mode = 'code';
      }
      i += 1;
    }
  }
  return out;
}

// Replace ${...} interpolations (balanced braces) with a neutral token so HTML text
// scans do not mistake JS expressions for visible English prose.
function stripInterpolations(str) {
  let out = '';
  let i = 0;
  while (i < str.length) {
    if (str[i] === '$' && str[i + 1] === '{') {
      let depth = 1;
      i += 2;
      while (i < str.length && depth > 0) {
        if (str[i] === '{') depth += 1;
        else if (str[i] === '}') depth -= 1;
        else if (str[i] === '\n') out += '\n';
        i += 1;
      }
      out += ' \u0000 ';
    } else {
      out += str[i];
      i += 1;
    }
  }
  return out;
}

function isBareEnglishProse(raw) {
  if (!raw) return false;
  const cleaned = raw
    .replace(/\u0000/g, ' ')
    .replace(/&[a-z#0-9]+;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return false;
  // Ignore genuine language autonyms and shell/CLI command placeholders.
  if (cleaned === 'English' || cleaned === 'ls -la' || /^docker run\s+/i.test(cleaned)) return false;
  // Ignore URLs, paths, CLI flags/commands, env assignments, email/host examples, regex glyphs.
  if (/^(https?:\/\/|\/|\.\/|~\/|@|#\/|\*|-[a-z]|\.\*|\[|\{)/i.test(cleaned)) return false;
  if (/^[a-z0-9_.-]+@[a-z0-9_.-]+$/i.test(cleaned)) return false;
  if (/^[A-Z0-9_]+=/.test(cleaned)) return false;
  if (/^[a-z0-9_.-]+:[0-9a-z_.*-]+$/i.test(cleaned)) return false;
  if (/^[a-z0-9_./:-]+\.(json|yaml|yml|conf|log|key|pem|env|gz|zip|service|nft|db)$/i.test(cleaned)) return false;
  if (/^[0-9\s.,:;/%+*()\-–—|<>=~x×#]+$/i.test(cleaned)) return false;
  // Must contain at least one ASCII word of 2+ letters.
  const words = cleaned.match(/[A-Za-z][A-Za-z0-9._/-]*/g);
  if (!words || words.length === 0) return false;

  const nonAllowed = words.filter((w) => {
    const low = w.toLowerCase().replace(/[.:;,!?]+$/g, '');
    if (low.length <= 1) return false;
    if (ALLOWED_TOKENS.has(low)) return false;
    // Allow version strings (v1.2.3), CSS/ID tokens (a-b), numbers with units (100ms, 64KiB).
    if (/^v?\d+(\.\d+)*[a-z%]*$/i.test(low)) return false;
    if (/^\d+(ms|s|m|h|d|b|kb|mb|gb|tb|kib|mib|gib|rps|px)$/i.test(low)) return false;
    // Allow ALL-CAPS short acronyms (<=5 chars, e.g. ACL, TTL, DNS).
    if (/^[A-Z]{2,5}$/.test(w)) return false;
    // Allow obvious domain/path/file/example values (e.g. app.example.com, db_backup.sql).
    if (/[./_]/.test(w)) return false;
    return true;
  });
  if (nonAllowed.length === 0) return false;

  // Flag multi-word prose (>= 2 non-allowed words) or any single capitalized UI word >= 3 chars
  // (e.g. "Save", "Cancel", "Delete", "Overview", "Loading...").
  if (nonAllowed.length >= 2) return true;
  const sole = nonAllowed[0];
  return sole.length >= 3 && /^[A-Z][a-z]+$/.test(sole);
}

function lineNumberAt(src, idx) {
  let line = 1;
  for (let i = 0; i < idx && i < src.length; i += 1) {
    if (src.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function scanSource(rel, rawSrc) {
  const src = stripComments(rawSrc);
  const hits = [];

  // 1. Attribute literals: placeholder/title/aria-label/data-label="..."
  const attrRe = /\b(placeholder|title|aria-label|data-label)\s*=\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)')/g;
  for (const m of src.matchAll(attrRe)) {
    const val = m[2] ?? m[3] ?? '';
    if (val.includes('${')) continue;
    if (isBareEnglishProse(val)) {
      hits.push({ rel, line: lineNumberAt(src, m.index), kind: `attr:${m[1]}`, text: val.trim().slice(0, 80) });
    }
  }

  // 2. Direct toast('...') / dismissibleToast('...') English string literals.
  const toastRe = /\b(?:dismissibleToast|toast)\s*\(\s*(?:'([^'\\]*(?:\\.[^'\\]*)*)'|"([^"\\]*(?:\\.[^"\\]*)*)")/g;
  for (const m of src.matchAll(toastRe)) {
    const val = m[1] ?? m[2] ?? '';
    if (isBareEnglishProse(val)) {
      hits.push({ rel, line: lineNumberAt(src, m.index), kind: 'toast', text: val.trim().slice(0, 80) });
    }
  }

  // 3. HTML text nodes inside template literals (e.g. `<th>Name</th>`, `<button>Save</button>`).
  const tplRe = /`((?:\\.|[^`\\])*)`/g;
  for (const tm of src.matchAll(tplRe)) {
    const body = tm[1];
    if (!body.includes('<') || !body.includes('>')) continue;
    const masked = stripInterpolations(body);
    // Skip <script>/<style>/<pre>/<code> content by matching direct tag text outside angle brackets.
    const textRe = />([^<>]+)</g;
    for (const xm of masked.matchAll(textRe)) {
      const text = xm[1];
      if (!text || /^\s*$/.test(text)) continue;
      // Skip JS comparison fragments that happen to sit between '>' and '<'.
      if (/(&&|\|\||=>|===|!==|;\s|\breturn\b|\bconst\b|\blet\b|\bfunction\b|\bvar\b)/.test(text)) continue;
      if (isBareEnglishProse(text)) {
        const display = text.replace(/\u0000/g, '${…}').replace(/\s+/g, ' ').trim();
        hits.push({
          rel,
          line: lineNumberAt(src, tm.index + xm.index),
          kind: 'html-text',
          text: display.slice(0, 80),
        });
      }
    }
  }

  return hits;
}

test('zero bare English UI prose in app.js and views/*.js (100% routed via i18n.js)', () => {
  const viewsDir = path.join(DIST_JS, 'views');
  const targets = [
    path.join(DIST_JS, 'app.js'),
    ...fs.readdirSync(viewsDir).filter((f) => f.endsWith('.js')).sort().map((f) => path.join(viewsDir, f)),
  ];

  const allHits = [];
  for (const full of targets) {
    const rel = path.relative(DIST_JS, full);
    const hits = scanSource(rel, fs.readFileSync(full, 'utf8'));
    allHits.push(...hits);
  }

  if (allHits.length > 0) {
    const sample = allHits.slice(0, 40).map((h) => `  ${h.rel}:${h.line} [${h.kind}] "${h.text}"`).join('\n');
    assert.fail(
      `found ${allHits.length} bare English UI literal(s) not routed via t():\n${sample}` +
        (allHits.length > 40 ? `\n  ... and ${allHits.length - 40} more` : '')
    );
  }
});
