import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { esc, formatBytes, formatUptime } from '../dist/js/core/dom.js';
import { parseUnifiedDiff, diffStats, pairSideBySide } from '../dist/js/core/diff.js';
import { renderAreaChart } from '../dist/js/core/charts.js';
import { attentionText, splitEnvText, splitHeadersText } from '../dist/js/core/widgets.js';
import { createT } from '../dist/js/i18n.js';
import { isArchiveFilename } from '../dist/js/views/files.js';
import {
  CRON_TASK_TYPES,
  normalizeTaskType,
  formatScheduleTarget,
  buildSchedulePayload,
} from '../dist/js/views/cron-backups.js';
import { keelAPI } from '../dist/js/api.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_JS = path.resolve(__dirname, '../dist/js');

const ALL_VIEW_MODULES = [
  'overview.js',
  'processes.js',
  'topology.js',
  'logs.js',
  'sites.js',
  'docker.js',
  'apps.js',
  'databases.js',
  'services.js',
  'files.js',
  'terminal.js',
  'firewall.js',
  'security.js',
  'cron-backups.js',
  'plans.js',
  'audit-alerts.js',
  'settings.js',
];

test('esc neutralizes HTML and quotes', () => {
  assert.equal(esc('<script>"a"&\'b\'</script>'), '&lt;script&gt;&quot;a&quot;&amp;&#39;b&#39;&lt;/script&gt;');
});

test('parseUnifiedDiff tracks line numbers and classifies lines', () => {
  const raw = '--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n keep\n-old\n+new';
  const parsed = parseUnifiedDiff(raw);
  assert.deepEqual(
    parsed.map((l) => l.type),
    ['meta', 'meta', 'hunk', 'ctx', 'del', 'add']
  );
  assert.equal(parsed[3].oldLine, '1');
  assert.equal(parsed[3].newLine, '1');
  assert.equal(parsed[4].oldLine, '2');
  assert.equal(parsed[5].newLine, '2');
  assert.deepEqual(diffStats(raw), { added: 1, removed: 1 });
});

test('pairSideBySide aligns deleted and inserted hunks cleanly', () => {
  const raw = '--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n same\n-before\n+after';
  const rows = pairSideBySide(raw).filter((r) => r.kind === 'pair');
  assert.equal(rows.length, 2);
  assert.equal(rows[0].left.text, ' same');
  assert.equal(rows[1].left.text, '-before');
  assert.equal(rows[1].right.text, '+after');
});

test('renderAreaChart handles sparse and populated series safely', () => {
  const single = renderAreaChart({ id: 'c1', title: 'CPU', series: [{ label: 'CPU', values: [42] }], max: 100 });
  assert.match(single, /<circle /);
  const full = renderAreaChart({ id: 'c2', title: 'CPU', series: [{ label: 'CPU', values: [10, 45, 30, 80] }], max: 100 });
  assert.match(full, /<path d="M\d+(?:\.\d+)?,/);
});

test('formatBytes and formatUptime format human-readable units', () => {
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(2048), '2.00 KB');
  assert.equal(formatBytes(10 * 1024 * 1024), '10.0 MB');
  assert.equal(formatUptime(90061), '1d 1h');
  assert.equal(formatUptime(3660), '1h 1m');
});

test('widgets helpers parse env/headers and localize attention items cleanly', () => {
  assert.deepEqual(splitEnvText('# comment\nFOO=bar=baz\nPORT=8080\n'), { FOO: 'bar=baz', PORT: '8080' });
  assert.deepEqual(splitHeadersText('X-Frame-Options: DENY\nX-Foo: a:b\n'), { 'X-Frame-Options': 'DENY', 'X-Foo': 'a:b' });
  const tEn = createT('en');
  assert.deepEqual(attentionText({ title: 'Fallback', detail: 'Details' }, tEn), { title: 'Fallback', detail: 'Details', actionLabel: '' });
  const tZh = createT('zh');
  const codes = [
    'firewall.deadman',
    'plans.pending',
    'drift.detected',
    'security.non_loopback_bind',
    'host.disk_high',
    'host.inode_high',
    'host.mem_high',
    'stack.unhealthy',
    'site.probe_failed',
  ];
  for (const code of codes) {
    const res = attentionText({ code, params: { count: '2', seconds: '30', percent: '91', addr: '0.0.0.0:8090', name: 'app', status: 'error', error: 'timeout', summary: 'fw' } }, tZh);
    assert.ok(!res.title.startsWith('att_') && /[\u4e00-\u9fff]/.test(res.title), `missing zh title for ${code}: ${res.title}`);
    assert.ok(!res.actionLabel.startsWith('att_'), `missing zh action for ${code}: ${res.actionLabel}`);
  }
});

test('all 17 modular view files import cleanly and export mount()', async () => {
  for (const file of ALL_VIEW_MODULES) {
    const mod = await import(`../dist/js/views/${file}`);
    assert.equal(typeof mod.mount, 'function', `views/${file} must export mount(el, ctx)`);
  }
});

test('zero hardcoded CJK prose in views/*.js and app.js (100% routed via i18n.js)', () => {
  const cjkRe = /[\u4e00-\u9fff]/;
  const targets = [
    path.join(DIST_JS, 'app.js'),
    ...ALL_VIEW_MODULES.map((f) => path.join(DIST_JS, 'views', f)),
  ];
  for (const full of targets) {
    const code = fs.readFileSync(full, 'utf8');
    // Allow literal language toggle label '中文' only in app.js.
    const stripped = code.replace(/'中文'/g, "''");
    assert.ok(!cjkRe.test(stripped), `unexpected hardcoded CJK text in ${path.relative(DIST_JS, full)}`);
  }
});

test('PR #5 archive helper and File Manager/App Store API methods exist', () => {
  assert.equal(isArchiveFilename('backup.tar.gz'), true);
  assert.equal(isArchiveFilename('site.TGZ'), true);
  assert.equal(isArchiveFilename('assets.zip'), true);
  assert.equal(isArchiveFilename('compose.yaml'), false);
  for (const fn of [
    'fileBatch', 'fileTrash', 'fileTrashRestore', 'fileTrashEmpty',
    'fileArchive', 'fileExtract', 'fileFetch',
    'apps', 'appPreview', 'appDeploy',
    'dbDrivers', 'dbConnections', 'saveDBConnection', 'deleteDBConnection', 'pingDBConnection',
    'listDBs', 'createDB', 'dropDB', 'listDBTables', 'createDBUser', 'dumpDB', 'queryDB',
    'acmeInfo', 'saveACMECloudflareToken', 'acmeOrders', 'createACMEOrder', 'verifyACMEOrder', 'deleteACMEOrder', 'acmeRenewDue', 'acmeLogs',
    'sshGet', 'sshPreview', 'sshSave', 'sshKeys', 'sshKeyAdd', 'sshKeyDelete',
    'fail2ban', 'fail2banUnban', 'hostSessions',
    'toolboxInfo', 'toolboxHosts', 'toolboxHostsPreview', 'toolboxHostsSave',
    'terminalSnippets', 'saveTerminalSnippet', 'deleteTerminalSnippet',
    'siteAccessStats', 'dockerCreateNetwork', 'dockerCreateVolume',
  ]) {
    assert.equal(typeof keelAPI[fn], 'function', `missing keelAPI.${fn}`);
  }
});

test('PR #10 cron task types helpers and i18n labels match backend contract', () => {
  assert.deepEqual(CRON_TASK_TYPES, ['shell', 'backup_site', 'backup_db', 'url_curl', 'clean_logs', 'renew_ssl']);
  assert.equal(normalizeTaskType({}), 'shell');
  assert.equal(normalizeTaskType({ task_type: 'unknown' }), 'shell');
  assert.equal(normalizeTaskType({ task_type: 'backup_db' }), 'backup_db');

  assert.equal(formatScheduleTarget({ task_type: 'shell', command: 'uptime' }), 'uptime');
  assert.equal(formatScheduleTarget({ task_type: 'backup_site', task_params: { site: 'blog' } }), 'blog');
  assert.equal(formatScheduleTarget({ task_type: 'backup_db', task_params: { conn_id: 'c1', db: 'app' } }), 'c1/app');
  assert.equal(formatScheduleTarget({ task_type: 'url_curl', task_params: { method: 'POST', url: 'https://a.test/hook' } }), 'POST https://a.test/hook');
  assert.equal(formatScheduleTarget({ task_type: 'clean_logs', task_params: { max_age_days: '14' } }), '>14d');
  assert.equal(formatScheduleTarget({ task_type: 'renew_ssl', task_params: { within_days: '15' } }), '<=15d');

  const urlPayload = buildSchedulePayload(
    { name: 'ping', task_type: 'url_curl', cron_expr: '*/5 * * * *', url: 'https://a.test/h', method: 'POST', body: '{"ok":true}', enabled: true },
    { id: 'sch_1' }
  );
  assert.deepEqual(urlPayload, {
    id: 'sch_1',
    name: 'ping',
    task_type: 'url_curl',
    cron_expr: '*/5 * * * *',
    command: '',
    enabled: true,
    task_params: { url: 'https://a.test/h', method: 'POST', body: '{"ok":true}' },
  });

  const getPayload = buildSchedulePayload({
    name: 'get-ping',
    task_type: 'url_curl',
    cron_expr: '0 * * * *',
    url: 'https://a.test/health',
    method: 'GET',
    body: 'ignored',
    enabled: false,
  });
  assert.deepEqual(getPayload.task_params, { url: 'https://a.test/health', method: 'GET' });
  assert.equal(getPayload.enabled, false);
  assert.equal('id' in getPayload, false);

  const tZh = createT('zh');
  const tEn = createT('en');
  const src = fs.readFileSync(path.join(DIST_JS, 'views', 'cron-backups.js'), 'utf8');
  for (const m of src.matchAll(/\bt\('(cron\w+)'\)/g)) {
    const key = m[1];
    assert.notEqual(tZh(key), key, `missing zh key: ${key}`);
    assert.notEqual(tEn(key), key, `missing en key: ${key}`);
  }
  for (const tt of CRON_TASK_TYPES) {
    assert.notEqual(tZh(`cronType_${tt}`), `cronType_${tt}`);
    assert.notEqual(tEn(`cronType_${tt}`), `cronType_${tt}`);
  }
});
