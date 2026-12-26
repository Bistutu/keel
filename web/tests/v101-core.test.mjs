import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { dict, createT } from '../dist/js/i18n.js';
import { ICON_NAMES, icon } from '../dist/js/icons.js';
import { createStore, createViewScope } from '../dist/js/core/store.js';
import { parseRoute, buildHash, matchRoute, NAV_GROUPS, VALID_VIEWS } from '../dist/js/core/router.js';
import {
  esc,
  registerCopyPayload,
  getCopyPayload,
  formatBytes,
  formatBps,
  formatDuration,
  formatCountdown,
  formatRelative,
  formatTime,
  cronHumanize,
  badgeForRisk,
  badgeForStatus,
} from '../dist/js/core/dom.js';
import {
  parseUnifiedDiff,
  diffStats,
  pairSideBySide,
  foldContext,
  renderDiff,
  renderCommands,
} from '../dist/js/core/diff.js';
import {
  sanitizePoints,
  scaleDomain,
  buildSeriesPath,
  findNearestIndex,
  createChartSyncGroup,
  renderAreaChart,
  renderTimeRangeSelector,
} from '../dist/js/core/charts.js';
import { stripAnsi, parseAnsi, renderAnsiHTML } from '../dist/js/core/ansi.js';
import { encodeQRMatrix, renderQRSvg } from '../dist/js/core/qr.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_ROOT = path.resolve(__dirname, '../dist');

function placeholders(str) {
  return [...String(str).matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
}

test('i18n has 100% zh/en key and placeholder parity with zero empty strings', () => {
  const zhKeys = Object.keys(dict.zh).sort();
  const enKeys = Object.keys(dict.en).sort();
  assert.deepEqual(enKeys, zhKeys, 'zh and en key sets must match exactly');
  assert.ok(zhKeys.length >= 160, `expected rich dictionary, got ${zhKeys.length}`);

  for (const key of zhKeys) {
    assert.ok(typeof dict.zh[key] === 'string' && dict.zh[key].trim().length > 0, `empty zh key: ${key}`);
    assert.ok(typeof dict.en[key] === 'string' && dict.en[key].trim().length > 0, `empty en key: ${key}`);
    assert.deepEqual(placeholders(dict.en[key]), placeholders(dict.zh[key]), `placeholder mismatch for key: ${key}`);
  }

  const tEn = createT('en');
  assert.equal(tEn('confirmDeleteTitle', { name: 'blog' }), 'Delete blog?');
  const tZh = createT('zh');
  assert.equal(tZh('confirmDeleteTitle', { name: 'blog' }), '确认删除 blog');

  // Every nav item has an i18n label and icon.
  for (const g of NAV_GROUPS) {
    assert.ok(dict.zh[g.key] && dict.en[g.key], `missing nav group key: ${g.key}`);
    for (const item of g.items) {
      assert.ok(dict.zh[`nav_${item}`] && dict.en[`nav_${item}`], `missing nav label: nav_${item}`);
      assert.ok(ICON_NAMES.includes(item), `missing icon for nav item: ${item}`);
      assert.match(icon(item, 16), /<svg class="svg-icon"/);
    }
  }
});

test('router parses parameterized hashes, resolves legacy aliases, and blocks bad segments', () => {
  assert.deepEqual(parseRoute(''), { view: 'overview', id: '', params: {}, raw: '#/overview' });
  const site = parseRoute('#/sites/blog?tab=certs');
  assert.equal(site.view, 'sites');
  assert.equal(site.id, 'blog');
  assert.equal(site.params.tab, 'certs');
  assert.equal(matchRoute('#/sites/blog', 'sites'), true);

  assert.equal(parseRoute('#/stacks').view, 'containers');
  assert.equal(parseRoute('#/stacks').params.tab, 'stacks');
  assert.equal(parseRoute('#/ops?tab=files').view, 'files');
  assert.equal(parseRoute('#/ops?tab=console').view, 'terminal');
  assert.equal(parseRoute('#/ops?tab=cron').params.tab, 'cron');
  assert.equal(parseRoute('#/backups').view, 'automation');
  assert.equal(parseRoute('#/backups').params.tab, 'backups');
  assert.equal(parseRoute('#/drift').view, 'plans');
  assert.equal(parseRoute('#/drift').params.tab, 'drift');
  assert.equal(parseRoute('#/security').view, 'security');
  assert.equal(parseRoute('#/settings?tab=security').view, 'settings');
  assert.equal(parseRoute('#/db').view, 'databases');
  assert.equal(parseRoute('#/acme').view, 'sites');
  assert.equal(parseRoute('#/acme').params.tab, 'acme');

  // Reject traversal / invalid IDs
  assert.equal(parseRoute('#/sites/..').id, '');
  assert.equal(parseRoute('#/sites/%2e%2e').id, '');
  assert.equal(parseRoute('#/nonexistent-view').view, 'overview');
  assert.equal(VALID_VIEWS.size, 17);
  assert.equal(buildHash('plans', 'p_1', { status: 'pending', empty: '' }), '#/plans/p_1?status=pending');
});

test('store and view scope manage updates, selection, AbortController, and cleanup', async () => {
  const store = createStore({ count: 0, theme: 'light' });
  const seen = [];
  const unsub = store.select('count', (s) => seen.push(s.count));
  store.set({ theme: 'dark' });
  assert.equal(seen.length, 0);
  store.update('count', (n) => n + 2);
  assert.deepEqual(seen, [2]);
  unsub();
  store.set({ count: 9 });
  assert.deepEqual(seen, [2]);

  const scope = createViewScope(null);
  const events = [];
  scope.onCleanup(() => events.push('first'));
  scope.onCleanup(() => events.push('second'));
  assert.equal(scope.signal.aborted, false);
  scope.dispose();
  assert.equal(scope.signal.aborted, true);
  assert.deepEqual(events, ['second', 'first']);
});

test('dom formatters, clipboard registry, badges, and cronHumanize work accurately', () => {
  assert.equal(esc('<img src=x onerror="alert(1)">'), '&lt;img src=x onerror=&quot;alert(1)&quot;&gt;');
  const ref = registerCopyPayload('secret-diff-line');
  assert.equal(getCopyPayload(ref), 'secret-diff-line');

  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(2048), '2.00 KB');
  assert.equal(formatBps(10 * 1024 * 1024), '10.0 MB/s');
  assert.equal(formatDuration(45), '45s');
  assert.equal(formatDuration(3660), '1h 1m');
  assert.equal(formatDuration(90061), '1d 1h');

  const cd = formatCountdown(10_000 + 65_000, 10_000);
  assert.equal(cd.remainingSeconds, 65);
  assert.equal(cd.text, '01:05');
  assert.equal(cd.expired, false);
  assert.equal(formatCountdown(5_000, 10_000).expired, true);

  assert.equal(formatRelative(100_000 - 120_000, 'en', 100_000), '2m ago');
  assert.match(formatTime('2026-12-19T12:00:00Z', 'en'), /2026/);
  assert.match(formatTime('2026-12-19T12:00:00Z', 'zh'), /2026/);

  assert.equal(cronHumanize('0 3 * * *', 'en'), 'Daily at 03:00');
  assert.equal(cronHumanize('*/15 * * * *', 'zh'), '每 15 分钟');
  assert.equal(cronHumanize('30 9 * * 1', 'en'), 'Every Mon at 09:30');
  assert.match(cronHumanize('99 * * * *', 'en'), /Invalid/i);
  assert.match(cronHumanize('* * *', 'zh'), /无效/);

  assert.match(badgeForRisk('high'), /danger/);
  assert.match(badgeForStatus('active'), /ok/);
  assert.match(badgeForStatus('expiring'), /warn/);
});

test('diff v2 folds long context, caps huge diffs, and uses copy registry refs', () => {
  const raw = '--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n keep\n-old\n+new';
  const parsed = parseUnifiedDiff(raw);
  assert.deepEqual(diffStats(raw), { added: 1, removed: 1 });
  assert.equal(parsed[4].oldLine, '2');
  assert.equal(parsed[5].newLine, '2');

  const split = pairSideBySide(raw);
  assert.equal(split[0].kind, 'hunk');
  assert.equal(split[2].left.text, '-old');
  assert.equal(split[2].right.text, '+new');

  const longCtx = Array.from({ length: 14 }, (_, i) => ({ type: 'ctx', text: ` line ${i}`, oldLine: String(i + 1), newLine: String(i + 1) }));
  const folded = foldContext(longCtx, { minRun: 10, keep: 3 });
  assert.equal(folded.length, 7);
  assert.equal(folded[3].type, 'fold');
  assert.equal(folded[3].count, 8);

  const xssDiff = '--- a/t\n+++ b/t\n@@ -1,1 +1,1 @@\n-<script>bad()</script>\n+good';
  const html = renderDiff(xssDiff, { path: 'a/t', maxLines: 3 });
  assert.ok(!html.includes('<script>'), 'diff HTML must escape script tags');
  assert.ok(html.includes('data-copy-ref='), 'must use clipboard registry ref');
  assert.ok(!html.includes('data-copy='), 'must not embed raw diff inside data-copy');
  assert.ok(html.includes('data-expand-block='), 'must cap lines beyond maxLines');

  const cmds = renderCommands(['caddy validate', 'caddy reload'], '', { dryRun: true });
  assert.ok(cmds.includes('data-copy-ref='));
  assert.ok(cmds.includes('Dry-run'));
});

test('charts math, sync groups, and CSP-clean SVG rendering work cleanly', () => {
  const pts = sanitizePoints([{ ts: '2026-12-19T10:00:00Z', value: 12 }, { value: -5 }, { value: NaN }]);
  assert.deepEqual(pts.map((p) => p.value), [12, 0, 0]);
  assert.deepEqual(scaleDomain([{ values: [10, 50] }], { min: 0, max: 100 }), { min: 0, max: 100 });
  assert.ok(scaleDomain([{ values: [0, 0] }]).max > 0);

  const empty = buildSeriesPath([]);
  assert.equal(empty.linePath, '');
  const single = buildSeriesPath([42]);
  assert.equal(single.coords.length, 1);
  assert.equal(single.linePath, '');
  const multi = buildSeriesPath([10, 50, 30]);
  assert.match(multi.linePath, /^M0,/);
  assert.match(multi.areaPath, /Z$/);

  assert.equal(findNearestIndex(0, 10), 0);
  assert.equal(findNearestIndex(1, 10), 9);
  assert.equal(findNearestIndex(0.5, 5), 2);

  const group = createChartSyncGroup('overview');
  const seen = [];
  const off = group.subscribe((idx) => seen.push(idx));
  group.setIndex(3);
  group.clear();
  off();
  group.setIndex(1);
  assert.deepEqual(seen, [3, null]);

  const svg = renderAreaChart({
    id: 'cpu',
    title: 'CPU',
    series: [{ label: 'CPU', values: [10, 25, 60] }],
    timestamps: ['2026-12-19T10:00:00Z', '2026-12-19T10:00:05Z', '2026-12-19T10:00:10Z'],
    max: 100,
  });
  assert.match(svg, /role="img"/);
  assert.ok(!/style\s*=/.test(svg), 'chart SVG must not emit inline style=');
  assert.match(renderTimeRangeSelector('6h'), /data-chart-range="6h"/);
});

test('ansi parser converts SGR colors safely and neutralizes XSS and OSC sequences', () => {
  const dirty = '\x1b]0;window-title\x07\x1b[1;31m<script>x</script>\x1b[0m ok \x1b[38;5;200mhi';
  assert.equal(stripAnsi(dirty), '<script>x</script> ok hi');
  const tokens = parseAnsi(dirty);
  assert.deepEqual(tokens[0], { text: '<script>x</script>', classes: ['ansi-fg-red', 'ansi-bold'] });
  assert.deepEqual(tokens[1], { text: ' ok ', classes: [] });
  const html = renderAnsiHTML(dirty);
  assert.ok(!html.includes('<script>'));
  assert.ok(html.includes('&lt;script&gt;x&lt;/script&gt;'));
  assert.ok(!/style\s*=/.test(html));
});

test('qr generator encodes otpauth URI with valid finder patterns and zero inline styles', () => {
  const uri = 'otpauth://totp/Keel:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Keel';
  const qr = encodeQRMatrix(uri);
  assert.ok(qr !== null);
  assert.equal(qr.modules.length, qr.size);
  // Check top-left, top-right, bottom-left 7x7 finder corners are dark.
  assert.equal(qr.modules[0][0], 1);
  assert.equal(qr.modules[3][3], 1);
  assert.equal(qr.modules[0][qr.size - 1], 1);
  assert.equal(qr.modules[qr.size - 1][0], 1);
  // Dark module per ISO 18004
  assert.equal(qr.modules[4 * qr.version + 9][8], 1);

  const svg = renderQRSvg(uri, { label: 'Keel TOTP' });
  assert.ok(svg && svg.startsWith('<svg class="qr-svg"'));
  assert.ok(!/style\s*=/.test(svg), 'QR SVG must not emit inline style=');

  assert.equal(encodeQRMatrix('x'.repeat(200)), null);
  assert.equal(renderQRSvg('x'.repeat(200)), null);
});

test('static CSP & zero-CDN hygiene audit across all web/dist assets', () => {
  const files = [];
  const walk = (dir) => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      const rel = path.relative(DIST_ROOT, full);
      // Third-party vendored bundles (e.g. @xterm/xterm@6.0.0) are excluded from the
      // strict inline-style check; our own code under web/dist/{index.html,css,js} stays locked.
      if (rel === 'vendor' || rel.startsWith(`vendor${path.sep}`)) continue;
      if (ent.isDirectory()) walk(full);
      else files.push(full);
    }
  };
  walk(DIST_ROOT);

  for (const file of files) {
    const rel = path.relative(DIST_ROOT, file);
    const content = fs.readFileSync(file, 'utf8');

    if (rel.endsWith('.html')) {
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(content), `inline <script> found in ${rel}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `inline event handler found in ${rel}`);
      assert.ok(!/\bstyle\s*=/i.test(content), `inline style= found in ${rel}`);
      assert.ok(!/(?:href|src)\s*=\s*["']https?:\/\//i.test(content), `external CDN URL found in ${rel}`);
      assert.ok(!/vendor\/xterm\//i.test(content), `index.html must lazy-load xterm instead of eager tag in ${rel}`);
    } else if (rel.endsWith('.css')) {
      assert.ok(!/url\(\s*["']?https?:\/\//i.test(content), `external CSS URL found in ${rel}`);
      assert.ok(!/@import\s+["']?https?:\/\//i.test(content), `external @import found in ${rel}`);
    } else if (rel.endsWith('.js')) {
      assert.ok(!/\bstyle\s*=\s*["']/i.test(content), `HTML style= string found in ${rel}`);
      assert.ok(!/setAttribute\(\s*['"]style['"]/i.test(content), `setAttribute('style', ...) found in ${rel}`);
      assert.ok(!/\bonclick\s*=\s*["']/i.test(content), `inline onclick= found in ${rel}`);
      assert.ok(!/<td\b[^>]*class="[^"]*\bempty\b(?!-)[^"]*"/i.test(content), `td must use empty-cell (not flex .empty) so colspan works in ${rel}`);
    }
  }
});

test('Design Engineering motion, typography, and accessibility hygiene guard across web/dist and site/', () => {
  const repoRoot = path.resolve(DIST_ROOT, '..', '..');
  const cssTargets = [
    path.join(DIST_ROOT, 'css', 'tokens.css'),
    path.join(DIST_ROOT, 'css', 'app.css'),
    path.join(repoRoot, 'site', 'style.css'),
    path.join(repoRoot, 'site', 'docs.css'),
  ];
  const bannedLayoutProp = /\b(?:width|height|max-height|min-height|grid-template-columns|margin|padding|top|right|bottom|left|gap|font-size)\b/i;

  for (const file of cssTargets) {
    const rel = path.relative(repoRoot, file);
    const css = fs.readFileSync(file, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
    assert.ok(!/transition\s*:\s*[^;]*\ball\b/i.test(css), `banned transition: all in ${rel}`);
    assert.ok(!/font-weight\s*:\s*(?:450|550|650|680)\b/.test(css), `non-standard fractional font-weight in ${rel}`);
    for (const match of css.matchAll(/transition(?:-property)?\s*:\s*([^;{}]+);/gi)) {
      const val = match[1].trim();
      if (/^none\b/i.test(val)) continue;
      assert.ok(!bannedLayoutProp.test(val), `layout-thrashing CSS transition "${val}" in ${rel}`);
    }
  }

  const indexHtml = fs.readFileSync(path.join(DIST_ROOT, 'index.html'), 'utf8');
  assert.ok(!/role\s*=\s*["']application["']/i.test(indexHtml), 'web/dist/index.html must not set role="application" on #app');

  for (const name of ['index.html', 'docs.html', '404.html']) {
    const html = fs.readFileSync(path.join(repoRoot, 'site', name), 'utf8');
    assert.ok(!/\bstyle\s*=\s*["']/i.test(html), `inline style= found in site/${name}`);
  }
});

