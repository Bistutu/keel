import test from 'node:test';
import assert from 'node:assert/strict';
import {
  esc,
  parseUnifiedDiff,
  formatBytes,
  formatUptime,
  filterCommandItems,
} from '../dist/js/ui.js';

test('esc neutralizes HTML and quotes', () => {
  assert.equal(esc('<script>"a"&\'b\'</script>'), '&lt;script&gt;&quot;a&quot;&amp;&#39;b&#39;&lt;/script&gt;');
});

test('parseUnifiedDiff classifies hunk, add, del, meta, and context lines', () => {
  const raw = '--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n keep\n-old\n+new';
  const parsed = parseUnifiedDiff(raw);
  assert.deepEqual(
    parsed.map((l) => l.type),
    ['meta', 'meta', 'hunk', 'ctx', 'del', 'add']
  );
});

test('formatBytes and formatUptime format human-readable units', () => {
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(2048), '2.00 KB');
  assert.equal(formatBytes(10 * 1024 * 1024), '10.0 MB');
  assert.equal(formatUptime(90061), '1d 1h');
  assert.equal(formatUptime(3660), '1h 1m');
});

test('filterCommandItems filters case-insensitively by label or keywords', () => {
  const items = [
    { label: 'AI 提案审批', keywords: 'plans mcp approve' },
    { label: '防火墙', keywords: 'firewall nftables deadman' },
  ];
  assert.equal(filterCommandItems(items, 'mcp').length, 1);
  assert.equal(filterCommandItems(items, 'DEADMAN')[0].label, '防火墙');
  assert.equal(filterCommandItems(items, '').length, 2);
});
