import test from 'node:test';
import assert from 'node:assert/strict';

import { installDOMEnv, resetDOM, MiniEvent, flushMicrotasks } from './helpers/dom-env.mjs';
import { createT } from '../dist/js/i18n.js';
import { createViewScope } from '../dist/js/core/store.js';
import {
  openModal,
  openDrawer,
  formModal,
  confirmDialog,
  hasOpenOverlay,
  closeAllOverlays,
  toast,
  animateHide,
  useUnsavedGuard,
  hasUnsavedChanges,
  bindTableSort,
  copyBtn,
  bindCopyHandlers,
  registerCopyPayload,
} from '../dist/js/core/dom.js';
import {
  emptyState,
  skeletonView,
  createOverflowMenu,
  buildMCPConfigSnippet,
  mountMCPConnectCard,
  renderDoctorStrip,
  mountDoctorStrip,
} from '../dist/js/core/widgets.js';
import { parseRoute, buildHash, createRouter, syncTabParam } from '../dist/js/core/router.js';
import { createAreaChart, createChartSyncGroup } from '../dist/js/core/charts.js';
import { renderDiff, bindDiffControls } from '../dist/js/core/diff.js';

const env = installDOMEnv();
const tEn = createT('en');

test.beforeEach(() => {
  closeAllOverlays({ restoreFocus: false, immediate: true });
  resetDOM({ reducedMotion: true });
});

test('openModal & openDrawer manage ARIA attributes, focus trap, Escape stack, and animated .is-closing fallback', async () => {
  const triggerBtn = document.createElement('button');
  document.body.appendChild(triggerBtn);
  triggerBtn.focus();

  // Disable reduced-motion so we verify real .is-closing choreography + fallback timer!
  env.setMediaMatch('(prefers-reduced-motion: reduce)', false);

  let modalClosed = 0;
  const close1 = openModal({
    title: 'Primary Modal',
    initialFocus: '#m-input',
    bodyHTML: '<input id="m-input" type="text" /><button id="m-ok" type="button">OK</button>',
    onClose: () => { modalClosed += 1; },
  });

  assert.equal(hasOpenOverlay(), true);
  assert.equal(document.body.classList.contains('has-overlay'), true);
  const dialog = document.querySelector('[role="dialog"]');
  assert.ok(dialog);
  assert.equal(dialog.getAttribute('aria-modal'), 'true');
  assert.ok(dialog.getAttribute('aria-labelledby'));
  assert.equal(document.activeElement.id, 'm-input');

  // Tab focus trap wraps from last focusable back to first
  const okBtn = document.getElementById('m-ok');
  okBtn.focus();
  document.dispatchEvent(new MiniEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }));
  assert.equal(document.activeElement.hasAttribute('data-overlay-close'), true);

  // Stack a drawer on top; Escape closes only the top drawer first
  let drawerClosed = 0;
  openDrawer({
    title: 'Details Drawer',
    bodyHTML: '<button id="d-btn" type="button">Inspect</button>',
    onClose: () => { drawerClosed += 1; },
  });
  assert.equal(document.querySelectorAll('.modal-backdrop').length, 2);
  assert.ok(document.querySelector('.modal-backdrop.is-drawer'));

  document.dispatchEvent(new MiniEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  assert.equal(drawerClosed, 1);
  assert.equal(modalClosed, 0);
  assert.equal(hasOpenOverlay(), true);

  // Closing backdrop gets .is-closing and removes on animationend
  const closingDrawer = document.querySelector('.modal-backdrop.is-drawer');
  assert.ok(closingDrawer?.classList.contains('is-closing'));
  closingDrawer.dispatchEvent(new MiniEvent('animationend'));
  assert.equal(document.querySelectorAll('.modal-backdrop.is-drawer').length, 0);

  // Closing primary modal without animationend still cleans up via fallback timer and restores focus
  close1();
  assert.equal(modalClosed, 1);
  assert.equal(hasOpenOverlay(), false);
  assert.equal(document.activeElement, triggerBtn);
  const closingModal = document.querySelector('.modal-backdrop');
  assert.ok(closingModal?.classList.contains('is-closing'));
  await new Promise((r) => setTimeout(r, 220));
  assert.equal(document.querySelectorAll('.modal-backdrop').length, 0);
});

test('formModal handles form submission, FormData values, inline errors, and keeps open on return false', async () => {
  const submitted = [];
  let failNext = true;

  formModal({
    title: 'Create Site',
    bodyHTML: '<div class="field"><input name="site" value="blog" /></div>',
    onSubmit: async ({ values, form, setFieldError }) => {
      submitted.push(values);
      if (failNext) {
        failNext = false;
        setFieldError(form.querySelector('[name="site"]'), 'Name taken');
        return false;
      }
    },
  });

  const form = document.querySelector('#modal-root form');
  assert.ok(form);
  form.dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
  await flushMicrotasks();

  // Kept open on return false, field marked aria-invalid
  assert.equal(hasOpenOverlay(), true);
  assert.equal(form.querySelector('[name="site"]').getAttribute('aria-invalid'), 'true');
  assert.equal(submitted.length, 1);
  assert.equal(submitted[0].site, 'blog');

  // Second submit succeeds and closes modal
  form.dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
  await flushMicrotasks();
  assert.equal(hasOpenOverlay(), false);
  assert.equal(submitted.length, 2);

  // Thrown error surfaces in alert container
  formModal({
    title: 'Boom',
    bodyHTML: '<input name="x" value="1" />',
    onSubmit: async () => { throw new Error('server exploded'); },
  });
  const form2 = document.querySelector('#modal-root form');
  form2.dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
  await flushMicrotasks();
  const alertEl = form2.querySelector('[role="alert"]');
  assert.equal(alertEl.hidden, false);
  assert.equal(alertEl.textContent, 'server exploded');
  closeAllOverlays();
});

test('confirmDialog supports requireText gating and Enter key submission inside input', async () => {
  const p = confirmDialog({
    title: 'Drop DB',
    message: 'Type name to confirm',
    requireText: 'prod_db',
    danger: true,
  });

  const inp = document.querySelector('#modal-root input');
  const yesBtn = document.querySelector('[data-cfm="yes"]');
  assert.equal(yesBtn.disabled, true);

  // Wrong text keeps button disabled and Enter does not submit
  inp.value = 'wrong';
  inp.dispatchEvent(new MiniEvent('input', { bubbles: true }));
  assert.equal(yesBtn.disabled, true);
  inp.dispatchEvent(new MiniEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
  assert.equal(hasOpenOverlay(), true);

  // Matching text enables button and Enter resolves true
  inp.value = 'prod_db';
  inp.dispatchEvent(new MiniEvent('input', { bubbles: true }));
  assert.equal(yesBtn.disabled, false);
  inp.dispatchEvent(new MiniEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));

  assert.equal(await p, true);
  assert.equal(hasOpenOverlay(), false);

  // Cancel path resolves false
  const pCancel = confirmDialog({ title: 'Cancel?', message: 'Sure?' });
  document.querySelector('[data-cfm="no"]').click();
  assert.equal(await pCancel, false);
});

test('toast() deduplicates, caps queue at 4 with eviction cleanup, and animates .is-leaving on close', async () => {
  const root = document.getElementById('toast-root');
  env.setMediaMatch('(prefers-reduced-motion: reduce)', false);

  const t1 = toast('unique-msg-1', 'ok', { duration: 5000 });
  const dup = toast('unique-msg-1', 'ok', { duration: 5000 });
  assert.ok(t1);
  assert.equal(dup, null, 'duplicate toast within 1800ms must be suppressed');

  toast('unique-msg-2', 'warn', { duration: 5000 });
  toast('unique-msg-3', 'error', { duration: 5000 });
  toast('unique-msg-4', 'ok', { duration: 5000 });
  assert.equal(root.children.length, 4);

  // 5th toast evicts oldest immediately (cancelling its timer cleanly)
  const t5 = toast('unique-msg-5', 'ok', { duration: 5000 });
  assert.equal(root.children.length, 4);
  assert.equal(t1.isConnected, false);
  assert.equal(t5.isConnected, true);

  // Clicking close button applies .is-leaving and removes on animationend
  t5.querySelector('.toast-close').click();
  assert.equal(t5.classList.contains('is-leaving'), true);
  t5.dispatchEvent(new MiniEvent('animationend'));
  assert.equal(t5.isConnected, false);

  // Clean up remaining active toasts so no long timers linger
  for (const node of [...root.children]) {
    node.querySelector('.toast-close')?.click();
    node.dispatchEvent(new MiniEvent('animationend'));
  }
  assert.equal(root.children.length, 0);
});

test('useUnsavedGuard() supports both direct invocation and .cleanup()/.dispose() and manages beforeunload', () => {
  let dirty = true;
  const stop1 = useUnsavedGuard(() => dirty);
  assert.equal(hasUnsavedChanges(), true);
  assert.equal(stop1.check(), true);

  const ev1 = new MiniEvent('beforeunload', { cancelable: true });
  window.dispatchEvent(ev1);
  assert.equal(ev1.defaultPrevented, true);

  // Direct call style (used by files.js)
  stop1();
  assert.equal(hasUnsavedChanges(), false);
  assert.equal(stop1.check(), false);

  // Object method style (.dispose())
  const stop2 = useUnsavedGuard(() => true);
  assert.equal(hasUnsavedChanges(), true);
  stop2.dispose();
  assert.equal(hasUnsavedChanges(), false);

  const ev2 = new MiniEvent('beforeunload', { cancelable: true });
  window.dispatchEvent(ev2);
  assert.equal(ev2.defaultPrevented, false);
});

test('bindTableSort() sorts strings/numbers/nulls, updates .is-sortable/.sort-asc/.sort-desc/aria-sort, and cleans up', () => {
  const table = document.createElement('table');
  table.innerHTML = `<thead><tr>
    <th class="sortable" data-sort="name">Name</th>
    <th class="sortable" data-sort="cpu" data-sort-type="number" data-sort-default-dir="desc">CPU</th>
  </tr></thead>`;
  document.body.appendChild(table);

  const renders = [];
  const ctrl = bindTableSort(
    table,
    [{ name: 'z-app', cpu: '12%' }, { name: 'a-app', cpu: '88%' }, { name: 'm-app', cpu: null }],
    (rows, state) => renders.push({ names: rows.map((r) => r.name), state })
  );

  const [thName, thCPU] = table.querySelectorAll('th');
  assert.equal(thName.classList.contains('is-sortable'), true);
  assert.equal(thName.getAttribute('aria-sort'), 'none');

  // Click name header -> asc, click again -> desc
  thName.click();
  assert.deepEqual(renders[0].names, ['a-app', 'm-app', 'z-app']);
  assert.equal(thName.classList.contains('sort-asc'), true);
  assert.equal(thName.getAttribute('aria-sort'), 'ascending');

  thName.click();
  assert.deepEqual(renders[1].names, ['z-app', 'm-app', 'a-app']);
  assert.equal(thName.classList.contains('sort-desc'), true);
  assert.equal(thName.getAttribute('aria-sort'), 'descending');

  // Keyboard Enter on numeric desc column puts highest first and null last
  thCPU.dispatchEvent(new MiniEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
  assert.deepEqual(renders[2].names, ['a-app', 'z-app', 'm-app']);
  assert.equal(thCPU.classList.contains('sort-desc'), true);
  assert.equal(thName.classList.contains('sort-desc'), false);

  ctrl.destroy();
  const countBefore = renders.length;
  thName.click();
  assert.equal(renders.length, countBefore, 'destroy() must remove header listeners');
});

test('widgets: emptyState(actionHTML), createOverflowMenu (ARIA, Escape, click-outside, single-active), MCP card, Doctor strip', async () => {
  // 1. emptyState renders actionHTML and skeletonView supports all kinds
  const html = emptyState({ title: 'No Rules', actionHTML: '<button id="new-rule">Add</button>' });
  assert.ok(html.includes('<button id="new-rule">Add</button>'));
  assert.match(skeletonView('overview'), /chart-grid-2/);
  assert.match(skeletonView('grid'), /app-grid/);
  assert.match(skeletonView('table'), /skel-sm/);

  // 2. createOverflowMenu ARIA, single-active-menu coordination, Escape, click-outside, scope cleanup
  const scope = createViewScope();
  const clicks = [];
  const menuA = createOverflowMenu(
    [
      { label: 'Inspect', onClick: () => clicks.push('inspect') },
      { divider: true },
      { label: 'Delete', danger: true, onClick: () => clicks.push('delete') },
    ],
    { label: 'More A', scope }
  );
  const menuB = createOverflowMenu([{ label: 'Restart', onClick: () => clicks.push('restart') }], { label: 'More B', scope });
  document.body.append(menuA, menuB);

  const trigA = menuA.querySelector('.overflow-trigger');
  const popA = menuA.querySelector('.overflow-popover');
  const trigB = menuB.querySelector('.overflow-trigger');
  const popB = menuB.querySelector('.overflow-popover');

  assert.equal(trigA.getAttribute('aria-haspopup'), 'menu');
  assert.equal(trigA.getAttribute('aria-expanded'), 'false');
  assert.equal(popA.getAttribute('role'), 'menu');
  assert.equal(popA.hidden, true);
  assert.ok(popA.querySelector('[role="separator"]'));

  trigA.click();
  assert.equal(popA.hidden, false);
  assert.equal(trigA.getAttribute('aria-expanded'), 'true');

  // Opening menuB immediately closes menuA (single-active-menu invariant)
  trigB.click();
  assert.equal(popA.hidden, true);
  assert.equal(trigA.getAttribute('aria-expanded'), 'false');
  assert.equal(popB.hidden, false);

  // Escape closes menuB and returns focus to triggerB
  document.dispatchEvent(new MiniEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  assert.equal(popB.hidden, true);
  assert.equal(document.activeElement, trigB);

  // Click-outside closes open menu
  trigA.click();
  assert.equal(popA.hidden, false);
  const outside = document.createElement('div');
  document.body.appendChild(outside);
  outside.click();
  assert.equal(popA.hidden, true);

  // Clicking item triggers callback & closes menu
  trigA.click();
  popA.querySelector('.overflow-item.is-danger').click();
  assert.deepEqual(clicks, ['delete']);
  assert.equal(popA.hidden, true);
  scope.dispose();

  // 3. mountMCPConnectCard updates snippet in-place across tabs and token minting
  const mcpHost = document.createElement('div');
  document.body.appendChild(mcpHost);
  let minted = null;
  mountMCPConnectCard(mcpHost, {
    t: tEn,
    createToken: async (body) => ({ secret: `keel_${body.name}_secret` }),
    onTokenMinted: (res, client) => { minted = { res, client }; },
  });
  const snippetEl = mcpHost.querySelector('pre.code-block');
  assert.match(snippetEl.textContent, /mcpServers/);
  mcpHost.querySelector('[data-mcp-client="codex"]').click();
  assert.match(snippetEl.textContent, /\[mcp_servers\.keel\]/);
  mcpHost.querySelector('[data-mcp-client="claude-desktop"]').click();
  assert.match(snippetEl.textContent, /"command": "keel"/);
  mcpHost.querySelector('[id$="-mint"]').click();
  await flushMicrotasks();
  assert.equal(minted?.client, 'claude-desktop');
  assert.match(buildMCPConfigSnippet('cursor', 'keel_tok', 'https://p.test'), /https:\/\/p\.test\/mcp/);

  // 4. renderDoctorStrip & mountDoctorStrip
  const okData = { ready_count: 2, total_count: 2, checks: [{ name: 'proxy', status: 'ok', detail: 'caddy' }, { name: 'docker', status: 'ok', detail: '27' }] };
  const okHTML = renderDoctorStrip(okData, { t: tEn, expanded: false });
  assert.match(okHTML, /doctor-strip is-ok/);
  assert.equal(okHTML.includes('data-doctor-list'), false, 'healthy collapsed strip must hide detail rows');

  const warnData = {
    ready_count: 1,
    total_count: 2,
    checks: [
      { name: 'proxy', status: 'ok', detail: 'caddy' },
      { name: 'docker', status: 'warn', detail: 'missing', install_hint: 'apt install docker.io' },
    ],
  };
  const docHost = document.createElement('div');
  document.body.appendChild(docHost);
  let toggledTo = null;
  let rechecked = 0;
  mountDoctorStrip(docHost, warnData, {
    t: tEn,
    expanded: false,
    onToggle: (next) => { toggledTo = next; },
    onRecheck: () => { rechecked += 1; },
  });
  assert.ok(docHost.querySelector('.doctor-strip.is-warn'));
  assert.equal(docHost.querySelectorAll('[data-doctor-row]').length, 1);
  assert.ok(docHost.querySelector('.copy-btn'));
  docHost.querySelector('[data-doctor-toggle]').click();
  docHost.querySelector('[data-doctor-recheck]').click();
  assert.equal(toggledTo, true);
  assert.equal(rechecked, 1);

  // Copy handler check
  const ref = registerCopyPayload('copied-payload');
  const copyWrap = document.createElement('div');
  copyWrap.innerHTML = `<button type="button" data-copy-ref="${ref}">Copy</button>`;
  document.body.appendChild(copyWrap);
  bindCopyHandlers(copyWrap);
  copyWrap.querySelector('button').click();
  await flushMicrotasks();
  assert.equal(env.clipboardText, 'copied-payload');
  const dynBtn = copyBtn(() => 'direct-copy', 'Copy');
  document.body.appendChild(dynBtn);
  dynBtn.click();
  await flushMicrotasks();
  assert.equal(env.clipboardText, 'direct-copy');
});

test('router canonicalizes aliases in parseRoute & buildHash, supports async shouldBlock guard and syncTabParam', async () => {
  assert.equal(buildHash('docker'), '#/containers?tab=containers');
  assert.equal(buildHash('stacks'), '#/containers?tab=stacks');
  assert.equal(buildHash('processes'), '#/overview?tab=processes');
  assert.equal(buildHash('topology'), '#/overview?tab=topology');
  assert.equal(buildHash('drift'), '#/plans?tab=drift');
  assert.equal(buildHash('#/sites/blog?tab=certs', '', { foo: '1' }), '#/sites/blog?tab=certs&foo=1');
  assert.deepEqual(parseRoute('#/docker').params, { tab: 'containers' });
  assert.equal(parseRoute('#/processes').view, 'overview');

  // Async shouldBlock guard
  let allowLeave = false;
  const changes = [];
  env.setHashSilently('#/overview');
  const router = createRouter({
    shouldBlock: async () => !allowLeave,
    onChange: (r) => changes.push(r.raw),
    getWindow: () => window,
  });
  const stop = router.start();

  // Blocked programmatic navigation stays on overview
  const stayed = await router.navigate('sites');
  assert.equal(stayed.view, 'overview');
  assert.equal(changes.length, 0);

  // Blocked hashchange restores previous hash via replaceState
  window.location.hash = '#/firewall';
  await flushMicrotasks();
  assert.equal(router.current.view, 'overview');
  assert.equal(window.location.hash, '#/overview');

  // Allowed async navigation commits cleanly
  allowLeave = true;
  const moved = await router.navigate('sites', { params: { tab: 'acme' } });
  assert.equal(moved.raw, '#/sites?tab=acme');
  assert.deepEqual(changes, ['#/sites?tab=acme']);

  // syncTabParam updates hash without remounting
  const synced = syncTabParam('certs', { getWindow: () => window });
  assert.equal(synced.raw, '#/sites?tab=certs');
  assert.equal(window.location.hash, '#/sites?tab=certs');
  assert.equal(changes.length, 1);

  stop();
});

test('mountAreaChart updates SVG in-place, syncs crosshair/keyboard, and disconnects ResizeObserver on destroy', () => {
  const host = document.createElement('div');
  document.body.appendChild(host);
  const sync = createChartSyncGroup('test-sync');

  const chart = createAreaChart(
    host,
    {
      id: 'cpu',
      title: 'CPU',
      series: [{ label: 'CPU', values: [10, 35, 70] }],
      timestamps: ['2026-12-25T04:00:00Z', '2026-12-25T04:00:05Z', '2026-12-25T04:00:10Z'],
      max: 100,
    },
    sync
  );

  const svg = host.querySelector('.chart-svg');
  const crosshair = host.querySelector('.chart-crosshair');
  assert.ok(svg);
  assert.equal(env.resizeObservers.length, 1);
  assert.equal(env.resizeObservers[0].disconnected, false);

  // Pointer move activates crosshair and sync group
  svg.dispatchEvent(new MiniEvent('pointermove', { clientX: 300, bubbles: true }));
  assert.equal(crosshair.getAttribute('visibility'), 'visible');
  assert.notEqual(sync.activeIndex, null);

  // Keyboard ArrowLeft & Escape
  svg.dispatchEvent(new MiniEvent('keydown', { key: 'ArrowLeft', bubbles: true, cancelable: true }));
  svg.dispatchEvent(new MiniEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
  assert.equal(crosshair.getAttribute('visibility'), 'hidden');
  assert.equal(sync.activeIndex, null);

  // In-place update preserves exact <svg> DOM node & ResizeObserver callback repaints
  chart.update([{ label: 'CPU', values: [20, 40, 60, 80] }], ['t1', 't2', 't3', 't4'], 'now');
  assert.equal(host.querySelector('.chart-svg'), svg);
  env.resizeObservers[0].trigger(720, 140);
  assert.equal(svg.getAttribute('viewBox'), '0 0 720 128');

  // Destroy disconnects ResizeObserver and removes element
  chart.destroy();
  assert.equal(env.resizeObservers[0].disconnected, true);
  assert.equal(host.children.length, 0);
});

test('bindDiffControls switches unified/split lazily, toggles wrap, and expands folded context', () => {
  const ctxLines = Array.from({ length: 14 }, (_, i) => ` line ${i + 1}`).join('\n');
  const rawDiff = `--- a/app.conf\n+++ b/app.conf\n@@ -1,15 +1,15 @@\n${ctxLines}\n-old_val\n+new_val`;

  const wrap = document.createElement('div');
  wrap.innerHTML = renderDiff(rawDiff, { path: 'app.conf', foldMinRun: 10 });
  document.body.appendChild(wrap);
  bindDiffControls(wrap);

  const shell = wrap.querySelector('.diff-shell');
  const unifiedView = wrap.querySelector('[data-diff-view="unified"]');
  const splitView = wrap.querySelector('[data-diff-view="split"]');
  assert.equal(unifiedView.hidden, false);
  assert.equal(splitView.hidden, true);
  assert.equal(splitView.innerHTML, '', 'split view must remain deferred until opened');

  // Expand folded context block via <template>
  const foldBtn = wrap.querySelector('[data-expand-block]');
  assert.ok(foldBtn);
  foldBtn.click();
  assert.equal(wrap.querySelector('[data-expand-block]'), null);
  assert.ok(unifiedView.textContent.includes('line 7'));

  // Toggle split view materializes split cells lazily
  wrap.querySelector('[data-diff-mode="split"]').click();
  assert.equal(unifiedView.hidden, true);
  assert.equal(splitView.hidden, false);
  assert.ok(splitView.querySelectorAll('.diff-split-cell').length > 0);

  // Toggle wrap adds .is-wrap
  const wrapBtn = wrap.querySelector('[data-diff-wrap]');
  wrapBtn.click();
  assert.equal(shell.classList.contains('is-wrap'), true);
  assert.equal(wrapBtn.classList.contains('btn-ghost'), false);
});

test('createStore and createViewScope manage state subscriptions, abort signals, timers, and listeners cleanly', async () => {
  const { createStore } = await import('../dist/js/core/store.js');
  const st = createStore({ count: 0, lang: 'en' });
  const seen = [];
  const selected = [];
  const unsub = st.subscribe((next, changed) => seen.push([next.count, [...changed]]));
  const unsubSel = st.select(['lang'], (next) => selected.push(next.lang));
  st.set({ count: 1 });
  st.set({ count: 1 }); // unchanged shallow equality skips notify
  st.update('count', (c) => c + 1);
  st.set({ lang: 'zh' });
  unsub();
  unsubSel();
  st.set({ count: 3, lang: 'en' });
  assert.deepEqual(seen, [[1, ['count']], [2, ['count']], [2, ['lang']]]);
  assert.deepEqual(selected, ['zh']);
  assert.equal(st.get('count'), 3);

  const scope = createViewScope(document);
  let pollTicks = 0;
  let clicks = 0;
  let lateCleanup = 0;
  const btn = document.createElement('button');
  document.body.appendChild(btn);
  scope.addListener(btn, 'click', () => { clicks += 1; });
  const poller = scope.poll(async () => { pollTicks += 1; }, 1000, { immediate: true, pauseWhenHidden: true });
  await flushMicrotasks();
  assert.equal(pollTicks, 1);

  // Hidden -> visible triggers pause then immediate resume tick
  document.hidden = true;
  document.dispatchEvent(new MiniEvent('visibilitychange'));
  document.hidden = false;
  document.dispatchEvent(new MiniEvent('visibilitychange'));
  await flushMicrotasks();
  assert.equal(pollTicks, 2);

  btn.click();
  assert.equal(clicks, 1);
  assert.equal(scope.signal.aborted, false);
  assert.equal(scope.disposed, false);

  scope.dispose();
  assert.equal(scope.signal.aborted, true);
  assert.equal(scope.disposed, true);
  btn.click();
  assert.equal(clicks, 1, 'disposed scope must remove DOM listeners');

  // Calling onCleanup after dispose runs callback immediately; poller.trigger becomes a no-op
  scope.onCleanup(() => { lateCleanup += 1; });
  assert.equal(lateCleanup, 1);
  await poller.trigger();
  assert.equal(pollTicks, 2);
});

test('dom formatters, badges, and animateHide handle reduced-motion and non-reduced-motion paths', async () => {
  const {
    formatBytes,
    formatBps,
    formatDuration,
    formatCountdown,
    formatRelative,
    badgeForStatus,
    badgeForRisk,
    platformShortcut,
  } = await import('../dist/js/core/dom.js');

  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(1536), '1.50 KB');
  assert.equal(formatBytes(10 * 1024 * 1024), '10.0 MB');
  assert.equal(formatBps(2048), '2.00 KB/s');
  assert.equal(formatDuration(45), '45s');
  assert.equal(formatDuration(125), '2m');
  assert.equal(formatDuration(3665), '1h 1m');
  assert.equal(formatDuration(90000), '1d 1h');

  const now = Date.parse('2026-12-25T05:00:00Z');
  assert.equal(formatCountdown(now + 65000, now).text, '01:05');
  assert.equal(formatCountdown(now - 1000, now).expired, true);
  assert.equal(formatRelative(now - 3000, 'en', now), 'just now');
  assert.equal(formatRelative(now - 45000, 'en', now), '45s ago');
  assert.equal(formatRelative(now - 180000, 'en', now), '3m ago');
  assert.equal(formatRelative(now - 7200000, 'en', now), '2h ago');
  assert.equal(formatRelative(now - 172800000, 'en', now), '2d ago');

  assert.match(badgeForStatus('running'), /ok/);
  assert.match(badgeForStatus('failed'), /danger/);
  assert.match(badgeForStatus('pending'), /warn/);
  assert.match(badgeForRisk('high'), /danger/);
  assert.match(badgeForRisk('low'), /ok/);
  assert.equal(platformShortcut('K'), 'Ctrl K');

  // animateHide immediate under reduced-motion vs fallback timer when motion enabled
  const node1 = document.createElement('div');
  document.body.appendChild(node1);
  env.setMediaMatch('(prefers-reduced-motion: reduce)', true);
  let done1 = 0;
  animateHide(node1, { onDone: () => { done1 += 1; } });
  assert.equal(node1.hidden, true);
  assert.equal(done1, 1);

  const node2 = document.createElement('div');
  document.body.appendChild(node2);
  env.setMediaMatch('(prefers-reduced-motion: reduce)', false);
  let done2 = 0;
  animateHide(node2, { fallbackMs: 30, remove: true, onDone: () => { done2 += 1; } });
  assert.equal(node2.classList.contains('is-closing'), true);
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(node2.isConnected, false);
  assert.equal(done2, 1);
});

