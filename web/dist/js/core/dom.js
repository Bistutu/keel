// Core DOM safety, overlay stack, clipboard registry, busy guard, and formatters.
// Strict CSP: zero inline styles, zero inline event handlers, strict HTML escaping.

import { createT } from '../i18n.js';
import { icon } from '../icons.js';

let idSeq = 0;
export function nextID(prefix = 'k') {
  idSeq += 1;
  return `${prefix}_${idSeq}`;
}

export function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function escapeSelector(value) {
  const str = String(value ?? '');
  if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
    return CSS.escape(str);
  }
  return str.replace(/(^[0-9]|^-[0-9]|[^a-zA-Z0-9_-])/g, (ch) => `\\${ch}`);
}

function escapeAttrVal(value) {
  return String(value ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

// === Clipboard payload registry (avoids stuffing giant diffs into data-* attributes) ===
const copyRegistry = new Map();
const MAX_COPY_ENTRIES = 256;

export function registerCopyPayload(text) {
  const id = nextID('cp');
  copyRegistry.set(id, String(text ?? ''));
  if (copyRegistry.size > MAX_COPY_ENTRIES) {
    const oldest = copyRegistry.keys().next().value;
    copyRegistry.delete(oldest);
  }
  return id;
}

export function getCopyPayload(id) {
  return copyRegistry.get(id) ?? '';
}

export function clearCopyRegistry() {
  copyRegistry.clear();
}

export function asArray(value) {
  return Array.isArray(value) ? value : [];
}

// === Safe DOM element builder (blocks inline style & on* attributes) ===
const FORBIDDEN_ATTR_RE = /^(?:style|on[a-z]+)$/i;

export function el(tag, attrs = null, ...children) {
  const node = document.createElement(tag);
  if (attrs && typeof attrs === 'object') {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (FORBIDDEN_ATTR_RE.test(k)) {
        throw new Error(`Forbidden CSP attribute: ${k}`);
      }
      if (k === 'className' || k === 'class') {
        node.className = String(v);
      } else if (k === 'dataset' && typeof v === 'object') {
        for (const [dk, dv] of Object.entries(v)) {
          if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
        }
      } else if (k === 'text') {
        node.textContent = String(v);
      } else if (v === true) {
        node.setAttribute(k, '');
      } else {
        node.setAttribute(k, String(v));
      }
    }
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === 'string' || typeof child === 'number' ? document.createTextNode(String(child)) : child);
  }
  return node;
}

// === Localized UI labels synced by app shell ===
let labels = {
  close: '关闭',
  cancel: '取消',
  confirm: '确认',
  copy: '复制',
  copied: '已复制到剪贴板',
  copyFail: '复制失败，请手动选中',
  typeToConfirm: '请输入以确认',
  justNow: '刚刚',
  secAgo: '{n} 秒前',
  minAgo: '{n} 分钟前',
  hourAgo: '{n} 小时前',
  dayAgo: '{n} 天前',
};
let domTranslator = null;

export function setDOMLabels(next) {
  labels = { ...labels, ...next };
}

export function setDOMTranslator(fn) {
  domTranslator = typeof fn === 'function' ? fn : null;
}

function activeDOMLang() {
  if (typeof document !== 'undefined') {
    const htmlLang = String(document.documentElement?.lang || '');
    if (htmlLang.toLowerCase().startsWith('en')) return 'en';
    if (htmlLang.toLowerCase().startsWith('zh')) return 'zh';
  }
  return 'zh';
}

function translateDOM(key, fallback) {
  if (domTranslator) {
    const out = domTranslator(key);
    if (out && out !== key) return out;
  }
  const t = createT(activeDOMLang());
  const out = t(key);
  if (out && out !== key) return out;
  return fallback;
}

function interpolate(tpl, vars = {}) {
  return String(tpl || '').replace(/\{(\w+)\}/g, (_, k) => (vars[k] !== undefined ? String(vars[k]) : `{${k}}`));
}

// === Platform keyboard shortcut label ===
export function platformShortcut(key = 'K') {
  const plat = typeof navigator !== 'undefined'
    ? String(navigator.userAgentData?.platform || navigator.platform || navigator.userAgent || '')
    : '';
  const isApple = /mac|iphone|ipad|ipod/i.test(plat);
  return isApple ? `\u2318${key}` : `Ctrl ${key}`;
}

// === Reduced-motion aware exit choreography (safe in headless / Node tests) ===
const pendingHideMap = new WeakMap();

export function prefersReducedMotion() {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return true;
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

export function cancelAnimatedHide(node) {
  if (!node) return;
  const pending = pendingHideMap.get(node);
  if (pending) {
    pending.cancel();
    pendingHideMap.delete(node);
  }
}

export function animateHide(node, { cls = 'is-closing', fallbackMs = 180, remove = false, hide = true, onDone = null } = {}) {
  if (!node) {
    if (typeof onDone === 'function') onDone();
    return;
  }
  cancelAnimatedHide(node);
  const finish = () => {
    pendingHideMap.delete(node);
    node.classList?.remove(cls);
    if (remove) node.remove?.();
    else if (hide) node.hidden = true;
    if (typeof onDone === 'function') onDone();
  };
  if (prefersReducedMotion() || typeof node.addEventListener !== 'function' || !node.isConnected) {
    finish();
    return;
  }
  let done = false;
  let timer = null;
  const onAnimEnd = (e) => {
    if (e && e.target !== node) return;
    complete();
  };
  const complete = () => {
    if (done) return;
    done = true;
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    node.removeEventListener('animationend', onAnimEnd);
    finish();
  };
  const cancel = () => {
    if (done) return;
    done = true;
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    node.removeEventListener('animationend', onAnimEnd);
    node.classList?.remove(cls);
  };
  pendingHideMap.set(node, { cancel });
  node.classList?.add(cls);
  node.addEventListener('animationend', onAnimEnd);
  timer = setTimeout(complete, Math.max(20, Number(fallbackMs) || 180));
}

// === Toast Queue (deduplicated, capped at 4, manual close button, sticky/8s errors, smooth exit) ===
const recentToasts = new Map();
const toastCleanups = new WeakMap();
const MAX_TOASTS = 4;

function toastIconName(kind) {
  if (kind === 'ok') return 'check-circle';
  if (kind === 'warn') return 'alert-triangle';
  if (kind === 'error') return 'alert-circle';
  return 'info';
}

export function dismissibleToast(message, kind = 'ok', opts = {}) {
  if (typeof document === 'undefined') return null;
  const root = document.getElementById('toast-root');
  if (!root) return null;

  const isError = kind === 'error';
  const sticky = Boolean(opts.sticky || opts.duration === 0);
  const defaultDuration = isError ? 8000 : kind === 'warn' ? 5200 : 3600;
  const duration = Number.isFinite(opts.duration) ? Number(opts.duration) : defaultDuration;
  const leaveDelay = isError ? 4000 : 1800;
  const action = opts.action || null;

  const text = String(message ?? '');
  const key = `${kind}:${text}`;
  const now = Date.now();
  const prev = recentToasts.get(key) || 0;
  if (now - prev < 1800) return null;
  recentToasts.set(key, now);
  if (recentToasts.size > 64) {
    for (const [k, ts] of recentToasts.entries()) {
      if (now - ts > 10000) recentToasts.delete(k);
    }
  }

  while (root.children.length >= MAX_TOASTS) {
    const oldest = root.firstElementChild;
    const evict = oldest ? toastCleanups.get(oldest) : null;
    if (typeof evict === 'function') evict();
    else oldest?.remove();
  }

  const node = document.createElement('div');
  node.className = `toast ${kind}${sticky ? ' is-sticky' : ''}`;
  node.setAttribute('role', isError ? 'alert' : 'status');

  const iconSpan = document.createElement('span');
  iconSpan.className = 'toast-icon';
  iconSpan.setAttribute('aria-hidden', 'true');
  iconSpan.innerHTML = icon(toastIconName(kind), 16);
  node.appendChild(iconSpan);

  const msgSpan = document.createElement('span');
  msgSpan.className = 'toast-msg';
  msgSpan.textContent = text;
  node.appendChild(msgSpan);

  let timer = null;
  let dismissed = false;
  let hovered = false;
  let focused = false;
  let onVisChange = null;
  const clearTimer = () => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  };
  const detachVis = () => {
    if (onVisChange && typeof document !== 'undefined') {
      document.removeEventListener('visibilitychange', onVisChange);
      onVisChange = null;
    }
  };
  const scheduleTimer = (ms) => {
    if (dismissed || sticky || duration <= 0) return;
    if (hovered || focused || document.hidden) return;
    clearTimer();
    timer = setTimeout(dismiss, ms);
  };
  const dismissImmediate = () => {
    if (dismissed) return;
    dismissed = true;
    clearTimer();
    detachVis();
    cancelAnimatedHide(node);
    toastCleanups.delete(node);
    node.remove();
  };
  const dismiss = () => {
    if (dismissed) return;
    dismissed = true;
    clearTimer();
    detachVis();
    toastCleanups.delete(node);
    animateHide(node, { cls: 'is-leaving', fallbackMs: 180, remove: true });
  };
  toastCleanups.set(node, dismissImmediate);

  if (action && action.label && typeof action.onClick === 'function') {
    const actBtn = document.createElement('button');
    actBtn.type = 'button';
    actBtn.className = 'btn btn-sm btn-ghost';
    actBtn.textContent = action.label;
    actBtn.addEventListener('click', () => {
      dismiss();
      action.onClick();
    });
    node.appendChild(actBtn);
  }

  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'toast-close';
  closeBtn.setAttribute('aria-label', labels.close);
  closeBtn.innerHTML = icon('x', 14);
  closeBtn.addEventListener('click', dismiss);
  node.appendChild(closeBtn);

  root.appendChild(node);

  if (!sticky && duration > 0) {
    scheduleTimer(duration);
    node.addEventListener('mouseenter', () => {
      hovered = true;
      clearTimer();
    });
    node.addEventListener('mouseleave', () => {
      hovered = false;
      scheduleTimer(leaveDelay);
    });
    node.addEventListener('focusin', () => {
      focused = true;
      clearTimer();
    });
    node.addEventListener('focusout', (e) => {
      if (e.relatedTarget && node.contains(e.relatedTarget)) return;
      focused = false;
      scheduleTimer(leaveDelay);
    });
    onVisChange = () => {
      if (document.hidden) clearTimer();
      else scheduleTimer(leaveDelay);
    };
    document.addEventListener('visibilitychange', onVisChange);
  }
  return node;
}

export function toast(message, kind = 'ok', opts = {}) {
  return dismissibleToast(message, kind, opts);
}

// === Double-submit button guard ===
export async function withBusy(btn, task) {
  if (btn && btn.dataset.busy === '1') return undefined;
  const prevDisabled = btn ? btn.disabled : false;
  let spinner = null;
  if (btn) {
    btn.dataset.busy = '1';
    btn.disabled = true;
    btn.setAttribute('aria-busy', 'true');
    spinner = document.createElement('span');
    spinner.className = 'btn-spinner';
    spinner.setAttribute('aria-hidden', 'true');
    btn.prepend(spinner);
  }
  try {
    return await task();
  } finally {
    if (spinner) spinner.remove();
    if (btn) {
      delete btn.dataset.busy;
      btn.disabled = prevDisabled;
      btn.removeAttribute('aria-busy');
    }
  }
}

// === Clipboard copy binding (registry ref first, inline data-copy fallback) ===
export async function copyText(text) {
  if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    await navigator.clipboard.writeText(String(text ?? ''));
    return true;
  }
  if (typeof document !== 'undefined') {
    const ta = document.createElement('textarea');
    ta.value = String(text ?? '');
    ta.setAttribute('readonly', '');
    ta.className = 'sr-only';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    if (!ok) throw new Error('copy failed');
    return true;
  }
  throw new Error('clipboard unavailable');
}

function flashCopySuccess(btn, labelText) {
  if (!btn) return;
  if (btn._copyTimer) clearTimeout(btn._copyTimer);
  if (btn._origHTML === undefined) btn._origHTML = btn.innerHTML;
  btn.classList.add('btn-copy-ok');
  btn.innerHTML = `${icon('check', 13)}${labelText ? `<span>${esc(labelText)}</span>` : ''}`;
  btn._copyTimer = setTimeout(() => {
    btn.classList.remove('btn-copy-ok');
    if (btn._origHTML !== undefined) {
      btn.innerHTML = btn._origHTML;
      delete btn._origHTML;
    }
    delete btn._copyTimer;
  }, 1800);
}

export function copyBtn(getText, label = '') {
  const textLabel = label || labels.copy;
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'btn btn-ghost btn-sm copy-btn';
  btn.setAttribute('aria-label', textLabel);
  btn.innerHTML = `${icon('copy', 13)}<span>${esc(textLabel)}</span>`;
  btn.addEventListener('click', async () => {
    try {
      const value = typeof getText === 'function' ? getText() : String(getText ?? '');
      await copyText(value);
      flashCopySuccess(btn, translateDOM('common.copied', labels.copied));
      toast(labels.copied, 'ok');
    } catch {
      toast(labels.copyFail, 'error');
    }
  });
  return btn;
}

export function bindCopyHandlers(scope = document) {
  if (!scope || typeof scope.querySelectorAll !== 'function') return;
  scope.querySelectorAll('[data-copy-ref], [data-copy]').forEach((btn) => {
    if (btn.dataset.copyBound === '1') return;
    btn.dataset.copyBound = '1';
    btn.addEventListener('click', async () => {
      const text = btn.dataset.copyRef ? getCopyPayload(btn.dataset.copyRef) : btn.dataset.copy || '';
      try {
        await copyText(text);
        flashCopySuccess(btn, btn.textContent?.trim() ? translateDOM('common.copied', labels.copied) : '');
        toast(labels.copied, 'ok');
      } catch {
        toast(labels.copyFail, 'error');
      }
    });
  });
}

// === Unsaved-changes guard (beforeunload + router check hook) ===
const unsavedGuards = new Set();

export function hasUnsavedChanges() {
  for (const fn of unsavedGuards) {
    try {
      if (fn()) return true;
    } catch { /* ignore faulty guard */ }
  }
  return false;
}

export function useUnsavedGuard(isDirtyFn) {
  let active = true;
  const check = () => {
    if (!active) return false;
    try {
      return Boolean(typeof isDirtyFn === 'function' && isDirtyFn());
    } catch {
      return false;
    }
  };
  const onBeforeUnload = (e) => {
    if (!check()) return;
    e.preventDefault();
    e.returnValue = '';
  };
  unsavedGuards.add(check);
  if (typeof window !== 'undefined') {
    window.addEventListener('beforeunload', onBeforeUnload);
  }
  const cleanup = () => {
    if (!active) return;
    active = false;
    unsavedGuards.delete(check);
    if (typeof window !== 'undefined') {
      window.removeEventListener('beforeunload', onBeforeUnload);
    }
  };
  // Callable cleanup function with .check / .cleanup / .dispose methods so both call styles work cleanly.
  const guard = () => cleanup();
  guard.check = check;
  guard.cleanup = cleanup;
  guard.dispose = cleanup;
  return guard;
}

// === Inline form field error helper ===
export function setFieldError(fieldEl, message = '') {
  if (!fieldEl) return null;
  const msg = String(message || '').trim();
  const container = (typeof fieldEl.closest === 'function' && fieldEl.closest('.field')) || fieldEl.parentElement;
  let errEl = container ? container.querySelector('.field-error[data-for-field]') : null;
  if (fieldEl.id && container) {
    errEl = container.querySelector(`.field-error[data-for-field="${escapeAttrVal(fieldEl.id)}"]`) || errEl;
  }

  if (!msg) {
    fieldEl.removeAttribute('aria-invalid');
    if (errEl) {
      errEl.textContent = '';
      errEl.hidden = true;
    }
    return null;
  }

  fieldEl.setAttribute('aria-invalid', 'true');
  if (!errEl && container) {
    errEl = document.createElement('div');
    errEl.className = 'field-error';
    errEl.setAttribute('role', 'alert');
    errEl.dataset.forField = fieldEl.id || nextID('fe');
    errEl.id = nextID('ferr');
    container.appendChild(errEl);
  }
  if (errEl) {
    if (!errEl.id) errEl.id = nextID('ferr');
    errEl.textContent = msg;
    errEl.hidden = false;
    fieldEl.setAttribute('aria-describedby', errEl.id);
  }
  if (!fieldEl.dataset.errClearBound) {
    fieldEl.dataset.errClearBound = '1';
    const clearSelf = () => {
      setFieldError(fieldEl, '');
    };
    fieldEl.addEventListener('input', clearSelf);
    fieldEl.addEventListener('change', clearSelf);
  }
  return errEl;
}

// === Keyed DOM Row Reconciler (in-place polling updates without destroying focus/selection/menus) ===
export function reconcileRows(
  container,
  items,
  keyFn,
  createRow,
  patchRow = null,
  { patchOnCreate = false, onRemove = null } = {}
) {
  if (!container) return [];
  const list = Array.isArray(items) ? items : [];
  const existing = new Map();
  for (const child of [...container.children]) {
    const k = child.dataset?.rowKey;
    if (k !== undefined && k !== '') {
      existing.set(k, child);
    } else {
      if (typeof onRemove === 'function') onRemove(child);
      child.remove();
    }
  }

  const desired = [];
  const seen = new Set();
  for (let i = 0; i < list.length; i++) {
    const item = list[i];
    const rawKey = typeof keyFn === 'function' ? keyFn(item, i) : String(i);
    const key = String(rawKey ?? i);
    if (seen.has(key)) continue;
    seen.add(key);

    let row = existing.get(key);
    if (row) {
      existing.delete(key);
      if (typeof patchRow === 'function') patchRow(row, item, i);
    } else {
      row = createRow(item, i);
      if (!row) continue;
      if (row.dataset) row.dataset.rowKey = key;
      else row.setAttribute?.('data-row-key', key);
      if (patchOnCreate && typeof patchRow === 'function') patchRow(row, item, i);
    }
    desired.push(row);
  }

  for (const stale of existing.values()) {
    if (typeof onRemove === 'function') onRemove(stale);
    stale.remove();
  }

  for (let i = 0; i < desired.length; i++) {
    const row = desired[i];
    const cur = container.children[i] || null;
    if (row !== cur) {
      container.insertBefore(row, cur);
    }
  }
  return desired;
}

// === WAI-ARIA Roving Tabindex Tablist Helper (0ms instant switch, zero forced reflow) ===
export function wireTablist(tablistEl, onSelect = null, { activateOnFocus = true, scope = null } = {}) {
  if (!tablistEl || typeof tablistEl.querySelectorAll !== 'function') {
    const noop = () => {};
    noop.sync = () => {};
    return noop;
  }

  const getTabs = () =>
    [...tablistEl.querySelectorAll('[role="tab"]')].filter((b) => !b.disabled && !b.hidden);

  const sync = (activeEl = null) => {
    const tabs = getTabs();
    if (tabs.length === 0) return;
    let current = activeEl;
    if (typeof current === 'string') {
      current = tabs.find(
        (b) => b.dataset?.tab === current || b.dataset?.ovTab === current || b.dataset?.mcpClient === current || b.id === current
      );
    }
    if (!current || !tabs.includes(current)) {
      current =
        tabs.find((b) => b.getAttribute('aria-selected') === 'true' || b.classList.contains('active')) ||
        tabs[0];
    }
    for (const tab of tabs) {
      const on = tab === current;
      tab.setAttribute('tabindex', on ? '0' : '-1');
      tab.setAttribute('aria-selected', on ? 'true' : 'false');
      tab.classList.toggle('active', on);
    }
  };

  const selectTab = (tab, moveFocus = false) => {
    if (!tab) return;
    sync(tab);
    if (moveFocus && typeof tab.focus === 'function') tab.focus();
    if (typeof onSelect === 'function') {
      const id = tab.dataset?.tab || tab.dataset?.ovTab || tab.dataset?.mcpClient || tab.id || '';
      onSelect(id, tab);
    }
  };

  const onKeyDown = (e) => {
    const tabs = getTabs();
    if (tabs.length === 0) return;
    const cur = e.target?.closest?.('[role="tab"]') || document.activeElement;
    const curIdx = tabs.indexOf(cur);
    if (curIdx < 0) return;
    let nextIdx = -1;
    if (e.key === 'ArrowRight') nextIdx = (curIdx + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') nextIdx = (curIdx - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = tabs.length - 1;
    else return;

    e.preventDefault();
    const target = tabs[nextIdx];
    if (activateOnFocus) {
      if (typeof onSelect === 'function') {
        selectTab(target, true);
      } else {
        sync(target);
        target.focus?.();
        target.click?.();
      }
    } else {
      for (const tab of tabs) tab.setAttribute('tabindex', tab === target ? '0' : '-1');
      target.focus?.();
    }
  };

  const onClick = (e) => {
    const tab = e.target?.closest?.('[role="tab"]');
    if (!tab || !tablistEl.contains(tab) || tab.disabled) return;
    if (typeof onSelect === 'function') {
      selectTab(tab, false);
    } else {
      sync(tab);
    }
  };

  sync();
  tablistEl.addEventListener('keydown', onKeyDown);
  tablistEl.addEventListener('click', onClick);

  const cleanup = () => {
    tablistEl.removeEventListener('keydown', onKeyDown);
    tablistEl.removeEventListener('click', onClick);
  };
  cleanup.sync = sync;
  if (scope && typeof scope.onCleanup === 'function') {
    scope.onCleanup(cleanup);
  }
  return cleanup;
}

// === Client-side sortable table helper (activates th.sortable / th.is-sortable) ===
function parseComparable(val, sortType) {
  if (val === null || val === undefined || val === '') return null;
  if (sortType === 'number') {
    const n = Number(String(val).replace(/[^0-9.+-]/g, ''));
    return Number.isFinite(n) ? n : null;
  }
  if (sortType === 'date') {
    const ts = typeof val === 'number' ? val : Date.parse(String(val));
    return Number.isFinite(ts) ? ts : null;
  }
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  return String(val).toLowerCase();
}

export function bindTableSort(tableEl, initialRows, renderRows, { initialKey = '', initialDir = 'asc' } = {}) {
  if (!tableEl || typeof tableEl.querySelectorAll !== 'function') {
    return { setRows: () => {}, getState: () => ({ key: initialKey, dir: initialDir }), sort: () => {}, destroy: () => {} };
  }
  let rows = Array.isArray(initialRows) ? [...initialRows] : [];
  let sortKey = initialKey;
  let sortDir = initialDir === 'desc' ? 'desc' : 'asc';
  let sortType = '';

  const headers = [...tableEl.querySelectorAll('th.sortable, th.is-sortable')];

  const updateIndicators = () => {
    for (const th of headers) {
      const k = th.dataset.sort || th.dataset.sortKey || '';
      const active = Boolean(sortKey && k === sortKey);
      const isAsc = active && sortDir === 'asc';
      const isDesc = active && sortDir === 'desc';
      th.classList.add('is-sortable');
      th.classList.toggle('sort-asc', isAsc);
      th.classList.toggle('sort-desc', isDesc);
      th.setAttribute('aria-sort', active ? (isAsc ? 'ascending' : 'descending') : 'none');
      const ind = th.querySelector('.sort-indicator');
      if (ind) {
        ind.innerHTML = icon(isAsc ? 'arrow-up' : isDesc ? 'arrow-down' : 'chevrons-up-down', 12);
      }
    }
  };

  const applySort = () => {
    if (!sortKey) {
      renderRows([...rows], { key: '', dir: sortDir });
      updateIndicators();
      return;
    }
    const mult = sortDir === 'desc' ? -1 : 1;
    const sorted = [...rows].sort((a, b) => {
      const av = parseComparable(a?.[sortKey], sortType);
      const bv = parseComparable(b?.[sortKey], sortType);
      if (av === null && bv === null) return 0;
      if (av === null) return 1;
      if (bv === null) return -1;
      if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * mult;
      return String(av).localeCompare(String(bv)) * mult;
    });
    updateIndicators();
    renderRows(sorted, { key: sortKey, dir: sortDir });
  };

  const listeners = [];
  for (const th of headers) {
    const k = th.dataset.sort || th.dataset.sortKey || '';
    if (!k) continue;
    th.classList.add('is-sortable');
    // Preserve native columnheader semantics on <th>; expose interactive control via inner <button>.
    if (th.getAttribute('role') === 'button') th.removeAttribute('role');
    th.removeAttribute('tabindex');
    if (!th.firstElementChild?.classList?.contains('sort-btn')) {
      const labelHTML = th.innerHTML;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sort-btn';
      btn.innerHTML = `<span class="sort-label">${labelHTML}</span><span class="sort-indicator" aria-hidden="true">${icon('chevrons-up-down', 12)}</span>`;
      th.innerHTML = '';
      th.appendChild(btn);
    }

    const trigger = () => {
      if (sortKey === k) {
        sortDir = sortDir === 'asc' ? 'desc' : 'asc';
      } else {
        sortKey = k;
        sortDir = th.dataset.sortDefaultDir === 'desc' ? 'desc' : 'asc';
      }
      sortType = th.dataset.sortType || '';
      applySort();
    };
    const onKey = (e) => {
      // Native button Enter/Space fires click; handle direct keydown on <th> without double-triggering.
      if (e.target !== th) return;
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        trigger();
      }
    };
    th.addEventListener('click', trigger);
    th.addEventListener('keydown', onKey);
    listeners.push([th, trigger, onKey]);
  }

  updateIndicators();

  return {
    setRows(nextRows) {
      rows = Array.isArray(nextRows) ? [...nextRows] : [];
      applySort();
    },
    sort(key, dir = 'asc', type = '') {
      sortKey = key || '';
      sortDir = dir === 'desc' ? 'desc' : 'asc';
      sortType = type || '';
      applySort();
    },
    getState() {
      return { key: sortKey, dir: sortDir };
    },
    destroy() {
      for (const [th, trigger, onKey] of listeners) {
        th.removeEventListener('click', trigger);
        th.removeEventListener('keydown', onKey);
      }
    },
  };
}

// === Stacking Modal & Slide-Over Drawer Manager with Focus Trap, ARIA & Graceful Exit ===
const overlayStack = [];
const FOCUSABLE_SEL = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function isVisibleFocusable(node) {
  if (!node || node.hidden || node.disabled) return false;
  if (typeof node.closest === 'function' && node.closest('[hidden], [inert]')) return false;
  if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
    const cs = window.getComputedStyle(node);
    if (cs.display === 'none' || cs.visibility === 'hidden') return false;
    if (cs.position === 'fixed') return true;
  }
  if (typeof node.getClientRects === 'function') {
    return node.getClientRects().length > 0;
  }
  return node.offsetParent !== null;
}

function handleOverlayHashChange() {
  if (overlayStack.length > 0) {
    closeAllOverlays({ restoreFocus: false, immediate: true });
  }
}

function handleGlobalOverlayKey(e) {
  if (overlayStack.length === 0) return;
  const top = overlayStack[overlayStack.length - 1];
  if (e.key === 'Escape') {
    e.preventDefault();
    e.stopPropagation();
    top.close();
    return;
  }
  if (e.key === 'Tab') {
    const focusables = [...top.dialog.querySelectorAll(FOCUSABLE_SEL)].filter(isVisibleFocusable);
    if (focusables.length === 0) {
      e.preventDefault();
      top.dialog.focus?.();
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;
    const inside = Boolean(active && top.dialog.contains(active));
    if (!inside) {
      e.preventDefault();
      (e.shiftKey ? last : first).focus();
    } else if (e.shiftKey && (active === first || active === top.dialog)) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && active === last) {
      e.preventDefault();
      first.focus();
    }
  }
}

function openOverlay({
  title,
  bodyHTML = '',
  footerHTML = '',
  size = 'md',
  drawer = false,
  dialogClass = '',
  hideHeader = false,
  formId = '',
  formClass = 'modal-form',
  onMount = null,
  onClose = null,
  initialFocus = null,
}) {
  const root = document.getElementById('modal-root');
  if (!root) return () => {};
  const prevFocus = document.activeElement;
  const titleID = nextID('dlg_t');

  const backdrop = document.createElement('div');
  backdrop.className = `modal-backdrop${drawer ? ' is-drawer' : ''}`;
  const sizeCls = size === 'sm' ? 'sm' : size === 'lg' ? 'lg' : size === 'xl' ? 'xl' : '';
  const extraCls = dialogClass ? ` ${esc(dialogClass)}` : '';
  const headHTML = hideHeader
    ? `<h2 class="sr-only" id="${titleID}">${esc(title)}</h2>`
    : `<div class="modal-head">
        <h2 class="modal-title" id="${titleID}">${esc(title)}</h2>
        <button type="button" class="btn btn-ghost btn-icon sm" data-overlay-close aria-label="${esc(labels.close)}">${icon('x', 15)}</button>
      </div>`;
  const innerBodyFoot = `<div class="modal-body">${bodyHTML}</div>${footerHTML ? `<div class="modal-foot">${footerHTML}</div>` : ''}`;
  const contentHTML = formId
    ? `<form class="${esc(formClass)}" id="${esc(formId)}" novalidate>${innerBodyFoot}</form>`
    : innerBodyFoot;

  backdrop.innerHTML = `<div class="modal${drawer ? ' drawer' : ''}${sizeCls ? ' ' + sizeCls : ''}${extraCls}" role="dialog" aria-modal="true" aria-labelledby="${titleID}" tabindex="-1">
    ${headHTML}
    ${contentHTML}
  </div>`;

  const dialog = backdrop.firstElementChild;
  let closed = false;

  const entry = {
    backdrop,
    dialog,
    close({ restoreFocus = true, immediate = false } = {}) {
      if (closed) return;
      closed = true;
      const idx = overlayStack.indexOf(entry);
      if (idx >= 0) overlayStack.splice(idx, 1);
      if (overlayStack.length === 0) {
        document.body.classList.remove('has-overlay');
        document.removeEventListener('keydown', handleGlobalOverlayKey, true);
        if (typeof window !== 'undefined') {
          window.removeEventListener('hashchange', handleOverlayHashChange);
        }
      }
      if (typeof onClose === 'function') onClose();
      if (restoreFocus && prevFocus && typeof prevFocus.focus === 'function') {
        try { prevFocus.focus(); } catch { /* ignore detached focus target */ }
      }
      if (immediate || prefersReducedMotion() || !backdrop.isConnected) {
        backdrop.remove();
        return;
      }
      backdrop.setAttribute('aria-hidden', 'true');
      dialog?.classList.add('is-closing');
      animateHide(backdrop, { cls: 'is-closing', fallbackMs: 180, remove: true });
    },
  };

  if (overlayStack.length === 0) {
    document.body.classList.add('has-overlay');
    document.addEventListener('keydown', handleGlobalOverlayKey, true);
    if (typeof window !== 'undefined') {
      window.addEventListener('hashchange', handleOverlayHashChange);
    }
  }
  overlayStack.push(entry);
  root.appendChild(backdrop);

  backdrop.querySelector('[data-overlay-close]')?.addEventListener('click', () => entry.close());

  // Track pointer/mouse origin so dragging a text selection outside the modal never closes it.
  let backdropDownState = null;
  const markBackdropDown = (e) => {
    backdropDownState = e.target === backdrop;
  };
  backdrop.addEventListener('pointerdown', markBackdropDown);
  backdrop.addEventListener('mousedown', markBackdropDown);
  backdrop.addEventListener('click', (e) => {
    const allowed = backdropDownState !== false;
    backdropDownState = null;
    if (e.target === backdrop && allowed) entry.close();
  });

  bindCopyHandlers(backdrop);
  if (typeof onMount === 'function') onMount(backdrop, () => entry.close());

  const findFirstFocusable = (container) => {
    if (!container) return null;
    return [...container.querySelectorAll(FOCUSABLE_SEL)].find(isVisibleFocusable) || null;
  };
  const target =
    (initialFocus && backdrop.querySelector(initialFocus)) ||
    findFirstFocusable(dialog.querySelector('.modal-body')) ||
    findFirstFocusable(dialog.querySelector('.modal-foot')) ||
    dialog;
  if (target && typeof target.focus === 'function') {
    target.focus();
  }
  return (opts) => entry.close(opts);
}

export function openModal(opts) {
  const size = opts.size || (opts.small ? 'sm' : 'md');
  return openOverlay({ ...opts, size, drawer: false });
}

export function openDrawer(opts) {
  return openOverlay({ ...opts, size: opts.size || 'md', drawer: true });
}

export function hasOpenOverlay() {
  return overlayStack.length > 0;
}

export function closeTopOverlay(opts) {
  if (overlayStack.length > 0) overlayStack[overlayStack.length - 1].close(opts);
}

export function closeAllOverlays(opts = { restoreFocus: false, immediate: true }) {
  const snapshot = [...overlayStack].reverse();
  for (const entry of snapshot) {
    entry.close({ immediate: true, ...opts });
  }
}

function normalizeBtnVariant(variant) {
  const raw = String(variant || 'btn').trim();
  if (!raw) return 'btn';
  const tokens = raw.split(/\s+/);
  if (!tokens.includes('btn')) tokens.unshift('btn');
  return tokens.join(' ');
}

// === Real <form>-backed modal supporting Enter submit, inline field errors, sticky full-bleed footer & busy guard ===
export function formModal({
  title,
  body = '',
  bodyHTML = '',
  submitLabel,
  cancelLabel,
  size = 'md',
  drawer = false,
  danger = false,
  dialogClass = '',
  secondaryActions = [],
  initialFocus = null,
  onSubmit = null,
  onOpen = null,
  onClose = null,
} = {}) {
  const content = body !== '' ? body : bodyHTML;
  const isStringBody = typeof content === 'string';
  const formID = nextID('fm');
  const errID = nextID('fm_err');
  const secList = asArray(secondaryActions).filter(Boolean);

  const secondaryHTML = secList
    .map((act, idx) => {
      const cls = normalizeBtnVariant(act.variant || 'btn');
      const idAttr = act.id ? ` id="${esc(act.id)}"` : '';
      const titleAttr = act.title ? ` title="${esc(act.title)}"` : '';
      const disAttr = act.disabled ? ' disabled' : '';
      const iconHTML = act.icon ? icon(act.icon, 14) : '';
      return `<button type="button" class="${esc(cls)}"${idAttr} data-fm-secondary="${idx}"${titleAttr}${disAttr}>${iconHTML}<span>${esc(act.label || '')}</span></button>`;
    })
    .join('');

  const modalBodyHTML = `<div data-fm-body>${isStringBody ? content : ''}</div>
    <div class="field-error form-modal-error" id="${errID}" role="alert" hidden></div>`;

  const modalFooterHTML = `${secondaryHTML ? `<div class="modal-foot-left">${secondaryHTML}</div>` : ''}
    <div class="modal-foot-right form-modal-actions">
      <button type="button" class="btn" data-fm-cancel>${esc(cancelLabel || labels.cancel)}</button>
      <button type="submit" class="btn ${danger ? 'btn-danger-solid' : 'btn-primary'}" data-fm-submit>${esc(submitLabel || labels.confirm)}</button>
    </div>`;

  return openOverlay({
    title,
    size,
    drawer,
    dialogClass,
    formId: formID,
    formClass: 'modal-form',
    bodyHTML: modalBodyHTML,
    footerHTML: modalFooterHTML,
    initialFocus,
    onClose,
    onMount: (backdrop, close) => {
      const form = backdrop.querySelector(`#${formID}`);
      const slot = form?.querySelector('[data-fm-body]');
      const formErr = form?.querySelector(`#${errID}`);
      const cancelBtn = form?.querySelector('[data-fm-cancel]');
      const submitBtn = form?.querySelector('[data-fm-submit]');

      if (slot && !isStringBody && content) {
        const nodes = Array.isArray(content) ? content : [content];
        for (const n of nodes) {
          if (n) slot.appendChild(typeof n === 'string' ? document.createTextNode(n) : n);
        }
        bindCopyHandlers(slot);
      }

      cancelBtn?.addEventListener('click', () => close());

      secList.forEach((act, idx) => {
        const btn = form?.querySelector(`[data-fm-secondary="${idx}"]`);
        if (btn && typeof act.onClick === 'function') {
          btn.addEventListener('click', (event) => {
            act.onClick({ form, backdrop, close, setFieldError, button: btn, event });
          });
        }
      });

      const clearAllErrors = () => {
        if (formErr) {
          formErr.textContent = '';
          formErr.hidden = true;
        }
        form?.querySelectorAll('[aria-invalid="true"]').forEach((n) => setFieldError(n, ''));
      };

      form?.addEventListener('submit', (e) => {
        e.preventDefault();
        if (!submitBtn || typeof onSubmit !== 'function') {
          close();
          return;
        }
        clearAllErrors();
        withBusy(submitBtn, async () => {
          try {
            const formData = new FormData(form);
            const values = Object.fromEntries(formData.entries());
            const res = await onSubmit({ form, formData, values, close, setFieldError });
            if (res !== false) {
              close();
            } else {
              const firstInvalid = form.querySelector('[aria-invalid="true"]');
              if (firstInvalid && typeof firstInvalid.focus === 'function') {
                firstInvalid.focus();
              }
            }
          } catch (err) {
            if (formErr) {
              formErr.textContent = err?.message || String(err || 'Error');
              formErr.hidden = false;
            }
          }
        });
      });

      if (typeof onOpen === 'function') {
        onOpen({ form, backdrop, close, setFieldError });
      }
    },
  });
}

export function confirmDialog({
  title,
  message,
  confirmLabel,
  cancelLabel,
  danger = false,
  requireText = '',
} = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const needInput = Boolean(requireText);
    const inputID = nextID('cfm');
    const bodyHTML = `<div class="stack-v">
      <div class="text-base-sm muted">${esc(message || '')}</div>
      ${needInput ? `<div class="field"><label for="${inputID}">${esc(labels.typeToConfirm)}: <code class="bold">${esc(requireText)}</code></label><input class="input mono" id="${inputID}" autocomplete="off" /></div>` : ''}
    </div>`;
    const footerHTML = `
      <button type="button" class="btn" data-cfm="no">${esc(cancelLabel || labels.cancel)}</button>
      <button type="button" class="btn ${danger ? 'btn-danger-solid' : 'btn-primary'}" data-cfm="yes" ${needInput ? 'disabled' : ''}>${esc(confirmLabel || labels.confirm)}</button>
    `;

    openModal({
      title: title || labels.confirm,
      size: 'sm',
      initialFocus: needInput ? `#${inputID}` : (danger ? '[data-cfm="no"]' : '[data-cfm="yes"]'),
      bodyHTML,
      footerHTML,
      onClose: () => finish(false),
      onMount: (root, close) => {
        const yesBtn = root.querySelector('[data-cfm="yes"]');
        const noBtn = root.querySelector('[data-cfm="no"]');
        if (needInput) {
          const inp = root.querySelector(`#${inputID}`);
          inp?.addEventListener('input', () => {
            yesBtn.disabled = inp.value.trim() !== requireText;
          });
          inp?.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' && inp.value.trim() === requireText) {
              e.preventDefault();
              finish(true);
              close();
            }
          });
        }
        noBtn?.addEventListener('click', () => { finish(false); close(); });
        yesBtn?.addEventListener('click', () => { finish(true); close(); });
      },
    });
  });
}

// === Formatters (pure, locale-aware, safe in Node tests) ===
export function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  if (n < 1024) return `${Math.round(n)} B`;
  const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
  let val = n / 1024;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val.toFixed(val >= 10 ? 1 : 2)} ${units[i]}`;
}

export function formatBps(bytesPerSec) {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatDuration(seconds) {
  const s = Math.max(0, Math.floor(Number(seconds) || 0));
  if (s < 60) return `${s}s`;
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

export const formatUptime = formatDuration;

export function formatCountdown(expiresAt, nowMs = Date.now()) {
  const end = typeof expiresAt === 'number' ? expiresAt : Date.parse(String(expiresAt || ''));
  if (!Number.isFinite(end)) return { remainingSeconds: 0, text: '00:00', expired: true };
  const rem = Math.max(0, Math.ceil((end - nowMs) / 1000));
  const mm = String(Math.floor(rem / 60)).padStart(2, '0');
  const ss = String(rem % 60).padStart(2, '0');
  return { remainingSeconds: rem, text: `${mm}:${ss}`, expired: rem === 0 };
}

export function formatRelative(iso, lang = 'zh', nowMs = Date.now()) {
  const ts = typeof iso === 'number' ? iso : Date.parse(String(iso || ''));
  if (!Number.isFinite(ts)) return '-';
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  const isEn = String(lang).startsWith('en');
  if (diffSec < 10) return isEn ? 'just now' : labels.justNow;
  if (diffSec < 60) return isEn ? `${diffSec}s ago` : interpolate(labels.secAgo, { n: diffSec });
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return isEn ? `${mins}m ago` : interpolate(labels.minAgo, { n: mins });
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return isEn ? `${hrs}h ago` : interpolate(labels.hourAgo, { n: hrs });
  const days = Math.floor(hrs / 24);
  return isEn ? `${days}d ago` : interpolate(labels.dayAgo, { n: days });
}

export function formatTime(iso, lang = 'zh') {
  if (!iso) return '-';
  const d = iso instanceof Date ? iso : new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const locale = String(lang).startsWith('en') ? 'en-US' : 'zh-CN';
  return new Intl.DateTimeFormat(locale, {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(d);
}

// === Human-readable 5-field cron description (pure, EN + ZH) ===
const WEEK_ZH = ['周日', '周一', '周二', '周三', '周四', '周五', '周六', '周日'];
const WEEK_EN = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

function validCronField(field, min, max) {
  if (field === '*') return true;
  return field.split(',').every((part) => {
    const m = part.match(/^(\*|\d+(?:-\d+)?)(?:\/(\d+))?$/);
    if (!m) return false;
    if (m[2] !== undefined && Number(m[2]) <= 0) return false;
    if (m[1] === '*') return true;
    const [a, b] = m[1].split('-').map(Number);
    if (a < min || a > max) return false;
    if (b !== undefined && (b < a || b > max)) return false;
    return true;
  });
}

export function cronHumanize(expr, lang = 'zh') {
  const isEn = String(lang).startsWith('en');
  const trimmed = String(expr || '').trim();
  const parts = trimmed.split(/\s+/);
  if (parts.length !== 5) {
    return isEn ? 'Invalid cron (expected 5 fields)' : '无效 Cron（需要 5 个字段）';
  }
  const [min, hr, dom, mon, dow] = parts;
  if (
    !validCronField(min, 0, 59) ||
    !validCronField(hr, 0, 23) ||
    !validCronField(dom, 1, 31) ||
    !validCronField(mon, 1, 12) ||
    !validCronField(dow, 0, 7)
  ) {
    return isEn ? 'Invalid cron field range' : 'Cron 字段取值超出范围';
  }

  const pad = (v) => String(v).padStart(2, '0');
  if (min === '*' && hr === '*' && dom === '*' && mon === '*' && dow === '*') {
    return isEn ? 'Every minute' : '每分钟执行';
  }
  const everyMin = min.match(/^\*\/(\d+)$/);
  if (everyMin && hr === '*' && dom === '*' && mon === '*' && dow === '*') {
    return isEn ? `Every ${everyMin[1]} minutes` : `每 ${everyMin[1]} 分钟`;
  }
  const everyHr = hr.match(/^\*\/(\d+)$/);
  if (/^\d+$/.test(min) && everyHr && dom === '*' && mon === '*' && dow === '*') {
    return isEn ? `Every ${everyHr[1]} hours at :${pad(min)}` : `每 ${everyHr[1]} 小时的第 ${pad(min)} 分`;
  }
  if (/^\d+$/.test(min) && hr === '*' && dom === '*' && mon === '*' && dow === '*') {
    return isEn ? `Hourly at :${pad(min)}` : `每小时第 ${pad(min)} 分`;
  }
  if (/^\d+$/.test(min) && /^\d+$/.test(hr) && dom === '*' && mon === '*' && dow === '*') {
    return isEn ? `Daily at ${pad(hr)}:${pad(min)}` : `每天 ${pad(hr)}:${pad(min)}`;
  }
  if (/^\d+$/.test(min) && /^\d+$/.test(hr) && dom === '*' && mon === '*' && /^[0-7]$/.test(dow)) {
    const day = Number(dow);
    return isEn ? `Every ${WEEK_EN[day]} at ${pad(hr)}:${pad(min)}` : `每${WEEK_ZH[day]} ${pad(hr)}:${pad(min)}`;
  }
  if (/^\d+$/.test(min) && /^\d+$/.test(hr) && /^\d+$/.test(dom) && mon === '*' && dow === '*') {
    return isEn ? `Monthly on day ${dom} at ${pad(hr)}:${pad(min)}` : `每月 ${dom} 日 ${pad(hr)}:${pad(min)}`;
  }
  return isEn ? `Schedule: ${trimmed}` : `自定义表达式：${trimmed}`;
}

export function badgeForRisk(risk) {
  const r = String(risk || 'medium').toLowerCase();
  if (r === 'high') {
    return `<span class="badge danger">${esc(translateDOM('risk.high', 'HIGH'))}</span>`;
  }
  if (r === 'low') {
    return `<span class="badge ok">${esc(translateDOM('risk.low', 'LOW'))}</span>`;
  }
  return `<span class="badge warn">${esc(translateDOM('risk.medium', 'MEDIUM'))}</span>`;
}

export function badgeForStatus(status) {
  const raw = String(status || '').trim();
  const s = raw.toLowerCase().replace(/[\s-]+/g, '_');
  const label = raw ? translateDOM(`status.${s}`, raw) : '-';
  if (['applied', 'running', 'active', 'ok', 'healthy', 'enabled', 'valid', 'up', 'ready', 'verified', 'approved', 'resolved', 'connected'].includes(s)) {
    return `<span class="badge ok">${esc(label)}</span>`;
  }
  if (['pending', 'declared', 'warning', 'warn', 'expiring', 'drifted', 'issuing', 'restarting', 'paused', 'reconnecting'].includes(s)) {
    return `<span class="badge warn">${esc(label)}</span>`;
  }
  if (['failed', 'error', 'denied', 'unhealthy', 'critical', 'expired', 'firing', 'down', 'tampered', 'dead', 'rejected'].includes(s)) {
    return `<span class="badge danger">${esc(label)}</span>`;
  }
  return `<span class="badge">${esc(label)}</span>`;
}
