// Core DOM safety, overlay stack, clipboard registry, busy guard, and formatters.
// Strict CSP: zero inline styles, zero inline event handlers, strict HTML escaping.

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

export function setDOMLabels(next) {
  labels = { ...labels, ...next };
}

function interpolate(tpl, vars = {}) {
  return String(tpl || '').replace(/\{(\w+)\}/g, (_, k) => (vars[k] !== undefined ? String(vars[k]) : `{${k}}`));
}

// === Toast Queue (deduplicated, capped at 4, hover pause, optional action) ===
const recentToasts = new Map();
const MAX_TOASTS = 4;

export function toast(message, kind = 'ok', { duration = 3600, action = null } = {}) {
  if (typeof document === 'undefined') return;
  const root = document.getElementById('toast-root');
  if (!root) return;

  const text = String(message ?? '');
  const key = `${kind}:${text}`;
  const now = Date.now();
  const prev = recentToasts.get(key) || 0;
  if (now - prev < 1800) return;
  recentToasts.set(key, now);
  if (recentToasts.size > 64) {
    for (const [k, t] of recentToasts.entries()) {
      if (now - t > 10000) recentToasts.delete(k);
    }
  }

  while (root.children.length >= MAX_TOASTS) {
    root.firstElementChild?.remove();
  }

  const node = document.createElement('div');
  node.className = `toast ${kind}`;
  node.setAttribute('role', kind === 'error' ? 'alert' : 'status');

  const msgSpan = document.createElement('span');
  msgSpan.textContent = text;
  node.appendChild(msgSpan);

  if (action && action.label && typeof action.onClick === 'function') {
    const actBtn = document.createElement('button');
    actBtn.type = 'button';
    actBtn.className = 'btn btn-sm btn-ghost';
    actBtn.textContent = action.label;
    actBtn.addEventListener('click', () => {
      node.remove();
      action.onClick();
    });
    node.appendChild(actBtn);
  }

  root.appendChild(node);

  let timer = setTimeout(() => node.remove(), duration);
  node.addEventListener('mouseenter', () => { clearTimeout(timer); });
  node.addEventListener('mouseleave', () => { timer = setTimeout(() => node.remove(), 1800); });
  return node;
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

export function bindCopyHandlers(scope = document) {
  if (!scope || typeof scope.querySelectorAll !== 'function') return;
  scope.querySelectorAll('[data-copy-ref], [data-copy]').forEach((btn) => {
    if (btn.dataset.copyBound === '1') return;
    btn.dataset.copyBound = '1';
    btn.addEventListener('click', async () => {
      const text = btn.dataset.copyRef ? getCopyPayload(btn.dataset.copyRef) : btn.dataset.copy || '';
      try {
        await copyText(text);
        toast(labels.copied, 'ok');
      } catch {
        toast(labels.copyFail, 'error');
      }
    });
  });
}

// === Stacking Modal & Slide-Over Drawer Manager with Focus Trap & ARIA ===
const overlayStack = [];
const FOCUSABLE_SEL = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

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
    const focusables = [...top.dialog.querySelectorAll(FOCUSABLE_SEL)].filter((n) => !n.hidden && n.offsetParent !== null);
    if (focusables.length === 0) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }
}

function openOverlay({ title, bodyHTML = '', footerHTML = '', size = 'md', drawer = false, onMount = null, onClose = null, initialFocus = null }) {
  const root = document.getElementById('modal-root');
  if (!root) return () => {};
  const prevFocus = document.activeElement;
  const titleID = nextID('dlg_t');

  const backdrop = document.createElement('div');
  backdrop.className = `modal-backdrop${drawer ? ' is-drawer' : ''}`;
  const sizeCls = size === 'sm' ? 'sm' : size === 'lg' ? 'lg' : size === 'xl' ? 'xl' : '';
  backdrop.innerHTML = `<div class="modal${drawer ? ' drawer' : ''} ${sizeCls}" role="dialog" aria-modal="true" aria-labelledby="${titleID}">
    <div class="modal-head">
      <h2 class="modal-title" id="${titleID}">${esc(title)}</h2>
      <button type="button" class="btn btn-ghost btn-icon sm" data-overlay-close aria-label="${esc(labels.close)}">✕</button>
    </div>
    <div class="modal-body">${bodyHTML}</div>
    ${footerHTML ? `<div class="modal-foot">${footerHTML}</div>` : ''}
  </div>`;

  const dialog = backdrop.firstElementChild;
  let closed = false;

  const entry = {
    backdrop,
    dialog,
    close() {
      if (closed) return;
      closed = true;
      const idx = overlayStack.indexOf(entry);
      if (idx >= 0) overlayStack.splice(idx, 1);
      backdrop.remove();
      if (overlayStack.length === 0) {
        document.body.classList.remove('has-overlay');
        document.removeEventListener('keydown', handleGlobalOverlayKey, true);
      }
      if (typeof onClose === 'function') onClose();
      if (prevFocus && typeof prevFocus.focus === 'function') {
        try { prevFocus.focus(); } catch { /* ignore detached focus target */ }
      }
    },
  };

  if (overlayStack.length === 0) {
    document.body.classList.add('has-overlay');
    document.addEventListener('keydown', handleGlobalOverlayKey, true);
  }
  overlayStack.push(entry);
  root.appendChild(backdrop);

  backdrop.querySelector('[data-overlay-close]')?.addEventListener('click', () => entry.close());
  backdrop.addEventListener('click', (e) => {
    if (e.target === backdrop) entry.close();
  });

  bindCopyHandlers(backdrop);
  if (typeof onMount === 'function') onMount(backdrop, () => entry.close());

  const target = (initialFocus && backdrop.querySelector(initialFocus)) || dialog.querySelector(FOCUSABLE_SEL);
  if (target && typeof target.focus === 'function') {
    target.focus();
  }
  return () => entry.close();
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

export function closeTopOverlay() {
  if (overlayStack.length > 0) overlayStack[overlayStack.length - 1].close();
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
  if (risk === 'high') return '<span class="badge danger">HIGH</span>';
  if (risk === 'low') return '<span class="badge ok">LOW</span>';
  return '<span class="badge warn">MEDIUM</span>';
}

export function badgeForStatus(status) {
  const s = String(status || '').toLowerCase();
  if (['applied', 'running', 'active', 'ok', 'healthy', 'enabled', 'valid'].includes(s)) {
    return `<span class="badge ok">${esc(status)}</span>`;
  }
  if (['pending', 'declared', 'warning', 'warn', 'expiring', 'drifted'].includes(s)) {
    return `<span class="badge warn">${esc(status)}</span>`;
  }
  if (['failed', 'error', 'denied', 'unhealthy', 'critical', 'expired'].includes(s)) {
    return `<span class="badge danger">${esc(status)}</span>`;
  }
  return `<span class="badge">${esc(status || '-')}</span>`;
}
