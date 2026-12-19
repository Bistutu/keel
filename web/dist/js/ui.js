// Pure escaping, formatting, diff parsing, and reusable UI helpers.
// Strictly escapes all dynamic values before HTML interpolation.

let uiLabels = { unified: '统一', split: '并排', copy: '复制', empty: '无变更差异', copied: '已复制到剪贴板', copyFail: '复制失败，请手动选中' };

export function setUILabels(next) {
  uiLabels = { ...uiLabels, ...next };
}

export function esc(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function parseUnifiedDiff(diffText) {
  if (!diffText || typeof diffText !== 'string') return [];
  let oldLine = 0;
  let newLine = 0;
  return diffText.split('\n').map((line) => {
    let type = 'ctx';
    let o = '';
    let n = '';
    if (line.startsWith('+++') || line.startsWith('---')) {
      type = 'meta';
    } else if (line.startsWith('@@')) {
      type = 'hunk';
      const m = line.match(/@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
      if (m) {
        oldLine = Number(m[1]);
        newLine = Number(m[2]);
      }
    } else if (line.startsWith('+')) {
      type = 'add';
      n = String(newLine++);
    } else if (line.startsWith('-')) {
      type = 'del';
      o = String(oldLine++);
    } else if (line !== '') {
      o = String(oldLine++);
      n = String(newLine++);
    }
    return { type, text: line, oldLine: o, newLine: n };
  });
}

export function diffStats(diffText) {
  let added = 0;
  let removed = 0;
  for (const l of parseUnifiedDiff(diffText)) {
    if (l.type === 'add') added++;
    else if (l.type === 'del') removed++;
  }
  return { added, removed };
}

export function pairSideBySide(diffText) {
  const rows = [];
  const lines = parseUnifiedDiff(diffText).filter(
    (l, i, arr) => l.type !== 'meta' && !(i === arr.length - 1 && l.text === '')
  );
  let i = 0;
  while (i < lines.length) {
    const cur = lines[i];
    if (cur.type === 'hunk') {
      i++;
      continue;
    }
    if (cur.type === 'del') {
      const dels = [];
      const adds = [];
      while (i < lines.length && lines[i].type === 'del') dels.push(lines[i++]);
      while (i < lines.length && lines[i].type === 'add') adds.push(lines[i++]);
      const n = Math.max(dels.length, adds.length);
      for (let k = 0; k < n; k++) {
        rows.push({ left: dels[k] || null, right: adds[k] || null });
      }
    } else if (cur.type === 'add') {
      rows.push({ left: null, right: cur });
      i++;
    } else {
      rows.push({ left: cur, right: cur });
      i++;
    }
  }
  return rows;
}

export function renderDiff(diffText, emptyLabel) {
  const raw = String(diffText || '');
  const empty = emptyLabel || uiLabels.empty;
  const lines = parseUnifiedDiff(raw).filter((l, i, arr) => !(i === arr.length - 1 && l.text === ''));
  if (lines.length === 0) {
    return `<div class="diff-shell"><div class="diff-empty">${esc(empty)}</div></div>`;
  }
  const stats = diffStats(raw);
  const id = `df_${Math.random().toString(36).slice(2, 9)}`;
  const unifiedHTML = lines
    .map((l) => `<div class="diff-line ${l.type}"><span class="diff-ln">${esc(l.oldLine)}</span><span class="diff-ln">${esc(l.newLine)}</span><span class="diff-txt">${esc(l.text || ' ')}</span></div>`)
    .join('');
  const splitRows = pairSideBySide(raw);
  const splitHTML = splitRows
    .map(({ left, right }) => {
      const lCls = !left ? 'is-empty' : left.type === 'del' ? 'del' : '';
      const rCls = !right ? 'is-empty' : right.type === 'add' ? 'add' : '';
      return `<div class="diff-split-cell ${lCls}"><span class="diff-ln">${esc(left?.oldLine || '')}</span><span class="diff-txt">${esc(left ? left.text : '')}</span></div><div class="diff-split-cell ${rCls}"><span class="diff-ln">${esc(right?.newLine || '')}</span><span class="diff-txt">${esc(right ? right.text : '')}</span></div>`;
    })
    .join('');

  return `<div class="diff-shell" data-diff-id="${id}">
    <div class="diff-toolbar">
      <span class="diff-stats"><span class="diff-stat-add">+${stats.added}</span><span class="diff-stat-del">-${stats.removed}</span></span>
      <div class="row">
        <button type="button" class="btn btn-sm" data-diff-mode="unified" data-target="${id}">${esc(uiLabels.unified)}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-diff-mode="split" data-target="${id}">${esc(uiLabels.split)}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-copy="${esc(raw)}">${esc(uiLabels.copy)}</button>
      </div>
    </div>
    <div class="diff-box" data-diff-view="unified">${unifiedHTML}</div>
    <div class="diff-split" data-diff-view="split" hidden>${splitHTML}</div>
  </div>`;
}

export function renderSparkline(values, { max = 100, color = 'var(--accent)' } = {}) {
  const nums = (values || []).map((v) => Math.max(0, Math.min(max, Number(v) || 0)));
  if (nums.length < 2) {
    return `<div class="spark-wrap"><svg viewBox="0 0 120 32" preserveAspectRatio="none"><line x1="0" y1="28" x2="120" y2="28" stroke="var(--border-strong)" stroke-width="1.5" stroke-dasharray="3 3" /></svg></div>`;
  }
  const w = 120;
  const h = 30;
  const step = w / (nums.length - 1);
  const pts = nums.map((v, i) => [+(i * step).toFixed(1), +(h - (v / max) * (h - 4) - 2).toFixed(1)]);
  const line = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x},${y}`).join(' ');
  const area = `${line} L${w},${h} L0,${h} Z`;
  return `<div class="spark-wrap"><svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true">
    <path d="${area}" fill="${color}" fill-opacity="0.14" />
    <path d="${line}" fill="none" stroke="${color}" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round" />
  </svg></div>`;
}

export function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = n / 1024;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val.toFixed(val >= 10 ? 1 : 2)} ${units[i]}`;
}

export function formatUptime(sec) {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

export function formatTime(iso) {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString('zh-CN', { hour12: false });
}

export function filterCommandItems(items, query) {
  const q = String(query || '').trim().toLowerCase();
  if (!q) return items;
  return items.filter(
    (it) =>
      String(it.label || '').toLowerCase().includes(q) ||
      String(it.keywords || '').toLowerCase().includes(q)
  );
}

export function keelLogo(size = 26) {
  return `<svg width="${size}" height="${size}" viewBox="0 0 32 32" fill="none" aria-hidden="true">
    <rect width="32" height="32" rx="8" fill="var(--accent)" />
    <path d="M8 10L16 23L24 10" stroke="white" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" />
    <path d="M11 10H21" stroke="white" stroke-opacity="0.7" stroke-width="2" stroke-linecap="round" />
  </svg>`;
}

export function renderCommands(cmds, title = '等效原生命令') {
  if (!cmds || cmds.length === 0) return '';
  return `<div class="stack-v gap-sm">
    <div class="text-xs bold subtle">${esc(title)}</div>
    <div class="cmd-drawer">${cmds
      .map(
        (c) => `<div class="cmd-line"><span>$ ${esc(c)}</span><button class="btn btn-sm" data-copy="${esc(c)}">${esc(uiLabels.copy)}</button></div>`
      )
      .join('')}</div>
  </div>`;
}

export function toast(message, kind = 'ok') {
  const root = document.getElementById('toast-root');
  if (!root) return;
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = message;
  root.appendChild(el);
  setTimeout(() => el.remove(), 3600);
}

export function openModal({ title, bodyHTML, footerHTML, small = false, onMount }) {
  const prevFocus = document.activeElement;
  const root = document.getElementById('modal-root');
  root.innerHTML = `<div class="modal-backdrop" id="active-backdrop">
    <div class="modal ${small ? 'sm' : ''}" role="dialog" aria-modal="true">
      <div class="modal-head">
        <strong>${esc(title)}</strong>
        <button class="btn btn-ghost btn-sm" id="modal-close-x" aria-label="Close">✕</button>
      </div>
      <div class="modal-body">${bodyHTML}</div>
      ${footerHTML ? `<div class="modal-foot">${footerHTML}</div>` : ''}
    </div>
  </div>`;
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const close = () => {
    document.removeEventListener('keydown', onKey);
    root.innerHTML = '';
    if (prevFocus && typeof prevFocus.focus === 'function') prevFocus.focus();
  };
  document.addEventListener('keydown', onKey);
  root.querySelector('#modal-close-x')?.addEventListener('click', close);
  root.querySelector('#active-backdrop')?.addEventListener('click', (e) => {
    if (e.target.id === 'active-backdrop') close();
  });
  bindCopyButtons(root);
  if (onMount) onMount(root, close);
  return close;
}

export function bindCopyButtons(scope = document) {
  scope.querySelectorAll('[data-copy]').forEach((btn) => {
    if (btn.dataset.copyBound) return;
    btn.dataset.copyBound = '1';
    btn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(btn.dataset.copy || '');
        toast('已复制到剪贴板', 'ok');
      } catch {
        toast('复制失败，请手动选中', 'error');
      }
    });
  });
  scope.querySelectorAll('[data-diff-mode]').forEach((btn) => {
    if (btn.dataset.diffBound) return;
    btn.dataset.diffBound = '1';
    btn.addEventListener('click', () => {
      const shell = scope.querySelector(`[data-diff-id="${btn.dataset.target}"]`) || document.querySelector(`[data-diff-id="${btn.dataset.target}"]`);
      if (!shell) return;
      const mode = btn.dataset.diffMode;
      shell.querySelectorAll('[data-diff-view]').forEach((v) => { v.hidden = v.dataset.diffView !== mode; });
      shell.querySelectorAll('[data-diff-mode]').forEach((b) => { b.classList.toggle('btn-ghost', b.dataset.diffMode !== mode); });
    });
  });
}

export function badgeForRisk(risk) {
  if (risk === 'high') return `<span class="badge danger">HIGH</span>`;
  if (risk === 'low') return `<span class="badge ok">LOW</span>`;
  return `<span class="badge warn">MEDIUM</span>`;
}

export function badgeForStatus(status) {
  const s = String(status || '').toLowerCase();
  if (['applied', 'running', 'ok', 'healthy', 'enabled'].includes(s)) return `<span class="badge ok">${esc(status)}</span>`;
  if (['pending', 'declared', 'warning', 'warn'].includes(s)) return `<span class="badge warn">${esc(status)}</span>`;
  if (['failed', 'error', 'denied', 'unhealthy', 'critical'].includes(s)) return `<span class="badge danger">${esc(status)}</span>`;
  return `<span class="badge">${esc(status || '-')}</span>`;
}
