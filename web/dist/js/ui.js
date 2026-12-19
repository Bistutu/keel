// Pure escaping, formatting, diff parsing, and reusable UI helpers.
// Strictly escapes all dynamic values before HTML interpolation.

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
  return diffText.split('\n').map((line) => {
    let type = 'ctx';
    if (line.startsWith('+++') || line.startsWith('---')) type = 'meta';
    else if (line.startsWith('@@')) type = 'hunk';
    else if (line.startsWith('+')) type = 'add';
    else if (line.startsWith('-')) type = 'del';
    return { type, text: line };
  });
}

export function renderDiff(diffText, emptyLabel = '无变更差异') {
  const lines = parseUnifiedDiff(diffText).filter((l, i, arr) => !(i === arr.length - 1 && l.text === ''));
  if (lines.length === 0) {
    return `<div class="diff-box"><div class="diff-empty">${esc(emptyLabel)}</div></div>`;
  }
  return `<div class="diff-box">${lines
    .map((l) => `<div class="diff-line ${l.type}">${esc(l.text || ' ')}</div>`)
    .join('')}</div>`;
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
  return `<div class="stack-v" style="gap:6px">
    <div style="font-size:12px;font-weight:600;color:var(--text-subtle)">${esc(title)}</div>
    <div class="cmd-drawer">${cmds
      .map(
        (c) => `<div class="cmd-line"><span>$ ${esc(c)}</span><button class="btn btn-sm" data-copy="${esc(c)}">Copy</button></div>`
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
  const root = document.getElementById('modal-root');
  root.innerHTML = `<div class="modal-backdrop" id="active-backdrop">
    <div class="modal ${small ? 'sm' : ''}" role="dialog" aria-modal="true">
      <div class="modal-head">
        <strong>${esc(title)}</strong>
        <button class="btn btn-ghost btn-sm" id="modal-close-x">✕</button>
      </div>
      <div class="modal-body">${bodyHTML}</div>
      ${footerHTML ? `<div class="modal-foot">${footerHTML}</div>` : ''}
    </div>
  </div>`;
  const close = () => { root.innerHTML = ''; };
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
