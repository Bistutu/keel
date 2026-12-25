// Shared minimalist UI widgets (zero dependencies, strict CSP, zero hardcoded prose).

import { keelAPI } from '../api.js';
import {
  esc,
  asArray,
  nextID,
  copyBtn,
  withBusy,
  toast,
  animateHide,
  cancelAnimatedHide,
} from './dom.js';
import { icon } from '../icons.js';

export function keelLogo(size = 24) {
  const s = Number(size) || 24;
  return `<svg width="${s}" height="${s}" viewBox="0 0 32 32" fill="none" aria-hidden="true">
    <rect width="32" height="32" rx="8" fill="var(--accent)" />
    <path d="M8 10L16 23L24 10" stroke="white" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" />
    <path d="M11 10H21" stroke="white" stroke-opacity="0.72" stroke-width="2" stroke-linecap="round" />
  </svg>`;
}

export function cardHead({ title, subtitle = '', actionsHTML = '' }) {
  return `<div class="card-head">
    <div>
      <h2 class="card-title">${esc(title)}</h2>
      ${subtitle ? `<div class="card-sub">${esc(subtitle)}</div>` : ''}
    </div>
    ${actionsHTML ? `<div class="row">${actionsHTML}</div>` : ''}
  </div>`;
}

export function tabsBar(tabs, activeTab, id = 'view-tabs') {
  return `<div class="tabs" role="tablist" id="${esc(id)}">${tabs
    .map(
      (tb) => `<button type="button" class="tab-btn${tb.id === activeTab ? ' active' : ''}" role="tab" aria-selected="${tb.id === activeTab ? 'true' : 'false'}" data-tab="${esc(tb.id)}">${tb.icon ? icon(tb.icon, 14) : ''}<span>${esc(tb.label)}</span>${tb.badge ? `<span class="nav-badge${tb.badgeKind ? ' ' + esc(tb.badgeKind) : ''}">${esc(tb.badge)}</span>` : ''}</button>`
    )
    .join('')}</div>`;
}

export function emptyState({ iconName = 'info', title = '', desc = '', ctaLabel = '', ctaAttr = '', actionHTML = '' }) {
  const action = actionHTML || (ctaLabel ? `<button type="button" class="btn btn-primary btn-sm" ${ctaAttr}>${esc(ctaLabel)}</button>` : '');
  return `<div class="empty">
    <div class="empty-icon">${icon(iconName, 18)}</div>
    ${title ? `<div class="empty-title">${esc(title)}</div>` : ''}
    ${desc ? `<div class="empty-desc">${esc(desc)}</div>` : ''}
    ${action}
  </div>`;
}

export function errorCard({ message, code = '', retryLabel = 'Retry' }) {
  return `<div class="card"><div class="card-body row-between">
    <div class="row">
      <span class="badge danger">${esc(code || 'ERROR')}</span>
      <span class="text-base-sm">${esc(message || 'Request failed')}</span>
    </div>
    <button type="button" class="btn btn-sm" data-retry-view>${icon('refresh', 13)}<span>${esc(retryLabel)}</span></button>
  </div></div>`;
}

export function skeletonView(kind = 'cards') {
  if (kind === 'table') {
    return `<div class="card"><div class="card-body stack-v"><div class="skel skel-sm"></div><div class="skel skel-sm"></div><div class="skel skel-sm"></div><div class="skel skel-sm"></div><div class="skel skel-sm"></div></div></div>`;
  }
  if (kind === 'overview') {
    return `<div class="stack-v"><div class="skel skel-sm"></div><div class="grid-4"><div class="skel skel-md"></div><div class="skel skel-md"></div><div class="skel skel-md"></div><div class="skel skel-md"></div></div><div class="chart-grid-2"><div class="skel skel-lg"></div><div class="skel skel-lg"></div></div></div>`;
  }
  if (kind === 'grid') {
    return `<div class="app-grid"><div class="skel skel-lg"></div><div class="skel skel-lg"></div><div class="skel skel-lg"></div><div class="skel skel-lg"></div><div class="skel skel-lg"></div><div class="skel skel-lg"></div></div>`;
  }
  return `<div class="stack-v"><div class="skel skel-lg"></div><div class="grid-4"><div class="skel skel-md"></div><div class="skel skel-md"></div><div class="skel skel-md"></div><div class="skel skel-md"></div></div></div>`;
}

export function meterBar(percent) {
  const p = Math.max(0, Math.min(100, Number(percent) || 0));
  const cls = p >= 92 ? 'danger' : p >= 80 ? 'warn' : '';
  return `<progress class="meter-bar ${cls}" max="100" value="${p.toFixed(1)}"></progress>`;
}

export function attentionText(item, t) {
  // Locale-neutral Code + Params support (normalizes dots to underscores for i18n keys).
  if (item?.code) {
    const norm = String(item.code).replaceAll('.', '_');
    const tKey = `att_${norm}_title`;
    const dKey = `att_${norm}_detail`;
    const aKey = `att_${norm}_action`;
    const lt = t(tKey, item.params || {});
    const ld = t(dKey, item.params || {});
    const la = t(aKey, item.params || {});
    return {
      title: lt !== tKey ? lt : item.title || item.code,
      detail: ld !== dKey ? ld : item.detail || '',
      actionLabel: la !== aKey ? la : item.action_label || '',
    };
  }
  return { title: item?.title || '', detail: item?.detail || '', actionLabel: item?.action_label || '' };
}

// === Reusable Overflow Action Menu (⋯ popover, keyboard nav, ARIA, zero inline styles) ===
let activeOverflowClose = null;

function dotsIconSVG() {
  return '<svg class="svg-icon" width="15" height="15" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="1.75"/><circle cx="12" cy="12" r="1.75"/><circle cx="19" cy="12" r="1.75"/></svg>';
}

export function createOverflowMenu(items = [], { label = '...', align = 'right', scope = null } = {}) {
  const wrap = document.createElement('div');
  wrap.className = 'overflow-wrap';

  const menuID = nextID('ovm');
  const trigger = document.createElement('button');
  trigger.type = 'button';
  trigger.className = 'btn btn-ghost btn-icon sm overflow-trigger';
  trigger.setAttribute('aria-haspopup', 'menu');
  trigger.setAttribute('aria-expanded', 'false');
  trigger.setAttribute('aria-controls', menuID);
  trigger.setAttribute('aria-label', label);
  trigger.title = label;
  trigger.innerHTML = dotsIconSVG();

  const popover = document.createElement('div');
  popover.id = menuID;
  popover.className = `overflow-popover${align === 'left' ? ' is-left' : ''}`;
  popover.setAttribute('role', 'menu');
  popover.hidden = true;

  let isOpen = false;
  let destroyed = false;

  const getMenuButtons = () => [...popover.querySelectorAll('.overflow-item:not([disabled])')];

  const onDocClick = (e) => {
    if (!wrap.contains(e.target)) closeMenu();
  };
  const onDocKey = (e) => {
    if (!isOpen) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeMenu();
      trigger.focus();
      return;
    }
    if (e.key === 'Tab') {
      closeMenu({ immediate: true });
      return;
    }
    const btns = getMenuButtons();
    if (btns.length === 0) return;
    const idx = btns.indexOf(document.activeElement);
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      btns[(idx + 1 + btns.length) % btns.length].focus();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      btns[(idx - 1 + btns.length) % btns.length].focus();
    } else if (e.key === 'Home') {
      e.preventDefault();
      btns[0].focus();
    } else if (e.key === 'End') {
      e.preventDefault();
      btns[btns.length - 1].focus();
    }
  };

  const detachGlobal = () => {
    if (typeof document !== 'undefined') {
      document.removeEventListener('click', onDocClick, true);
      document.removeEventListener('keydown', onDocKey, true);
    }
  };

  const closeMenu = ({ immediate = false } = {}) => {
    if (!isOpen) return;
    isOpen = false;
    detachGlobal();
    if (activeOverflowClose === closeMenu) activeOverflowClose = null;
    trigger.setAttribute('aria-expanded', 'false');
    if (immediate) {
      cancelAnimatedHide(popover);
      popover.hidden = true;
      popover.classList.remove('is-closing', 'is-up');
    } else {
      animateHide(popover, {
        cls: 'is-closing',
        fallbackMs: 140,
        onDone: () => popover.classList.remove('is-up'),
      });
    }
  };

  const openMenu = (focusFirst = false) => {
    if (destroyed || isOpen) return;
    if (activeOverflowClose && activeOverflowClose !== closeMenu) {
      activeOverflowClose({ immediate: true });
    }
    isOpen = true;
    activeOverflowClose = closeMenu;
    cancelAnimatedHide(popover);
    popover.classList.remove('is-closing', 'is-up');
    popover.hidden = false;
    trigger.setAttribute('aria-expanded', 'true');

    if (typeof window !== 'undefined' && typeof popover.getBoundingClientRect === 'function') {
      const rect = popover.getBoundingClientRect();
      if (rect.bottom > window.innerHeight - 16) {
        popover.classList.add('is-up');
      }
    }

    if (typeof document !== 'undefined') {
      document.addEventListener('click', onDocClick, true);
      document.addEventListener('keydown', onDocKey, true);
    }
    if (focusFirst) {
      getMenuButtons()[0]?.focus();
    }
  };

  for (const item of asArray(items)) {
    if (!item) continue;
    if (item.divider) {
      const sep = document.createElement('div');
      sep.className = 'overflow-divider';
      sep.setAttribute('role', 'separator');
      popover.appendChild(sep);
      continue;
    }
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `overflow-item${item.danger ? ' is-danger' : ''}`;
    btn.setAttribute('role', 'menuitem');
    if (item.disabled) btn.disabled = true;
    if (item.title) btn.title = String(item.title);
    if (item.dataset && typeof item.dataset === 'object') {
      for (const [k, v] of Object.entries(item.dataset)) {
        if (v !== undefined && v !== null) btn.dataset[k] = String(v);
      }
    }
    btn.innerHTML = `${item.icon ? icon(item.icon, 14) : ''}<span>${esc(item.label || '')}</span>`;
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      closeMenu({ immediate: true });
      if (typeof item.onClick === 'function') item.onClick(e, btn);
    });
    popover.appendChild(btn);
  }

  trigger.addEventListener('click', (e) => {
    e.stopPropagation();
    if (isOpen) closeMenu();
    else openMenu(false);
  });
  trigger.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      openMenu(true);
    }
  });

  const destroy = () => {
    if (destroyed) return;
    destroyed = true;
    closeMenu({ immediate: true });
  };
  if (scope && typeof scope.onCleanup === 'function') {
    scope.onCleanup(destroy);
  }

  wrap.append(trigger, popover);
  wrap.close = closeMenu;
  wrap.destroy = destroy;
  return wrap;
}

// === Shared MCP Connect Card (eliminates duplication across plans.js & settings.js) ===
export const MCP_CLIENTS = [
  { id: 'claude-code', label: 'Claude Code' },
  { id: 'claude-desktop', label: 'Claude Desktop' },
  { id: 'cursor', label: 'Cursor' },
  { id: 'codex', label: 'Codex' },
  { id: 'antigravity', label: 'Antigravity' },
];

export function buildMCPConfigSnippet(client, tokenPlaceholder = '$KEEL_MCP_TOKEN', originOverride = '') {
  const origin = originOverride || (typeof location !== 'undefined' && location.origin ? location.origin : 'http://127.0.0.1:8090');
  const tok = tokenPlaceholder || '$KEEL_MCP_TOKEN';
  const httpEntry = {
    url: `${origin}/mcp`,
    headers: { Authorization: `Bearer ${tok}` },
  };
  const stdioEntry = {
    command: 'keel',
    args: ['mcp', '--data', './data', '--scope', 'propose_only'],
  };
  if (client === 'codex') {
    return [
      '[mcp_servers.keel]',
      `url = "${origin}/mcp"`,
      `http_headers = { Authorization = "Bearer ${tok}" }`,
    ].join('\n');
  }
  return JSON.stringify(
    { mcpServers: { keel: client === 'claude-desktop' ? stdioEntry : httpEntry } },
    null,
    2
  );
}

export function mountMCPConnectCard(
  container,
  {
    t,
    createToken = (body) => keelAPI.createToken(body),
    onTokenMinted = null,
    initialClient = 'claude-code',
    initialToken = '',
    clients = MCP_CLIENTS,
    toolsCount = 20,
    resourcesCount = 13,
  } = {}
) {
  if (!container || typeof t !== 'function') return { setClient: () => {}, setToken: () => {} };
  const list = asArray(clients).length ? asArray(clients) : MCP_CLIENTS;
  let activeClient = list.some((c) => c.id === initialClient) ? initialClient : list[0].id;
  let mintedToken = String(initialToken || '');
  const uid = nextID('mcp');

  container.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">${esc(t('plan.mcpTitle'))}</h2>
          <p class="card-sub">${esc(t('plan.mcpSub'))}</p>
        </div>
        <div class="row">
          <span class="badge accent">${esc(t('plan.mcpToolsCount', { n: toolsCount }))}</span>
          <span class="badge">${esc(t('plan.mcpResourcesCount', { n: resourcesCount }))}</span>
        </div>
      </div>
      <div class="card-body stack-v">
        <div class="tabs-underline" role="tablist" id="${uid}-tabs">
          ${list
            .map(
              (c) => `<button type="button" class="tab-btn${activeClient === c.id ? ' active' : ''}" role="tab" aria-selected="${activeClient === c.id ? 'true' : 'false'}" data-mcp-client="${esc(c.id)}">${esc(c.label)}</button>`
            )
            .join('')}
        </div>
        <div class="row-between">
          <span class="text-xs muted" id="${uid}-hint"></span>
          <div class="action-group">
            <button type="button" class="btn btn-sm btn-primary" id="${uid}-mint">${icon('key', 13)}<span>${esc(t('plan.mcpMintToken'))}</span></button>
            <span id="${uid}-copy"></span>
          </div>
        </div>
        <pre class="code-block" id="${uid}-snippet"></pre>
      </div>
    </div>
  `;

  const hintEl = container.querySelector(`#${uid}-hint`);
  const snippetEl = container.querySelector(`#${uid}-snippet`);
  const copySlot = container.querySelector(`#${uid}-copy`);

  const sync = () => {
    container.querySelectorAll('[data-mcp-client]').forEach((b) => {
      const on = b.dataset.mcpClient === activeClient;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    if (hintEl) {
      hintEl.textContent = mintedToken ? t('plan.mcpCreatedHint') : t('plan.mcpNoTokenHint');
    }
    if (snippetEl) {
      snippetEl.textContent = buildMCPConfigSnippet(activeClient, mintedToken || t('plan.mcpTokenPlaceholder'));
    }
  };

  if (copySlot) {
    copySlot.replaceChildren(
      copyBtn(() => buildMCPConfigSnippet(activeClient, mintedToken || '$KEEL_MCP_TOKEN'), t('plan.mcpCopyConfig'))
    );
  }

  container.querySelectorAll('[data-mcp-client]').forEach((b) =>
    b.addEventListener('click', () => {
      activeClient = b.dataset.mcpClient;
      sync();
    })
  );

  container.querySelector(`#${uid}-mint`)?.addEventListener('click', (e) =>
    withBusy(e.currentTarget, async () => {
      try {
        const res = await createToken({
          name: `${activeClient}-mcp`,
          scope: 'propose_only',
          expires_in_days: 90,
        });
        mintedToken = res?.secret || '';
        toast(t('tokenCreatedTitle'), 'ok');
        sync();
        if (typeof onTokenMinted === 'function') onTokenMinted(res, activeClient);
      } catch (err) {
        toast(err.message, 'error');
      }
    })
  );

  sync();
  return {
    setClient(next) {
      if (list.some((c) => c.id === next)) {
        activeClient = next;
        sync();
      }
    },
    setToken(secret) {
      mintedToken = String(secret || '');
      sync();
    },
  };
}

// === Compact Host Readiness (Doctor) Strip ===
export const DOCTOR_LABEL_MAP = {
  proxy: 'doctor.check_proxy',
  certbot: 'doctor.check_certbot',
  docker: 'doctor.check_docker',
  docker_compose: 'doctor.check_docker_compose',
  git: 'doctor.check_git',
  systemctl: 'doctor.check_systemctl',
  firewall: 'doctor.check_firewall',
  'fail2ban-client': 'doctor.check_fail2ban',
  fail2ban: 'doctor.check_fail2ban',
  db_clis: 'doctor.check_db_cli',
  db_cli: 'doctor.check_db_cli',
  allow_shell: 'doctor.check_allow_shell',
  backup_passphrase_set: 'doctor.check_backup_passphrase',
  backup_passphrase: 'doctor.check_backup_passphrase',
  alert_channel_count: 'doctor.check_alert_channels',
  alert_channels: 'doctor.check_alert_channels',
  s3_enabled: 'doctor.check_s3',
  s3: 'doctor.check_s3',
};

export function renderDoctorStrip(doctorData, { t, expanded = false, labelMap = DOCTOR_LABEL_MAP } = {}) {
  const checks = asArray(doctorData?.checks);
  if (checks.length === 0) {
    return `<div class="doctor-strip">
      <div class="row-between w-full">
        <div class="row gap-sm"><span class="dot"></span><span class="fw-500 text-sm">${esc(t('doctor.title'))}</span><span class="text-xs subtle">${esc(t('doctor.empty'))}</span></div>
        <button type="button" class="btn btn-sm" data-doctor-recheck>${icon('refresh', 13)}<span>${esc(t('doctor.runCheck'))}</span></button>
      </div>
    </div>`;
  }
  const ready = Number(doctorData?.ready_count) || checks.filter((c) => c.status === 'ok').length;
  const total = Number(doctorData?.total_count) || checks.length;
  const allOk = ready === total;
  const stateCls = allOk ? 'is-ok' : 'is-warn';
  const summaryText = `${t('doctor.readySummary', { ready, total })} · ${t(allOk ? 'doctor.allReady' : 'doctor.needsAttention')}`;
  const visibleChecks = expanded ? checks : (allOk ? [] : checks.filter((c) => c.status !== 'ok'));
  const toggleLabel = expanded ? t('doctor.collapse') : t('doctor.expand');

  const rowsHTML = visibleChecks.length
    ? `<div class="stack-v mt-sm" data-doctor-list>${visibleChecks
        .map((c, idx) => {
          const labelKey = labelMap[c.name] || '';
          const checkLabel = labelKey ? t(labelKey) : c.name;
          const dotCls = c.status === 'ok' ? 'ok' : c.status === 'error' ? 'danger' : 'warn';
          const badgeText = c.status === 'ok' ? t('doctor.checkOk') : c.status === 'error' ? t('doctor.checkError') : t('doctor.checkWarn');
          return `<div class="attention-item" data-doctor-row="${idx}">
            <div class="attention-left">
              <span class="dot ${dotCls}"></span>
              <div>
                <div class="attention-title">${esc(checkLabel)} <span class="badge ${dotCls}">${esc(badgeText)}</span></div>
                <div class="attention-detail mono text-xs">${esc(c.detail || '')}</div>
              </div>
            </div>
            ${c.install_hint ? `<span data-doctor-hint="${idx}"></span>` : ''}
          </div>`;
        })
        .join('')}</div>`
    : '';

  return `<div class="doctor-strip ${stateCls}">
    <div class="row-between w-full">
      <div class="row gap-sm">
        <span class="dot dot-inline ${allOk ? 'ok' : 'warn'}"></span>
        <span class="fw-500 text-sm">${esc(t('doctor.title'))}</span>
        <span class="text-xs muted">${esc(summaryText)}</span>
      </div>
      <div class="row gap-xs">
        <button type="button" class="btn btn-sm btn-ghost" data-doctor-toggle aria-expanded="${expanded ? 'true' : 'false'}">${esc(toggleLabel)}</button>
        <button type="button" class="btn btn-sm" data-doctor-recheck>${icon('refresh', 13)}<span>${esc(t('doctor.runCheck'))}</span></button>
      </div>
    </div>
    ${rowsHTML}
  </div>`;
}

export function mountDoctorStrip(container, doctorData, { t, expanded = false, onToggle = null, onRecheck = null, labelMap = DOCTOR_LABEL_MAP } = {}) {
  if (!container || typeof t !== 'function') return;
  container.innerHTML = renderDoctorStrip(doctorData, { t, expanded, labelMap });
  const checks = asArray(doctorData?.checks);
  const ready = Number(doctorData?.ready_count) || checks.filter((c) => c.status === 'ok').length;
  const total = Number(doctorData?.total_count) || checks.length;
  const allOk = ready === total;
  const visibleChecks = expanded ? checks : (allOk ? [] : checks.filter((c) => c.status !== 'ok'));
  visibleChecks.forEach((c, idx) => {
    if (!c.install_hint) return;
    const slot = container.querySelector(`[data-doctor-hint="${idx}"]`);
    if (slot) slot.replaceChildren(copyBtn(() => c.install_hint, t('doctor.copyHint')));
  });
  container.querySelector('[data-doctor-toggle]')?.addEventListener('click', () => {
    if (typeof onToggle === 'function') onToggle(!expanded);
  });
  container.querySelector('[data-doctor-recheck]')?.addEventListener('click', (e) => {
    if (typeof onRecheck === 'function') onRecheck(e.currentTarget);
  });
}

export function downloadTextFile(filename, text, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([String(text ?? '')], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function splitEnvText(text) {
  const env = {};
  for (const raw of String(text || '').split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const idx = line.indexOf('=');
    if (idx > 0) {
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      if (k) env[k] = v;
    }
  }
  return env;
}

export function splitHeadersText(text) {
  const headers = {};
  for (const raw of String(text || '').split('\n')) {
    const idx = raw.indexOf(':');
    if (idx > 0) {
      const k = raw.slice(0, idx).trim();
      const v = raw.slice(idx + 1).trim();
      if (k) headers[k] = v;
    }
  }
  return headers;
}
