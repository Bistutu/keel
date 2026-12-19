// Shared minimalist UI widgets (zero dependencies, strict CSP, zero hardcoded prose).

import { esc } from './dom.js';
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

export function emptyState({ iconName = 'info', title = '', desc = '', ctaLabel = '', ctaAttr = '' }) {
  return `<div class="empty">
    <div class="empty-icon">${icon(iconName, 18)}</div>
    ${title ? `<div class="empty-title">${esc(title)}</div>` : ''}
    ${desc ? `<div class="empty-desc">${esc(desc)}</div>` : ''}
    ${ctaLabel ? `<button type="button" class="btn btn-primary btn-sm" ${ctaAttr}>${esc(ctaLabel)}</button>` : ''}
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
    return `<div class="card"><div class="card-body stack-v"><div class="skel skel-sm"></div><div class="skel skel-sm"></div><div class="skel skel-sm"></div><div class="skel skel-sm"></div></div></div>`;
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
