// Keel v1.0.1 Diff Viewer v2: unified + split side-by-side, context folding, large-diff cap.
// Uses clipboard registry refs instead of embedding giant raw payloads into data-* attributes.

import { esc, nextID, registerCopyPayload, bindCopyHandlers } from './dom.js';

let diffLabels = {
  unified: '统一',
  split: '并排',
  wrap: '换行',
  copy: '复制',
  empty: '无变更差异',
  fold: '展开 {n} 行未变更上下文',
  truncated: '已截断显示前 {shown} 行，展开剩余 {rest} 行',
  commands: '等效原生命令',
  dryRun: 'Dry-run',
};

export function setDiffLabels(next) {
  diffLabels = { ...diffLabels, ...next };
}

function fmt(tpl, vars) {
  return String(tpl || '').replace(/\{(\w+)\}/g, (_, k) => (vars[k] !== undefined ? String(vars[k]) : `{${k}}`));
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

export function diffStats(diffInput) {
  let added = 0;
  let removed = 0;
  const lines = Array.isArray(diffInput) ? diffInput : parseUnifiedDiff(diffInput);
  for (const l of lines) {
    if (l.type === 'add') added++;
    else if (l.type === 'del') removed++;
  }
  return { added, removed };
}

export function pairSideBySide(diffInput, { maxRows = Infinity } = {}) {
  const rows = [];
  const rawLines = Array.isArray(diffInput) ? diffInput : parseUnifiedDiff(diffInput);
  const lines = rawLines.filter(
    (l, i, arr) => l.type !== 'meta' && !(i === arr.length - 1 && l.text === '')
  );
  let i = 0;
  while (i < lines.length && rows.length < maxRows) {
    const cur = lines[i];
    if (cur.type === 'hunk') {
      rows.push({ kind: 'hunk', text: cur.text });
      i++;
      continue;
    }
    if (cur.type === 'del') {
      const dels = [];
      const adds = [];
      while (i < lines.length && lines[i].type === 'del') dels.push(lines[i++]);
      while (i < lines.length && lines[i].type === 'add') adds.push(lines[i++]);
      const n = Math.max(dels.length, adds.length);
      for (let k = 0; k < n && rows.length < maxRows; k++) {
        rows.push({ kind: 'pair', left: dels[k] || null, right: adds[k] || null });
      }
    } else if (cur.type === 'add') {
      rows.push({ kind: 'pair', left: null, right: cur });
      i++;
    } else {
      rows.push({ kind: 'pair', left: cur, right: cur });
      i++;
    }
  }
  return rows;
}

/**
 * Collapses long runs of unchanged context lines into foldable blocks.
 */
export function foldContext(lines, { minRun = 10, keep = 3 } = {}) {
  const out = [];
  let i = 0;
  while (i < lines.length) {
    if (lines[i].type !== 'ctx') {
      out.push(lines[i]);
      i++;
      continue;
    }
    let j = i;
    while (j < lines.length && lines[j].type === 'ctx') j++;
    const runLen = j - i;
    if (runLen >= minRun && runLen > keep * 2) {
      for (let k = i; k < i + keep; k++) out.push(lines[k]);
      out.push({ type: 'fold', lines: lines.slice(i + keep, j - keep), count: runLen - keep * 2 });
      for (let k = j - keep; k < j; k++) out.push(lines[k]);
    } else {
      for (let k = i; k < j; k++) out.push(lines[k]);
    }
    i = j;
  }
  return out;
}

function renderUnifiedLine(l) {
  return `<div class="diff-line ${l.type}"><span class="diff-ln">${esc(l.oldLine)}</span><span class="diff-ln">${esc(l.newLine)}</span><span class="diff-txt">${esc(l.text || ' ')}</span></div>`;
}

function escapeAttrVal(v) {
  return String(v ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function renderSplitPairRow(row) {
  if (row.kind === 'hunk') {
    return `<div class="diff-split-cell hunk-span">${esc(row.text)}</div>`;
  }
  const { left, right } = row;
  const lCls = !left ? 'is-empty' : left.type === 'del' ? 'del' : '';
  const rCls = !right ? 'is-empty' : right.type === 'add' ? 'add' : '';
  return `<div class="diff-split-cell diff-split-left${lCls ? ' ' + lCls : ''}"><span class="diff-ln">${esc(left?.oldLine || '')}</span><span class="diff-txt">${esc(left ? left.text : '')}</span></div><div class="diff-split-cell diff-split-right${rCls ? ' ' + rCls : ''}"><span class="diff-ln">${esc(right?.newLine || '')}</span><span class="diff-txt">${esc(right ? right.text : '')}</span></div>`;
}

function foldSplitRows(rows, { minRun = 10, keep = 3 } = {}) {
  const out = [];
  let i = 0;
  const isUnchangedPair = (r) => r && r.kind === 'pair' && r.left?.type === 'ctx' && r.right?.type === 'ctx';
  while (i < rows.length) {
    if (!isUnchangedPair(rows[i])) {
      out.push(rows[i]);
      i++;
      continue;
    }
    let j = i;
    while (j < rows.length && isUnchangedPair(rows[j])) j++;
    const runLen = j - i;
    if (runLen >= minRun && runLen > keep * 2) {
      for (let k = i; k < i + keep; k++) out.push(rows[k]);
      out.push({ kind: 'fold', rows: rows.slice(i + keep, j - keep), count: runLen - keep * 2 });
      for (let k = j - keep; k < j; k++) out.push(rows[k]);
    } else {
      for (let k = i; k < j; k++) out.push(rows[k]);
    }
    i = j;
  }
  return out;
}

function renderSplitHTML(parsed, maxLines, foldMinRun = 10) {
  const allRows = pairSideBySide(parsed);
  const visibleRows = allRows.length > maxLines ? allRows.slice(0, maxLines) : allRows;
  const overflowRows = allRows.length > maxLines ? allRows.slice(maxLines) : [];
  const folded = foldSplitRows(visibleRows, { minRun: foldMinRun, keep: 3 });

  const parts = folded.map((row) => {
    if (row.kind === 'fold') {
      const fKey = stashDeferred(() => row.rows.map(renderSplitPairRow).join(''));
      return `<button type="button" class="diff-fold-btn hunk-span" data-expand-block="${fKey}">··· ${esc(fmt(diffLabels.fold, { n: row.count }))} ···</button>`;
    }
    return renderSplitPairRow(row);
  });

  if (overflowRows.length > 0) {
    const restKey = stashDeferred(() => overflowRows.map(renderSplitPairRow).join(''));
    parts.push(
      `<button type="button" class="diff-fold-btn hunk-span" data-expand-block="${restKey}">${esc(fmt(diffLabels.truncated, { shown: maxLines, rest: overflowRows.length }))}</button>`
    );
  }
  return parts.join('');
}

// Store folded / overflow / split-view builders lazily so huge diffs stay tiny in memory until opened.
const deferredBlocks = new Map();
const MAX_DEFERRED = 128;

function stashDeferred(entry) {
  const key = nextID('dfb');
  deferredBlocks.set(key, entry);
  if (deferredBlocks.size > MAX_DEFERRED) {
    deferredBlocks.delete(deferredBlocks.keys().next().value);
  }
  return key;
}

function resolveDeferred(key) {
  const entry = deferredBlocks.get(key);
  if (!entry) return '';
  deferredBlocks.delete(key);
  return typeof entry === 'function' ? entry() : entry;
}

export function renderDiff(diffText, { emptyLabel = '', path = '', maxLines = 600, foldMinRun = 10 } = {}) {
  const raw = String(diffText || '');
  const empty = emptyLabel || diffLabels.empty;
  const parsed = parseUnifiedDiff(raw).filter((l, i, arr) => !(i === arr.length - 1 && l.text === ''));
  if (parsed.length === 0) {
    return `<div class="diff-shell"><div class="diff-empty">${esc(empty)}</div></div>`;
  }

  const stats = diffStats(parsed);
  const id = nextID('df');
  const copyRef = registerCopyPayload(raw);

  const visibleSlice = parsed.length > maxLines ? parsed.slice(0, maxLines) : parsed;
  const overflowSlice = parsed.length > maxLines ? parsed.slice(maxLines) : [];

  const folded = foldContext(visibleSlice, { minRun: foldMinRun, keep: 3 });
  const unifiedParts = folded.map((item) => {
    if (item.type === 'fold') {
      const fKey = stashDeferred(() => item.lines.map(renderUnifiedLine).join(''));
      return `<button type="button" class="diff-fold-btn" data-expand-block="${fKey}">··· ${esc(fmt(diffLabels.fold, { n: item.count }))} ···</button>`;
    }
    return renderUnifiedLine(item);
  });

  if (overflowSlice.length > 0) {
    const restKey = stashDeferred(() => overflowSlice.map(renderUnifiedLine).join(''));
    unifiedParts.push(
      `<button type="button" class="diff-fold-btn" data-expand-block="${restKey}">${esc(fmt(diffLabels.truncated, { shown: maxLines, rest: overflowSlice.length }))}</button>`
    );
  }

  const splitKey = stashDeferred(() => renderSplitHTML(parsed, maxLines, foldMinRun));

  return `<div class="diff-shell" data-diff-id="${id}">
    <div class="diff-toolbar">
      <div class="row gap-sm">
        ${path ? `<span class="diff-path">${esc(path)}</span>` : ''}
        <span class="diff-stats"><span class="diff-stat-add">+${stats.added}</span><span class="diff-stat-del">-${stats.removed}</span></span>
      </div>
      <div class="row gap-xs">
        <button type="button" class="btn btn-sm" data-diff-mode="unified" data-target="${id}" aria-pressed="true">${esc(diffLabels.unified)}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-diff-mode="split" data-target="${id}" aria-pressed="false">${esc(diffLabels.split)}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-diff-wrap="${id}" aria-pressed="false">${esc(diffLabels.wrap)}</button>
        <button type="button" class="btn btn-sm btn-ghost" data-copy-ref="${copyRef}">${esc(diffLabels.copy)}</button>
      </div>
    </div>
    <div class="diff-box" data-diff-view="unified">${unifiedParts.join('')}</div>
    <div class="diff-split" data-diff-view="split" data-split-block="${splitKey}" hidden></div>
  </div>`;
}

function bindExpandButtons(scope) {
  if (!scope || typeof scope.querySelectorAll !== 'function') return;
  scope.querySelectorAll('[data-expand-block]').forEach((btn) => {
    if (btn.dataset.expandBound === '1') return;
    btn.dataset.expandBound = '1';
    btn.addEventListener('click', () => {
      const html = resolveDeferred(btn.dataset.expandBlock);
      if (!html) return;
      const tpl = document.createElement('template');
      tpl.innerHTML = html;
      btn.replaceWith(tpl.content);
    });
  });
}

export function bindDiffControls(scope = document) {
  if (!scope || typeof scope.querySelectorAll !== 'function') return;
  bindCopyHandlers(scope);

  scope.querySelectorAll('[data-diff-mode]').forEach((btn) => {
    if (btn.dataset.diffBound === '1') return;
    btn.dataset.diffBound = '1';
    btn.addEventListener('click', () => {
      const tid = escapeAttrVal(btn.dataset.target);
      const shell = scope.querySelector(`[data-diff-id="${tid}"]`) || document.querySelector(`[data-diff-id="${tid}"]`);
      if (!shell) return;
      const mode = btn.dataset.diffMode;
      shell.querySelectorAll('[data-diff-view]').forEach((v) => {
        if (mode === 'split' && v.dataset.diffView === 'split' && v.dataset.splitBlock) {
          v.innerHTML = resolveDeferred(v.dataset.splitBlock);
          delete v.dataset.splitBlock;
          bindExpandButtons(v);
        }
        v.hidden = v.dataset.diffView !== mode;
      });
      shell.querySelectorAll('[data-diff-mode]').forEach((b) => {
        const on = b.dataset.diffMode === mode;
        b.classList.toggle('btn-ghost', !on);
        b.setAttribute('aria-pressed', on ? 'true' : 'false');
      });
    });
  });

  scope.querySelectorAll('[data-diff-wrap]').forEach((btn) => {
    if (btn.dataset.wrapBound === '1') return;
    btn.dataset.wrapBound = '1';
    btn.addEventListener('click', () => {
      const tid = escapeAttrVal(btn.dataset.diffWrap);
      const shell = scope.querySelector(`[data-diff-id="${tid}"]`) || document.querySelector(`[data-diff-id="${tid}"]`);
      if (!shell) return;
      const wrapped = shell.classList.toggle('is-wrap');
      shell.querySelector('[data-diff-view="split"]')?.classList.toggle('is-wrap', wrapped);
      btn.classList.toggle('btn-ghost', !wrapped);
      btn.setAttribute('aria-pressed', wrapped ? 'true' : 'false');
    });
  });

  bindExpandButtons(scope);
}

export function renderCommands(cmds, title = '', { dryRun = false } = {}) {
  if (!Array.isArray(cmds) || cmds.length === 0) return '';
  const heading = title || diffLabels.commands;
  return `<div class="stack-v gap-sm">
    <div class="row-between">
      <span class="text-xs bold subtle">${esc(heading)}</span>
      ${dryRun ? `<span class="badge warn">${esc(diffLabels.dryRun)}</span>` : ''}
    </div>
    <div class="cmd-drawer">${cmds
      .map((c) => {
        const ref = registerCopyPayload(c);
        return `<div class="cmd-line"><code>$ ${esc(c)}</code><button type="button" class="btn btn-sm" data-copy-ref="${ref}">${esc(diffLabels.copy)}</button></div>`;
      })
      .join('')}</div>
  </div>`;
}
