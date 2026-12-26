// View 9: Jailed File Manager — Persistent shell + adaptive .files-split workspace,
// multi-select batch ops, Trash, Compress/Extract, Remote Fetch, in-place XHR upload queue
// with CSRF protection, fileStat/chmod modal, sortable table, Ctrl+S save, Escape ergonomics, unsaved guard.

import { keelAPI, apiDownload } from '../api.js';
import {
  esc,
  asArray,
  openModal,
  formModal,
  confirmDialog,
  toast,
  withBusy,
  copyText,
  formatBytes,
  formatTime,
  useUnsavedGuard,
  bindTableSort,
} from '../core/dom.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { emptyState, createOverflowMenu } from '../core/widgets.js';

export function isArchiveFilename(name) {
  const s = String(name || '').toLowerCase();
  return s.endsWith('.tar.gz') || s.endsWith('.tgz') || s.endsWith('.zip');
}

function parentPathOf(dir) {
  const parts = String(dir || '').split('/').filter(Boolean);
  parts.pop();
  return parts.join('/');
}

function isEditableTarget(node) {
  if (!node) return false;
  const tag = String(node.tagName || '').toUpperCase();
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || Boolean(node.isContentEditable);
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const rootsResp = await keelAPI.fileRoots(ctx.scope.signal).catch(() => null);
  if (ctx.scope.signal.aborted) return;
  const roots = asArray(rootsResp).length ? asArray(rootsResp) : [{ id: 'data', label: 'data' }];
  let curRoot = ctx.route.params?.root || (typeof roots[0] === 'string' ? roots[0] : roots[0].id || roots[0].name || '');
  let curDir = ctx.route.params?.path || '';
  let activeFile = null; // { path, sha256, content, dirty }
  let selected = new Set();
  let lastEntries = [];
  let sortCtrl = null;
  let editorOverflow = null;
  let uploadQueue = []; // { name, pct, status: 'pending'|'uploading'|'done'|'error', err, badgeEl, progEl }
  let dirGen = 0;
  let fileGen = 0;

  const PAGE_SIZE = 200;
  let curPage = 0;
  let sortedEntries = [];
  let inSearchMode = false;

  const unsavedGuard = useUnsavedGuard(() => Boolean(activeFile?.dirty));

  const destroyEditorOverflow = () => {
    if (editorOverflow?.destroy) {
      editorOverflow.destroy();
      editorOverflow = null;
    }
  };

  // Persistent shell: toolbar, breadcrumbs, search bar, upload trigger/queue, and editor pane stay mounted
  // across directory reloads and file operations so search input, scroll, and open edits are preserved.
  el.innerHTML = `<div class="stack-v">
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('filesTitle'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_files'))}</p>
      </div>
      <div class="page-actions">
        <select class="select toolbar-select mono" id="fm-root" aria-label="${esc(t('files.rootsLabel'))}">
          ${roots
            .map((r) => {
              const v = typeof r === 'string' ? r : r.id || r.name || '';
              const lbl = typeof r === 'string' ? r : r.label || v;
              return `<option value="${esc(v)}"${v === curRoot ? ' selected' : ''}>${esc(lbl)}</option>`;
            })
            .join('')}
        </select>
        <label class="btn btn-sm" for="fm-upload" id="fm-upload-trigger">
          ${icon('upload', 13)}<span>${esc(t('files.uploadBtn'))}</span>
          <input type="file" id="fm-upload" multiple hidden />
        </label>
        <button type="button" class="btn btn-sm" id="fm-fetch">${icon('download', 13)}<span>${esc(t('filesRemoteFetch'))}</span></button>
        <button type="button" class="btn btn-sm" id="fm-trash">${icon('trash', 13)}<span>${esc(t('files.trashTitle'))}</span></button>
        <button type="button" class="btn btn-sm" id="fm-new-file">${icon('filePlus', 13)}<span>${esc(t('filesNewFile'))}</span></button>
        <button type="button" class="btn btn-sm btn-primary" id="fm-new-dir">${icon('folderPlus', 13)}<span>${esc(t('filesNewFolder'))}</span></button>
      </div>
    </header>

    <div class="row-between">
      <nav class="breadcrumbs" id="fm-crumbs" aria-label="${esc(t('files.rootsLabel'))}"></nav>
      <div class="toolbar-inline">
        <input class="input toolbar-search" id="fm-search" placeholder="${esc(t('files.searchPlaceholder'))}" aria-label="${esc(t('files.searchPlaceholder'))}" />
        <button type="button" class="btn btn-sm" id="fm-search-go" aria-label="${esc(t('search'))}">${icon('search', 13)}</button>
      </div>
    </div>

    <div class="batch-bar" id="fm-batch-bar" hidden>
      <strong id="fm-sel-count"></strong>
      <span class="spacer"></span>
      <button type="button" class="btn btn-sm" id="fm-b-copy">${esc(t('filesBatchCopy'))}</button>
      <button type="button" class="btn btn-sm" id="fm-b-move">${esc(t('filesBatchMove'))}</button>
      <button type="button" class="btn btn-sm" id="fm-b-zip">${esc(t('filesBatchCompress'))}</button>
      <button type="button" class="btn btn-sm btn-danger" id="fm-b-trash">${esc(t('filesBatchTrash'))}</button>
      <button type="button" class="btn btn-sm btn-ghost" id="fm-b-clear">${esc(t('cancel'))}</button>
    </div>

    <div class="card" id="fm-upload-queue" hidden></div>

    <div class="files-split" id="fm-split">
      <div class="card" id="fm-list">
        <div class="card-head">
          <label class="checkbox text-xs"><input type="checkbox" class="file-check" id="fm-sel-all" /> <span>${esc(t('filesSelectAll'))}</span></label>
          <span class="text-xs subtle num" id="fm-count">0</span>
        </div>
        <div id="fm-list-error" hidden></div>
        <div id="fm-list-pane">
          <div class="table-wrap is-cards">
            <table class="responsive-table" id="fm-table">
              <thead><tr>
                <th class="sortable" data-sort="name" title="${esc(t('files.sortName'))}">${esc(t('files.colName'))}</th>
                <th class="sortable" data-sort="size_bytes" data-sort-type="number" title="${esc(t('files.sortSize'))}">${esc(t('files.colSize'))}</th>
                <th class="sortable" data-sort="mod_time" data-sort-type="date" title="${esc(t('files.sortModified'))}">${esc(t('files.colModified'))}</th>
                <th>${esc(t('colActions'))}</th>
              </tr></thead>
              <tbody id="fm-tbody"></tbody>
            </table>
          </div>
          <div class="card-foot" id="fm-pager" hidden></div>
        </div>
        <div class="card-body">
          <div class="dropzone" id="fm-drop">
            <label class="summary-btn" for="fm-upload">${icon('upload', 13)} <span>${esc(t('filesDropHint'))}</span></label>
          </div>
        </div>
      </div>
      <div class="card" id="fm-editor" hidden></div>
    </div>
  </div>`;

  const crumbsEl = el.querySelector('#fm-crumbs');
  const searchEl = el.querySelector('#fm-search');
  const batchBarEl = el.querySelector('#fm-batch-bar');
  const selCountEl = el.querySelector('#fm-sel-count');
  const uploadQueueEl = el.querySelector('#fm-upload-queue');
  const splitEl = el.querySelector('#fm-split');
  const listCardEl = el.querySelector('#fm-list');
  const listErrorEl = el.querySelector('#fm-list-error');
  const listPaneEl = el.querySelector('#fm-list-pane');
  const selAllEl = el.querySelector('#fm-sel-all');
  const countEl = el.querySelector('#fm-count');
  const tableEl = el.querySelector('#fm-table');
  const tbodyEl = el.querySelector('#fm-tbody');
  const pagerEl = el.querySelector('#fm-pager');
  const dropEl = el.querySelector('#fm-drop');
  const editorEl = el.querySelector('#fm-editor');

  const confirmDiscard = async () => {
    if (!activeFile?.dirty) return true;
    return confirmDialog({
      title: t('common.unsavedChanges'),
      message: t('filesUnsavedWarn'),
      confirmLabel: t('common.discardBtn'),
      danger: true,
    });
  };

  const syncActiveRowHighlight = () => {
    if (!tbodyEl) return;
    tbodyEl.querySelectorAll('tr').forEach((tr) => {
      const btn = tr.querySelector('.file-item[data-dir="0"]');
      const rowBox = tr.querySelector('.file-row');
      const on = Boolean(btn && activeFile?.path && btn.dataset.fp === activeFile.path);
      tr.classList.toggle('active', on);
      if (rowBox) rowBox.classList.toggle('active', on);
      if (btn) btn.classList.toggle('active', on);
    });
  };

  const closeEditor = () => {
    destroyEditorOverflow();
    activeFile = null;
    if (splitEl) splitEl.classList.remove('is-open');
    if (editorEl) {
      editorEl.hidden = true;
      editorEl.replaceChildren();
    }
    syncActiveRowHighlight();
  };

  const paintBatchBar = () => {
    if (!batchBarEl) return;
    if (selected.size === 0) {
      batchBarEl.hidden = true;
      return;
    }
    batchBarEl.hidden = false;
    if (selCountEl) selCountEl.textContent = t('filesSelected', { n: selected.size });
  };

  const clearSelection = () => {
    if (selected.size === 0) return;
    selected.clear();
    tbodyEl?.querySelectorAll('[data-sel]').forEach((cb) => { cb.checked = false; });
    if (selAllEl) selAllEl.checked = false;
    paintBatchBar();
  };

  const paintBreadcrumbs = () => {
    if (!crumbsEl) return;
    const parts = curDir.split('/').filter(Boolean);
    crumbsEl.innerHTML = [`<button type="button" class="crumb-btn${!curDir ? ' current' : ''}" data-crumb="">/</button>`]
      .concat(
        parts.map((seg, i) => {
          const p = parts.slice(0, i + 1).join('/');
          return `${i > 0 ? '<span>/</span>' : ''}<button type="button" class="crumb-btn${i === parts.length - 1 ? ' current' : ''}" data-crumb="${esc(p)}" title="${esc(p)}">${esc(seg)}</button>`;
        })
      )
      .join('');
  };

  const uploadStatusText = (item) =>
    item.status === 'done'
      ? t('status.ok')
      : item.status === 'error'
        ? t('files.uploadFailed', { msg: item.err || '' })
        : t('files.uploadProgress', { pct: item.pct });

  const uploadStatusBadgeClass = (item) =>
    `badge num ${item.status === 'done' ? 'ok' : item.status === 'error' ? 'danger' : 'info'}`;

  const renderUploadQueueShell = () => {
    if (!uploadQueueEl) return;
    if (uploadQueue.length === 0) {
      uploadQueueEl.hidden = true;
      uploadQueueEl.replaceChildren();
      return;
    }
    uploadQueueEl.hidden = false;
    uploadQueueEl.innerHTML = `<div class="card-body stack-v gap-xs">
      <div class="row-between">
        <strong class="text-xs num">${esc(t('files.uploadQueue', { n: uploadQueue.length }))}</strong>
        <button type="button" class="btn btn-sm btn-ghost" id="fm-uq-clear">${esc(t('common.clear'))}</button>
      </div>
      ${uploadQueue
        .map(
          (item, idx) => `<div class="stack-v gap-xs" data-uq-idx="${idx}">
            <div class="row-between text-xs">
              <span class="mono truncate" title="${esc(item.name)}">${esc(item.name)}</span>
              <span class="${uploadStatusBadgeClass(item)}" data-uq-badge="${idx}">${esc(uploadStatusText(item))}</span>
            </div>
            <progress class="meter-bar${item.status === 'error' ? ' danger' : ''}" data-uq-prog="${idx}" max="100" value="${Number(item.pct) || 0}"></progress>
          </div>`
        )
        .join('')}
    </div>`;

    uploadQueue.forEach((item, idx) => {
      item.badgeEl = uploadQueueEl.querySelector(`[data-uq-badge="${idx}"]`);
      item.progEl = uploadQueueEl.querySelector(`[data-uq-prog="${idx}"]`);
    });

    uploadQueueEl.querySelector('#fm-uq-clear')?.addEventListener('click', () => {
      uploadQueue = [];
      renderUploadQueueShell();
    });
  };

  // Patch upload progress & status in place so XHR ticks never rebuild DOM.
  const patchUploadQueueItem = (idx) => {
    const item = uploadQueue[idx];
    if (!item) return;
    if (item.badgeEl) {
      item.badgeEl.className = uploadStatusBadgeClass(item);
      item.badgeEl.textContent = uploadStatusText(item);
    }
    if (item.progEl) {
      item.progEl.value = Number(item.pct) || 0;
      item.progEl.classList.toggle('danger', item.status === 'error');
    }
  };

  const openDestModal = (title, actionLabel, defaultVal, onSubmit) => {
    formModal({
      title,
      size: 'sm',
      submitLabel: actionLabel,
      initialFocus: '#fm-dest-in',
      bodyHTML: `<div class="field"><label for="fm-dest-in">${esc(t('filesDestLabel'))}</label><input class="input mono" id="fm-dest-in" name="dest" value="${esc(defaultVal)}" /></div>`,
      onSubmit: async ({ form, setFieldError }) => {
        const inp = form.querySelector('#fm-dest-in');
        const dest = inp.value.trim();
        if (!dest) {
          setFieldError(inp, t('common.required'));
          inp.focus();
          return false;
        }
        await onSubmit(dest);
      },
    });
  };

  const openStatChmodModal = async (filePath) => {
    let info = null;
    try {
      info = await keelAPI.fileStat(curRoot, filePath);
    } catch (err) {
      toast(err.message, 'error');
      return;
    }
    if (ctx.scope.signal.aborted) return;
    const modeVal = String(info?.mode || '0644');
    const statTableHTML = `<div class="table-wrap"><table>
      <tbody>
        <tr><th class="text-xs">${esc(t('files.statMode'))}</th><td class="mono text-xs">${esc(modeVal)}</td></tr>
        <tr><th class="text-xs">${esc(t('files.statSize'))}</th><td class="num text-xs">${formatBytes(info?.size_bytes || 0)}</td></tr>
        <tr><th class="text-xs">${esc(t('files.statMtime'))}</th><td class="num text-xs">${info?.mod_time ? formatTime(info.mod_time, ctx.lang()) : '-'}</td></tr>
        ${info?.owner ? `<tr><th class="text-xs">${esc(t('files.statOwner'))}</th><td class="mono text-xs">${esc(info.owner)}</td></tr>` : ''}
        ${info?.group ? `<tr><th class="text-xs">${esc(t('files.statGroup'))}</th><td class="mono text-xs">${esc(info.group)}</td></tr>` : ''}
      </tbody>
    </table></div>`;

    if (info?.protected) {
      openModal({
        title: t('files.chmodTitle', { name: info?.name || filePath }),
        size: 'sm',
        bodyHTML: `<div class="stack-v">${statTableHTML}</div>`,
      });
      return;
    }

    formModal({
      title: t('files.chmodTitle', { name: info?.name || filePath }),
      size: 'sm',
      submitLabel: t('save'),
      initialFocus: '#fm-chmod-in',
      bodyHTML: `<div class="stack-v">
        ${statTableHTML}
        <div class="field">
          <label for="fm-chmod-in">${esc(t('files.chmodMode'))}</label>
          <input class="input mono" id="fm-chmod-in" name="mode" value="${esc(modeVal)}" maxlength="4" placeholder="0644" />
        </div>
      </div>`,
      onSubmit: async ({ form, setFieldError }) => {
        const inp = form.querySelector('#fm-chmod-in');
        const mode = inp.value.trim();
        if (!mode) {
          setFieldError(inp, t('common.required'));
          inp.focus();
          return false;
        }
        await keelAPI.fileChmod({ root: curRoot, path: filePath, mode });
        toast(t('files.chmodSaved'), 'ok');
        await loadDir();
      },
    });
  };

  const openExtractModal = (filePath) => {
    const defaultDest = curDir || '';
    formModal({
      title: `${t('filesExtract')}: ${filePath}`,
      size: 'sm',
      submitLabel: t('filesExtract'),
      initialFocus: '#fm-ext-dest',
      bodyHTML: `<div class="field"><label for="fm-ext-dest">${esc(t('filesExtractDest'))}</label><input class="input mono" id="fm-ext-dest" name="dest" value="${esc(defaultDest)}" placeholder="." /></div>`,
      onSubmit: async ({ form }) => {
        const dest = form.querySelector('#fm-ext-dest').value.trim();
        await keelAPI.fileExtract({ root: curRoot, path: filePath, dest });
        toast(filePath, 'ok');
        await loadDir();
      },
    });
  };

  const openTrashModal = async () => {
    let items = [];
    try {
      const resp = await keelAPI.fileTrash(curRoot, ctx.scope.signal);
      items = Array.isArray(resp) ? resp : asArray(resp?.items);
    } catch (err) { toast(err.message, 'error'); return; }
    if (ctx.scope.signal.aborted) return;

    openModal({
      title: `${t('files.trashTitle')} (${items.length})`,
      size: 'lg',
      bodyHTML:
        items.length === 0
          ? emptyState({ iconName: 'trash', title: t('filesTrashEmpty') })
          : `<div class="table-wrap is-cards"><table class="responsive-table">
              <thead><tr><th>${esc(t('files.colName'))}</th><th>${esc(t('filesDestLabel'))}</th><th>${esc(t('files.colSize'))}</th><th>${esc(t('common.time'))}</th><th>${esc(t('colActions'))}</th></tr></thead>
              <tbody>${items
                .map((it) => {
                  const name = it.name || it.id;
                  const origPath = it.original_path || it.path || '-';
                  return `<tr>
                    <td class="col-primary mono text-xs truncate" title="${esc(name)}">${esc(name)}</td>
                    <td class="mono text-xs subtle truncate max-w-220" title="${esc(origPath)}" data-label="${esc(t('filesDestLabel'))}">${esc(origPath)}</td>
                    <td class="num text-xs nowrap" data-label="${esc(t('files.colSize'))}">${formatBytes(it.size_bytes || 0)}</td>
                    <td class="num text-xs nowrap" data-label="${esc(t('common.time'))}">${it.deleted_at ? formatTime(it.deleted_at, ctx.lang()) : '-'}</td>
                    <td class="col-actions"><button type="button" class="btn btn-sm btn-primary" data-tr-res="${esc(it.id)}">${esc(t('filesTrashRestore'))}</button></td>
                  </tr>`;
                })
                .join('')}</tbody>
            </table></div>`,
      footerHTML: items.length
        ? `<button type="button" class="btn btn-danger" id="tr-empty">${esc(t('filesTrashClear'))}</button>`
        : '',
      onMount: (root, close) => {
        root.querySelectorAll('[data-tr-res]').forEach((b) =>
          b.addEventListener('click', () =>
            withBusy(b, async () => {
              try {
                await keelAPI.fileTrashRestore(curRoot, b.dataset.trRes);
                toast(t('filesTrashRestore'), 'ok');
                close();
                await loadDir();
              } catch (err) { toast(err.message, 'error'); }
            })
          )
        );
        root.querySelector('#tr-empty')?.addEventListener('click', async (e) => {
          const btn = e.currentTarget;
          const ok = await confirmDialog({ title: t('filesTrashClear'), message: t('filesTrashClearConfirm'), danger: true });
          if (!ok) return;
          withBusy(btn, async () => {
            try {
              await keelAPI.fileTrashEmpty(curRoot);
              toast(t('filesTrashEmpty'), 'ok');
              close();
              await loadDir();
            } catch (err) { toast(err.message, 'error'); }
          });
        });
      },
    });
  };

  const openFetchModal = () => {
    formModal({
      title: t('filesRemoteFetch'),
      size: 'sm',
      submitLabel: t('download'),
      initialFocus: '#fm-url',
      bodyHTML: `
        <div class="field"><label for="fm-url">${esc(t('filesRemoteURL'))}</label><input class="input mono" id="fm-url" name="url" placeholder="https://example.com/archive.tar.gz" /></div>
        <div class="field"><label for="fm-fetch-dest">${esc(t('filesRemoteDest'))}</label><input class="input mono" id="fm-fetch-dest" name="dest" value="${esc(curDir)}" placeholder="downloads/file.tar.gz" /></div>
      `,
      onSubmit: async ({ form, setFieldError }) => {
        const urlIn = form.querySelector('#fm-url');
        const url = urlIn.value.trim();
        const dest = form.querySelector('#fm-fetch-dest').value.trim();
        if (!url) {
          setFieldError(urlIn, t('common.required'));
          urlIn.focus();
          return false;
        }
        await keelAPI.fileFetch({ root: curRoot, url, dest });
        toast(dest || url, 'ok');
        await loadDir();
      },
    });
  };

  const openRenameModal = (filePath) => {
    formModal({
      title: t('files.renameTitle'),
      size: 'sm',
      submitLabel: t('save'),
      initialFocus: '#fr-to',
      bodyHTML: `<div class="field"><label for="fr-to">${esc(t('files.newName'))}</label><input class="input mono" id="fr-to" name="to" value="${esc(filePath)}" /></div>`,
      onSubmit: async ({ form, setFieldError }) => {
        const inp = form.querySelector('#fr-to');
        const to = inp.value.trim();
        if (!to) {
          setFieldError(inp, t('common.required'));
          inp.focus();
          return false;
        }
        await keelAPI.fileRename({ root: curRoot, from: filePath, to });
        toast(to, 'ok');
        if (activeFile?.path === filePath) closeEditor();
        await loadDir();
      },
    });
  };

  const paintPager = (total, start, shown) => {
    if (!pagerEl) return;
    if (inSearchMode || total <= PAGE_SIZE) {
      pagerEl.hidden = true;
      return;
    }
    const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    const page = curPage + 1;
    const from = total === 0 ? 0 : start + 1;
    const to = start + shown;
    pagerEl.hidden = false;
    pagerEl.innerHTML = `<button type="button" class="btn btn-sm" id="fm-page-prev"${curPage === 0 ? ' disabled' : ''}>${esc(t('audit.prevPage'))}</button>
      <span class="mono text-xs subtle num">${esc(t('audit.paginationInfo', { from, to, total }))} · ${esc(t('common.pageOf', { page, pages }))}</span>
      <button type="button" class="btn btn-sm" id="fm-page-next"${to >= total ? ' disabled' : ''}>${esc(t('audit.nextPage'))}</button>`;
  };

  const paintFileRows = (rows, { keepPage = false } = {}) => {
    if (!tbodyEl) return;
    inSearchMode = false;
    if (!keepPage) curPage = 0;
    sortedEntries = rows;
    const totalPages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
    if (curPage >= totalPages) curPage = totalPages - 1;
    const start = curPage * PAGE_SIZE;
    const pageRows = rows.slice(start, start + PAGE_SIZE);
    const parentRow = curDir && curPage === 0
      ? `<tr>
          <td colspan="4" class="col-primary"><button type="button" class="file-item" data-fp="${esc(parentPathOf(curDir))}" data-dir="1" title="${esc(t('files.parentDir'))}">
            <span class="file-item-name">${icon('files', 14)}<span>..</span></span>
            <span class="text-xs subtle">${esc(t('files.parentDir'))}</span>
          </button></td>
        </tr>`
      : '';
    if (rows.length === 0) {
      tbodyEl.innerHTML = parentRow + `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'files', title: t('filesEmpty') })}</td></tr>`;
    } else {
      tbodyEl.innerHTML = parentRow + pageRows
        .map((e) => {
          const isArc = !e.is_dir && isArchiveFilename(e.name);
          const isActive = activeFile?.path === e.path;
          return `<tr class="${isActive ? 'active' : ''}">
            <td class="col-primary">
              <div class="file-row${isActive ? ' active' : ''}">
                <input type="checkbox" class="file-check" data-sel="${esc(e.path)}"${selected.has(e.path) ? ' checked' : ''} aria-label="${esc(e.name)}" />
                <button type="button" class="file-item${isActive ? ' active' : ''}" data-fp="${esc(e.path)}" data-dir="${e.is_dir ? '1' : '0'}" title="${esc(e.name)}">
                  <span class="file-item-name">${icon(e.is_dir ? 'files' : 'file', 14)}<span class="truncate">${esc(e.name)}</span></span>
                </button>
              </div>
            </td>
            <td class="num text-xs subtle nowrap" data-label="${esc(t('files.colSize'))}">${e.is_dir ? '-' : formatBytes(e.size_bytes || 0)}</td>
            <td class="num text-xs subtle nowrap" data-label="${esc(t('files.colModified'))}">${e.mod_time ? formatTime(e.mod_time, ctx.lang()) : '-'}</td>
            <td class="col-actions"><div class="table-actions">
              ${isArc ? `<button type="button" class="btn btn-sm btn-ghost" data-ext="${esc(e.path)}" title="${esc(t('filesExtract'))}">${esc(t('filesExtract'))}</button>` : ''}
              <button type="button" class="btn btn-sm btn-ghost" data-chmod="${esc(e.path)}" title="${esc(t('files.chmodBtn'))}">${esc(t('files.chmodBtn'))}</button>
            </div></td>
          </tr>`;
        })
        .join('');
    }
    paintPager(rows.length, start, pageRows.length);
  };

  const loadDir = async () => {
    const myGen = ++dirGen;
    paintBreadcrumbs();
    let entries;
    try {
      entries = asArray(await keelAPI.fileList(curRoot, curDir, ctx.scope.signal));
    } catch (err) {
      if (ctx.scope.signal.aborted || myGen !== dirGen) return;
      if (listPaneEl) listPaneEl.hidden = true;
      if (listErrorEl) {
        listErrorEl.hidden = false;
        listErrorEl.innerHTML = `<div class="card-body row-between">
          <div class="inline-alert danger" role="alert">${icon('alert-circle', 15)}<span>${esc(err?.message || t('common.error'))}</span></div>
          <button type="button" class="btn btn-sm" data-retry-view>${icon('refresh', 13)}<span>${esc(t('common.retry'))}</span></button>
        </div>`;
        listErrorEl.querySelector('[data-retry-view]')?.addEventListener('click', () => loadDir());
      }
      return;
    }
    if (ctx.scope.signal.aborted || myGen !== dirGen) return;
    if (listErrorEl) {
      listErrorEl.hidden = true;
      listErrorEl.replaceChildren();
    }
    if (listPaneEl) listPaneEl.hidden = false;

    lastEntries = entries;
    selected = new Set([...selected].filter((p) => entries.some((e) => e.path === p)));
    if (countEl) countEl.textContent = String(entries.length);
    if (selAllEl) selAllEl.checked = entries.length > 0 && selected.size === entries.length;
    paintBatchBar();
    sortCtrl.setRows(entries);
  };

  const openFile = async (filePath) => {
    if (!editorEl) return;
    const myGen = ++fileGen;
    destroyEditorOverflow();
    if (splitEl) splitEl.classList.add('is-open');
    editorEl.hidden = false;
    editorEl.innerHTML = `<div class="card-body"><div class="subtle text-sm">${esc(t('common.loading'))}</div></div>`;
    try {
      const f = await keelAPI.fileContent(curRoot, filePath, ctx.scope.signal);
      if (ctx.scope.signal.aborted || myGen !== fileGen) return;
      activeFile = { path: f.path || filePath, sha256: f.sha256 || '', content: f.content || '', dirty: false };
      syncActiveRowHighlight();
      const dlURL = keelAPI.fileDownloadURL(curRoot, activeFile.path);
      const dlName = String(activeFile.path).split('/').pop() || 'download';
      const isArc = isArchiveFilename(activeFile.path);
      const closeBtnHTML = `<button type="button" class="btn btn-sm btn-ghost btn-icon" id="fm-ed-close" aria-label="${esc(t('fileExitEditorHint'))}" title="${esc(t('fileExitEditorHint'))}">${icon('x', 14)}</button>`;

      if (f.binary) {
        editorEl.innerHTML = `<div class="card-head">
          <strong class="mono text-sm truncate max-w-220" title="${esc(activeFile.path)}">${esc(activeFile.path)}</strong>
          <div class="action-group">
            ${isArc ? `<button type="button" class="btn btn-sm btn-primary" id="fm-ed-ext">${esc(t('filesExtract'))}</button>` : ''}
            <button type="button" class="btn btn-sm" id="fm-ed-chmod">${esc(t('files.chmodBtn'))}</button>
            <button type="button" class="btn btn-sm" id="fm-dl-btn">${icon('download', 13)}<span>${esc(t('download'))}</span></button>
            ${closeBtnHTML}
          </div>
        </div>
        <div class="card-body">
          <div class="inline-alert warn" role="status">${icon('alert-triangle', 15)}<span>${esc(t('filesBinaryWarn'))}</span></div>
        </div>`;
        editorEl.querySelector('#fm-ed-ext')?.addEventListener('click', () => openExtractModal(activeFile.path));
        editorEl.querySelector('#fm-ed-chmod')?.addEventListener('click', () => openStatChmodModal(activeFile.path));
        editorEl.querySelector('#fm-dl-btn')?.addEventListener('click', (e) => withBusy(e.currentTarget, () => apiDownload(dlURL, dlName).catch((err) => toast(err.message, 'error'))));
        editorEl.querySelector('#fm-ed-close')?.addEventListener('click', closeEditor);
        return;
      }

      editorEl.innerHTML = `<div class="card-head">
        <div class="row gap-xs">
          <strong class="mono text-sm truncate max-w-220" title="${esc(activeFile.path)}">${esc(activeFile.path)}</strong>
          <span class="badge mono text-xs" id="fm-sha">${esc(activeFile.sha256.slice(0, 10))}</span>
          <span class="badge warn" id="fm-dirty" hidden>●</span>
        </div>
        <div class="action-group">
          <button type="button" class="btn btn-sm" id="fm-prev">${esc(t('files.previewDiffBtn'))}</button>
          <button type="button" class="btn btn-sm btn-primary" id="fm-save"${f.readonly ? ' disabled' : ''}>${esc(t('files.saveBtn'))}</button>
          <span id="fm-ed-more"></span>
          ${closeBtnHTML}
        </div>
      </div>
      <div class="card-body stack-v">
        <textarea class="textarea ta-lg mono" id="fm-ta"${f.readonly ? ' readonly' : ''} aria-label="${esc(activeFile.path)}">${esc(activeFile.content)}</textarea>
        <div class="text-xs subtle">${esc(t('files.editorHint'))} · ${esc(t('cmdkKeyEsc'))}: ${esc(t('fileExitEditorHint'))}</div>
        <div id="fm-diff"></div>
      </div>`;

      const ta = editorEl.querySelector('#fm-ta');
      const dirtyBadge = editorEl.querySelector('#fm-dirty');
      const shaBadge = editorEl.querySelector('#fm-sha');
      const saveBtn = editorEl.querySelector('#fm-save');
      const doSave = async () => {
        if (!ta || f.readonly) return;
        try {
          const res = await keelAPI.fileSave({ root: curRoot, path: activeFile.path, content: ta.value, expected_sha256: activeFile.sha256 });
          activeFile.content = ta.value;
          activeFile.sha256 = res?.sha256 || activeFile.sha256;
          activeFile.dirty = false;
          if (dirtyBadge) dirtyBadge.hidden = true;
          if (shaBadge) shaBadge.textContent = activeFile.sha256.slice(0, 10);
          toast(t('files.saved'), 'ok');
        } catch (err) { toast(err.message, 'error'); }
      };

      const moreItems = [
        {
          icon: 'download',
          label: t('download'),
          onClick: () => apiDownload(dlURL, dlName).catch((err) => toast(err.message, 'error')),
        },
        {
          icon: 'copy',
          label: t('files.copyPath'),
          onClick: async () => {
            try {
              await copyText(activeFile.path);
              toast(t('common.copied'), 'ok');
            } catch (err) {
              toast(err.message, 'error');
            }
          },
        },
        {
          icon: 'lock',
          label: t('files.chmodBtn'),
          onClick: () => openStatChmodModal(activeFile.path),
        },
        {
          icon: 'edit',
          label: t('files.renameBtn'),
          onClick: () => openRenameModal(activeFile.path),
        },
      ];
      if (isArc) {
        moreItems.push({
          icon: 'files',
          label: t('filesExtract'),
          onClick: () => openExtractModal(activeFile.path),
        });
      }
      moreItems.push(
        { divider: true },
        {
          icon: 'trash',
          label: t('delete'),
          danger: true,
          onClick: async () => {
            const targetPath = activeFile.path;
            const ok = await confirmDialog({
              title: t('files.deleteConfirm', { name: targetPath }),
              message: t('confirmDeleteReversible'),
              danger: true,
            });
            if (!ok) return;
            try {
              await keelAPI.fileDelete(curRoot, targetPath);
              toast(t('common.deleted'), 'ok');
              closeEditor();
              await loadDir();
            } catch (err) { toast(err.message, 'error'); }
          },
        }
      );
      const moreSlot = editorEl.querySelector('#fm-ed-more');
      if (moreSlot) {
        editorOverflow = createOverflowMenu(moreItems, { label: t('common.moreActions') });
        moreSlot.replaceChildren(editorOverflow);
      }

      editorEl.querySelector('#fm-ed-close')?.addEventListener('click', async () => {
        if (!(await confirmDiscard())) return;
        closeEditor();
      });

      ta?.addEventListener('input', () => {
        activeFile.dirty = ta.value !== activeFile.content;
        if (dirtyBadge) dirtyBadge.hidden = !activeFile.dirty;
      });
      ta?.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
          e.preventDefault();
          if (saveBtn) withBusy(saveBtn, doSave);
        } else if (e.key === 'Escape') {
          // Exit Tab-capture mode cleanly without trapping keyboard focus.
          e.preventDefault();
          e.stopPropagation();
          ta.blur();
        } else if (e.key === 'Tab' && !f.readonly) {
          e.preventDefault();
          const start = ta.selectionStart;
          const end = ta.selectionEnd;
          ta.value = ta.value.slice(0, start) + '  ' + ta.value.slice(end);
          ta.selectionStart = ta.selectionEnd = start + 2;
          activeFile.dirty = ta.value !== activeFile.content;
          if (dirtyBadge) dirtyBadge.hidden = !activeFile.dirty;
        }
      });
      editorEl.querySelector('#fm-prev')?.addEventListener('click', (e) =>
        withBusy(e.currentTarget, async () => {
          try {
            const p = await keelAPI.filePreview({ root: curRoot, path: activeFile.path, content: ta.value });
            const box = editorEl.querySelector('#fm-diff');
            if (box) {
              box.innerHTML = renderDiff(p.diff, { path: activeFile.path });
              bindDiffControls(box);
            }
          } catch (err) { toast(err.message, 'error'); }
        })
      );
      saveBtn?.addEventListener('click', (e) => withBusy(e.currentTarget, doSave));
    } catch (err) {
      if (ctx.scope.signal.aborted || myGen !== fileGen) return;
      editorEl.innerHTML = `<div class="card-body row-between">
        <div class="inline-alert danger" role="alert">${icon('alert-circle', 15)}<span>${esc(err?.message || t('common.error'))}</span></div>
        <button type="button" class="btn btn-sm" data-retry-view>${icon('refresh', 13)}<span>${esc(t('common.retry'))}</span></button>
      </div>`;
      editorEl.querySelector('[data-retry-view]')?.addEventListener('click', () => openFile(filePath));
      toast(err.message, 'error');
    }
  };

  // Persistent event bindings (bound once for the lifetime of the view).
  sortCtrl = bindTableSort(tableEl, [], (rows) => paintFileRows(rows), { initialKey: 'name', initialDir: 'asc' });

  tbodyEl?.addEventListener('change', (e) => {
    const cb = e.target.closest('[data-sel]');
    if (!cb) return;
    if (cb.checked) selected.add(cb.dataset.sel);
    else selected.delete(cb.dataset.sel);
    if (selAllEl) selAllEl.checked = lastEntries.length > 0 && selected.size === lastEntries.length;
    paintBatchBar();
  });

  tbodyEl?.addEventListener('click', async (e) => {
    const extBtn = e.target.closest('[data-ext]');
    if (extBtn) {
      e.stopPropagation();
      openExtractModal(extBtn.dataset.ext);
      return;
    }
    const chmodBtn = e.target.closest('[data-chmod]');
    if (chmodBtn) {
      e.stopPropagation();
      openStatChmodModal(chmodBtn.dataset.chmod);
      return;
    }
    const itemBtn = e.target.closest('.file-item');
    if (!itemBtn) return;
    if (inSearchMode) {
      if (activeFile?.path !== itemBtn.dataset.fp && !(await confirmDiscard())) return;
      await openFile(itemBtn.dataset.fp);
      return;
    }
    if (itemBtn.dataset.dir === '1') {
      curDir = itemBtn.dataset.fp;
      selected.clear();
      await loadDir();
    } else {
      if (activeFile?.path !== itemBtn.dataset.fp && !(await confirmDiscard())) return;
      await openFile(itemBtn.dataset.fp);
    }
  });

  pagerEl?.addEventListener('click', (e) => {
    if (e.target.closest('#fm-page-prev') && curPage > 0) {
      curPage--;
      paintFileRows(sortedEntries, { keepPage: true });
    } else if (e.target.closest('#fm-page-next') && (curPage + 1) * PAGE_SIZE < sortedEntries.length) {
      curPage++;
      paintFileRows(sortedEntries, { keepPage: true });
    }
  });

  crumbsEl?.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-crumb]');
    if (!btn) return;
    curDir = btn.dataset.crumb;
    selected.clear();
    await loadDir();
  });

  el.querySelector('#fm-root')?.addEventListener('change', async (e) => {
    if (!(await confirmDiscard())) { e.target.value = curRoot; return; }
    curRoot = e.target.value;
    curDir = '';
    selected.clear();
    closeEditor();
    await loadDir();
  });

  selAllEl?.addEventListener('change', (e) => {
    if (e.target.checked) selected = new Set(lastEntries.map((x) => x.path));
    else selected.clear();
    tbodyEl?.querySelectorAll('[data-sel]').forEach((cb) => { cb.checked = selected.has(cb.dataset.sel); });
    paintBatchBar();
  });

  el.querySelector('#fm-b-clear')?.addEventListener('click', clearSelection);

  el.querySelector('#fm-b-copy')?.addEventListener('click', () => {
    openDestModal(t('filesBatchCopy'), t('filesBatchCopy'), curDir, async (dest) => {
      await keelAPI.fileBatch({ action: 'copy', root: curRoot, paths: [...selected], dest });
      toast(t('files.batchDone'), 'ok');
      selected.clear();
      await loadDir();
    });
  });

  el.querySelector('#fm-b-move')?.addEventListener('click', () => {
    openDestModal(t('filesBatchMove'), t('filesBatchMove'), curDir, async (dest) => {
      const moved = [...selected];
      await keelAPI.fileBatch({ action: 'move', root: curRoot, paths: moved, dest });
      toast(t('files.batchDone'), 'ok');
      if (activeFile && moved.includes(activeFile.path)) closeEditor();
      selected.clear();
      await loadDir();
    });
  });

  el.querySelector('#fm-b-zip')?.addEventListener('click', () => {
    const prefix = curDir ? `${curDir}/` : '';
    formModal({
      title: t('filesBatchCompress'),
      size: 'sm',
      submitLabel: t('filesBatchCompress'),
      initialFocus: '#arc-out',
      bodyHTML: `
        <div class="field"><label for="arc-out">${esc(t('filesArchiveOutLabel'))}</label><input class="input mono" id="arc-out" name="output" value="${esc(prefix)}bundle.tar.gz" /></div>
        <div class="field"><label for="arc-fmt">${esc(t('filesArchiveFormat'))}</label><select class="select" id="arc-fmt" name="fmt"><option value=".tar.gz">.tar.gz</option><option value=".zip">.zip</option></select></div>
      `,
      onOpen: ({ form }) => {
        const outIn = form.querySelector('#arc-out');
        form.querySelector('#arc-fmt')?.addEventListener('change', (e) => {
          const base = outIn.value.replace(/\.(tar\.gz|tgz|zip)$/i, '') || 'bundle';
          outIn.value = base + e.target.value;
        });
      },
      onSubmit: async ({ form, setFieldError }) => {
        const outIn = form.querySelector('#arc-out');
        const output = outIn.value.trim();
        if (!output) {
          setFieldError(outIn, t('common.required'));
          outIn.focus();
          return false;
        }
        await keelAPI.fileArchive({ root: curRoot, paths: [...selected], output });
        toast(output, 'ok');
        selected.clear();
        await loadDir();
      },
    });
  });

  el.querySelector('#fm-b-trash')?.addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    const ok = await confirmDialog({
      title: t('filesBatchTrash'),
      message: t('filesSelected', { n: selected.size }),
      danger: true,
    });
    if (!ok) return;
    withBusy(btn, async () => {
      try {
        const trashed = [...selected];
        await keelAPI.fileBatch({ action: 'delete', root: curRoot, paths: trashed });
        toast(t('files.batchDone'), 'ok');
        if (activeFile && trashed.includes(activeFile.path)) closeEditor();
        selected.clear();
        await loadDir();
      } catch (err) { toast(err.message, 'error'); }
    });
  });

  el.querySelector('#fm-fetch')?.addEventListener('click', openFetchModal);
  el.querySelector('#fm-trash')?.addEventListener('click', openTrashModal);

  const doUpload = async (fileList) => {
    const files = Array.from(fileList || []);
    if (files.length === 0) return;
    uploadQueue = files.map((f) => ({ name: f.name, pct: 0, status: 'pending', err: '', badgeEl: null, progEl: null }));
    renderUploadQueueShell();
    let doneCount = 0;
    for (let i = 0; i < files.length; i++) {
      if (ctx.scope.signal.aborted) break;
      const f = files[i];
      uploadQueue[i].status = 'uploading';
      patchUploadQueueItem(i);
      const fd = new FormData();
      fd.append('root', curRoot);
      fd.append('path', curDir);
      fd.append('file', f);
      try {
        await keelAPI.fileUpload(fd, {
          signal: ctx.scope.signal,
          onProgress: (pct) => {
            if (ctx.scope.signal.aborted) return;
            if (uploadQueue[i] && uploadQueue[i].pct !== pct) {
              uploadQueue[i].pct = pct;
              patchUploadQueueItem(i);
            }
          },
        });
        if (ctx.scope.signal.aborted) break;
        uploadQueue[i].pct = 100;
        uploadQueue[i].status = 'done';
        doneCount++;
      } catch (err) {
        if (ctx.scope.signal.aborted || err?.name === 'AbortError') break;
        uploadQueue[i].status = 'error';
        uploadQueue[i].err = err.message;
      }
      patchUploadQueueItem(i);
    }
    if (!ctx.scope.signal.aborted && doneCount > 0) {
      toast(t('files.uploadDone', { n: doneCount }), 'ok');
      await loadDir();
    }
  };

  const bindDropTarget = (targetEl) => {
    if (!targetEl) return;
    targetEl.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropEl?.classList.add('is-dragover');
    });
    targetEl.addEventListener('dragleave', (e) => {
      if (e.relatedTarget && targetEl.contains(e.relatedTarget)) return;
      dropEl?.classList.remove('is-dragover');
    });
    targetEl.addEventListener('drop', (e) => {
      e.preventDefault();
      dropEl?.classList.remove('is-dragover');
      doUpload(e.dataTransfer?.files);
    });
  };
  bindDropTarget(listCardEl);
  el.querySelector('#fm-upload')?.addEventListener('change', (e) => { doUpload(e.target.files); e.target.value = ''; });

  el.querySelector('#fm-new-dir')?.addEventListener('click', () => {
    formModal({
      title: t('files.createDirTitle'),
      size: 'sm',
      submitLabel: t('common.create'),
      initialFocus: '#md-name',
      bodyHTML: `<div class="field"><label for="md-name">${esc(t('files.colName'))}</label><input class="input mono" id="md-name" name="name" placeholder="new-folder" /></div>`,
      onSubmit: async ({ form, setFieldError }) => {
        const inp = form.querySelector('#md-name');
        const name = inp.value.trim();
        if (!name) {
          setFieldError(inp, t('common.required'));
          inp.focus();
          return false;
        }
        const target = curDir ? `${curDir}/${name}` : name;
        await keelAPI.fileMkdir({ root: curRoot, path: target });
        toast(target, 'ok');
        await loadDir();
      },
    });
  });

  el.querySelector('#fm-new-file')?.addEventListener('click', () => {
    formModal({
      title: t('files.createFileTitle'),
      size: 'sm',
      submitLabel: t('common.create'),
      initialFocus: '#mf-name',
      bodyHTML: `<div class="field"><label for="mf-name">${esc(t('files.colName'))}</label><input class="input mono" id="mf-name" name="name" placeholder="notes.txt" /></div>`,
      onSubmit: async ({ form, setFieldError }) => {
        const inp = form.querySelector('#mf-name');
        const name = inp.value.trim();
        if (!name) {
          setFieldError(inp, t('common.required'));
          inp.focus();
          return false;
        }
        const target = curDir ? `${curDir}/${name}` : name;
        await keelAPI.fileSave({ root: curRoot, path: target, content: '' });
        await loadDir();
        await openFile(target);
      },
    });
  });

  const runSearch = async () => {
    const q = searchEl?.value.trim() || '';
    if (!q) return loadDir();
    try {
      const hits = asArray(await keelAPI.fileSearch(curRoot, q, curDir, ctx.scope.signal));
      if (ctx.scope.signal.aborted || !tbodyEl) return;
      inSearchMode = true;
      paintPager(0, 0, 0);
      if (countEl) countEl.textContent = String(hits.length);
      tbodyEl.innerHTML = hits.length === 0
        ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'search', title: t('noResults') })}</td></tr>`
        : hits
            .map(
              (h) => `<tr>
                <td class="col-primary" colspan="4">
                  <button type="button" class="file-item" data-fp="${esc(h.path)}" data-dir="0" title="${esc(h.path)}">
                    <span class="file-item-name">${icon('file', 13)}<span class="truncate">${esc(h.path)}</span></span>
                    <span class="num text-xs subtle">${h.line ? ':' + esc(h.line) : ''}</span>
                  </button>
                </td>
              </tr>`
            )
            .join('');
    } catch (err) { toast(err.message, 'error'); }
  };
  el.querySelector('#fm-search-go')?.addEventListener('click', runSearch);
  searchEl?.addEventListener('keydown', (e) => { if (e.key === 'Enter') runSearch(); });

  const onDocKeyDown = (e) => {
    if (e.key !== 'Escape' || e.defaultPrevented) return;
    if (typeof document !== 'undefined' && document.body?.classList?.contains('has-overlay')) return;
    if (isEditableTarget(e.target) || isEditableTarget(document.activeElement)) return;
    if (selected.size > 0) {
      e.preventDefault();
      clearSelection();
    }
  };
  if (typeof document !== 'undefined') {
    document.addEventListener('keydown', onDocKeyDown);
  }

  ctx.scope.onCleanup(() => {
    unsavedGuard.dispose();
    if (typeof document !== 'undefined') {
      document.removeEventListener('keydown', onDocKeyDown);
    }
    if (sortCtrl?.destroy) {
      sortCtrl.destroy();
      sortCtrl = null;
    }
    destroyEditorOverflow();
  });

  await loadDir();
}
