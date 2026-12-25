// View 9: Jailed File Manager — Multi-select batch ops, Trash, Compress/Extract, Remote Fetch,
// multi-file upload queue with CSRF-safe progress, fileStat/chmod modal, sortable table, Ctrl+S save, unsaved guard.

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
import { emptyState, errorCard, createOverflowMenu } from '../core/widgets.js';

export function isArchiveFilename(name) {
  const s = String(name || '').toLowerCase();
  return s.endsWith('.tar.gz') || s.endsWith('.tgz') || s.endsWith('.zip');
}

function parentPathOf(dir) {
  const parts = String(dir || '').split('/').filter(Boolean);
  parts.pop();
  return parts.join('/');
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
  let uploadQueue = []; // { name, pct, status: 'pending'|'uploading'|'done'|'error', err }

  const unsavedGuard = useUnsavedGuard(() => Boolean(activeFile?.dirty));
  ctx.scope.onCleanup(() => {
    unsavedGuard.dispose();
    if (sortCtrl?.destroy) {
      sortCtrl.destroy();
      sortCtrl = null;
    }
    if (editorOverflow?.destroy) {
      editorOverflow.destroy();
      editorOverflow = null;
    }
  });

  const confirmDiscard = async () => {
    if (!activeFile?.dirty) return true;
    return confirmDialog({
      title: t('common.unsavedChanges'),
      message: t('filesUnsavedWarn'),
      confirmLabel: t('common.discardBtn'),
      danger: true,
    });
  };

  const paintBatchBar = () => {
    const bar = el.querySelector('#fm-batch-bar');
    if (!bar) return;
    if (selected.size === 0) {
      bar.hidden = true;
      return;
    }
    bar.hidden = false;
    bar.querySelector('#fm-sel-count').textContent = t('filesSelected', { n: selected.size });
  };

  const paintUploadQueue = () => {
    const wrap = el.querySelector('#fm-upload-queue');
    if (!wrap) return;
    if (uploadQueue.length === 0) {
      wrap.hidden = true;
      wrap.replaceChildren();
      return;
    }
    wrap.hidden = false;
    wrap.innerHTML = `<div class="stack-v gap-xs">
      <div class="row-between">
        <strong class="text-xs">${esc(t('files.uploadQueue', { n: uploadQueue.length }))}</strong>
        <button type="button" class="btn btn-sm btn-ghost" id="fm-uq-clear">${esc(t('common.clear'))}</button>
      </div>
      ${uploadQueue
        .map(
          (item) => `<div class="stack-v gap-xs">
            <div class="row-between text-xs">
              <span class="mono truncate">${esc(item.name)}</span>
              <span class="badge ${item.status === 'done' ? 'ok' : item.status === 'error' ? 'danger' : 'info'}">${esc(
                item.status === 'done'
                  ? t('status.ok')
                  : item.status === 'error'
                    ? t('files.uploadFailed', { msg: item.err || '' })
                    : t('files.uploadProgress', { pct: item.pct })
              )}</span>
            </div>
            <progress class="meter-bar${item.status === 'error' ? ' danger' : ''}" max="100" value="${Number(item.pct) || 0}"></progress>
          </div>`
        )
        .join('')}
    </div>`;
    wrap.querySelector('#fm-uq-clear')?.addEventListener('click', () => {
      uploadQueue = [];
      paintUploadQueue();
    });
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
    const statTableHTML = `<div class="table-wrap"><table class="responsive-table">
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
        await renderDir();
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
        await renderDir();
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
                .map(
                  (it) => `<tr>
                    <td class="col-primary mono text-xs">${esc(it.name || it.id)}</td>
                    <td class="mono text-xs subtle" data-label="${esc(t('filesDestLabel'))}">${esc(it.original_path || it.path || '-')}</td>
                    <td class="num text-xs" data-label="${esc(t('files.colSize'))}">${formatBytes(it.size_bytes || 0)}</td>
                    <td class="num text-xs nowrap" data-label="${esc(t('common.time'))}">${it.deleted_at ? formatTime(it.deleted_at, ctx.lang()) : '-'}</td>
                    <td class="col-actions"><button type="button" class="btn btn-sm btn-primary" data-tr-res="${esc(it.id)}">${esc(t('filesTrashRestore'))}</button></td>
                  </tr>`
                )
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
                await renderDir();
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
              await renderDir();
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
        await renderDir();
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
        activeFile = null;
        await renderDir();
      },
    });
  };

  const PAGE_SIZE = 200;
  let curPage = 0;
  let sortedEntries = [];
  let inSearchMode = false;

  const paintPager = (total, start, shown) => {
    const pager = el.querySelector('#fm-pager');
    if (!pager) return;
    if (inSearchMode || total <= PAGE_SIZE) {
      pager.hidden = true;
      return;
    }
    const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    const page = curPage + 1;
    const from = total === 0 ? 0 : start + 1;
    const to = start + shown;
    pager.hidden = false;
    pager.innerHTML = `<button type="button" class="btn btn-sm" id="fm-prev"${curPage === 0 ? ' disabled' : ''}>${esc(t('audit.prevPage'))}</button>
      <span class="mono text-xs subtle">${esc(t('audit.paginationInfo', { from, to, total }))} · ${esc(t('common.pageOf', { page, pages }))}</span>
      <button type="button" class="btn btn-sm" id="fm-next"${to >= total ? ' disabled' : ''}>${esc(t('audit.nextPage'))}</button>`;
  };

  const syncActiveRowHighlight = () => {
    const tbody = el.querySelector('#fm-tbody');
    if (!tbody) return;
    tbody.querySelectorAll('tr').forEach((tr) => {
      const btn = tr.querySelector('.file-item[data-dir="0"]');
      const on = Boolean(btn && activeFile?.path && btn.dataset.fp === activeFile.path);
      tr.classList.toggle('active', on);
      if (btn) btn.classList.toggle('active', on);
    });
  };

  const paintFileRows = (rows, { keepPage = false } = {}) => {
    const tbody = el.querySelector('#fm-tbody');
    if (!tbody) return;
    inSearchMode = false;
    if (!keepPage) curPage = 0;
    sortedEntries = rows;
    const totalPages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
    if (curPage >= totalPages) curPage = totalPages - 1;
    const start = curPage * PAGE_SIZE;
    const pageRows = rows.slice(start, start + PAGE_SIZE);
    const parentRow = curDir && curPage === 0
      ? `<tr>
          <td></td>
          <td class="col-primary"><button type="button" class="file-item" data-fp="${esc(parentPathOf(curDir))}" data-dir="1">
            <span class="file-item-name">${icon('files', 14)}<span>..</span></span>
            <span class="text-xs subtle">${esc(t('files.parentDir'))}</span>
          </button></td>
          <td class="text-xs subtle">-</td>
          <td class="text-xs subtle">-</td>
          <td></td>
        </tr>`
      : '';
    if (rows.length === 0) {
      tbody.innerHTML = parentRow + `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'files', title: t('filesEmpty') })}</td></tr>`;
    } else {
      tbody.innerHTML = parentRow + pageRows
        .map((e) => {
          const isArc = !e.is_dir && isArchiveFilename(e.name);
          const isActive = activeFile?.path === e.path;
          return `<tr class="${isActive ? 'active' : ''}">
            <td><input type="checkbox" class="file-check" data-sel="${esc(e.path)}"${selected.has(e.path) ? ' checked' : ''} aria-label="${esc(e.name)}" /></td>
            <td class="col-primary"><button type="button" class="file-item${isActive ? ' active' : ''}" data-fp="${esc(e.path)}" data-dir="${e.is_dir ? '1' : '0'}">
              <span class="file-item-name">${icon(e.is_dir ? 'files' : 'file', 14)}<span>${esc(e.name)}</span></span>
            </button></td>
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

  const renderPageHeaderHTML = () => `<header class="page-header">
    <div>
      <h1 class="page-title">${esc(t('filesTitle'))}</h1>
      <p class="page-subtitle">${esc(t('pageSub_files'))}</p>
    </div>
    <div class="page-actions">
      <select class="select toolbar-select mono" id="fm-root" aria-label="${esc(t('files.rootsLabel'))}">
        ${roots.map((r) => { const v = typeof r === 'string' ? r : r.id || r.name || ''; const lbl = typeof r === 'string' ? r : r.label || v; return `<option value="${esc(v)}"${v === curRoot ? ' selected' : ''}>${esc(lbl)}</option>`; }).join('')}
      </select>
      <button type="button" class="btn btn-sm" id="fm-fetch">${icon('download', 13)}<span>${esc(t('filesRemoteFetch'))}</span></button>
      <button type="button" class="btn btn-sm" id="fm-trash">${icon('trash', 13)}<span>${esc(t('files.trashTitle'))}</span></button>
      <button type="button" class="btn btn-sm" id="fm-new-file">${icon('filePlus', 13)}<span>${esc(t('filesNewFile'))}</span></button>
      <button type="button" class="btn btn-sm btn-primary" id="fm-new-dir">${icon('folderPlus', 13)}<span>${esc(t('filesNewFolder'))}</span></button>
    </div>
  </header>`;

  const renderDir = async () => {
    if (sortCtrl?.destroy) {
      sortCtrl.destroy();
      sortCtrl = null;
    }
    if (editorOverflow?.destroy) {
      editorOverflow.destroy();
      editorOverflow = null;
    }
    let entries;
    try {
      entries = asArray(await keelAPI.fileList(curRoot, curDir, ctx.scope.signal));
    } catch (err) {
      if (ctx.scope.signal.aborted) return;
      el.innerHTML = `<div class="stack-v">
        ${renderPageHeaderHTML()}
        ${errorCard({ message: err.message, code: err.code || 'ERROR', retryLabel: t('common.retry') })}
      </div>`;
      el.querySelector('[data-retry-view]')?.addEventListener('click', () => renderDir());
      el.querySelector('#fm-root')?.addEventListener('change', (e) => {
        curRoot = e.target.value;
        curDir = '';
        activeFile = null;
        selected.clear();
        renderDir();
      });
      return;
    }
    if (ctx.scope.signal.aborted) return;
    lastEntries = entries;
    selected = new Set([...selected].filter((p) => entries.some((e) => e.path === p)));

    const parts = curDir.split('/').filter(Boolean);
    const breadcrumbs = [`<button type="button" class="crumb-btn${!curDir ? ' current' : ''}" data-crumb="">/</button>`]
      .concat(
        parts.map((seg, i) => {
          const p = parts.slice(0, i + 1).join('/');
          return `${i > 0 ? '<span>/</span>' : ''}<button type="button" class="crumb-btn${i === parts.length - 1 ? ' current' : ''}" data-crumb="${esc(p)}">${esc(seg)}</button>`;
        })
      )
      .join('');

    el.innerHTML = `<div class="stack-v">
      ${renderPageHeaderHTML()}
      <div class="card">
        <div class="card-body stack-v">
          <div class="row-between">
            <div class="breadcrumbs">${breadcrumbs}</div>
            <div class="toolbar-inline">
              <input class="input toolbar-search" id="fm-search" placeholder="${esc(t('files.searchPlaceholder'))}" aria-label="${esc(t('files.searchPlaceholder'))}" />
              <button type="button" class="btn btn-sm" id="fm-search-go" aria-label="${esc(t('search'))}">${icon('search', 13)}</button>
            </div>
          </div>

          <div class="batch-bar" id="fm-batch-bar"${selected.size === 0 ? ' hidden' : ''}>
            <strong id="fm-sel-count">${esc(t('filesSelected', { n: selected.size }))}</strong>
            <span class="spacer"></span>
            <button type="button" class="btn btn-sm" id="fm-b-copy">${esc(t('filesBatchCopy'))}</button>
            <button type="button" class="btn btn-sm" id="fm-b-move">${esc(t('filesBatchMove'))}</button>
            <button type="button" class="btn btn-sm" id="fm-b-zip">${esc(t('filesBatchCompress'))}</button>
            <button type="button" class="btn btn-sm btn-danger" id="fm-b-trash">${esc(t('filesBatchTrash'))}</button>
            <button type="button" class="btn btn-sm btn-ghost" id="fm-b-clear">${esc(t('cancel'))}</button>
          </div>

          <div class="dropzone" id="fm-drop">
            <label class="checkbox"><input type="file" id="fm-upload" multiple hidden />${icon('upload', 14)}<span>${esc(t('filesDropHint'))}</span></label>
          </div>
          <div id="fm-upload-queue" hidden></div>

          <div class="split">
            <div class="card" id="fm-list">
              <div class="card-body stack-v gap-xs">
                <div class="row-between">
                  <label class="checkbox text-xs"><input type="checkbox" class="file-check" id="fm-sel-all"${entries.length > 0 && selected.size === entries.length ? ' checked' : ''} /> <span>${esc(t('filesSelectAll'))}</span></label>
                  <span class="text-xs subtle num">${entries.length}</span>
                </div>
                <div class="table-wrap is-cards">
                  <table class="responsive-table" id="fm-table">
                    <thead><tr>
                      <th></th>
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
            </div>
            <div id="fm-editor">
              ${emptyState({ iconName: 'file', title: t('files.statTitle'), desc: t('files.editorHint') })}
            </div>
          </div>
        </div>
      </div>
    </div>`;

    const fmTbody = el.querySelector('#fm-tbody');
    fmTbody?.addEventListener('change', (e) => {
      const cb = e.target.closest('[data-sel]');
      if (!cb) return;
      if (cb.checked) selected.add(cb.dataset.sel);
      else selected.delete(cb.dataset.sel);
      const allCb = el.querySelector('#fm-sel-all');
      if (allCb) allCb.checked = lastEntries.length > 0 && selected.size === lastEntries.length;
      paintBatchBar();
    });
    fmTbody?.addEventListener('click', async (e) => {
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
      if (!(await confirmDiscard())) return;
      if (inSearchMode) {
        await openFile(itemBtn.dataset.fp);
        return;
      }
      if (itemBtn.dataset.dir === '1') {
        curDir = itemBtn.dataset.fp;
        activeFile = null;
        selected.clear();
        await renderDir();
      } else {
        await openFile(itemBtn.dataset.fp);
      }
    });
    el.querySelector('#fm-pager')?.addEventListener('click', (e) => {
      if (e.target.closest('#fm-prev') && curPage > 0) {
        curPage--;
        paintFileRows(sortedEntries, { keepPage: true });
      } else if (e.target.closest('#fm-next') && (curPage + 1) * PAGE_SIZE < sortedEntries.length) {
        curPage++;
        paintFileRows(sortedEntries, { keepPage: true });
      }
    });

    sortCtrl = bindTableSort(el.querySelector('#fm-table'), entries, (rows) => paintFileRows(rows), { initialKey: 'name', initialDir: 'asc' });
    sortCtrl.setRows(entries);
    paintUploadQueue();

    el.querySelector('#fm-root')?.addEventListener('change', async (e) => {
      if (!(await confirmDiscard())) { e.target.value = curRoot; return; }
      curRoot = e.target.value;
      curDir = '';
      activeFile = null;
      selected.clear();
      await renderDir();
    });

    el.querySelectorAll('[data-crumb]').forEach((b) =>
      b.addEventListener('click', async () => {
        if (!(await confirmDiscard())) return;
        curDir = b.dataset.crumb;
        activeFile = null;
        selected.clear();
        await renderDir();
      })
    );

    el.querySelector('#fm-sel-all')?.addEventListener('change', (e) => {
      if (e.target.checked) selected = new Set(lastEntries.map((x) => x.path));
      else selected.clear();
      el.querySelectorAll('[data-sel]').forEach((cb) => { cb.checked = selected.has(cb.dataset.sel); });
      paintBatchBar();
    });

    el.querySelector('#fm-b-clear')?.addEventListener('click', () => {
      selected.clear();
      el.querySelectorAll('[data-sel]').forEach((cb) => { cb.checked = false; });
      const allCb = el.querySelector('#fm-sel-all');
      if (allCb) allCb.checked = false;
      paintBatchBar();
    });

    el.querySelector('#fm-b-copy')?.addEventListener('click', () => {
      openDestModal(t('filesBatchCopy'), t('filesBatchCopy'), curDir, async (dest) => {
        await keelAPI.fileBatch({ action: 'copy', root: curRoot, paths: [...selected], dest });
        toast(t('files.batchDone'), 'ok');
        selected.clear();
        await renderDir();
      });
    });

    el.querySelector('#fm-b-move')?.addEventListener('click', () => {
      openDestModal(t('filesBatchMove'), t('filesBatchMove'), curDir, async (dest) => {
        await keelAPI.fileBatch({ action: 'move', root: curRoot, paths: [...selected], dest });
        toast(t('files.batchDone'), 'ok');
        selected.clear();
        await renderDir();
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
          await renderDir();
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
          await keelAPI.fileBatch({ action: 'delete', root: curRoot, paths: [...selected] });
          toast(t('files.batchDone'), 'ok');
          selected.clear();
          await renderDir();
        } catch (err) { toast(err.message, 'error'); }
      });
    });

    el.querySelector('#fm-fetch')?.addEventListener('click', openFetchModal);
    el.querySelector('#fm-trash')?.addEventListener('click', openTrashModal);

    const doUpload = async (fileList) => {
      const files = Array.from(fileList || []);
      if (files.length === 0) return;
      uploadQueue = files.map((f) => ({ name: f.name, pct: 0, status: 'pending', err: '' }));
      paintUploadQueue();
      let doneCount = 0;
      for (let i = 0; i < files.length; i++) {
        if (ctx.scope.signal.aborted) break;
        const f = files[i];
        uploadQueue[i].status = 'uploading';
        paintUploadQueue();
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
                paintUploadQueue();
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
        paintUploadQueue();
      }
      if (!ctx.scope.signal.aborted && doneCount > 0) {
        toast(t('files.uploadDone', { n: doneCount }), 'ok');
        await renderDir();
      }
    };

    const dz = el.querySelector('#fm-drop');
    dz?.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('is-dragover'); });
    dz?.addEventListener('dragleave', () => dz.classList.remove('is-dragover'));
    dz?.addEventListener('drop', (e) => { e.preventDefault(); dz.classList.remove('is-dragover'); doUpload(e.dataTransfer?.files); });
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
          await renderDir();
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
          await renderDir();
          await openFile(target);
        },
      });
    });

    const runSearch = async () => {
      const q = el.querySelector('#fm-search').value.trim();
      if (!q) return renderDir();
      try {
        const hits = asArray(await keelAPI.fileSearch(curRoot, q, curDir, ctx.scope.signal));
        if (ctx.scope.signal.aborted) return;
        const tbody = el.querySelector('#fm-tbody');
        if (!tbody) return;
        inSearchMode = true;
        paintPager(0, 0, 0);
        tbody.innerHTML = hits.length === 0
          ? `<tr><td colspan="5" class="empty-cell">${emptyState({ iconName: 'search', title: t('noResults') })}</td></tr>`
          : hits.map((h) => `<tr><td></td><td class="col-primary" colspan="4"><button type="button" class="file-item" data-fp="${esc(h.path)}" data-dir="0"><span class="file-item-name">${icon('file', 13)}<span>${esc(h.path)}</span></span><span class="num text-xs subtle">${h.line ? ':' + esc(h.line) : ''}</span></button></td></tr>`).join('');
      } catch (err) { toast(err.message, 'error'); }
    };
    el.querySelector('#fm-search-go')?.addEventListener('click', runSearch);
    el.querySelector('#fm-search')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') runSearch(); });
  };

  const openFile = async (filePath) => {
    const ed = el.querySelector('#fm-editor');
    if (!ed) return;
    if (editorOverflow?.destroy) {
      editorOverflow.destroy();
      editorOverflow = null;
    }
    ed.innerHTML = `<div class="card"><div class="card-body"><div class="subtle text-sm">${esc(t('common.loading'))}</div></div></div>`;
    try {
      const f = await keelAPI.fileContent(curRoot, filePath, ctx.scope.signal);
      if (ctx.scope.signal.aborted) return;
      activeFile = { path: f.path || filePath, sha256: f.sha256 || '', content: f.content || '', dirty: false };
      syncActiveRowHighlight();
      const dlURL = keelAPI.fileDownloadURL(curRoot, activeFile.path);
      const dlName = String(activeFile.path).split('/').pop() || 'download';
      const isArc = isArchiveFilename(activeFile.path);
      if (f.binary) {
        ed.innerHTML = `<div class="card"><div class="card-body stack-v"><div class="row-between"><strong class="mono">${esc(activeFile.path)}</strong><div class="action-group">${isArc ? `<button type="button" class="btn btn-sm btn-primary" id="fm-ed-ext">${esc(t('filesExtract'))}</button>` : ''}<button type="button" class="btn btn-sm" id="fm-ed-chmod">${esc(t('files.chmodBtn'))}</button><button type="button" class="btn btn-sm" id="fm-dl-btn">${icon('download', 13)}<span>${esc(t('download'))}</span></button></div></div><div class="badge warn">${esc(t('filesBinaryWarn'))}</div></div></div>`;
        ed.querySelector('#fm-ed-ext')?.addEventListener('click', () => openExtractModal(activeFile.path));
        ed.querySelector('#fm-ed-chmod')?.addEventListener('click', () => openStatChmodModal(activeFile.path));
        ed.querySelector('#fm-dl-btn')?.addEventListener('click', (e) => withBusy(e.currentTarget, () => apiDownload(dlURL, dlName).catch((err) => toast(err.message, 'error'))));
        return;
      }
      ed.innerHTML = `<div class="card"><div class="card-body stack-v">
        <div class="row-between">
          <div class="row gap-xs"><strong class="mono text-sm">${esc(activeFile.path)}</strong><span class="badge mono text-xs" id="fm-sha">${esc(activeFile.sha256.slice(0, 10))}</span><span class="badge warn" id="fm-dirty" hidden>●</span></div>
          <div class="action-group">
            <button type="button" class="btn btn-sm" id="fm-prev">${esc(t('files.previewDiffBtn'))}</button>
            <button type="button" class="btn btn-sm btn-primary" id="fm-save"${f.readonly ? ' disabled' : ''}>${esc(t('files.saveBtn'))}</button>
            <span id="fm-ed-more"></span>
          </div>
        </div>
        <textarea class="textarea ta-lg mono" id="fm-ta"${f.readonly ? ' readonly' : ''}>${esc(activeFile.content)}</textarea>
        <div class="text-xs subtle">${esc(t('files.editorHint'))}</div>
        <div id="fm-diff"></div>
      </div></div>`;

      const ta = ed.querySelector('#fm-ta');
      const dirtyBadge = ed.querySelector('#fm-dirty');
      const shaBadge = ed.querySelector('#fm-sha');
      const saveBtn = ed.querySelector('#fm-save');
      const doSave = async () => {
        if (!ta || f.readonly) return;
        try {
          const res = await keelAPI.fileSave({ root: curRoot, path: activeFile.path, content: ta.value, expected_sha256: activeFile.sha256 });
          activeFile.content = ta.value;
          activeFile.sha256 = res?.sha256 || activeFile.sha256;
          activeFile.dirty = false;
          dirtyBadge.hidden = true;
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
            const ok = await confirmDialog({
              title: t('files.deleteConfirm', { name: activeFile.path }),
              message: t('confirmDeleteReversible'),
              danger: true,
            });
            if (!ok) return;
            try {
              await keelAPI.fileDelete(curRoot, activeFile.path);
              toast(t('common.deleted'), 'ok');
              activeFile = null;
              await renderDir();
            } catch (err) { toast(err.message, 'error'); }
          },
        }
      );
      const moreSlot = ed.querySelector('#fm-ed-more');
      if (moreSlot) {
        editorOverflow = createOverflowMenu(moreItems, { label: t('common.moreActions') });
        moreSlot.replaceChildren(editorOverflow);
      }

      ta?.addEventListener('input', () => {
        activeFile.dirty = ta.value !== activeFile.content;
        dirtyBadge.hidden = !activeFile.dirty;
      });
      ta?.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
          e.preventDefault();
          if (saveBtn) withBusy(saveBtn, doSave);
        } else if (e.key === 'Tab' && !f.readonly) {
          e.preventDefault();
          const start = ta.selectionStart;
          const end = ta.selectionEnd;
          ta.value = ta.value.slice(0, start) + '  ' + ta.value.slice(end);
          ta.selectionStart = ta.selectionEnd = start + 2;
          activeFile.dirty = ta.value !== activeFile.content;
          dirtyBadge.hidden = !activeFile.dirty;
        }
      });
      ed.querySelector('#fm-prev')?.addEventListener('click', (e) =>
        withBusy(e.currentTarget, async () => {
          try {
            const p = await keelAPI.filePreview({ root: curRoot, path: activeFile.path, content: ta.value });
            const box = ed.querySelector('#fm-diff');
            box.innerHTML = renderDiff(p.diff, { path: activeFile.path });
            bindDiffControls(box);
          } catch (err) { toast(err.message, 'error'); }
        })
      );
      saveBtn?.addEventListener('click', (e) => withBusy(e.currentTarget, doSave));
    } catch (err) {
      if (ctx.scope.signal.aborted) return;
      ed.innerHTML = errorCard({ message: err.message, code: err.code || 'ERROR', retryLabel: t('common.retry') });
      ed.querySelector('[data-retry-view]')?.addEventListener('click', () => openFile(filePath));
      toast(err.message, 'error');
    }
  };

  await renderDir();
}
