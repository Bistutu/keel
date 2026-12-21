// View 9: Jailed File Manager — Multi-select batch ops, Trash, Compress/Extract, Remote Fetch,
// multi-file upload queue with XHR progress, fileStat/chmod modal, sortable table, Ctrl+S save, unsaved guard.

import { keelAPI, apiDownload } from '../api.js';
import {
  esc,
  asArray,
  openModal,
  confirmDialog,
  toast,
  withBusy,
  formatBytes,
  formatTime,
  useUnsavedGuard,
  bindTableSort,
} from '../core/dom.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { emptyState } from '../core/widgets.js';

export function isArchiveFilename(name) {
  const s = String(name || '').toLowerCase();
  return s.endsWith('.tar.gz') || s.endsWith('.tgz') || s.endsWith('.zip');
}

function parentPathOf(dir) {
  const parts = String(dir || '').split('/').filter(Boolean);
  parts.pop();
  return parts.join('/');
}

function uploadFileWithProgress(formData, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/v1/files/upload', true);
    xhr.withCredentials = true;
    xhr.upload.addEventListener('progress', (e) => {
      if (e.lengthComputable && e.total > 0 && onProgress) {
        onProgress(Math.round((e.loaded / e.total) * 100));
      }
    });
    xhr.addEventListener('load', () => {
      let parsed = null;
      try { parsed = JSON.parse(xhr.responseText || '{}'); } catch { parsed = null; }
      if (xhr.status >= 200 && xhr.status < 300) {
        if (parsed && parsed.ok === false) {
          reject(new Error(parsed.error?.message || `HTTP ${xhr.status}`));
          return;
        }
        resolve(parsed?.data ?? parsed);
        return;
      }
      reject(new Error(parsed?.error?.message || `HTTP ${xhr.status}`));
    });
    xhr.addEventListener('error', () => reject(new Error('network error')));
    xhr.addEventListener('abort', () => reject(new Error('aborted')));
    xhr.send(formData);
  });
}

export async function mount(el, ctx) {
  const t = ctx.t;
  const rootsResp = await keelAPI.fileRoots(ctx.scope.signal).catch(() => null);
  const roots = asArray(rootsResp).length ? asArray(rootsResp) : [{ id: 'data', label: 'data' }];
  let curRoot = ctx.route.params?.root || (typeof roots[0] === 'string' ? roots[0] : roots[0].id || roots[0].name || '');
  let curDir = ctx.route.params?.path || '';
  let activeFile = null; // { path, sha256, content, dirty }
  let selected = new Set();
  let lastEntries = [];
  let sortCtrl = null;
  let uploadQueue = []; // { name, pct, status: 'pending'|'uploading'|'done'|'error', err }

  const stopUnsavedGuard = useUnsavedGuard(() => Boolean(activeFile?.dirty));
  ctx.scope.onCleanup(() => {
    stopUnsavedGuard();
    if (sortCtrl?.destroy) sortCtrl.destroy();
  });

  const confirmDiscard = async () => {
    if (!activeFile?.dirty) return true;
    return confirmDialog({ title: t('common.unsavedChanges'), message: t('filesUnsavedWarn'), danger: true });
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
    openModal({
      title,
      size: 'sm',
      bodyHTML: `<div class="field"><label for="fm-dest-in">${esc(t('filesDestLabel'))}</label><input class="input mono" id="fm-dest-in" value="${esc(defaultVal)}" /></div>`,
      footerHTML: `<button type="button" class="btn btn-primary" id="fm-dest-go">${esc(actionLabel)}</button>`,
      onMount: (root, close) => {
        root.querySelector('#fm-dest-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            const dest = root.querySelector('#fm-dest-in').value.trim();
            if (!dest) return;
            await onSubmit(dest, close);
          })
        );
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
    const modeVal = String(info?.mode || '0644');
    openModal({
      title: t('files.chmodTitle', { name: info?.name || filePath }),
      size: 'sm',
      bodyHTML: `<div class="stack-v">
        <div class="table-wrap"><table class="responsive-table">
          <tbody>
            <tr><th class="text-xs">${esc(t('files.statMode'))}</th><td class="mono text-xs">${esc(modeVal)}</td></tr>
            <tr><th class="text-xs">${esc(t('files.statSize'))}</th><td class="num text-xs">${formatBytes(info?.size_bytes || 0)}</td></tr>
            <tr><th class="text-xs">${esc(t('files.statMtime'))}</th><td class="num text-xs">${info?.mod_time ? formatTime(info.mod_time, ctx.lang()) : '-'}</td></tr>
            ${info?.owner ? `<tr><th class="text-xs">${esc(t('files.statOwner'))}</th><td class="mono text-xs">${esc(info.owner)}</td></tr>` : ''}
            ${info?.group ? `<tr><th class="text-xs">${esc(t('files.statGroup'))}</th><td class="mono text-xs">${esc(info.group)}</td></tr>` : ''}
          </tbody>
        </table></div>
        <div class="field">
          <label for="fm-chmod-in">${esc(t('files.chmodMode'))}</label>
          <input class="input mono" id="fm-chmod-in" value="${esc(modeVal)}" maxlength="4" placeholder="0644"${info?.protected ? ' disabled' : ''} />
        </div>
      </div>`,
      footerHTML: `<button type="button" class="btn btn-primary" id="fm-chmod-save"${info?.protected ? ' disabled' : ''}>${esc(t('save'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#fm-chmod-save')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            const mode = root.querySelector('#fm-chmod-in').value.trim();
            try {
              await keelAPI.fileChmod({ root: curRoot, path: filePath, mode });
              toast(t('files.chmodSaved'), 'ok');
              close();
              await renderDir();
            } catch (err) {
              toast(err.message, 'error');
            }
          })
        );
      },
    });
  };

  const openExtractModal = (filePath) => {
    const defaultDest = curDir || '';
    openModal({
      title: `${t('filesExtract')}: ${filePath}`,
      size: 'sm',
      bodyHTML: `<div class="field"><label for="fm-ext-dest">${esc(t('filesExtractDest'))}</label><input class="input mono" id="fm-ext-dest" value="${esc(defaultDest)}" placeholder="." /></div>`,
      footerHTML: `<button type="button" class="btn btn-primary" id="fm-ext-go">${esc(t('filesExtract'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#fm-ext-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            try {
              const dest = root.querySelector('#fm-ext-dest').value.trim();
              await keelAPI.fileExtract({ root: curRoot, path: filePath, dest });
              toast(filePath, 'ok');
              close();
              await renderDir();
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  };

  const openTrashModal = async () => {
    let items = [];
    try {
      const resp = await keelAPI.fileTrash(curRoot, ctx.scope.signal);
      items = Array.isArray(resp) ? resp : asArray(resp?.items);
    } catch (err) { toast(err.message, 'error'); return; }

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
    openModal({
      title: t('filesRemoteFetch'),
      size: 'sm',
      bodyHTML: `
        <div class="field"><label for="fm-url">${esc(t('filesRemoteURL'))}</label><input class="input mono" id="fm-url" placeholder="https://example.com/archive.tar.gz" /></div>
        <div class="field"><label for="fm-fetch-dest">${esc(t('filesRemoteDest'))}</label><input class="input mono" id="fm-fetch-dest" value="${esc(curDir)}" placeholder="downloads/file.tar.gz" /></div>
      `,
      footerHTML: `<button type="button" class="btn btn-primary" id="fm-fetch-go">${esc(t('download'))}</button>`,
      onMount: (root, close) => {
        root.querySelector('#fm-fetch-go')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            const url = root.querySelector('#fm-url').value.trim();
            const dest = root.querySelector('#fm-fetch-dest').value.trim();
            if (!url) return;
            try {
              await keelAPI.fileFetch({ root: curRoot, url, dest });
              toast(dest || url, 'ok');
              close();
              await renderDir();
            } catch (err) { toast(err.message, 'error'); }
          })
        );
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

  const renderDir = async () => {
    if (sortCtrl?.destroy) {
      sortCtrl.destroy();
      sortCtrl = null;
    }
    const entries = asArray(await keelAPI.fileList(curRoot, curDir, ctx.scope.signal));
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
      <div class="page-header">
        <div>
          <h2 class="page-title">${esc(t('filesTitle'))}</h2>
          <p class="page-sub">${esc(t('pageSub_files'))}</p>
        </div>
        <div class="toolbar-inline">
          <select class="select toolbar-select mono" id="fm-root" aria-label="${esc(t('files.rootsLabel'))}">
            ${roots.map((r) => { const v = typeof r === 'string' ? r : r.id || r.name || ''; const lbl = typeof r === 'string' ? r : r.label || v; return `<option value="${esc(v)}"${v === curRoot ? ' selected' : ''}>${esc(lbl)}</option>`; }).join('')}
          </select>
          <button type="button" class="btn btn-sm" id="fm-fetch">${icon('download', 13)}<span>${esc(t('filesRemoteFetch'))}</span></button>
          <button type="button" class="btn btn-sm" id="fm-trash">${icon('trash', 13)}<span>${esc(t('files.trashTitle'))}</span></button>
          <button type="button" class="btn btn-sm" id="fm-new-file">${icon('filePlus', 13)}<span>${esc(t('filesNewFile'))}</span></button>
          <button type="button" class="btn btn-sm btn-primary" id="fm-new-dir">${icon('folderPlus', 13)}<span>${esc(t('filesNewFolder'))}</span></button>
        </div>
      </div>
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
      if (inSearchMode) {
        await openFile(itemBtn.dataset.fp);
        return;
      }
      if (!(await confirmDiscard())) return;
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
      openDestModal(t('filesBatchCopy'), t('filesBatchCopy'), curDir, async (dest, close) => {
        try {
          await keelAPI.fileBatch({ action: 'copy', root: curRoot, paths: [...selected], dest });
          toast(t('files.batchDone'), 'ok');
          selected.clear();
          close();
          await renderDir();
        } catch (err) { toast(err.message, 'error'); }
      });
    });

    el.querySelector('#fm-b-move')?.addEventListener('click', () => {
      openDestModal(t('filesBatchMove'), t('filesBatchMove'), curDir, async (dest, close) => {
        try {
          await keelAPI.fileBatch({ action: 'move', root: curRoot, paths: [...selected], dest });
          toast(t('files.batchDone'), 'ok');
          selected.clear();
          close();
          await renderDir();
        } catch (err) { toast(err.message, 'error'); }
      });
    });

    el.querySelector('#fm-b-zip')?.addEventListener('click', () => {
      const prefix = curDir ? `${curDir}/` : '';
      openModal({
        title: t('filesBatchCompress'),
        size: 'sm',
        bodyHTML: `
          <div class="field"><label for="arc-out">${esc(t('filesArchiveOutLabel'))}</label><input class="input mono" id="arc-out" value="${esc(prefix)}bundle.tar.gz" /></div>
          <div class="field"><label for="arc-fmt">${esc(t('filesArchiveFormat'))}</label><select class="select" id="arc-fmt"><option value=".tar.gz">.tar.gz</option><option value=".zip">.zip</option></select></div>
        `,
        footerHTML: `<button type="button" class="btn btn-primary" id="arc-go">${esc(t('filesBatchCompress'))}</button>`,
        onMount: (root, close) => {
          const outIn = root.querySelector('#arc-out');
          root.querySelector('#arc-fmt')?.addEventListener('change', (e) => {
            const base = outIn.value.replace(/\.(tar\.gz|tgz|zip)$/i, '') || 'bundle';
            outIn.value = base + e.target.value;
          });
          root.querySelector('#arc-go')?.addEventListener('click', (e) =>
            withBusy(e.currentTarget, async () => {
              try {
                const output = outIn.value.trim();
                await keelAPI.fileArchive({ root: curRoot, paths: [...selected], output });
                toast(output, 'ok');
                selected.clear();
                close();
                await renderDir();
              } catch (err) { toast(err.message, 'error'); }
            })
          );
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
        const f = files[i];
        uploadQueue[i].status = 'uploading';
        paintUploadQueue();
        const fd = new FormData();
        fd.append('root', curRoot);
        fd.append('path', curDir);
        fd.append('file', f);
        try {
          await uploadFileWithProgress(fd, (pct) => {
            uploadQueue[i].pct = pct;
            paintUploadQueue();
          });
          uploadQueue[i].pct = 100;
          uploadQueue[i].status = 'done';
          doneCount++;
        } catch (err) {
          uploadQueue[i].status = 'error';
          uploadQueue[i].err = err.message;
        }
        paintUploadQueue();
      }
      if (doneCount > 0) {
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
      openModal({
        title: t('files.createDirTitle'),
        size: 'sm',
        bodyHTML: `<div class="field"><label for="md-name">${esc(t('files.colName'))}</label><input class="input mono" id="md-name" placeholder="new-folder" /></div>`,
        footerHTML: `<button type="button" class="btn btn-primary" id="md-ok">${esc(t('create'))}</button>`,
        onMount: (root, close) => {
          root.querySelector('#md-ok')?.addEventListener('click', (e) =>
            withBusy(e.currentTarget, async () => {
              const name = root.querySelector('#md-name').value.trim();
              if (!name) return;
              const target = curDir ? `${curDir}/${name}` : name;
              try { await keelAPI.fileMkdir({ root: curRoot, path: target }); toast(target, 'ok'); close(); await renderDir(); }
              catch (err) { toast(err.message, 'error'); }
            })
          );
        },
      });
    });

    el.querySelector('#fm-new-file')?.addEventListener('click', () => {
      openModal({
        title: t('files.createFileTitle'),
        size: 'sm',
        bodyHTML: `<div class="field"><label for="mf-name">${esc(t('files.colName'))}</label><input class="input mono" id="mf-name" placeholder="notes.txt" /></div>`,
        footerHTML: `<button type="button" class="btn btn-primary" id="mf-ok">${esc(t('create'))}</button>`,
        onMount: (root, close) => {
          root.querySelector('#mf-ok')?.addEventListener('click', (e) =>
            withBusy(e.currentTarget, async () => {
              const name = root.querySelector('#mf-name').value.trim();
              if (!name) return;
              const target = curDir ? `${curDir}/${name}` : name;
              try { await keelAPI.fileSave({ root: curRoot, path: target, content: '' }); close(); await renderDir(); await openFile(target); }
              catch (err) { toast(err.message, 'error'); }
            })
          );
        },
      });
    });

    const runSearch = async () => {
      const q = el.querySelector('#fm-search').value.trim();
      if (!q) return renderDir();
      try {
        const hits = asArray(await keelAPI.fileSearch(curRoot, q, curDir, ctx.scope.signal));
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
    try {
      const f = await keelAPI.fileContent(curRoot, filePath, ctx.scope.signal);
      activeFile = { path: f.path || filePath, sha256: f.sha256 || '', content: f.content || '', dirty: false };
      const dlURL = keelAPI.fileDownloadURL(curRoot, activeFile.path);
      const dlName = String(activeFile.path).split('/').pop() || 'download';
      const isArc = isArchiveFilename(activeFile.path);
      if (f.binary) {
        ed.innerHTML = `<div class="card"><div class="card-body stack-v"><div class="row-between"><strong class="mono">${esc(activeFile.path)}</strong><div class="row gap-xs">${isArc ? `<button type="button" class="btn btn-sm btn-primary" id="fm-ed-ext">${esc(t('filesExtract'))}</button>` : ''}<button type="button" class="btn btn-sm" id="fm-ed-chmod">${esc(t('files.chmodBtn'))}</button><button type="button" class="btn btn-sm" id="fm-dl-btn">${icon('download', 13)}<span>${esc(t('download'))}</span></button></div></div><div class="badge warn">${esc(t('filesBinaryWarn'))}</div></div></div>`;
        ed.querySelector('#fm-ed-ext')?.addEventListener('click', () => openExtractModal(activeFile.path));
        ed.querySelector('#fm-ed-chmod')?.addEventListener('click', () => openStatChmodModal(activeFile.path));
        ed.querySelector('#fm-dl-btn')?.addEventListener('click', (e) => withBusy(e.currentTarget, () => apiDownload(dlURL, dlName).catch((err) => toast(err.message, 'error'))));
        return;
      }
      ed.innerHTML = `<div class="card"><div class="card-body stack-v">
        <div class="row-between">
          <div class="row gap-xs"><strong class="mono text-sm">${esc(activeFile.path)}</strong><span class="badge mono text-xs">${esc(activeFile.sha256.slice(0, 10))}</span><span class="badge warn" id="fm-dirty" hidden>●</span></div>
          <div class="row gap-xs">
            ${isArc ? `<button type="button" class="btn btn-sm" id="fm-ed-ext">${esc(t('filesExtract'))}</button>` : ''}
            <button type="button" class="btn btn-sm btn-ghost" id="fm-ed-chmod" title="${esc(t('files.chmodBtn'))}">${esc(t('files.chmodBtn'))}</button>
            <button type="button" class="btn btn-sm btn-ghost" id="fm-dl-btn" aria-label="${esc(t('download'))}" title="${esc(t('download'))}">${icon('download', 13)}</button>
            <button type="button" class="btn btn-sm" id="fm-rename">${esc(t('files.renameBtn'))}</button>
            <button type="button" class="btn btn-sm btn-danger" id="fm-del">${esc(t('delete'))}</button>
            <button type="button" class="btn btn-sm" id="fm-prev">${esc(t('files.previewDiffBtn'))}</button>
            <button type="button" class="btn btn-sm btn-primary" id="fm-save"${f.readonly ? ' disabled' : ''}>${esc(t('files.saveBtn'))}</button>
          </div>
        </div>
        <textarea class="textarea ta-lg mono" id="fm-ta"${f.readonly ? ' readonly' : ''}>${esc(activeFile.content)}</textarea>
        <div class="text-xs subtle">${esc(t('files.editorHint'))}</div>
        <div id="fm-diff"></div>
      </div></div>`;

      const ta = ed.querySelector('#fm-ta');
      const dirtyBadge = ed.querySelector('#fm-dirty');
      const saveBtn = ed.querySelector('#fm-save');
      const doSave = async () => {
        if (!ta || f.readonly) return;
        try {
          const res = await keelAPI.fileSave({ root: curRoot, path: activeFile.path, content: ta.value, expected_sha256: activeFile.sha256 });
          activeFile.content = ta.value;
          activeFile.sha256 = res?.sha256 || activeFile.sha256;
          activeFile.dirty = false;
          dirtyBadge.hidden = true;
          toast(t('files.saved'), 'ok');
        } catch (err) { toast(err.message, 'error'); }
      };

      ed.querySelector('#fm-ed-ext')?.addEventListener('click', () => openExtractModal(activeFile.path));
      ed.querySelector('#fm-ed-chmod')?.addEventListener('click', () => openStatChmodModal(activeFile.path));
      ed.querySelector('#fm-dl-btn')?.addEventListener('click', (e) => withBusy(e.currentTarget, () => apiDownload(dlURL, dlName).catch((err) => toast(err.message, 'error'))));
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
      ed.querySelector('#fm-rename')?.addEventListener('click', () => {
        openModal({
          title: t('files.renameTitle'),
          size: 'sm',
          bodyHTML: `<div class="field"><label for="fr-to">${esc(t('files.newName'))}</label><input class="input mono" id="fr-to" value="${esc(activeFile.path)}" /></div>`,
          footerHTML: `<button type="button" class="btn btn-primary" id="fr-go">${esc(t('save'))}</button>`,
          onMount: (root, close) => {
            root.querySelector('#fr-go')?.addEventListener('click', (e) =>
              withBusy(e.currentTarget, async () => {
                const to = root.querySelector('#fr-to').value.trim();
                try { await keelAPI.fileRename({ root: curRoot, from: activeFile.path, to }); toast(to, 'ok'); close(); activeFile = null; await renderDir(); }
                catch (err) { toast(err.message, 'error'); }
              })
            );
          },
        });
      });
      ed.querySelector('#fm-del')?.addEventListener('click', async () => {
        const ok = await confirmDialog({ title: t('files.deleteConfirm', { name: activeFile.path }), message: t('confirmDeleteReversible'), danger: true });
        if (!ok) return;
        try { await keelAPI.fileDelete(curRoot, activeFile.path); toast(t('common.deleted'), 'ok'); activeFile = null; await renderDir(); }
        catch (err) { toast(err.message, 'error'); }
      });
    } catch (err) { toast(err.message, 'error'); }
  };

  await renderDir();
}
