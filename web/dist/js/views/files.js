// View 9: Jailed File Manager — BT/1Panel parity (multi-select batch ops, Trash, Compress/Extract, Remote Fetch, Diff-before-save).

import { keelAPI } from '../api.js';
import { esc, asArray, openModal, confirmDialog, toast, withBusy, formatBytes, formatTime } from '../core/dom.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { cardHead, emptyState } from '../core/widgets.js';

export function isArchiveFilename(name) {
  const s = String(name || '').toLowerCase();
  return s.endsWith('.tar.gz') || s.endsWith('.tgz') || s.endsWith('.zip');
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

  const confirmDiscard = async () => {
    if (!activeFile?.dirty) return true;
    return confirmDialog({ title: t('confirm'), message: t('filesUnsavedWarn'), danger: true });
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
      title: `${t('filesTrash')} (${items.length})`,
      size: 'lg',
      bodyHTML:
        items.length === 0
          ? emptyState({ iconName: 'trash', title: t('filesTrashEmpty') })
          : `<div class="table-wrap is-cards"><table class="responsive-table">
              <thead><tr><th>${esc(t('colName'))}</th><th>Path</th><th>Size</th><th>Time</th><th>${esc(t('colActions'))}</th></tr></thead>
              <tbody>${items
                .map(
                  (it) => `<tr>
                    <td class="col-primary mono text-xs">${esc(it.name || it.id)}</td>
                    <td class="mono text-xs subtle" data-label="Path">${esc(it.original_path || it.path || '-')}</td>
                    <td class="num text-xs" data-label="Size">${formatBytes(it.size_bytes || 0)}</td>
                    <td class="num text-xs nowrap" data-label="Time">${it.deleted_at ? formatTime(it.deleted_at, ctx.lang()) : '-'}</td>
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

  const renderDir = async () => {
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

    el.innerHTML = `
      <div class="card">
        ${cardHead({
          title: t('filesTitle'),
          subtitle: t('filesSub'),
          actionsHTML: `<div class="toolbar-inline">
            <select class="select toolbar-select mono" id="fm-root">
              ${roots.map((r) => { const v = typeof r === 'string' ? r : r.id || r.name || ''; const lbl = typeof r === 'string' ? r : r.label || v; return `<option value="${esc(v)}"${v === curRoot ? ' selected' : ''}>${esc(lbl)}</option>`; }).join('')}
            </select>
            <button type="button" class="btn btn-sm" id="fm-fetch">${icon('download', 13)}<span>${esc(t('filesRemoteFetch'))}</span></button>
            <button type="button" class="btn btn-sm" id="fm-trash">${icon('trash', 13)}<span>${esc(t('filesTrash'))}</span></button>
            <button type="button" class="btn btn-sm" id="fm-new-file">${icon('filePlus', 13)}<span>${esc(t('filesNewFile'))}</span></button>
            <button type="button" class="btn btn-sm" id="fm-new-dir">${icon('folderPlus', 13)}<span>${esc(t('filesNewFolder'))}</span></button>
          </div>`,
        })}
        <div class="card-body stack-v">
          <div class="row-between">
            <div class="breadcrumbs">${breadcrumbs}</div>
            <div class="toolbar-inline">
              <input type="checkbox" class="file-check" id="fm-sel-all"${entries.length > 0 && selected.size === entries.length ? ' checked' : ''} aria-label="${esc(t('filesSelectAll'))}" title="${esc(t('filesSelectAll'))}" />
              <input class="input toolbar-search" id="fm-search" placeholder="${esc(t('search'))}..." />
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
            <label class="checkbox"><input type="file" id="fm-upload" hidden />${icon('upload', 14)}<span>${esc(t('filesDropHint'))}</span></label>
          </div>
          <div class="split">
            <div class="card p-sm stack-v gap-xs" id="fm-list">
              ${
                entries.length === 0
                  ? emptyState({ iconName: 'files', title: t('filesEmpty') })
                  : entries
                      .map((e) => {
                        const isArc = !e.is_dir && isArchiveFilename(e.name);
                        return `<div class="file-row${activeFile?.path === e.path ? ' active' : ''}">
                          <input type="checkbox" class="file-check" data-sel="${esc(e.path)}"${selected.has(e.path) ? ' checked' : ''} aria-label="${esc(e.name)}" />
                          <button type="button" class="file-item${activeFile?.path === e.path ? ' active' : ''}" data-fp="${esc(e.path)}" data-dir="${e.is_dir ? '1' : '0'}">
                            <span class="file-item-name">${icon(e.is_dir ? 'files' : 'file', 14)}<span>${esc(e.name)}</span></span>
                            <span class="num text-xs subtle">${e.is_dir ? '' : formatBytes(e.size_bytes || 0)}</span>
                          </button>
                          ${isArc ? `<button type="button" class="btn btn-sm btn-ghost" data-ext="${esc(e.path)}" title="${esc(t('filesExtract'))}">${esc(t('filesExtract'))}</button>` : ''}
                        </div>`;
                      })
                      .join('')
              }
            </div>
            <div id="fm-editor">
              ${emptyState({ iconName: 'file', title: t('filesTitle'), desc: t('filesSub') })}
            </div>
          </div>
        </div>
      </div>
    `;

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

    el.querySelectorAll('[data-sel]').forEach((cb) =>
      cb.addEventListener('change', () => {
        if (cb.checked) selected.add(cb.dataset.sel);
        else selected.delete(cb.dataset.sel);
        paintBatchBar();
      })
    );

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
          toast(t('filesBatchCopy'), 'ok');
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
          toast(t('filesBatchMove'), 'ok');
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
          toast(t('filesBatchTrash'), 'ok');
          selected.clear();
          await renderDir();
        } catch (err) { toast(err.message, 'error'); }
      });
    });

    el.querySelector('#fm-fetch')?.addEventListener('click', openFetchModal);
    el.querySelector('#fm-trash')?.addEventListener('click', openTrashModal);

    const doUpload = async (files) => {
      if (!files || !files.length) return;
      const fd = new FormData();
      fd.append('root', curRoot);
      fd.append('path', curDir);
      fd.append('file', files[0]);
      try {
        await keelAPI.fileUpload(fd);
        toast(files[0].name, 'ok');
        await renderDir();
      } catch (err) { toast(err.message, 'error'); }
    };

    const dz = el.querySelector('#fm-drop');
    dz?.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('is-dragover'); });
    dz?.addEventListener('dragleave', () => dz.classList.remove('is-dragover'));
    dz?.addEventListener('drop', (e) => { e.preventDefault(); dz.classList.remove('is-dragover'); doUpload(e.dataTransfer?.files); });
    el.querySelector('#fm-upload')?.addEventListener('change', (e) => doUpload(e.target.files));

    el.querySelector('#fm-new-dir')?.addEventListener('click', () => {
      openModal({
        title: t('filesNewFolder'),
        size: 'sm',
        bodyHTML: `<div class="field"><label>${esc(t('colName'))}</label><input class="input mono" id="md-name" placeholder="new-folder" /></div>`,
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
        title: t('filesNewFile'),
        size: 'sm',
        bodyHTML: `<div class="field"><label>${esc(t('colName'))}</label><input class="input mono" id="mf-name" placeholder="notes.txt" /></div>`,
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
        const listEl = el.querySelector('#fm-list');
        listEl.innerHTML = hits.length === 0
          ? emptyState({ iconName: 'search', title: t('noResults') })
          : hits.map((h) => `<button type="button" class="file-item" data-fp="${esc(h.path)}" data-dir="0"><span class="file-item-name">${icon('file', 13)}<span>${esc(h.path)}</span></span><span class="num text-xs subtle">${h.line ? ':' + esc(h.line) : ''}</span></button>`).join('');
        listEl.querySelectorAll('.file-item').forEach((b) => b.addEventListener('click', () => openFile(b.dataset.fp)));
      } catch (err) { toast(err.message, 'error'); }
    };
    el.querySelector('#fm-search-go')?.addEventListener('click', runSearch);
    el.querySelector('#fm-search')?.addEventListener('keydown', (e) => { if (e.key === 'Enter') runSearch(); });

    el.querySelectorAll('[data-ext]').forEach((b) =>
      b.addEventListener('click', (e) => { e.stopPropagation(); openExtractModal(b.dataset.ext); })
    );

    el.querySelectorAll('#fm-list .file-item').forEach((b) =>
      b.addEventListener('click', async () => {
        if (!(await confirmDiscard())) return;
        if (b.dataset.dir === '1') {
          curDir = b.dataset.fp;
          activeFile = null;
          selected.clear();
          await renderDir();
        } else {
          await openFile(b.dataset.fp);
        }
      })
    );
  };

  const openFile = async (filePath) => {
    const ed = el.querySelector('#fm-editor');
    if (!ed) return;
    try {
      const f = await keelAPI.fileContent(curRoot, filePath, ctx.scope.signal);
      activeFile = { path: f.path || filePath, sha256: f.sha256 || '', content: f.content || '', dirty: false };
      const dlURL = keelAPI.fileDownloadURL(curRoot, activeFile.path);
      const isArc = isArchiveFilename(activeFile.path);
      if (f.binary) {
        ed.innerHTML = `<div class="stack-v"><div class="row-between"><strong class="mono">${esc(activeFile.path)}</strong><div class="row gap-xs">${isArc ? `<button type="button" class="btn btn-sm btn-primary" id="fm-ed-ext">${esc(t('filesExtract'))}</button>` : ''}<a class="btn btn-sm" href="${esc(dlURL)}" download>${icon('download', 13)}<span>${esc(t('download'))}</span></a></div></div><div class="badge warn">${esc(t('filesBinaryWarn'))}</div></div>`;
        ed.querySelector('#fm-ed-ext')?.addEventListener('click', () => openExtractModal(activeFile.path));
        return;
      }
      ed.innerHTML = `<div class="stack-v">
        <div class="row-between">
          <div class="row gap-xs"><strong class="mono text-sm">${esc(activeFile.path)}</strong><span class="badge mono text-xs">${esc(activeFile.sha256.slice(0, 10))}</span><span class="badge warn" id="fm-dirty" hidden>●</span></div>
          <div class="row gap-xs">
            ${isArc ? `<button type="button" class="btn btn-sm" id="fm-ed-ext">${esc(t('filesExtract'))}</button>` : ''}
            <a class="btn btn-sm btn-ghost" href="${esc(dlURL)}" download>${icon('download', 13)}</a>
            <button type="button" class="btn btn-sm" id="fm-rename">${esc(t('edit'))}</button>
            <button type="button" class="btn btn-sm btn-danger" id="fm-del">${esc(t('delete'))}</button>
            <button type="button" class="btn btn-sm" id="fm-prev">${esc(t('previewDiff'))}</button>
            <button type="button" class="btn btn-sm btn-primary" id="fm-save"${f.readonly ? ' disabled' : ''}>${esc(t('save'))}</button>
          </div>
        </div>
        <textarea class="textarea ta-lg" id="fm-ta"${f.readonly ? ' readonly' : ''}>${esc(activeFile.content)}</textarea>
        <div id="fm-diff"></div>
      </div>`;

      ed.querySelector('#fm-ed-ext')?.addEventListener('click', () => openExtractModal(activeFile.path));
      const ta = ed.querySelector('#fm-ta');
      const dirtyBadge = ed.querySelector('#fm-dirty');
      ta?.addEventListener('input', () => {
        activeFile.dirty = ta.value !== activeFile.content;
        dirtyBadge.hidden = !activeFile.dirty;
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
      ed.querySelector('#fm-save')?.addEventListener('click', (e) =>
        withBusy(e.currentTarget, async () => {
          try {
            const res = await keelAPI.fileSave({ root: curRoot, path: activeFile.path, content: ta.value, expected_sha256: activeFile.sha256 });
            activeFile.content = ta.value;
            activeFile.sha256 = res?.sha256 || activeFile.sha256;
            activeFile.dirty = false;
            dirtyBadge.hidden = true;
            toast(activeFile.path, 'ok');
          } catch (err) { toast(err.message, 'error'); }
        })
      );
      ed.querySelector('#fm-rename')?.addEventListener('click', () => {
        openModal({
          title: activeFile.path,
          size: 'sm',
          bodyHTML: `<div class="field"><label>${esc(t('filesDestLabel'))}</label><input class="input mono" id="fr-to" value="${esc(activeFile.path)}" /></div>`,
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
        const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: activeFile.path }), message: t('confirmDeleteReversible'), danger: true });
        if (!ok) return;
        try { await keelAPI.fileDelete(curRoot, activeFile.path); toast(activeFile.path, 'ok'); activeFile = null; await renderDir(); }
        catch (err) { toast(err.message, 'error'); }
      });
    } catch (err) { toast(err.message, 'error'); }
  };

  await renderDir();
}
