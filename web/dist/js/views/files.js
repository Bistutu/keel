// View 9: Jailed File Manager — Roots, breadcrumbs, search, upload dropzone, CRUD, Diff-before-save & SHA-256 conflict check.

import { keelAPI } from '../api.js';
import { esc, asArray, openModal, confirmDialog, toast, withBusy, formatBytes } from '../core/dom.js';
import { renderDiff, bindDiffControls } from '../core/diff.js';
import { icon } from '../icons.js';
import { cardHead, emptyState } from '../core/widgets.js';

export async function mount(el, ctx) {
  const t = ctx.t;
  const rootsResp = await keelAPI.fileRoots(ctx.scope.signal).catch(() => null);
  const roots = asArray(rootsResp).length ? asArray(rootsResp) : [{ name: 'data', path: '' }];
  let curRoot = ctx.route.params?.root || (typeof roots[0] === 'string' ? roots[0] : roots[0].id || roots[0].name || '');
  let curDir = ctx.route.params?.path || '';
  let activeFile = null; // { path, sha256, content, dirty }

  const confirmDiscard = async () => {
    if (!activeFile?.dirty) return true;
    return confirmDialog({ title: t('confirm'), message: t('filesUnsavedWarn'), danger: true });
  };

  const renderDir = async () => {
    const entries = asArray(await keelAPI.fileList(curRoot, curDir, ctx.scope.signal));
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
          actionsHTML: `
            <select class="select toolbar-select mono" id="fm-root">
              ${roots.map((r) => { const v = typeof r === 'string' ? r : r.id || r.name || ''; const lbl = typeof r === 'string' ? r : r.label || v; return `<option value="${esc(v)}"${v === curRoot ? ' selected' : ''}>${esc(lbl)}</option>`; }).join('')}
            </select>
            <button type="button" class="btn btn-sm" id="fm-new-file">${icon('filePlus', 13)}<span>${esc(t('filesNewFile'))}</span></button>
            <button type="button" class="btn btn-sm" id="fm-new-dir">${icon('folderPlus', 13)}<span>${esc(t('filesNewFolder'))}</span></button>
          `,
        })}
        <div class="card-body stack-v">
          <div class="row-between">
            <div class="breadcrumbs">${breadcrumbs}</div>
            <div class="toolbar-inline">
              <input class="input toolbar-search" id="fm-search" placeholder="${esc(t('search'))}..." />
              <button type="button" class="btn btn-sm" id="fm-search-go" aria-label="${esc(t('search'))}">${icon('search', 13)}</button>
            </div>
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
                      .map(
                        (e) => `<button type="button" class="file-item${activeFile?.path === e.path ? ' active' : ''}" data-fp="${esc(e.path)}" data-dir="${e.is_dir ? '1' : '0'}">
                          <span class="file-item-name">${icon(e.is_dir ? 'files' : 'file', 14)}<span>${esc(e.name)}</span></span>
                          <span class="num text-xs subtle">${e.is_dir ? '' : formatBytes(e.size_bytes || 0)}</span>
                        </button>`
                      )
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
      await renderDir();
    });

    el.querySelectorAll('[data-crumb]').forEach((b) =>
      b.addEventListener('click', async () => {
        if (!(await confirmDiscard())) return;
        curDir = b.dataset.crumb;
        activeFile = null;
        await renderDir();
      })
    );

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
        bodyHTML: `<div class="field"><label>Name</label><input class="input mono" id="md-name" placeholder="new-folder" /></div>`,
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
        bodyHTML: `<div class="field"><label>Name</label><input class="input mono" id="mf-name" placeholder="notes.txt" /></div>`,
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

    el.querySelectorAll('#fm-list .file-item').forEach((b) =>
      b.addEventListener('click', async () => {
        if (!(await confirmDiscard())) return;
        if (b.dataset.dir === '1') {
          curDir = b.dataset.fp;
          activeFile = null;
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
      if (f.binary) {
        ed.innerHTML = `<div class="stack-v"><div class="row-between"><strong class="mono">${esc(activeFile.path)}</strong><a class="btn btn-sm" href="${esc(dlURL)}" download>${icon('download', 13)}<span>${esc(t('download'))}</span></a></div><div class="badge warn">${esc(t('filesBinaryWarn'))}</div></div>`;
        return;
      }
      ed.innerHTML = `<div class="stack-v">
        <div class="row-between">
          <div class="row gap-xs"><strong class="mono text-sm">${esc(activeFile.path)}</strong><span class="badge mono text-xs">${esc(activeFile.sha256.slice(0, 10))}</span><span class="badge warn" id="fm-dirty" hidden>●</span></div>
          <div class="row gap-xs">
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
          bodyHTML: `<div class="field"><label>New Path</label><input class="input mono" id="fr-to" value="${esc(activeFile.path)}" /></div>`,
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
