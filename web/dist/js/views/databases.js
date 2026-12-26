// View 16: Databases — Pure-stdlib CLI drivers (MySQL/MariaDB/PostgreSQL/Redis/SQLite),
// vaulted connections, schema browser, dumps, scoped user creation, and SQL query workbench.

import { keelAPI } from '../api.js';
import {
  esc,
  asArray,
  openModal,
  formModal,
  confirmDialog,
  toast,
  withBusy,
  setFieldError,
  formatBytes,
  badgeForStatus,
  registerCopyPayload,
  bindCopyHandlers,
  prefersReducedMotion,
  wireTablist,
} from '../core/dom.js';
import { icon } from '../icons.js';
import { tabsBar, emptyState, skeletonView, createOverflowMenu, downloadTextFile } from '../core/widgets.js';

const DEFAULT_PORTS = {
  mysql: 3306,
  mariadb: 3306,
  postgres: 5432,
  redis: 6379,
  sqlite: 0,
};

const DRIVER_LABELS = ['mysql', 'mariadb', 'psql', 'redis-cli', 'sqlite3', 'mysqldump', 'pg_dump'];
const DB_CLI_INSTALL_CMD = 'apt install default-mysql-client postgresql-client redis-tools sqlite3';
const HISTORY_MAX = 20;
const HISTORY_KEY_PREFIX = 'keel.db.queryHistory.';

function isNumericCell(val) {
  if (typeof val === 'number') return Number.isFinite(val);
  if (typeof val === 'string') {
    const s = val.trim();
    return s.length > 0 && /^-?\d+(?:\.\d+)?$/.test(s);
  }
  return false;
}

function loadQueryHistory(connID) {
  if (!connID) return [];
  try {
    const raw = localStorage.getItem(HISTORY_KEY_PREFIX + connID);
    const parsed = JSON.parse(raw || '[]');
    return Array.isArray(parsed) ? parsed.filter((x) => typeof x === 'string' && x.trim()).slice(0, HISTORY_MAX) : [];
  } catch {
    return [];
  }
}

function saveQueryHistory(connID, sql) {
  const q = String(sql || '').trim();
  if (!connID || !q) return [];
  const next = [q, ...loadQueryHistory(connID).filter((x) => x !== q)].slice(0, HISTORY_MAX);
  try {
    localStorage.setItem(HISTORY_KEY_PREFIX + connID, JSON.stringify(next));
  } catch { /* ignore quota errors */ }
  return next;
}

function clearQueryHistory(connID) {
  if (!connID) return;
  try {
    localStorage.removeItem(HISTORY_KEY_PREFIX + connID);
  } catch { /* ignore */ }
}

function toCSV(cols, rows) {
  const cell = (v) => {
    const s = String(v ?? '');
    if (/[",\r\n]/.test(s)) return `"${s.replaceAll('"', '""')}"`;
    return s;
  };
  const lines = [cols.map(cell).join(',')];
  for (const row of rows) {
    lines.push(asArray(row).map(cell).join(','));
  }
  return lines.join('\r\n') + '\r\n';
}

function toJSONRows(cols, rows) {
  const objs = rows.map((row) => {
    const arr = asArray(row);
    const o = {};
    cols.forEach((c, i) => { o[c] = arr[i]; });
    return o;
  });
  return JSON.stringify(objs, null, 2) + '\n';
}

export async function mount(el, ctx) {
  const t = ctx.t;
  let drivers = {};
  let conns = [];
  let activeConnID = ctx.route.id || '';
  let activeTab = 'dbs';
  let selectedDB = '';
  let dbs = [];
  let tables = [];
  let lastQueryResult = null;
  let allowWrite = false;
  let queryText = '';
  let connMenus = [];
  let dbRowMenus = [];
  let expTabsCleanup = null;
  let exploreGen = 0;
  let initSkelTimer = null;

  const destroyConnMenus = () => {
    while (connMenus.length) {
      const m = connMenus.pop();
      try { m.destroy(); } catch { /* ignore */ }
    }
  };
  const destroyDBRowMenus = () => {
    while (dbRowMenus.length) {
      const m = dbRowMenus.pop();
      try { m.destroy(); } catch { /* ignore */ }
    }
  };
  const destroyExpTabs = () => {
    if (typeof expTabsCleanup === 'function') {
      expTabsCleanup();
      expTabsCleanup = null;
    }
  };
  const clearInitSkel = () => {
    if (initSkelTimer !== null) {
      clearTimeout(initSkelTimer);
      initSkelTimer = null;
    }
  };

  ctx.scope.onCleanup(() => {
    clearInitSkel();
    destroyConnMenus();
    destroyDBRowMenus();
    destroyExpTabs();
  });

  // Persistent split layout: connection list and explorer pane update independently without whole-view wipes.
  el.innerHTML = `<div class="stack-v">
    <header class="page-header">
      <div>
        <h1 class="page-title">${esc(t('dbTitle'))}</h1>
        <p class="page-subtitle">${esc(t('pageSub_databases'))}</p>
      </div>
      <div class="page-actions" id="db-page-actions"></div>
    </header>
    <div id="db-list-container"></div>
    <div id="db-explorer-container"></div>
  </div>`;

  const actionsEl = el.querySelector('#db-page-actions');
  const listContainer = el.querySelector('#db-list-container');
  const explorerContainer = el.querySelector('#db-explorer-container');

  const getActiveConn = () => conns.find((c) => c.id === activeConnID) || null;

  // Update active connection visual indicator in place so #db-list-container .stack-row DOM identity is preserved.
  const syncActiveConnectionHighlight = () => {
    if (!listContainer) return;
    listContainer.querySelectorAll('.stack-row[data-conn-row]').forEach((row) => {
      const isSelected = Boolean(activeConnID && row.dataset.connRow === activeConnID);
      row.classList.toggle('active', isSelected);
      const badge = row.querySelector('[data-db-active-badge]');
      if (badge) badge.hidden = !isSelected;
      const expBtn = row.querySelector('[data-db-exp]');
      if (expBtn) expBtn.setAttribute('aria-pressed', isSelected ? 'true' : 'false');
    });
  };

  const loadList = async () => {
    const [drvResp, listResp] = await Promise.all([
      keelAPI.dbDrivers(ctx.scope.signal).catch(() => ({})),
      keelAPI.dbConnections(ctx.scope.signal).catch(() => []),
    ]);
    if (ctx.scope.signal.aborted) return;
    drivers = drvResp && typeof drvResp === 'object' ? drvResp : {};
    conns = asArray(listResp);
    if (activeConnID && !conns.some((c) => c.id === activeConnID)) {
      activeConnID = '';
      selectedDB = '';
      dbs = [];
      tables = [];
    }
  };

  const loadDBs = async (connID) => {
    try {
      dbs = asArray(await keelAPI.listDBs(connID, ctx.scope.signal));
    } catch (err) {
      if (err?.name === 'AbortError' || ctx.scope.signal.aborted) return;
      dbs = [];
      toast(err.message, 'error');
    }
  };

  const loadTables = async (connID, dbName) => {
    selectedDB = dbName;
    try {
      tables = asArray(await keelAPI.listDBTables(connID, dbName, ctx.scope.signal));
    } catch (err) {
      if (err?.name === 'AbortError' || ctx.scope.signal.aborted) return;
      tables = [];
      toast(err.message, 'error');
    }
  };

  const openConnModal = (existing) => {
    const c = existing || {
      name: '',
      engine: 'mysql',
      host: '127.0.0.1',
      port: 3306,
      username: 'root',
      database: '',
      file_path: '',
      tls: false,
      notes: '',
    };
    const isSQLite = c.engine === 'sqlite';
    formModal({
      title: existing ? t('db.editConn') : t('dbAddConn'),
      size: 'md',
      submitLabel: t('save'),
      cancelLabel: t('cancel'),
      initialFocus: '#db-name',
      bodyHTML: `
        <div class="form-row">
          <div class="field"><label for="db-name">${esc(t('db.connName'))}</label><input class="input" id="db-name" name="name" value="${esc(c.name)}" placeholder="primary-mysql" required /></div>
          <div class="field"><label for="db-engine">${esc(t('db.connDriver'))}</label><select class="select" id="db-engine" name="engine">
            ${Object.keys(DEFAULT_PORTS).map((eng) => `<option value="${eng}"${c.engine === eng ? ' selected' : ''}>${eng}</option>`).join('')}
          </select></div>
        </div>
        <div id="db-net-fields"${isSQLite ? ' hidden' : ''}>
          <div class="form-row">
            <div class="field"><label for="db-host">${esc(t('db.connHost'))}</label><input class="input mono" id="db-host" name="host" value="${esc(c.host || '127.0.0.1')}" /></div>
            <div class="field"><label for="db-port">${esc(t('db.connPort'))}</label><input class="input num" type="number" id="db-port" name="port" value="${esc(c.port || DEFAULT_PORTS[c.engine] || 3306)}" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label for="db-user">${esc(t('db.connUser'))}</label><input class="input mono" id="db-user" name="username" value="${esc(c.username || '')}" /></div>
            <div class="field"><label for="db-pass">${esc(t('db.connPassword'))}</label><input class="input mono" type="password" id="db-pass" name="password" placeholder="${esc(existing ? t('dbPasswordHint') : '')}" autocomplete="new-password" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label for="db-default">${esc(t('db.connDB'))}</label><input class="input mono" id="db-default" name="database" value="${esc(c.database || '')}" placeholder="app" /></div>
            <div class="field"><label class="checkbox mt-md"><input type="checkbox" id="db-tls"${c.tls ? ' checked' : ''} /> ${esc(t('db.connTLS'))}</label></div>
          </div>
        </div>
        <div id="db-file-fields"${isSQLite ? '' : ' hidden'}>
          <div class="field"><label for="db-fpath">${esc(t('plan.driftColPath'))} (SQLite)</label><input class="input mono" id="db-fpath" name="file_path" value="${esc(c.file_path || '')}" placeholder="/var/lib/app/data.sqlite" /></div>
        </div>
        <div class="field"><label for="db-notes">${esc(t('common.summary'))}</label><input class="input" id="db-notes" name="notes" value="${esc(c.notes || '')}" /></div>
      `,
      onOpen: ({ form }) => {
        const engSel = form.querySelector('#db-engine');
        const netWrap = form.querySelector('#db-net-fields');
        const fileWrap = form.querySelector('#db-file-fields');
        const portIn = form.querySelector('#db-port');
        engSel?.addEventListener('change', () => {
          const eng = engSel.value;
          const sqlite = eng === 'sqlite';
          if (netWrap) netWrap.hidden = sqlite;
          if (fileWrap) fileWrap.hidden = !sqlite;
          if (!sqlite && !existing && portIn) portIn.value = String(DEFAULT_PORTS[eng] || 3306);
        });
      },
      onSubmit: async ({ form, setFieldError: setErr }) => {
        const nameEl = form.querySelector('#db-name');
        const fpathEl = form.querySelector('#db-fpath');
        const eng = form.querySelector('#db-engine').value;
        const name = nameEl.value.trim();
        const filePath = eng === 'sqlite' ? fpathEl.value.trim() : '';
        let ok = true;
        if (!name) {
          setErr(nameEl, t('common.required'));
          ok = false;
        }
        if (eng === 'sqlite' && !filePath) {
          setErr(fpathEl, t('common.required'));
          ok = false;
        }
        if (!ok) return false;

        const body = {
          name,
          engine: eng,
          host: eng === 'sqlite' ? '' : form.querySelector('#db-host').value.trim(),
          port: eng === 'sqlite' ? 0 : Number(form.querySelector('#db-port').value) || DEFAULT_PORTS[eng] || 0,
          username: eng === 'sqlite' ? '' : form.querySelector('#db-user').value.trim(),
          database: eng === 'sqlite' ? '' : form.querySelector('#db-default').value.trim(),
          file_path: filePath,
          tls: eng === 'sqlite' ? false : form.querySelector('#db-tls').checked,
          notes: form.querySelector('#db-notes').value.trim(),
        };
        const pw = form.querySelector('#db-pass')?.value || '';
        if (pw) body.password = pw;
        if (existing?.id) body.id = existing.id;

        await keelAPI.saveDBConnection(body, Boolean(existing));
        toast(t('db.connSaved'), 'ok');
        await loadList();
        paintConnections();
        if (activeConnID) paintExplorerShell();
        return true;
      },
    });
  };

  // Horizontal-scroll SQL result grid (never .responsive-table so arbitrary columns never scramble on mobile).
  const renderQueryResultHTML = (res) => {
    if (!res) return `<div class="text-xs subtle">${esc(t('dbQueryEmpty'))}</div>`;
    const cols = asArray(res.columns);
    const rows = asArray(res.rows);
    if (res.raw && cols.length === 0) {
      return `<pre class="code-block">${esc(res.raw)}</pre>`;
    }
    const numericCols = cols.map((_, ci) => {
      let seen = false;
      for (const row of rows) {
        const val = asArray(row)[ci];
        if (val === null || val === undefined) continue;
        if (!isNumericCell(val)) return false;
        seen = true;
      }
      return seen;
    });
    const nullLabel = esc(t('dbNullValue'));
    return `<div class="table-wrap sql-result-wrap"><table>
      <thead><tr>${cols.map((c, ci) => `<th class="mono${numericCols[ci] ? ' num' : ''}">${esc(c)}</th>`).join('')}</tr></thead>
      <tbody>${
        rows.length === 0
          ? `<tr><td colspan="${Math.max(1, cols.length)}" class="empty-cell">${emptyState({ iconName: 'database', title: t('dbQueryEmpty') })}</td></tr>`
          : rows
              .map(
                (row) =>
                  `<tr>${asArray(row)
                    .map((v, ci) => {
                      if (v === null || v === undefined) {
                        return `<td class="mono text-xs"><span class="null-val">${nullLabel}</span></td>`;
                      }
                      const numCls = numericCols[ci] || isNumericCell(v) ? ' num' : '';
                      return `<td class="mono text-xs${numCls}">${esc(v)}</td>`;
                    })
                    .join('')}</tr>`
              )
              .join('')
      }</tbody>
    </table></div>`;
  };

  const renderQueryMetaHTML = (res) => {
    if (!res) return '';
    const cols = asArray(res.columns);
    const rows = asArray(res.rows);
    const count = res.row_count ?? rows.length;
    const exportBtns = cols.length > 0 && rows.length > 0
      ? `<button type="button" class="btn btn-sm" id="dq-exp-csv">${icon('download', 12)}<span>${esc(t('db.queryExportCSV'))}</span></button>
         <button type="button" class="btn btn-sm" id="dq-exp-json">${icon('download', 12)}<span>${esc(t('db.queryExportJSON'))}</span></button>`
      : '';
    return `<div class="row gap-xs">
      <span class="badge num">${esc(t('db.queryRowsCount', { n: count }))} · ${esc(t('db.queryDuration', { ms: res.duration_ms || 0 }))}${res.dry_run ? ` · ${esc(t('dryRunBadge'))}` : ''}</span>
      ${exportBtns}
    </div>`;
  };

  const renderHistoryOptionsHTML = (connID) => {
    const hist = loadQueryHistory(connID);
    if (hist.length === 0) {
      return `<option value="">${esc(t('db.queryHistoryEmpty'))}</option>`;
    }
    return `<option value="">${esc(t('db.queryHistory'))} (${hist.length})</option>` +
      hist.map((q, i) => `<option value="${i}">${esc(q.replace(/\s+/g, ' ').slice(0, 72))}</option>`).join('');
  };

  const bindExportButtons = (scopeEl, conn) => {
    scopeEl.querySelector('#dq-exp-csv')?.addEventListener('click', () => {
      const cols = asArray(lastQueryResult?.columns);
      const rows = asArray(lastQueryResult?.rows);
      if (!cols.length) return;
      downloadTextFile(`keel-${conn.name}-query.csv`, toCSV(cols, rows), 'text/csv;charset=utf-8');
      toast(t('db.queryExportCSV'), 'ok');
    });
    scopeEl.querySelector('#dq-exp-json')?.addEventListener('click', () => {
      const cols = asArray(lastQueryResult?.columns);
      const rows = asArray(lastQueryResult?.rows);
      if (!cols.length) return;
      downloadTextFile(`keel-${conn.name}-query.json`, toJSONRows(cols, rows), 'application/json;charset=utf-8');
      toast(t('db.queryExportJSON'), 'ok');
    });
  };

  const renderTablesPaneHTML = () => `<strong class="text-sm">${esc(t('db.tablesTitle'))}${selectedDB ? `: ${esc(selectedDB)}` : ''}</strong>
    ${
      !selectedDB
        ? `<div class="text-xs subtle">${esc(t('dbNoTables'))}</div>`
        : `<div class="table-wrap is-cards"><table class="responsive-table">
            <thead><tr><th>${esc(t('db.colTable'))}</th><th>${esc(t('common.type'))}</th><th>${esc(t('db.colRows'))}</th><th>${esc(t('db.colSize'))}</th></tr></thead>
            <tbody>${
              tables.length === 0
                ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'files', title: t('noResults') })}</td></tr>`
                : tables
                    .map(
                      (tb) => `<tr>
                        <td class="col-primary mono text-xs truncate" title="${esc(tb.name)}">${esc(tb.name)}</td>
                        <td class="text-xs" data-label="${esc(t('common.type'))}">${esc(tb.engine || tb.type || '-')}</td>
                        <td class="num text-xs nowrap" data-label="${esc(t('db.colRows'))}">${esc(tb.rows ?? '-')}</td>
                        <td class="num text-xs nowrap" data-label="${esc(t('db.colSize'))}">${tb.size_bytes ? formatBytes(tb.size_bytes) : '-'}</td>
                      </tr>`
                    )
                    .join('')
            }</tbody>
          </table></div>`
    }`;

  const renderDBsPaneHTML = () => `<div class="row-between">
      <strong class="text-sm num">${esc(t('dbTabDBs'))} (${dbs.length})</strong>
      <button type="button" class="btn btn-sm" id="db-create-btn">${icon('plus', 12)}<span>${esc(t('dbCreateDB'))}</span></button>
    </div>
    <div class="table-wrap is-cards"><table class="responsive-table">
      <thead><tr><th>${esc(t('colName'))}</th><th>${esc(t('db.colSize'))}</th><th>${esc(t('db.colTable'))}</th><th>${esc(t('colActions'))}</th></tr></thead>
      <tbody>${
        dbs.length === 0
          ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'database', title: t('dbNoDBs') })}</td></tr>`
          : dbs
              .map(
                (d, idx) => `<tr>
                  <td class="col-primary mono fw-500 truncate" title="${esc(d.name)}">${esc(d.name)}</td>
                  <td class="num text-xs nowrap" data-label="${esc(t('db.colSize'))}">${d.size_bytes ? formatBytes(d.size_bytes) : '-'}</td>
                  <td class="num text-xs nowrap" data-label="${esc(t('db.colTable'))}">${esc(d.tables ?? '-')}</td>
                  <td class="col-actions"><div class="table-actions">
                    <button type="button" class="btn btn-sm" data-db-tbl="${esc(d.name)}">${esc(t('dbTables'))}</button>
                    <button type="button" class="btn btn-sm" data-db-dump="${esc(d.name)}">${esc(t('dbDump'))}</button>
                    <span data-db-row-more="${idx}"></span>
                  </div></td>
                </tr>`
              )
              .join('')
      }</tbody>
    </table></div>`;

  const paintTablesPane = () => {
    const pane = explorerContainer?.querySelector('#db-tables-pane');
    if (pane) pane.innerHTML = renderTablesPaneHTML();
  };

  const openCreateDBModal = (conn, onCreated) => {
    const isMySQL = conn.engine === 'mysql' || conn.engine === 'mariadb';
    formModal({
      title: t('db.createDBTitle'),
      size: 'sm',
      submitLabel: t('create'),
      cancelLabel: t('cancel'),
      initialFocus: '#nd-name',
      bodyHTML: `
        <div class="field"><label for="nd-name">${esc(t('colName'))}</label><input class="input mono" id="nd-name" name="name" placeholder="myapp" required /></div>
        ${isMySQL ? `<div class="field"><label for="nd-cs">${esc(t('common.optional'))} (utf8mb4)</label><input class="input mono" id="nd-cs" name="charset" value="utf8mb4" /></div>` : ''}
      `,
      onSubmit: async ({ form, setFieldError: setErr }) => {
        const nameEl = form.querySelector('#nd-name');
        const name = nameEl.value.trim();
        if (!name) {
          setErr(nameEl, t('common.required'));
          return false;
        }
        const payload = { name };
        if (isMySQL) {
          const cs = form.querySelector('#nd-cs')?.value.trim() || '';
          if (cs) payload.charset = cs;
        }
        await keelAPI.createDB(conn.id, payload);
        toast(t('db.dbCreated'), 'ok');
        await loadDBs(conn.id);
        if (typeof onCreated === 'function') onCreated();
        return true;
      },
    });
  };

  const dropDatabase = async (conn, dbName, busyEl) => {
    const ok = await confirmDialog({
      title: t('confirmDeleteTitle', { name: dbName }),
      message: t('db.dropDBConfirm', { name: dbName }),
      danger: true,
      requireText: dbName,
    });
    if (!ok) return;
    withBusy(busyEl, async () => {
      try {
        await keelAPI.dropDB(conn.id, dbName);
        toast(t('db.dbDropped'), 'ok');
        if (selectedDB === dbName) {
          selectedDB = '';
          tables = [];
          paintTablesPane();
        }
        await loadDBs(conn.id);
        paintDBsPane(conn);
      } catch (err) { toast(err.message, 'error'); }
    });
  };

  const bindDBsPane = (pane, conn) => {
    destroyDBRowMenus();
    if (!pane) return;
    pane.querySelector('#db-create-btn')?.addEventListener('click', () => {
      openCreateDBModal(conn, () => paintDBsPane(conn));
    });
    pane.querySelectorAll('[data-db-tbl]').forEach((b) =>
      b.addEventListener('click', () =>
        withBusy(b, async () => {
          const tblPane = explorerContainer?.querySelector('#db-tables-pane');
          if (tblPane) {
            tblPane.innerHTML = `<div class="stack-v gap-sm"><div class="skel skel-sm skel-w-40"></div><div class="skel skel-sm"></div><div class="skel skel-sm"></div></div>`;
          }
          await loadTables(conn.id, b.dataset.dbTbl);
          paintTablesPane();
        })
      )
    );
    pane.querySelectorAll('[data-db-dump]').forEach((b) =>
      b.addEventListener('click', () =>
        withBusy(b, async () => {
          try {
            const res = await keelAPI.dumpDB(conn.id, b.dataset.dbDump);
            const ref = registerCopyPayload(res.sha256 || '');
            openModal({
              title: `${t('dbDump')}: ${b.dataset.dbDump}`,
              size: 'sm',
              bodyHTML: `<div class="stack-v">
                ${badgeForStatus(res.dry_run ? 'pending' : 'ok')}
                <div class="text-xs mono">${esc(t('db.dumpCreated', { path: res.filename || res.path || res.message || '' }))}</div>
                ${res.size_bytes ? `<div class="text-xs num">${formatBytes(res.size_bytes)}</div>` : ''}
                ${res.sha256 ? `<div class="cmd-drawer"><div class="cmd-line"><code>${esc(res.sha256.slice(0, 24))}...</code><button type="button" class="btn btn-sm" data-copy-ref="${ref}">${esc(t('copy'))}</button></div></div>` : ''}
              </div>`,
              onMount: (root) => bindCopyHandlers(root),
            });
          } catch (err) { toast(err.message, 'error'); }
        })
      )
    );
    dbs.forEach((d, idx) => {
      const slot = pane.querySelector(`[data-db-row-more="${idx}"]`);
      if (!slot) return;
      let menuWrap = null;
      const getTrigger = () => menuWrap?.querySelector('.overflow-trigger') || null;
      menuWrap = createOverflowMenu(
        [
          {
            icon: 'trash',
            label: t('dbDropDB'),
            danger: true,
            dataset: { dbDrop: d.name },
            onClick: () => dropDatabase(conn, d.name, getTrigger()),
          },
        ],
        { label: t('common.moreActions'), align: 'right' }
      );
      slot.replaceWith(menuWrap);
      dbRowMenus.push(menuWrap);
    });
  };

  const paintDBsPane = (conn) => {
    const pane = explorerContainer?.querySelector('#db-dbs-pane');
    if (!pane) return;
    pane.innerHTML = renderDBsPaneHTML();
    bindDBsPane(pane, conn);
  };

  const paintExplorerTab = () => {
    const conn = getActiveConn();
    const panel = explorerContainer?.querySelector('#db-exp-panel');
    if (!conn || !panel) return;
    destroyDBRowMenus();
    expTabsCleanup?.sync?.(activeTab);

    if (activeTab === 'users') {
      panel.innerHTML = `<form class="card-body stack-v" id="du-form" novalidate>
        <div class="form-row-3">
          <div class="field"><label for="du-name">${esc(t('db.userName'))}</label><input class="input mono" id="du-name" placeholder="app_user" autocomplete="off" required /></div>
          <div class="field"><label for="du-pass">${esc(t('db.userPassword'))}</label><input class="input mono" type="password" id="du-pass" placeholder="${esc(t('passwordMinHint'))}" autocomplete="new-password" required /></div>
          <div class="field"><label for="du-db">${esc(t('db.connDB'))}</label><input class="input mono" id="du-db" value="${esc(selectedDB || conn.database || '')}" placeholder="app" required /></div>
        </div>
        <div><button type="submit" class="btn btn-primary btn-sm" id="du-create">${esc(t('dbCreateUser'))}</button></div>
      </form>`;

      const form = panel.querySelector('#du-form');
      const submitBtn = panel.querySelector('#du-create');
      form?.addEventListener('submit', (e) => {
        e.preventDefault();
        const nameEl = form.querySelector('#du-name');
        const passEl = form.querySelector('#du-pass');
        const dbEl = form.querySelector('#du-db');
        const username = nameEl.value.trim();
        const password = passEl.value;
        const db = dbEl.value.trim();
        let ok = true;
        if (!username) {
          setFieldError(nameEl, t('common.required'));
          ok = false;
        }
        if (!password) {
          setFieldError(passEl, t('common.required'));
          ok = false;
        } else if (password.length < 8) {
          setFieldError(passEl, t('passwordMinHint'));
          ok = false;
        }
        if (!db) {
          setFieldError(dbEl, t('common.required'));
          ok = false;
        }
        if (!ok) return;

        withBusy(submitBtn, async () => {
          try {
            await keelAPI.createDBUser(conn.id, { username, password, db });
            toast(t('db.userCreated'), 'ok');
            nameEl.value = '';
            passEl.value = '';
            setFieldError(nameEl, '');
            setFieldError(passEl, '');
            setFieldError(dbEl, '');
            nameEl.focus();
          } catch (err) { toast(err.message, 'error'); }
        });
      });
    } else if (activeTab === 'query') {
      panel.innerHTML = `<div class="card-body stack-v">
        <div class="row-between">
          <div class="row gap-sm">
            <label class="checkbox"><input type="checkbox" id="dq-ro"${allowWrite ? '' : ' checked'} /> ${esc(t('dbReadOnlyMode'))}</label>
            <span class="badge ${allowWrite ? 'warn' : 'ok'}" id="dq-mode-badge">${esc(allowWrite ? t('db.writeEnabledBadge') : t('db.readOnlyBadge'))}</span>
          </div>
          <input class="input mono toolbar-search" id="dq-db" value="${esc(selectedDB || conn.database || '')}" placeholder="${esc(t('db.connDB'))}" aria-label="${esc(t('db.connDB'))}" />
        </div>
        <div class="row gap-xs">
          <select class="select toolbar-select mono" id="dq-history" aria-label="${esc(t('db.queryHistory'))}">${renderHistoryOptionsHTML(conn.id)}</select>
          <button type="button" class="btn btn-sm btn-ghost" id="dq-hist-clear">${esc(t('common.clear'))}</button>
        </div>
        <div class="inline-alert warn" id="dq-warn" role="alert"${allowWrite ? '' : ' hidden'}>${icon('alert-triangle', 15)}<span>${esc(t('dbWriteWarn'))}</span></div>
        <textarea class="textarea ta-sm mono" id="dq-sql" placeholder="${esc(conn.engine === 'redis' ? 'INFO keyspace' : t('db.queryPlaceholder'))}" aria-label="${esc(t('dbTabQuery'))}">${esc(queryText)}</textarea>
        <div class="row-between">
          <div class="row gap-sm">
            <button type="button" class="btn btn-primary btn-sm" id="dq-run">${icon('play', 13)}<span>${esc(t('dbRunQuery'))}</span></button>
            <span class="text-xs subtle">${esc(t('db.queryHint'))}</span>
          </div>
          <div id="dq-stats">${renderQueryMetaHTML(lastQueryResult)}</div>
        </div>
        <div id="dq-result-wrap">${renderQueryResultHTML(lastQueryResult)}</div>
      </div>`;

      panel.querySelector('#dq-ro')?.addEventListener('change', (e) => {
        allowWrite = !e.target.checked;
        const warnEl = panel.querySelector('#dq-warn');
        if (warnEl) warnEl.hidden = !allowWrite;
        const badgeEl = panel.querySelector('#dq-mode-badge');
        if (badgeEl) {
          badgeEl.className = `badge ${allowWrite ? 'warn' : 'ok'}`;
          badgeEl.textContent = allowWrite ? t('db.writeEnabledBadge') : t('db.readOnlyBadge');
        }
      });
      const sqlEl = panel.querySelector('#dq-sql');
      const histSel = panel.querySelector('#dq-history');
      const runBtn = panel.querySelector('#dq-run');
      const runQueryInPlace = async () => {
        queryText = sqlEl?.value || '';
        const db = panel.querySelector('#dq-db')?.value.trim() || '';
        if (!queryText.trim()) return;
        try {
          lastQueryResult = await keelAPI.queryDB(conn.id, { db, query: queryText, allow_write: allowWrite, max_rows: 200 });
          saveQueryHistory(conn.id, queryText);
          const resWrap = panel.querySelector('#dq-result-wrap');
          const statsWrap = panel.querySelector('#dq-stats');
          if (resWrap) resWrap.innerHTML = renderQueryResultHTML(lastQueryResult);
          if (statsWrap) statsWrap.innerHTML = renderQueryMetaHTML(lastQueryResult);
          if (histSel) histSel.innerHTML = renderHistoryOptionsHTML(conn.id);
          bindExportButtons(panel, conn);
        } catch (err) { toast(err.message, 'error'); }
      };
      sqlEl?.addEventListener('input', (e) => { queryText = e.target.value; });
      sqlEl?.addEventListener('keydown', (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
          e.preventDefault();
          if (runBtn) withBusy(runBtn, runQueryInPlace);
        }
      });
      histSel?.addEventListener('change', () => {
        const idx = histSel.value;
        if (idx === '') return;
        const hist = loadQueryHistory(conn.id);
        const chosen = hist[Number(idx)];
        if (chosen && sqlEl) {
          queryText = chosen;
          sqlEl.value = chosen;
          sqlEl.focus();
        }
        histSel.value = '';
      });
      panel.querySelector('#dq-hist-clear')?.addEventListener('click', () => {
        clearQueryHistory(conn.id);
        if (histSel) histSel.innerHTML = renderHistoryOptionsHTML(conn.id);
      });
      runBtn?.addEventListener('click', (e) => withBusy(e.currentTarget, runQueryInPlace));
      bindExportButtons(panel, conn);
    } else {
      panel.innerHTML = `<div class="card-body stack-v">
        <div class="stack-v" id="db-dbs-pane">${renderDBsPaneHTML()}</div>
        <div class="stack-v gap-sm mt-sm" id="db-tables-pane">${renderTablesPaneHTML()}</div>
      </div>`;
      bindDBsPane(panel.querySelector('#db-dbs-pane'), conn);
    }
  };

  const paintExplorerShell = ({ loading = false } = {}) => {
    destroyExpTabs();
    destroyDBRowMenus();
    if (!explorerContainer) return;
    const conn = getActiveConn();
    if (!conn) {
      explorerContainer.innerHTML = '';
      syncActiveConnectionHighlight();
      return;
    }
    const addrText = conn.engine === 'sqlite'
      ? conn.file_path || ''
      : `${conn.host || '127.0.0.1'}:${conn.port || DEFAULT_PORTS[conn.engine] || ''}`;
    explorerContainer.innerHTML = `<div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title mono">${esc(conn.name)} <span class="badge info mono">${esc(conn.engine)}</span></h2>
          <div class="card-sub mono num truncate" title="${esc(addrText)}">${esc(addrText)}</div>
        </div>
        <button type="button" class="btn btn-sm btn-ghost" id="db-close-exp">${esc(t('close'))}</button>
      </div>
      ${tabsBar(
        [
          { id: 'dbs', label: t('dbTabDBs'), icon: 'database', panelId: 'db-exp-panel' },
          { id: 'users', label: t('dbTabUsers'), icon: 'users', panelId: 'db-exp-panel' },
          { id: 'query', label: t('dbTabQuery'), icon: 'terminal', panelId: 'db-exp-panel' },
        ],
        activeTab,
        'db-exp-tabs'
      )}
      <div id="db-exp-panel" role="tabpanel"></div>
    </div>`;

    explorerContainer.querySelector('#db-close-exp')?.addEventListener('click', () => {
      activeConnID = '';
      selectedDB = '';
      dbs = [];
      tables = [];
      lastQueryResult = null;
      paintExplorerShell();
    });

    const tabsEl = explorerContainer.querySelector('#db-exp-tabs');
    expTabsCleanup = wireTablist(tabsEl, (nextTab) => {
      if (!nextTab || nextTab === activeTab) return;
      activeTab = nextTab;
      paintExplorerTab();
    });

    if (loading) {
      const panel = explorerContainer.querySelector('#db-exp-panel');
      if (panel) {
        panel.innerHTML = `<div class="card-body stack-v">
          <div class="skel skel-sm skel-w-40"></div>
          <div class="skel skel-sm"></div>
          <div class="skel skel-sm"></div>
          <div class="skel skel-sm"></div>
        </div>`;
      }
    } else {
      paintExplorerTab();
    }
    syncActiveConnectionHighlight();
  };

  const deleteConnection = async (conn, busyTarget) => {
    const ok = await confirmDialog({
      title: t('db.deleteConn'),
      message: t('db.deleteConnConfirm', { name: conn.name }),
      danger: true,
    });
    if (!ok) return;
    withBusy(busyTarget, async () => {
      try {
        await keelAPI.deleteDBConnection(conn.id);
        const wasActive = activeConnID === conn.id;
        if (wasActive) {
          activeConnID = '';
          selectedDB = '';
          dbs = [];
          tables = [];
          lastQueryResult = null;
        }
        toast(t('db.connDeleted'), 'ok');
        await loadList();
        paintConnections();
        if (wasActive) paintExplorerShell();
      } catch (err) { toast(err.message, 'error'); }
    });
  };

  const paintConnections = () => {
    destroyConnMenus();
    if (actionsEl) {
      actionsEl.innerHTML = conns.length > 0
        ? `<button type="button" class="btn btn-primary btn-sm" id="db-add">${icon('plus', 13)}<span>${esc(t('dbAddConn'))}</span></button>`
        : '';
      actionsEl.querySelector('#db-add')?.addEventListener('click', () => openConnModal(null));
    }
    if (!listContainer) return;

    const readyDrivers = DRIVER_LABELS.filter((name) => Boolean(drivers[name]));
    const missingDrivers = DRIVER_LABELS.filter((name) => !drivers[name]);
    const allDriversReady = missingDrivers.length === 0;
    const driverChips = DRIVER_LABELS.map((name) => {
      const ok = Boolean(drivers[name]);
      return `<span class="badge${ok ? ' ok' : ''} mono" title="${esc(ok ? t('status.ready') : t('status.inactive'))}">${esc(name)}</span>`;
    }).join(' ');

    const driverStripHTML = `<div class="doctor-strip ${allDriversReady ? 'is-ok' : 'is-warn'}">
      <div class="row-between w-full">
        <div class="row gap-sm">
          <span class="dot dot-inline ${allDriversReady ? 'ok' : 'warn'}"></span>
          <span class="fw-500 text-sm">${esc(t('doctor.check_db_cli'))}</span>
          <span class="text-xs muted num">${esc(t('doctor.readySummary', { ready: readyDrivers.length, total: DRIVER_LABELS.length }))}</span>
        </div>
      </div>
      <details class="mt-sm text-xs subtle">
        <summary class="summary-btn">${esc(t('common.details'))}</summary>
        <div class="stack-v mt-sm">
          <div class="row gap-xs">${driverChips}</div>
          ${missingDrivers.length > 0 ? `<pre class="code-block">${esc(DB_CLI_INSTALL_CMD)}</pre>` : ''}
        </div>
      </details>
    </div>`;

    const connListHTML = conns.length === 0
      ? `<div class="card">${emptyState({ iconName: 'database', title: t('dbEmpty'), ctaLabel: t('dbAddConn'), ctaAttr: 'id="db-empty-add"' })}</div>`
      : `<div class="stack-list">${conns
          .map((c, idx) => {
            const endpoint = c.engine === 'sqlite'
              ? c.file_path || '-'
              : `${c.host || '127.0.0.1'}:${c.port || ''}${c.database ? '/' + c.database : ''}`;
            const descText = `${endpoint}${c.notes ? ` · ${c.notes}` : ''}`;
            const isSelected = Boolean(activeConnID && c.id === activeConnID);
            return `<div class="stack-row${isSelected ? ' active' : ''}" data-conn-row="${esc(c.id)}">
              <div class="stack-row-main">
                <div class="stack-icon">${icon('database', 16)}</div>
                <div class="stack-meta">
                  <div class="stack-title-row">
                    <strong class="mono truncate max-w-220" title="${esc(c.name)}">${esc(c.name)}</strong>
                    <span class="badge info mono">${esc(c.engine)}</span>
                    ${c.managed_stack ? `<span class="badge mono">${esc(c.managed_stack)}</span>` : ''}
                    ${c.has_password ? `<span class="badge ok" title="${esc(t('db.connPassword'))}">${icon('lock', 11)}</span>` : ''}
                    <span class="badge accent" data-db-active-badge${isSelected ? '' : ' hidden'}>${esc(t('status.active'))}</span>
                  </div>
                  <div class="stack-desc mono num truncate" title="${esc(descText)}">${esc(descText)}</div>
                </div>
              </div>
              <div class="stack-row-actions">
                <button type="button" class="btn btn-sm" data-db-exp="${esc(c.id)}" aria-pressed="${isSelected ? 'true' : 'false'}">${esc(t('dbExplore'))}</button>
                <button type="button" class="btn btn-sm btn-ghost" data-db-ping="${esc(c.id)}">${esc(t('dbPing'))}</button>
                <span data-db-menu="${idx}"></span>
              </div>
            </div>`;
          })
          .join('')}</div>`;

    listContainer.innerHTML = `<div class="stack-v">${driverStripHTML}${connListHTML}</div>`;

    conns.forEach((c, idx) => {
      const slot = listContainer.querySelector(`[data-db-menu="${idx}"]`);
      if (!slot) return;
      let menuWrap = null;
      const getTrigger = () => menuWrap?.querySelector('.overflow-trigger') || null;
      menuWrap = createOverflowMenu(
        [
          { icon: 'edit', label: t('edit'), onClick: () => openConnModal(c) },
          { divider: true },
          { icon: 'trash', label: t('delete'), danger: true, onClick: () => deleteConnection(c, getTrigger()) },
        ],
        { label: t('common.moreActions') }
      );
      slot.replaceWith(menuWrap);
      connMenus.push(menuWrap);
    });

    listContainer.querySelector('#db-empty-add')?.addEventListener('click', () => openConnModal(null));
    listContainer.querySelectorAll('[data-db-ping]').forEach((b) =>
      b.addEventListener('click', () =>
        withBusy(b, async () => {
          try {
            const res = await keelAPI.pingDBConnection(b.dataset.dbPing);
            const msg = res.ok
              ? t('db.pingOk', { ms: res.latency_ms ?? 0 }) + (res.version ? ` · ${res.version}` : '')
              : t('db.pingFail', { msg: res.message || t('status.failed') });
            toast(msg, res.ok ? 'ok' : 'warn');
          } catch (err) { toast(err.message, 'error'); }
        })
      )
    );
    listContainer.querySelectorAll('[data-db-exp]').forEach((b) =>
      b.addEventListener('click', () =>
        withBusy(b, async () => {
          const myGen = ++exploreGen;
          activeConnID = b.dataset.dbExp;
          activeTab = 'dbs';
          selectedDB = '';
          tables = [];
          lastQueryResult = null;
          paintExplorerShell({ loading: true });
          explorerContainer?.scrollIntoView?.({
            behavior: prefersReducedMotion() ? 'auto' : 'smooth',
            block: 'nearest',
          });
          await loadDBs(activeConnID);
          if (ctx.scope.signal.aborted || myGen !== exploreGen) return;
          paintExplorerTab();
        })
      )
    );
  };

  initSkelTimer = setTimeout(() => {
    initSkelTimer = null;
    if (!ctx.scope.signal.aborted && listContainer) {
      listContainer.innerHTML = skeletonView('table');
    }
  }, 140);

  try {
    await loadList();
  } finally {
    clearInitSkel();
  }
  if (ctx.scope.signal.aborted) return;
  if (activeConnID) await loadDBs(activeConnID);
  if (ctx.scope.signal.aborted) return;
  paintConnections();
  paintExplorerShell();
}
