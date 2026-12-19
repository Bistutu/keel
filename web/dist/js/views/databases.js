// View 16: Databases — Pure-stdlib CLI drivers (MySQL/MariaDB/PostgreSQL/Redis/SQLite),
// vaulted connections, schema browser, dumps, scoped user creation, and read-only query workbench.

import { keelAPI } from '../api.js';
import {
  esc,
  asArray,
  openModal,
  confirmDialog,
  toast,
  withBusy,
  formatBytes,
  badgeForStatus,
  registerCopyPayload,
  bindCopyHandlers,
} from '../core/dom.js';
import { icon } from '../icons.js';
import { cardHead, tabsBar, emptyState } from '../core/widgets.js';

const DEFAULT_PORTS = {
  mysql: 3306,
  mariadb: 3306,
  postgres: 5432,
  redis: 6379,
  sqlite: 0,
};

const DRIVER_LABELS = ['mysql', 'mariadb', 'psql', 'redis-cli', 'sqlite3', 'mysqldump', 'pg_dump'];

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

  const loadList = async () => {
    const [drvResp, listResp] = await Promise.all([
      keelAPI.dbDrivers(ctx.scope.signal).catch(() => ({})),
      keelAPI.dbConnections(ctx.scope.signal).catch(() => []),
    ]);
    drivers = drvResp && typeof drvResp === 'object' ? drvResp : {};
    conns = asArray(listResp);
    if (activeConnID && !conns.some((c) => c.id === activeConnID)) {
      activeConnID = '';
      selectedDB = '';
      dbs = [];
      tables = [];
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
    openModal({
      title: existing ? `${t('edit')}: ${c.name}` : t('dbAddConn'),
      size: 'md',
      bodyHTML: `
        <div class="form-row">
          <div class="field"><label for="db-name">${esc(t('colName'))}</label><input class="input" id="db-name" value="${esc(c.name)}" placeholder="primary-mysql" required /></div>
          <div class="field"><label for="db-engine">${esc(t('colEngine'))}</label><select class="select" id="db-engine">
            ${Object.keys(DEFAULT_PORTS).map((eng) => `<option value="${eng}"${c.engine === eng ? ' selected' : ''}>${eng}</option>`).join('')}
          </select></div>
        </div>
        <div id="db-net-fields"${isSQLite ? ' hidden' : ''}>
          <div class="form-row">
            <div class="field"><label for="db-host">Host</label><input class="input mono" id="db-host" value="${esc(c.host || '127.0.0.1')}" /></div>
            <div class="field"><label for="db-port">Port</label><input class="input num" type="number" id="db-port" value="${esc(c.port || DEFAULT_PORTS[c.engine] || 3306)}" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label for="db-user">${esc(t('username'))}</label><input class="input mono" id="db-user" value="${esc(c.username || '')}" /></div>
            <div class="field"><label for="db-pass">${esc(t('password'))}</label><input class="input mono" type="password" id="db-pass" placeholder="${esc(existing ? t('dbPasswordHint') : '')}" autocomplete="new-password" /></div>
          </div>
          <div class="form-row">
            <div class="field"><label for="db-default">Default DB</label><input class="input mono" id="db-default" value="${esc(c.database || '')}" placeholder="app" /></div>
            <div class="field"><label class="checkbox mt-md"><input type="checkbox" id="db-tls"${c.tls ? ' checked' : ''} /> TLS</label></div>
          </div>
        </div>
        <div id="db-file-fields"${isSQLite ? '' : ' hidden'}>
          <div class="field"><label for="db-fpath">SQLite File Path</label><input class="input mono" id="db-fpath" value="${esc(c.file_path || '')}" placeholder="/var/lib/app/data.sqlite" /></div>
        </div>
        <div class="field"><label for="db-notes">Notes</label><input class="input" id="db-notes" value="${esc(c.notes || '')}" /></div>
      `,
      footerHTML: `<button type="button" class="btn btn-primary" id="db-save-btn">${esc(t('save'))}</button>`,
      onMount: (root, close) => {
        const engSel = root.querySelector('#db-engine');
        const netWrap = root.querySelector('#db-net-fields');
        const fileWrap = root.querySelector('#db-file-fields');
        const portIn = root.querySelector('#db-port');
        engSel?.addEventListener('change', () => {
          const eng = engSel.value;
          const sqlite = eng === 'sqlite';
          netWrap.hidden = sqlite;
          fileWrap.hidden = !sqlite;
          if (!sqlite && !existing) portIn.value = String(DEFAULT_PORTS[eng] || 3306);
        });
        root.querySelector('#db-save-btn')?.addEventListener('click', (e) =>
          withBusy(e.currentTarget, async () => {
            const eng = engSel.value;
            const body = {
              name: root.querySelector('#db-name').value.trim(),
              engine: eng,
              host: eng === 'sqlite' ? '' : root.querySelector('#db-host').value.trim(),
              port: eng === 'sqlite' ? 0 : Number(root.querySelector('#db-port').value) || DEFAULT_PORTS[eng] || 0,
              username: eng === 'sqlite' ? '' : root.querySelector('#db-user').value.trim(),
              database: eng === 'sqlite' ? '' : root.querySelector('#db-default').value.trim(),
              file_path: eng === 'sqlite' ? root.querySelector('#db-fpath').value.trim() : '',
              tls: eng === 'sqlite' ? false : root.querySelector('#db-tls').checked,
              notes: root.querySelector('#db-notes').value.trim(),
            };
            const pw = root.querySelector('#db-pass')?.value || '';
            if (pw) body.password = pw;
            if (existing?.id) body.id = existing.id;
            try {
              await keelAPI.saveDBConnection(body, Boolean(existing));
              toast(body.name, 'ok');
              close();
              await loadList();
              paint();
            } catch (err) { toast(err.message, 'error'); }
          })
        );
      },
    });
  };

  const loadDBs = async (connID) => {
    try {
      dbs = asArray(await keelAPI.listDBs(connID, ctx.scope.signal));
    } catch (err) {
      dbs = [];
      toast(err.message, 'error');
    }
  };

  const loadTables = async (connID, dbName) => {
    selectedDB = dbName;
    try {
      tables = asArray(await keelAPI.listDBTables(connID, dbName, ctx.scope.signal));
    } catch (err) {
      tables = [];
      toast(err.message, 'error');
    }
  };

  const paintExplorer = (conn) => {
    if (!conn) return '';
    const inner = (() => {
      if (activeTab === 'users') {
        return `<div class="card-body stack-v">
          <div class="form-row-3">
            <div class="field"><label for="du-name">${esc(t('username'))}</label><input class="input mono" id="du-name" placeholder="app_user" /></div>
            <div class="field"><label for="du-pass">${esc(t('password'))}</label><input class="input mono" type="password" id="du-pass" autocomplete="new-password" /></div>
            <div class="field"><label for="du-db">DB</label><input class="input mono" id="du-db" value="${esc(selectedDB || conn.database || '')}" placeholder="app" /></div>
          </div>
          <div><button type="button" class="btn btn-primary btn-sm" id="du-create">${esc(t('dbCreateUser'))}</button></div>
        </div>`;
      }
      if (activeTab === 'query') {
        const res = lastQueryResult;
        const cols = asArray(res?.columns);
        const rows = asArray(res?.rows);
        return `<div class="card-body stack-v">
          <div class="row-between">
            <label class="checkbox"><input type="checkbox" id="dq-ro"${allowWrite ? '' : ' checked'} /> ${esc(t('dbReadOnlyMode'))}</label>
            <input class="input mono toolbar-search" id="dq-db" value="${esc(selectedDB || conn.database || '')}" placeholder="database" />
          </div>
          <div class="auth-warning" id="dq-warn"${allowWrite ? '' : ' hidden'}>${icon('alertTriangle', 14)}<span>${esc(t('dbWriteWarn'))}</span></div>
          <textarea class="textarea ta-sm" id="dq-sql" placeholder="${conn.engine === 'redis' ? 'INFO keyspace' : 'SELECT 1;'}">${esc(queryText)}</textarea>
          <div class="row-between">
            <button type="button" class="btn btn-primary btn-sm" id="dq-run">${icon('play', 13)}<span>${esc(t('dbRunQuery'))}</span></button>
            ${res ? `<span class="badge num">${esc(res.row_count || rows.length)} rows · ${esc(res.duration_ms || 0)}ms${res.dry_run ? ' · dry-run' : ''}</span>` : ''}
          </div>
          ${
            !res
              ? `<div class="text-xs subtle">${esc(t('dbQueryEmpty'))}</div>`
              : res.raw && cols.length === 0
                ? `<pre class="code-block">${esc(res.raw)}</pre>`
                : `<div class="table-wrap"><table class="responsive-table">
                    <thead><tr>${cols.map((c) => `<th class="mono">${esc(c)}</th>`).join('')}</tr></thead>
                    <tbody>${
                      rows.length === 0
                        ? `<tr><td colspan="${Math.max(1, cols.length)}" class="empty-cell">${emptyState({ iconName: 'database', title: t('dbQueryEmpty') })}</td></tr>`
                        : rows.map((row) => `<tr>${asArray(row).map((v) => `<td class="mono text-xs">${esc(v)}</td>`).join('')}</tr>`).join('')
                    }</tbody>
                  </table></div>`
          }
        </div>`;
      }
      // Databases & Tables tab
      return `<div class="card-body stack-v">
        <div class="row-between">
          <strong class="text-sm">${esc(t('dbTabDBs'))} (${dbs.length})</strong>
          <button type="button" class="btn btn-primary btn-sm" id="db-create-btn">${icon('plus', 12)}<span>${esc(t('dbCreateDB'))}</span></button>
        </div>
        <div class="table-wrap is-cards"><table class="responsive-table">
          <thead><tr><th>${esc(t('colName'))}</th><th>Size</th><th>Tables</th><th>${esc(t('colActions'))}</th></tr></thead>
          <tbody>${
            dbs.length === 0
              ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'database', title: t('dbNoDBs') })}</td></tr>`
              : dbs
                  .map(
                    (d) => `<tr>
                      <td class="col-primary mono fw-500">${esc(d.name)}</td>
                      <td class="num text-xs" data-label="Size">${d.size_bytes ? formatBytes(d.size_bytes) : '-'}</td>
                      <td class="num text-xs" data-label="Tables">${esc(d.tables ?? '-')}</td>
                      <td class="col-actions"><div class="table-actions">
                        <button type="button" class="btn btn-sm" data-db-tbl="${esc(d.name)}">${esc(t('dbTables'))}</button>
                        <button type="button" class="btn btn-sm" data-db-dump="${esc(d.name)}">${esc(t('dbDump'))}</button>
                        <button type="button" class="btn btn-sm btn-danger" data-db-drop="${esc(d.name)}">${esc(t('dbDropDB'))}</button>
                      </div></td>
                    </tr>`
                  )
                  .join('')
          }</tbody>
        </table></div>
        <div class="stack-v gap-sm mt-sm">
          <strong class="text-sm">${esc(t('dbTables'))}${selectedDB ? `: ${esc(selectedDB)}` : ''}</strong>
          ${
            !selectedDB
              ? `<div class="text-xs subtle">${esc(t('dbNoTables'))}</div>`
              : `<div class="table-wrap is-cards"><table class="responsive-table">
                  <thead><tr><th>${esc(t('colName'))}</th><th>Type</th><th>Rows</th><th>Size</th></tr></thead>
                  <tbody>${
                    tables.length === 0
                      ? `<tr><td colspan="4" class="empty-cell">${emptyState({ iconName: 'files', title: t('noResults') })}</td></tr>`
                      : tables.map((tb) => `<tr><td class="col-primary mono text-xs">${esc(tb.name)}</td><td class="text-xs" data-label="Type">${esc(tb.engine || tb.type || '-')}</td><td class="num text-xs" data-label="Rows">${esc(tb.rows ?? '-')}</td><td class="num text-xs" data-label="Size">${tb.size_bytes ? formatBytes(tb.size_bytes) : '-'}</td></tr>`).join('')
                  }</tbody>
                </table></div>`
          }
        </div>
      </div>`;
    })();

    return `<div class="card">
      ${cardHead({
        title: `${conn.name} (${conn.engine})`,
        subtitle: conn.engine === 'sqlite' ? conn.file_path || '' : `${conn.host || '127.0.0.1'}:${conn.port || DEFAULT_PORTS[conn.engine] || ''}`,
        actionsHTML: `<button type="button" class="btn btn-sm btn-ghost" id="db-close-exp">${esc(t('close'))}</button>`,
      })}
      ${tabsBar(
        [
          { id: 'dbs', label: t('dbTabDBs'), icon: 'database' },
          { id: 'users', label: t('dbTabUsers'), icon: 'users' },
          { id: 'query', label: t('dbTabQuery'), icon: 'terminal' },
        ],
        activeTab,
        'db-exp-tabs'
      )}
      ${inner}
    </div>`;
  };

  const paint = () => {
    const activeConn = conns.find((c) => c.id === activeConnID) || null;
    const driverChips = DRIVER_LABELS.map((name) => {
      const ok = Boolean(drivers[name]);
      return `<span class="badge${ok ? ' ok' : ''} mono">${esc(name)}: ${ok ? 'ON' : 'OFF'}</span>`;
    }).join(' ');

    el.innerHTML = `<div class="stack-v">
      <div class="card">
        ${cardHead({
          title: t('dbTitle'),
          subtitle: t('dbSub'),
          actionsHTML: `<button type="button" class="btn btn-primary btn-sm" id="db-add">${icon('plus', 13)}<span>${esc(t('dbAddConn'))}</span></button>`,
        })}
        <div class="card-body stack-v">
          <div class="row">${driverChips}</div>
          ${
            conns.length === 0
              ? emptyState({ iconName: 'database', title: t('dbEmpty'), ctaLabel: t('dbAddConn'), ctaAttr: 'id="db-empty-add"' })
              : `<div class="stack-list">${conns
                  .map(
                    (c) => `<div class="stack-row">
                      <div class="stack-row-main">
                        <div class="stack-icon">${icon('database', 16)}</div>
                        <div class="stack-meta">
                          <div class="stack-title-row">
                            <strong class="mono">${esc(c.name)}</strong>
                            <span class="badge info mono">${esc(c.engine)}</span>
                            ${c.managed_stack ? `<span class="badge mono">${esc(c.managed_stack)}</span>` : ''}
                            ${c.has_password ? `<span class="badge ok">${icon('lock', 11)}</span>` : ''}
                          </div>
                          <div class="stack-desc mono">${esc(c.engine === 'sqlite' ? c.file_path || '-' : `${c.host || '127.0.0.1'}:${c.port || ''}${c.database ? '/' + c.database : ''}`)}${c.notes ? ` · ${esc(c.notes)}` : ''}</div>
                        </div>
                      </div>
                      <div class="stack-row-actions">
                        <button type="button" class="btn btn-sm" data-db-ping="${esc(c.id)}">${esc(t('dbPing'))}</button>
                        <button type="button" class="btn btn-sm btn-primary" data-db-exp="${esc(c.id)}">${esc(t('dbExplore'))}</button>
                        <button type="button" class="btn btn-sm" data-db-edit="${esc(c.id)}">${esc(t('edit'))}</button>
                        <button type="button" class="btn btn-sm btn-danger" data-db-del="${esc(c.id)}" data-db-name="${esc(c.name)}">${esc(t('delete'))}</button>
                      </div>
                    </div>`
                  )
                  .join('')}</div>`
          }
        </div>
      </div>
      ${paintExplorer(activeConn)}
    </div>`;

    el.querySelector('#db-add')?.addEventListener('click', () => openConnModal(null));
    el.querySelector('#db-empty-add')?.addEventListener('click', () => openConnModal(null));
    el.querySelectorAll('[data-db-edit]').forEach((b) =>
      b.addEventListener('click', () => openConnModal(conns.find((x) => x.id === b.dataset.dbEdit)))
    );
    el.querySelectorAll('[data-db-ping]').forEach((b) =>
      b.addEventListener('click', () =>
        withBusy(b, async () => {
          try {
            const res = await keelAPI.pingDBConnection(b.dataset.dbPing);
            const msg = `${res.ok ? 'OK' : 'FAIL'} · ${res.latency_ms}ms${res.version ? ` · ${res.version}` : ''}${res.dry_run ? ' (dry-run)' : ''}`;
            toast(msg, res.ok ? 'ok' : 'warn');
          } catch (err) { toast(err.message, 'error'); }
        })
      )
    );
    el.querySelectorAll('[data-db-exp]').forEach((b) =>
      b.addEventListener('click', async () => {
        activeConnID = b.dataset.dbExp;
        activeTab = 'dbs';
        selectedDB = '';
        tables = [];
        lastQueryResult = null;
        await loadDBs(activeConnID);
        paint();
      })
    );
    el.querySelectorAll('[data-db-del]').forEach((b) =>
      b.addEventListener('click', async () => {
        const ok = await confirmDialog({ title: t('confirmDeleteTitle', { name: b.dataset.dbName }), message: t('confirmDeleteIrreversible'), danger: true });
        if (!ok) return;
        withBusy(b, async () => {
          try {
            await keelAPI.deleteDBConnection(b.dataset.dbDel);
            if (activeConnID === b.dataset.dbDel) activeConnID = '';
            await loadList();
            paint();
          } catch (err) { toast(err.message, 'error'); }
        });
      })
    );

    if (!activeConn) return;
    el.querySelector('#db-close-exp')?.addEventListener('click', () => { activeConnID = ''; paint(); });
    el.querySelectorAll('#db-exp-tabs .tab-btn').forEach((b) =>
      b.addEventListener('click', () => { activeTab = b.dataset.tab; paint(); })
    );
    el.querySelector('#db-create-btn')?.addEventListener('click', () => {
      openModal({
        title: t('dbCreateDB'),
        size: 'sm',
        bodyHTML: `
          <div class="field"><label>${esc(t('colName'))}</label><input class="input mono" id="nd-name" placeholder="myapp" /></div>
          <div class="field"><label>Charset</label><input class="input mono" id="nd-cs" value="utf8mb4" /></div>
        `,
        footerHTML: `<button type="button" class="btn btn-primary" id="nd-go">${esc(t('create'))}</button>`,
        onMount: (root, close) => {
          root.querySelector('#nd-go')?.addEventListener('click', (e) =>
            withBusy(e.currentTarget, async () => {
              try {
                await keelAPI.createDB(activeConn.id, { name: root.querySelector('#nd-name').value.trim(), charset: root.querySelector('#nd-cs').value.trim() });
                toast(t('create'), 'ok');
                close();
                await loadDBs(activeConn.id);
                paint();
              } catch (err) { toast(err.message, 'error'); }
            })
          );
        },
      });
    });
    el.querySelectorAll('[data-db-tbl]').forEach((b) =>
      b.addEventListener('click', async () => {
        await loadTables(activeConn.id, b.dataset.dbTbl);
        paint();
      })
    );
    el.querySelectorAll('[data-db-dump]').forEach((b) =>
      b.addEventListener('click', () =>
        withBusy(b, async () => {
          try {
            const res = await keelAPI.dumpDB(activeConn.id, b.dataset.dbDump);
            const ref = registerCopyPayload(res.sha256 || '');
            openModal({
              title: `${t('dbDump')}: ${b.dataset.dbDump}`,
              size: 'sm',
              bodyHTML: `<div class="stack-v">
                ${badgeForStatus(res.dry_run ? 'pending' : 'ok')}
                <div class="text-xs mono">${esc(res.filename || res.path || res.message || '')}</div>
                ${res.size_bytes ? `<div class="text-xs num">${formatBytes(res.size_bytes)}</div>` : ''}
                ${res.sha256 ? `<div class="cmd-drawer"><div class="cmd-line"><code>${esc(res.sha256.slice(0, 24))}...</code><button type="button" class="btn btn-sm" data-copy-ref="${ref}">${esc(t('copy'))}</button></div></div>` : ''}
              </div>`,
              onMount: (root) => bindCopyHandlers(root),
            });
          } catch (err) { toast(err.message, 'error'); }
        })
      )
    );
    el.querySelectorAll('[data-db-drop]').forEach((b) =>
      b.addEventListener('click', async () => {
        const dbName = b.dataset.dbDrop;
        const ok = await confirmDialog({
          title: t('confirmDeleteTitle', { name: dbName }),
          message: t('confirmDeleteIrreversible'),
          danger: true,
          requireText: dbName,
        });
        if (!ok) return;
        withBusy(b, async () => {
          try {
            await keelAPI.dropDB(activeConn.id, dbName);
            toast(dbName, 'ok');
            await loadDBs(activeConn.id);
            paint();
          } catch (err) { toast(err.message, 'error'); }
        });
      })
    );
    el.querySelector('#du-create')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, async () => {
        try {
          await keelAPI.createDBUser(activeConn.id, {
            username: el.querySelector('#du-name').value.trim(),
            password: el.querySelector('#du-pass').value,
            db: el.querySelector('#du-db').value.trim(),
          });
          toast(t('dbCreateUser'), 'ok');
        } catch (err) { toast(err.message, 'error'); }
      })
    );
    el.querySelector('#dq-ro')?.addEventListener('change', (e) => {
      allowWrite = !e.target.checked;
      const warnEl = el.querySelector('#dq-warn');
      if (warnEl) warnEl.hidden = !allowWrite;
    });
    el.querySelector('#dq-sql')?.addEventListener('input', (e) => { queryText = e.target.value; });
    el.querySelector('#dq-run')?.addEventListener('click', (e) =>
      withBusy(e.currentTarget, async () => {
        queryText = el.querySelector('#dq-sql').value;
        const db = el.querySelector('#dq-db').value.trim();
        try {
          lastQueryResult = await keelAPI.queryDB(activeConn.id, { db, query: queryText, allow_write: allowWrite, max_rows: 200 });
          paint();
        } catch (err) { toast(err.message, 'error'); }
      })
    );
  };

  await loadList();
  if (activeConnID) await loadDBs(activeConnID);
  paint();
}
