import { api, openLogStream } from './api.js';
import {
  esc,
  renderDiff,
  renderSparkline,
  renderCommands,
  formatBytes,
  formatUptime,
  formatTime,
  toast,
  openModal,
  bindCopyButtons,
  badgeForRisk,
  badgeForStatus,
} from './ui.js';

let activeSSE = null;
export function cleanupViewResources() {
  if (activeSSE) {
    activeSSE.close();
    activeSSE = null;
  }
}

export async function renderView(route, container, ctx) {
  cleanupViewResources();
  const fn = VIEW_MAP[route] || renderOverview;
  await fn(container, ctx);
  bindCopyButtons(container);
}

// 1. Overview (Exception-first + SVG Sparklines + Live Topology)
async function renderOverview(el, ctx) {
  const [data, topo] = await Promise.all([api('/api/v1/overview'), api('/api/v1/topology')]);
  ctx.setOverviewCache(data);
  const h = data.host || {};
  const hist = data.history || [];
  const att = data.attention || [];
  const counts = data.counts || {};
  const barCls = (p) => (p >= 92 ? 'danger' : p >= 80 ? 'warn' : '');
  const cpuColor = (h.cpu_percent || 0) >= 90 ? 'var(--danger)' : (h.cpu_percent || 0) >= 75 ? 'var(--warn)' : 'var(--accent)';
  const memColor = (h.mem_percent || 0) >= 90 ? 'var(--danger)' : (h.mem_percent || 0) >= 80 ? 'var(--warn)' : 'var(--accent)';

  el.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">${esc(ctx.t('attentionTitle'))}</h2>
          <div class="card-sub">Config-as-Source · ${esc(data.proxy_engine)} · Docker ${data.docker_available ? '已连接' : '离线（声明式模式）'} · Git ${data.git_enabled ? '已启用' : '关闭'}</div>
        </div>
        <div class="row">
          <button class="btn btn-primary btn-sm" data-go="sites">+ ${esc(ctx.t('quickNewSite'))}</button>
          <button class="btn btn-sm" data-go="stacks">+ ${esc(ctx.t('quickNewStack'))}</button>
          <button class="btn btn-sm" data-go="plans">${esc(ctx.t('quickMCP'))}</button>
        </div>
      </div>
      <div>
        ${
          att.length === 0
            ? `<div class="attention-item"><div class="attention-left"><span class="dot ok"></span><div><div class="attention-title">${esc(ctx.t('healthyTitle'))}</div><div class="attention-detail">${esc(ctx.t('healthyDesc'))}</div></div></div></div>`
            : att
                .map(
                  (it) => `<div class="attention-item">
                    <div class="attention-left">
                      <span class="dot ${esc(it.severity)}"></span>
                      <div>
                        <div class="attention-title">${esc(it.title)}</div>
                        <div class="attention-detail">${esc(it.detail)}</div>
                      </div>
                    </div>
                    ${it.action_route ? `<button class="btn btn-sm" data-go="${esc(it.action_route)}">${esc(it.action_label || '查看')}</button>` : ''}
                  </div>`
                )
                .join('')
        }
      </div>
    </div>

    <div class="grid-4">
      <div class="metric">
        <div class="metric-label"><span>CPU</span><span class="num">${esc(h.cpu_cores || 0)} cores</span></div>
        <div class="metric-val">${(h.cpu_percent || 0).toFixed(1)}%</div>
        ${renderSparkline(hist.map((p) => p.cpu_percent), { max: 100, color: cpuColor })}
        <div class="metric-foot num">Load ${(h.load1 || 0).toFixed(2)} / ${(h.load5 || 0).toFixed(2)} / ${(h.load15 || 0).toFixed(2)}</div>
      </div>
      <div class="metric">
        <div class="metric-label"><span>内存 / Memory</span><span class="num">${formatBytes(h.mem_used_bytes)}</span></div>
        <div class="metric-val">${(h.mem_percent || 0).toFixed(1)}%</div>
        ${renderSparkline(hist.map((p) => p.mem_percent), { max: 100, color: memColor })}
        <div class="metric-foot num">Total ${formatBytes(h.mem_total_bytes)}</div>
      </div>
      <div class="metric">
        <div class="metric-label"><span>根分区磁盘</span><span class="num">${formatBytes(h.disk_used_bytes)}</span></div>
        <div class="metric-val">${(h.disk_percent || 0).toFixed(1)}%</div>
        <progress class="meter-bar ${barCls(h.disk_percent || 0)}" max="100" value="${Math.min(100, h.disk_percent || 0)}"></progress>
        <div class="metric-foot num">Total ${formatBytes(h.disk_total_bytes)}</div>
      </div>
      <div class="metric">
        <div class="metric-label"><span>资源概览</span><span class="num">Up ${formatUptime(h.uptime_seconds)}</span></div>
        <div class="metric-val">${esc(counts.sites || 0)} / ${esc(counts.stacks || 0)}</div>
        <div class="metric-foot">${esc(counts.services || 0)} services · ${esc(counts.pending_plans || 0)} plans · ${esc(counts.drift || 0)} drift</div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h3 class="card-title">${esc(ctx.t('topologyTitle'))}</h3>
          <div class="card-sub">${esc(ctx.t('topologySub'))}</div>
        </div>
        <span class="badge ${topo.stats?.broken > 0 ? 'warn' : 'ok'}">${esc(topo.stats?.nodes || 0)} nodes · ${esc(topo.stats?.broken || 0)} unverified</span>
      </div>
      <div class="card-body">
        ${
          (topo.nodes || []).length === 0
            ? `<div class="empty">暂无拓扑节点。新建站点、Stack 或原生服务后自动生成链路视图。</div>`
            : `<div class="topo-row">${topo.nodes
                .slice(0, 12)
                .map(
                  (n) => `<button type="button" class="topo-node" data-go="${esc(n.route || 'overview')}">
                    <span class="topo-kind"><span>${esc(n.kind)}</span><span class="dot dot-inline ${esc(n.status)}"></span></span>
                    <span class="topo-label">${esc(n.label)}</span>
                    <span class="topo-sub">${esc(n.sub || '')}</span>
                  </button>`
                )
                .join('')}</div>`
        }
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-head"><h3 class="card-title">节点信息</h3><span class="badge accent">v${esc(data.version)}</span></div>
        <div class="card-body">
          <div class="table-wrap"><table><tbody>
            <tr><th>Hostname</th><td class="mono">${esc(h.hostname)}</td></tr>
            <tr><th>Platform</th><td class="mono">${esc(h.os)} / ${esc(h.arch)} (${esc(h.kernel || '-')})</td></tr>
            <tr><th>Listening Ports</th><td class="num">${(h.ports || []).slice(0, 8).map((p) => `<span class="badge">${esc(p.port)}/${esc(p.process || 'tcp')}</span>`).join(' ') || '-'}</td></tr>
          </tbody></table></div>
        </div>
      </div>
      <div class="card">
        <div class="card-head"><h3 class="card-title">${esc(ctx.t('recentAudit'))}</h3><button class="btn btn-sm btn-ghost" data-go="security">全部</button></div>
        <div class="table-wrap"><table><tbody>
          ${
            (data.recent_audit || []).length === 0
              ? `<tr><td class="empty">暂无审计记录</td></tr>`
              : (data.recent_audit || [])
                  .slice(0, 6)
                  .map(
                    (ev) => `<tr>
                      <td>${badgeForStatus(ev.status)}</td>
                      <td><div class="fw-500">${esc(ev.action)}</div><div class="text-xs subtle">${esc(ev.summary)}</div></td>
                      <td class="num text-xs subtle nowrap">${esc(ev.actor)}</td>
                    </tr>`
                  )
                  .join('')
          }
        </tbody></table></div>
      </div>
    </div>
  `;
  el.querySelectorAll('[data-go]').forEach((b) => b.addEventListener('click', () => ctx.navigate(b.dataset.go)));
}

// 2. Sites & Reverse Proxy
async function renderSites(el, ctx) {
  const sites = await api('/api/v1/sites');
  el.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">站点与反向代理</h2>
          <div class="card-sub">同时渲染标准 Caddyfile 与 Nginx 配置，保存前支持预览 Diff 与等效原生命令</div>
        </div>
        <button class="btn btn-primary" id="btn-new-site">+ 新建站点</button>
      </div>
      <div class="table-wrap"><table>
        <thead><tr><th>名称</th><th>域名</th><th>目标 / 根目录</th><th>引擎</th><th>HTTPS</th><th>状态</th><th>操作</th></tr></thead>
        <tbody>
          ${
            sites.length === 0
              ? `<tr><td colspan="7" class="empty">还没有配置任何站点。点击右上角「新建站点」体验 Diff 预览与双引擎渲染。</td></tr>`
              : sites
                  .map(
                    (s) => `<tr>
                      <td class="mono bold">${esc(s.name)}</td>
                      <td class="mono">${(s.domains || []).map((d) => esc(d)).join('<br>')}</td>
                      <td class="mono text-xs">${esc(s.upstream || s.static_root)}</td>
                      <td><span class="badge info">${esc(s.proxy_engine || 'caddy')}</span></td>
                      <td>${s.auto_https ? '<span class="badge ok">Auto</span>' : '<span class="badge">HTTP</span>'}</td>
                      <td>${s.enabled ? '<span class="badge ok">enabled</span>' : '<span class="badge">disabled</span>'}</td>
                      <td><div class="table-actions">
                        ${s.upstream ? `<button class="btn btn-sm" data-probe="${esc(s.name)}">${esc(ctx.t('probe'))}</button>` : ''}
                        <button class="btn btn-sm" data-edit="${esc(s.name)}">编辑 / Diff</button>
                        <button class="btn btn-sm btn-danger" data-del="${esc(s.name)}">删除</button>
                      </div></td>
                    </tr>`
                  )
                  .join('')
          }
        </tbody>
      </table></div>
    </div>
  `;

  const openEditor = (existing) => {
    const s = existing || {
      name: '',
      domains: [],
      upstream: 'http://127.0.0.1:3000',
      static_root: '',
      auto_https: true,
      force_https: true,
      websocket: true,
      proxy_engine: 'caddy',
      enabled: true,
    };
    const headersText = Object.entries(s.headers || {}).map(([k, v]) => `${k}: ${v}`).join('\n');
    openModal({
      title: existing ? `编辑站点: ${s.name}` : '新建站点（先预览 Diff，再原子生效）',
      bodyHTML: `
        <div class="form-row">
          <div class="field"><label>站点标识 (a-z0-9_-)</label><input class="input mono" id="f-name" value="${esc(s.name)}" ${existing ? 'readonly' : ''} placeholder="blog" /></div>
          <div class="field"><label>代理引擎</label><select class="select" id="f-engine"><option value="caddy" ${s.proxy_engine !== 'nginx' ? 'selected' : ''}>Caddy (默认 / 自动 HTTPS)</option><option value="nginx" ${s.proxy_engine === 'nginx' ? 'selected' : ''}>Nginx</option></select></div>
        </div>
        <div class="field"><label>域名（逗号分隔）</label><input class="input mono" id="f-domains" value="${esc((s.domains || []).join(', '))}" placeholder="blog.example.com" /></div>
        <div class="form-row">
          <div class="field"><label>反代上游 Upstream</label><input class="input mono" id="f-upstream" value="${esc(s.upstream || '')}" placeholder="http://127.0.0.1:3000" /></div>
          <div class="field"><label>或静态根目录 Static Root</label><input class="input mono" id="f-static" value="${esc(s.static_root || '')}" placeholder="/srv/www/blog" /></div>
        </div>
        <div class="form-row">
          <div class="field"><label>最大请求体 (MB, 0 不限)</label><input class="input num" type="number" min="0" id="f-maxbody" value="${esc(s.max_body_mb || 0)}" /></div>
          <div class="field"><label>备注 Notes</label><input class="input" id="f-notes" value="${esc(s.notes || '')}" placeholder="可选说明" /></div>
        </div>
        <div class="field"><label>自定义响应头（每行 Key: Value）</label><textarea class="textarea ta-sm" id="f-headers" placeholder="X-Frame-Options: SAMEORIGIN">${esc(headersText)}</textarea></div>
        <div class="row mb-md">
          <label class="checkbox"><input type="checkbox" id="f-autohttps" ${s.auto_https ? 'checked' : ''} /> Auto HTTPS</label>
          <label class="checkbox"><input type="checkbox" id="f-ws" ${s.websocket ? 'checked' : ''} /> WebSocket</label>
          <label class="checkbox"><input type="checkbox" id="f-enabled" ${s.enabled ? 'checked' : ''} /> 启用</label>
        </div>
        <div id="site-preview-area"></div>
      `,
      footerHTML: `
        <button class="btn" id="btn-site-preview">预览 Diff 与配置</button>
        <button class="btn btn-primary" id="btn-site-save">原子应用</button>
      `,
      onMount: (root, close) => {
        const readForm = () => {
          const headers = {};
          root.querySelector('#f-headers').value.split('\n').forEach((line) => {
            const idx = line.indexOf(':');
            if (idx > 0) {
              const k = line.slice(0, idx).trim();
              const v = line.slice(idx + 1).trim();
              if (k) headers[k] = v;
            }
          });
          const payload = {
            name: root.querySelector('#f-name').value.trim(),
            proxy_engine: root.querySelector('#f-engine').value,
            domains: root.querySelector('#f-domains').value.split(',').map((x) => x.trim()).filter(Boolean),
            upstream: root.querySelector('#f-upstream').value.trim(),
            static_root: root.querySelector('#f-static').value.trim(),
            max_body_mb: Number(root.querySelector('#f-maxbody').value) || 0,
            notes: root.querySelector('#f-notes').value.trim(),
            auto_https: root.querySelector('#f-autohttps').checked,
            force_https: existing ? Boolean(s.force_https) : root.querySelector('#f-autohttps').checked,
            websocket: root.querySelector('#f-ws').checked,
            enabled: root.querySelector('#f-enabled').checked,
          };
          if (Object.keys(headers).length > 0) payload.headers = headers;
          if (existing?.updated_at) payload.updated_at = existing.updated_at;
          return payload;
        };
        root.querySelector('#btn-site-preview').addEventListener('click', async () => {
          try {
            const p = await api('/api/v1/sites/preview', { method: 'POST', body: { site: readForm(), action: existing ? 'update' : 'create' } });
            const box = root.querySelector('#site-preview-area');
            box.innerHTML = `<div class="stack-v mt-md">
              <div class="row">${p.valid ? '<span class="badge ok">校验通过</span>' : '<span class="badge danger">校验失败</span>'} ${badgeForRisk(p.risk)} ${(p.messages || []).map((m) => `<span class="text-xs muted">${esc(m)}</span>`).join('')}</div>
              ${renderDiff(p.diff)}
              ${p.rendered_config ? `<pre class="code-block">${esc(p.rendered_config)}</pre>` : ''}
              ${renderCommands(p.equivalent_commands)}
            </div>`;
            bindCopyButtons(box);
          } catch (e) { toast(e.message, 'error'); }
        });
        root.querySelector('#btn-site-save').addEventListener('click', async () => {
          try {
            const payload = readForm();
            await api(existing ? `/api/v1/sites/${encodeURIComponent(payload.name)}` : '/api/v1/sites', {
              method: existing ? 'PUT' : 'POST',
              body: payload,
            });
            toast(`站点 ${payload.name} 已原子保存并生成双引擎配置`, 'ok');
            close();
            ctx.refresh();
          } catch (e) { toast(e.message, 'error'); }
        });
      },
    });
  };

  el.querySelector('#btn-new-site').addEventListener('click', () => openEditor(null));
  el.querySelectorAll('[data-edit]').forEach((b) =>
    b.addEventListener('click', () => openEditor(sites.find((s) => s.name === b.dataset.edit)))
  );
  el.querySelectorAll('[data-probe]').forEach((b) =>
    b.addEventListener('click', async () => {
      b.disabled = true;
      try {
        const res = await api(`/api/v1/sites/${encodeURIComponent(b.dataset.probe)}/probe`, { method: 'POST' });
        toast(res.ok ? `${res.site}: HTTP ${res.status} · ${res.latency_ms}ms` : `${res.site}: ${res.error || 'HTTP ' + res.status}`, res.ok ? 'ok' : 'error');
      } catch (e) { toast(e.message, 'error'); }
      b.disabled = false;
    })
  );
  el.querySelectorAll('[data-del]').forEach((b) =>
    b.addEventListener('click', async () => {
      try {
        await api(`/api/v1/sites/${encodeURIComponent(b.dataset.del)}`, { method: 'DELETE' });
        toast('已删除（已留存快照，可在「备份与版本」一键恢复）', 'ok');
        ctx.refresh();
      } catch (e) { toast(e.message, 'error'); }
    })
  );
}

// 3. Compose Stacks
async function renderStacks(el, ctx) {
  const stacks = await api('/api/v1/stacks');
  el.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">Docker Compose 应用</h2>
          <div class="card-sub">Compose 文件即真相源；.env 密钥默认脱敏，与读权限严格隔离；支持 SSH 漂移采纳</div>
        </div>
        <button class="btn btn-primary" id="btn-new-stack">+ 新建 Compose</button>
      </div>
      <div class="card-body">
        ${
          stacks.length === 0
            ? `<div class="empty">还没有 Compose 应用。点击「新建 Compose」创建声明式 stack。</div>`
            : `<div class="grid-2">${stacks
                .map(
                  (st) => `<div class="card">
                    <div class="card-head">
                      <div>
                        <div class="row"><strong class="mono">${esc(st.name)}</strong> ${badgeForStatus(st.status)} ${st.drifted ? '<span class="badge warn">配置漂移</span>' : ''}</div>
                        <div class="card-sub">${esc(st.description || 'Compose stack')}</div>
                      </div>
                    </div>
                    <div class="card-body stack-v">
                      <div class="text-xs subtle">.env Keys: ${(Object.keys(st.env || {})).map((k) => `<span class="badge mono">${esc(k)}=***</span>`).join(' ') || '无'}</div>
                      <div class="row">
                        <button class="btn btn-sm" data-edit-st="${esc(st.name)}">编辑 / Diff</button>
                        <button class="btn btn-sm" data-env-st="${esc(st.name)}">${esc(ctx.t('revealEnv'))}</button>
                        <button class="btn btn-sm" data-act-st="${esc(st.name)}" data-act="up">Up</button>
                        <button class="btn btn-sm" data-act-st="${esc(st.name)}" data-act="restart">Restart</button>
                        <button class="btn btn-sm" data-act-st="${esc(st.name)}" data-act="down">Down</button>
                        ${st.drifted ? `<button class="btn btn-sm btn-primary" data-adopt-st="${esc(st.name)}">${esc(ctx.t('adoptDrift'))}</button>` : ''}
                        <button class="btn btn-sm btn-danger" data-del-st="${esc(st.name)}">删除</button>
                      </div>
                    </div>
                  </div>`
                )
                .join('')}</div>`
        }
      </div>
    </div>
  `;

  const openEditor = (existing) => {
    const s = existing || {
      name: '',
      description: '',
      compose_yaml: 'services:\n  app:\n    image: nginx:alpine\n    ports:\n      - "127.0.0.1:8088:80"\n',
      env: {},
      enabled: true,
      auto_restart: true,
    };
    const envText = Object.entries(s.env || {}).map(([k, v]) => `${k}=${v}`).join('\n');
    openModal({
      title: existing ? `编辑 Stack: ${s.name}` : '新建 Compose Stack',
      bodyHTML: `
        <div class="form-row">
          <div class="field"><label>Stack 名称</label><input class="input mono" id="st-name" value="${esc(s.name)}" ${existing ? 'readonly' : ''} placeholder="myapp" /></div>
          <div class="field"><label>描述</label><input class="input" id="st-desc" value="${esc(s.description || '')}" placeholder="Web 应用" /></div>
        </div>
        <div class="field"><label>compose.yaml</label><textarea class="textarea ta-md" id="st-yaml">${esc(s.compose_yaml)}</textarea></div>
        <div class="field"><label>.env（保留 ******** 表示不修改原密钥）</label><textarea class="textarea ta-sm" id="st-env" placeholder="APP_ENV=prod">${esc(envText)}</textarea></div>
        <div id="st-preview"></div>
      `,
      footerHTML: `<button class="btn" id="st-prev-btn">预览 Diff</button><button class="btn btn-primary" id="st-save-btn">保存</button>`,
      onMount: (root, close) => {
        const readForm = () => {
          const env = {};
          root.querySelector('#st-env').value.split('\n').forEach((line) => {
            const idx = line.indexOf('=');
            if (idx > 0) env[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
          });
          return {
            name: root.querySelector('#st-name').value.trim(),
            description: root.querySelector('#st-desc').value.trim(),
            compose_yaml: root.querySelector('#st-yaml').value,
            env,
            enabled: true,
            auto_restart: true,
          };
        };
        root.querySelector('#st-prev-btn').addEventListener('click', async () => {
          try {
            const p = await api('/api/v1/stacks/preview', { method: 'POST', body: { stack: readForm(), action: existing ? 'update' : 'create' } });
            const box = root.querySelector('#st-preview');
            box.innerHTML = `<div class="stack-v mt-sm">${renderDiff(p.diff)}${renderCommands(p.equivalent_commands)}</div>`;
            bindCopyButtons(box);
          } catch (e) { toast(e.message, 'error'); }
        });
        root.querySelector('#st-save-btn').addEventListener('click', async () => {
          try {
            const payload = readForm();
            await api(existing ? `/api/v1/stacks/${encodeURIComponent(payload.name)}` : '/api/v1/stacks', {
              method: existing ? 'PUT' : 'POST',
              body: payload,
            });
            toast(`Stack ${payload.name} 已保存`, 'ok');
            close();
            ctx.refresh();
          } catch (e) { toast(e.message, 'error'); }
        });
      },
    });
  };

  el.querySelector('#btn-new-stack').addEventListener('click', () => openEditor(null));
  el.querySelectorAll('[data-edit-st]').forEach((b) => b.addEventListener('click', () => openEditor(stacks.find((s) => s.name === b.dataset.editSt))));
  el.querySelectorAll('[data-env-st]').forEach((b) => b.addEventListener('click', async () => {
    try {
      const env = await api(`/api/v1/stacks/${encodeURIComponent(b.dataset.envSt)}/env`);
      const text = Object.entries(env || {}).map(([k, v]) => `${k}=${v}`).join('\n') || '(空)';
      openModal({ title: `敏感环境变量: ${b.dataset.envSt} (已记录审计日志)`, small: true, bodyHTML: `<pre class="code-block">${esc(text)}</pre>` });
    } catch (e) { toast(e.message, 'error'); }
  }));
  el.querySelectorAll('[data-adopt-st]').forEach((b) => b.addEventListener('click', async () => {
    try { await api(`/api/v1/stacks/${encodeURIComponent(b.dataset.adoptSt)}/adopt`, { method: 'POST' }); toast('已采纳磁盘修改为新快照', 'ok'); ctx.refresh(); }
    catch (e) { toast(e.message, 'error'); }
  }));
  el.querySelectorAll('[data-act-st]').forEach((b) => b.addEventListener('click', async () => {
    try {
      const res = await api(`/api/v1/stacks/${encodeURIComponent(b.dataset.actSt)}/action`, { method: 'POST', body: { action: b.dataset.act } });
      openModal({ title: `执行结果: ${b.dataset.actSt} (${b.dataset.act})`, small: false, bodyHTML: `<div class="stack-v">${renderCommands([res.command])}<pre class="code-block">${esc(res.output || 'OK')}</pre></div>` });
    } catch (e) { toast(e.message, 'error'); }
  }));
  el.querySelectorAll('[data-del-st]').forEach((b) => b.addEventListener('click', async () => {
    try { await api(`/api/v1/stacks/${encodeURIComponent(b.dataset.delSt)}`, { method: 'DELETE' }); toast('已删除（可回滚）', 'ok'); ctx.refresh(); }
    catch (e) { toast(e.message, 'error'); }
  }));
}

// 4. Native Services (systemd)
async function renderServices(el, ctx) {
  const services = await api('/api/v1/services');
  el.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">原生服务 (systemd)</h2>
          <div class="card-sub">与 Docker Compose 混跑：单二进制 Go/Node/Python 可直接生成标准 .service unit 文件</div>
        </div>
        <button class="btn btn-primary" id="btn-new-svc">+ 新建服务</button>
      </div>
      <div class="table-wrap"><table>
        <thead><tr><th>名称</th><th>ExecStart</th><th>目录</th><th>重启策略</th><th>操作</th></tr></thead>
        <tbody>
          ${
            services.length === 0
              ? `<tr><td colspan="5" class="empty">暂无原生 systemd 服务。</td></tr>`
              : services.map((s) => `<tr>
                  <td class="mono bold">${esc(s.name)}</td>
                  <td class="mono text-xs">${esc(s.exec_start)}</td>
                  <td class="mono text-xs">${esc(s.working_dir || '-')}</td>
                  <td><span class="badge">${esc(s.restart_policy || 'on-failure')}</span></td>
                  <td><div class="row">
                    <button class="btn btn-sm" data-edit-svc="${esc(s.name)}">编辑 / Unit</button>
                    <button class="btn btn-sm btn-danger" data-del-svc="${esc(s.name)}">删除</button>
                  </div></td>
                </tr>`).join('')
          }
        </tbody>
      </table></div>
    </div>
  `;
  const openEditor = (existing) => {
    const s = existing || { name: '', description: '', exec_start: '/usr/local/bin/myapp', working_dir: '/srv/app', user: 'www-data', restart_policy: 'on-failure', enabled: true };
    openModal({
      title: existing ? `编辑服务: ${s.name}` : '新建原生服务 (systemd)',
      bodyHTML: `
        <div class="row mb-md">
          <button class="btn btn-sm" id="tpl-go">Go 模板</button>
          <button class="btn btn-sm" id="tpl-node">Node 模板</button>
          <button class="btn btn-sm" id="tpl-py">Python 模板</button>
        </div>
        <div class="form-row">
          <div class="field"><label>服务名</label><input class="input mono" id="sv-name" value="${esc(s.name)}" ${existing ? 'readonly' : ''} placeholder="api-worker" /></div>
          <div class="field"><label>运行用户</label><input class="input mono" id="sv-user" value="${esc(s.user || '')}" /></div>
        </div>
        <div class="field"><label>ExecStart</label><input class="input mono" id="sv-exec" value="${esc(s.exec_start)}" /></div>
        <div class="form-row">
          <div class="field"><label>WorkingDirectory</label><input class="input mono" id="sv-dir" value="${esc(s.working_dir || '')}" /></div>
          <div class="field"><label>Restart</label><select class="select" id="sv-restart"><option value="on-failure">on-failure</option><option value="always">always</option><option value="no">no</option></select></div>
        </div>
        <div id="sv-prev"></div>
      `,
      footerHTML: `<button class="btn" id="sv-prev-btn">预览 Unit & Diff</button><button class="btn btn-primary" id="sv-save-btn">保存</button>`,
      onMount: (root, close) => {
        root.querySelector('#tpl-go').addEventListener('click', () => { root.querySelector('#sv-exec').value = '/srv/app/server --addr 127.0.0.1:8080'; });
        root.querySelector('#tpl-node').addEventListener('click', () => { root.querySelector('#sv-exec').value = '/usr/bin/node /srv/app/index.js'; });
        root.querySelector('#tpl-py').addEventListener('click', () => { root.querySelector('#sv-exec').value = '/srv/app/.venv/bin/python -m uvicorn main:app --port 8000'; });
        const read = () => ({ name: root.querySelector('#sv-name').value.trim(), user: root.querySelector('#sv-user').value.trim(), exec_start: root.querySelector('#sv-exec').value.trim(), working_dir: root.querySelector('#sv-dir').value.trim(), restart_policy: root.querySelector('#sv-restart').value, enabled: true });
        root.querySelector('#sv-prev-btn').addEventListener('click', async () => {
          try {
            const p = await api('/api/v1/services/preview', { method: 'POST', body: { service: read(), action: existing ? 'update' : 'create' } });
            root.querySelector('#sv-prev').innerHTML = `<div class="stack-v">${renderDiff(p.diff)}<pre class="code-block">${esc(p.rendered_config || '')}</pre>${renderCommands(p.equivalent_commands)}</div>`;
            bindCopyButtons(root);
          } catch (e) { toast(e.message, 'error'); }
        });
        root.querySelector('#sv-save-btn').addEventListener('click', async () => {
          try {
            const payload = read();
            await api(existing ? `/api/v1/services/${encodeURIComponent(payload.name)}` : '/api/v1/services', { method: existing ? 'PUT' : 'POST', body: payload });
            toast('服务已保存并生成 unit 文件', 'ok');
            close();
            ctx.refresh();
          } catch (e) { toast(e.message, 'error'); }
        });
      },
    });
  };
  el.querySelector('#btn-new-svc').addEventListener('click', () => openEditor(null));
  el.querySelectorAll('[data-edit-svc]').forEach((b) => b.addEventListener('click', () => openEditor(services.find((s) => s.name === b.dataset.editSvc))));
  el.querySelectorAll('[data-del-svc]').forEach((b) => b.addEventListener('click', async () => {
    try { await api(`/api/v1/services/${encodeURIComponent(b.dataset.delSvc)}`, { method: 'DELETE' }); toast('服务已删除（可回滚）', 'ok'); ctx.refresh(); }
    catch (e) { toast(e.message, 'error'); }
  }));
}

// 5. Firewall (with DOCKER-USER guard & Deadman rollback)
async function renderFirewall(el, ctx) {
  const data = await api('/api/v1/firewall');
  const st = data.state;
  const dm = data.deadman || {};
  ctx.setDeadman(dm);

  el.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">声明式防火墙（rev ${esc(st.revision)}）</h2>
          <div class="card-sub">内置乐观并发锁 · SSH 端口白名单护栏 · DOCKER-USER 防绕过 · 60 秒失联自动回滚</div>
        </div>
        <div class="row">
          ${dm.active ? `<button class="btn btn-primary" id="fw-confirm">${esc(ctx.t('confirmKeep'))} (${esc(dm.remaining_seconds)}s)</button>` : ''}
          <button class="btn btn-danger" id="fw-rollback">${esc(ctx.t('rollbackNow'))}</button>
        </div>
      </div>
      <div class="card-body stack-v">
        <div class="row">
          <label class="checkbox"><input type="checkbox" id="fw-enabled" ${st.enabled ? 'checked' : ''} /> 启用防火墙</label>
          <label class="checkbox"><input type="checkbox" id="fw-docker" ${st.docker_guard ? 'checked' : ''} /> 启用 DOCKER-USER 防护链（推荐）</label>
          <span class="badge info">默认入站: ${esc(st.default_inbound)}</span>
          <span class="badge">受保护端口: ${(st.protected_ports || []).map(esc).join(', ')}</span>
        </div>
        <div class="table-wrap"><table>
          <thead><tr><th>启用</th><th>动作</th><th>方向</th><th>协议</th><th>端口</th><th>来源</th><th>备注</th><th></th></tr></thead>
          <tbody id="fw-rules-body">
            ${(st.rules || []).map((r, i) => `<tr>
              <td><input type="checkbox" data-ri="${i}" data-k="enabled" ${r.enabled ? 'checked' : ''} /></td>
              <td><span class="badge ${r.action === 'allow' ? 'ok' : 'danger'}">${esc(r.action)}</span></td>
              <td class="mono">${esc(r.direction)}</td>
              <td class="mono">${esc(r.protocol)}</td>
              <td class="mono">${esc(r.port || 'any')}</td>
              <td class="mono">${esc(r.source || 'any')}</td>
              <td>${esc(r.comment || '')}</td>
              <td><button class="btn btn-sm btn-ghost" data-fw-del="${i}">移除</button></td>
            </tr>`).join('')}
          </tbody>
        </table></div>
        <div class="fw-add-bar">
          <input class="input mono" id="fw-new-port" placeholder="端口 8443" />
          <select class="select" id="fw-new-proto"><option value="tcp">tcp</option><option value="udp">udp</option><option value="any">any</option></select>
          <select class="select" id="fw-new-act"><option value="allow">allow</option><option value="deny">deny</option></select>
          <input class="input" id="fw-new-comment" placeholder="备注说明" />
          <button class="btn" id="fw-add-rule">+ 添加规则</button>
          <span class="spacer"></span>
          <button class="btn" id="fw-preview-btn">预览 Diff & nftables</button>
          <button class="btn btn-primary" id="fw-apply-btn">应用并启动 Deadman</button>
        </div>
        <div id="fw-preview-area"></div>
        <details><summary class="summary-btn">查看生成的 nftables / ufw 配置</summary>
          <div class="stack-v mt-sm"><pre class="code-block">${esc(data.nftables)}</pre>${renderCommands(data.ufw, '等效 UFW 命令')}</div>
        </details>
      </div>
    </div>
  `;

  let working = structuredClone(st);
  const syncFlags = () => {
    working.enabled = el.querySelector('#fw-enabled').checked;
    working.docker_guard = el.querySelector('#fw-docker').checked;
  };
  el.querySelectorAll('[data-ri]').forEach((cb) => cb.addEventListener('change', () => { working.rules[Number(cb.dataset.ri)].enabled = cb.checked; }));
  el.querySelectorAll('[data-fw-del]').forEach((btn) => btn.addEventListener('click', () => { working.rules.splice(Number(btn.dataset.fwDel), 1); btn.closest('tr').remove(); }));
  el.querySelector('#fw-add-rule').addEventListener('click', () => {
    const port = el.querySelector('#fw-new-port').value.trim();
    if (!port) return toast('请输入端口号', 'error');
    working.rules.push({
      id: `rule-${Date.now()}`,
      action: el.querySelector('#fw-new-act').value,
      direction: 'in',
      protocol: el.querySelector('#fw-new-proto').value,
      port,
      source: 'any',
      comment: el.querySelector('#fw-new-comment').value.trim(),
      enabled: true,
    });
    const tr = document.createElement('tr');
    const r = working.rules[working.rules.length - 1];
    tr.innerHTML = `<td><span class="badge ok">待应用</span></td><td><span class="badge ${r.action === 'allow' ? 'ok' : 'danger'}">${esc(r.action)}</span></td><td class="mono">in</td><td class="mono">${esc(r.protocol)}</td><td class="mono">${esc(r.port)}</td><td class="mono">any</td><td>${esc(r.comment)}</td><td></td>`;
    el.querySelector('#fw-rules-body').appendChild(tr);
    el.querySelector('#fw-new-port').value = '';
    el.querySelector('#fw-new-comment').value = '';
  });
  el.querySelector('#fw-preview-btn').addEventListener('click', async () => {
    syncFlags();
    try {
      const p = await api('/api/v1/firewall/preview', { method: 'POST', body: working });
      const box = el.querySelector('#fw-preview-area');
      box.innerHTML = `<div class="stack-v">${(p.messages || []).map((m) => `<div class="badge warn">${esc(m)}</div>`).join('')}${renderDiff(p.diff)}${renderCommands(p.equivalent_commands)}</div>`;
      bindCopyButtons(box);
    } catch (e) { toast(e.message, 'error'); }
  });
  el.querySelector('#fw-apply-btn').addEventListener('click', async () => {
    syncFlags();
    try {
      const res = await api('/api/v1/firewall', { method: 'PUT', body: { state: working, expected_revision: st.revision } });
      ctx.setDeadman(res.deadman);
      toast('已应用规则并启动 Deadman 自动回滚倒计时，请及时确认保留', 'ok');
      ctx.refresh();
    } catch (e) { toast(e.message, 'error'); }
  });
  el.querySelector('#fw-confirm')?.addEventListener('click', async () => {
    try { await api('/api/v1/firewall/confirm', { method: 'POST' }); ctx.setDeadman({}); toast('已确认保留当前防火墙规则', 'ok'); ctx.refresh(); }
    catch (e) { toast(e.message, 'error'); }
  });
  el.querySelector('#fw-rollback').addEventListener('click', async () => {
    try { await api('/api/v1/firewall/rollback', { method: 'POST' }); ctx.setDeadman({}); toast('已立即回滚上一版规则', 'ok'); ctx.refresh(); }
    catch (e) { toast(e.message, 'error'); }
  });
}

// 6. AI Proposals & MCP Control Plane
async function renderPlans(el, ctx) {
  const plans = await api('/api/v1/plans');
  const mcpSnippet = JSON.stringify({
    mcpServers: {
      keel: {
        command: 'keel',
        args: ['mcp', '--data', './data', '--scope', 'propose_only'],
      },
    },
  }, null, 2);
  const httpSnippet = JSON.stringify({
    mcpServers: {
      keel: {
        url: `${location.origin}/mcp`,
        headers: { Authorization: 'Bearer keel_<YOUR_PROPOSE_ONLY_TOKEN>' },
      },
    },
  }, null, 2);

  el.innerHTML = `
    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">AI / MCP 提案审批队列</h2>
          <div class="card-sub">Agent Proposes, Human Approves — 提案绝不会直接修改服务器，审阅统一 Diff 后一键执行</div>
        </div>
        <div class="row">
          <button class="btn btn-sm" id="btn-mcp-guide">接入 Claude Code / Cursor / Codex</button>
          <button class="btn btn-sm btn-primary" id="btn-manual-plan">+ 创建提案草稿</button>
        </div>
      </div>
      <div class="card-body stack-v">
        ${
          plans.length === 0
            ? `<div class="empty">当前没有待审提案。使用 <code>keel mcp --scope propose_only</code> 接入 AI Agent 后，它提交的所有变更都会出现在这里。</div>`
            : plans.map((p) => `<div class="card">
                <div class="card-head">
                  <div>
                    <div class="row"><strong>${esc(p.title)}</strong> ${badgeForStatus(p.status)} ${badgeForRisk(p.risk)} <span class="badge info">${esc(p.source)}</span></div>
                    <div class="card-sub">${esc(p.resource_type)}:${esc(p.resource_name)} · action=${esc(p.action)} · by ${esc(p.author)} · ${formatTime(p.created_at)}</div>
                  </div>
                  ${
                    p.status === 'pending'
                      ? `<div class="row">
                          <button class="btn btn-sm btn-primary" data-approve="${esc(p.id)}">${esc(ctx.t('approveApply'))}</button>
                          <button class="btn btn-sm btn-danger" data-reject="${esc(p.id)}">${esc(ctx.t('reject'))}</button>
                        </div>`
                      : `<span class="badge">${esc(p.decided_by || '-')}</span>`
                  }
                </div>
                <div class="card-body stack-v">
                  ${p.rationale ? `<div class="text-base-sm muted">${esc(p.rationale)}</div>` : ''}
                  ${renderDiff(p.diff)}
                  ${renderCommands(p.equivalent_commands)}
                </div>
              </div>`).join('')
        }
      </div>
    </div>
  `;

  el.querySelector('#btn-mcp-guide').addEventListener('click', () => {
    openModal({
      title: '接入 AI Agent（MCP 协议 · 13 个精简安全工具）',
      bodyHTML: `<div class="stack-v">
        <div class="text-base-sm muted">推荐使用 <code>propose_only</code> 权限：AI 可诊断健康状态、日志与配置漂移，但所有变更仅写入待审队列，且默认无法读取 <code>.env</code> 密钥明文。</div>
        <strong>方式 1：本地 stdio（Claude Code / Cursor / Codex / Antigravity）</strong>
        <pre class="code-block">${esc(mcpSnippet)}</pre>
        <button class="btn btn-sm" data-copy="${esc(mcpSnippet)}">复制 stdio 配置</button>
        <strong>方式 2：HTTP Bearer Token（远程隧道 / Tailscale）</strong>
        <pre class="code-block">${esc(httpSnippet)}</pre>
        <button class="btn btn-sm" data-copy="${esc(httpSnippet)}">复制 HTTP 配置</button>
      </div>`,
    });
  });

  el.querySelector('#btn-manual-plan').addEventListener('click', () => {
    openModal({
      title: '创建测试站点提案草稿',
      small: true,
      bodyHTML: `
        <div class="field"><label>提案标题</label><input class="input" id="pl-title" value="Add demo static site" /></div>
        <div class="field"><label>站点名</label><input class="input mono" id="pl-name" value="demo" /></div>
        <div class="field"><label>域名</label><input class="input mono" id="pl-domain" value="demo.example.com" /></div>
        <div class="field"><label>上游地址</label><input class="input mono" id="pl-up" value="http://127.0.0.1:8080" /></div>
        <div class="field"><label>理由</label><input class="input" id="pl-why" value="通过 Diff 审阅后再安全上线" /></div>
      `,
      footerHTML: `<button class="btn btn-primary" id="pl-submit">提交待审提案</button>`,
      onMount: (root, close) => {
        root.querySelector('#pl-submit').addEventListener('click', async () => {
          try {
            const name = root.querySelector('#pl-name').value.trim();
            await api('/api/v1/plans', {
              method: 'POST',
              body: {
                title: root.querySelector('#pl-title').value.trim(),
                rationale: root.querySelector('#pl-why').value.trim(),
                resource_type: 'site',
                resource_name: name,
                action: 'create',
                payload: { name, domains: [root.querySelector('#pl-domain').value.trim()], upstream: root.querySelector('#pl-up').value.trim(), auto_https: true, enabled: true },
              },
            });
            toast('提案已进入待审队列（未改动线上配置）', 'ok');
            close();
            ctx.refresh();
          } catch (e) { toast(e.message, 'error'); }
        });
      },
    });
  });

  el.querySelectorAll('[data-approve]').forEach((b) => b.addEventListener('click', async () => {
    try { await api(`/api/v1/plans/${encodeURIComponent(b.dataset.approve)}/approve`, { method: 'POST' }); toast('已批准并原子执行（已记录回滚点）', 'ok'); ctx.refresh(); }
    catch (e) { toast(e.message, 'error'); }
  }));
  el.querySelectorAll('[data-reject]').forEach((b) => b.addEventListener('click', async () => {
    try { await api(`/api/v1/plans/${encodeURIComponent(b.dataset.reject)}/reject`, { method: 'POST', body: { reason: 'rejected in web ui' } }); toast('提案已拒绝', 'ok'); ctx.refresh(); }
    catch (e) { toast(e.message, 'error'); }
  }));
}

// 7. Ops Tools (SSE Logs, Files, Safe Console, Cron)
async function renderOps(el, ctx) {
  el.innerHTML = `
    <div class="card">
      <div class="tabs" id="ops-tabs">
        <button class="tab-btn active" data-tab="logs">实时日志 (SSE)</button>
        <button class="tab-btn" data-tab="files">配置文件浏览/编辑</button>
        <button class="tab-btn" data-tab="console">安全诊断控制台</button>
        <button class="tab-btn" data-tab="cron">计划任务</button>
      </div>
      <div class="card-body" id="ops-body"></div>
    </div>
  `;
  const body = el.querySelector('#ops-body');
  const setTab = async (tab) => {
    cleanupViewResources();
    el.querySelectorAll('#ops-tabs .tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
    if (tab === 'logs') await renderLogsTab(body);
    if (tab === 'files') await renderFilesTab(body, '');
    if (tab === 'console') renderConsoleTab(body);
    if (tab === 'cron') await renderCronTab(body, ctx);
  };
  el.querySelectorAll('#ops-tabs .tab-btn').forEach((b) => b.addEventListener('click', () => setTab(b.dataset.tab)));
  await setTab('logs');
}

async function renderLogsTab(body) {
  body.innerHTML = `
    <div class="stack-v">
      <div class="row">
        <select class="select max-w-160" id="log-src"><option value="audit">audit (审计)</option><option value="keel">keel (系统)</option></select>
        <select class="select max-w-120" id="log-lvl"><option value="all">全部级别</option><option value="info">info</option><option value="warn">warn</option><option value="error">error</option></select>
        <input class="input max-w-220" id="log-q" placeholder="关键词筛选..." />
        <button class="btn btn-sm" id="log-connect">连接实时流</button>
        <span class="badge ok" id="log-state">LIVE</span>
      </div>
      <div class="log-view" id="log-view"><div class="diff-empty">正在连接日志流...</div></div>
    </div>
  `;
  const connect = () => {
    cleanupViewResources();
    const view = body.querySelector('#log-view');
    const st = body.querySelector('#log-state');
    activeSSE = openLogStream(
      body.querySelector('#log-src').value,
      body.querySelector('#log-q').value,
      body.querySelector('#log-lvl').value,
      (entries) => {
        st.textContent = 'LIVE';
        view.innerHTML = (entries || []).length === 0
          ? `<div class="diff-empty">暂无匹配日志</div>`
          : entries.map((e) => `<div class="log-line"><span class="log-ts">${esc((e.timestamp || '').slice(11, 19))}</span><span class="log-lvl ${esc(e.level)}">${esc(e.level)}</span><span>${esc(e.message)}</span></div>`).join('');
      },
      () => { st.textContent = 'RETRY'; }
    );
  };
  body.querySelector('#log-connect').addEventListener('click', connect);
  connect();
}

async function renderFilesTab(body, curDir) {
  const entries = await api(`/api/v1/files?path=${encodeURIComponent(curDir)}`);
  body.innerHTML = `
    <div class="split">
      <div class="card p-sm">
        <div class="row-between mb-md"><strong class="mono text-xs">/${esc(curDir)}</strong>${curDir ? `<button class="btn btn-sm" id="f-up">..</button>` : ''}</div>
        <div class="stack-v gap-xs">
          ${entries.map((e) => `<button class="file-item" data-fp="${esc(e.path)}" data-dir="${e.is_dir ? '1' : '0'}"><span>${e.is_dir ? '📁' : '📄'} ${esc(e.name)}</span><span class="num subtle">${e.is_dir ? '' : formatBytes(e.size_bytes)}</span></button>`).join('') || '<div class="empty">空目录</div>'}
        </div>
      </div>
      <div class="stack-v">
        <div id="file-editor"><div class="empty">选择左侧文件查看或编辑（严格限制于 KEEL_DATA_DIR，防路径穿越）</div></div>
      </div>
    </div>
  `;
  body.querySelector('#f-up')?.addEventListener('click', () => {
    const parts = curDir.split('/').filter(Boolean);
    parts.pop();
    renderFilesTab(body, parts.join('/'));
  });
  body.querySelectorAll('.file-item').forEach((b) => b.addEventListener('click', async () => {
    if (b.dataset.dir === '1') return renderFilesTab(body, b.dataset.fp);
    try {
      const f = await api(`/api/v1/files/content?path=${encodeURIComponent(b.dataset.fp)}`);
      const ed = body.querySelector('#file-editor');
      ed.innerHTML = `<div class="stack-v">
        <div class="row-between"><strong class="mono">${esc(f.path)}</strong><div class="row"><button class="btn btn-sm" id="fe-prev">预览 Diff</button><button class="btn btn-sm btn-primary" id="fe-save">保存（原子写入）</button></div></div>
        <textarea class="textarea ta-lg" id="fe-content">${esc(f.content)}</textarea>
        <div id="fe-diff"></div>
      </div>`;
      ed.querySelector('#fe-prev').addEventListener('click', async () => {
        const p = await api('/api/v1/files/preview', { method: 'POST', body: { path: f.path, content: ed.querySelector('#fe-content').value } });
        ed.querySelector('#fe-diff').innerHTML = renderDiff(p.diff);
      });
      ed.querySelector('#fe-save').addEventListener('click', async () => {
        await api('/api/v1/files/content', { method: 'PUT', body: { path: f.path, content: ed.querySelector('#fe-content').value } });
        toast('文件已原子保存并记录版本快照', 'ok');
      });
    } catch (e) { toast(e.message, 'error'); }
  }));
}

function renderConsoleTab(body) {
  body.innerHTML = `
    <div class="stack-v">
      <div class="row">
        <span class="badge accent">默认只读诊断白名单</span>
        <button class="btn btn-sm" data-quick="uptime">uptime</button>
        <button class="btn btn-sm" data-quick="df -h">df -h</button>
        <button class="btn btn-sm" data-quick="uname -a">uname -a</button>
        <button class="btn btn-sm" data-quick="ls -la">ls -la</button>
        <button class="btn btn-sm" data-quick="git status">git status</button>
      </div>
      <div class="row">
        <input class="input mono" id="con-cmd" placeholder="输入诊断命令（默认拒绝 ; | & $ > < 等元字符）" />
        <button class="btn btn-primary" id="con-run">执行</button>
      </div>
      <pre class="log-view log-min" id="con-out">$ ready.</pre>
    </div>
  `;
  const run = async (cmd) => {
    const out = body.querySelector('#con-out');
    try {
      const res = await api('/api/v1/console/exec', { method: 'POST', body: { command: cmd } });
      out.textContent = `$ ${res.command}  [${res.mode} · exit=${res.exit_code} · ${res.duration_ms}ms]\n\n${res.output}`;
    } catch (e) {
      out.textContent = `$ ${cmd}\n[BLOCKED] ${e.message}`;
    }
  };
  body.querySelectorAll('[data-quick]').forEach((b) => b.addEventListener('click', () => { body.querySelector('#con-cmd').value = b.dataset.quick; run(b.dataset.quick); }));
  body.querySelector('#con-run').addEventListener('click', () => run(body.querySelector('#con-cmd').value));
  body.querySelector('#con-cmd').addEventListener('keydown', (e) => { if (e.key === 'Enter') run(e.target.value); });
}

async function renderCronTab(body, ctx) {
  const list = await api('/api/v1/schedules');
  body.innerHTML = `
    <div class="stack-v">
      <div class="row">
        <input class="input max-w-160" id="cr-name" placeholder="任务名" />
        <input class="input mono max-w-135" id="cr-expr" value="0 3 * * *" />
        <input class="input mono" id="cr-cmd" placeholder="命令，如 keel backup" />
        <button class="btn btn-primary" id="cr-add">添加</button>
      </div>
      <div class="table-wrap"><table>
        <thead><tr><th>名称</th><th>Cron</th><th>命令</th><th>上次执行</th><th>操作</th></tr></thead>
        <tbody>
          ${list.length === 0 ? `<tr><td colspan="5" class="empty">暂无计划任务</td></tr>` : list.map((t) => `<tr><td>${esc(t.name)}</td><td class="mono">${esc(t.cron_expr)}</td><td class="mono">${esc(t.command)}</td><td class="text-xs">${t.last_status ? badgeForStatus(t.last_status) : '-'} ${t.last_run_at ? formatTime(t.last_run_at) : ''}</td><td><div class="table-actions"><button class="btn btn-sm" data-cr-run="${esc(t.id)}">${esc(ctx.t('runNow'))}</button><button class="btn btn-sm btn-danger" data-cr-del="${esc(t.id)}">删除</button></div></td></tr>`).join('')}
        </tbody>
      </table></div>
    </div>
  `;
  body.querySelector('#cr-add').addEventListener('click', async () => {
    try {
      await api('/api/v1/schedules', { method: 'POST', body: { name: body.querySelector('#cr-name').value, cron_expr: body.querySelector('#cr-expr').value, command: body.querySelector('#cr-cmd').value, enabled: true } });
      toast('计划任务已保存', 'ok');
      renderCronTab(body, ctx);
    } catch (e) { toast(e.message, 'error'); }
  });
  body.querySelectorAll('[data-cr-run]').forEach((b) => b.addEventListener('click', async () => {
    try {
      const res = await api(`/api/v1/schedules/${encodeURIComponent(b.dataset.crRun)}/run`, { method: 'POST' });
      toast(`执行成功: ${res.output || 'OK'}`, 'ok');
      renderCronTab(body, ctx);
    } catch (e) { toast(e.message, 'error'); }
  }));
  body.querySelectorAll('[data-cr-del]').forEach((b) => b.addEventListener('click', async () => {
    await api(`/api/v1/schedules/${encodeURIComponent(b.dataset.crDel)}`, { method: 'DELETE' });
    renderCronTab(body, ctx);
  }));
}

// 8. Backups, Revisions & Drift
async function renderBackups(el, ctx) {
  const [drifts, revisions, archives] = await Promise.all([
    api('/api/v1/drift'),
    api('/api/v1/revisions?limit=40'),
    api('/api/v1/backups/archives'),
  ]);
  el.innerHTML = `
    ${drifts.length > 0 ? `<div class="card"><div class="card-head"><h2 class="card-title">${esc(ctx.t('driftTitle'))} (${drifts.length})</h2></div><div class="card-body stack-v">${drifts.map((d) => `<div class="stack-v"><div class="row-between"><strong class="mono">${esc(d.path)}</strong><button class="btn btn-sm btn-primary" data-adopt="${esc(d.path)}">${esc(ctx.t('adoptDrift'))}</button></div>${renderDiff(d.diff)}</div>`).join('')}</div></div>` : ''}

    <div class="card">
      <div class="card-head">
        <div><h2 class="card-title">${esc(ctx.t('backupArchives'))}</h2><div class="card-sub">${esc(ctx.t('backupSub'))}</div></div>
        <div class="row">
          <input class="input max-w-220" id="bk-pass" type="password" placeholder="可选加密口令" />
          <button class="btn btn-primary" id="bk-run">立即备份</button>
        </div>
      </div>
      <div class="table-wrap"><table>
        <thead><tr><th>文件</th><th>大小</th><th>加密</th><th>SHA-256</th><th>时间</th><th>操作</th></tr></thead>
        <tbody>
          ${archives.length === 0 ? `<tr><td colspan="6" class="empty">尚无备份归档。点击「立即备份」生成可迁移归档包。</td></tr>` : archives.map((a) => `<tr>
            <td class="mono text-xs">${esc(a.filename)}</td>
            <td class="num">${formatBytes(a.size_bytes)}</td>
            <td>${a.encrypted ? '<span class="badge ok">AES-256</span>' : '<span class="badge">tar.gz</span>'}</td>
            <td class="mono text-xs">${esc((a.sha256 || '').slice(0, 12))}</td>
            <td class="num text-xs nowrap">${formatTime(a.created_at)}</td>
            <td><div class="table-actions">
              <button class="btn btn-sm" data-verify="${esc(a.id)}">校验</button>
              <button class="btn btn-sm" data-restore="${esc(a.id)}">${esc(ctx.t('restore'))}</button>
              <a class="btn btn-sm" href="/api/v1/backups/archives/${encodeURIComponent(a.id)}/download">下载</a>
              <button class="btn btn-sm btn-danger" data-del-bk="${esc(a.id)}">删除</button>
            </div></td>
          </tr>`).join('')}
        </tbody>
      </table></div>
    </div>

    <div class="card">
      <div class="card-head"><h2 class="card-title">${esc(ctx.t('revisionTimeline'))}</h2><span class="badge info">SHA-256</span></div>
      <div class="table-wrap"><table>
        <thead><tr><th>时间</th><th>目标</th><th>摘要</th><th>来源 / 作者</th><th>操作</th></tr></thead>
        <tbody>
          ${revisions.length === 0 ? `<tr><td colspan="5" class="empty">暂无修订记录</td></tr>` : revisions.map((r) => `<tr>
            <td class="num text-xs nowrap">${formatTime(r.created_at)}</td>
            <td class="mono text-xs">${esc(r.path)}</td>
            <td>${esc(r.summary)}</td>
            <td class="text-xs subtle nowrap">${esc(r.source)} · ${esc(r.author)}</td>
            <td><div class="table-actions">
              <button class="btn btn-sm" data-rdiff="${esc(r.id)}">Diff</button>
              <button class="btn btn-sm" data-rback="${esc(r.id)}">回滚到此版本</button>
            </div></td>
          </tr>`).join('')}
        </tbody>
      </table></div>
    </div>
  `;
  el.querySelectorAll('[data-adopt]').forEach((b) => b.addEventListener('click', async () => {
    await api('/api/v1/drift/adopt', { method: 'POST', body: { path: b.dataset.adopt } });
    toast('已采纳磁盘修改', 'ok');
    ctx.refresh();
  }));
  el.querySelector('#bk-run').addEventListener('click', async () => {
    try {
      const res = await api('/api/v1/backups/run', { method: 'POST', body: { passphrase: el.querySelector('#bk-pass').value } });
      toast(`备份完成: ${res.filename}`, 'ok');
      ctx.refresh();
    } catch (e) { toast(e.message, 'error'); }
  });
  el.querySelectorAll('[data-verify]').forEach((b) => b.addEventListener('click', async () => {
    const pass = el.querySelector('#bk-pass').value;
    const res = await api(`/api/v1/backups/archives/${encodeURIComponent(b.dataset.verify)}/verify`, { method: 'POST', body: { passphrase: pass } });
    toast(res.message, res.valid ? 'ok' : 'error');
  }));
  el.querySelectorAll('[data-restore]').forEach((b) => b.addEventListener('click', async () => {
    const pass = el.querySelector('#bk-pass').value;
    try {
      const prev = await api(`/api/v1/backups/archives/${encodeURIComponent(b.dataset.restore)}/restore-preview`, { method: 'POST', body: { passphrase: pass } });
      openModal({
        title: `恢复预检: ${prev.filename}`,
        bodyHTML: `<div class="stack-v">
          <div class="badge warn">${esc(prev.safety_note)}</div>
          <div>将恢复 <strong>${esc(prev.file_count)}</strong> 个文件：</div>
          <pre class="code-block">${esc((prev.files || []).join('\n') || '(空归档)')}</pre>
        </div>`,
        footerHTML: `<button class="btn btn-primary" id="do-restore">确认创建安全快照并恢复</button>`,
        onMount: (root, close) => {
          root.querySelector('#do-restore').addEventListener('click', async () => {
            try {
              const res = await api(`/api/v1/backups/archives/${encodeURIComponent(b.dataset.restore)}/restore`, { method: 'POST', body: { passphrase: pass } });
              toast(`已恢复 ${res.restored_files} 个文件（前置快照: ${res.safety_backup.filename}）`, 'ok');
              close();
              ctx.refresh();
            } catch (e) { toast(e.message, 'error'); }
          });
        },
      });
    } catch (e) { toast(e.message, 'error'); }
  }));
  el.querySelectorAll('[data-del-bk]').forEach((b) => b.addEventListener('click', async () => {
    await api(`/api/v1/backups/archives/${encodeURIComponent(b.dataset.delBk)}`, { method: 'DELETE' });
    toast('归档已删除', 'ok');
    ctx.refresh();
  }));
  el.querySelectorAll('[data-rdiff]').forEach((b) => b.addEventListener('click', async () => {
    const res = await api(`/api/v1/revisions/${encodeURIComponent(b.dataset.rdiff)}/diff`);
    openModal({ title: `修订 Diff: ${b.dataset.rdiff}`, bodyHTML: renderDiff(res.diff) });
  }));
  el.querySelectorAll('[data-rback]').forEach((b) => b.addEventListener('click', async () => {
    try { await api(`/api/v1/revisions/${encodeURIComponent(b.dataset.rback)}/rollback`, { method: 'POST' }); toast('已回滚（回滚本身也已生成新快照）', 'ok'); ctx.refresh(); }
    catch (e) { toast(e.message, 'error'); }
  }));
}

// 9. Security & Settings
async function renderSecurity(el, ctx) {
  const [tokens, settings, audit, sessions] = await Promise.all([
    api('/api/v1/tokens'),
    api('/api/v1/settings'),
    api('/api/v1/audit?limit=40'),
    api('/api/v1/auth/sessions'),
  ]);
  el.innerHTML = `
    <div class="grid-2">
      <div class="card">
        <div class="card-head"><div><h2 class="card-title">分级 API 令牌（MCP / CI）</h2><div class="card-sub">明文仅创建时展示一次；磁盘仅存储 SHA-256 哈希</div></div></div>
        <div class="card-body stack-v">
          <div class="row">
            <input class="input" id="tk-name" placeholder="如 claude-code" />
            <select class="select max-w-160" id="tk-scope">
              <option value="propose_only">propose_only (推荐)</option>
              <option value="read_only">read_only</option>
              <option value="read_sensitive">read_sensitive</option>
              <option value="operator">operator</option>
            </select>
            <button class="btn btn-primary" id="tk-create">创建</button>
          </div>
          <div class="table-wrap"><table>
            <thead><tr><th>名称</th><th>前缀</th><th>作用域</th><th></th></tr></thead>
            <tbody>
              ${tokens.length === 0 ? `<tr><td colspan="4" class="empty">暂无令牌</td></tr>` : tokens.map((t) => `<tr><td>${esc(t.name)}</td><td class="mono">${esc(t.prefix)}...</td><td><span class="badge accent">${esc(t.scope)}</span></td><td><button class="btn btn-sm btn-danger" data-tk-del="${esc(t.id)}">吊销</button></td></tr>`).join('')}
            </tbody>
          </table></div>
        </div>
      </div>

      <div class="card">
        <div class="card-head"><h2 class="card-title">实例设置与安全访问</h2><span class="badge ok">${ctx.auth.totp_enabled ? '2FA 已开启' : '2FA 未开启'}</span></div>
        <div class="card-body stack-v">
          <div class="form-row">
            <div class="field"><label>实例名称</label><input class="input" id="set-name" value="${esc(settings.instance_name)}" /></div>
            <div class="field"><label>默认反代引擎</label><select class="select" id="set-proxy"><option value="caddy" ${settings.proxy_engine === 'caddy' ? 'selected' : ''}>Caddy</option><option value="nginx" ${settings.proxy_engine === 'nginx' ? 'selected' : ''}>Nginx</option></select></div>
          </div>
          <div class="form-row">
            <div class="field"><label>防火墙 Deadman (秒)</label><input class="input num" type="number" id="set-dm" value="${esc(settings.deadman_seconds)}" /></div>
            <div class="field"><label>当前绑定地址（启动参数）</label><input class="input mono" value="${esc(settings.bind_addr)}" readonly /></div>
          </div>
          <label class="checkbox"><input type="checkbox" id="set-git" ${settings.git_sync ? 'checked' : ''} /> 启用本地 Git 自动版本提交</label>
          <div class="row">
            <button class="btn btn-primary btn-sm" id="set-save">保存设置</button>
            <button class="btn btn-sm" id="totp-btn">${ctx.auth.totp_enabled ? '关闭 TOTP 2FA' : '开启 TOTP 2FA'}</button>
            <button class="btn btn-sm" id="pwd-btn">${esc(ctx.t('changePassword'))}</button>
          </div>
          <div class="text-xs subtle">推荐通过 SSH 隧道访问：<code>ssh -L 8090:127.0.0.1:8090 user@server</code></div>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div><h2 class="card-title">${esc(ctx.t('activeSessions'))} (${sessions.length})</h2><div class="card-sub">支持一键踢出其他浏览器会话</div></div>
        <button class="btn btn-sm btn-danger" id="ses-revoke-others">${esc(ctx.t('revokeOthers'))}</button>
      </div>
      <div class="table-wrap"><table>
        <thead><tr><th>会话 ID</th><th>用户</th><th>创建时间</th><th>过期时间</th><th>状态</th></tr></thead>
        <tbody>
          ${sessions.map((s) => `<tr><td class="mono text-xs">${esc(s.id)}</td><td>${esc(s.username)}</td><td class="num text-xs nowrap">${formatTime(s.created_at)}</td><td class="num text-xs nowrap">${formatTime(s.expires_at)}</td><td>${s.current ? '<span class="badge ok">当前</span>' : `<button class="btn btn-sm btn-danger" data-ses-del="${esc(s.id)}">撤销</button>`}</td></tr>`).join('')}
        </tbody>
      </table></div>
    </div>

    <div class="card">
      <div class="card-head"><h2 class="card-title">完整操作审计日志</h2><span class="badge">events.jsonl</span></div>
      <div class="table-wrap"><table>
        <thead><tr><th>时间</th><th>状态</th><th>操作</th><th>目标</th><th>执行者</th><th>摘要</th></tr></thead>
        <tbody>
          ${audit.length === 0 ? `<tr><td colspan="6" class="empty">暂无审计记录</td></tr>` : audit.map((e) => `<tr>
            <td class="num text-xs nowrap">${formatTime(e.timestamp)}</td>
            <td>${badgeForStatus(e.status)}</td>
            <td class="mono text-xs">${esc(e.action)}</td>
            <td class="mono text-xs">${esc(e.target)}</td>
            <td class="text-xs nowrap">${esc(e.actor)} (${esc(e.source)})</td>
            <td class="text-xs muted">${esc(e.summary)}</td>
          </tr>`).join('')}
        </tbody>
      </table></div>
    </div>
  `;

  el.querySelector('#tk-create').addEventListener('click', async () => {
    try {
      const name = el.querySelector('#tk-name').value.trim();
      const scope = el.querySelector('#tk-scope').value;
      const res = await api('/api/v1/tokens', { method: 'POST', body: { name, scope } });
      openModal({
        title: 'API 令牌已创建（请立即保存，仅显示一次）',
        small: true,
        bodyHTML: `<div class="stack-v"><pre class="code-block">${esc(res.secret)}</pre><button class="btn btn-primary" data-copy="${esc(res.secret)}">复制令牌</button></div>`,
        onMount: (root, close) => { root.querySelector('[data-copy]').addEventListener('click', () => setTimeout(() => { close(); ctx.refresh(); }, 500)); },
      });
    } catch (e) { toast(e.message, 'error'); }
  });
  el.querySelectorAll('[data-tk-del]').forEach((b) => b.addEventListener('click', async () => {
    await api(`/api/v1/tokens/${encodeURIComponent(b.dataset.tkDel)}`, { method: 'DELETE' });
    toast('令牌已吊销', 'ok');
    ctx.refresh();
  }));
  el.querySelector('#set-save').addEventListener('click', async () => {
    try {
      await api('/api/v1/settings', {
        method: 'PUT',
        body: {
          ...settings,
          instance_name: el.querySelector('#set-name').value.trim(),
          proxy_engine: el.querySelector('#set-proxy').value,
          deadman_seconds: Number(el.querySelector('#set-dm').value) || 60,
          git_sync: el.querySelector('#set-git').checked,
        },
      });
      toast('设置已保存', 'ok');
      ctx.refresh();
    } catch (e) { toast(e.message, 'error'); }
  });
  el.querySelector('#ses-revoke-others').addEventListener('click', async () => {
    try {
      const res = await api('/api/v1/auth/sessions/revoke-others', { method: 'POST' });
      toast(`已踢出 ${res.revoked_count} 个其他会话`, 'ok');
      ctx.refresh();
    } catch (e) { toast(e.message, 'error'); }
  });
  el.querySelectorAll('[data-ses-del]').forEach((b) => b.addEventListener('click', async () => {
    await api(`/api/v1/auth/sessions/${encodeURIComponent(b.dataset.sesDel)}`, { method: 'DELETE' });
    toast('会话已撤销', 'ok');
    ctx.refresh();
  }));
  el.querySelector('#pwd-btn').addEventListener('click', () => {
    openModal({
      title: ctx.t('changePassword'),
      small: true,
      bodyHTML: `<div class="field"><label>当前密码</label><input class="input" type="password" id="pw-cur" /></div><div class="field"><label>新密码（至少 8 位）</label><input class="input" type="password" id="pw-new" /></div>`,
      footerHTML: `<button class="btn btn-primary" id="pw-go">确认修改</button>`,
      onMount: (root, close) => {
        root.querySelector('#pw-go').addEventListener('click', async () => {
          try {
            await api('/api/v1/auth/password', { method: 'POST', body: { current_password: root.querySelector('#pw-cur').value, new_password: root.querySelector('#pw-new').value } });
            toast('密码已更新', 'ok');
            close();
          } catch (e) { toast(e.message, 'error'); }
        });
      },
    });
  });
  el.querySelector('#totp-btn').addEventListener('click', async () => {
    if (ctx.auth.totp_enabled) {
      openModal({
        title: '关闭 TOTP 双因素认证',
        small: true,
        bodyHTML: `<div class="field"><label>当前 6 位验证码</label><input class="input mono" id="totp-off" /></div>`,
        footerHTML: `<button class="btn btn-danger" id="totp-off-go">确认关闭</button>`,
        onMount: (root, close) => {
          root.querySelector('#totp-off-go').addEventListener('click', async () => {
            try { await api('/api/v1/auth/totp/disable', { method: 'POST', body: { code: root.querySelector('#totp-off').value } }); toast('2FA 已关闭', 'ok'); close(); location.reload(); }
            catch (e) { toast(e.message, 'error'); }
          });
        },
      });
      return;
    }
    const setup = await api('/api/v1/auth/totp/setup', { method: 'POST' });
    openModal({
      title: '启用 TOTP 2FA',
      small: true,
      bodyHTML: `<div class="stack-v">
        <div class="text-sm muted">在身份验证器 App 中手动输入密钥：</div>
        <pre class="code-block">${esc(setup.secret)}</pre>
        <div class="field"><label>输入验证器显示的 6 位验证码</label><input class="input mono" id="totp-code" placeholder="123456" /></div>
      </div>`,
      footerHTML: `<button class="btn btn-primary" id="totp-verify">验证并启用</button>`,
      onMount: (root, close) => {
        root.querySelector('#totp-verify').addEventListener('click', async () => {
          try { await api('/api/v1/auth/totp/verify', { method: 'POST', body: { code: root.querySelector('#totp-code').value } }); toast('TOTP 2FA 已启用', 'ok'); close(); location.reload(); }
          catch (e) { toast(e.message, 'error'); }
        });
      },
    });
  });
}

const VIEW_MAP = {
  overview: renderOverview,
  sites: renderSites,
  stacks: renderStacks,
  services: renderServices,
  firewall: renderFirewall,
  plans: renderPlans,
  ops: renderOps,
  backups: renderBackups,
  security: renderSecurity,
};
