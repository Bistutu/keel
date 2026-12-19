import { api, setCSRF } from './api.js';
import { createT } from './i18n.js';
import { esc, keelLogo, openModal, toast, filterCommandItems, setUILabels } from './ui.js';
import { icon } from './icons.js';
import { renderView, cleanupViewResources } from './views.js';

const state = {
  theme: localStorage.getItem('keel_theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'),
  lang: localStorage.getItem('keel_lang') || 'zh',
  route: (location.hash.replace(/^#\/?/, '') || 'overview'),
  auth: { initialized: false, authenticated: false },
  overview: null,
  deadman: { active: false },
};

let deadmanTicker = null;

function applyTheme() {
  document.documentElement.dataset.theme = state.theme;
  localStorage.setItem('keel_theme', state.theme);
}

function toggleTheme() {
  state.theme = state.theme === 'dark' ? 'light' : 'dark';
  applyTheme();
  renderCurrentShell();
}

function syncLangLabels() {
  const t = createT(state.lang);
  setUILabels({ unified: t('diffUnified'), split: t('diffSplit'), copy: t('diffCopy'), empty: t('diffEmpty') });
}

function toggleLang() {
  state.lang = state.lang === 'zh' ? 'en' : 'zh';
  localStorage.setItem('keel_lang', state.lang);
  syncLangLabels();
  renderCurrentShell();
}

const NAV = [
  { group: 'groupCore', items: ['overview', 'sites', 'stacks', 'services', 'firewall'] },
  { group: 'groupOps', items: ['plans', 'ops', 'backups', 'security'] },
];

function renderAuthScreen() {
  const t = createT(state.lang);
  const isSetup = !state.auth.initialized;
  const app = document.getElementById('app');
  app.className = 'auth-screen';
  app.innerHTML = `
    <div class="auth-card">
      <div class="auth-brand">
        ${keelLogo(34)}
        <div>
          <h1>Keel</h1>
          <div class="text-xs subtle">${esc(t('brandTag'))}</div>
        </div>
      </div>
      <h2 class="auth-heading">${esc(isSetup ? t('setupTitle') : t('loginTitle'))}</h2>
      <p class="auth-sub">${esc(isSetup ? t('setupSub') : t('loginSub'))}</p>
      <form id="auth-form">
        <div class="field"><label>${esc(t('username'))}</label><input class="input" id="au-user" autocomplete="username" value="${isSetup ? 'admin' : ''}" required /></div>
        <div class="field"><label>${esc(t('password'))}</label><input class="input" id="au-pass" type="password" autocomplete="${isSetup ? 'new-password' : 'current-password'}" placeholder="${isSetup ? '至少 8 位强密码' : ''}" required /></div>
        ${!isSetup ? `<div class="field"><label>${esc(t('totp'))}</label><input class="input mono" id="au-totp" inputmode="numeric" placeholder="000000" /></div>` : ''}
        <button class="btn btn-primary auth-submit" type="submit">${esc(isSetup ? t('setupBtn') : t('loginBtn'))}</button>
      </form>
      <div class="auth-foot">
        <span>Apache-2.0 · Zero Lock-in</span>
        <div class="row">
          <button class="btn btn-ghost btn-sm" id="auth-lang">${state.lang === 'zh' ? 'EN' : '中文'}</button>
          <button class="btn btn-ghost btn-sm" id="auth-theme" aria-label="Toggle theme">${icon(state.theme === 'dark' ? 'sun' : 'moon', 15)}</button>
        </div>
      </div>
    </div>
  `;
  app.querySelector('#auth-lang').addEventListener('click', toggleLang);
  app.querySelector('#auth-theme').addEventListener('click', toggleTheme);
  app.querySelector('#auth-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const endpoint = isSetup ? '/api/v1/auth/setup' : '/api/v1/auth/login';
      const body = {
        username: app.querySelector('#au-user').value.trim(),
        password: app.querySelector('#au-pass').value,
      };
      const totp = app.querySelector('#au-totp')?.value?.trim();
      if (totp) body.totp_code = totp;
      const data = await api(endpoint, { method: 'POST', body });
      state.auth = data;
      setCSRF(data.csrf_token);
      toast(isSetup ? '管理员初始化完成' : '登录成功', 'ok');
      renderCurrentShell();
    } catch (err) {
      toast(err.message, 'error');
    }
  });
}

function renderShell() {
  const t = createT(state.lang);
  const counts = state.overview?.counts || {};
  const dm = state.deadman || {};
  const app = document.getElementById('app');
  app.className = 'shell';
  app.innerHTML = `
    <div class="sidebar-scrim" id="sidebar-scrim"></div>
    <aside class="sidebar" id="sidebar">
      <div class="brand">
        ${keelLogo(24)}
        <div class="brand-text">
          <div class="brand-name">Keel</div>
          <div class="brand-tag">${esc(t('brandTag'))}</div>
        </div>
      </div>
      <nav class="nav">
        ${NAV.map(
          (g) => `<div class="nav-group">${esc(t(g.group))}</div>
            ${g.items
              .map((id) => {
                let badge = '';
                if (id === 'plans' && counts.pending_plans > 0) badge = `<span class="nav-badge warn">${esc(counts.pending_plans)}</span>`;
                if (id === 'backups' && counts.drift > 0) badge = `<span class="nav-badge warn">${esc(counts.drift)}</span>`;
                if (id === 'firewall' && dm.active) badge = `<span class="nav-badge danger">!</span>`;
                return `<button class="nav-btn ${state.route === id ? 'active' : ''}" data-nav="${id}">
                  ${icon(id, 15)}
                  <span>${esc(t('nav_' + id))}</span>
                  ${badge}
                </button>`;
              })
              .join('')}`
        ).join('')}
      </nav>
      <div class="sidebar-foot">
        <span class="mono">${esc(state.auth.user || 'admin')}</span>
        <button class="btn btn-ghost btn-sm" id="btn-logout" title="${esc(t('logout'))}">${icon('logout', 14)}<span>${esc(t('logout'))}</span></button>
      </div>
    </aside>
    <div class="main-col">
      <header class="topbar">
        <button class="btn btn-ghost btn-sm menu-toggle" id="btn-menu" aria-label="Menu">${icon('menu', 18)}</button>
        <span class="topbar-brand-mini">${keelLogo(22)}</span>
        <span class="topbar-title">${esc(t('nav_' + state.route))}</span>
        <div class="topbar-spacer"></div>
        <button class="cmdk-trigger" id="btn-cmdk">${icon('search', 13)}<span class="cmdk-label">${esc(t('searchCmd'))}</span><span class="kbd">⌘K</span></button>
        <button class="btn btn-ghost btn-sm" id="btn-lang">${state.lang === 'zh' ? 'EN' : '中文'}</button>
        <button class="btn btn-ghost btn-sm" id="btn-theme" aria-label="Toggle theme">${icon(state.theme === 'dark' ? 'sun' : 'moon', 15)}</button>
      </header>
      <div id="deadman-slot">${renderDeadmanBanner(dm, t)}</div>
      <main class="content" id="view-root"><div class="stack-v"><div class="skel skel-lg"></div><div class="grid-4"><div class="skel skel-md"></div><div class="skel skel-md"></div><div class="skel skel-md"></div><div class="skel skel-md"></div></div></div></main>
    </div>
  `;

  const closeDrawer = () => {
    app.querySelector('#sidebar')?.classList.remove('open');
    app.querySelector('#sidebar-scrim')?.classList.remove('open');
  };
  app.querySelector('#btn-menu')?.addEventListener('click', () => {
    app.querySelector('#sidebar')?.classList.toggle('open');
    app.querySelector('#sidebar-scrim')?.classList.toggle('open');
  });
  app.querySelector('#sidebar-scrim')?.addEventListener('click', closeDrawer);
  app.querySelectorAll('[data-nav]').forEach((b) => b.addEventListener('click', () => { closeDrawer(); navigate(b.dataset.nav); }));
  app.querySelector('#btn-cmdk').addEventListener('click', openCommandPalette);
  app.querySelector('#btn-lang').addEventListener('click', toggleLang);
  app.querySelector('#btn-theme').addEventListener('click', toggleTheme);
  app.querySelector('#btn-logout').addEventListener('click', async () => {
    cleanupViewResources();
    await api('/api/v1/auth/logout', { method: 'POST' });
    state.auth = { initialized: true, authenticated: false };
    setCSRF('');
    renderCurrentShell();
  });
  bindDeadmanButtons(app);
  loadRouteContent();
}

function renderDeadmanBanner(dm, t) {
  if (!dm || !dm.active) return '';
  return `<div class="deadman-bar">
    <span>⚠ 防火墙防失联倒计时：剩余 <strong class="num" id="dm-rem">${esc(dm.remaining_seconds)}</strong> 秒未确认将自动回滚（${esc(dm.summary || '')}）</span>
    <span class="spacer"></span>
    <button class="btn btn-sm btn-primary" id="dm-confirm">${esc(t('confirmKeep'))}</button>
    <button class="btn btn-sm btn-danger" id="dm-rollback">${esc(t('rollbackNow'))}</button>
  </div>`;
}

function bindDeadmanButtons(root) {
  root.querySelector('#dm-confirm')?.addEventListener('click', async () => {
    await api('/api/v1/firewall/confirm', { method: 'POST' });
    setDeadman({});
    toast('防火墙规则已确认保留', 'ok');
    loadRouteContent();
  });
  root.querySelector('#dm-rollback')?.addEventListener('click', async () => {
    await api('/api/v1/firewall/rollback', { method: 'POST' });
    setDeadman({});
    toast('防火墙已立即回滚', 'ok');
    loadRouteContent();
  });
}

function setDeadman(dm) {
  state.deadman = dm || { active: false };
  const slot = document.getElementById('deadman-slot');
  if (slot) {
    slot.innerHTML = renderDeadmanBanner(state.deadman, createT(state.lang));
    bindDeadmanButtons(slot);
  }
  if (deadmanTicker) {
    clearInterval(deadmanTicker);
    deadmanTicker = null;
  }
  if (state.deadman.active) {
    deadmanTicker = setInterval(() => {
      const el = document.getElementById('dm-rem');
      if (!el) return;
      const next = Math.max(0, Number(el.textContent) - 1);
      el.textContent = String(next);
      if (next === 0) {
        clearInterval(deadmanTicker);
        deadmanTicker = null;
        setDeadman({});
        loadRouteContent();
      }
    }, 1000);
  }
}

async function loadRouteContent() {
  const root = document.getElementById('view-root');
  if (!root) return;
  try {
    await renderView(state.route, root, {
      t: createT(state.lang),
      auth: state.auth,
      navigate,
      refresh: () => loadRouteContent(),
      setDeadman,
      setOverviewCache: (data) => {
        state.overview = data;
        if (data?.deadman) setDeadman(data.deadman);
      },
    });
  } catch (err) {
    if (err.status === 401) {
      state.auth.authenticated = false;
      renderCurrentShell();
      return;
    }
    root.innerHTML = `<div class="card"><div class="card-body"><span class="badge danger">ERROR</span> ${esc(err.message)}</div></div>`;
  }
}

function navigate(route) {
  state.route = route;
  location.hash = `#/${route}`;
  renderShell();
}

function renderCurrentShell() {
  if (!state.auth.authenticated) {
    cleanupViewResources();
    renderAuthScreen();
  } else {
    renderShell();
  }
}

async function openCommandPalette() {
  const t = createT(state.lang);
  const items = [
    ...NAV.flatMap((g) => g.items.map((id) => ({ label: t('nav_' + id), keywords: id, run: () => navigate(id) }))),
    { label: state.theme === 'dark' ? '切换浅色主题 / Light theme' : '切换深色主题 / Dark theme', keywords: 'theme dark light', run: toggleTheme },
    { label: '切换语言 / Toggle Language (中文/EN)', keywords: 'lang i18n english chinese', run: toggleLang },
  ];
  try {
    const [sites, stacks, plans] = await Promise.all([
      api('/api/v1/sites').catch(() => []),
      api('/api/v1/stacks').catch(() => []),
      api('/api/v1/plans?status=pending').catch(() => []),
    ]);
    for (const s of sites || []) items.push({ label: `站点: ${s.name} (${(s.domains || []).join(', ')})`, keywords: `site ${s.name} ${(s.domains || []).join(' ')}`, run: () => navigate('sites') });
    for (const st of stacks || []) items.push({ label: `Stack: ${st.name}`, keywords: `stack compose ${st.name}`, run: () => navigate('stacks') });
    for (const p of plans || []) items.push({ label: `待审提案: ${p.title}`, keywords: `plan ai mcp ${p.title} ${p.resource_name}`, run: () => navigate('plans') });
  } catch { /* ignore */ }
  openModal({
    title: t('searchCmd'),
    small: true,
    bodyHTML: `<input class="input" id="cmdk-in" placeholder="输入页面或操作..." autofocus /><div class="cmdk-list" id="cmdk-list"></div>`,
    onMount: (root, close) => {
      const listEl = root.querySelector('#cmdk-list');
      const render = (q) => {
        const matched = filterCommandItems(items, q);
        listEl.innerHTML = matched.map((m, i) => `<button class="cmdk-item" data-idx="${i}"><span>${esc(m.label)}</span><span class="kbd">↵</span></button>`).join('') || '<div class="empty">无匹配项</div>';
        listEl.querySelectorAll('[data-idx]').forEach((b) => b.addEventListener('click', () => { close(); matched[Number(b.dataset.idx)].run(); }));
      };
      render('');
      root.querySelector('#cmdk-in').addEventListener('input', (e) => render(e.target.value));
      root.querySelector('#cmdk-in').focus();
    },
  });
}

window.addEventListener('keydown', (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k' && state.auth.authenticated) {
    e.preventDefault();
    openCommandPalette();
  }
});

window.addEventListener('hashchange', () => {
  const next = location.hash.replace(/^#\/?/, '') || 'overview';
  if (next !== state.route && state.auth.authenticated) {
    state.route = next;
    renderShell();
  }
});

(async function boot() {
  applyTheme();
  syncLangLabels();
  try {
    state.auth = await api('/api/v1/auth/status');
    setCSRF(state.auth.csrf_token);
  } catch (err) {
    toast(`连接后端失败: ${err.message}`, 'error');
  }
  renderCurrentShell();
})();
