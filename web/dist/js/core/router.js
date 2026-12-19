// Keel v1.0.1 parameterized hash router (#/<view>[/<id>][?<query>]) with legacy aliases.
// Strict segment sanitization prevents malformed/traversal hash inputs from affecting state.

export const NAV_GROUPS = [
  { key: 'groupMonitor', items: ['overview', 'processes', 'topology', 'logs'] },
  { key: 'groupDeploy', items: ['sites', 'containers', 'apps', 'databases', 'services'] },
  { key: 'groupSystem', items: ['files', 'terminal', 'firewall', 'automation'] },
  { key: 'groupControl', items: ['plans', 'alerts', 'settings'] },
];

export const VALID_VIEWS = new Set(NAV_GROUPS.flatMap((g) => g.items));

export const ROUTE_ALIASES = {
  stacks: { view: 'containers', params: { tab: 'stacks' } },
  docker: { view: 'containers', params: { tab: 'containers' } },
  certs: { view: 'sites', params: { tab: 'certs' } },
  ssl: { view: 'sites', params: { tab: 'certs' } },
  acme: { view: 'sites', params: { tab: 'acme' } },
  db: { view: 'databases', params: {} },
  database: { view: 'databases', params: {} },
  proxy: { view: 'sites', params: { tab: 'proxy' } },
  ops: { view: 'logs', params: {} },
  console: { view: 'terminal', params: {} },
  cron: { view: 'automation', params: { tab: 'cron' } },
  schedules: { view: 'automation', params: { tab: 'cron' } },
  backups: { view: 'automation', params: { tab: 'backups' } },
  revisions: { view: 'automation', params: { tab: 'revisions' } },
  drift: { view: 'plans', params: { tab: 'drift' } },
  mcp: { view: 'plans', params: { tab: 'mcp' } },
  audit: { view: 'alerts', params: { tab: 'audit' } },
  security: { view: 'settings', params: { tab: 'security' } },
  tokens: { view: 'settings', params: { tab: 'tokens' } },
  sessions: { view: 'settings', params: { tab: 'sessions' } },
};

const SAFE_SEGMENT = /^[a-zA-Z0-9._:@-]+$/;

function safeDecode(seg) {
  try {
    return decodeURIComponent(seg);
  } catch {
    return '';
  }
}

export function parseRoute(hashInput) {
  const raw = String(hashInput || '').replace(/^#\/?/, '').trim();
  if (!raw) {
    return { view: 'overview', id: '', params: {}, raw: '#/overview' };
  }

  const qIdx = raw.indexOf('?');
  const pathPart = qIdx >= 0 ? raw.slice(0, qIdx) : raw;
  const queryPart = qIdx >= 0 ? raw.slice(qIdx + 1) : '';
  const segments = pathPart.split('/').filter(Boolean);
  const first = safeDecode(segments[0] || '').toLowerCase();
  const rawID = segments[1] ? safeDecode(segments[1]) : '';
  const id = rawID && rawID !== '.' && rawID !== '..' && SAFE_SEGMENT.test(rawID) ? rawID : '';

  const params = {};
  if (queryPart) {
    const sp = new URLSearchParams(queryPart);
    for (const [k, v] of sp.entries()) {
      if (k && k.length <= 40) params[k] = v;
    }
  }

  if (VALID_VIEWS.has(first)) {
    return { view: first, id, params, raw: buildHash(first, id, params) };
  }

  const alias = ROUTE_ALIASES[first];
  if (alias) {
    const merged = { ...alias.params, ...params };
    // Map legacy #/ops?tab=files|console|cron straight to new dedicated views.
    if (first === 'ops' && params.tab === 'files') {
      delete merged.tab;
      return { view: 'files', id, params: merged, raw: buildHash('files', id, merged) };
    }
    if (first === 'ops' && params.tab === 'console') {
      delete merged.tab;
      return { view: 'terminal', id, params: merged, raw: buildHash('terminal', id, merged) };
    }
    if (first === 'ops' && params.tab === 'cron') {
      return { view: 'automation', id, params: { ...merged, tab: 'cron' }, raw: buildHash('automation', id, { ...merged, tab: 'cron' }) };
    }
    return { view: alias.view, id, params: merged, raw: buildHash(alias.view, id, merged) };
  }

  return { view: 'overview', id: '', params: {}, raw: '#/overview' };
}

export function buildHash(view, id = '', params = {}) {
  const safeView = VALID_VIEWS.has(view) ? view : 'overview';
  let path = `#/${safeView}`;
  if (id && id !== '.' && id !== '..' && SAFE_SEGMENT.test(String(id))) {
    path += `/${encodeURIComponent(String(id))}`;
  }
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== '') {
      sp.set(k, String(v));
    }
  }
  const qs = sp.toString();
  return qs ? `${path}?${qs}` : path;
}

export function matchRoute(hashInput, targetView) {
  return parseRoute(hashInput).view === targetView;
}

export function createRouter({ onChange, getWindow = () => window } = {}) {
  let current = parseRoute(getWindow()?.location?.hash || '');

  const handleHashChange = () => {
    const next = parseRoute(getWindow()?.location?.hash || '');
    const changed = next.raw !== current.raw;
    current = next;
    if (changed && typeof onChange === 'function') onChange(next);
  };

  function start() {
    const win = getWindow();
    if (!win) return;
    current = parseRoute(win.location.hash);
    win.addEventListener('hashchange', handleHashChange);
    return () => win.removeEventListener('hashchange', handleHashChange);
  }

  function navigate(view, { id = '', params = {}, replace = false } = {}) {
    const hash = buildHash(view, id, params);
    const parsed = parseRoute(hash);
    const win = getWindow();
    current = parsed;
    if (win) {
      if (replace && win.history && typeof win.history.replaceState === 'function') {
        win.history.replaceState(null, '', hash);
      } else if (win.location.hash !== hash) {
        win.location.hash = hash;
      }
    }
    if (typeof onChange === 'function') onChange(parsed);
    return parsed;
  }

  return {
    get current() {
      return current;
    },
    start,
    navigate,
  };
}
