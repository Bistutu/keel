// Keel v1.0.1 parameterized hash router (#/<view>[/<id>][?<query>]) with legacy aliases.
// Strict segment sanitization prevents malformed/traversal hash inputs from affecting state.

export const NAV_GROUPS = [
  { key: 'groupMonitor', items: ['overview', 'logs'] },
  { key: 'groupDeploy', items: ['sites', 'containers', 'apps', 'databases', 'services'] },
  { key: 'groupSystem', items: ['files', 'terminal', 'firewall', 'security', 'automation'] },
  { key: 'groupControl', items: ['plans', 'alerts', 'settings'] },
];

export const OVERVIEW_TABS = ['overview', 'processes', 'topology', 'probes'];

// Keep processes and topology directly routable until Wave 2 mounts them as overview tabs.
export const LEGACY_VIEWS = ['processes', 'topology'];

export const VALID_VIEWS = new Set([
  ...NAV_GROUPS.flatMap((g) => g.items),
  ...LEGACY_VIEWS,
]);

export const ROUTE_ALIASES = {
  stacks: { view: 'containers', params: { tab: 'stacks' } },
  docker: { view: 'containers', params: { tab: 'containers' } },
  certs: { view: 'sites', params: { tab: 'certs' } },
  ssl: { view: 'sites', params: { tab: 'certs' } },
  acme: { view: 'sites', params: { tab: 'acme' } },
  db: { view: 'databases', params: {} },
  database: { view: 'databases', params: {} },
  proxy: { view: 'sites', params: { tab: 'sites' } },
  probes: { view: 'overview', params: { tab: 'probes' } },
  monitoring: { view: 'overview', params: { tab: 'overview' } },
  monitor: { view: 'overview', params: { tab: 'overview' } },
  doctor: { view: 'overview', params: { tab: 'overview' } },
  ops: { view: 'logs', params: {} },
  console: { view: 'terminal', params: {} },
  cron: { view: 'automation', params: { tab: 'cron' } },
  schedules: { view: 'automation', params: { tab: 'cron' } },
  backups: { view: 'automation', params: { tab: 'backups' } },
  s3: { view: 'automation', params: { tab: 'backups' } },
  revisions: { view: 'automation', params: { tab: 'revisions' } },
  drift: { view: 'plans', params: { tab: 'drift' } },
  mcp: { view: 'plans', params: { tab: 'mcp' } },
  audit: { view: 'alerts', params: { tab: 'audit' } },
  rules: { view: 'alerts', params: { tab: 'rules' } },
  channels: { view: 'alerts', params: { tab: 'channels' } },
  tokens: { view: 'settings', params: { tab: 'tokens' } },
  sessions: { view: 'settings', params: { tab: 'sessions' } },
};

const SAFE_SEGMENT = /^[a-zA-Z0-9._:@-]+$/;
let activeRouterSync = null;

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

/**
 * Updates the active tab query parameter via history.replaceState without remounting the view.
 */
export function syncTabParam(tab, { key = 'tab', getWindow = () => (typeof window !== 'undefined' ? window : null) } = {}) {
  const win = getWindow();
  if (!win || !win.location) return null;
  const parsed = parseRoute(win.location.hash || '');
  const nextParams = { ...parsed.params };
  if (tab === undefined || tab === null || tab === '') {
    delete nextParams[key];
  } else {
    nextParams[key] = String(tab);
  }
  const nextHash = buildHash(parsed.view, parsed.id, nextParams);
  const nextRoute = parseRoute(nextHash);
  if (win.location.hash !== nextHash && win.history && typeof win.history.replaceState === 'function') {
    win.history.replaceState(null, '', nextHash);
  }
  if (typeof activeRouterSync === 'function') activeRouterSync(nextRoute);
  return nextRoute;
}

export function createRouter({ onChange, shouldBlock = null, getWindow = () => window } = {}) {
  let current = parseRoute(getWindow()?.location?.hash || '');

  const syncCurrent = (next) => {
    current = next;
  };

  const allowTransition = (next, prev) => {
    if (typeof shouldBlock !== 'function') return true;
    try {
      return !shouldBlock(next, prev);
    } catch {
      return true;
    }
  };

  const handleHashChange = () => {
    const win = getWindow();
    const next = parseRoute(win?.location?.hash || '');
    if (next.raw === current.raw) return;
    if (!allowTransition(next, current)) {
      if (win && win.history && typeof win.history.replaceState === 'function') {
        win.history.replaceState(null, '', current.raw);
      }
      return;
    }
    current = next;
    if (typeof onChange === 'function') onChange(next);
  };

  function start() {
    const win = getWindow();
    if (!win) return;
    current = parseRoute(win.location.hash);
    activeRouterSync = syncCurrent;
    win.addEventListener('hashchange', handleHashChange);
    return () => {
      win.removeEventListener('hashchange', handleHashChange);
      if (activeRouterSync === syncCurrent) activeRouterSync = null;
    };
  }

  function navigate(view, { id = '', params = {}, replace = false, force = false } = {}) {
    const hash = buildHash(view, id, params);
    const parsed = parseRoute(hash);
    if (!force && parsed.raw !== current.raw && !allowTransition(parsed, current)) {
      return current;
    }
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
