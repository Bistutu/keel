// Keel v1.0.1 parameterized hash router (#/<view>[/<id>][?<query>]) with legacy aliases.
// Strict segment sanitization prevents malformed/traversal hash inputs from affecting state.

export const NAV_GROUPS = [
  { key: 'groupMonitor', items: ['overview', 'logs'] },
  { key: 'groupDeploy', items: ['sites', 'containers', 'apps', 'databases', 'services'] },
  { key: 'groupSystem', items: ['files', 'terminal', 'firewall', 'security', 'automation'] },
  { key: 'groupControl', items: ['plans', 'alerts', 'settings'] },
];

export const OVERVIEW_TABS = ['overview', 'processes', 'topology', 'probes'];

// Legacy standalone views preserved in VALID_VIEWS for compatibility; canonicalized via ROUTE_ALIASES to Overview tabs.
export const LEGACY_VIEWS = ['processes', 'topology'];

export const VALID_VIEWS = new Set([
  ...NAV_GROUPS.flatMap((g) => g.items),
  ...LEGACY_VIEWS,
]);

export const ROUTE_ALIASES = {
  processes: { view: 'overview', params: { tab: 'processes' } },
  topology: { view: 'overview', params: { tab: 'topology' } },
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

function cleanParams(params = {}) {
  const out = {};
  for (const [k, v] of Object.entries(params || {})) {
    if (k && k.length <= 40 && v !== undefined && v !== null && v !== '') {
      out[k] = String(v);
    }
  }
  return out;
}

function resolveCanonical(rawView, rawParams = {}) {
  const first = String(rawView || '').trim().toLowerCase();
  const params = cleanParams(rawParams);
  const alias = ROUTE_ALIASES[first];
  if (alias) {
    const merged = cleanParams({ ...alias.params, ...params });
    // Map legacy #/ops?tab=files|console|cron straight to dedicated views.
    if (first === 'ops' && params.tab === 'files') {
      delete merged.tab;
      return { view: 'files', params: merged };
    }
    if (first === 'ops' && params.tab === 'console') {
      delete merged.tab;
      return { view: 'terminal', params: merged };
    }
    if (first === 'ops' && params.tab === 'cron') {
      return { view: 'automation', params: { ...merged, tab: 'cron' } };
    }
    return { view: alias.view, params: merged };
  }
  if (VALID_VIEWS.has(first)) {
    return { view: first, params };
  }
  return { view: 'overview', params: {} };
}

function formatCanonicalHash(view, id = '', params = {}) {
  let path = `#/${view}`;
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

  if (!ROUTE_ALIASES[first] && !VALID_VIEWS.has(first)) {
    return { view: 'overview', id: '', params: {}, raw: '#/overview' };
  }

  const resolved = resolveCanonical(first, params);
  return {
    view: resolved.view,
    id,
    params: resolved.params,
    raw: formatCanonicalHash(resolved.view, id, resolved.params),
  };
}

export function buildHash(view, id = '', params = {}) {
  const rawView = String(view || '').trim();
  if (rawView.startsWith('#') || rawView.includes('?') || rawView.includes('/')) {
    const parsed = parseRoute(rawView);
    const mergedParams = cleanParams({ ...parsed.params, ...params });
    return formatCanonicalHash(parsed.view, id || parsed.id, mergedParams);
  }
  const resolved = resolveCanonical(rawView, params);
  const safeID = ROUTE_ALIASES[rawView.toLowerCase()] || VALID_VIEWS.has(rawView.toLowerCase()) ? id : '';
  return formatCanonicalHash(resolved.view, safeID, resolved.params);
}

export function matchRoute(hashInput, targetView) {
  const canonicalTarget = resolveCanonical(targetView).view;
  return parseRoute(hashInput).view === canonicalTarget;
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
  let guardGen = 0;

  const syncCurrent = (next) => {
    current = next;
  };

  const checkBlock = (next, prev) => {
    if (typeof shouldBlock !== 'function') return false;
    try {
      return shouldBlock(next, prev);
    } catch {
      return false;
    }
  };

  const commit = (parsed, { replace = false, updateHash = true } = {}) => {
    const win = getWindow();
    current = parsed;
    if (win && updateHash) {
      if (replace && win.history && typeof win.history.replaceState === 'function') {
        win.history.replaceState(null, '', parsed.raw);
      } else if (win.location.hash !== parsed.raw) {
        win.location.hash = parsed.raw;
      }
    }
    if (typeof onChange === 'function') onChange(parsed);
    return parsed;
  };

  const handleHashChange = () => {
    const win = getWindow();
    const next = parseRoute(win?.location?.hash || '');
    if (next.raw === current.raw) return;
    const blocked = checkBlock(next, current);
    if (blocked && typeof blocked.then === 'function') {
      const prev = current;
      const myGen = ++guardGen;
      if (win && win.history && typeof win.history.replaceState === 'function') {
        win.history.replaceState(null, '', prev.raw);
      }
      Promise.resolve(blocked)
        .then((isBlocked) => {
          if (myGen !== guardGen || isBlocked) return;
          commit(next, { replace: true, updateHash: true });
        })
        .catch(() => { /* keep previous route on guard error */ });
      return;
    }
    if (blocked) {
      if (win && win.history && typeof win.history.replaceState === 'function') {
        win.history.replaceState(null, '', current.raw);
      }
      return;
    }
    commit(next, { updateHash: false });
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
    if (!force && parsed.raw !== current.raw) {
      const blocked = checkBlock(parsed, current);
      if (blocked && typeof blocked.then === 'function') {
        const myGen = ++guardGen;
        return Promise.resolve(blocked)
          .then((isBlocked) => {
            if (myGen !== guardGen || isBlocked) return current;
            return commit(parsed, { replace, updateHash: true });
          })
          .catch(() => current);
      }
      if (blocked) return current;
    }
    guardGen += 1;
    return commit(parsed, { replace, updateHash: true });
  }

  return {
    get current() {
      return current;
    },
    start,
    navigate,
  };
}
