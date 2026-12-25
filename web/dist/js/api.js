// Keel v1.0.1 API client covering all locked REST, SSE, upload, download, and WS endpoints.
// Zero dependencies; attaches CSRF header for cookie mutations and propagates AbortSignal.

let csrfToken = '';
let onUnauthorized = null;

export function setCSRF(token) {
  csrfToken = token || '';
}

export function getCSRF() {
  return csrfToken;
}

export function setUnauthorizedHandler(fn) {
  onUnauthorized = typeof fn === 'function' ? fn : null;
}

function buildQuery(params = {}) {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== '') sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : '';
}

async function requestJSON(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = { ...(options.headers || {}) };
  let body = options.body;

  if (body !== undefined && typeof body !== 'string' && !(body instanceof FormData) && !(body instanceof Blob)) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(body);
  }
  if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
    headers['X-Keel-CSRF'] = csrfToken;
  }

  const resp = await fetch(path, {
    method,
    headers,
    body,
    credentials: 'same-origin',
    signal: options.signal,
  });

  if (resp.status === 401 && !options.skipAuthHook && onUnauthorized) {
    onUnauthorized();
  }

  let payload = null;
  try {
    payload = await resp.json();
  } catch {
    const err = new Error(`HTTP ${resp.status}`);
    err.status = resp.status;
    err.code = 'http_error';
    throw err;
  }

  if (!resp.ok || !payload || payload.ok === false) {
    const err = new Error(payload?.error?.message || `HTTP ${resp.status}`);
    err.code = payload?.error?.code || 'http_error';
    err.status = resp.status;
    throw err;
  }
  return payload;
}

export async function api(path, options = {}) {
  const payload = await requestJSON(path, options);
  return payload.data;
}

export async function apiWithMeta(path, options = {}) {
  const payload = await requestJSON(path, options);
  return { data: payload.data, meta: payload.meta || null };
}

export async function apiUpload(path, formData, options = {}) {
  const { onProgress, signal, headers = {}, skipAuthHook = false } = options || {};
  if (typeof onProgress !== 'function' || typeof XMLHttpRequest === 'undefined') {
    return api(path, { ...options, method: 'POST', body: formData });
  }
  return new Promise((resolve, reject) => {
    const makeAbortError = () => {
      const err = new Error('aborted');
      err.name = 'AbortError';
      err.code = 'aborted';
      return err;
    };
    if (signal?.aborted) {
      reject(makeAbortError());
      return;
    }

    const xhr = new XMLHttpRequest();
    xhr.open('POST', path, true);
    xhr.withCredentials = true;
    if (csrfToken) {
      xhr.setRequestHeader('X-Keel-CSRF', csrfToken);
    }
    for (const [k, v] of Object.entries(headers || {})) {
      if (v !== undefined && v !== null) xhr.setRequestHeader(k, String(v));
    }

    const onAbort = () => xhr.abort();
    const cleanup = () => {
      if (signal && typeof signal.removeEventListener === 'function') {
        signal.removeEventListener('abort', onAbort);
      }
    };
    if (signal && typeof signal.addEventListener === 'function') {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    if (xhr.upload && typeof xhr.upload.addEventListener === 'function') {
      xhr.upload.addEventListener('progress', (e) => {
        if (e.lengthComputable && e.total > 0) {
          onProgress(Math.round((e.loaded / e.total) * 100), e.loaded, e.total);
        }
      });
    }

    xhr.addEventListener('load', () => {
      cleanup();
      if (xhr.status === 401 && !skipAuthHook && onUnauthorized) {
        onUnauthorized();
      }
      let payload = null;
      try {
        payload = JSON.parse(xhr.responseText || '{}');
      } catch {
        payload = null;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        if (payload && payload.ok === false) {
          const err = new Error(payload?.error?.message || `HTTP ${xhr.status}`);
          err.status = xhr.status;
          err.code = payload?.error?.code || 'http_error';
          reject(err);
          return;
        }
        resolve(payload && Object.prototype.hasOwnProperty.call(payload, 'data') ? payload.data : payload);
        return;
      }
      const err = new Error(payload?.error?.message || `HTTP ${xhr.status}`);
      err.status = xhr.status;
      err.code = payload?.error?.code || 'http_error';
      reject(err);
    });

    xhr.addEventListener('error', () => {
      cleanup();
      const err = new Error('network error');
      err.code = 'network_error';
      reject(err);
    });

    xhr.addEventListener('abort', () => {
      cleanup();
      reject(makeAbortError());
    });

    xhr.send(formData);
  });
}

function parseDownloadFilename(disp, fallbackFilename) {
  const raw = String(disp || '');
  const utf8 = raw.match(/filename\*=UTF-8''([^;\s]+)/i);
  if (utf8) {
    try {
      const decoded = decodeURIComponent(utf8[1]);
      if (decoded) return decoded;
    } catch { /* fall through */ }
  }
  const quoted = raw.match(/filename="([^"]+)"/i);
  if (quoted && quoted[1]) return quoted[1];
  const bare = raw.match(/filename=([^;\s]+)/i);
  if (bare && bare[1]) return bare[1];
  return fallbackFilename;
}

export async function apiDownload(path, fallbackFilename = 'download.bin', options = {}) {
  const resp = await fetch(path, {
    method: 'GET',
    headers: options.headers ? { ...options.headers } : undefined,
    credentials: 'same-origin',
    signal: options.signal,
  });
  if (resp.status === 401 && !options.skipAuthHook && onUnauthorized) {
    onUnauthorized();
  }
  if (!resp.ok) {
    let msg = `HTTP ${resp.status}`;
    let code = 'http_error';
    try {
      const payload = await resp.json();
      msg = payload?.error?.message || msg;
      code = payload?.error?.code || code;
    } catch { /* ignore non-JSON error body */ }
    const err = new Error(msg);
    err.status = resp.status;
    err.code = code;
    throw err;
  }
  const blob = await resp.blob();
  const disp = resp.headers.get('Content-Disposition') || '';
  const name = parseDownloadFilename(disp, fallbackFilename);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return name;
}

export function openLogStream({ source = 'audit', target = '', query = '', level = '', since = '' } = {}, onLogs, onError, onOpen) {
  const qs = buildQuery({
    source,
    target,
    q: query,
    level: level && level !== 'all' ? level : '',
    since,
  });
  const es = new EventSource(`/api/v1/logs/stream${qs}`);
  es.onopen = () => { if (onOpen) onOpen(); };
  es.addEventListener('logs', (ev) => {
    try {
      onLogs(JSON.parse(ev.data));
    } catch { /* ignore malformed frame */ }
  });
  es.addEventListener('log', (ev) => {
    try {
      const one = JSON.parse(ev.data);
      onLogs(Array.isArray(one) ? one : [one]);
    } catch { /* ignore */ }
  });
  es.onerror = () => { if (onError) onError(); };
  return es;
}

export function terminalWSURL() {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${location.host}/api/v1/terminal/ws`;
}

// Grouped v1.0.1 API helpers (thin pass-throughs against #34 contract)
export const keelAPI = {
  // Meta & Batch UX
  capabilities: (s) => api('/api/v1/meta/capabilities', { signal: s }),
  snapshot: (range = '1h', s) => api(`/api/v1/dashboard/snapshot${buildQuery({ range })}`, { signal: s }),
  metricsHistory: (range = '1h', s) => api(`/api/v1/metrics/history${buildQuery({ range })}`, { signal: s }),
  search: (q, s) => api(`/api/v1/search${buildQuery({ q })}`, { signal: s }),
  overview: (s) => api('/api/v1/overview', { signal: s }),
  topology: (s) => api('/api/v1/topology', { signal: s }),
  doctor: (s) => api('/api/v1/meta/doctor', { signal: s }),
  osUpdates: (s) => api('/api/v1/system/updates', { signal: s }),

  // Auth, Users, Tokens, Sessions
  authStatus: () => api('/api/v1/auth/status', { skipAuthHook: true }),
  setup: (body) => api('/api/v1/auth/setup', { method: 'POST', body, skipAuthHook: true }),
  login: (body) => api('/api/v1/auth/login', { method: 'POST', body, skipAuthHook: true }),
  logout: () => api('/api/v1/auth/logout', { method: 'POST' }),
  changePassword: (body) => api('/api/v1/auth/password', { method: 'POST', body }),
  totpSetup: () => api('/api/v1/auth/totp/setup', { method: 'POST' }),
  totpVerify: (code) => api('/api/v1/auth/totp/verify', { method: 'POST', body: { code } }),
  totpDisable: (code) => api('/api/v1/auth/totp/disable', { method: 'POST', body: { code } }),
  sessions: (s) => api('/api/v1/auth/sessions', { signal: s }),
  revokeSession: (id) => api(`/api/v1/auth/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  revokeOtherSessions: () => api('/api/v1/auth/sessions/revoke-others', { method: 'POST' }),
  users: (s) => api('/api/v1/users', { signal: s }),
  createUser: (body) => api('/api/v1/users', { method: 'POST', body }),
  deleteUser: (u) => api(`/api/v1/users/${encodeURIComponent(u)}`, { method: 'DELETE' }),
  tokens: (s) => api('/api/v1/tokens', { signal: s }),
  createToken: (body) => api('/api/v1/tokens', { method: 'POST', body }),
  revokeToken: (id) => api(`/api/v1/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  settings: (s) => api('/api/v1/settings', { signal: s }),
  saveSettings: (body) => api('/api/v1/settings', { method: 'PUT', body }),

  // Processes
  processes: (sort = 'cpu', limit = 80, s) => api(`/api/v1/processes${buildQuery({ sort, limit })}`, { signal: s }),
  signalProcess: (pid, signalName) => api(`/api/v1/processes/${encodeURIComponent(pid)}/signal`, { method: 'POST', body: { signal: signalName } }),

  // Sites & Certs
  sites: (s) => api('/api/v1/sites', { signal: s }),
  previewSite: (site, action) => api('/api/v1/sites/preview', { method: 'POST', body: { site, action } }),
  saveSite: (site, isEdit) => api(isEdit ? `/api/v1/sites/${encodeURIComponent(site.name)}` : '/api/v1/sites', { method: isEdit ? 'PUT' : 'POST', body: site }),
  deleteSite: (name) => api(`/api/v1/sites/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  probeSite: (name) => api(`/api/v1/sites/${encodeURIComponent(name)}/probe`, { method: 'POST' }),
  siteRevisions: (name, s) => api(`/api/v1/sites/${encodeURIComponent(name)}/revisions`, { signal: s }),
  certs: (s) => api('/api/v1/certs', { signal: s }),
  inspectCert: (body) => api('/api/v1/certs/inspect', { method: 'POST', body }),
  importCert: (body) => api('/api/v1/certs/import', { method: 'POST', body }),
  selfSignedCert: (body) => api('/api/v1/certs/self-signed', { method: 'POST', body }),
  deleteCert: (id) => api(`/api/v1/certs/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // Stacks & Docker Explorer
  stacks: (s) => api('/api/v1/stacks', { signal: s }),
  previewStack: (stack, action) => api('/api/v1/stacks/preview', { method: 'POST', body: { stack, action } }),
  saveStack: (stack, isEdit) => api(isEdit ? `/api/v1/stacks/${encodeURIComponent(stack.name)}` : '/api/v1/stacks', { method: isEdit ? 'PUT' : 'POST', body: stack }),
  deleteStack: (name) => api(`/api/v1/stacks/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  stackEnv: (name) => api(`/api/v1/stacks/${encodeURIComponent(name)}/env`),
  stackAction: (name, action) => api(`/api/v1/stacks/${encodeURIComponent(name)}/action`, { method: 'POST', body: { action } }),
  stackAdopt: (name) => api(`/api/v1/stacks/${encodeURIComponent(name)}/adopt`, { method: 'POST' }),
  dockerInfo: (s) => api('/api/v1/docker/info', { signal: s }),
  dockerContainers: (all = true, s) => api(`/api/v1/docker/containers${buildQuery({ all: all ? 1 : 0 })}`, { signal: s }),
  dockerContainerAction: (id, action) => api(`/api/v1/docker/containers/${encodeURIComponent(id)}/${encodeURIComponent(action)}`, { method: 'POST' }),
  dockerContainerInspect: (id) => api(`/api/v1/docker/containers/${encodeURIComponent(id)}/inspect`),
  dockerStats: (s) => api('/api/v1/docker/stats', { signal: s }),
  dockerImages: (s) => api('/api/v1/docker/images', { signal: s }),
  dockerPullImage: (ref) => api('/api/v1/docker/images/pull', { method: 'POST', body: { ref } }),
  dockerRemoveImage: (id, force = false) => api(`/api/v1/docker/images/${encodeURIComponent(id)}${buildQuery({ force: force ? 1 : '' })}`, { method: 'DELETE' }),
  dockerVolumes: (s) => api('/api/v1/docker/volumes', { signal: s }),
  dockerRemoveVolume: (name) => api(`/api/v1/docker/volumes/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  dockerNetworks: (s) => api('/api/v1/docker/networks', { signal: s }),
  dockerDF: (s) => api('/api/v1/docker/df', { signal: s }),
  dockerPrune: (kind = 'all') => api('/api/v1/docker/prune', { method: 'POST', body: { kind } }),
  dockerConvert: (command) => api('/api/v1/docker/convert', { method: 'POST', body: { command } }),

  // App Store (bilingual ?lang=zh|en)
  apps: (category = '', q = '', lang = 'zh', s) => api(`/api/v1/apps${buildQuery({ category, q, lang })}`, { signal: s }),
  appDetail: (id, lang = 'zh', s) => api(`/api/v1/apps/${encodeURIComponent(id)}${buildQuery({ lang })}`, { signal: s }),
  appPreview: (id, values, lang = 'zh') => api(`/api/v1/apps/${encodeURIComponent(id)}/preview${buildQuery({ lang })}`, { method: 'POST', body: { values } }),
  appDeploy: (id, values, mode = 'plan', lang = 'zh', startAfter = true) => api(`/api/v1/apps/${encodeURIComponent(id)}/deploy${buildQuery({ lang })}`, { method: 'POST', body: { values, mode, start_after: startAfter === undefined ? true : Boolean(startAfter) } }),

  // Native Services
  services: (s) => api('/api/v1/services', { signal: s }),
  previewService: (service, action) => api('/api/v1/services/preview', { method: 'POST', body: { service, action } }),
  saveService: (service, isEdit) => api(isEdit ? `/api/v1/services/${encodeURIComponent(service.name)}` : '/api/v1/services', { method: isEdit ? 'PUT' : 'POST', body: service }),
  deleteService: (name) => api(`/api/v1/services/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  serviceAction: (name, action) => api(`/api/v1/services/${encodeURIComponent(name)}/action`, { method: 'POST', body: { action } }),

  // Files
  fileRoots: (s) => api('/api/v1/files/roots', { signal: s }),
  fileList: (root, path, s) => api(`/api/v1/files${buildQuery({ root, path })}`, { signal: s }),
  fileStat: (root, path) => api(`/api/v1/files/stat${buildQuery({ root, path })}`),
  fileContent: (root, path, s) => api(`/api/v1/files/content${buildQuery({ root, path })}`, { signal: s }),
  filePreview: (body) => api('/api/v1/files/preview', { method: 'POST', body }),
  fileSave: (body) => api('/api/v1/files/content', { method: 'PUT', body }),
  fileMkdir: (body) => api('/api/v1/files/mkdir', { method: 'POST', body }),
  fileRename: (body) => api('/api/v1/files/rename', { method: 'POST', body }),
  fileChmod: (body) => api('/api/v1/files/chmod', { method: 'POST', body }),
  fileDelete: (root, path) => api(`/api/v1/files${buildQuery({ root, path })}`, { method: 'DELETE' }),
  fileSearch: (root, q, path = '', s) => api(`/api/v1/files/search${buildQuery({ root, q, path })}`, { signal: s }),
  fileUpload: (formData, options) => apiUpload('/api/v1/files/upload', formData, options),
  fileDownloadURL: (root, path) => `/api/v1/files/download${buildQuery({ root, path })}`,
  fileBatch: (body) => api('/api/v1/files/batch', { method: 'POST', body }),
  fileTrash: (root, s) => api(`/api/v1/files/trash${buildQuery({ root })}`, { signal: s }),
  fileTrashRestore: (root, id) => api('/api/v1/files/trash/restore', { method: 'POST', body: { root, id } }),
  fileTrashEmpty: (root) => api(`/api/v1/files/trash${buildQuery({ root })}`, { method: 'DELETE' }),
  fileArchive: (body) => api('/api/v1/files/archive', { method: 'POST', body }),
  fileExtract: (body) => api('/api/v1/files/extract', { method: 'POST', body }),
  fileFetch: (body) => api('/api/v1/files/fetch', { method: 'POST', body }),

  // Logs & Console
  logSources: (s) => api('/api/v1/logs/sources', { signal: s }),
  logsTail: (params, s) => api(`/api/v1/logs/tail${buildQuery(params)}`, { signal: s }),
  logsDownloadURL: (params) => `/api/v1/logs/download${buildQuery(params)}`,
  consoleExec: (command) => api('/api/v1/console/exec', { method: 'POST', body: { command } }),

  // Firewall
  firewall: (s) => api('/api/v1/firewall', { signal: s }),
  firewallPreview: (state) => api('/api/v1/firewall/preview', { method: 'POST', body: state }),
  firewallApply: (state, expectedRevision) => api('/api/v1/firewall', { method: 'PUT', body: { state, expected_revision: expectedRevision } }),
  firewallConfirm: () => api('/api/v1/firewall/confirm', { method: 'POST' }),
  firewallRollback: () => api('/api/v1/firewall/rollback', { method: 'POST' }),

  // Cron, Backups, S3, Revisions
  schedules: (s) => api('/api/v1/schedules', { signal: s }),
  schedulePreview: (expr, s) => api(`/api/v1/schedules/preview${buildQuery({ expr })}`, { signal: s }),
  saveSchedule: (task, isEdit) => api(isEdit ? `/api/v1/schedules/${encodeURIComponent(task.id)}` : '/api/v1/schedules', { method: isEdit ? 'PUT' : 'POST', body: task }),
  deleteSchedule: (id) => api(`/api/v1/schedules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  runSchedule: (id) => api(`/api/v1/schedules/${encodeURIComponent(id)}/run`, { method: 'POST' }),
  scheduleRuns: (id, limit = 30, s) => api(`/api/v1/schedules/${encodeURIComponent(id)}/runs${buildQuery({ limit })}`, { signal: s }),
  backupPolicies: (s) => api('/api/v1/backups/policies', { signal: s }),
  saveBackupPolicies: (policies) => api('/api/v1/backups/policies', { method: 'PUT', body: policies }),
  backupArchives: (s) => api('/api/v1/backups/archives', { signal: s }),
  runBackup: (body) => api('/api/v1/backups/run', { method: 'POST', body }),
  verifyBackup: (id, passphrase) => api(`/api/v1/backups/archives/${encodeURIComponent(id)}/verify`, { method: 'POST', body: { passphrase } }),
  restorePreview: (id, passphrase) => api(`/api/v1/backups/archives/${encodeURIComponent(id)}/restore-preview`, { method: 'POST', body: { passphrase } }),
  restoreBackup: (id, passphrase) => api(`/api/v1/backups/archives/${encodeURIComponent(id)}/restore`, { method: 'POST', body: { passphrase } }),
  deleteBackup: (id) => api(`/api/v1/backups/archives/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  s3DownloadURL: (key) => `/api/v1/backups/s3/objects/download${buildQuery({ key })}`,
  s3Download: (key, fallbackFilename = '', options = {}) => apiDownload(`/api/v1/backups/s3/objects/download${buildQuery({ key })}`, fallbackFilename || String(key || '').split('/').pop() || 'backup.tar.gz', options),
  s3DeleteObject: (key) => api('/api/v1/backups/s3/objects', { method: 'DELETE', body: { key } }),
  s3RestoreObject: (key, opts = {}) => api('/api/v1/backups/s3/restore', { method: 'POST', body: { key, dry_run: Boolean(opts.dry_run), confirm: Boolean(opts.confirm) } }),
  revisions: (target = '', limit = 50, s) => api(`/api/v1/revisions${buildQuery({ target, limit })}`, { signal: s }),
  revisionDiff: (id) => api(`/api/v1/revisions/${encodeURIComponent(id)}/diff`),
  rollbackRevision: (id) => api(`/api/v1/revisions/${encodeURIComponent(id)}/rollback`, { method: 'POST' }),

  // Plans & Drift
  plans: (status = '', s) => api(`/api/v1/plans${buildQuery({ status })}`, { signal: s }),
  createPlan: (body) => api('/api/v1/plans', { method: 'POST', body }),
  approvePlan: (id, body = {}) => api(`/api/v1/plans/${encodeURIComponent(id)}/approve`, { method: 'POST', body }),
  rejectPlan: (id, reason = '') => api(`/api/v1/plans/${encodeURIComponent(id)}/reject`, { method: 'POST', body: { reason } }),
  drift: (s) => api('/api/v1/drift', { signal: s }),
  adoptDrift: (path) => api('/api/v1/drift/adopt', { method: 'POST', body: { path } }),
  driftRevert: (target) => api('/api/v1/drift/revert', { method: 'POST', body: Array.isArray(target) ? { targets: target } : { target } }),

  // Probes
  probeUpdate: (id, payload) => api(`/api/v1/probes/${encodeURIComponent(id)}`, { method: 'PUT', body: payload }),
  probeHistory: (id, limit = 50, s) => api(`/api/v1/probes/${encodeURIComponent(id)}/history${buildQuery({ limit })}`, { signal: s }),

  // Alerts & Audit
  alertRules: (s) => api('/api/v1/alerts/rules', { signal: s }),
  saveAlertRule: (rule, isEdit) => api(isEdit ? `/api/v1/alerts/rules/${encodeURIComponent(rule.id)}` : '/api/v1/alerts/rules', { method: isEdit ? 'PUT' : 'POST', body: rule }),
  deleteAlertRule: (id) => api(`/api/v1/alerts/rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  alertChannels: (s) => api('/api/v1/alerts/channels', { signal: s }),
  saveAlertChannel: (body) => api('/api/v1/alerts/channels', { method: 'POST', body }),
  deleteAlertChannel: (id) => api(`/api/v1/alerts/channels/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  testAlertChannel: (id) => api(`/api/v1/alerts/channels/${encodeURIComponent(id)}/test`, { method: 'POST' }),
  alertHistory: (limit = 100, s) => api(`/api/v1/alerts/history${buildQuery({ limit })}`, { signal: s }),
  alertState: (s) => api('/api/v1/alerts/state', { signal: s }),
  audit: (params = {}, s) => api(`/api/v1/audit${buildQuery(params)}`, { signal: s }),
  auditListWithMeta: (params = {}, s) => apiWithMeta(`/api/v1/audit${buildQuery(params)}`, { signal: s }),
  auditVerify: (s) => api('/api/v1/audit/verify', { signal: s }),
  auditExportURL: (format = 'jsonl') => `/api/v1/audit/export${buildQuery({ format })}`,

  // Databases (PR #6 — #108)
  dbDrivers: (s) => api('/api/v1/databases/drivers', { signal: s }),
  dbConnections: (s) => api('/api/v1/databases/connections', { signal: s }),
  saveDBConnection: (body, isEdit) => api(isEdit ? `/api/v1/databases/connections/${encodeURIComponent(body.id)}` : '/api/v1/databases/connections', { method: isEdit ? 'PUT' : 'POST', body }),
  deleteDBConnection: (id) => api(`/api/v1/databases/connections/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  pingDBConnection: (id) => api(`/api/v1/databases/connections/${encodeURIComponent(id)}/ping`, { method: 'POST' }),
  listDBs: (id, s) => api(`/api/v1/databases/connections/${encodeURIComponent(id)}/dbs`, { signal: s }),
  createDB: (id, body) => api(`/api/v1/databases/connections/${encodeURIComponent(id)}/dbs`, { method: 'POST', body }),
  dropDB: (id, db) => api(`/api/v1/databases/connections/${encodeURIComponent(id)}/dbs/${encodeURIComponent(db)}?confirm=1`, { method: 'DELETE', body: { confirm: true } }),
  listDBTables: (id, db, s) => api(`/api/v1/databases/connections/${encodeURIComponent(id)}/dbs/${encodeURIComponent(db)}/tables`, { signal: s }),
  createDBUser: (id, body) => api(`/api/v1/databases/connections/${encodeURIComponent(id)}/users`, { method: 'POST', body }),
  dumpDB: (id, db) => api(`/api/v1/databases/connections/${encodeURIComponent(id)}/dbs/${encodeURIComponent(db)}/dump`, { method: 'POST' }),
  queryDB: (id, body) => api(`/api/v1/databases/connections/${encodeURIComponent(id)}/query`, { method: 'POST', body }),

  // ACME / Let's Encrypt (PR #6 — #108)
  acmeInfo: (s) => api('/api/v1/acme/info', { signal: s }),
  saveACMECloudflareToken: (token) => api('/api/v1/acme/cloudflare-token', { method: 'PUT', body: { token } }),
  acmeSetDNSCredentials: (provider, payload) => api(`/api/v1/acme/dns-credentials/${encodeURIComponent(provider)}`, { method: 'PUT', body: payload }),
  acmeDeleteDNSCredentials: (provider, keyName = '') => api(`/api/v1/acme/dns-credentials/${encodeURIComponent(provider)}${buildQuery({ key_name: keyName })}`, { method: 'DELETE' }),
  acmeOrders: (s) => api('/api/v1/acme/orders', { signal: s }),
  createACMEOrder: (body) => api('/api/v1/acme/orders', { method: 'POST', body }),
  verifyACMEOrder: (id) => api(`/api/v1/acme/orders/${encodeURIComponent(id)}/verify`, { method: 'POST' }),
  deleteACMEOrder: (id) => api(`/api/v1/acme/orders/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  acmeRenewDue: (withinDays = 30) => api('/api/v1/acme/renew-due', { method: 'POST', body: { within_days: withinDays } }),
  acmeLogs: (limit = 50, s) => api(`/api/v1/acme/logs${buildQuery({ limit })}`, { signal: s }),

  // PR #7: Security, SSH, Fail2ban, Toolbox, Snippets, Access Stats, Docker Create
  sshGet: (s) => api('/api/v1/security/ssh', { signal: s }),
  sshPreview: (body) => api('/api/v1/security/ssh/preview', { method: 'POST', body }),
  sshSave: (body) => api('/api/v1/security/ssh', { method: 'PUT', body }),
  sshKeys: (s) => api('/api/v1/security/ssh/keys', { signal: s }),
  sshKeyAdd: (body) => api('/api/v1/security/ssh/keys', { method: 'POST', body }),
  sshKeyDelete: (id) => api(`/api/v1/security/ssh/keys/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  fail2ban: (s) => api('/api/v1/security/fail2ban', { signal: s }),
  fail2banUnban: (jail, ip) => api('/api/v1/security/fail2ban/unban', { method: 'POST', body: { jail, ip } }),
  hostSessions: (s) => api('/api/v1/security/sessions', { signal: s }),
  toolboxInfo: (s) => api('/api/v1/toolbox/info', { signal: s }),
  toolboxHosts: (s) => api('/api/v1/toolbox/hosts', { signal: s }),
  toolboxHostsPreview: (entries) => api('/api/v1/toolbox/hosts/preview', { method: 'POST', body: { entries } }),
  toolboxHostsSave: (entries) => api('/api/v1/toolbox/hosts', { method: 'PUT', body: { entries } }),
  terminalSnippets: (s) => api('/api/v1/terminal/snippets', { signal: s }),
  saveTerminalSnippet: (body) => api('/api/v1/terminal/snippets', { method: 'POST', body }),
  deleteTerminalSnippet: (id) => api(`/api/v1/terminal/snippets/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  siteAccessStats: (name, s) => api(`/api/v1/sites/${encodeURIComponent(name)}/access-stats`, { signal: s }),
  dockerCreateNetwork: (body) => api('/api/v1/docker/networks', { method: 'POST', body }),
  dockerCreateVolume: (body) => api('/api/v1/docker/volumes', { method: 'POST', body }),
};
