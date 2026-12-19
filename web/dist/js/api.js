let csrfToken = '';

export function setCSRF(token) {
  csrfToken = token || '';
}

export async function api(path, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = { ...(options.headers || {}) };
  let body = options.body;
  if (body !== undefined && typeof body !== 'string') {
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
  });
  let payload = null;
  try {
    payload = await resp.json();
  } catch {
    throw new Error(`HTTP ${resp.status}`);
  }
  if (!resp.ok || !payload || payload.ok === false) {
    const msg = payload?.error?.message || `HTTP ${resp.status}`;
    const err = new Error(msg);
    err.code = payload?.error?.code || 'http_error';
    err.status = resp.status;
    throw err;
  }
  return payload.data;
}

export function openLogStream(source, query, level, onLogs, onError) {
  const params = new URLSearchParams({ source: source || 'audit' });
  if (query) params.set('q', query);
  if (level && level !== 'all') params.set('level', level);
  const es = new EventSource(`/api/v1/logs/stream?${params.toString()}`);
  es.addEventListener('logs', (ev) => {
    try {
      onLogs(JSON.parse(ev.data));
    } catch {
      /* ignore malformed frame */
    }
  });
  es.onerror = () => {
    if (onError) onError();
  };
  return es;
}
