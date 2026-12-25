import test from 'node:test';
import assert from 'node:assert/strict';

import { installDOMEnv, resetDOM, makeJSONResponse } from './helpers/dom-env.mjs';
import {
  setCSRF,
  getCSRF,
  setUnauthorizedHandler,
  api,
  apiWithMeta,
  apiUpload,
  apiDownload,
  openLogStream,
  terminalWSURL,
  keelAPI,
} from '../dist/js/api.js';

const env = installDOMEnv();

test.beforeEach(() => {
  resetDOM();
  setCSRF('');
  setUnauthorizedHandler(null);
});

test('setCSRF/getCSRF and api()/apiWithMeta() attach CSRF only on mutations and unwrap envelopes', async () => {
  assert.equal(getCSRF(), '');
  setCSRF('csrf-tok-123');
  assert.equal(getCSRF(), 'csrf-tok-123');

  env.setFetch(async (url, init) => {
    if (url === '/api/v1/sites' && init.method === 'GET') {
      return makeJSONResponse({ ok: true, data: [{ name: 'blog' }], meta: { total: 1 } });
    }
    if (url === '/api/v1/sites' && init.method === 'POST') {
      return makeJSONResponse({ ok: true, data: { saved: true } }, 201);
    }
    return makeJSONResponse({ ok: false, error: { code: 'not_found', message: 'missing' } }, 404);
  });

  const got = await api('/api/v1/sites');
  assert.deepEqual(got, [{ name: 'blog' }]);
  assert.equal(env.fetchCalls[0].headers['X-Keel-CSRF'], undefined);
  assert.equal(env.fetchCalls[0].init.credentials, 'same-origin');

  const withMeta = await apiWithMeta('/api/v1/sites');
  assert.deepEqual(withMeta, { data: [{ name: 'blog' }], meta: { total: 1 } });

  const created = await api('/api/v1/sites', { method: 'POST', body: { name: 'docs' } });
  assert.deepEqual(created, { saved: true });
  const postCall = env.fetchCalls[2];
  assert.equal(postCall.headers['X-Keel-CSRF'], 'csrf-tok-123');
  assert.equal(postCall.headers['Content-Type'], 'application/json');
  assert.equal(postCall.body, JSON.stringify({ name: 'docs' }));

  await assert.rejects(
    () => api('/api/v1/missing'),
    (err) => err.status === 404 && err.code === 'not_found' && err.message === 'missing'
  );
});

test('api() invokes unauthorized hook on 401 unless skipAuthHook is true and rejects malformed JSON', async () => {
  let unauthCalls = 0;
  setUnauthorizedHandler(() => { unauthCalls += 1; });

  env.setFetch(async (url) => {
    if (url === '/api/v1/protected') {
      return makeJSONResponse({ ok: false, error: { code: 'unauthorized', message: 'expired' } }, 401);
    }
    if (url === '/api/v1/bad-json') {
      return makeJSONResponse('not-json-html', 502);
    }
    return makeJSONResponse({ ok: false, error: { code: 'logic_err', message: 'nope' } }, 200);
  });

  await assert.rejects(() => api('/api/v1/protected'), (e) => e.status === 401 && e.code === 'unauthorized');
  assert.equal(unauthCalls, 1);

  await assert.rejects(() => api('/api/v1/protected', { skipAuthHook: true }), (e) => e.status === 401);
  assert.equal(unauthCalls, 1);

  await assert.rejects(() => api('/api/v1/bad-json'), (e) => e.status === 502 && e.code === 'http_error');
  await assert.rejects(() => api('/api/v1/soft-fail'), (e) => e.status === 200 && e.code === 'logic_err');
});

test('apiUpload() supports both fetch path and XHR progress path with CSRF, 401 hook, AbortSignal, and error envelopes', async () => {
  setCSRF('csrf-upload-9');
  let unauthCount = 0;
  setUnauthorizedHandler(() => { unauthCount += 1; });

  // 1. Fetch fallback (no onProgress): keeps FormData body without forcing application/json
  env.setFetch(async () => makeJSONResponse({ ok: true, data: { path: 'notes/a.txt' } }, 201));
  const fd1 = new FormData();
  fd1.append('path', 'notes');
  const fetchRes = await apiUpload('/api/v1/files/upload', fd1);
  assert.deepEqual(fetchRes, { path: 'notes/a.txt' });
  assert.equal(env.fetchCalls[0].method, 'POST');
  assert.equal(env.fetchCalls[0].headers['X-Keel-CSRF'], 'csrf-upload-9');
  assert.equal(env.fetchCalls[0].headers['Content-Type'], undefined);

  // 2. XHR path with onProgress + custom header + 201 success
  const progressEvents = [];
  env.setXHRHandler((xhr) => {
    xhr.emitProgress(50, 200);
    xhr.emitProgress(200, 200);
    xhr.respond(201, { ok: true, data: { uploaded: true } });
  });
  const xhrRes = await apiUpload('/api/v1/files/upload', fd1, {
    headers: { 'X-Custom': '1' },
    onProgress: (pct, loaded, total) => progressEvents.push([pct, loaded, total]),
  });
  assert.deepEqual(xhrRes, { uploaded: true });
  assert.deepEqual(progressEvents, [[25, 50, 200], [100, 200, 200]]);
  const xhr0 = env.xhrInstances[0];
  assert.equal(xhr0.method, 'POST');
  assert.equal(xhr0.withCredentials, true);
  assert.equal(xhr0.headers['X-Keel-CSRF'], 'csrf-upload-9');
  assert.equal(xhr0.headers['X-Custom'], '1');

  // 3. XHR 401 fires unauthorized hook and surfaces JSON error code
  env.setXHRHandler((xhr) => {
    xhr.respond(401, { ok: false, error: { code: 'csrf_invalid', message: 'bad csrf' } });
  });
  await assert.rejects(
    () => apiUpload('/api/v1/files/upload', fd1, { onProgress: () => {} }),
    (e) => e.status === 401 && e.code === 'csrf_invalid' && e.message === 'bad csrf'
  );
  assert.equal(unauthCount, 1);

  // 4. XHR 200 with ok:false rejects cleanly
  env.setXHRHandler((xhr) => {
    xhr.respond(200, { ok: false, error: { code: 'quota_exceeded', message: 'disk full' } });
  });
  await assert.rejects(
    () => apiUpload('/api/v1/files/upload', fd1, { onProgress: () => {} }),
    (e) => e.code === 'quota_exceeded' && e.message === 'disk full'
  );

  // 5. XHR network error
  env.setXHRHandler((xhr) => xhr.failNetwork());
  await assert.rejects(
    () => apiUpload('/api/v1/files/upload', fd1, { onProgress: () => {} }),
    (e) => e.code === 'network_error'
  );

  // 6. Pre-aborted and mid-flight AbortSignal
  const preAbort = new AbortController();
  preAbort.abort();
  await assert.rejects(
    () => apiUpload('/api/v1/files/upload', fd1, { onProgress: () => {}, signal: preAbort.signal }),
    (e) => e.name === 'AbortError' && e.code === 'aborted'
  );

  const liveAbort = new AbortController();
  env.setXHRHandler(() => { /* keep pending until aborted */ });
  const pending = apiUpload('/api/v1/files/upload', fd1, { onProgress: () => {}, signal: liveAbort.signal });
  liveAbort.abort();
  await assert.rejects(() => pending, (e) => e.name === 'AbortError');
  assert.equal(env.xhrInstances[env.xhrInstances.length - 1].aborted, true);
});

test('apiDownload() decodes RFC 5987 UTF-8, quoted, bare, and fallback filenames and handles errors', async () => {
  let unauthCount = 0;
  setUnauthorizedHandler(() => { unauthCount += 1; });

  env.setFetch(async (url) => {
    if (url.includes('utf8')) {
      return makeJSONResponse('archive-bytes', 200, {
        'Content-Disposition': `attachment; filename="fallback.tar.gz"; filename*=UTF-8''keel-%E5%A4%87%E4%BB%BD.tar.gz`,
      });
    }
    if (url.includes('quoted')) {
      return makeJSONResponse('csv-bytes', 200, {
        'Content-Disposition': 'attachment; filename="audit-2026.csv"',
      });
    }
    if (url.includes('bare')) {
      return makeJSONResponse('log-bytes', 200, {
        'Content-Disposition': 'attachment; filename=app.log',
      });
    }
    if (url.includes('none')) {
      return makeJSONResponse('raw-bytes', 200, {});
    }
    return makeJSONResponse({ ok: false, error: { code: 'unauthorized', message: 'login required' } }, 401);
  });

  assert.equal(await apiDownload('/dl?utf8=1', 'default.bin'), 'keel-备份.tar.gz');
  assert.equal(await apiDownload('/dl?quoted=1', 'default.bin'), 'audit-2026.csv');
  assert.equal(await apiDownload('/dl?bare=1', 'default.bin'), 'app.log');
  assert.equal(await apiDownload('/dl?none=1', 'default.bin'), 'default.bin');
  assert.equal(env.clickedLinks.length, 4);
  assert.equal(env.clickedLinks[0].download, 'keel-备份.tar.gz');
  assert.equal(env.blobURLs.length, 4);

  await assert.rejects(
    () => apiDownload('/dl?fail=1'),
    (e) => e.status === 401 && e.code === 'unauthorized'
  );
  assert.equal(unauthCount, 1);
});

test('openLogStream() builds query string, parses logs/log events, ignores malformed frames, and handles errors', () => {
  const received = [];
  let opened = 0;
  let errored = 0;
  const es = openLogStream(
    { source: 'container', target: 'web', query: 'err', level: 'all', since: '5m' },
    (batch) => received.push(batch),
    () => { errored += 1; },
    () => { opened += 1; }
  );

  assert.equal(env.eventSources.length, 1);
  assert.equal(es.url, '/api/v1/logs/stream?source=container&target=web&q=err&since=5m');

  es.emitOpen();
  es.emitEvent('logs', [{ message: 'line 1' }, { message: 'line 2' }]);
  es.emitEvent('log', { message: 'single line' });
  es.emitEvent('logs', '{bad json');
  es.emitEvent('log', '{bad json');
  es.emitError();

  assert.equal(opened, 1);
  assert.equal(errored, 1);
  assert.deepEqual(received, [
    [{ message: 'line 1' }, { message: 'line 2' }],
    [{ message: 'single line' }],
  ]);
  es.close();
});

test('terminalWSURL() maps http->ws and https->wss and keelAPI routes match backend contract', async () => {
  env.location.protocol = 'http:';
  env.location.host = '127.0.0.1:8090';
  assert.equal(terminalWSURL(), 'ws://127.0.0.1:8090/api/v1/terminal/ws');

  env.location.protocol = 'https:';
  env.location.host = 'panel.example.com';
  assert.equal(terminalWSURL(), 'wss://panel.example.com/api/v1/terminal/ws');

  setCSRF('csrf-k');
  env.setFetch(async () => makeJSONResponse({ ok: true, data: {} }));
  await keelAPI.snapshot('6h');
  await keelAPI.search('nginx');
  await keelAPI.saveSite({ name: 'blog' }, false);
  await keelAPI.saveSite({ name: 'blog' }, true);
  await keelAPI.probeUpdate('p1', { name: 'api' });
  await keelAPI.s3RestoreObject('backups/a.tar.gz', { dry_run: true });
  await keelAPI.acmeSetDNSCredentials('alidns', { credential: 'a:b' });
  await keelAPI.acmeDeleteDNSCredentials('alidns', 'custom_key');

  const urls = env.fetchCalls.map((c) => `${c.method} ${c.url}`);
  assert.deepEqual(urls, [
    'GET /api/v1/dashboard/snapshot?range=6h',
    'GET /api/v1/search?q=nginx',
    'POST /api/v1/sites',
    'PUT /api/v1/sites/blog',
    'PUT /api/v1/probes/p1',
    'POST /api/v1/backups/s3/restore',
    'PUT /api/v1/acme/dns-credentials/alidns',
    'DELETE /api/v1/acme/dns-credentials/alidns?key_name=custom_key',
  ]);
});
