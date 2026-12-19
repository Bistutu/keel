// Keel v1.0.1 reactive micro-store + AbortController view lifecycle + visibility-aware polling.
// Zero dependencies, safe in both browser and Node unit tests.

export function createStore(initialState = {}) {
  let state = { ...initialState };
  const listeners = new Set();

  function get(key) {
    return key === undefined ? state : state[key];
  }

  function emit(changedKeys) {
    for (const fn of [...listeners]) {
      try {
        fn(state, changedKeys);
      } catch {
        // Keep other subscribers healthy if one callback throws.
      }
    }
  }

  function set(patch) {
    if (!patch || typeof patch !== 'object') return;
    const changed = [];
    let next = state;
    for (const [k, v] of Object.entries(patch)) {
      if (!Object.is(state[k], v)) {
        if (next === state) next = { ...state };
        next[k] = v;
        changed.push(k);
      }
    }
    if (changed.length > 0) {
      state = next;
      emit(changed);
    }
  }

  function update(key, updater) {
    const prev = state[key];
    const nextVal = typeof updater === 'function' ? updater(prev) : updater;
    set({ [key]: nextVal });
    return nextVal;
  }

  function subscribe(fn) {
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  function select(keys, fn) {
    const keySet = new Set(Array.isArray(keys) ? keys : [keys]);
    return subscribe((next, changed) => {
      if (changed.some((k) => keySet.has(k))) fn(next, changed);
    });
  }

  return { get, set, update, subscribe, select };
}

/**
 * Manages async cancellation, SSE/WS cleanup, listeners, and tab-visibility-paused polling
 * for a single mounted view or tab. Calling dispose() guarantees zero leaked resources.
 */
export function createViewScope(doc = typeof document !== 'undefined' ? document : null) {
  const controller = new AbortController();
  const cleanups = [];
  let disposed = false;

  function onCleanup(fn) {
    if (typeof fn !== 'function') return;
    if (disposed) {
      try {
        fn();
      } catch {
        /* ignore cleanup error */
      }
      return;
    }
    cleanups.push(fn);
  }

  function addListener(target, event, handler, options) {
    if (!target || typeof target.addEventListener !== 'function') return;
    target.addEventListener(event, handler, options);
    onCleanup(() => target.removeEventListener(event, handler, options));
  }

  function poll(task, intervalMs, { immediate = false, pauseWhenHidden = true } = {}) {
    const ms = Math.max(1000, Number(intervalMs) || 5000);
    let timer = null;
    let inFlight = false;

    const runOnce = async () => {
      if (disposed || inFlight) return;
      if (pauseWhenHidden && doc && doc.hidden) return;
      inFlight = true;
      try {
        await task(controller.signal);
      } catch {
        // Callers handle/display request errors inside task.
      } finally {
        inFlight = false;
      }
    };

    const start = () => {
      if (disposed || timer !== null) return;
      timer = setInterval(runOnce, ms);
    };

    const stop = () => {
      if (timer !== null) {
        clearInterval(timer);
        timer = null;
      }
    };

    if (immediate) runOnce();
    start();

    if (pauseWhenHidden && doc && typeof doc.addEventListener === 'function') {
      const onVis = () => {
        if (doc.hidden) {
          stop();
        } else {
          runOnce();
          start();
        }
      };
      addListener(doc, 'visibilitychange', onVis);
    }

    onCleanup(stop);
    return { trigger: runOnce, stop, start };
  }

  function dispose() {
    if (disposed) return;
    disposed = true;
    controller.abort();
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      try {
        fn();
      } catch {
        /* ignore cleanup errors during teardown */
      }
    }
  }

  return {
    signal: controller.signal,
    get disposed() {
      return disposed;
    },
    onCleanup,
    addListener,
    poll,
    dispose,
  };
}

export const defaultStore = createStore({
  theme: 'light',
  lang: 'zh',
  route: { view: 'overview', id: '', params: {} },
  sidebarCollapsed: false,
  chartRange: '1h',
  auth: { initialized: false, authenticated: false },
  overview: null,
  deadman: { active: false },
  dirty: false,
});
