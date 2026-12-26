/* ==========================================================================
   Keel Official Site — Interactive Logic, i18n, Syntax Highlighting & Lightbox
   Zero build step · Zero external dependencies · Safe DOM rendering
   ========================================================================== */

(() => {
  'use strict';

  const THEME_KEY = 'keel-site-theme';
  const LANG_KEY = 'keel-site-lang';
  const root = document.documentElement;
  const dict = window.KEEL_I18N || { en: {}, zh: {} };
  const is404 = document.body?.dataset.page === '404';

  const SVG_CHECK = '<svg class="cell-icon is-yes" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.2 8.4l3 3 6.6-6.8"/></svg>';
  const SVG_MINUS = '<svg class="cell-icon is-no" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M3.5 8h9"/></svg>';
  const SVG_CHEVRON = '<svg class="faq-chevron" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6l4 4 4-4"/></svg>';
  const SVG_POINT = '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.2 8.4l3 3 6.6-6.8"/></svg>';

  const SHOWCASE_SLIDES = [
    { id: 'acme',     src: './assets/acme-card-ui.png',       doc: 'docs.html#operations',      mobile: false },
    { id: 'overview', src: './assets/overview-light.png',     doc: 'docs.html#getting-started', mobile: false },
    { id: 'drift',    src: './assets/backups-drift-dark.png', doc: 'docs.html#operations',      mobile: false },
    { id: 'apps',     src: './assets/app-store-wizard.png',   doc: 'docs.html#getting-started', mobile: false },
    { id: 'plans',    src: './assets/plans-mcp-light.png',    doc: 'docs.html#mcp',             mobile: false },
    { id: 'mobile',   src: './assets/overview-mobile.png',    doc: 'docs.html#overview',        mobile: true  },
  ];

  const QUICKSTART_SNIPPETS = {
    script: {
      lang: 'sh',
      title: 'install.sh',
      code: [
        '# Download and inspect with --dry-run first',
        'curl -fsSL https://raw.githubusercontent.com/Bistutu/keel/main/scripts/install.sh -o install.sh',
        'sh install.sh --dry-run',
        '',
        '# Install binary + hardened systemd unit (safe profile)',
        'sudo sh install.sh --service systemd --profile safe',
        '',
        '# Remove Keel anytime without touching managed configs',
        'sudo sh install.sh --uninstall',
      ].join('\n'),
    },
    source: {
      lang: 'sh',
      title: 'build from source',
      code: [
        'git clone https://github.com/Bistutu/keel.git',
        'cd keel',
        'make build',
        '',
        '# Optional: seed sample sites, Compose stack, drift & AI plan',
        './dist/keel seed --data ./data',
        '',
        '# Check available host drivers and permissions',
        './dist/keel doctor --data ./data',
        '',
        '# Start bound to loopback (127.0.0.1:8090)',
        './dist/keel serve --data ./data --addr 127.0.0.1:8090',
      ].join('\n'),
    },
    docker: {
      lang: 'yaml',
      title: 'docker-compose.yml',
      code: [
        'services:',
        '  keel:',
        '    image: ghcr.io/bistutu/keel:latest',
        '    restart: unless-stopped',
        '    ports:',
        '      - "127.0.0.1:8090:8090"   # loopback only; put TLS/VPN in front',
        '    environment:',
        '      - KEEL_DATA_DIR=/data',
        '      - KEEL_BIND_ADDR=0.0.0.0:8090',
        '      - KEEL_ALLOW_SHELL=false',
        '    volumes:',
        '      - keel_data:/data',
        '    read_only: true',
        '    cap_drop: [ALL]',
        '    security_opt: [no-new-privileges:true]',
        '',
        'volumes:',
        '  keel_data:',
      ].join('\n'),
    },
    systemd: {
      lang: 'sh',
      title: 'systemd unit',
      code: [
        '# Generate a hardened systemd unit file (safe or operator)',
        'keel service print-unit \\',
        '  --data /etc/keel \\',
        '  --addr 127.0.0.1:8090 \\',
        '  --profile safe | sudo tee /etc/systemd/system/keel.service',
        '',
        'sudo systemctl daemon-reload',
        'sudo systemctl enable --now keel',
        'keel healthcheck --addr http://127.0.0.1:8090',
      ].join('\n'),
    },
  };

  /* ------------------------------------------------------------------------
     Helpers
     ------------------------------------------------------------------------ */

  function getPath(obj, path) {
    return path.split('.').reduce((acc, k) => (acc && acc[k] !== undefined ? acc[k] : undefined), obj);
  }

  function t(path) {
    const val = getPath(dict[state.lang], path);
    return val !== undefined ? val : getPath(dict.en, path);
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function formatInlineCode(str) {
    return escapeHtml(str).replace(/`([^`]+)`/g, '<code>$1</code>');
  }

  function prefersReducedMotion() {
    return Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }

  function detectLang() {
    try {
      const saved = localStorage.getItem(LANG_KEY);
      if (saved === 'en' || saved === 'zh') return saved;
    } catch { /* ignore storage errors */ }
    const navLang = (navigator.language || '').toLowerCase();
    return navLang.startsWith('zh') ? 'zh' : 'en';
  }

  function detectTheme() {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved === 'light' || saved === 'dark') return saved;
    } catch { /* ignore storage errors */ }
    return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function setTheme(theme, suppressTransitions = true) {
    const changing = suppressTransitions && root.dataset.theme && root.dataset.theme !== theme;
    if (changing) {
      root.classList.add('is-theme-switching');
    }
    root.dataset.theme = theme;
    const themeMeta = document.querySelector('meta[name="theme-color"]');
    if (themeMeta) {
      themeMeta.setAttribute('content', theme === 'dark' ? '#0b0d10' : '#fbfcfd');
    }
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch { /* ignore */ }
    if (changing) {
      void root.offsetHeight;
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          root.classList.remove('is-theme-switching');
        });
      });
    }
  }

  function getFocusable(container) {
    if (!container) return [];
    const selector = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    return Array.from(container.querySelectorAll(selector)).filter((el) => {
      if (el.hidden || el.closest('[hidden], [inert]')) return false;
      const style = window.getComputedStyle(el);
      return style.visibility !== 'hidden' && style.display !== 'none';
    });
  }

  function trapFocus(container, e) {
    const focusables = getFocusable(container);
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;
    if (!container.contains(active)) {
      e.preventDefault();
      (e.shiftKey ? last : first).focus();
      return;
    }
    if (e.shiftKey && active === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && active === last) {
      e.preventDefault();
      first.focus();
    }
  }

  function wireTablist(selector, onSelectByIndex) {
    const tabs = Array.from(document.querySelectorAll(selector));
    if (!tabs.length) return;
    tabs.forEach((btn, idx) => {
      btn.addEventListener('click', () => onSelectByIndex(idx, btn));
      btn.addEventListener('keydown', (e) => {
        let nextIdx = -1;
        if (e.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
        else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (e.key === 'Home') nextIdx = 0;
        else if (e.key === 'End') nextIdx = tabs.length - 1;
        else return;

        e.preventDefault();
        const targetBtn = tabs[nextIdx];
        onSelectByIndex(nextIdx, targetBtn);
        targetBtn?.focus();
      });
    });
  }

  async function copyText(text, btn, idleLabel) {
    const okLabel = t(btn.dataset.copyContext === 'mcp' ? 'mcp.copied' : 'quickstart.copied') || 'Copied ✓';
    const failLabel = t('quickstart.copyFailed') || 'Copy failed';
    let ok = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch { /* fallback below */ }
    if (!ok) {
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.className = 'sr-only';
        document.body.appendChild(ta);
        ta.select();
        ok = document.execCommand('copy');
        ta.remove();
      } catch {
        ok = false;
      }
    }
    btn.textContent = ok ? okLabel : failLabel;
    btn.classList.toggle('is-copied', ok);
    clearTimeout(btn._copyTimer);
    btn._copyTimer = setTimeout(() => {
      btn.textContent = idleLabel();
      btn.classList.remove('is-copied');
    }, 1500);
  }

  /* ------------------------------------------------------------------------
     Safe Vanilla-JS Syntax Highlighter
     ------------------------------------------------------------------------ */

  const SH_COMMANDS = new Set([
    'curl', 'sh', 'sudo', 'git', 'cd', 'make', 'keel', 'tee', 'systemctl',
    'claude', 'codex', 'export', 'docker', 'mkdir', 'cp', 'chmod',
  ]);

  function highlightShellLine(line) {
    const trimmed = line.trimStart();
    if (trimmed.startsWith('#')) {
      return `<span class="tok-comment">${escapeHtml(line)}</span>`;
    }
    let out = '';
    let i = 0;
    let expectCmd = true;
    const n = line.length;
    while (i < n) {
      const ch = line[i];
      if (ch === ' ' || ch === '\t') {
        out += ch;
        i++;
        continue;
      }
      if (ch === '|' || (ch === '&' && line[i + 1] === '&')) {
        const op = ch === '|' ? '|' : '&&';
        out += `<span class="tok-punct">${escapeHtml(op)}</span>`;
        i += op.length;
        expectCmd = true;
        continue;
      }
      if (ch === '\\' && i === n - 1) {
        out += '<span class="tok-punct">\\</span>';
        i++;
        continue;
      }
      if (ch === '"' || ch === "'") {
        let j = i + 1;
        while (j < n && (line[j] !== ch || line[j - 1] === '\\')) j++;
        if (j < n) j++;
        out += `<span class="tok-string">${escapeHtml(line.slice(i, j))}</span>`;
        i = j;
        expectCmd = false;
        continue;
      }
      let j = i;
      while (j < n && !' \t|&'.includes(line[j])) j++;
      const tok = line.slice(i, j);
      if (tok.startsWith('#')) {
        out += `<span class="tok-comment">${escapeHtml(line.slice(i))}</span>`;
        break;
      } else if (tok.startsWith('-')) {
        out += `<span class="tok-flag">${escapeHtml(tok)}</span>`;
        expectCmd = false;
      } else if (tok.startsWith('$') || /^[A-Z_][A-Z0-9_]*=/.test(tok)) {
        out += `<span class="tok-var">${escapeHtml(tok)}</span>`;
        expectCmd = false;
      } else if (expectCmd && (SH_COMMANDS.has(tok) || tok.startsWith('./'))) {
        out += `<span class="tok-cmd">${escapeHtml(tok)}</span>`;
        expectCmd = tok === 'sudo';
      } else if (/^https?:\/\//.test(tok)) {
        out += `<span class="tok-string">${escapeHtml(tok)}</span>`;
        expectCmd = false;
      } else {
        out += escapeHtml(tok);
        expectCmd = false;
      }
      i = j;
    }
    return out;
  }

  function highlightYamlLine(line) {
    const trimmed = line.trimStart();
    if (trimmed.startsWith('#')) {
      return `<span class="tok-comment">${escapeHtml(line)}</span>`;
    }
    let code = line;
    let comment = '';
    const cIdx = line.indexOf('  #');
    if (cIdx !== -1) {
      code = line.slice(0, cIdx);
      comment = line.slice(cIdx);
    }
    const kv = code.match(/^(\s*-\s*|\s*)([A-Za-z0-9_.-]+)(:)(\s*)(.*)$/);
    if (kv) {
      const [, indent, key, colon, space, val] = kv;
      let valHtml = escapeHtml(val);
      if (/^["'].*["']$/.test(val)) {
        valHtml = `<span class="tok-string">${valHtml}</span>`;
      } else if (/^(true|false|null|~)$/i.test(val)) {
        valHtml = `<span class="tok-keyword">${valHtml}</span>`;
      } else if (/^\[.*\]$/.test(val)) {
        valHtml = `<span class="tok-punct">[</span><span class="tok-keyword">${escapeHtml(val.slice(1, -1))}</span><span class="tok-punct">]</span>`;
      } else if (/^\d+(\.\d+)?$/.test(val)) {
        valHtml = `<span class="tok-number">${valHtml}</span>`;
      } else if (val) {
        valHtml = `<span class="tok-string">${valHtml}</span>`;
      }
      const lead = indent.includes('-')
        ? escapeHtml(indent.replace('-', '')) + '<span class="tok-punct">-</span> '
        : escapeHtml(indent);
      return `${lead}<span class="tok-key">${escapeHtml(key)}</span><span class="tok-punct">${colon}</span>${space}${valHtml}${comment ? `<span class="tok-comment">${escapeHtml(comment)}</span>` : ''}`;
    }
    const listItem = code.match(/^(\s*)(-)(\s+)(.*)$/);
    if (listItem) {
      const [, indent, dash, space, val] = listItem;
      const valHtml = val.includes('=')
        ? val.replace(/^([A-Z0-9_]+)(=)(.*)$/, (_, k, eq, v) => `<span class="tok-var">${escapeHtml(k)}</span><span class="tok-punct">${eq}</span><span class="tok-string">${escapeHtml(v)}</span>`)
        : `<span class="tok-string">${escapeHtml(val)}</span>`;
      return `${escapeHtml(indent)}<span class="tok-punct">${dash}</span>${space}${valHtml}${comment ? `<span class="tok-comment">${escapeHtml(comment)}</span>` : ''}`;
    }
    return escapeHtml(code) + (comment ? `<span class="tok-comment">${escapeHtml(comment)}</span>` : '');
  }

  function highlightJson(code) {
    return escapeHtml(code).replace(
      /(&quot;(?:\\.|[^&]|&(?!quot;))*&quot;)(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?)|([{}\[\],:])/g,
      (m, str, isKey, kw, num, punct) => {
        if (str) {
          if (isKey) return `<span class="tok-key">${str}</span><span class="tok-punct">${isKey.replace(/&quot;/g, '"')}</span>`;
          return `<span class="tok-string">${str}</span>`;
        }
        if (kw) return `<span class="tok-keyword">${kw}</span>`;
        if (num) return `<span class="tok-number">${num}</span>`;
        if (punct) return `<span class="tok-punct">${punct}</span>`;
        return m;
      }
    );
  }

  function highlightTomlLine(line) {
    const trimmed = line.trimStart();
    if (trimmed.startsWith('#')) return `<span class="tok-comment">${escapeHtml(line)}</span>`;
    if (/^\[.*\]$/.test(trimmed)) return `<span class="tok-keyword">${escapeHtml(line)}</span>`;
    const kv = line.match(/^(\s*)([A-Za-z0-9_.-]+)(\s*=\s*)(.*)$/);
    if (kv) {
      const [, indent, key, eq, val] = kv;
      const valHtml = escapeHtml(val).replace(
        /(&quot;(?:\\.|[^&]|&(?!quot;))*&quot;)|(\b(?:true|false)\b)|(\b\d+\b)|([\[\],])/g,
        (m, str, kw, num, punct) => {
          if (str) return `<span class="tok-string">${str}</span>`;
          if (kw) return `<span class="tok-keyword">${kw}</span>`;
          if (num) return `<span class="tok-number">${num}</span>`;
          if (punct) return `<span class="tok-punct">${punct}</span>`;
          return m;
        }
      );
      return `${escapeHtml(indent)}<span class="tok-key">${escapeHtml(key)}</span><span class="tok-punct">${escapeHtml(eq)}</span>${valHtml}`;
    }
    return escapeHtml(line);
  }

  function highlightCode(code, lang) {
    if (lang === 'json') return highlightJson(code);
    const lines = code.split('\n');
    if (lang === 'sh') return lines.map(highlightShellLine).join('\n');
    if (lang === 'yaml') return lines.map(highlightYamlLine).join('\n');
    if (lang === 'toml') return lines.map(highlightTomlLine).join('\n');
    return escapeHtml(code);
  }

  /* ------------------------------------------------------------------------
     State
     ------------------------------------------------------------------------ */

  const state = {
    lang: detectLang(),
    slideIdx: 0,
    filter: 'all',
    qsTab: 'script',
    mcpClient: 'claude',
    mcpScope: 'propose_only',
    lightboxOpen: false,
    drawerOpen: false,
    lastFocus: null,
    drawerTrigger: null,
  };

  let lightboxCloseTimer = null;
  let lightboxEndHandler = null;

  setTheme(detectTheme(), false);

  function syncScrollLock() {
    document.body.classList.toggle('is-scroll-locked', Boolean(state.lightboxOpen || state.drawerOpen));
  }

  /* ------------------------------------------------------------------------
     MCP Config Builder
     ------------------------------------------------------------------------ */

  function buildMcpSnippet(client, scope) {
    if (client === 'claude') {
      return {
        lang: 'sh',
        title: 'Terminal (Claude Code)',
        code: `claude mcp add keel -- keel mcp --data ./data --scope ${scope}`,
        copy: `claude mcp add keel -- keel mcp --data ./data --scope ${scope}`,
      };
    }
    if (client === 'codex') {
      const code = [
        '[mcp_servers.keel]',
        'command = "keel"',
        `args = ["mcp", "--data", "./data", "--scope", "${scope}"]`,
      ].join('\n');
      return { lang: 'toml', title: '~/.codex/config.toml', code, copy: code };
    }
    if (client === 'http') {
      const code = JSON.stringify({
        mcpServers: {
          keel: {
            url: 'http://127.0.0.1:8090/mcp',
            headers: {
              Authorization: 'Bearer ${KEEL_MCP_TOKEN}',
            },
          },
        },
      }, null, 2);
      return { lang: 'json', title: 'mcp.json (HTTP)', code, copy: code };
    }
    const title = client === 'cursor' ? '~/.cursor/mcp.json' : 'mcp_config.json (Antigravity)';
    const code = JSON.stringify({
      mcpServers: {
        keel: {
          command: 'keel',
          args: ['mcp', '--data', './data', '--scope', scope],
        },
      },
    }, null, 2);
    return { lang: 'json', title, code, copy: code };
  }

  /* ------------------------------------------------------------------------
     Render Functions
     ------------------------------------------------------------------------ */

  function renderMetaAndStaticI18n() {
    root.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
    const title = is404 ? t('meta.notFoundTitle') : t('meta.title');
    if (title) document.title = title;
    const desc = t('meta.description');
    if (desc) {
      document.querySelector('meta[name="description"]')?.setAttribute('content', desc);
      document.querySelector('meta[property="og:description"]')?.setAttribute('content', desc);
      document.querySelector('meta[name="twitter:description"]')?.setAttribute('content', desc);
    }
    if (title) {
      document.querySelector('meta[property="og:title"]')?.setAttribute('content', title);
      document.querySelector('meta[name="twitter:title"]')?.setAttribute('content', title);
    }

    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const val = t(el.dataset.i18n);
      if (typeof val === 'string') el.textContent = val;
    });
    document.querySelectorAll('[data-i18n-aria]').forEach((el) => {
      const val = t(el.dataset.i18nAria);
      if (typeof val === 'string') el.setAttribute('aria-label', val);
    });
    document.querySelectorAll('[data-i18n-list]').forEach((el) => {
      const arr = t(el.dataset.i18nList);
      if (Array.isArray(arr)) {
        el.innerHTML = arr.map((item) => `<li>${escapeHtml(item)}</li>`).join('');
      }
    });
  }

  function renderShowcase() {
    const img = document.getElementById('showcase-img');
    const stage = document.getElementById('showcase-stage');
    const panel = document.getElementById('showcase-panel');
    if (!img || !stage) return;

    const slide = SHOWCASE_SLIDES[state.slideIdx];
    const info = t(`showcase.items.${slide.id}`) || {};

    img.src = slide.src;
    img.alt = info.alt || '';
    stage.classList.toggle('is-mobile-shot', slide.mobile);

    const urlEl = document.getElementById('showcase-url');
    if (urlEl) urlEl.textContent = info.url || '';

    const capEl = document.getElementById('showcase-caption');
    if (capEl) capEl.textContent = info.caption || '';

    const docLink = document.getElementById('showcase-doc-link');
    if (docLink) {
      docLink.href = slide.doc;
      docLink.textContent = t('showcase.openGuide') || 'Read guide →';
    }

    let activeTabId = '';
    document.querySelectorAll('[data-slide]').forEach((btn, idx) => {
      const selected = idx === state.slideIdx;
      btn.setAttribute('aria-selected', selected ? 'true' : 'false');
      btn.tabIndex = selected ? 0 : -1;
      if (selected && btn.id) activeTabId = btn.id;
    });
    if (panel && activeTabId) {
      panel.setAttribute('aria-labelledby', activeTabId);
    }

    if (state.lightboxOpen) renderLightboxContent();
  }

  function renderCompare() {
    const tbody = document.getElementById('compare-tbody');
    if (!tbody) return;
    const rows = t('compare.rows');
    if (!Array.isArray(rows)) return;
    tbody.innerHTML = rows.map((row) => `
      <tr>
        <td class="compare-dim">${escapeHtml(row.dim)}</td>
        <td class="compare-legacy"><span class="cell-status">${SVG_MINUS}<span>${escapeHtml(row.legacy)}</span></span></td>
        <td class="is-keel"><span class="cell-status">${SVG_CHECK}<span>${escapeHtml(row.keel)}</span></span></td>
      </tr>
    `).join('');
  }

  function renderQuickStart() {
    const codeEl = document.getElementById('qs-code');
    const titleEl = document.getElementById('qs-title');
    const noteEl = document.getElementById('qs-note');
    const copyBtn = document.getElementById('qs-copy-btn');
    const panel = document.getElementById('qs-panel');
    if (!codeEl) return;

    const snip = QUICKSTART_SNIPPETS[state.qsTab];
    codeEl.innerHTML = highlightCode(snip.code, snip.lang);
    if (titleEl) titleEl.textContent = snip.title;
    if (noteEl) noteEl.innerHTML = formatInlineCode(t(`quickstart.notes.${state.qsTab}`) || '');
    if (copyBtn && !copyBtn.classList.contains('is-copied')) {
      copyBtn.textContent = t('quickstart.copy') || 'Copy';
    }

    let activeTabId = '';
    document.querySelectorAll('[data-qs-tab]').forEach((btn) => {
      const active = btn.dataset.qsTab === state.qsTab;
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      btn.tabIndex = active ? 0 : -1;
      if (active && btn.id) activeTabId = btn.id;
    });
    if (panel && activeTabId) {
      panel.setAttribute('aria-labelledby', activeTabId);
    }
  }

  function renderMcp() {
    const codeEl = document.getElementById('mcp-code');
    const titleEl = document.getElementById('mcp-title');
    const noteEl = document.getElementById('mcp-note');
    const scopeEl = document.getElementById('mcp-scope-desc');
    const pointsEl = document.getElementById('mcp-points');
    const copyBtn = document.getElementById('mcp-copy-btn');
    const panel = document.getElementById('mcp-panel');
    if (!codeEl) return;

    const snip = buildMcpSnippet(state.mcpClient, state.mcpScope);
    codeEl.innerHTML = highlightCode(snip.code, snip.lang);
    if (titleEl) titleEl.textContent = snip.title;

    if (noteEl) {
      const note = t(`mcp.configNote.${state.mcpClient}`) || '';
      if (state.mcpClient === 'http') {
        noteEl.innerHTML = `${formatInlineCode(note)} <code>${escapeHtml(`keel token create --name agent --scope ${state.mcpScope}`)}</code>`;
      } else {
        noteEl.innerHTML = formatInlineCode(note);
      }
    }

    if (scopeEl) {
      scopeEl.textContent = t(`mcp.scopes.${state.mcpScope}.note`) || '';
    }

    if (pointsEl) {
      const pts = t('mcp.points');
      if (Array.isArray(pts)) {
        pointsEl.innerHTML = pts.map((p) => `<li>${SVG_POINT}<span>${escapeHtml(p)}</span></li>`).join('');
      }
    }

    if (copyBtn && !copyBtn.classList.contains('is-copied')) {
      copyBtn.textContent = t('mcp.copy') || 'Copy';
    }

    let activeTabId = '';
    document.querySelectorAll('[data-mcp-client]').forEach((btn) => {
      const active = btn.dataset.mcpClient === state.mcpClient;
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      btn.tabIndex = active ? 0 : -1;
      if (active && btn.id) activeTabId = btn.id;
    });
    if (panel && activeTabId) {
      panel.setAttribute('aria-labelledby', activeTabId);
    }

    document.querySelectorAll('[data-mcp-scope]').forEach((btn) => {
      btn.setAttribute('aria-pressed', btn.dataset.mcpScope === state.mcpScope ? 'true' : 'false');
    });
  }

  function renderFaq() {
    const container = document.getElementById('faq-list');
    if (!container) return;
    const openStates = Array.from(container.querySelectorAll('details')).map((d) => d.open);
    const items = t('faq.items');
    if (!Array.isArray(items)) return;

    container.innerHTML = items.map((item, idx) => `
      <details class="faq-item"${openStates[idx] || (openStates.length === 0 && idx === 0) ? ' open' : ''}>
        <summary>
          <span>${escapeHtml(item.q)}</span>
          ${SVG_CHEVRON}
        </summary>
        <div class="faq-body">
          <p>${formatInlineCode(item.a)} <a href="${escapeHtml(item.linkHref)}">${escapeHtml(item.linkText)}</a></p>
        </div>
      </details>
    `).join('');
  }

  function applyFeatureFilter() {
    document.querySelectorAll('.feature-card').forEach((card) => {
      const cat = card.dataset.category;
      card.hidden = state.filter !== 'all' && cat !== state.filter;
    });
    document.querySelectorAll('[data-filter]').forEach((btn) => {
      btn.setAttribute('aria-pressed', btn.dataset.filter === state.filter ? 'true' : 'false');
    });
  }

  function renderAll() {
    renderMetaAndStaticI18n();
    renderShowcase();
    renderCompare();
    renderQuickStart();
    renderMcp();
    renderFaq();
    applyFeatureFilter();
  }

  /* ------------------------------------------------------------------------
     Lightbox
     ------------------------------------------------------------------------ */

  const lightbox = document.getElementById('lightbox');

  function clearLightboxPendingClose() {
    if (lightboxCloseTimer) {
      clearTimeout(lightboxCloseTimer);
      lightboxCloseTimer = null;
    }
    if (lightbox && lightboxEndHandler) {
      lightbox.removeEventListener('transitionend', lightboxEndHandler);
      lightboxEndHandler = null;
    }
  }

  function renderLightboxContent() {
    if (!lightbox) return;
    const slide = SHOWCASE_SLIDES[state.slideIdx];
    const info = t(`showcase.items.${slide.id}`) || {};
    const img = document.getElementById('lightbox-img');
    const cap = document.getElementById('lightbox-caption');
    const counter = document.getElementById('lightbox-counter');
    if (img) {
      img.src = slide.src;
      img.alt = info.alt || '';
    }
    if (cap) cap.textContent = info.caption || '';
    if (counter) counter.textContent = `${state.slideIdx + 1} / ${SHOWCASE_SLIDES.length}`;
  }

  function openLightbox() {
    if (!lightbox) return;
    clearLightboxPendingClose();
    state.lastFocus = document.activeElement;
    state.lightboxOpen = true;
    renderLightboxContent();
    lightbox.hidden = false;
    lightbox.setAttribute('aria-hidden', 'false');
    syncScrollLock();
    if (prefersReducedMotion()) {
      lightbox.classList.add('is-open');
    } else {
      void lightbox.offsetWidth;
      requestAnimationFrame(() => {
        if (state.lightboxOpen) lightbox.classList.add('is-open');
      });
    }
    document.getElementById('lightbox-close')?.focus();
  }

  function closeLightbox() {
    if (!lightbox || !state.lightboxOpen) return;
    clearLightboxPendingClose();
    state.lightboxOpen = false;
    lightbox.classList.remove('is-open');
    lightbox.setAttribute('aria-hidden', 'true');
    syncScrollLock();

    const finishHide = () => {
      clearLightboxPendingClose();
      if (!state.lightboxOpen) {
        lightbox.hidden = true;
      }
    };

    if (prefersReducedMotion()) {
      finishHide();
    } else {
      lightboxEndHandler = (e) => {
        if (e.target === lightbox) finishHide();
      };
      lightbox.addEventListener('transitionend', lightboxEndHandler);
      lightboxCloseTimer = setTimeout(finishHide, 220);
    }

    const trigger = state.lastFocus;
    state.lastFocus = null;
    if (trigger && typeof trigger.focus === 'function') {
      trigger.focus();
    }
  }

  function stepSlide(delta) {
    state.slideIdx = (state.slideIdx + delta + SHOWCASE_SLIDES.length) % SHOWCASE_SLIDES.length;
    renderShowcase();
  }

  /* ------------------------------------------------------------------------
     Mobile Drawer
     ------------------------------------------------------------------------ */

  const drawer = document.getElementById('mobile-drawer');
  const drawerBackdrop = document.getElementById('mobile-drawer-backdrop');
  const menuOpenBtn = document.getElementById('menu-open-btn');
  const menuCloseBtn = document.getElementById('menu-close-btn');

  if (drawer) {
    drawer.inert = true;
    drawer.setAttribute('aria-hidden', 'true');
  }

  function setDrawerOpen(open, restoreFocus = true) {
    if (!drawer || !drawerBackdrop) return;
    const next = Boolean(open);
    if (state.drawerOpen === next) return;

    if (next) {
      state.drawerTrigger = document.activeElement || menuOpenBtn;
      state.drawerOpen = true;
      drawer.inert = false;
      drawer.setAttribute('aria-hidden', 'false');
      drawer.classList.add('is-open');
      drawerBackdrop.classList.add('is-open');
      menuOpenBtn?.setAttribute('aria-expanded', 'true');
      syncScrollLock();
      const firstTarget = menuCloseBtn || getFocusable(drawer)[0];
      requestAnimationFrame(() => firstTarget?.focus());
    } else {
      state.drawerOpen = false;
      const hadFocus = Boolean(document.activeElement && drawer.contains(document.activeElement));
      drawer.classList.remove('is-open');
      drawerBackdrop.classList.remove('is-open');
      drawer.setAttribute('aria-hidden', 'true');
      drawer.inert = true;
      menuOpenBtn?.setAttribute('aria-expanded', 'false');
      syncScrollLock();
      const trigger = state.drawerTrigger || menuOpenBtn;
      state.drawerTrigger = null;
      if (restoreFocus && (hadFocus || trigger === menuOpenBtn) && trigger && typeof trigger.focus === 'function') {
        trigger.focus();
      }
    }
  }

  /* ------------------------------------------------------------------------
     Event Bindings
     ------------------------------------------------------------------------ */

  document.querySelectorAll('[data-action="toggle-theme"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      setTheme(root.dataset.theme === 'dark' ? 'light' : 'dark', true);
    });
  });

  document.querySelectorAll('[data-action="toggle-lang"]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.lang = state.lang === 'en' ? 'zh' : 'en';
      try {
        localStorage.setItem(LANG_KEY, state.lang);
      } catch { /* ignore */ }
      renderAll();
    });
  });

  menuOpenBtn?.addEventListener('click', () => setDrawerOpen(true));
  menuCloseBtn?.addEventListener('click', () => setDrawerOpen(false));
  drawerBackdrop?.addEventListener('click', () => setDrawerOpen(false));
  drawer?.querySelectorAll('a').forEach((a) => {
    a.addEventListener('click', () => setDrawerOpen(false, false));
  });

  window.addEventListener('resize', () => {
    if (window.innerWidth > 820 && state.drawerOpen) {
      setDrawerOpen(false, false);
    }
  });

  // Showcase tablist + controls (full WAI-ARIA ArrowLeft/ArrowRight/Home/End)
  wireTablist('[data-slide]', (idx, btn) => {
    state.slideIdx = Number(btn?.dataset.slide ?? idx) || 0;
    renderShowcase();
  });

  document.getElementById('showcase-prev')?.addEventListener('click', (e) => { e.stopPropagation(); stepSlide(-1); });
  document.getElementById('showcase-next')?.addEventListener('click', (e) => { e.stopPropagation(); stepSlide(1); });
  document.getElementById('showcase-stage')?.addEventListener('click', () => openLightbox());
  document.getElementById('showcase-zoom-btn')?.addEventListener('click', () => openLightbox());

  // Lightbox controls
  document.getElementById('lightbox-close')?.addEventListener('click', closeLightbox);
  document.getElementById('lightbox-backdrop')?.addEventListener('click', closeLightbox);
  document.getElementById('lightbox-prev')?.addEventListener('click', () => stepSlide(-1));
  document.getElementById('lightbox-next')?.addEventListener('click', () => stepSlide(1));

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Tab') {
      if (state.lightboxOpen) {
        trapFocus(lightbox, e);
        return;
      }
      if (state.drawerOpen) {
        trapFocus(drawer, e);
        return;
      }
    }
    if (e.key === 'Escape') {
      if (state.lightboxOpen) closeLightbox();
      else if (state.drawerOpen) setDrawerOpen(false);
    } else if (state.lightboxOpen) {
      if (e.key === 'ArrowLeft') stepSlide(-1);
      if (e.key === 'ArrowRight') stepSlide(1);
    }
  });

  // Feature filters
  document.querySelectorAll('[data-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.filter = btn.dataset.filter;
      applyFeatureFilter();
    });
  });

  // Quick Start tablist + copy (full WAI-ARIA ArrowLeft/ArrowRight/Home/End)
  wireTablist('[data-qs-tab]', (_idx, btn) => {
    if (btn?.dataset.qsTab) {
      state.qsTab = btn.dataset.qsTab;
      renderQuickStart();
    }
  });

  document.getElementById('qs-copy-btn')?.addEventListener('click', (e) => {
    const snip = QUICKSTART_SNIPPETS[state.qsTab];
    copyText(snip.code, e.currentTarget, () => t('quickstart.copy') || 'Copy');
  });

  // MCP client tablist, scope toggle + copy (full WAI-ARIA ArrowLeft/ArrowRight/Home/End)
  wireTablist('[data-mcp-client]', (_idx, btn) => {
    if (btn?.dataset.mcpClient) {
      state.mcpClient = btn.dataset.mcpClient;
      renderMcp();
    }
  });

  document.querySelectorAll('[data-mcp-scope]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.mcpScope = btn.dataset.mcpScope;
      renderMcp();
    });
  });

  document.getElementById('mcp-copy-btn')?.addEventListener('click', (e) => {
    const snip = buildMcpSnippet(state.mcpClient, state.mcpScope);
    copyText(snip.copy, e.currentTarget, () => t('mcp.copy') || 'Copy');
  });

  // Initial render
  renderAll();
})();
