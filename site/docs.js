/* Keel Static Documentation Portal (zero-build, zero-dependency, XSS-safe) */
(() => {
  'use strict';

  const THEME_KEY = 'keel-site-theme';
  const LANG_KEY = 'keel-site-lang';
  const DOCS = Array.isArray(window.KEEL_DOCS) ? window.KEEL_DOCS : [];
  const META = window.KEEL_DOCS_META || {
    repoUrl: 'https://github.com/Bistutu/keel',
    branch: 'main',
    groups: [
      { id: 'start', label: 'Start', labelZh: '入门' },
      { id: 'reference', label: 'Reference', labelZh: '参考' },
      { id: 'operations', label: 'Operations', labelZh: '运维与项目' },
    ],
    sourceMap: {},
  };

  const UI = {
    en: {
      pageTitle: 'Keel Documentation',
      home: 'Home',
      docs: 'Docs',
      github: 'GitHub',
      githubAria: 'GitHub repository',
      langToggle: '中文',
      langAria: 'Switch language to Chinese',
      themeToggleLabel: 'Toggle light and dark theme',
      menuOpen: 'Browse docs',
      menuClose: 'Close menu',
      searchPlaceholder: 'Search docs…',
      searchShortcut: '⌘K',
      searchTrigger: 'Search',
      searchClear: 'Clear search',
      searchResultsAria: 'Search results',
      searchNoResults: 'No matching documentation found.',
      searchHint: 'Use ↑ ↓ to navigate, Enter to open, Esc to close.',
      searchResultsCount: (n) => `${n} result${n === 1 ? '' : 's'}`,
      onThisPage: 'On this page',
      backToTop: 'Back to top',
      sourceLabel: 'Source',
      viewSource: 'View on GitHub',
      editSource: 'Edit on GitHub',
      previous: 'Previous',
      next: 'Next',
      copy: 'Copy',
      copied: 'Copied',
      copyAnchor: 'Copy section link',
      mermaidFlow: 'Flow diagram',
      mermaidSeq: 'Sequence diagram',
      mermaidGeneric: 'Diagram',
      showSource: 'Source',
      showDiagram: 'Preview',
      zhNotice: '',
      notFoundTitle: 'Document not found',
      notFoundBody: 'No documentation page matches this route. Return to the documentation index to browse available guides.',
      notFoundAction: 'Go to documentation index',
      lightboxClose: 'Close image preview',
      zoomHint: 'Click to enlarge',
      footerText: 'Keel · Apache License 2.0',
      footerHome: 'Home',
      footerReleases: 'Releases',
      footerRepo: 'GitHub Repository',
      footerIssues: 'Issues',
      alerts: {
        NOTE: 'Note',
        TIP: 'Tip',
        IMPORTANT: 'Important',
        WARNING: 'Warning',
        CAUTION: 'Caution',
      },
      skipLink: 'Skip to content',
      noHeadings: 'No subsections',
      allDocsTitle: 'All documentation',
    },
    zh: {
      pageTitle: 'Keel 文档中心',
      home: '首页',
      docs: '文档',
      github: 'GitHub',
      githubAria: 'GitHub 仓库',
      langToggle: 'EN',
      langAria: 'Switch language to English',
      themeToggleLabel: '切换浅色或深色主题',
      menuOpen: '文档目录',
      menuClose: '关闭菜单',
      searchPlaceholder: '搜索文档…',
      searchShortcut: '⌘K',
      searchTrigger: '搜索',
      searchClear: '清除搜索',
      searchResultsAria: '搜索结果',
      searchNoResults: '未找到匹配的文档内容。',
      searchHint: '使用 ↑ ↓ 切换，Enter 打开，Esc 关闭。',
      searchResultsCount: (n) => `${n} 条结果`,
      onThisPage: '本页目录',
      backToTop: '返回顶部',
      sourceLabel: '源文件',
      viewSource: '在 GitHub 查看',
      editSource: '在 GitHub 编辑',
      previous: '上一篇',
      next: '下一篇',
      copy: '复制',
      copied: '已复制',
      copyAnchor: '复制章节链接',
      mermaidFlow: '流程图',
      mermaidSeq: '时序图',
      mermaidGeneric: '图表',
      showSource: '源码',
      showDiagram: '视图',
      zhNotice: '该文档正文为英文，左侧导航与搜索支持中英文标题定位。',
      notFoundTitle: '未找到对应文档',
      notFoundBody: '当前路径没有对应的文档页面，请返回文档总览查看全部指南与参考手册。',
      notFoundAction: '返回文档总览',
      lightboxClose: '关闭图片预览',
      zoomHint: '点击放大查看',
      footerText: 'Keel · Apache License 2.0',
      footerHome: '首页',
      footerReleases: '版本发布',
      footerRepo: 'GitHub 仓库',
      footerIssues: '问题反馈',
      alerts: {
        NOTE: '说明',
        TIP: '提示',
        IMPORTANT: '重要',
        WARNING: '注意',
        CAUTION: '警告',
      },
      skipLink: '跳转到正文',
      noHeadings: '无子章节',
      allDocsTitle: '全部文档',
    },
  };

  const DOC_BY_ID = new Map();
  DOCS.forEach((doc) => DOC_BY_ID.set(doc.id, doc));

  const SOURCE_MAP = new Map(Object.entries(META.sourceMap || {}));
  // Common friendly aliases so links like #readme, #install, #faq land gracefully
  const DOC_ALIASES = {
    index: 'overview',
    home: 'overview',
    readme: 'overview',
    docs: 'overview',
    install: 'getting-started',
    quickstart: 'getting-started',
    config: 'configuration',
    cli: 'configuration',
    env: 'configuration',
    arch: 'architecture',
    rest: 'api',
    'api-reference': 'api',
    sec: 'security',
    ops: 'operations',
    runbook: 'operations',
    faq: 'troubleshooting',
    diag: 'troubleshooting',
    changes: 'changelog',
    zh: 'zh-readme',
    'readme-zh': 'zh-readme',
    'readme_zh': 'zh-readme',
  };

  let state = {
    lang: readInitialLang(),
    activeDocId: null,
    activeSlug: null,
    searchQuery: '',
    searchResults: [],
    searchFocusIdx: -1,
    tocObserver: null,
    drawerOpen: false,
    drawerTrigger: null,
    lightboxOpen: false,
    lightboxTrigger: null,
  };

  let lightboxCloseTimer = null;
  let lightboxEndHandler = null;
  let backdropCloseTimer = null;
  let backdropEndHandler = null;

  /* ------------------------------------------------------------------ *
   * Safe escaping, URL validation, POSIX path resolution, slugify
   * ------------------------------------------------------------------ */

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function escapeAttr(str) {
    return escapeHtml(str);
  }

  function slugify(text) {
    const s = String(text || '')
      .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
      .replace(/<[^>]+>/g, '')
      .replace(/[`*_~]/g, '')
      .trim()
      .toLowerCase()
      .replace(/\t/g, ' ')
      .replace(/[^\p{L}\p{N}\s_-]/gu, '')
      .replace(/\s+/g, '-')
      .replace(/-{2,}/g, '-')
      .replace(/^-+|-+$/g, '');
    return s || 'section';
  }

  function posixDirname(p) {
    const idx = p.lastIndexOf('/');
    return idx === -1 ? '' : p.slice(0, idx);
  }

  function posixNormalize(p) {
    const parts = p.split('/');
    const stack = [];
    for (const part of parts) {
      if (!part || part === '.') continue;
      if (part === '..') {
        if (stack.length) stack.pop();
      } else {
        stack.push(part);
      }
    }
    return stack.join('/');
  }

  function posixJoin(dir, rel) {
    return posixNormalize(dir ? `${dir}/${rel}` : rel);
  }

  function isSafeScheme(url) {
    const trimmed = String(url || '').trim();
    if (!trimmed) return false;
    // Relative paths and fragments are allowed
    if (
      trimmed.startsWith('#') ||
      trimmed.startsWith('./') ||
      trimmed.startsWith('../') ||
      trimmed.startsWith('/')
    ) {
      // Disallow protocol-relative URLs like //evil.com
      if (trimmed.startsWith('//')) return false;
      return true;
    }
    const colon = trimmed.indexOf(':');
    if (colon === -1) return true;
    const scheme = trimmed.slice(0, colon).toLowerCase();
    // Only allow safe protocols (explicitly disallow javascript:, vbscript:, data:)
    return scheme === 'http' || scheme === 'https' || scheme === 'mailto';
  }

  function resolveLink(rawUrl, currentDoc) {
    const url = String(rawUrl || '').trim();
    if (!isSafeScheme(url)) {
      return { href: '#', external: false, blocked: true };
    }
    if (/^mailto:/i.test(url)) {
      return { href: url, external: true, blocked: false };
    }
    if (/^https?:\/\//i.test(url)) {
      // Check if it points to this repo's blob/main/*.md doc and route internally if matched
      const blobPrefix = `${META.repoUrl}/blob/${META.branch}/`;
      if (url.startsWith(blobPrefix)) {
        const rest = url.slice(blobPrefix.length);
        const [pathPart, hashPart = ''] = rest.split('#');
        const cleanPath = pathPart.split('?')[0];
        if (SOURCE_MAP.has(cleanPath)) {
          const targetId = SOURCE_MAP.get(cleanPath);
          const frag = hashPart ? `/${slugify(decodeURIComponentSafe(hashPart))}` : '';
          return { href: `#${targetId}${frag}`, external: false, blocked: false };
        }
      }
      return { href: url, external: true, blocked: false };
    }

    // Intra-document anchor
    if (url.startsWith('#')) {
      const frag = decodeURIComponentSafe(url.slice(1));
      const slug = frag ? slugify(frag) : '';
      return {
        href: slug ? `#${currentDoc.id}/${slug}` : `#${currentDoc.id}`,
        external: false,
        blocked: false,
      };
    }

    // Relative path within repo
    const [pathAndQuery, hashPart = ''] = url.split('#');
    const cleanPath = pathAndQuery.split('?')[0];
    const srcDir = posixDirname(currentDoc.sourcePath || '');
    const resolved = cleanPath.startsWith('/')
      ? posixNormalize(cleanPath.slice(1))
      : posixJoin(srcDir, cleanPath);

    if (SOURCE_MAP.has(resolved)) {
      const targetId = SOURCE_MAP.get(resolved);
      const frag = hashPart ? `/${slugify(decodeURIComponentSafe(hashPart))}` : '';
      return { href: `#${targetId}${frag}`, external: false, blocked: false };
    }

    if (resolved === 'README.md' && !hashPart) {
      return { href: './index.html', external: false, blocked: false };
    }

    // Non-bundled repository file (LICENSE, CONTRIBUTING.md, scripts/install.sh, etc.)
    if (resolved && !resolved.startsWith('..')) {
      const githubHref = `${META.repoUrl}/blob/${META.branch}/${resolved}${hashPart ? `#${hashPart}` : ''}`;
      return { href: githubHref, external: true, blocked: false };
    }

    return { href: url, external: false, blocked: false };
  }

  function resolveImageUrl(rawUrl, currentDoc) {
    const url = String(rawUrl || '').trim();
    if (!url || !isSafeScheme(url)) return '';
    // Images only permit http(s) or relative paths (block mailto: and any other scheme)
    const colon = url.indexOf(':');
    const isRelative =
      url.startsWith('./') ||
      url.startsWith('../') ||
      url.startsWith('/') ||
      colon === -1 ||
      (url.indexOf('/') !== -1 && url.indexOf('/') < colon);
    if (!isRelative) {
      if (!/^https?:\/\//i.test(url)) return '';
      return url;
    }
    if (url.startsWith('./assets/')) return url;
    const stripped = url.replace(/^\.\//, '');
    if (stripped.startsWith('assets/')) return `./${stripped}`;
    if (stripped.startsWith('docs/assets/')) return `./assets/${stripped.slice('docs/assets/'.length)}`;
    if (stripped.startsWith('site/assets/')) return `./assets/${stripped.slice('site/assets/'.length)}`;
    const srcDir = posixDirname(currentDoc.sourcePath || '');
    const resolved = posixJoin(srcDir, url);
    if (resolved.startsWith('docs/assets/')) return `./assets/${resolved.slice('docs/assets/'.length)}`;
    if (resolved.startsWith('site/assets/')) return `./assets/${resolved.slice('site/assets/'.length)}`;
    return `${META.repoUrl}/raw/${META.branch}/${resolved}`;
  }

  function decodeURIComponentSafe(s) {
    try {
      return decodeURIComponent(s);
    } catch {
      return s;
    }
  }

  function readInitialLang() {
    try {
      const saved = localStorage.getItem(LANG_KEY);
      if (saved === 'en' || saved === 'zh') return saved;
    } catch {
      // ignore storage errors
    }
    return (navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en';
  }

  function readInitialTheme() {
    try {
      const saved = localStorage.getItem(THEME_KEY);
      if (saved === 'dark' || saved === 'light') return saved;
    } catch {
      // ignore storage errors
    }
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function t() {
    return UI[state.lang] || UI.en;
  }

  function prefersReducedMotion() {
    return Boolean(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }

  function scrollBehavior() {
    return prefersReducedMotion() ? 'auto' : 'smooth';
  }

  function isMobileViewport() {
    return window.innerWidth < 860;
  }

  function setTheme(theme, suppressTransitions = true) {
    const rootEl = els.root || document.documentElement;
    const changing = suppressTransitions && rootEl.dataset.theme && rootEl.dataset.theme !== theme;
    if (changing) {
      rootEl.classList.add('is-theme-switching');
    }
    rootEl.dataset.theme = theme;
    const themeMeta = document.querySelector('meta[name="theme-color"]');
    if (themeMeta) {
      themeMeta.setAttribute('content', theme === 'dark' ? '#0b0d10' : '#fbfcfd');
    }
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {
      // ignore
    }
    if (changing) {
      void rootEl.offsetHeight;
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          rootEl.classList.remove('is-theme-switching');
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

  /* ------------------------------------------------------------------ *
   * Lightweight single-pass syntax highlighter (XSS-safe: escapes first)
   * ------------------------------------------------------------------ */

  function normalizeLang(raw) {
    const l = String(raw || '').trim().toLowerCase();
    if (!l) return 'text';
    if (['sh', 'bash', 'zsh', 'shell', 'console'].includes(l)) return 'shell';
    if (['json', 'jsonc'].includes(l)) return 'json';
    if (['yaml', 'yml'].includes(l)) return 'yaml';
    if (['nginx', 'caddy', 'caddyfile', 'ini', 'toml', 'conf', 'systemd', 'service'].includes(l)) return 'config';
    if (['go', 'golang'].includes(l)) return 'go';
    if (['sql', 'mysql', 'postgres', 'sqlite'].includes(l)) return 'sql';
    if (['diff', 'patch'].includes(l)) return 'diff';
    if (['http'].includes(l)) return 'http';
    if (['js', 'javascript', 'mjs', 'cjs', 'ts'].includes(l)) return 'js';
    if (['mermaid'].includes(l)) return 'mermaid';
    return l;
  }

  function tok(cls, text) {
    return `<span class="tok-${cls}">${escapeHtml(text)}</span>`;
  }

  function highlightShell(code) {
    const lines = code.split('\n');
    const cmds = new Set([
      'curl', 'wget', 'sh', 'bash', 'git', 'cd', 'make', 'go', 'node', 'python3', 'keel',
      'docker', 'sudo', 'systemctl', 'journalctl', 'chmod', 'chown', 'mkdir', 'cp', 'mv',
      'rm', 'cat', 'ls', 'echo', 'export', 'env', 'tar', 'gzip', 'sha256sum', 'ufw', 'nft',
      'iptables', 'sshd', 'nginx', 'caddy', 'mysql', 'psql', 'redis-cli', 'sqlite3', 'openssl',
      'fail2ban-client', 'grep', 'sed', 'awk', 'find', 'head', 'tail', 'tee', 'source',
    ]);
    return lines
      .map((line) => {
        if (/^\s*#/.test(line)) return tok('comment', line);
        let out = '';
        let i = 0;
        let expectCmd = true;
        while (i < line.length) {
          const ch = line[i];
          if (ch === ' ' || ch === '\t') {
            out += ch;
            i++;
            continue;
          }
          if (ch === '#' && (i === 0 || /\s/.test(line[i - 1]))) {
            out += tok('comment', line.slice(i));
            break;
          }
          if (ch === '"' || ch === "'") {
            let j = i + 1;
            while (j < line.length) {
              if (ch === '"' && line[j] === '\\') {
                j += 2;
                continue;
              }
              if (line[j] === ch) {
                j++;
                break;
              }
              j++;
            }
            out += tok('string', line.slice(i, j));
            i = j;
            expectCmd = false;
            continue;
          }
          if (ch === '$') {
            const m = line.slice(i).match(/^\$(?:\{[^}]+\}|[A-Za-z_][A-Za-z0-9_]*|[0-9@?*#!-])/);
            if (m) {
              out += tok('var', m[0]);
              i += m[0].length;
              expectCmd = false;
              continue;
            }
          }
          if (ch === '|' || ch === '&' || ch === ';') {
            const m = line.slice(i).match(/^(?:\|\||&&|[|;&])/);
            out += tok('punct', m[0]);
            i += m[0].length;
            expectCmd = true;
            continue;
          }
          if (ch === '-' && (i === 0 || /\s/.test(line[i - 1]))) {
            const m = line.slice(i).match(/^--?[A-Za-z0-9][A-Za-z0-9_.-]*/);
            if (m) {
              out += tok('flag', m[0]);
              i += m[0].length;
              expectCmd = false;
              continue;
            }
          }
          // Word token
          let j = i;
          while (j < line.length && !/[\s|&;"'$]/.test(line[j])) j++;
          const word = line.slice(i, j);
          if (expectCmd && (cmds.has(word) || word.endsWith('/keel'))) {
            out += tok('cmd', word);
            expectCmd = false;
          } else if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(word) && expectCmd) {
            const eq = word.indexOf('=');
            out += tok('var', word.slice(0, eq)) + tok('punct', '=') + tok('string', word.slice(eq + 1));
          } else {
            out += escapeHtml(word);
            expectCmd = false;
          }
          i = j;
        }
        return out;
      })
      .join('\n');
  }

  function highlightJson(code) {
    const re = /(\/\/[^\n]*)|("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|([{}[\],:])/g;
    let out = '';
    let last = 0;
    let m;
    while ((m = re.exec(code)) !== null) {
      if (m.index > last) out += escapeHtml(code.slice(last, m.index));
      if (m[1]) out += tok('comment', m[1]);
      else if (m[2] && m[3]) out += tok('key', m[2]) + escapeHtml(m[3]);
      else if (m[2]) out += tok('string', m[2]);
      else if (m[4]) out += tok('keyword', m[4]);
      else if (m[5]) out += tok('number', m[5]);
      else if (m[6]) out += tok('punct', m[6]);
      last = re.lastIndex;
    }
    if (last < code.length) out += escapeHtml(code.slice(last));
    return out;
  }

  function highlightYaml(code) {
    return code
      .split('\n')
      .map((line) => {
        if (/^\s*#/.test(line)) return tok('comment', line);
        const kv = line.match(/^(\s*(?:-\s+)?)([A-Za-z0-9_.-]+)(\s*:)(.*)$/);
        if (kv) {
          const rest = kv[4];
          let valOut = escapeHtml(rest);
          if (/^\s+#/.test(rest)) {
            valOut = tok('comment', rest);
          } else if (/^\s+("(?:\\.|[^"\\])*"|'(?:''|[^'])*')/.test(rest)) {
            valOut = rest.replace(/^(\s+)("(?:\\.|[^"\\])*"|'(?:''|[^'])*')(\s+#.*)?$/, (_, sp, str, cm) =>
              escapeHtml(sp) + tok('string', str) + (cm ? tok('comment', cm) : '')
            );
          } else if (/^\s+(?:true|false|null|yes|no)\s*(?:#.*)?$/i.test(rest)) {
            valOut = rest.replace(/^(\s+)(\S+)(\s+#.*)?$/, (_, sp, kw, cm) =>
              escapeHtml(sp) + tok('keyword', kw) + (cm ? tok('comment', cm) : '')
            );
          } else if (/^\s+-?\d+(?:\.\d+)?\s*(?:#.*)?$/.test(rest)) {
            valOut = rest.replace(/^(\s+)(-?\d+(?:\.\d+)?)(\s+#.*)?$/, (_, sp, num, cm) =>
              escapeHtml(sp) + tok('number', num) + (cm ? tok('comment', cm) : '')
            );
          } else {
            valOut = rest.replace(/(\s+#.*)$/, (_, cm) => tok('comment', cm));
            if (valOut === rest) valOut = escapeHtml(rest);
            else {
              const idx = rest.search(/\s+#/);
              valOut = escapeHtml(rest.slice(0, idx)) + tok('comment', rest.slice(idx));
            }
          }
          return escapeHtml(kv[1]) + tok('key', kv[2]) + tok('punct', kv[3]) + valOut;
        }
        return escapeHtml(line);
      })
      .join('\n');
  }

  function highlightConfig(code) {
    return code
      .split('\n')
      .map((line) => {
        if (/^\s*[#;]/.test(line)) return tok('comment', line);
        if (/^\s*\[[^\]]+\]\s*$/.test(line)) return tok('keyword', line);
        const ini = line.match(/^(\s*[A-Za-z_][A-Za-z0-9_.-]*)(\s*=\s*)(.*)$/);
        if (ini) {
          return tok('key', ini[1]) + tok('punct', ini[2]) + highlightConfigValue(ini[3]);
        }
        const dir = line.match(/^(\s*)([A-Za-z_][A-Za-z0-9_.-]*)(\s+)(.*)$/);
        if (dir) {
          return escapeHtml(dir[1]) + tok('cmd', dir[2]) + escapeHtml(dir[3]) + highlightConfigValue(dir[4]);
        }
        return escapeHtml(line);
      })
      .join('\n');
  }

  function highlightConfigValue(val) {
    const re = /(#.*$)|("(?:\\.|[^"\\])*")|(\{\$?[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*)|(\b\d+(?:[smhd]|KiB|MiB|GiB|KB|MB|GB|k|m|g)?\b)|([{};])/g;
    let out = '';
    let last = 0;
    let m;
    while ((m = re.exec(val)) !== null) {
      if (m.index > last) out += escapeHtml(val.slice(last, m.index));
      if (m[1]) out += tok('comment', m[1]);
      else if (m[2]) out += tok('string', m[2]);
      else if (m[3]) out += tok('var', m[3]);
      else if (m[4]) out += tok('number', m[4]);
      else if (m[5]) out += tok('punct', m[5]);
      last = re.lastIndex;
    }
    if (last < val.length) out += escapeHtml(val.slice(last));
    return out;
  }

  function highlightGo(code) {
    const kws = new Set([
      'package', 'import', 'func', 'var', 'const', 'type', 'struct', 'interface', 'map', 'chan',
      'go', 'defer', 'return', 'if', 'else', 'for', 'range', 'switch', 'case', 'default', 'select',
      'break', 'continue', 'fallthrough', 'true', 'false', 'nil', 'error', 'string', 'int', 'int64',
      'uint', 'bool', 'byte', 'any', 'make', 'len', 'append', 'new',
    ]);
    const re = /(\/\/[^\n]*|\/\*[\s\S]*?\*\/)|(`[^`]*`|"(?:\\.|[^"\\])*")|\b([A-Za-z_][A-Za-z0-9_]*)\b|\b(\d+(?:\.\d+)?)\b/g;
    let out = '';
    let last = 0;
    let m;
    while ((m = re.exec(code)) !== null) {
      if (m.index > last) out += escapeHtml(code.slice(last, m.index));
      if (m[1]) out += tok('comment', m[1]);
      else if (m[2]) out += tok('string', m[2]);
      else if (m[3]) out += kws.has(m[3]) ? tok('keyword', m[3]) : escapeHtml(m[3]);
      else if (m[4]) out += tok('number', m[4]);
      last = re.lastIndex;
    }
    if (last < code.length) out += escapeHtml(code.slice(last));
    return out;
  }

  function highlightSql(code) {
    const kws = new Set([
      'SELECT', 'FROM', 'WHERE', 'INSERT', 'INTO', 'VALUES', 'UPDATE', 'SET', 'DELETE', 'CREATE',
      'DROP', 'ALTER', 'TABLE', 'DATABASE', 'INDEX', 'VIEW', 'GRANT', 'REVOKE', 'SHOW', 'DESCRIBE',
      'EXPLAIN', 'JOIN', 'LEFT', 'RIGHT', 'INNER', 'ON', 'AS', 'AND', 'OR', 'NOT', 'NULL', 'IS',
      'IN', 'LIKE', 'ORDER', 'BY', 'GROUP', 'HAVING', 'LIMIT', 'OFFSET', 'ASC', 'DESC', 'DISTINCT',
      'COUNT', 'SUM', 'AVG', 'MIN', 'MAX', 'PRAGMA', 'EXISTS', 'IF', 'BEGIN', 'COMMIT', 'ROLLBACK',
    ]);
    const re = /(--[^\n]*)|('(?:''|[^'])*')|\b([A-Za-z_][A-Za-z0-9_]*)\b|\b(\d+(?:\.\d+)?)\b/g;
    let out = '';
    let last = 0;
    let m;
    while ((m = re.exec(code)) !== null) {
      if (m.index > last) out += escapeHtml(code.slice(last, m.index));
      if (m[1]) out += tok('comment', m[1]);
      else if (m[2]) out += tok('string', m[2]);
      else if (m[3]) out += kws.has(m[3].toUpperCase()) ? tok('keyword', m[3]) : escapeHtml(m[3]);
      else if (m[4]) out += tok('number', m[4]);
      last = re.lastIndex;
    }
    if (last < code.length) out += escapeHtml(code.slice(last));
    return out;
  }

  function highlightDiff(code) {
    return code
      .split('\n')
      .map((line) => {
        if (line.startsWith('@@')) return `<span class="tok-diff-hunk">${escapeHtml(line)}</span>`;
        if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('diff ')) {
          return `<span class="tok-diff-meta">${escapeHtml(line)}</span>`;
        }
        if (line.startsWith('+')) return `<span class="tok-diff-add">${escapeHtml(line)}</span>`;
        if (line.startsWith('-')) return `<span class="tok-diff-del">${escapeHtml(line)}</span>`;
        return escapeHtml(line);
      })
      .join('\n');
  }

  function highlightHttp(code) {
    return code
      .split('\n')
      .map((line) => {
        const req = line.match(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|WS|SSE)(\s+)(\S+)(.*)$/);
        if (req) {
          return tok('cmd', req[1]) + escapeHtml(req[2]) + tok('string', req[3]) + escapeHtml(req[4]);
        }
        const hdr = line.match(/^([A-Za-z][A-Za-z0-9-]*)(:\s*)(.*)$/);
        if (hdr) return tok('key', hdr[1]) + tok('punct', hdr[2]) + escapeHtml(hdr[3]);
        return escapeHtml(line);
      })
      .join('\n');
  }

  function highlightJs(code) {
    const kws = new Set([
      'const', 'let', 'var', 'function', 'return', 'if', 'else', 'for', 'of', 'in', 'while',
      'async', 'await', 'try', 'catch', 'finally', 'throw', 'new', 'class', 'extends', 'import',
      'export', 'default', 'from', 'true', 'false', 'null', 'undefined', 'typeof',
    ]);
    const re = /(\/\/[^\n]*|\/\*[\s\S]*?\*\/)|(`(?:\\.|[^`\\])*`|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|\b([A-Za-z_$][A-Za-z0-9_$]*)\b|\b(\d+(?:\.\d+)?)\b/g;
    let out = '';
    let last = 0;
    let m;
    while ((m = re.exec(code)) !== null) {
      if (m.index > last) out += escapeHtml(code.slice(last, m.index));
      if (m[1]) out += tok('comment', m[1]);
      else if (m[2]) out += tok('string', m[2]);
      else if (m[3]) out += kws.has(m[3]) ? tok('keyword', m[3]) : escapeHtml(m[3]);
      else if (m[4]) out += tok('number', m[4]);
      last = re.lastIndex;
    }
    if (last < code.length) out += escapeHtml(code.slice(last));
    return out;
  }

  function highlightMermaid(code) {
    return code
      .split('\n')
      .map((line) => {
        if (/^\s*%%/.test(line)) return tok('comment', line);
        const re = /("(?:\\.|[^"\\])*")|(-->>|->>|-->|->)|(\b(?:flowchart|graph|sequenceDiagram|stateDiagram-v2|stateDiagram|participant|actor|subgraph|end|Note|loop|alt|else|opt|LR|TD|TB|RL)\b)/g;
        let out = '';
        let last = 0;
        let m;
        while ((m = re.exec(line)) !== null) {
          if (m.index > last) out += escapeHtml(line.slice(last, m.index));
          if (m[1]) out += tok('string', m[1]);
          else if (m[2]) out += tok('punct', m[2]);
          else if (m[3]) out += tok('keyword', m[3]);
          last = re.lastIndex;
        }
        if (last < line.length) out += escapeHtml(line.slice(last));
        return out;
      })
      .join('\n');
  }

  function highlightCode(code, lang) {
    switch (normalizeLang(lang)) {
      case 'shell': return highlightShell(code);
      case 'json': return highlightJson(code);
      case 'yaml': return highlightYaml(code);
      case 'config': return highlightConfig(code);
      case 'go': return highlightGo(code);
      case 'sql': return highlightSql(code);
      case 'diff': return highlightDiff(code);
      case 'http': return highlightHttp(code);
      case 'js': return highlightJs(code);
      case 'mermaid': return highlightMermaid(code);
      default: return escapeHtml(code);
    }
  }

  /* ------------------------------------------------------------------ *
   * Clean Mermaid diagram card renderer (structured HTML, zero overlap)
   * ------------------------------------------------------------------ */

  function parseNodeToken(raw) {
    const s = raw.trim();
    const m = s.match(/^([A-Za-z0-9_.-]+)\s*(?:\["([^"]+)"\]|\['([^']+)'\]|\[([^\]]+)\]|\("([^"]+)"\)|\(([^)]+)\)|\{([^}]+)\})?$/);
    if (!m) return { id: s, label: s };
    return {
      id: m[1],
      label: (m[2] || m[3] || m[4] || m[5] || m[6] || m[7] || m[1]).trim(),
    };
  }

  function formatMermaidLabel(text) {
    return String(text || '')
      .split(/\\n|\n/)
      .map((part) => escapeHtml(part.trim()))
      .join('<br />');
  }

  function renderMermaidCard(code, cardIndex) {
    const lines = code
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('%%'));
    const header = lines[0] || '';
    const tr = t();
    let kindLabel = tr.mermaidGeneric;
    let visualHtml = '';

    if (/^(?:flowchart|graph)\b/i.test(header)) {
      kindLabel = tr.mermaidFlow;
      const nodes = new Map();
      const edges = [];
      for (const line of lines.slice(1)) {
        // Match A["..."] -->|label| B["..."] or A --> B
        const edgeMatch = line.match(/^(.+?)\s*(-->|->|-.->|==>)(?:\|([^|]*)\|)?\s*(.+)$/);
        if (edgeMatch) {
          const from = parseNodeToken(edgeMatch[1]);
          const to = parseNodeToken(edgeMatch[4]);
          if (from.label && (!nodes.has(from.id) || from.label !== from.id)) nodes.set(from.id, from.label);
          if (to.label && (!nodes.has(to.id) || to.label !== to.id)) nodes.set(to.id, to.label);
          const rawLabel = (edgeMatch[3] || '').trim().replace(/^["'](.*)["']$/, '$1');
          edges.push({
            fromId: from.id,
            toId: to.id,
            label: rawLabel,
            dashed: edgeMatch[2] === '-.->',
          });
        }
      }
      if (edges.length > 0) {
        const items = edges
          .map((e) => {
            const fromText = nodes.get(e.fromId) || e.fromId;
            const toText = nodes.get(e.toId) || e.toId;
            const edgeHtml = e.label
              ? `<span class="mmd-edge${e.dashed ? ' is-dashed' : ''}"><span class="mmd-edge-label">${escapeHtml(e.label)}</span><span class="mmd-arrow" aria-hidden="true">→</span></span>`
              : `<span class="mmd-edge${e.dashed ? ' is-dashed' : ''}"><span class="mmd-arrow" aria-hidden="true">→</span></span>`;
            return `<li class="mmd-row"><span class="mmd-node">${formatMermaidLabel(fromText)}</span>${edgeHtml}<span class="mmd-node mmd-node-target">${formatMermaidLabel(toText)}</span></li>`;
          })
          .join('');
        visualHtml = `<ul class="mmd-flow">${items}</ul>`;
      }
    } else if (/^sequenceDiagram\b/i.test(header)) {
      kindLabel = tr.mermaidSeq;
      const participants = new Map();
      const steps = [];
      for (const line of lines.slice(1)) {
        const pm = line.match(/^(?:participant|actor)\s+([A-Za-z0-9_.]+(?:-[A-Za-z0-9_.]+)*)(?:\s+as\s+(.+))?$/i);
        if (pm) {
          participants.set(pm[1], (pm[2] || pm[1]).trim());
          continue;
        }
        const sm = line.match(/^([A-Za-z0-9_.]+(?:-[A-Za-z0-9_.]+)*)\s*(-->>|->>|-->|->|--x|-x)\s*([A-Za-z0-9_.]+(?:-[A-Za-z0-9_.]+)*)\s*:\s*(.+)$/);
        if (sm) {
          steps.push({
            from: participants.get(sm[1]) || sm[1],
            to: participants.get(sm[3]) || sm[3],
            reply: sm[2].startsWith('--'),
            msg: sm[4].trim(),
          });
        }
      }
      if (steps.length > 0) {
        const rows = steps
          .map(
            (s, idx) => `<li class="mmd-seq-row${s.reply ? ' is-reply' : ''}">
              <span class="mmd-step-num">${idx + 1}</span>
              <div class="mmd-seq-body">
                <div class="mmd-seq-route">
                  <span class="mmd-actor">${escapeHtml(s.from)}</span>
                  <span class="mmd-arrow" aria-hidden="true">${s.reply ? '⇢' : '→'}</span>
                  <span class="mmd-actor">${escapeHtml(s.to)}</span>
                </div>
                <div class="mmd-seq-msg">${escapeHtml(s.msg)}</div>
              </div>
            </li>`
          )
          .join('');
        visualHtml = `<ol class="mmd-seq">${rows}</ol>`;
      }
    }

    const encodedCode = escapeAttr(code);
    const sourceHtml = `<pre class="code-pre"><code>${highlightMermaid(code)}</code></pre>`;
    const cardId = `mmd-${cardIndex}`;

    if (visualHtml) {
      return `<div class="code-block mermaid-card" data-mermaid-id="${cardId}">
        <div class="code-head">
          <span class="code-lang">${escapeHtml(kindLabel)} · Mermaid</span>
          <div class="code-actions">
            <button class="code-btn" type="button" data-toggle-mermaid="${cardId}">${escapeHtml(tr.showSource)}</button>
            <button class="code-btn" type="button" data-copy-code="${encodedCode}">${escapeHtml(tr.copy)}</button>
          </div>
        </div>
        <div class="mmd-visual">${visualHtml}</div>
        <div class="mmd-source" hidden>${sourceHtml}</div>
      </div>`;
    }

    return `<div class="code-block mermaid-card">
      <div class="code-head">
        <span class="code-lang">${escapeHtml(kindLabel)} · Mermaid</span>
        <div class="code-actions">
          <button class="code-btn" type="button" data-copy-code="${encodedCode}">${escapeHtml(tr.copy)}</button>
        </div>
      </div>
      ${sourceHtml}
    </div>`;
  }

  /* ------------------------------------------------------------------ *
   * Markdown Block & Inline Renderer (XSS-safe)
   * ------------------------------------------------------------------ */

  const ALERT_ICONS = {
    NOTE: '<svg viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><circle cx="8" cy="8" r="6.25"/><path d="M8 7.25v3.5M8 5h.01"/></svg>',
    TIP: '<svg viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M8 2a4 4 0 0 0-2.2 7.34c.42.3.7.76.7 1.28V11h3v-.38c0-.52.28-.98.7-1.28A4 4 0 0 0 8 2Z"/><path d="M6.5 13h3"/></svg>',
    IMPORTANT: '<svg viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M3 3h10v7.5L8 13l-5-2.5V3Z"/><path d="M8 5.5v3M8 10.25h.01"/></svg>',
    WARNING: '<svg viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M8 2.2 14 13H2L8 2.2Z"/><path d="M8 6.4v3M8 11.2h.01"/></svg>',
    CAUTION: '<svg viewBox="0 0 16 16" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M5.5 2h5l3.5 3.5v5L10.5 14h-5L2 10.5v-5L5.5 2Z"/><path d="M8 5.2v3.3M8 10.8h.01"/></svg>',
  };

  function renderInline(raw, currentDoc, opts = {}) {
    if (!raw) return '';
    const isTopLevel = !opts.tokens;
    const tokens = opts.tokens || [];
    const stash = (html) => {
      const id = `\u0000T${tokens.length}\u0000`;
      tokens.push(html);
      return id;
    };

    let s = String(raw);

    // 1. Protect inline code spans (`...` or ``...``)
    s = s.replace(/(`+)([\s\S]*?)\1/g, (_, _ticks, code) => {
      const cleaned = code.startsWith(' ') && code.endsWith(' ') && code.length > 2 ? code.slice(1, -1) : code;
      return stash(`<code>${escapeHtml(cleaned)}</code>`);
    });

    // 2. Escape backslash-escaped markdown punctuation
    s = s.replace(/\\([\\`*_{}[\]()#+\-.!|>~])/g, (_, ch) => stash(escapeHtml(ch)));

    // 3. Linked image badge: [![alt](imgUrl)](linkUrl)
    s = s.replace(/\[!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g, (_, alt, imgUrl, linkUrl) => {
      const safeImg = resolveImageUrl(imgUrl, currentDoc);
      const link = resolveLink(linkUrl, currentDoc);
      if (!safeImg) return escapeHtml(alt);
      const targetAttr = link.external ? ' target="_blank" rel="noreferrer"' : '';
      return stash(
        `<a class="doc-badge-link" href="${escapeAttr(link.href)}"${targetAttr}><img class="doc-badge" src="${escapeAttr(safeImg)}" alt="${escapeAttr(alt)}" loading="lazy" /></a>`
      );
    });

    // 4. Images ![alt](url)
    s = s.replace(/!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g, (_, alt, imgUrl) => {
      const safeImg = resolveImageUrl(imgUrl, currentDoc);
      if (!safeImg) return escapeHtml(alt);
      const isBadge = /shields\.io|badge/i.test(safeImg);
      if (isBadge || opts.inlineImage) {
        return stash(`<img class="doc-badge" src="${escapeAttr(safeImg)}" alt="${escapeAttr(alt)}" loading="lazy" />`);
      }
      const zoomLabel = alt ? `${alt} — ${t().zoomHint}` : t().zoomHint;
      return stash(
        `<button class="doc-inline-img-btn" type="button" data-lightbox-src="${escapeAttr(safeImg)}" data-lightbox-alt="${escapeAttr(alt)}" aria-label="${escapeAttr(zoomLabel)}" title="${escapeAttr(t().zoomHint)}"><img class="doc-inline-img" src="${escapeAttr(safeImg)}" alt="${escapeAttr(alt)}" loading="lazy" decoding="async" /></button>`
      );
    });

    // 5. Links [text](url) — allow one level of balanced parens; share tokens so nested `code` survives
    s = s.replace(/\[([^\]]+)\]\(((?:[^()\s]+|\([^()]*\))+)(?:\s+"([^"]*)")?\)/g, (_, label, url, title) => {
      const link = resolveLink(url, currentDoc);
      const inner = renderInline(label, currentDoc, { inlineImage: true, tokens });
      if (link.blocked) return inner;
      const targetAttr = link.external ? ' target="_blank" rel="noreferrer"' : '';
      const titleAttr = title ? ` title="${escapeAttr(title)}"` : '';
      return stash(`<a href="${escapeAttr(link.href)}"${targetAttr}${titleAttr}>${inner}</a>`);
    });

    // 6. Auto-link bare http/https URLs BEFORE escapeHtml to prevent double-escaping '&'
    s = s.replace(/(^|[\s(])(https?:\/\/[^\s<>"')\]]+)/g, (_, prefix, url) => {
      let cleanUrl = url;
      let trailing = '';
      while (/[.,;:!?]$/.test(cleanUrl)) {
        trailing = cleanUrl.slice(-1) + trailing;
        cleanUrl = cleanUrl.slice(0, -1);
      }
      if (!isSafeScheme(cleanUrl)) return `${prefix}${url}`;
      const href = escapeAttr(cleanUrl);
      const label = escapeHtml(cleanUrl);
      return `${prefix}${stash(`<a href="${href}" target="_blank" rel="noreferrer">${label}</a>`)}${trailing}`;
    });

    // 7. Escape all remaining raw HTML characters
    s = escapeHtml(s);

    // 8. Bold, italic, strikethrough (conservative underscore rule avoids snake_case_ids)
    s = s.replace(/\*\*([\s\S]+?)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/__([\s\S]+?)__/g, '<strong>$1</strong>');
    s = s.replace(/~~([\s\S]+?)~~/g, '<del>$1</del>');
    s = s.replace(/(^|[^\w*])\*([^\s*](?:[\s\S]*?[^\s*])?)\*(?=[^\w*]|$)/g, '$1<em>$2</em>');
    s = s.replace(/(^|[\s(])_([^\s_](?:[\s\S]*?[^\s_])?)_(?=[\s).,;:!?]|$)/g, '$1<em>$2</em>');

    // 9. Restore stashed HTML tokens once at the top level
    if (isTopLevel) {
      let guard = 0;
      while (s.includes('\u0000T') && guard++ < 12) {
        s = s.replace(/\u0000T(\d+)\u0000/g, (_, idx) => tokens[Number(idx)] ?? '');
      }
    }
    return s;
  }

  function splitTableRow(line) {
    let row = line.trim();
    if (row.startsWith('|')) row = row.slice(1);
    if (row.endsWith('|') && !row.endsWith('\\|')) row = row.slice(0, -1);

    const cells = [];
    let current = '';
    let inCode = false;
    for (let i = 0; i < row.length; i++) {
      const ch = row[i];
      if (ch === '\\' && row[i + 1] === '|') {
        current += '|';
        i++;
        continue;
      }
      if (ch === '`') {
        inCode = !inCode;
        current += ch;
        continue;
      }
      if (ch === '|' && !inCode) {
        cells.push(current.trim());
        current = '';
        continue;
      }
      current += ch;
    }
    cells.push(current.trim());
    return cells;
  }

  function isTableDelimiter(line) {
    const trimmed = line.trim();
    if (!trimmed.includes('-')) return false;
    const cells = splitTableRow(trimmed);
    return cells.length > 0 && cells.every((c) => /^:?-{1,}:?$/.test(c));
  }

  function parseTableAlignments(line) {
    return splitTableRow(line).map((c) => {
      const left = c.startsWith(':');
      const right = c.endsWith(':');
      if (left && right) return 'center';
      if (right) return 'right';
      return 'left';
    });
  }

  function stripMarkdownForSearch(md) {
    return String(md || '')
      .replace(/```[\s\S]*?```/g, ' ')
      .replace(/~~~[\s\S]*?~~~/g, ' ')
      .replace(/!\[[^\]]*\]\([^)]+\)/g, ' ')
      .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
      .replace(/`([^`]+)`/g, '$1')
      .replace(/^[>#\-*+|:\s]+/gm, ' ')
      .replace(/[*_~]+/g, '')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function renderMarkdown(markdown, currentDoc) {
    const lines = String(markdown || '').replace(/\r\n/g, '\n').split('\n');
    const seenSlugs = new Map();
    const headings = [];
    let mermaidCounter = 0;

    function nextSlug(rawTitle) {
      const base = slugify(rawTitle);
      const count = seenSlugs.get(base) || 0;
      seenSlugs.set(base, count + 1);
      return count === 0 ? base : `${base}-${count}`;
    }

    function parseBlocks(blockLines, startIdx = 0) {
      const htmlParts = [];
      let i = startIdx;

      while (i < blockLines.length) {
        const line = blockLines[i];
        const trimmed = line.trim();

        // Blank line
        if (!trimmed) {
          i++;
          continue;
        }

        // Fenced code block
        const fm = line.match(/^\s*(`{3,}|~{3,})\s*([^\s`~]*)/);
        if (fm) {
          const fence = fm[1];
          const fenceChar = fence[0];
          const fenceLen = fence.length;
          const lang = fm[2] || '';
          const codeLines = [];
          i++;
          while (i < blockLines.length) {
            const closeLine = blockLines[i];
            const cm = closeLine.match(/^\s*(`{3,}|~{3,})\s*$/);
            if (cm && cm[1][0] === fenceChar && cm[1].length >= fenceLen) {
              i++;
              break;
            }
            codeLines.push(closeLine);
            i++;
          }
          const code = codeLines.join('\n');
          if (normalizeLang(lang) === 'mermaid') {
            htmlParts.push(renderMermaidCard(code, mermaidCounter++));
          } else {
            const displayLang = lang || 'text';
            htmlParts.push(
              `<div class="code-block">
                <div class="code-head">
                  <span class="code-lang">${escapeHtml(displayLang)}</span>
                  <button class="code-btn" type="button" data-copy-code="${escapeAttr(code)}">${escapeHtml(t().copy)}</button>
                </div>
                <pre class="code-pre"><code>${highlightCode(code, displayLang)}</code></pre>
              </div>`
            );
          }
          continue;
        }

        // ATX Heading
        const hm = line.match(/^(#{1,6})\s+(.+?)\s*#*\s*$/);
        if (hm) {
          const level = Math.min(hm[1].length, 4);
          const rawTitle = hm[2].trim();
          const slug = nextSlug(rawTitle);
          const plainText = stripMarkdownForSearch(rawTitle);
          headings.push({ level, text: plainText, slug });
          const anchorHref = `#${currentDoc.id}/${slug}`;
          const copyBtn = `<a class="doc-anchor" href="${escapeAttr(anchorHref)}" data-copy-anchor="${escapeAttr(anchorHref)}" aria-label="${escapeAttr(t().copyAnchor)}" title="${escapeAttr(t().copyAnchor)}">#</a>`;
          htmlParts.push(`<h${level} id="${escapeAttr(slug)}">${renderInline(rawTitle, currentDoc)}${level >= 2 ? copyBtn : ''}</h${level}>`);
          i++;
          continue;
        }

        // Horizontal rule
        if (/^(?:\*\s*){3,}$|^(?:-\s*){3,}$|^(?:_\s*){3,}$/.test(trimmed)) {
          htmlParts.push('<hr />');
          i++;
          continue;
        }

        // Blockquote or GitHub-style Alert
        if (/^\s*>/.test(line)) {
          const qLines = [];
          while (i < blockLines.length && /^\s*>/.test(blockLines[i])) {
            qLines.push(blockLines[i].replace(/^\s*>\s?/, ''));
            i++;
          }
          const alertMatch = (qLines[0] || '').trim().match(/^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]$/i);
          if (alertMatch) {
            const kind = alertMatch[1].toUpperCase();
            const innerHtml = parseBlocks(qLines.slice(1));
            const label = t().alerts[kind] || kind;
            htmlParts.push(
              `<div class="doc-alert doc-alert-${kind.toLowerCase()}" role="note">
                <div class="doc-alert-title">${ALERT_ICONS[kind] || ''}<span>${escapeHtml(label)}</span></div>
                <div class="doc-alert-body">${innerHtml}</div>
              </div>`
            );
          } else {
            htmlParts.push(`<blockquote class="doc-quote">${parseBlocks(qLines)}</blockquote>`);
          }
          continue;
        }

        // GFM Table
        if (
          i + 1 < blockLines.length &&
          line.includes('|') &&
          isTableDelimiter(blockLines[i + 1])
        ) {
          const headers = splitTableRow(line);
          const aligns = parseTableAlignments(blockLines[i + 1]);
          i += 2;
          const rows = [];
          while (i < blockLines.length) {
            const rLine = blockLines[i];
            if (!rLine.trim() || !rLine.includes('|')) break;
            rows.push(splitTableRow(rLine));
            i++;
          }
          const ths = headers
            .map((cell, idx) => `<th class="align-${aligns[idx] || 'left'}">${renderInline(cell, currentDoc)}</th>`)
            .join('');
          const trs = rows
            .map((r) => {
              const tds = headers
                .map((_, idx) => `<td class="align-${aligns[idx] || 'left'}">${renderInline(r[idx] || '', currentDoc)}</td>`)
                .join('');
              return `<tr>${tds}</tr>`;
            })
            .join('');
          htmlParts.push(
            `<div class="table-wrap"><table><thead><tr>${ths}</tr></thead><tbody>${trs}</tbody></table></div>`
          );
          continue;
        }

        // List (ordered / unordered / nested / task list)
        const lm = line.match(/^(\s*)([-*+]|\d+[.)])\s+(.*)$/);
        if (lm) {
          const baseIndent = lm[1].length;
          const ordered = /\d/.test(lm[2]);
          const tag = ordered ? 'ol' : 'ul';
          const items = [];
          let hasTask = false;

          while (i < blockLines.length) {
            const cur = blockLines[i];
            if (!cur.trim()) {
              // Look ahead: blank line inside list only continues if next non-blank line is a list item at >= baseIndent
              let peek = i + 1;
              while (peek < blockLines.length && !blockLines[peek].trim()) peek++;
              if (peek < blockLines.length) {
                const pm = blockLines[peek].match(/^(\s*)([-*+]|\d+[.)])\s+/);
                if (pm && pm[1].length === baseIndent && /\d/.test(pm[2]) === ordered) {
                  i = peek;
                  continue;
                }
                const nextIndent = (blockLines[peek].match(/^(\s*)/) || ['', ''])[1].length;
                if (nextIndent > baseIndent && items.length > 0) {
                  i = peek;
                  items[items.length - 1].sub.push('');
                  continue;
                }
              }
              break;
            }
            const cm = cur.match(/^(\s*)([-*+]|\d+[.)])\s+(.*)$/);
            if (cm && cm[1].length === baseIndent && /\d/.test(cm[2]) === ordered) {
              items.push({ text: cm[3], sub: [] });
              i++;
              continue;
            }
            const curIndent = (cur.match(/^(\s*)/) || ['', ''])[1].length;
            if (curIndent > baseIndent && items.length > 0) {
              // Collect indented continuation / nested list / fenced block
              items[items.length - 1].sub.push(cur.slice(Math.min(curIndent, baseIndent + 2)));
              i++;
              continue;
            }
            break;
          }

          const lis = items
            .map((item) => {
              let content = item.text;
              let checkbox = '';
              const taskMatch = content.match(/^\[( |x|X)\]\s+(.*)$/);
              if (taskMatch) {
                hasTask = true;
                const checked = taskMatch[1].toLowerCase() === 'x';
                checkbox = `<input class="doc-checkbox" type="checkbox" disabled${checked ? ' checked' : ''} aria-label="${checked ? 'completed' : 'pending'}" />`;
                content = taskMatch[2];
              }
              const inline = renderInline(content, currentDoc);
              const subHtml = item.sub.length ? parseBlocks(item.sub) : '';
              return `<li${checkbox ? ' class="doc-task-item"' : ''}>${checkbox}${inline}${subHtml}</li>`;
            })
            .join('');
          htmlParts.push(`<${tag}${hasTask ? ' class="doc-task-list"' : ''}>${lis}</${tag}>`);
          continue;
        }

        // Standalone single image paragraph -> crisp figure card with caption & zoom
        const soloImg = trimmed.match(/^!\[([^\]]*)\]\(([^)\s]+)(?:\s+"([^"]*)")?\)$/);
        if (soloImg) {
          const alt = soloImg[1] || soloImg[3] || '';
          const safeSrc = resolveImageUrl(soloImg[2], currentDoc);
          if (safeSrc) {
            htmlParts.push(
              `<figure class="doc-figure">
                <button class="doc-figure-btn" type="button" data-lightbox-src="${escapeAttr(safeSrc)}" data-lightbox-alt="${escapeAttr(alt)}" title="${escapeAttr(t().zoomHint)}">
                  <img src="${escapeAttr(safeSrc)}" alt="${escapeAttr(alt)}" loading="lazy" decoding="async" />
                </button>
                ${alt ? `<figcaption>${escapeHtml(alt)}</figcaption>` : ''}
              </figure>`
            );
          }
          i++;
          continue;
        }

        // Paragraph (collect consecutive plain lines)
        const pLines = [];
        while (i < blockLines.length) {
          const cur = blockLines[i];
          const curTrim = cur.trim();
          if (!curTrim) break;
          if (
            /^\s*(`{3,}|~{3,})/.test(cur) ||
            /^#{1,6}\s+/.test(cur) ||
            /^\s*>/.test(cur) ||
            /^(?:\*\s*){3,}$|^(?:-\s*){3,}$|^(?:_\s*){3,}$/.test(curTrim) ||
            /^(\s*)([-*+]|\d+[.)])\s+/.test(cur) ||
            (i + 1 < blockLines.length && cur.includes('|') && isTableDelimiter(blockLines[i + 1]))
          ) {
            break;
          }
          pLines.push(curTrim);
          i++;
        }
        htmlParts.push(`<p>${renderInline(pLines.join(' '), currentDoc)}</p>`);
      }

      return htmlParts.join('\n');
    }

    return {
      html: parseBlocks(lines, 0),
      headings,
    };
  }

  /* ------------------------------------------------------------------ *
   * Search index (pre-computed once, multi-term AND matching)
   * ------------------------------------------------------------------ */

  const SEARCH_INDEX = DOCS.map((doc) => {
    const sections = [];
    const lines = String(doc.markdown || '').replace(/\r\n/g, '\n').split('\n');
    let curSlug = '';
    let curTitle = doc.title;
    let buf = [];
    let inFence = false;
    const seen = new Map();

    const flush = () => {
      const text = stripMarkdownForSearch(buf.join(' '));
      if (text) {
        sections.push({
          slug: curSlug,
          heading: curTitle,
          text,
          textLower: text.toLowerCase(),
          headingLower: curTitle.toLowerCase(),
        });
      }
      buf = [];
    };

    for (const line of lines) {
      if (/^\s*(`{3,}|~{3,})/.test(line)) {
        inFence = !inFence;
        continue;
      }
      if (!inFence) {
        const hm = line.match(/^(#{1,4})\s+(.+?)\s*#*\s*$/);
        if (hm) {
          flush();
          const rawTitle = hm[2].trim();
          const base = slugify(rawTitle);
          const count = seen.get(base) || 0;
          seen.set(base, count + 1);
          curSlug = count === 0 ? base : `${base}-${count}`;
          curTitle = stripMarkdownForSearch(rawTitle);
          continue;
        }
      }
      buf.push(line);
    }
    flush();

    const fullTextLower = `${doc.title} ${doc.titleZh} ${doc.summary} ${doc.summaryZh} ${sections.map((s) => `${s.heading} ${s.text}`).join(' ')}`.toLowerCase();

    return {
      doc,
      titleLower: `${doc.title} ${doc.titleZh}`.toLowerCase(),
      summaryLower: `${doc.summary} ${doc.summaryZh}`.toLowerCase(),
      fullTextLower,
      sections,
    };
  });

  function highlightMatches(text, terms) {
    const raw = String(text || '');
    const valid = terms.filter((term) => term.length > 0).sort((a, b) => b.length - a.length);
    if (!valid.length) return escapeHtml(raw);
    const escapedTerms = valid.map((term) => term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    const re = new RegExp(`(${escapedTerms.join('|')})`, 'gi');
    let out = '';
    let last = 0;
    let m;
    while ((m = re.exec(raw)) !== null) {
      if (m.index > last) out += escapeHtml(raw.slice(last, m.index));
      out += `<mark>${escapeHtml(m[0])}</mark>`;
      last = re.lastIndex;
      if (m[0].length === 0) re.lastIndex++;
    }
    if (last < raw.length) out += escapeHtml(raw.slice(last));
    return out;
  }

  function makeSnippet(text, terms) {
    const lower = text.toLowerCase();
    let bestPos = -1;
    for (const term of terms) {
      const idx = lower.indexOf(term);
      if (idx !== -1 && (bestPos === -1 || idx < bestPos)) bestPos = idx;
    }
    if (bestPos === -1) return text.slice(0, 120) + (text.length > 120 ? '…' : '');
    const start = Math.max(0, bestPos - 36);
    const end = Math.min(text.length, bestPos + 96);
    return (start > 0 ? '…' : '') + text.slice(start, end).trim() + (end < text.length ? '…' : '');
  }

  function runSearch(query) {
    const q = String(query || '').trim().toLowerCase();
    if (!q) return [];
    const terms = q.split(/\s+/).filter(Boolean);
    const results = [];

    for (const entry of SEARCH_INDEX) {
      if (!terms.every((term) => entry.fullTextLower.includes(term))) continue;

      let score = 0;
      if (terms.every((term) => entry.titleLower.includes(term))) score += 50;
      else if (terms.some((term) => entry.titleLower.includes(term))) score += 20;
      if (terms.some((term) => entry.summaryLower.includes(term))) score += 10;

      // Pick best matching section
      let bestSection = null;
      let bestSecScore = -1;
      for (const sec of entry.sections) {
        let sScore = 0;
        for (const term of terms) {
          if (sec.headingLower.includes(term)) sScore += 8;
          if (sec.textLower.includes(term)) sScore += 2;
        }
        if (sScore > bestSecScore) {
          bestSecScore = sScore;
          bestSection = sec;
        }
      }

      const displayTitle = docTitle(entry.doc);
      const displaySummary = docSummary(entry.doc);
      const matchSlug = bestSection && bestSection.slug ? bestSection.slug : '';
      const matchHeading = bestSection ? bestSection.heading : '';
      const snippetSource = bestSection && bestSecScore > 0 ? bestSection.text : displaySummary;

      results.push({
        docId: entry.doc.id,
        slug: matchSlug,
        title: displayTitle,
        heading: matchHeading !== displayTitle ? matchHeading : '',
        snippet: makeSnippet(snippetSource, terms),
        terms,
        score: score + bestSecScore,
      });
    }

    results.sort((a, b) => b.score - a.score);
    return results.slice(0, 18);
  }

  /* ------------------------------------------------------------------ *
   * Helpers & Routing
   * ------------------------------------------------------------------ */

  function docTitle(doc) {
    return state.lang === 'zh' && doc.titleZh ? doc.titleZh : doc.title;
  }

  function docSummary(doc) {
    return state.lang === 'zh' && doc.summaryZh ? doc.summaryZh : doc.summary;
  }

  function groupLabel(group) {
    return state.lang === 'zh' && group.labelZh ? group.labelZh : group.label;
  }

  function parseRoute(hashStr) {
    const raw = String(hashStr || window.location.hash || '').replace(/^#/, '').trim();
    if (!raw) {
      return { docId: DOCS[0] ? DOCS[0].id : 'overview', slug: '' };
    }
    const decoded = decodeURIComponentSafe(raw);
    let idPart = decoded;
    let slugPart = '';
    if (decoded.includes('/')) {
      const idx = decoded.indexOf('/');
      idPart = decoded.slice(0, idx);
      slugPart = decoded.slice(idx + 1);
    } else if (decoded.includes('--')) {
      const idx = decoded.indexOf('--');
      idPart = decoded.slice(0, idx);
      slugPart = decoded.slice(idx + 2);
    }
    idPart = idPart.toLowerCase();
    const mapped = DOC_ALIASES[idPart] || idPart;
    return {
      docId: mapped,
      slug: slugPart ? slugPart.replace(/^#/, '') : '',
    };
  }

  function findHeadingElement(slug) {
    if (!slug) return null;
    const direct = document.getElementById(slug);
    if (direct && els.article.contains(direct)) return direct;
    const norm = slugify(slug);
    const byNorm = document.getElementById(norm);
    if (byNorm && els.article.contains(byNorm)) return byNorm;
    // Fallback: match heading without trailing punctuation/collapsed hyphens
    const compact = norm.replace(/-/g, '');
    const candidates = els.article.querySelectorAll('h1[id], h2[id], h3[id], h4[id]');
    for (const el of candidates) {
      if (el.id.replace(/-/g, '') === compact) return el;
    }
    return null;
  }

  /* ------------------------------------------------------------------ *
   * DOM references
   * ------------------------------------------------------------------ */

  const els = {};

  function cacheElements() {
    els.root = document.documentElement;
    els.skipLink = document.getElementById('skip-link');
    els.navHome = document.getElementById('nav-home');
    els.navDocs = document.getElementById('nav-docs');
    els.navSearchBtn = document.getElementById('nav-search-btn');
    els.navSearchText = document.getElementById('nav-search-text');
    els.navSearchKbd = document.getElementById('nav-search-kbd');
    els.navGithub = document.getElementById('nav-github');
    els.langBtn = document.getElementById('lang-btn');
    els.themeBtn = document.getElementById('theme-btn');
    els.menuBtn = document.getElementById('docs-menu-btn');
    els.menuBtnLabel = document.getElementById('docs-menu-label');
    els.sidebar = document.getElementById('docs-sidebar');
    els.backdrop = document.getElementById('docs-backdrop');
    els.searchInput = document.getElementById('docs-search');
    els.searchClear = document.getElementById('docs-search-clear');
    els.searchStatus = document.getElementById('docs-search-status');
    els.searchResults = document.getElementById('docs-search-results');
    els.searchHint = document.getElementById('docs-search-hint');
    els.navTree = document.getElementById('docs-nav-tree');
    els.sidebarHomeLink = document.getElementById('sidebar-home-link');
    els.sidebarGithubLink = document.getElementById('sidebar-github-link');
    els.breadcrumb = document.getElementById('docs-breadcrumb');
    els.metaBar = document.getElementById('docs-meta-bar');
    els.mobileToc = document.getElementById('docs-mobile-toc');
    els.mobileTocSummary = document.getElementById('docs-mobile-toc-summary');
    els.mobileTocList = document.getElementById('docs-mobile-toc-list');
    els.article = document.getElementById('docs-article');
    els.pager = document.getElementById('docs-pager');
    els.tocTitle = document.getElementById('docs-toc-title');
    els.tocList = document.getElementById('docs-toc-list');
    els.backTop = document.getElementById('docs-back-top');
    els.footerCopy = document.getElementById('footer-copy');
    els.footerHome = document.getElementById('footer-home');
    els.footerRepo = document.getElementById('footer-repo');
    els.footerReleases = document.getElementById('footer-releases');
    els.footerIssues = document.getElementById('footer-issues');
    els.lightbox = document.getElementById('docs-lightbox');
    els.lightboxImg = document.getElementById('docs-lightbox-img');
    els.lightboxCaption = document.getElementById('docs-lightbox-caption');
    els.lightboxClose = document.getElementById('docs-lightbox-close');
  }

  /* ------------------------------------------------------------------ *
   * Rendering Sidebar, Search Results, TOC, Article, Pager, Chrome
   * ------------------------------------------------------------------ */

  function applyChromeText() {
    const tr = t();
    els.root.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
    if (els.skipLink) els.skipLink.textContent = tr.skipLink;
    if (els.navHome) els.navHome.textContent = tr.home;
    if (els.navDocs) els.navDocs.textContent = tr.docs;
    if (els.navSearchText) els.navSearchText.textContent = tr.searchTrigger;
    if (els.navSearchKbd) els.navSearchKbd.textContent = tr.searchShortcut;
    if (els.navGithub) {
      els.navGithub.setAttribute('aria-label', tr.githubAria);
      els.navGithub.setAttribute('title', tr.githubAria);
    }
    if (els.langBtn) {
      els.langBtn.textContent = tr.langToggle;
      els.langBtn.setAttribute('aria-label', tr.langAria);
    }
    if (els.themeBtn) els.themeBtn.setAttribute('aria-label', tr.themeToggleLabel);
    if (els.menuBtnLabel) els.menuBtnLabel.textContent = state.drawerOpen ? tr.menuClose : tr.menuOpen;
    if (els.menuBtn) {
      els.menuBtn.setAttribute('aria-expanded', state.drawerOpen ? 'true' : 'false');
      els.menuBtn.setAttribute('aria-label', state.drawerOpen ? tr.menuClose : tr.menuOpen);
    }
    if (els.searchInput) {
      els.searchInput.placeholder = tr.searchPlaceholder;
      els.searchInput.setAttribute('aria-label', tr.searchPlaceholder);
    }
    if (els.searchClear) els.searchClear.setAttribute('aria-label', tr.searchClear);
    if (els.searchResults) els.searchResults.setAttribute('aria-label', tr.searchResultsAria);
    if (els.sidebarHomeLink) els.sidebarHomeLink.textContent = tr.home;
    if (els.sidebarGithubLink) els.sidebarGithubLink.textContent = `${tr.github} ↗`;
    if (els.tocTitle) els.tocTitle.textContent = tr.onThisPage;
    if (els.mobileTocSummary) els.mobileTocSummary.textContent = tr.onThisPage;
    if (els.backTop) els.backTop.textContent = `↑ ${tr.backToTop}`;
    if (els.footerCopy) els.footerCopy.textContent = tr.footerText;
    if (els.footerHome) els.footerHome.textContent = tr.footerHome;
    if (els.footerRepo) els.footerRepo.textContent = tr.footerRepo;
    if (els.footerReleases) els.footerReleases.textContent = tr.footerReleases;
    if (els.footerIssues) els.footerIssues.textContent = tr.footerIssues;
    if (els.lightboxClose) els.lightboxClose.setAttribute('aria-label', tr.lightboxClose);
  }

  function renderSidebarNav() {
    const groups = META.groups || [];
    const grouped = new Map();
    for (const g of groups) grouped.set(g.id, []);
    for (const doc of DOCS) {
      if (!grouped.has(doc.group)) grouped.set(doc.group, []);
      grouped.get(doc.group).push(doc);
    }

    const html = groups
      .map((g) => {
        const docsInGroup = grouped.get(g.id) || [];
        if (!docsInGroup.length) return '';
        const items = docsInGroup
          .map((doc) => {
            const active = doc.id === state.activeDocId;
            return `<li><a class="nav-doc-link${active ? ' is-active' : ''}" href="#${escapeAttr(doc.id)}"${active ? ' aria-current="page"' : ''}>${escapeHtml(docTitle(doc))}</a></li>`;
          })
          .join('');
        return `<div class="nav-group">
          <div class="nav-group-label">${escapeHtml(groupLabel(g))}</div>
          <ul class="nav-group-list">${items}</ul>
        </div>`;
      })
      .join('');

    els.navTree.innerHTML = html;
  }

  function updateSearchActive(nextIdx) {
    const items = els.searchResults ? Array.from(els.searchResults.querySelectorAll('.search-result')) : [];
    if (!items.length) {
      state.searchFocusIdx = -1;
      els.searchInput?.removeAttribute('aria-activedescendant');
      return;
    }
    state.searchFocusIdx = nextIdx;
    let activeEl = null;
    items.forEach((item, idx) => {
      const isActive = idx === state.searchFocusIdx;
      item.classList.toggle('is-active', isActive);
      item.setAttribute('aria-selected', isActive ? 'true' : 'false');
      if (isActive) activeEl = item;
    });
    if (activeEl && activeEl.id) {
      els.searchInput?.setAttribute('aria-activedescendant', activeEl.id);
      activeEl.scrollIntoView({ block: 'nearest' });
    } else {
      els.searchInput?.removeAttribute('aria-activedescendant');
    }
  }

  function renderSearchPanel() {
    const tr = t();
    const query = state.searchQuery.trim();
    if (els.searchClear) els.searchClear.hidden = !query;

    if (!query) {
      els.searchResults.hidden = true;
      els.searchResults.innerHTML = '';
      if (els.searchStatus) {
        els.searchStatus.hidden = true;
        els.searchStatus.textContent = '';
      }
      if (els.searchHint) {
        els.searchHint.hidden = true;
        els.searchHint.textContent = '';
      }
      els.navTree.hidden = false;
      els.searchInput?.setAttribute('aria-expanded', 'false');
      els.searchInput?.removeAttribute('aria-activedescendant');
      state.searchResults = [];
      state.searchFocusIdx = -1;
      return;
    }

    const results = runSearch(query);
    state.searchResults = results;
    if (state.searchFocusIdx >= results.length) state.searchFocusIdx = results.length - 1;

    els.navTree.hidden = true;
    els.searchResults.hidden = false;
    els.searchInput?.setAttribute('aria-expanded', 'true');

    if (!results.length) {
      if (els.searchStatus) {
        els.searchStatus.hidden = true;
        els.searchStatus.textContent = '';
      }
      if (els.searchHint) {
        els.searchHint.hidden = true;
        els.searchHint.textContent = '';
      }
      els.searchInput?.removeAttribute('aria-activedescendant');
      els.searchResults.innerHTML = `<div class="search-empty" role="status">${escapeHtml(tr.searchNoResults)}</div>`;
      return;
    }

    if (els.searchStatus) {
      els.searchStatus.hidden = false;
      els.searchStatus.textContent = tr.searchResultsCount(results.length);
    }
    if (els.searchHint) {
      els.searchHint.hidden = false;
      els.searchHint.textContent = tr.searchHint;
    }

    const listHtml = results
      .map((r, idx) => {
        const href = r.slug ? `#${r.docId}/${r.slug}` : `#${r.docId}`;
        const isActive = idx === state.searchFocusIdx;
        const activeCls = isActive ? ' is-active' : '';
        return `<a id="docs-search-opt-${idx}" class="search-result${activeCls}" role="option" aria-selected="${isActive ? 'true' : 'false'}" href="${escapeAttr(href)}" data-result-idx="${idx}">
          <div class="search-result-title">${highlightMatches(r.title, r.terms)}</div>
          ${r.heading ? `<div class="search-result-heading">${highlightMatches(r.heading, r.terms)}</div>` : ''}
          <div class="search-result-snippet">${highlightMatches(r.snippet, r.terms)}</div>
        </a>`;
      })
      .join('');

    els.searchResults.innerHTML = listHtml;
    if (state.searchFocusIdx >= 0) {
      els.searchInput?.setAttribute('aria-activedescendant', `docs-search-opt-${state.searchFocusIdx}`);
    } else {
      els.searchInput?.removeAttribute('aria-activedescendant');
    }
  }

  function renderToc(headings, docId) {
    if (state.tocObserver) {
      state.tocObserver.disconnect();
      state.tocObserver = null;
    }

    let items = headings.filter((h) => h.level === 2 || h.level === 3);
    if (!items.length) items = headings.filter((h) => h.level >= 2);

    if (!items.length) {
      const empty = `<li class="toc-empty">${escapeHtml(t().noHeadings)}</li>`;
      els.tocList.innerHTML = empty;
      els.mobileTocList.innerHTML = empty;
      els.mobileToc.hidden = true;
      return;
    }

    els.mobileToc.hidden = false;
    const html = items
      .map((h) => {
        const cls = `toc-link toc-l${h.level}`;
        return `<li><a class="${cls}" href="#${escapeAttr(`${docId}/${h.slug}`)}" data-toc-slug="${escapeAttr(h.slug)}">${escapeHtml(h.text)}</a></li>`;
      })
      .join('');

    els.tocList.innerHTML = html;
    els.mobileTocList.innerHTML = html;

    // Observe rendered headings for scroll spy
    const headingEls = items
      .map((h) => document.getElementById(h.slug))
      .filter((el) => el && els.article.contains(el));

    if (!headingEls.length) return;

    const setActive = (slug) => {
      els.tocList.querySelectorAll('.toc-link').forEach((a) => {
        a.classList.toggle('is-active', a.dataset.tocSlug === slug);
      });
    };

    if (state.activeSlug && headingEls.some((el) => el.id === state.activeSlug)) {
      setActive(state.activeSlug);
    } else {
      setActive(headingEls[0].id);
    }

    if ('IntersectionObserver' in window) {
      const visible = new Set();
      state.tocObserver = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            if (entry.isIntersecting) visible.add(entry.target.id);
            else visible.delete(entry.target.id);
          }
          if (visible.size > 0) {
            const firstVisible = headingEls.find((el) => visible.has(el.id));
            if (firstVisible) setActive(firstVisible.id);
          } else {
            // Pick the last heading scrolled past the top
            let lastAbove = headingEls[0];
            for (const el of headingEls) {
              if (el.getBoundingClientRect().top <= 140) lastAbove = el;
              else break;
            }
            setActive(lastAbove.id);
          }
        },
        { rootMargin: '-72px 0px -68% 0px', threshold: [0, 1] }
      );
      headingEls.forEach((el) => state.tocObserver.observe(el));
    }
  }

  function renderPager(docIndex) {
    const tr = t();
    if (docIndex < 0) {
      els.pager.innerHTML = '';
      return;
    }
    const prev = docIndex > 0 ? DOCS[docIndex - 1] : null;
    const next = docIndex < DOCS.length - 1 ? DOCS[docIndex + 1] : null;

    const prevHtml = prev
      ? `<a class="pager-card pager-prev" href="#${escapeAttr(prev.id)}">
          <span class="pager-dir">← ${escapeHtml(tr.previous)}</span>
          <span class="pager-title">${escapeHtml(docTitle(prev))}</span>
        </a>`
      : '<div></div>';

    const nextHtml = next
      ? `<a class="pager-card pager-next" href="#${escapeAttr(next.id)}">
          <span class="pager-dir">${escapeHtml(tr.next)} →</span>
          <span class="pager-title">${escapeHtml(docTitle(next))}</span>
        </a>`
      : '<div></div>';

    els.pager.innerHTML = `${prevHtml}${nextHtml}`;
  }

  function renderNotFound(requestedId) {
    const tr = t();
    document.title = `${tr.notFoundTitle} — ${tr.pageTitle}`;
    els.breadcrumb.innerHTML = `<a href="#${escapeAttr(DOCS[0]?.id || 'overview')}">${escapeHtml(tr.docs)}</a><span>/</span><span>${escapeHtml(requestedId)}</span>`;
    els.metaBar.innerHTML = '';
    els.article.innerHTML = `<div class="doc-empty">
      <h1>${escapeHtml(tr.notFoundTitle)}</h1>
      <p>${escapeHtml(tr.notFoundBody)}</p>
      <a class="btn btn-primary" href="#${escapeAttr(DOCS[0]?.id || 'overview')}">${escapeHtml(tr.notFoundAction)}</a>
    </div>`;
    els.pager.innerHTML = '';
    renderToc([], '');
    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  function renderDoc(docId, slug, options = { scroll: true }) {
    const tr = t();
    const doc = DOC_BY_ID.get(docId);
    state.activeDocId = doc ? doc.id : null;
    state.activeSlug = slug || '';

    renderSidebarNav();

    if (!doc) {
      renderNotFound(docId);
      return;
    }

    const docIndex = DOCS.findIndex((d) => d.id === doc.id);
    const groupObj = (META.groups || []).find((g) => g.id === doc.group);
    const groupName = groupObj ? groupLabel(groupObj) : doc.group;
    const title = docTitle(doc);
    document.title = `${title} — ${tr.pageTitle}`;

    // Breadcrumb & source meta bar
    const ghBlob = `${META.repoUrl}/blob/${META.branch}/${doc.sourcePath}`;
    const ghEdit = `${META.repoUrl}/edit/${META.branch}/${doc.sourcePath}`;
    els.breadcrumb.innerHTML = `<a href="#${escapeAttr(DOCS[0]?.id || 'overview')}">${escapeHtml(tr.docs)}</a><span aria-hidden="true">/</span><span>${escapeHtml(groupName)}</span><span aria-hidden="true">/</span><span class="crumb-current">${escapeHtml(title)}</span>`;

    const noticeHtml =
      state.lang === 'zh' && doc.id !== 'zh-readme' && tr.zhNotice
        ? `<div class="doc-lang-note">${escapeHtml(tr.zhNotice)}</div>`
        : '';

    els.metaBar.innerHTML = `${noticeHtml}<div class="doc-source-row">
      <span class="doc-source-path">${escapeHtml(tr.sourceLabel)}: <code>${escapeHtml(doc.sourcePath)}</code></span>
      <span class="doc-source-links">
        <a href="${escapeAttr(ghBlob)}" target="_blank" rel="noreferrer">${escapeHtml(tr.viewSource)} ↗</a>
        <a href="${escapeAttr(ghEdit)}" target="_blank" rel="noreferrer">${escapeHtml(tr.editSource)}</a>
      </span>
    </div>`;

    const rendered = renderMarkdown(doc.markdown, doc);
    els.article.innerHTML = rendered.html;
    renderToc(rendered.headings, doc.id);
    renderPager(docIndex);

    // Collapse mobile TOC drawer on navigation
    els.mobileToc.open = false;

    if (options.scroll) {
      if (slug) {
        requestAnimationFrame(() => {
          const target = findHeadingElement(slug);
          if (target) {
            target.scrollIntoView({ behavior: 'auto', block: 'start' });
          } else {
            window.scrollTo({ top: 0, behavior: 'auto' });
          }
        });
      } else {
        window.scrollTo({ top: 0, behavior: 'auto' });
      }
    }
  }

  /* ------------------------------------------------------------------ *
   * Drawer, Lightbox, Clipboard, Events
   * ------------------------------------------------------------------ */

  function syncScrollLock() {
    document.body.classList.toggle('drawer-open', state.drawerOpen);
    document.body.classList.toggle('lightbox-open', state.lightboxOpen);
    document.body.classList.toggle('is-scroll-locked', Boolean(state.drawerOpen || state.lightboxOpen));
  }

  function syncSidebarInert() {
    if (!els.sidebar) return;
    if (isMobileViewport() && !state.drawerOpen) {
      els.sidebar.inert = true;
      els.sidebar.setAttribute('aria-hidden', 'true');
    } else {
      els.sidebar.inert = false;
      els.sidebar.removeAttribute('aria-hidden');
    }
  }

  function clearBackdropPendingClose() {
    if (backdropCloseTimer) {
      clearTimeout(backdropCloseTimer);
      backdropCloseTimer = null;
    }
    if (els.backdrop && backdropEndHandler) {
      els.backdrop.removeEventListener('transitionend', backdropEndHandler);
      backdropEndHandler = null;
    }
  }

  function setDrawer(open, options = {}) {
    const next = Boolean(open);
    const restoreFocus = options.restoreFocus !== false;
    const focusSearch = Boolean(options.focusSearch);

    clearBackdropPendingClose();

    if (next) {
      if (!state.drawerOpen) {
        state.drawerTrigger = document.activeElement || els.menuBtn;
      }
      state.drawerOpen = true;
      syncSidebarInert();
      els.sidebar?.classList.add('is-open');
      if (els.backdrop) {
        els.backdrop.hidden = false;
        if (prefersReducedMotion()) {
          els.backdrop.classList.add('is-open');
        } else {
          void els.backdrop.offsetWidth;
          requestAnimationFrame(() => {
            if (state.drawerOpen) els.backdrop.classList.add('is-open');
          });
        }
      }
      syncScrollLock();
      if (els.menuBtn) {
        els.menuBtn.setAttribute('aria-expanded', 'true');
        els.menuBtn.setAttribute('aria-label', t().menuClose);
      }
      if (els.menuBtnLabel) els.menuBtnLabel.textContent = t().menuClose;

      requestAnimationFrame(() => {
        if (!state.drawerOpen) return;
        if (focusSearch && els.searchInput) {
          els.searchInput.focus();
          els.searchInput.select();
        } else {
          const target = els.searchInput || getFocusable(els.sidebar)[0];
          target?.focus();
        }
      });
    } else {
      const wasOpen = state.drawerOpen;
      const hadFocus = Boolean(els.sidebar && document.activeElement && els.sidebar.contains(document.activeElement));
      state.drawerOpen = false;
      els.sidebar?.classList.remove('is-open');
      syncSidebarInert();
      syncScrollLock();

      if (els.backdrop) {
        els.backdrop.classList.remove('is-open');
        const finishBackdropHide = () => {
          clearBackdropPendingClose();
          if (!state.drawerOpen && els.backdrop) {
            els.backdrop.hidden = true;
          }
        };
        if (prefersReducedMotion() || !wasOpen) {
          finishBackdropHide();
        } else {
          backdropEndHandler = (e) => {
            if (e.target === els.backdrop) finishBackdropHide();
          };
          els.backdrop.addEventListener('transitionend', backdropEndHandler);
          backdropCloseTimer = setTimeout(finishBackdropHide, 220);
        }
      }

      if (els.menuBtn) {
        els.menuBtn.setAttribute('aria-expanded', 'false');
        els.menuBtn.setAttribute('aria-label', t().menuOpen);
      }
      if (els.menuBtnLabel) els.menuBtnLabel.textContent = t().menuOpen;

      const trigger = state.drawerTrigger || els.menuBtn;
      state.drawerTrigger = null;
      if (wasOpen && restoreFocus && (hadFocus || trigger === els.menuBtn) && trigger && typeof trigger.focus === 'function') {
        trigger.focus();
      }
    }
  }

  function clearLightboxPendingClose() {
    if (lightboxCloseTimer) {
      clearTimeout(lightboxCloseTimer);
      lightboxCloseTimer = null;
    }
    if (els.lightbox && lightboxEndHandler) {
      els.lightbox.removeEventListener('transitionend', lightboxEndHandler);
      lightboxEndHandler = null;
    }
  }

  function openLightbox(src, alt) {
    if (!src || !els.lightbox) return;
    clearLightboxPendingClose();
    state.lightboxTrigger = document.activeElement;
    state.lightboxOpen = true;
    els.lightboxImg.src = src;
    els.lightboxImg.alt = alt || '';
    els.lightboxCaption.textContent = alt || '';
    els.lightbox.hidden = false;
    els.lightbox.setAttribute('aria-hidden', 'false');
    syncScrollLock();
    if (prefersReducedMotion()) {
      els.lightbox.classList.add('is-open');
    } else {
      void els.lightbox.offsetWidth;
      requestAnimationFrame(() => {
        if (state.lightboxOpen) els.lightbox.classList.add('is-open');
      });
    }
    els.lightboxClose?.focus();
  }

  function closeLightbox() {
    if (!els.lightbox || !state.lightboxOpen) return;
    clearLightboxPendingClose();
    state.lightboxOpen = false;
    els.lightbox.classList.remove('is-open');
    els.lightbox.setAttribute('aria-hidden', 'true');
    syncScrollLock();

    const finishHide = () => {
      clearLightboxPendingClose();
      if (!state.lightboxOpen) {
        els.lightbox.hidden = true;
        els.lightboxImg.removeAttribute('src');
        els.lightboxImg.alt = '';
      }
    };

    if (prefersReducedMotion()) {
      finishHide();
    } else {
      lightboxEndHandler = (e) => {
        if (e.target === els.lightbox) finishHide();
      };
      els.lightbox.addEventListener('transitionend', lightboxEndHandler);
      lightboxCloseTimer = setTimeout(finishHide, 220);
    }

    const trigger = state.lightboxTrigger;
    state.lightboxTrigger = null;
    if (trigger && typeof trigger.focus === 'function') {
      trigger.focus();
    }
  }

  async function copyText(text, btn) {
    const tr = t();
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.className = 'sr-only';
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand('copy');
      } catch {
        // ignore
      }
      document.body.removeChild(ta);
    }
    if (btn) {
      if (!btn.classList.contains('is-copied')) {
        btn.dataset.prevLabel = btn.textContent;
      }
      const prev = btn.dataset.prevLabel || tr.copy;
      btn.textContent = tr.copied;
      btn.classList.add('is-copied');
      clearTimeout(btn._copyTimer);
      btn._copyTimer = window.setTimeout(() => {
        btn.textContent = prev;
        btn.classList.remove('is-copied');
      }, 1500);
    }
  }

  function handleRouteChange() {
    const prevDoc = state.activeDocId;
    const { docId, slug } = parseRoute(window.location.hash);
    if (prevDoc === docId && DOC_BY_ID.has(docId)) {
      state.activeSlug = slug;
      if (slug) {
        const target = findHeadingElement(slug);
        if (target) target.scrollIntoView({ behavior: scrollBehavior(), block: 'start' });
      } else {
        window.scrollTo({ top: 0, behavior: scrollBehavior() });
      }
      return;
    }
    renderDoc(docId, slug, { scroll: true });
  }

  function bindEvents() {
    window.addEventListener('hashchange', handleRouteChange);

    els.themeBtn?.addEventListener('click', () => {
      const next = els.root.dataset.theme === 'dark' ? 'light' : 'dark';
      setTheme(next, true);
    });

    els.langBtn?.addEventListener('click', () => {
      state.lang = state.lang === 'en' ? 'zh' : 'en';
      try {
        localStorage.setItem(LANG_KEY, state.lang);
      } catch {
        // ignore
      }
      applyChromeText();
      renderSidebarNav();
      renderSearchPanel();
      if (state.activeDocId) {
        renderDoc(state.activeDocId, state.activeSlug, { scroll: false });
      }
    });

    els.menuBtn?.addEventListener('click', () => setDrawer(!state.drawerOpen));
    els.backdrop?.addEventListener('click', () => setDrawer(false));

    els.navSearchBtn?.addEventListener('click', () => {
      if (isMobileViewport()) {
        setDrawer(true, { focusSearch: true });
      } else {
        els.searchInput?.focus();
        els.searchInput?.select();
      }
    });

    els.searchInput?.addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      state.searchFocusIdx = -1;
      renderSearchPanel();
    });

    els.searchInput?.addEventListener('keydown', (e) => {
      const len = state.searchResults.length;
      if (e.key === 'ArrowDown' && len > 0) {
        e.preventDefault();
        const nextIdx = (state.searchFocusIdx + 1) % len;
        updateSearchActive(nextIdx);
      } else if (e.key === 'ArrowUp' && len > 0) {
        e.preventDefault();
        const nextIdx = (state.searchFocusIdx - 1 + len) % len;
        updateSearchActive(nextIdx);
      } else if (e.key === 'Enter' && len > 0) {
        e.preventDefault();
        const chosen = state.searchResults[state.searchFocusIdx >= 0 ? state.searchFocusIdx : 0];
        if (chosen) {
          const targetHash = chosen.slug ? `#${chosen.docId}/${chosen.slug}` : `#${chosen.docId}`;
          state.searchQuery = '';
          els.searchInput.value = '';
          renderSearchPanel();
          setDrawer(false, { restoreFocus: false });
          if (window.location.hash === targetHash) handleRouteChange();
          else window.location.hash = targetHash;
        }
      } else if (e.key === 'Escape') {
        if (state.searchQuery) {
          e.preventDefault();
          state.searchQuery = '';
          els.searchInput.value = '';
          renderSearchPanel();
        } else {
          els.searchInput.blur();
          if (state.drawerOpen) setDrawer(false);
        }
      }
    });

    els.searchClear?.addEventListener('click', () => {
      state.searchQuery = '';
      els.searchInput.value = '';
      renderSearchPanel();
      els.searchInput.focus();
    });

    // Global keyboard shortcuts: Cmd/Ctrl+K or / focuses search; Tab traps modals/drawers; Esc closes
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Tab') {
        if (state.lightboxOpen) {
          trapFocus(els.lightbox, e);
          return;
        }
        if (state.drawerOpen && isMobileViewport()) {
          trapFocus(els.sidebar, e);
          return;
        }
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (isMobileViewport()) {
          setDrawer(true, { focusSearch: true });
        } else {
          els.searchInput?.focus();
          els.searchInput?.select();
        }
        return;
      }
      if (e.key === '/' && !e.metaKey && !e.ctrlKey && !e.altKey) {
        const tag = (document.activeElement?.tagName || '').toLowerCase();
        if (tag !== 'input' && tag !== 'textarea' && !document.activeElement?.isContentEditable) {
          e.preventDefault();
          if (isMobileViewport()) {
            setDrawer(true, { focusSearch: true });
          } else {
            els.searchInput?.focus();
          }
        }
        return;
      }
      if (e.key === 'Escape') {
        if (state.lightboxOpen) closeLightbox();
        else if (state.drawerOpen) setDrawer(false);
      }
    });

    // Delegated clicks inside sidebar (close drawer on doc/search/external link click)
    els.sidebar?.addEventListener('click', (e) => {
      const link = e.target.closest('a.nav-doc-link, a.search-result, .docs-sidebar-links a');
      if (!link) return;
      if (link.classList.contains('search-result')) {
        state.searchQuery = '';
        els.searchInput.value = '';
        renderSearchPanel();
      }
      if (state.drawerOpen) {
        setDrawer(false, { restoreFocus: false });
      }
    });

    // Delegated clicks inside article (copy code, copy anchor, mermaid toggle, image lightbox)
    els.article?.addEventListener('click', (e) => {
      const copyBtn = e.target.closest('[data-copy-code]');
      if (copyBtn) {
        copyText(copyBtn.getAttribute('data-copy-code') || '', copyBtn);
        return;
      }

      const anchor = e.target.closest('[data-copy-anchor]');
      if (anchor) {
        const hash = anchor.getAttribute('data-copy-anchor') || '';
        const fullUrl = `${window.location.origin}${window.location.pathname}${hash}`;
        copyText(fullUrl, null);
        clearTimeout(anchor._copyTimer);
        anchor.textContent = '✓';
        anchor.classList.add('is-copied');
        anchor._copyTimer = window.setTimeout(() => {
          anchor.textContent = '#';
          anchor.classList.remove('is-copied');
        }, 1200);
        return;
      }

      const toggleMmd = e.target.closest('[data-toggle-mermaid]');
      if (toggleMmd) {
        const card = toggleMmd.closest('.mermaid-card');
        if (!card) return;
        const vis = card.querySelector('.mmd-visual');
        const src = card.querySelector('.mmd-source');
        const showingSource = src && !src.hidden;
        if (vis && src) {
          vis.hidden = !showingSource;
          src.hidden = showingSource;
          toggleMmd.textContent = showingSource ? t().showSource : t().showDiagram;
        }
        return;
      }

      const zoomBtn = e.target.closest('[data-lightbox-src]');
      if (zoomBtn) {
        openLightbox(
          zoomBtn.getAttribute('data-lightbox-src') || '',
          zoomBtn.getAttribute('data-lightbox-alt') || ''
        );
      }
    });

    els.mobileTocList?.addEventListener('click', (e) => {
      if (e.target.closest('a')) els.mobileToc.open = false;
    });

    els.backTop?.addEventListener('click', () => {
      window.scrollTo({ top: 0, behavior: scrollBehavior() });
    });

    els.lightboxClose?.addEventListener('click', closeLightbox);
    els.lightbox?.addEventListener('click', (e) => {
      if (e.target === els.lightbox || e.target.classList.contains('lightbox-backdrop')) closeLightbox();
    });

    // Keep desktop/mobile state and inert attributes tidy when resizing across breakpoint
    window.addEventListener('resize', () => {
      if (!isMobileViewport() && state.drawerOpen) {
        setDrawer(false, { restoreFocus: false });
      } else {
        syncSidebarInert();
      }
    });
  }

  function init() {
    cacheElements();
    setTheme(readInitialTheme(), false);
    applyChromeText();
    syncSidebarInert();
    bindEvents();
    const { docId, slug } = parseRoute(window.location.hash);
    renderDoc(docId, slug, { scroll: Boolean(slug) });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
