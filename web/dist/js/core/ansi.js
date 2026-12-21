// Safe, zero-dependency ANSI SGR escape parser for logs and terminal output.
// Strictly escapes all text and maps only whitelisted SGR codes to CSS classes.

const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const ANSI_CSI_RE = /\x1b\[([0-9;]*)([A-Za-z])/g;
const CTRL_RE = /[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f]/g;

const FG_MAP = {
  30: 'ansi-fg-black',
  31: 'ansi-fg-red',
  32: 'ansi-fg-green',
  33: 'ansi-fg-yellow',
  34: 'ansi-fg-blue',
  35: 'ansi-fg-magenta',
  36: 'ansi-fg-cyan',
  37: 'ansi-fg-white',
  90: 'ansi-fg-black',
  91: 'ansi-fg-red',
  92: 'ansi-fg-green',
  93: 'ansi-fg-yellow',
  94: 'ansi-fg-blue',
  95: 'ansi-fg-magenta',
  96: 'ansi-fg-cyan',
  97: 'ansi-fg-white',
};

const BG_MAP = {
  40: 'ansi-bg-black',
  41: 'ansi-bg-red',
  42: 'ansi-bg-green',
  43: 'ansi-bg-yellow',
  44: 'ansi-bg-blue',
  45: 'ansi-bg-magenta',
  46: 'ansi-bg-cyan',
  47: 'ansi-bg-white',
  100: 'ansi-bg-black',
  101: 'ansi-bg-red',
  102: 'ansi-bg-green',
  103: 'ansi-bg-yellow',
  104: 'ansi-bg-blue',
  105: 'ansi-bg-magenta',
  106: 'ansi-bg-cyan',
  107: 'ansi-bg-white',
};

function escHTML(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function applySGR(state, codeStr) {
  const codes = codeStr === '' ? [0] : codeStr.split(';').map((n) => Number.parseInt(n, 10));
  for (let i = 0; i < codes.length; i++) {
    const c = Number.isNaN(codes[i]) ? 0 : codes[i];
    if (c === 0) {
      state.fg = '';
      state.bg = '';
      state.bold = false;
      state.dim = false;
      state.italic = false;
      state.underline = false;
      state.inverse = false;
    } else if (c === 1) state.bold = true;
    else if (c === 2) state.dim = true;
    else if (c === 3) state.italic = true;
    else if (c === 4) state.underline = true;
    else if (c === 7) state.inverse = true;
    else if (c === 22) { state.bold = false; state.dim = false; }
    else if (c === 23) state.italic = false;
    else if (c === 24) state.underline = false;
    else if (c === 27) state.inverse = false;
    else if (c === 39) state.fg = '';
    else if (c === 49) state.bg = '';
    else if (c === 38 || c === 48) {
      // Skip 256-color / truecolor argument tuples without emitting inline styles.
      const mode = codes[i + 1];
      if (mode === 5) i += 2;
      else if (mode === 2) i += 4;
    } else if (FG_MAP[c]) state.fg = FG_MAP[c];
    else if (BG_MAP[c]) state.bg = BG_MAP[c];
  }
}

function stateClasses(state) {
  const cls = [];
  if (state.fg) cls.push(state.fg);
  if (state.bg) cls.push(state.bg);
  if (state.bold) cls.push('ansi-bold');
  if (state.dim) cls.push('ansi-dim');
  if (state.italic) cls.push('ansi-italic');
  if (state.underline) cls.push('ansi-underline');
  if (state.inverse) cls.push('ansi-inverse');
  return cls;
}

const EMPTY_CLASSES = Object.freeze([]);
const CTRL_TEST_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;

function isPlainText(str) {
  return str.indexOf('\x1b') === -1 && !CTRL_TEST_RE.test(str);
}

export function stripAnsi(input) {
  const raw = String(input ?? '');
  if (raw.length === 0) return '';
  if (isPlainText(raw)) return raw;
  return raw
    .replace(ANSI_OSC_RE, '')
    .replace(ANSI_CSI_RE, '')
    .replace(CTRL_RE, '');
}

/**
 * Parses ANSI SGR text into plain `{ text, classes }` tokens (zero HTML injection risk).
 */
export function parseAnsi(input) {
  const raw = String(input ?? '');
  if (raw.length === 0) return [];
  if (isPlainText(raw)) return [{ text: raw, classes: EMPTY_CLASSES }];
  const cleaned = raw.replace(ANSI_OSC_RE, '').replace(CTRL_RE, '');
  const state = { fg: '', bg: '', bold: false, dim: false, italic: false, underline: false, inverse: false };
  const tokens = [];
  let lastIdx = 0;

  ANSI_CSI_RE.lastIndex = 0;
  let match;
  while ((match = ANSI_CSI_RE.exec(cleaned)) !== null) {
    if (match.index > lastIdx) {
      tokens.push({ text: cleaned.slice(lastIdx, match.index), classes: stateClasses(state) });
    }
    if (match[2] === 'm') {
      applySGR(state, match[1]);
    }
    lastIdx = ANSI_CSI_RE.lastIndex;
  }

  if (lastIdx < cleaned.length) {
    tokens.push({ text: cleaned.slice(lastIdx), classes: stateClasses(state) });
  }
  return tokens;
}

export function renderAnsiHTML(input) {
  const raw = String(input ?? '');
  if (raw.length === 0) return '';
  if (isPlainText(raw)) return escHTML(raw);
  return parseAnsi(raw)
    .map((tok) => {
      const safe = escHTML(tok.text);
      return tok.classes.length > 0 ? `<span class="${tok.classes.join(' ')}">${safe}</span>` : safe;
    })
    .join('');
}

export function renderAnsiFragment(input, doc = document) {
  const frag = doc.createDocumentFragment();
  for (const tok of parseAnsi(input)) {
    if (tok.classes.length > 0) {
      const span = doc.createElement('span');
      span.className = tok.classes.join(' ');
      span.textContent = tok.text;
      frag.appendChild(span);
    } else {
      frag.appendChild(doc.createTextNode(tok.text));
    }
  }
  return frag;
}
