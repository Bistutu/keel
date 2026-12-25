// Zero-dependency lightweight DOM & Browser environment for Node 22 `node:test`.
// Supports HTML fragment parsing, CSS selectors (including :not(...)), bubbling/capture events,
// dataset Proxy, classList, <template>, FormData(form), localStorage, matchMedia, ResizeObserver,
// XMLHttpRequest, EventSource, WebSocket, fetch, history/location.hash, and clean resetDOM().

const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
  'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

const ENTITY_MAP = {
  lt: '<',
  gt: '>',
  amp: '&',
  quot: '"',
  apos: "'",
  nbsp: '\u00a0',
};

function decodeEntities(str) {
  return String(str).replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (m, code) => {
    if (code.startsWith('#x') || code.startsWith('#X')) {
      const cp = Number.parseInt(code.slice(2), 16);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : m;
    }
    if (code.startsWith('#')) {
      const cp = Number.parseInt(code.slice(1), 10);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : m;
    }
    return ENTITY_MAP[code] ?? m;
  });
}

function escapeAttr(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function escapeText(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function camelToDataAttr(prop) {
  return 'data-' + String(prop).replace(/[A-Z]/g, (ch) => '-' + ch.toLowerCase());
}

function dataAttrToCamel(attr) {
  return attr.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
}

export class MiniEvent {
  constructor(type, init = {}) {
    this.type = String(type);
    this.bubbles = Boolean(init.bubbles);
    this.cancelable = Boolean(init.cancelable);
    this.composed = Boolean(init.composed);
    this.defaultPrevented = false;
    this.target = null;
    this.currentTarget = null;
    this._stopped = false;
    this._immediateStopped = false;
    this.returnValue = true;
    for (const [k, v] of Object.entries(init)) {
      if (!(k in this)) this[k] = v;
    }
  }
  preventDefault() {
    this.defaultPrevented = true;
  }
  stopPropagation() {
    this._stopped = true;
  }
  stopImmediatePropagation() {
    this._stopped = true;
    this._immediateStopped = true;
  }
}

export class MiniCustomEvent extends MiniEvent {
  constructor(type, init = {}) {
    super(type, init);
    this.detail = init.detail !== undefined ? init.detail : null;
  }
}

class MiniEventTarget {
  constructor() {
    this._listeners = new Map();
  }
  addEventListener(type, fn, opts = false) {
    if (typeof fn !== 'function') return;
    const capture = typeof opts === 'boolean' ? opts : Boolean(opts?.capture);
    const once = typeof opts === 'object' && Boolean(opts?.once);
    const signal = typeof opts === 'object' ? opts?.signal : null;
    if (signal?.aborted) return;
    let list = this._listeners.get(type);
    if (!list) {
      list = [];
      this._listeners.set(type, list);
    }
    if (list.some((it) => it.fn === fn && it.capture === capture)) return;
    const rec = { fn, capture, once };
    list.push(rec);
    if (signal && typeof signal.addEventListener === 'function') {
      signal.addEventListener('abort', () => this.removeEventListener(type, fn, capture), { once: true });
    }
  }
  removeEventListener(type, fn, opts = false) {
    const capture = typeof opts === 'boolean' ? opts : Boolean(opts?.capture);
    const list = this._listeners.get(type);
    if (!list) return;
    const idx = list.findIndex((it) => it.fn === fn && it.capture === capture);
    if (idx >= 0) list.splice(idx, 1);
  }
  _invokeListeners(ev, capturePhase) {
    const list = this._listeners.get(ev.type);
    if (!list || list.length === 0) return;
    for (const rec of [...list]) {
      if (rec.capture !== capturePhase) continue;
      if (rec.once) this.removeEventListener(ev.type, rec.fn, rec.capture);
      ev.currentTarget = this;
      rec.fn.call(this, ev);
      if (ev._immediateStopped) break;
    }
  }
  dispatchEvent(ev) {
    if (!ev || !ev.type) return true;
    ev.target = this;
    const path = [];
    let cur = this.parentNode || null;
    while (cur) {
      path.push(cur);
      cur = cur.parentNode || null;
    }
    if (this._ownerDoc && path[path.length - 1] !== this._ownerDoc && this !== this._ownerDoc) {
      // Only include document/window when connected.
      if (this.isConnected) path.push(this._ownerDoc);
    }
    if (this._ownerDoc?._window && (this === this._ownerDoc || path[path.length - 1] === this._ownerDoc)) {
      path.push(this._ownerDoc._window);
    }

    // Capture phase (outermost -> parent)
    for (let i = path.length - 1; i >= 0; i--) {
      if (ev._stopped) break;
      path[i]._invokeListeners(ev, true);
    }
    // Target phase
    if (!ev._stopped) {
      this._invokeListeners(ev, true);
    }
    if (!ev._stopped) {
      this._invokeListeners(ev, false);
    }
    // Bubble phase (parent -> outermost)
    if (ev.bubbles && !ev._stopped) {
      for (let i = 0; i < path.length; i++) {
        if (ev._stopped) break;
        path[i]._invokeListeners(ev, false);
      }
    }
    ev.currentTarget = null;
    return !ev.defaultPrevented;
  }
}

class MiniNode extends MiniEventTarget {
  constructor(nodeType, ownerDoc) {
    super();
    this.nodeType = nodeType;
    this._ownerDoc = ownerDoc || null;
    this.parentNode = null;
    this.childNodes = [];
  }
  get ownerDocument() {
    return this._ownerDoc;
  }
  get parentElement() {
    return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null;
  }
  get isConnected() {
    let cur = this;
    while (cur) {
      if (cur === this._ownerDoc) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  get firstChild() {
    return this.childNodes[0] || null;
  }
  get lastChild() {
    return this.childNodes[this.childNodes.length - 1] || null;
  }
  get children() {
    return this.childNodes.filter((n) => n.nodeType === 1);
  }
  get firstElementChild() {
    return this.children[0] || null;
  }
  get lastElementChild() {
    const ch = this.children;
    return ch[ch.length - 1] || null;
  }
  get nextSibling() {
    if (!this.parentNode) return null;
    const i = this.parentNode.childNodes.indexOf(this);
    return i >= 0 ? this.parentNode.childNodes[i + 1] || null : null;
  }
  get previousSibling() {
    if (!this.parentNode) return null;
    const i = this.parentNode.childNodes.indexOf(this);
    return i > 0 ? this.parentNode.childNodes[i - 1] || null : null;
  }
  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  appendChild(child) {
    if (!child) return child;
    if (child.nodeType === 11) {
      for (const n of [...child.childNodes]) this.appendChild(n);
      return child;
    }
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  insertBefore(child, ref) {
    if (!ref) return this.appendChild(child);
    const idx = this.childNodes.indexOf(ref);
    if (idx < 0) return this.appendChild(child);
    if (child.nodeType === 11) {
      for (const n of [...child.childNodes]) this.insertBefore(n, ref);
      return child;
    }
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.splice(idx, 0, child);
    return child;
  }
  removeChild(child) {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }
  remove() {
    if (this.parentNode) this.parentNode.removeChild(this);
  }
  append(...nodes) {
    for (const n of nodes) {
      if (n === null || n === undefined) continue;
      this.appendChild(typeof n === 'string' ? this._ownerDoc.createTextNode(n) : n);
    }
  }
  prepend(...nodes) {
    const first = this.firstChild;
    for (const n of nodes) {
      if (n === null || n === undefined) continue;
      this.insertBefore(typeof n === 'string' ? this._ownerDoc.createTextNode(n) : n, first);
    }
  }
  replaceChildren(...nodes) {
    for (const ch of [...this.childNodes]) this.removeChild(ch);
    this.append(...nodes);
  }
  replaceWith(...nodes) {
    const parent = this.parentNode;
    if (!parent) return;
    for (const n of nodes) {
      if (n === null || n === undefined) continue;
      parent.insertBefore(typeof n === 'string' ? this._ownerDoc.createTextNode(n) : n, this);
    }
    parent.removeChild(this);
  }
}

class MiniText extends MiniNode {
  constructor(text, ownerDoc) {
    super(3, ownerDoc);
    this._data = String(text ?? '');
  }
  get textContent() {
    return this._data;
  }
  set textContent(v) {
    this._data = String(v ?? '');
  }
}

class MiniFragment extends MiniNode {
  constructor(ownerDoc) {
    super(11, ownerDoc);
  }
  querySelector(sel) {
    return querySelectorAllIn(this, sel)[0] || null;
  }
  querySelectorAll(sel) {
    return querySelectorAllIn(this, sel);
  }
}

class MiniClassList {
  constructor(el) {
    this._el = el;
  }
  _list() {
    const raw = this._el._attrs.get('class') || '';
    return raw.trim() ? raw.trim().split(/\s+/) : [];
  }
  _save(arr) {
    const unique = [...new Set(arr.filter(Boolean))];
    if (unique.length) this._el._attrs.set('class', unique.join(' '));
    else this._el._attrs.delete('class');
  }
  add(...tokens) {
    const cur = this._list();
    for (const t of tokens) {
      if (t) cur.push(String(t));
    }
    this._save(cur);
  }
  remove(...tokens) {
    const rm = new Set(tokens.map(String));
    this._save(this._list().filter((c) => !rm.has(c)));
  }
  contains(token) {
    return this._list().includes(String(token));
  }
  toggle(token, force) {
    const has = this.contains(token);
    if (force === true || (force === undefined && !has)) {
      this.add(token);
      return true;
    }
    this.remove(token);
    return false;
  }
  [Symbol.iterator]() {
    return this._list()[Symbol.iterator]();
  }
}

export class MiniElement extends MiniNode {
  constructor(tagName, ownerDoc, ns = '') {
    super(1, ownerDoc);
    this.tagName = ns ? String(tagName) : String(tagName).toUpperCase();
    this._lowerTag = String(tagName).toLowerCase();
    this.namespaceURI = ns || 'http://www.w3.org/1999/xhtml';
    this._attrs = new Map();
    this._value = undefined;
    this._checked = false;
    this._rect = null;
    this.style = {};
    this.classList = new MiniClassList(this);
    this.dataset = new Proxy(
      {},
      {
        get: (_, prop) => {
          if (typeof prop !== 'string') return undefined;
          const attr = camelToDataAttr(prop);
          return this._attrs.has(attr) ? this._attrs.get(attr) : undefined;
        },
        set: (_, prop, val) => {
          if (typeof prop !== 'string') return false;
          this._attrs.set(camelToDataAttr(prop), String(val));
          return true;
        },
        deleteProperty: (_, prop) => {
          if (typeof prop !== 'string') return false;
          this._attrs.delete(camelToDataAttr(prop));
          return true;
        },
        ownKeys: () => [...this._attrs.keys()].filter((k) => k.startsWith('data-')).map(dataAttrToCamel),
        getOwnPropertyDescriptor: (_, prop) => {
          const attr = camelToDataAttr(prop);
          if (!this._attrs.has(attr)) return undefined;
          return { configurable: true, enumerable: true, value: this._attrs.get(attr) };
        },
      }
    );
    if (this._lowerTag === 'template') {
      this.content = new MiniFragment(ownerDoc);
    }
  }

  get id() {
    return this._attrs.get('id') || '';
  }
  set id(v) {
    if (v) this._attrs.set('id', String(v));
    else this._attrs.delete('id');
  }
  get className() {
    return this._attrs.get('class') || '';
  }
  set className(v) {
    if (v) this._attrs.set('class', String(v));
    else this._attrs.delete('class');
  }
  get title() {
    return this._attrs.get('title') || '';
  }
  set title(v) {
    if (v !== undefined && v !== null) this._attrs.set('title', String(v));
    else this._attrs.delete('title');
  }
  get type() {
    if (this._attrs.has('type')) return this._attrs.get('type');
    if (this._lowerTag === 'button') return 'submit';
    if (this._lowerTag === 'input') return 'text';
    return '';
  }
  set type(v) {
    this._attrs.set('type', String(v));
  }
  get name() {
    return this._attrs.get('name') || '';
  }
  set name(v) {
    this._attrs.set('name', String(v));
  }
  get href() {
    return this._attrs.get('href') || '';
  }
  set href(v) {
    this._attrs.set('href', String(v));
  }
  get download() {
    return this._attrs.get('download') || '';
  }
  set download(v) {
    this._attrs.set('download', String(v));
  }
  get hidden() {
    return this._attrs.has('hidden');
  }
  set hidden(v) {
    if (v) this._attrs.set('hidden', '');
    else this._attrs.delete('hidden');
  }
  get disabled() {
    return this._attrs.has('disabled');
  }
  set disabled(v) {
    if (v) this._attrs.set('disabled', '');
    else this._attrs.delete('disabled');
  }
  get checked() {
    return this._checked || this._attrs.has('checked');
  }
  set checked(v) {
    this._checked = Boolean(v);
    if (this._checked) this._attrs.set('checked', '');
    else this._attrs.delete('checked');
  }
  get value() {
    if (this._value !== undefined) return this._value;
    if (this._lowerTag === 'select') {
      const opts = this.querySelectorAll('option');
      const sel = opts.find((o) => o.hasAttribute('selected')) || opts[0];
      return sel ? (sel.hasAttribute('value') ? sel.getAttribute('value') : sel.textContent) : '';
    }
    if (this._lowerTag === 'textarea') return this.textContent;
    return this._attrs.get('value') ?? '';
  }
  set value(v) {
    this._value = String(v ?? '');
    if (this._lowerTag === 'progress' || this._lowerTag === 'input') {
      this._attrs.set('value', this._value);
    }
  }
  get lang() {
    return this._attrs.get('lang') || '';
  }
  set lang(v) {
    this._attrs.set('lang', String(v));
  }
  get tabIndex() {
    const raw = this._attrs.get('tabindex');
    return raw !== undefined ? Number(raw) : -1;
  }
  set tabIndex(v) {
    this._attrs.set('tabindex', String(v));
  }
  get offsetWidth() {
    return this._rect ? this._rect.width : 600;
  }
  get offsetHeight() {
    return this._rect ? this._rect.height : 128;
  }
  get clientWidth() {
    return this.offsetWidth;
  }
  get clientHeight() {
    return this.offsetHeight;
  }
  get offsetParent() {
    return this.isConnected && !this.hidden ? this.parentElement || this._ownerDoc?.body || {} : null;
  }

  getAttribute(name) {
    const k = String(name).toLowerCase();
    return this._attrs.has(k) ? this._attrs.get(k) : null;
  }
  setAttribute(name, val) {
    const k = String(name).toLowerCase();
    this._attrs.set(k, String(val ?? ''));
    if (k === 'value' && this._value === undefined) this._value = String(val ?? '');
  }
  removeAttribute(name) {
    this._attrs.delete(String(name).toLowerCase());
  }
  hasAttribute(name) {
    return this._attrs.has(String(name).toLowerCase());
  }

  get textContent() {
    if (this._lowerTag === 'template') return '';
    return this.childNodes.map((n) => n.textContent).join('');
  }
  set textContent(v) {
    const target = this._lowerTag === 'template' ? this.content : this;
    for (const ch of [...target.childNodes]) target.removeChild(ch);
    if (v !== '' && v !== null && v !== undefined) {
      target.appendChild(new MiniText(String(v), this._ownerDoc));
    }
  }

  get innerHTML() {
    const target = this._lowerTag === 'template' ? this.content : this;
    return target.childNodes.map(serializeNode).join('');
  }
  set innerHTML(html) {
    const target = this._lowerTag === 'template' ? this.content : this;
    for (const ch of [...target.childNodes]) target.removeChild(ch);
    const parsed = parseHTMLFragment(String(html ?? ''), this._ownerDoc);
    for (const n of parsed) target.appendChild(n);
  }
  get outerHTML() {
    return serializeNode(this);
  }

  getBoundingClientRect() {
    if (this._rect) return { ...this._rect };
    return { left: 0, top: 0, width: 600, height: 128, right: 600, bottom: 128 };
  }
  getClientRects() {
    if (!this.isConnected || this.hidden) return [];
    return [this.getBoundingClientRect()];
  }
  focus() {
    if (this._ownerDoc) this._ownerDoc.activeElement = this;
    this.dispatchEvent(new MiniEvent('focus', { bubbles: false }));
  }
  blur() {
    if (this._ownerDoc && this._ownerDoc.activeElement === this) {
      this._ownerDoc.activeElement = this._ownerDoc.body;
    }
    this.dispatchEvent(new MiniEvent('blur', { bubbles: false }));
  }
  select() { /* no-op for clipboard fallback */ }
  scrollIntoView() { /* no-op */ }
  click() {
    if (this.disabled) return;
    if (this._lowerTag === 'a' && this._ownerDoc?._env) {
      this._ownerDoc._env.clickedLinks.push({ href: this.href, download: this.download });
    }
    const ok = this.dispatchEvent(new MiniEvent('click', { bubbles: true, cancelable: true }));
    if (ok && this._lowerTag === 'button' && this.type === 'submit') {
      const form = this.closest('form');
      if (form) form.dispatchEvent(new MiniEvent('submit', { bubbles: true, cancelable: true }));
    }
  }
  matches(selector) {
    return matchesSelector(this, selector);
  }
  closest(selector) {
    let cur = this;
    while (cur && cur.nodeType === 1) {
      if (matchesSelector(cur, selector)) return cur;
      cur = cur.parentElement;
    }
    return null;
  }
  querySelector(selector) {
    return querySelectorAllIn(this, selector)[0] || null;
  }
  querySelectorAll(selector) {
    return querySelectorAllIn(this, selector);
  }
}

function serializeNode(node) {
  if (node.nodeType === 3) return escapeText(node.textContent);
  if (node.nodeType !== 1) return '';
  const tag = node._lowerTag;
  let out = `<${tag}`;
  for (const [k, v] of node._attrs.entries()) {
    out += v === '' && (k === 'hidden' || k === 'disabled' || k === 'readonly' || k === 'required')
      ? ` ${k}`
      : ` ${k}="${escapeAttr(v)}"`;
  }
  if (VOID_TAGS.has(tag)) return `${out} />`;
  return `${out}>${node.innerHTML}</${tag}>`;
}

// === Lightweight HTML Fragment Parser ===
function parseHTMLFragment(html, ownerDoc) {
  const root = new MiniFragment(ownerDoc);
  const stack = [root];
  let i = 0;
  const len = html.length;

  while (i < len) {
    const lt = html.indexOf('<', i);
    if (lt < 0) {
      const txt = decodeEntities(html.slice(i));
      if (txt) stack[stack.length - 1].appendChild(new MiniText(txt, ownerDoc));
      break;
    }
    if (lt > i) {
      const txt = decodeEntities(html.slice(i, lt));
      if (txt) stack[stack.length - 1].appendChild(new MiniText(txt, ownerDoc));
    }
    // Comment <!-- ... -->
    if (html.startsWith('<!--', lt)) {
      const end = html.indexOf('-->', lt + 4);
      i = end < 0 ? len : end + 3;
      continue;
    }
    // Doctype / PI
    if (html.startsWith('<!', lt) || html.startsWith('<?', lt)) {
      const end = html.indexOf('>', lt + 2);
      i = end < 0 ? len : end + 1;
      continue;
    }
    // Closing tag </tag>
    if (html[lt + 1] === '/') {
      const gt = html.indexOf('>', lt + 2);
      if (gt < 0) break;
      const closeTag = html.slice(lt + 2, gt).trim().toLowerCase();
      for (let s = stack.length - 1; s >= 1; s--) {
        if (stack[s]._lowerTag === closeTag) {
          stack.length = s;
          break;
        }
      }
      i = gt + 1;
      continue;
    }

    // Opening tag <tag attr="val" ...>
    let pos = lt + 1;
    while (pos < len && /[a-zA-Z0-9:-]/.test(html[pos])) pos++;
    const tagName = html.slice(lt + 1, pos);
    if (!tagName) {
      stack[stack.length - 1].appendChild(new MiniText('<', ownerDoc));
      i = lt + 1;
      continue;
    }

    const parent = stack[stack.length - 1];
    const inSVG = tagName.toLowerCase() === 'svg' || (parent.nodeType === 1 && parent.namespaceURI === 'http://www.w3.org/2000/svg');
    const el = new MiniElement(tagName, ownerDoc, inSVG ? 'http://www.w3.org/2000/svg' : '');
    let selfClosing = false;

    while (pos < len) {
      while (pos < len && /\s/.test(html[pos])) pos++;
      if (pos >= len) break;
      if (html[pos] === '>') {
        pos++;
        break;
      }
      if (html[pos] === '/' && html[pos + 1] === '>') {
        selfClosing = true;
        pos += 2;
        break;
      }
      const nameStart = pos;
      while (pos < len && !/[\s=/>]/.test(html[pos])) pos++;
      const attrName = html.slice(nameStart, pos).toLowerCase();
      if (!attrName) {
        pos++;
        continue;
      }
      while (pos < len && /\s/.test(html[pos])) pos++;
      let attrVal = '';
      if (html[pos] === '=') {
        pos++;
        while (pos < len && /\s/.test(html[pos])) pos++;
        if (html[pos] === '"' || html[pos] === "'") {
          const q = html[pos++];
          const vStart = pos;
          while (pos < len && html[pos] !== q) pos++;
          attrVal = decodeEntities(html.slice(vStart, pos));
          if (html[pos] === q) pos++;
        } else {
          const vStart = pos;
          while (pos < len && !/[\s>]/.test(html[pos])) pos++;
          attrVal = decodeEntities(html.slice(vStart, pos));
        }
      }
      el.setAttribute(attrName, attrVal);
    }

    parent.appendChild(el);
    if (!selfClosing && !VOID_TAGS.has(el._lowerTag)) {
      stack.push(el._lowerTag === 'template' ? el.content : el);
    }
    i = pos;
  }

  return [...root.childNodes];
}

// === CSS Selector Engine ===
function splitTopLevel(str, delim) {
  const parts = [];
  let depthParen = 0;
  let depthBracket = 0;
  let quote = '';
  let start = 0;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (quote) {
      if (ch === '\\') { i++; continue; }
      if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '(') depthParen++;
    else if (ch === ')') depthParen--;
    else if (ch === '[') depthBracket++;
    else if (ch === ']') depthBracket--;
    else if (ch === delim && depthParen === 0 && depthBracket === 0) {
      parts.push(str.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(str.slice(start));
  return parts;
}

function parseComplexSelector(sel) {
  // Tokenize into alternating [compound, combinator (' ' or '>'), compound, ...]
  const tokens = [];
  let i = 0;
  const s = sel.trim();
  const len = s.length;
  while (i < len) {
    let start = i;
    let p = 0;
    let b = 0;
    let q = '';
    while (i < len) {
      const ch = s[i];
      if (q) {
        if (ch === '\\') { i += 2; continue; }
        if (ch === q) q = '';
        i++;
        continue;
      }
      if (ch === '"' || ch === "'") q = ch;
      else if (ch === '(') p++;
      else if (ch === ')') p--;
      else if (ch === '[') b++;
      else if (ch === ']') b--;
      else if (p === 0 && b === 0 && (ch === ' ' || ch === '\t' || ch === '>')) break;
      i++;
    }
    const compound = s.slice(start, i).trim();
    if (compound) tokens.push({ kind: 'compound', value: compound });
    let comb = '';
    while (i < len && (s[i] === ' ' || s[i] === '\t' || s[i] === '>')) {
      if (s[i] === '>') comb = '>';
      else if (!comb) comb = ' ';
      i++;
    }
    if (comb && i < len) tokens.push({ kind: 'comb', value: comb });
  }
  return tokens;
}

function matchesCompound(el, compound) {
  if (!el || el.nodeType !== 1) return false;
  let i = 0;
  const s = compound;
  const len = s.length;
  while (i < len) {
    const ch = s[i];
    if (ch === '*') {
      i++;
    } else if (ch === '#') {
      const start = ++i;
      while (i < len && !/[.#[: ]/.test(s[i])) i++;
      if (el.id !== s.slice(start, i)) return false;
    } else if (ch === '.') {
      const start = ++i;
      while (i < len && !/[.#[: ]/.test(s[i])) i++;
      if (!el.classList.contains(s.slice(start, i))) return false;
    } else if (ch === '[') {
      i++;
      const aStart = i;
      while (i < len && !/[=^$*~|\]]/.test(s[i])) i++;
      const attr = s.slice(aStart, i).trim().toLowerCase();
      let op = '';
      let val = null;
      if (s[i] !== ']') {
        if (s[i] === '=') {
          op = '=';
          i++;
        } else {
          op = s.slice(i, i + 2);
          i += 2;
        }
        while (i < len && /\s/.test(s[i])) i++;
        if (s[i] === '"' || s[i] === "'") {
          const q = s[i++];
          const vStart = i;
          while (i < len && s[i] !== q) i++;
          val = s.slice(vStart, i);
          if (s[i] === q) i++;
        } else {
          const vStart = i;
          while (i < len && s[i] !== ']') i++;
          val = s.slice(vStart, i).trim();
        }
      }
      while (i < len && s[i] !== ']') i++;
      if (s[i] === ']') i++;

      if (!el.hasAttribute(attr)) return false;
      if (op) {
        const actual = el.getAttribute(attr) ?? '';
        if (op === '=' && actual !== val) return false;
        if (op === '^=' && !actual.startsWith(val)) return false;
        if (op === '$=' && !actual.endsWith(val)) return false;
        if (op === '*=' && !actual.includes(val)) return false;
      }
    } else if (ch === ':') {
      i++;
      const pStart = i;
      while (i < len && /[a-zA-Z-]/.test(s[i])) i++;
      const pseudo = s.slice(pStart, i).toLowerCase();
      let arg = '';
      if (s[i] === '(') {
        let depth = 1;
        const argStart = ++i;
        while (i < len && depth > 0) {
          if (s[i] === '(') depth++;
          else if (s[i] === ')') depth--;
          if (depth > 0) i++;
        }
        arg = s.slice(argStart, i);
        if (s[i] === ')') i++;
      }
      if (pseudo === 'not') {
        if (matchesSelector(el, arg)) return false;
      } else if (pseudo === 'checked') {
        if (!el.checked) return false;
      } else if (pseudo === 'disabled') {
        if (!el.disabled) return false;
      } else if (pseudo === 'first-child') {
        if (el.parentElement && el.parentElement.firstElementChild !== el) return false;
      }
    } else {
      const tStart = i;
      while (i < len && !/[.#[: ]/.test(s[i])) i++;
      const tag = s.slice(tStart, i).toLowerCase();
      if (el._lowerTag !== tag) return false;
    }
  }
  return true;
}

function matchesSingleSelector(el, sel) {
  const tokens = parseComplexSelector(sel);
  if (tokens.length === 0) return false;
  let idx = tokens.length - 1;
  if (tokens[idx].kind !== 'compound' || !matchesCompound(el, tokens[idx].value)) return false;
  idx--;
  let cur = el;
  while (idx >= 0) {
    const comb = tokens[idx--].value;
    const targetCompound = tokens[idx--]?.value;
    if (!targetCompound) return false;
    if (comb === '>') {
      cur = cur.parentElement;
      if (!cur || !matchesCompound(cur, targetCompound)) return false;
    } else {
      let anc = cur.parentElement;
      let found = null;
      while (anc) {
        if (matchesCompound(anc, targetCompound)) {
          found = anc;
          break;
        }
        anc = anc.parentElement;
      }
      if (!found) return false;
      cur = found;
    }
  }
  return true;
}

function matchesSelector(el, selectorList) {
  const parts = splitTopLevel(String(selectorList || ''), ',');
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed && matchesSingleSelector(el, trimmed)) return true;
  }
  return false;
}

function querySelectorAllIn(root, selector) {
  const out = [];
  const walk = (node) => {
    for (const ch of node.childNodes) {
      if (ch.nodeType === 1) {
        if (matchesSelector(ch, selector)) out.push(ch);
        walk(ch);
      }
    }
  };
  walk(root);
  return out;
}

// === Document, Window & Browser Mocks ===
class MiniDocument extends MiniNode {
  constructor(env) {
    super(9, null);
    this._ownerDoc = this;
    this._env = env;
    this._window = null;
    this.title = 'Keel';
    this.hidden = false;
    this.documentElement = new MiniElement('html', this);
    this.head = new MiniElement('head', this);
    this.body = new MiniElement('body', this);
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
    this.appendChild(this.documentElement);
    this.activeElement = this.body;
  }
  createElement(tag) {
    return new MiniElement(tag, this);
  }
  createElementNS(ns, tag) {
    return new MiniElement(tag, this, ns);
  }
  createTextNode(text) {
    return new MiniText(text, this);
  }
  createDocumentFragment() {
    return new MiniFragment(this);
  }
  getElementById(id) {
    if (!id) return null;
    let found = null;
    const walk = (node) => {
      for (const ch of node.childNodes) {
        if (found) return;
        if (ch.nodeType === 1) {
          if (ch.id === id) {
            found = ch;
            return;
          }
          walk(ch);
        }
      }
    };
    walk(this.documentElement);
    return found;
  }
  querySelector(sel) {
    return querySelectorAllIn(this.documentElement, sel)[0] || null;
  }
  querySelectorAll(sel) {
    return querySelectorAllIn(this.documentElement, sel);
  }
  execCommand(cmd) {
    if (cmd === 'copy') return true;
    return false;
  }
}

class MiniStorage {
  constructor() {
    this._map = new Map();
  }
  get length() {
    return this._map.size;
  }
  getItem(k) {
    return this._map.has(String(k)) ? this._map.get(String(k)) : null;
  }
  setItem(k, v) {
    this._map.set(String(k), String(v));
  }
  removeItem(k) {
    this._map.delete(String(k));
  }
  clear() {
    this._map.clear();
  }
  key(i) {
    return [...this._map.keys()][i] ?? null;
  }
}

export class MockXMLHttpRequest extends MiniEventTarget {
  constructor(env) {
    super();
    this._env = env;
    this.method = 'GET';
    this.url = '';
    this.async = true;
    this.withCredentials = false;
    this.headers = {};
    this.status = 0;
    this.responseText = '';
    this.body = null;
    this.aborted = false;
    this.upload = new MiniEventTarget();
  }
  open(method, url, async = true) {
    this.method = String(method).toUpperCase();
    this.url = String(url);
    this.async = Boolean(async);
  }
  setRequestHeader(k, v) {
    this.headers[String(k)] = String(v);
  }
  send(body = null) {
    this.body = body;
    this._env.xhrInstances.push(this);
    if (typeof this._env._xhrHandler === 'function') {
      this._env._xhrHandler(this);
    }
  }
  emitProgress(loaded, total) {
    this.upload.dispatchEvent(new MiniEvent('progress', { lengthComputable: true, loaded, total }));
  }
  respond(status, body = '') {
    if (this.aborted) return;
    this.status = Number(status);
    this.responseText = typeof body === 'string' ? body : JSON.stringify(body);
    this.dispatchEvent(new MiniEvent('load'));
  }
  failNetwork() {
    if (this.aborted) return;
    this.status = 0;
    this.dispatchEvent(new MiniEvent('error'));
  }
  abort() {
    if (this.aborted) return;
    this.aborted = true;
    this.dispatchEvent(new MiniEvent('abort'));
  }
}

export class MockEventSource extends MiniEventTarget {
  constructor(url, env) {
    super();
    this.url = String(url);
    this.readyState = 0;
    this.closed = false;
    this.onopen = null;
    this.onerror = null;
    this.onmessage = null;
    env.eventSources.push(this);
  }
  emitOpen() {
    if (this.closed) return;
    this.readyState = 1;
    const ev = new MiniEvent('open');
    if (typeof this.onopen === 'function') this.onopen(ev);
    this.dispatchEvent(ev);
  }
  emitEvent(type, data) {
    if (this.closed) return;
    const payload = typeof data === 'string' ? data : JSON.stringify(data);
    const ev = new MiniEvent(type, { data: payload });
    if (type === 'message' && typeof this.onmessage === 'function') this.onmessage(ev);
    this.dispatchEvent(ev);
  }
  emitError() {
    if (this.closed) return;
    const ev = new MiniEvent('error');
    if (typeof this.onerror === 'function') this.onerror(ev);
    this.dispatchEvent(ev);
  }
  close() {
    this.closed = true;
    this.readyState = 2;
  }
}

export class MockWebSocket extends MiniEventTarget {
  constructor(url, env) {
    super();
    this.url = String(url);
    this.readyState = 0;
    this.sent = [];
    this.closed = false;
    this.onopen = null;
    this.onmessage = null;
    this.onerror = null;
    this.onclose = null;
    env.webSockets.push(this);
  }
  send(data) {
    this.sent.push(data);
  }
  close(code = 1000, reason = '') {
    this.closed = true;
    this.readyState = 3;
    const ev = new MiniEvent('close', { code, reason });
    if (typeof this.onclose === 'function') this.onclose(ev);
    this.dispatchEvent(ev);
  }
}

const NativeFormData = globalThis.FormData;

class TestFormData extends NativeFormData {
  constructor(form) {
    if (form instanceof MiniElement) {
      super();
      for (const el of form.querySelectorAll('input, textarea, select')) {
        if (!el.name || el.disabled) continue;
        if ((el.type === 'checkbox' || el.type === 'radio') && !el.checked) continue;
        this.append(el.name, el.value);
      }
      return;
    }
    super(form);
  }
}

const origCreateObjectURL = URL.createObjectURL;
const origRevokeObjectURL = URL.revokeObjectURL;

// === Main Environment Factory ===
let activeEnv = null;

export function installDOMEnv(opts = {}) {
  const env = {
    fetchCalls: [],
    xhrInstances: [],
    eventSources: [],
    webSockets: [],
    resizeObservers: [],
    clickedLinks: [],
    blobURLs: [],
    revokedURLs: [],
    clipboardText: '',
    _fetchImpl: null,
    _xhrHandler: null,
    _mediaMatches: new Map([
      ['(prefers-reduced-motion: reduce)', true],
      ['(prefers-color-scheme: dark)', false],
    ]),
    _mediaLists: new Map(),
    _timers: new Set(),
    _intervals: new Set(),
  };

  const doc = new MiniDocument(env);
  const storage = new MiniStorage();

  const win = new MiniEventTarget();
  win.document = doc;
  win.localStorage = storage;
  win.innerWidth = opts.innerWidth || 1440;
  win.innerHeight = opts.innerHeight || 900;
  win.getComputedStyle = () => ({ display: 'block', visibility: 'visible', position: 'static' });
  win.requestAnimationFrame = (cb) => setTimeout(() => cb(Date.now()), 0);
  win.cancelAnimationFrame = (id) => clearTimeout(id);
  doc._window = win;

  let _hash = opts.hash || '';
  const loc = {
    protocol: opts.protocol || 'http:',
    host: opts.host || '127.0.0.1:8090',
    get origin() {
      return `${this.protocol}//${this.host}`;
    },
    get hash() {
      return _hash;
    },
    set hash(v) {
      const next = String(v || '');
      const normalized = next && !next.startsWith('#') ? `#${next}` : next;
      if (normalized !== _hash) {
        _hash = normalized;
        win.dispatchEvent(new MiniEvent('hashchange'));
      }
    },
    get href() {
      return `${this.origin}/${_hash}`;
    },
  };
  win.location = loc;

  const hist = {
    replaceState(_state, _title, url) {
      const s = String(url || '');
      const idx = s.indexOf('#');
      _hash = idx >= 0 ? s.slice(idx) : '';
    },
    pushState(_state, _title, url) {
      const s = String(url || '');
      const idx = s.indexOf('#');
      _hash = idx >= 0 ? s.slice(idx) : '';
    },
  };
  win.history = hist;

  const matchMedia = (query) => {
    const q = String(query);
    let mql = env._mediaLists.get(q);
    if (!mql) {
      mql = new MiniEventTarget();
      mql.media = q;
      Object.defineProperty(mql, 'matches', {
        get: () => Boolean(env._mediaMatches.get(q)),
        enumerable: true,
      });
      mql.addListener = (fn) => mql.addEventListener('change', fn);
      mql.removeListener = (fn) => mql.removeEventListener('change', fn);
      env._mediaLists.set(q, mql);
    }
    return mql;
  };
  win.matchMedia = matchMedia;

  const nav = {
    language: opts.language || 'en-US',
    platform: opts.platform || 'Linux x86_64',
    userAgent: opts.userAgent || 'Mozilla/5.0 (X11; Linux x86_64)',
    clipboard: {
      writeText: async (txt) => {
        env.clipboardText = String(txt);
      },
    },
  };
  win.navigator = nav;

  class MockResizeObserver {
    constructor(cb) {
      this._cb = cb;
      this.observed = new Set();
      this.disconnected = false;
      env.resizeObservers.push(this);
    }
    observe(target) {
      this.observed.add(target);
    }
    unobserve(target) {
      this.observed.delete(target);
    }
    disconnect() {
      this.disconnected = true;
      this.observed.clear();
    }
    trigger(width, height = 128) {
      if (this.disconnected) return;
      const entries = [...this.observed].map((target) => ({
        target,
        contentRect: { width, height },
      }));
      this._cb(entries);
    }
  }

  const fetchMock = async (input, init = {}) => {
    const url = typeof input === 'string' ? input : String(input?.url || input);
    const call = { url, method: (init.method || 'GET').toUpperCase(), headers: { ...(init.headers || {}) }, body: init.body, init };
    env.fetchCalls.push(call);
    if (typeof env._fetchImpl === 'function') {
      return env._fetchImpl(url, init, call);
    }
    return makeJSONResponse({ ok: true, data: {} }, 200);
  };

  let blobSeq = 0;
  URL.createObjectURL = (blob) => {
    const u = `blob:test-${++blobSeq}`;
    env.blobURLs.push({ url: u, blob });
    return u;
  };
  URL.revokeObjectURL = (u) => {
    env.revokedURLs.push(u);
  };

  Object.assign(globalThis, {
    window: win,
    document: doc,
    location: loc,
    history: hist,
    localStorage: storage,
    matchMedia,
    Event: MiniEvent,
    CustomEvent: MiniCustomEvent,
    ResizeObserver: MockResizeObserver,
    FormData: TestFormData,
    fetch: fetchMock,
    requestAnimationFrame: win.requestAnimationFrame,
    cancelAnimationFrame: win.cancelAnimationFrame,
    XMLHttpRequest: class extends MockXMLHttpRequest {
      constructor() { super(env); }
    },
    EventSource: class extends MockEventSource {
      constructor(url) { super(url, env); }
    },
    WebSocket: class extends MockWebSocket {
      constructor(url) { super(url, env); }
    },
  });
  Object.defineProperty(globalThis, 'navigator', { value: nav, configurable: true, writable: true });

  env.window = win;
  env.document = doc;
  env.location = loc;
  env.history = hist;
  env.localStorage = storage;

  env.setFetch = (fn) => { env._fetchImpl = fn; };
  env.setXHRHandler = (fn) => { env._xhrHandler = fn; };
  env.setMediaMatch = (query, matches) => {
    const q = String(query);
    env._mediaMatches.set(q, Boolean(matches));
    const mql = env._mediaLists.get(q);
    if (mql) mql.dispatchEvent(new MiniEvent('change', { matches: Boolean(matches), media: q }));
  };
  env.setHashSilently = (h) => {
    _hash = String(h || '');
  };
  env.mountShellRoot = () => {
    doc.body.innerHTML = `<a class="skip-link" href="#view-root" data-i18n="skipToContent">Skip</a><div id="app" class="app-boot"></div><div id="modal-root"></div><div id="toast-root" aria-live="polite"></div>`;
  };
  env.resetDOM = (resetOpts = {}) => {
    doc.body.innerHTML = '';
    doc.body.className = '';
    doc.documentElement.lang = 'en';
    delete doc.documentElement.dataset.theme;
    doc.title = 'Keel';
    doc.hidden = false;
    doc.activeElement = doc.body;
    storage.clear();
    _hash = resetOpts.hash || '';
    loc.protocol = resetOpts.protocol || 'http:';
    loc.host = resetOpts.host || '127.0.0.1:8090';
    env.fetchCalls.length = 0;
    env.xhrInstances.length = 0;
    for (const es of env.eventSources) es.close();
    env.eventSources.length = 0;
    for (const ws of env.webSockets) ws.close();
    env.webSockets.length = 0;
    env.resizeObservers.length = 0;
    env.clickedLinks.length = 0;
    env.blobURLs.length = 0;
    env.revokedURLs.length = 0;
    env.clipboardText = '';
    env._fetchImpl = null;
    env._xhrHandler = null;
    env._mediaMatches.set('(prefers-reduced-motion: reduce)', resetOpts.reducedMotion ?? true);
    env._mediaMatches.set('(prefers-color-scheme: dark)', resetOpts.dark ?? false);
    env.mountShellRoot();
  };
  env.teardown = () => {
    for (const es of env.eventSources) es.close();
    for (const ws of env.webSockets) ws.close();
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
  };

  env.mountShellRoot();
  activeEnv = env;
  return env;
}

export function resetDOM(opts = {}) {
  if (!activeEnv) return installDOMEnv(opts);
  activeEnv.resetDOM(opts);
  return activeEnv;
}

export function makeJSONResponse(payload, status = 200, headers = {}) {
  const hdrMap = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v)]));
  if (!hdrMap.has('content-type')) hdrMap.set('content-type', 'application/json');
  const raw = typeof payload === 'string' ? payload : JSON.stringify(payload);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (k) => hdrMap.get(String(k).toLowerCase()) ?? null,
    },
    json: async () => JSON.parse(raw),
    text: async () => raw,
    blob: async () => new Blob([raw], { type: hdrMap.get('content-type') || 'application/octet-stream' }),
  };
}

export function flushMicrotasks(turns = 6) {
  let p = Promise.resolve();
  for (let i = 0; i < turns; i++) p = p.then(() => {});
  return p;
}
