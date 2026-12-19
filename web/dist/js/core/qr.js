// Compact pure-JS ISO/IEC 18004 QR Code generator (Byte mode, ECC Level L, Versions 1–6).
// Supports up to 134 UTF-8 bytes — covers standard otpauth://totp/... 2FA URIs offline.
// Zero dependencies, zero external network calls, zero inline style attributes.

const VERSION_TABLE = [
  null,
  // [size, totalDataCW, ecPerBlock, numBlocks, alignmentCenters]
  [21, 19, 7, 1, []],
  [25, 34, 10, 1, [6, 18]],
  [29, 55, 15, 1, [6, 22]],
  [33, 80, 20, 1, [6, 26]],
  [37, 108, 26, 1, [6, 30]],
  [41, 136, 18, 2, [6, 34]],
];

const MAX_BYTES = 134;

// GF(256) exp/log tables with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenerator(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(poly.length + 1).fill(0);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsCompute(data, ecLen) {
  const gen = rsGenerator(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function utf8Bytes(str) {
  return new TextEncoder().encode(String(str ?? ''));
}

function chooseVersion(byteLen) {
  for (let v = 1; v < VERSION_TABLE.length; v++) {
    // Byte mode header: 4 bits mode + 8 bits length (versions 1–9) + 4 bits terminator <= 2 bytes
    if (byteLen + 2 <= VERSION_TABLE[v][1]) return v;
  }
  return 0;
}

function buildCodewords(bytes, version) {
  const [, totalData, ecPerBlock, numBlocks] = VERSION_TABLE[version];
  const bits = [];
  const push = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };

  push(0b0100, 4); // Byte mode
  push(bytes.length, 8);
  for (const b of bytes) push(b, 8);
  // Terminator (up to 4 zero bits)
  const remBits = totalData * 8 - bits.length;
  push(0, Math.min(4, Math.max(0, remBits)));
  while (bits.length % 8 !== 0) bits.push(0);

  const data = new Uint8Array(totalData);
  const byteCount = bits.length / 8;
  for (let i = 0; i < byteCount; i++) {
    let b = 0;
    for (let k = 0; k < 8; k++) b = (b << 1) | bits[i * 8 + k];
    data[i] = b;
  }
  for (let i = byteCount, pad = 0; i < totalData; i++, pad++) {
    data[i] = pad % 2 === 0 ? 0xec : 0x11;
  }

  const blockSize = totalData / numBlocks;
  const dataBlocks = [];
  const ecBlocks = [];
  for (let b = 0; b < numBlocks; b++) {
    const slice = data.slice(b * blockSize, (b + 1) * blockSize);
    dataBlocks.push(slice);
    ecBlocks.push(rsCompute(slice, ecPerBlock));
  }

  const interleaved = [];
  for (let i = 0; i < blockSize; i++) {
    for (let b = 0; b < numBlocks; b++) interleaved.push(dataBlocks[b][i]);
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (let b = 0; b < numBlocks; b++) interleaved.push(ecBlocks[b][i]);
  }
  return interleaved;
}

function makeMatrix(size) {
  return Array.from({ length: size }, () => new Uint8Array(size));
}

function placeFinder(mat, func, r0, c0) {
  const size = mat.length;
  for (let dr = -1; dr <= 7; dr++) {
    for (let dc = -1; dc <= 7; dc++) {
      const r = r0 + dr;
      const c = c0 + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const dark =
        inOuter &&
        (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
      mat[r][c] = dark ? 1 : 0;
      func[r][c] = 1;
    }
  }
}

function placeAlignment(mat, func, cr, cc) {
  for (let dr = -2; dr <= 2; dr++) {
    for (let dc = -2; dc <= 2; dc++) {
      const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
      mat[cr + dr][cc + dc] = dark ? 1 : 0;
      func[cr + dr][cc + dc] = 1;
    }
  }
}

function reserveFormat(func, size) {
  for (let i = 0; i <= 8; i++) {
    func[8][i] = 1;
    func[i][8] = 1;
  }
  for (let i = size - 8; i < size; i++) {
    func[8][i] = 1;
    func[i][8] = 1;
  }
}

function formatBits(mask) {
  // ECC Level L indicator = 0b01
  const data = (0b01 << 3) | mask;
  let rem = data << 10;
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function writeFormat(mat, mask) {
  const size = mat.length;
  const bits = formatBits(mask);
  const bit = (idx) => (bits >>> idx) & 1;

  // Around top-left finder
  for (let i = 0; i <= 5; i++) mat[8][i] = bit(14 - i);
  mat[8][7] = bit(8);
  mat[8][8] = bit(7);
  mat[7][8] = bit(6);
  for (let i = 9; i <= 14; i++) mat[14 - i][8] = bit(14 - i);

  // Bottom-left and top-right strips
  for (let i = 0; i <= 6; i++) mat[size - 1 - i][8] = bit(14 - i);
  for (let i = 7; i <= 14; i++) mat[8][size - 15 + i] = bit(14 - i);
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function penaltyScore(mat) {
  const n = mat.length;
  let score = 0;
  // Rule 1: horizontal & vertical runs >= 5
  for (let r = 0; r < n; r++) {
    let run = 1;
    for (let c = 1; c < n; c++) {
      if (mat[r][c] === mat[r][c - 1]) run++;
      else {
        if (run >= 5) score += 3 + (run - 5);
        run = 1;
      }
    }
    if (run >= 5) score += 3 + (run - 5);
  }
  for (let c = 0; c < n; c++) {
    let run = 1;
    for (let r = 1; r < n; r++) {
      if (mat[r][c] === mat[r - 1][c]) run++;
      else {
        if (run >= 5) score += 3 + (run - 5);
        run = 1;
      }
    }
    if (run >= 5) score += 3 + (run - 5);
  }
  // Rule 2: 2x2 solid blocks
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = mat[r][c];
      if (v === mat[r][c + 1] && v === mat[r + 1][c] && v === mat[r + 1][c + 1]) score += 3;
    }
  }
  return score;
}

/**
 * Encodes text into a QR matrix (`number[][]` of 0/1).
 * Returns `null` if input exceeds 134 UTF-8 bytes so UI falls back to copyable secret text.
 */
export function encodeQRMatrix(text) {
  const bytes = utf8Bytes(text);
  if (bytes.length === 0 || bytes.length > MAX_BYTES) return null;
  const version = chooseVersion(bytes.length);
  if (!version) return null;

  const [size, , , , align] = VERSION_TABLE[version];
  const base = makeMatrix(size);
  const func = makeMatrix(size);

  placeFinder(base, func, 0, 0);
  placeFinder(base, func, 0, size - 7);
  placeFinder(base, func, size - 7, 0);

  for (let i = 8; i < size - 8; i++) {
    const dark = i % 2 === 0 ? 1 : 0;
    base[6][i] = dark; func[6][i] = 1;
    base[i][6] = dark; func[i][6] = 1;
  }

  for (const r of align) {
    for (const c of align) {
      if ((r === 6 && c === 6) || (r === 6 && c === size - 7) || (r === size - 7 && c === 6)) continue;
      placeAlignment(base, func, r, c);
    }
  }

  // Dark module
  base[4 * version + 9][8] = 1;
  func[4 * version + 9][8] = 1;
  reserveFormat(func, size);

  const codewords = buildCodewords(bytes, version);
  const totalBits = codewords.length * 8;
  let bitIdx = 0;
  let upward = true;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let i = 0; i < size; i++) {
      const r = upward ? size - 1 - i : i;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (func[r][c]) continue;
        let dark = 0;
        if (bitIdx < totalBits) {
          dark = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        base[r][c] = dark;
      }
    }
    upward = !upward;
  }

  let bestMask = 0;
  let bestScore = Infinity;
  let bestMatrix = null;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = base.map((row) => Uint8Array.from(row));
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (!func[r][c] && maskBit(mask, r, c)) candidate[r][c] ^= 1;
      }
    }
    writeFormat(candidate, mask);
    const sc = penaltyScore(candidate);
    if (sc < bestScore) {
      bestScore = sc;
      bestMask = mask;
      bestMatrix = candidate;
    }
  }

  return bestMatrix ? { version, size, mask: bestMask, modules: bestMatrix.map((row) => Array.from(row)) } : null;
}

/**
 * Renders a crisp inline SVG QR code with quiet zone and zero inline styles.
 * Returns `null` when payload exceeds supported capacity.
 */
export function renderQRSvg(text, { quiet = 4, label = 'QR Code' } = {}) {
  const qr = encodeQRMatrix(text);
  if (!qr) return null;
  const total = qr.size + quiet * 2;
  const parts = [];
  for (let r = 0; r < qr.size; r++) {
    for (let c = 0; c < qr.size; c++) {
      if (qr.modules[r][c]) {
        parts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
      }
    }
  }
  const safeLabel = String(label).replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;');
  return `<svg class="qr-svg" viewBox="0 0 ${total} ${total}" role="img" aria-label="${safeLabel}" xmlns="http://www.w3.org/2000/svg"><rect width="${total}" height="${total}" fill="#ffffff"/><path d="${parts.join('')}" fill="#09090b"/></svg>`;
}
