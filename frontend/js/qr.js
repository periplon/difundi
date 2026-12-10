/**
 * Pure-JS ISO/IEC 18004 QR Code SVG Generator (Versions 1–10, Byte Mode, ECC Level M).
 * Zero external dependencies, 100% offline & strict-CSP compliant.
 */

const SVG_NS = 'http://www.w3.org/2000/svg';

// GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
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
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(ecCount) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < ecCount; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsEncode(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    for (let j = 0; j < ecCount - 1; j++) {
      rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
    }
    rem[ecCount - 1] = gfMul(gen[ecCount], factor);
  }
  return rem;
}

// ISO/IEC 18004 Table 9 — ECC Level M (Versions 1..10)
// [version, ecPerBlock, blocks: [[count, dataCodewords], ...], alignCenters]
const VERSION_SPECS = [
  null,
  { version: 1, ecPerBlock: 10, groups: [[1, 16]], align: [] },
  { version: 2, ecPerBlock: 16, groups: [[1, 28]], align: [6, 18] },
  { version: 3, ecPerBlock: 26, groups: [[1, 44]], align: [6, 22] },
  { version: 4, ecPerBlock: 18, groups: [[2, 32]], align: [6, 26] },
  { version: 5, ecPerBlock: 24, groups: [[2, 43]], align: [6, 30] },
  { version: 6, ecPerBlock: 16, groups: [[4, 27]], align: [6, 34] },
  { version: 7, ecPerBlock: 18, groups: [[4, 31]], align: [6, 22, 38] },
  { version: 8, ecPerBlock: 22, groups: [[2, 38], [2, 39]], align: [6, 24, 42] },
  { version: 9, ecPerBlock: 22, groups: [[3, 36], [2, 37]], align: [6, 26, 46] },
  { version: 10, ecPerBlock: 26, groups: [[4, 43], [1, 44]], align: [6, 28, 50] },
];

function totalDataCodewords(spec) {
  let sum = 0;
  for (const [count, dc] of spec.groups) sum += count * dc;
  return sum;
}

function chooseVersion(byteLen) {
  for (let v = 1; v < VERSION_SPECS.length; v++) {
    const spec = VERSION_SPECS[v];
    const countBits = v <= 9 ? 8 : 16;
    const neededBits = 4 + countBits + byteLen * 8;
    if (neededBits <= totalDataCodewords(spec) * 8) {
      return spec;
    }
  }
  throw new Error('QR payload exceeds supported length (max 213 UTF-8 bytes)');
}

function encodeDataCodewords(bytes, spec) {
  const capacity = totalDataCodewords(spec);
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >>> i) & 1);
    }
  };

  // Byte mode indicator (0100)
  pushBits(0b0100, 4);
  // Character count indicator
  pushBits(bytes.length, spec.version <= 9 ? 8 : 16);
  // Payload bytes
  for (let i = 0; i < bytes.length; i++) {
    pushBits(bytes[i], 8);
  }
  // Terminator (up to 4 zero bits)
  const capBits = capacity * 8;
  const term = Math.min(4, capBits - bits.length);
  pushBits(0, term);
  // Pad to byte boundary
  while (bits.length % 8 !== 0) bits.push(0);

  const codewords = new Uint8Array(capacity);
  const byteCount = bits.length / 8;
  for (let i = 0; i < byteCount; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) {
      b = (b << 1) | bits[i * 8 + j];
    }
    codewords[i] = b;
  }
  // Alternating pad bytes 0xEC, 0x11
  const padBytes = [0xec, 0x11];
  for (let i = byteCount; i < capacity; i++) {
    codewords[i] = padBytes[(i - byteCount) % 2];
  }
  return codewords;
}

function interleaveBlocks(dataCodewords, spec) {
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  let maxDataLen = 0;

  for (const [count, dc] of spec.groups) {
    for (let i = 0; i < count; i++) {
      const block = dataCodewords.slice(offset, offset + dc);
      offset += dc;
      dataBlocks.push(block);
      ecBlocks.push(rsEncode(block, spec.ecPerBlock));
      if (dc > maxDataLen) maxDataLen = dc;
    }
  }

  const out = [];
  for (let col = 0; col < maxDataLen; col++) {
    for (let b = 0; b < dataBlocks.length; b++) {
      if (col < dataBlocks[b].length) out.push(dataBlocks[b][col]);
    }
  }
  for (let col = 0; col < spec.ecPerBlock; col++) {
    for (let b = 0; b < ecBlocks.length; b++) {
      out.push(ecBlocks[b][col]);
    }
  }
  return Uint8Array.from(out);
}

function bchFormatBits(ecLevelBits, maskPattern) {
  const data = (ecLevelBits << 3) | maskPattern;
  let rem = data << 10;
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function bchVersionBits(version) {
  let rem = version << 12;
  for (let i = 17; i >= 12; i--) {
    if ((rem >>> i) & 1) rem ^= 0x1f25 << (i - 12);
  }
  return (version << 12) | rem;
}

function createMatrix(spec) {
  const size = spec.version * 4 + 17;
  const modules = Array.from({ length: size }, () => new Uint8Array(size));
  const isFunction = Array.from({ length: size }, () => new Uint8Array(size));

  const setFn = (r, c, dark) => {
    if (r < 0 || r >= size || c < 0 || c >= size) return;
    modules[r][c] = dark ? 1 : 0;
    isFunction[r][c] = 1;
  };

  // Finder patterns + 1-module separators
  const drawFinder = (top, left) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
        const dark = dist !== 2 && dist !== 4;
        setFn(r, c, dark);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    const dark = i % 2 === 0;
    setFn(6, i, dark);
    setFn(i, 6, dark);
  }

  // Alignment patterns
  const centers = spec.align;
  for (let i = 0; i < centers.length; i++) {
    for (let j = 0; j < centers.length; j++) {
      const cr = centers[i];
      const cc = centers[j];
      // Skip corners overlapping finder patterns
      if (
        (i === 0 && j === 0) ||
        (i === 0 && j === centers.length - 1) ||
        (i === centers.length - 1 && j === 0)
      ) {
        continue;
      }
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFn(cr + dr, cc + dc, dist !== 1);
        }
      }
    }
  }

  // Reserve format info areas + fixed dark module
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      setFn(8, i, false);
      setFn(i, 8, false);
    }
  }
  for (let i = size - 8; i < size; i++) {
    setFn(8, i, false);
    setFn(i, 8, false);
  }
  setFn(size - 8, 8, true);

  // Version info areas (versions >= 7)
  if (spec.version >= 7) {
    const vBits = bchVersionBits(spec.version);
    for (let i = 0; i < 18; i++) {
      const dark = ((vBits >>> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFn(a, b, dark);
      setFn(b, a, dark);
    }
  }

  return { size, modules, isFunction };
}

function placeDataBits(matrix, codewords) {
  const { size, modules, isFunction } = matrix;
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5; // Skip vertical timing column
    for (let vert = 0; vert < size; vert++) {
      const r = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (isFunction[r][c]) continue;
        let dark = 0;
        if (bitIdx < totalBits) {
          dark = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        modules[r][c] = dark;
      }
    }
    upward = !upward;
  }
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2 + (r * c) % 3) === 0;
    case 6: return (((r * c) % 2 + (r * c) % 3) % 2) === 0;
    case 7: return (((r + c) % 2 + (r * c) % 3) % 2) === 0;
    default: return false;
  }
}

function writeFormatInfo(modules, size, mask) {
  // ECC Level M = 0b00
  const bits = bchFormatBits(0b00, mask);
  for (let i = 0; i <= 5; i++) modules[i][8] = (bits >>> i) & 1;
  modules[7][8] = (bits >>> 6) & 1;
  modules[8][8] = (bits >>> 7) & 1;
  modules[8][7] = (bits >>> 8) & 1;
  for (let i = 9; i < 15; i++) modules[8][14 - i] = (bits >>> i) & 1;

  for (let i = 0; i < 8; i++) modules[8][size - 1 - i] = (bits >>> i) & 1;
  for (let i = 8; i < 15; i++) modules[size - 15 + i][8] = (bits >>> i) & 1;
  modules[size - 8][8] = 1;
}

function computePenalty(modules, size) {
  let penalty = 0;

  // Rule 1: 5+ consecutive same-color modules in row/col
  for (let r = 0; r < size; r++) {
    let runColor = modules[r][0];
    let runLen = 1;
    for (let c = 1; c < size; c++) {
      if (modules[r][c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }
  for (let c = 0; c < size; c++) {
    let runColor = modules[0][c];
    let runLen = 1;
    for (let r = 1; r < size; r++) {
      if (modules[r][c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
  }

  // Rule 2: 2x2 same-color blocks
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = modules[r][c];
      if (v === modules[r][c + 1] && v === modules[r + 1][c] && v === modules[r + 1][c + 1]) {
        penalty += 3;
      }
    }
  }

  // Rule 3: Finder-like 1:1:3:1:1 patterns with 4 light modules on either side
  const checkLine = (getBit) => {
    for (let i = 0; i <= size - 11; i++) {
      const b0 = getBit(i), b1 = getBit(i + 1), b2 = getBit(i + 2), b3 = getBit(i + 3);
      const b4 = getBit(i + 4), b5 = getBit(i + 5), b6 = getBit(i + 6), b7 = getBit(i + 7);
      const b8 = getBit(i + 8), b9 = getBit(i + 9), b10 = getBit(i + 10);
      if (
        (b0 === 1 && b1 === 0 && b2 === 1 && b3 === 1 && b4 === 1 && b5 === 0 && b6 === 1 && b7 === 0 && b8 === 0 && b9 === 0 && b10 === 0) ||
        (b0 === 0 && b1 === 0 && b2 === 0 && b3 === 0 && b4 === 1 && b5 === 0 && b6 === 1 && b7 === 1 && b8 === 1 && b9 === 0 && b10 === 1)
      ) {
        penalty += 40;
      }
    }
  };
  for (let r = 0; r < size; r++) checkLine((i) => modules[r][i]);
  for (let c = 0; c < size; c++) checkLine((i) => modules[i][c]);

  // Rule 4: Dark/light ratio balance
  let dark = 0;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) dark += modules[r][c];
  }
  const pct = (dark * 100) / (size * size);
  const k = Math.floor(Math.abs(pct - 50) / 5);
  penalty += k * 10;

  return penalty;
}

/**
 * Generates a QR matrix { size, version, modules } for the given UTF-8 string.
 */
export function generateQrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text));
  const spec = chooseVersion(bytes.length);
  const dataCodewords = encodeDataCodewords(bytes, spec);
  const finalCodewords = interleaveBlocks(dataCodewords, spec);

  const base = createMatrix(spec);
  placeDataBits(base, finalCodewords);

  let bestPenalty = Infinity;
  let bestModules = null;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = base.modules.map((row) => row.slice());
    for (let r = 0; r < base.size; r++) {
      for (let c = 0; c < base.size; c++) {
        if (!base.isFunction[r][c] && maskBit(mask, r, c)) {
          candidate[r][c] ^= 1;
        }
      }
    }
    writeFormatInfo(candidate, base.size, mask);
    const score = computePenalty(candidate, base.size);
    if (score < bestPenalty) {
      bestPenalty = score;
      bestModules = candidate;
    }
  }

  return {
    size: base.size,
    version: spec.version,
    modules: bestModules,
  };
}

/**
 * Generates an SVG string (safe for Blob download) for a QR code.
 */
export function generateQrSvgString(text, { pixelSize = 220, margin = 4, fg = '#0F172A', bg = '#FFFFFF' } = {}) {
  const { size, modules } = generateQrMatrix(text);
  const viewSize = size + margin * 2;
  const parts = [];
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r][c]) {
        parts.push(`M${c + margin},${r + margin}h1v1h-1z`);
      }
    }
  }
  return [
    `<svg xmlns="${SVG_NS}" viewBox="0 0 ${viewSize} ${viewSize}" width="${pixelSize}" height="${pixelSize}" shape-rendering="crispEdges" role="img" aria-label="QR code for share link">`,
    `<rect width="${viewSize}" height="${viewSize}" fill="${bg}"/>`,
    `<path d="${parts.join('')}" fill="${fg}"/>`,
    `</svg>`,
  ].join('');
}

/**
 * Creates a DOM <svg> element representing the QR code (zero innerHTML).
 */
export function createQrSvgElement(text, { pixelSize = 220, margin = 4, fg = '#0F172A', bg = '#FFFFFF', label = 'QR code for share link' } = {}) {
  const { size, modules } = generateQrMatrix(text);
  const viewSize = size + margin * 2;

  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${viewSize} ${viewSize}`);
  svg.setAttribute('width', String(pixelSize));
  svg.setAttribute('height', String(pixelSize));
  svg.setAttribute('shape-rendering', 'crispEdges');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', label);

  const bgRect = document.createElementNS(SVG_NS, 'rect');
  bgRect.setAttribute('width', String(viewSize));
  bgRect.setAttribute('height', String(viewSize));
  bgRect.setAttribute('fill', bg);
  svg.appendChild(bgRect);

  const parts = [];
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r][c]) {
        parts.push(`M${c + margin},${r + margin}h1v1h-1z`);
      }
    }
  }

  const path = document.createElementNS(SVG_NS, 'path');
  path.setAttribute('d', parts.join(''));
  path.setAttribute('fill', fg);
  svg.appendChild(path);

  return svg;
}
