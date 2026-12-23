// Deterministic PNG icons for the PWA manifest / apple-touch-icon,
// generated at runtime so the repo stays text-only and zero-dependency.
// Design: the lane blue (#3a6df0, same as the phone page buttons) with a
// white rounded "card" and a blue key dot + slot. Cached per size.

import { deflateSync } from "node:zlib";

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  out.write(type, 4, "ascii");
  data.copy(out, 8);
  out.writeUInt32BE(crc32(out.subarray(4, 8 + data.length)), 8 + data.length);
  return out;
}

function inRoundedRect(u, v) {
  const lo = 0.22;
  const hi = 0.78;
  const r = 0.09;
  if (u < lo || u > hi || v < lo || v > hi) return false;
  const cx = Math.min(Math.max(u, lo + r), hi - r);
  const cy = Math.min(Math.max(v, lo + r), hi - r);
  return (u - cx) ** 2 + (v - cy) ** 2 <= r * r || (u >= lo + r && u <= hi - r) || (v >= lo + r && v <= hi - r);
}

function pixel(u, v) {
  // blue background
  let rgb = [0x3a, 0x6d, 0xf0];
  if (inRoundedRect(u, v)) rgb = [0xff, 0xff, 0xff];
  const inDot = (u - 0.5) ** 2 + (v - 0.42) ** 2 <= 0.11 ** 2;
  const inSlot = u >= 0.36 && u <= 0.64 && v >= 0.60 && v <= 0.68;
  if (inDot || inSlot) rgb = [0x3a, 0x6d, 0xf0];
  return rgb;
}

const cache = new Map();

/** Return a PNG Buffer of the given square size (192, 512, 180, ...). */
export function makePngIcon(size) {
  if (!Number.isInteger(size) || size < 1 || size > 1024) throw new Error("icon size out of range");
  if (cache.has(size)) return cache.get(size);

  const stride = 1 + size * 3;
  const raw = Buffer.alloc(stride * size);
  for (let y = 0; y < size; y += 1) {
    const rowStart = y * stride;
    raw[rowStart] = 0; // filter: none
    for (let x = 0; x < size; x += 1) {
      const [r, g, b] = pixel((x + 0.5) / size, (y + 0.5) / size);
      const off = rowStart + 1 + x * 3;
      raw[off] = r;
      raw[off + 1] = g;
      raw[off + 2] = b;
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // colour type: truecolour RGB
  const png = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw, { level: 9 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
  cache.set(size, png);
  return png;
}
