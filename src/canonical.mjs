// Canonical JSON, base64url, SHA-256 and randomness helpers.
//
// One canonicalization is used everywhere a hash or signature covers data:
//   * sorted object keys, no whitespace, UTF-8 bytes.
// The phone page carries a byte-for-byte equivalent of this function inline
// (single-file page, zero external references); tests/browser-e2e.mjs proves
// the two implementations agree on real cards.

import { createHash } from "node:crypto";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function utf8(str) {
  return encoder.encode(str);
}

export function utf8Decode(bytes) {
  return decoder.decode(bytes);
}

/** Deterministic JSON: sorted keys, no whitespace, JSON string escaping. */
export function canonicalJSON(value) {
  return canon(value);
}

function canon(v) {
  if (v === null) return "null";
  const t = typeof v;
  if (t === "string" || t === "boolean") return JSON.stringify(v);
  if (t === "number") {
    if (!Number.isFinite(v)) throw new TypeError("canonicalJSON: non-finite number");
    return JSON.stringify(v);
  }
  if (t === "undefined") throw new TypeError("canonicalJSON: undefined value");
  if (t !== "object") throw new TypeError(`canonicalJSON: unsupported type ${t}`);
  if (Array.isArray(v)) return `[${v.map(canon).join(",")}]`;
  const keys = Object.keys(v).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(",")}}`;
}

/** UTF-8 bytes of the canonical form — the exact bytes hashed/signed/AAD'd. */
export function canonicalBytes(value) {
  return utf8(canonicalJSON(value));
}

const B64U_RE = /^[A-Za-z0-9_-]*$/;

export function b64u(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

export function unb64u(str) {
  if (typeof str !== "string" || !B64U_RE.test(str)) {
    throw new TypeError("invalid base64url string");
  }
  return new Uint8Array(Buffer.from(str, "base64url"));
}

export function sha256(bytes) {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

export function sha256B64u(bytes) {
  return b64u(sha256(bytes));
}

export function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

export function randomBytes(n) {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

/** RFC 4122 v4 UUID from crypto randomness. */
export function randomUUIDv4() {
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = Buffer.from(b).toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export const UUID_V4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export function isUuidV4(s) {
  return typeof s === "string" && UUID_V4_RE.test(s);
}
