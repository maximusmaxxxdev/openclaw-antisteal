// WebAuthn ceremony definitions shared by the phone page and the agent.
// Holds no private material: only option shapes, COSE/CBOR parsing of a
// registration's public credential, and RP ID hashing.
//
// The page builds the same option objects inline (single-file page); these
// builders are the reference used by tests and any future agent-side page
// hosting. userVerification is "required" and satisfied by the device passcode
// on iOS; Face ID is never requested or required.

import { b64u, sha256, utf8 } from "./canonical.mjs";

export const RP_NAME = "Encrypted Approval Cards";
export const ES256 = -7;

export function rpIdHash(rpId) {
  return sha256(utf8(rpId));
}

export function registrationOptions({
  rpId,
  userId,
  userName = "mike",
  userDisplayName = "Mike",
  prfSalt,
  challenge,
  timeoutMs = 120000,
}) {
  if (!rpId || typeof rpId !== "string") throw new TypeError("rpId required");
  const options = {
    publicKey: {
      challenge,
      rp: { id: rpId, name: RP_NAME },
      user: { id: userId, name: userName, displayName: userDisplayName },
      pubKeyCredParams: [{ type: "public-key", alg: ES256 }],
      authenticatorSelection: {
        residentKey: "required",
        requireResidentKey: true,
        userVerification: "required",
      },
      timeout: timeoutMs,
      attestation: "none",
    },
  };
  if (prfSalt) {
    options.publicKey.extensions = { prf: { eval: { first: prfSalt } } };
  }
  return options;
}

export function assertionOptions({ rpId, challenge, credentialId, prfSalt, timeoutMs = 120000 }) {
  if (!rpId || typeof rpId !== "string") throw new TypeError("rpId required");
  const options = {
    publicKey: {
      challenge,
      rpId,
      allowCredentials: credentialId
        ? [{ type: "public-key", id: credentialId }]
        : undefined,
      userVerification: "required",
      timeout: timeoutMs,
    },
  };
  if (prfSalt) {
    options.publicKey.extensions = { prf: { eval: { first: prfSalt } } };
  }
  return options;
}

// ---------------------------------------------------------------------------
// Minimal CBOR (definite lengths only — what authenticators emit for COSE keys
// and attestation objects).
// ---------------------------------------------------------------------------

function readUint(buf, offset, len) {
  let v = 0;
  for (let i = 0; i < len; i += 1) v = v * 256 + buf[offset + i];
  return v;
}

export function decodeCbor(buf, offset = 0) {
  if (offset >= buf.length) throw new RangeError("CBOR: truncated");
  const initial = buf[offset];
  const major = initial >> 5;
  const info = initial & 0x1f;
  let pos = offset + 1;
  let len = info;

  if (info === 24) {
    len = readUint(buf, pos, 1);
    pos += 1;
  } else if (info === 25) {
    len = readUint(buf, pos, 2);
    pos += 2;
  } else if (info === 26) {
    len = readUint(buf, pos, 4);
    pos += 4;
  } else if (info === 27) {
    len = readUint(buf, pos, 8);
    pos += 8;
  } else if (info > 27) {
    throw new RangeError("CBOR: indefinite lengths unsupported");
  }

  switch (major) {
    case 0:
      return { value: len, offset: pos };
    case 1:
      return { value: -1 - len, offset: pos };
    case 2: {
      const bytes = buf.slice(pos, pos + len);
      if (bytes.length !== len) throw new RangeError("CBOR: truncated bytes");
      return { value: bytes, offset: pos + len };
    }
    case 3: {
      const str = new TextDecoder().decode(buf.slice(pos, pos + len));
      return { value: str, offset: pos + len };
    }
    case 4: {
      const arr = [];
      let p = pos;
      for (let i = 0; i < len; i += 1) {
        const r = decodeCbor(buf, p);
        arr.push(r.value);
        p = r.offset;
      }
      return { value: arr, offset: p };
    }
    case 5: {
      const map = new Map();
      let p = pos;
      for (let i = 0; i < len; i += 1) {
        const k = decodeCbor(buf, p);
        const v = decodeCbor(buf, k.offset);
        map.set(k.value, v.value);
        p = v.offset;
      }
      return { value: map, offset: p };
    }
    case 6: {
      const tagged = decodeCbor(buf, pos);
      return { value: tagged.value, offset: tagged.offset };
    }
    case 7: {
      if (info === 20) return { value: false, offset: pos };
      if (info === 21) return { value: true, offset: pos };
      if (info === 22) return { value: null, offset: pos };
      if (info === 25 || info === 26) return { value: len, offset: pos };
      throw new RangeError(`CBOR: unsupported simple value ${info}`);
    }
    default:
      throw new RangeError(`CBOR: unsupported major type ${major}`);
  }
}

const P256_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
]);

/** COSE_Key (EC2 / P-256 / ES256) -> JWK + SPKI DER bytes. */
export function coseKeyToJwk(cose) {
  const map = cose instanceof Map ? cose : null;
  if (!map) throw new TypeError("COSE key must be a map");
  const kty = map.get(1);
  const crv = map.get(-1);
  if (kty !== 2 || crv !== 1) throw new TypeError("only EC2 P-256 credentials are supported");
  const x = map.get(-2);
  const y = map.get(-3);
  if (!(x instanceof Uint8Array) || x.length !== 32) throw new TypeError("bad COSE x");
  if (!(y instanceof Uint8Array) || y.length !== 32) throw new TypeError("bad COSE y");
  const jwk = {
    kty: "EC",
    crv: "P-256",
    x: b64u(x),
    y: b64u(y),
    ext: true,
  };
  const spki = new Uint8Array(P256_SPKI_PREFIX.length + 64);
  spki.set(P256_SPKI_PREFIX, 0);
  spki.set(x, P256_SPKI_PREFIX.length);
  spki.set(y, P256_SPKI_PREFIX.length + 32);
  return { jwk, spki };
}

/**
 * Parse a base64url attestationObject and return the credential id + public
 * key (SPKI b64u). Used only when the page's browser lacks
 * PublicKeyCredential.getPublicKey() (Safari < 16.4).
 */
export function parseAttestationObject(attestationObjectB64u) {
  const buf = Uint8Array.from(Buffer.from(attestationObjectB64u, "base64url"));
  const outer = decodeCbor(buf, 0);
  if (!(outer.value instanceof Map)) throw new TypeError("attestationObject is not a map");
  const authData = outer.value.get("authData");
  if (!(authData instanceof Uint8Array)) throw new TypeError("attestationObject authData missing");
  if (authData.length < 37) throw new TypeError("authData truncated");
  const flags = authData[32];
  if ((flags & 0x40) === 0) throw new TypeError("authData has no attested credential data");
  const signCount = readUint(authData, 33, 4);
  let p = 37 + 16; // aaguid
  const credIdLen = readUint(authData, p, 2);
  p += 2;
  const credentialId = authData.slice(p, p + credIdLen);
  p += credIdLen;
  const cose = decodeCbor(authData, p);
  const { spki } = coseKeyToJwk(cose.value);
  return {
    credentialId: b64u(credentialId),
    publicKeySpki: b64u(spki),
    flags,
    signCount,
    rpIdHash: b64u(authData.slice(0, 32)),
  };
}
