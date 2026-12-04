// Binary/encoding helpers, RFC 8410 Curve25519 DER wrapping, and Ed25519 canonical/torsion checks.

export const PROTO_VERSION = 1;
export const CHUNK_PLAINTEXT_MAX = 65536; // 64 KiB
export const AEAD_TAG_LEN = 16;
export const CHUNK_CIPHERTEXT_MAX = CHUNK_PLAINTEXT_MAX + AEAD_TAG_LEN; // 65,552 B
export const MANIFEST_PAD_BUCKET = 4096; // 4 KiB
export const CLEAR_HEADER_LEN = 56;
export const SEALED_BOX_LEN = 152;
export const SEALED_HEADER_LEN = CLEAR_HEADER_LEN + SEALED_BOX_LEN; // 208 B

const UTF8_ENC = new TextEncoder();
const UTF8_DEC = new TextDecoder('utf-8', { fatal: true });

// RFC 8410 fixed DER prefixes (spec/CRYPTO_AND_AUTH.md §2.2)
export const ED25519_PKCS8_PREFIX = hexToBytes('302e020100300506032b657004220420');
export const X25519_PKCS8_PREFIX = hexToBytes('302e020100300506032b656e04220420');
export const ED25519_SPKI_PREFIX = hexToBytes('302a300506032b6570032100');
export const X25519_SPKI_PREFIX = hexToBytes('302a300506032b656e032100');

// Ed25519 group constants for strict canonical S < L & small-order torsion PK rejection (RFC 8032 §5.1.3)
const ED25519_P = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedn;
const ED25519_L = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn;
const ED25519_ORDER8_Y1 = 0x05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826n;
const ED25519_ORDER8_Y2 = ED25519_P - ED25519_ORDER8_Y1;

/** @param {string} s */
export function utf8Encode(s) {
  return UTF8_ENC.encode(s);
}

/** @param {Uint8Array} b */
export function utf8Decode(b) {
  return UTF8_DEC.decode(b);
}

/** @param {number} n */
export function randomBytes(n) {
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new RangeError(`invalid randomBytes length: ${n}`);
  }
  const out = new Uint8Array(n);
  const maxStep = 65536; // W3C WebCrypto getRandomValues 64 KiB quota per call
  for (let off = 0; off < n; off += maxStep) {
    globalThis.crypto.getRandomValues(out.subarray(off, Math.min(off + maxStep, n)));
  }
  return out;
}

/** @param {Uint8Array} bytes */
export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

/** @param {string} hex */
export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Unpadded Base64url encode (RFC 4648 §5) without Node Buffer dependency or stack overflow.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToB64u(bytes) {
  let bin = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    const chunk = bytes.subarray(i, Math.min(i + step, bytes.length));
    bin += String.fromCharCode.apply(null, chunk);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * Strict unpadded Base64url decode (RFC 4648 §5). Rejects padding '=' or illegal characters.
 * @param {string} str
 * @returns {Uint8Array}
 */
export function b64uToBytes(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) {
    throw new Error('invalid unpadded base64url string');
  }
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/** @param {...Uint8Array} parts */
export function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/** @param {number} n */
export function u32be(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new RangeError(`uint32 out of range: ${n}`);
  }
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
}

/** @param {Uint8Array} buf @param {number} [offset=0] */
export function readU32be(buf, offset = 0) {
  if (!(buf instanceof Uint8Array) || !Number.isInteger(offset) || offset < 0 || offset + 4 > buf.byteLength) {
    throw new RangeError(`readU32be out of bounds (offset=${offset}, byteLength=${buf?.byteLength})`);
  }
  return new DataView(buf.buffer, buf.byteOffset + offset, 4).getUint32(0, false);
}

/** @param {number | bigint} n */
export function u64be(n) {
  if (typeof n === 'number') {
    if (!Number.isSafeInteger(n) || n < 0) {
      throw new RangeError(`uint64 safe integer out of range: ${n}`);
    }
  } else if (typeof n !== 'bigint') {
    throw new RangeError(`uint64 must be a safe integer or bigint: ${n}`);
  }
  const big = typeof n === 'bigint' ? n : BigInt(n);
  if (big < 0n || big > 0xffffffffffffffffn) {
    throw new RangeError(`uint64 out of range: ${n}`);
  }
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, big, false);
  return b;
}

/** @param {Uint8Array} buf @param {number} [offset=0] */
export function readU64be(buf, offset = 0) {
  if (!(buf instanceof Uint8Array) || !Number.isInteger(offset) || offset < 0 || offset + 8 > buf.byteLength) {
    throw new RangeError(`readU64be out of bounds (offset=${offset}, byteLength=${buf?.byteLength})`);
  }
  const big = new DataView(buf.buffer, buf.byteOffset + offset, 8).getBigUint64(0, false);
  if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError(`uint64 exceeds Number.MAX_SAFE_INTEGER: ${big}`);
  }
  return Number(big);
}

/**
 * Constant-time byte slice comparison.
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 */
export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/** @param {Uint8Array | null | undefined} buf */
export function zeroBytes(buf) {
  if (buf instanceof Uint8Array) {
    buf.fill(0);
  }
}

/** @param {Uint8Array} bytes */
export function isAllZero(bytes) {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) {
    acc |= bytes[i];
  }
  return acc === 0;
}

function bytes32LeToBigInt(buf32, offset = 0) {
  let v = 0n;
  for (let i = 31; i >= 0; i--) {
    v = (v << 8n) | BigInt(buf32[offset + i]);
  }
  return v;
}

/**
 * Check if a 32-byte Ed25519 public key is non-canonical (y >= p, -0) or one of the 8 small-order torsion points.
 * @param {Uint8Array} pk32
 * @returns {boolean}
 */
export function isSmallOrderEd25519PublicKey(pk32) {
  if (!(pk32 instanceof Uint8Array) || pk32.length !== 32) return true;
  const raw = bytes32LeToBigInt(pk32, 0);
  const y = raw & ((1n << 255n) - 1n);
  if (y >= ED25519_P) return true;
  if (y === 0n || y === 1n || y === ED25519_P - 1n || y === ED25519_ORDER8_Y1 || y === ED25519_ORDER8_Y2) {
    return true;
  }
  return false;
}

export function isCanonicalEd25519Scalar(sig64) {
  const s = bytes32LeToBigInt(sig64, 32);
  return s < ED25519_L;
}

/** @param {Uint8Array} seed32 */
export function ed25519SeedToPkcs8(seed32) {
  if (seed32.length !== 32) throw new RangeError('Ed25519 seed must be 32 bytes');
  return concatBytes(ED25519_PKCS8_PREFIX, seed32);
}

/** @param {Uint8Array} sk32 */
export function x25519SkToPkcs8(sk32) {
  if (sk32.length !== 32) throw new RangeError('X25519 private key must be 32 bytes');
  return concatBytes(X25519_PKCS8_PREFIX, sk32);
}

/** @param {Uint8Array} pk32 */
export function ed25519PubToSpki(pk32) {
  if (pk32.length !== 32) throw new RangeError('Ed25519 public key must be 32 bytes');
  return concatBytes(ED25519_SPKI_PREFIX, pk32);
}

/** @param {Uint8Array} pk32 */
export function x25519PubToSpki(pk32) {
  if (pk32.length !== 32) throw new RangeError('X25519 public key must be 32 bytes');
  return concatBytes(X25519_SPKI_PREFIX, pk32);
}
