// Streaming SHA-256, anti-OOM BlobInput/BlobSink helpers & bounded HTTP response readers.
// Part of synctool v1 zero-dependency cross-platform client.

import { loadNodeFs } from '#node-platform';
import { CHUNK_PLAINTEXT_MAX, bytesToHex, concatBytes, randomBytes, utf8Decode, utf8Encode } from './crypto.js';
import { ErrorCode, SyncError, sanitizeFileName } from './envelope.js';
import { renameWithWindowsRetry } from './keystore_node.js';

export const DEFAULT_MAX_IN_MEMORY_BLOB_BYTES = 64 * 1024 * 1024; // 64 MiB

// ============================================================================
// Zero-Dependency Incremental SHA-256 (FIPS 180-4) for Browser Anti-OOM Streaming
// ============================================================================

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Pure-JS incremental SHA-256 (zero dependencies, constant ~1 KB RAM, non-destructive digest()). */
export class StreamingSha256 {
  constructor() {
    this._h = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    this._buf = new Uint8Array(64);
    this._bufLen = 0;
    this._totalBytes = 0n;
    this._w = new Uint32Array(64);
  }

  /** @param {Uint8Array} chunk */
  update(chunk) {
    this._totalBytes += BigInt(chunk.length);
    let offset = 0;
    if (this._bufLen > 0) {
      const need = 64 - this._bufLen;
      const take = Math.min(need, chunk.length);
      this._buf.set(chunk.subarray(0, take), this._bufLen);
      this._bufLen += take;
      offset += take;
      if (this._bufLen === 64) {
        this._compress(this._buf, 0);
        this._bufLen = 0;
      }
    }
    while (offset + 64 <= chunk.length) {
      this._compress(chunk, offset);
      offset += 64;
    }
    if (offset < chunk.length) {
      const rem = chunk.length - offset;
      this._buf.set(chunk.subarray(offset), 0);
      this._bufLen = rem;
    }
    return this;
  }

  /** Non-destructive SHA-256 digest: preserves internal state so digest() can be called repeatedly. */
  digest() {
    const savedH = new Uint32Array(this._h);
    const savedBuf = new Uint8Array(this._buf);
    const savedBufLen = this._bufLen;
    const savedTotal = this._totalBytes;

    try {
      const bitLen = this._totalBytes * 8n;
      const padLen = ((56 - (this._bufLen + 1)) % 64 + 64) % 64;
      const tail = new Uint8Array(1 + padLen + 8);
      tail[0] = 0x80;
      new DataView(tail.buffer).setBigUint64(1 + padLen, bitLen, false);
      this.update(tail);

      const out = new Uint8Array(32);
      const dv = new DataView(out.buffer);
      for (let i = 0; i < 8; i++) {
        dv.setUint32(i * 4, this._h[i], false);
      }
      return out;
    } finally {
      this._h.set(savedH);
      this._buf.set(savedBuf);
      this._bufLen = savedBufLen;
      this._totalBytes = savedTotal;
    }
  }

  /** @returns {string} */
  digestHex() {
    return bytesToHex(this.digest());
  }

  /** @param {Uint8Array} block @param {number} off */
  _compress(block, off) {
    const w = this._w;
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)) >>> 0;
      const s1 = (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = this._h[0], b = this._h[1], c = this._h[2], d = this._h[3];
    let e = this._h[4], f = this._h[5], g = this._h[6], h = this._h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    this._h[0] = (this._h[0] + a) >>> 0;
    this._h[1] = (this._h[1] + b) >>> 0;
    this._h[2] = (this._h[2] + c) >>> 0;
    this._h[3] = (this._h[3] + d) >>> 0;
    this._h[4] = (this._h[4] + e) >>> 0;
    this._h[5] = (this._h[5] + f) >>> 0;
    this._h[6] = (this._h[6] + g) >>> 0;
    this._h[7] = (this._h[7] + h) >>> 0;
  }
}

function rotr(x, n) {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

// ============================================================================
// Streaming Blob Input & Node File Sink Helpers (Anti-OOM: 64 KiB Slice I/O)
// ============================================================================

/**
 * Create a streaming BlobInput backed by a Web File or Blob (reads strictly 64 KiB slices).
 * @param {Blob} webBlob
 * @param {{ role: string, name?: string, mime?: string, sha256?: string, encoding?: 'identity'|'gzip'|'zstd', meta?: Record<string, unknown> }} opts
 */
export function blobFromWebBlob(webBlob, opts) {
  return {
    role: opts.role,
    name: opts.name ?? (typeof /** @type {any} */ (webBlob).name === 'string' ? /** @type {any} */ (webBlob).name : 'attachment.bin'),
    mime: opts.mime ?? (webBlob.type || 'application/octet-stream'),
    size: webBlob.size,
    sha256: opts.sha256,
    encoding: opts.encoding ?? 'identity',
    meta: opts.meta,
    async readSlice(offset, length) {
      const buf = await webBlob.slice(offset, offset + length).arrayBuffer();
      return new Uint8Array(buf);
    },
  };
}

/** Create a streaming BlobInput from a generic random-access slice reader (e.g., Node fs.FileHandle). */
export function blobFromSliceReader(opts) {
  return {
    role: opts.role,
    name: opts.name,
    mime: opts.mime ?? 'application/octet-stream',
    size: opts.size,
    sha256: opts.sha256,
    encoding: opts.encoding ?? 'identity',
    meta: opts.meta,
    readSlice: opts.readSlice,
  };
}

/**
 * Convenience helper for small in-memory payloads/tests. Avoid for large videos on mobile/browser.
 * @param {Uint8Array} bytes
 * @param {{ role: string, name: string, mime?: string, sha256?: string, encoding?: 'identity'|'gzip'|'zstd', meta?: Record<string, unknown> }} opts
 */
export function blobFromBytes(bytes, opts) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return {
    role: opts.role,
    name: opts.name,
    mime: opts.mime ?? 'application/octet-stream',
    size: buf.length,
    sha256: opts.sha256,
    encoding: opts.encoding ?? 'identity',
    meta: opts.meta,
    async readSlice(offset, length) {
      return buf.subarray(offset, Math.min(offset + length, buf.length));
    },
  };
}

/**
 * Create a constant-memory O(1)-RAM streaming BlobInput backed by a local file on Node.js / Electron / Bun / Deno.
 * @param {string} filePath
 * @param {{ role?: string, name?: string, mime?: string, sha256?: string, encoding?: 'identity'|'gzip'|'zstd', meta?: Record<string, unknown> }} [opts]
 */
export async function blobFromNodeFile(filePath, opts = {}) {
  const { fs, path } = await loadNodeFs();
  let st;
  try {
    st = await fs.stat(filePath);
  } catch (err) {
    throw new SyncError(ErrorCode.ERR_STORAGE_IO, `stat blob file failed: ${err.message}`, { cause: err });
  }
  if (!st.isFile()) {
    throw new SyncError(ErrorCode.ERR_STORAGE_IO, 'blob source path must be a regular file');
  }
  const size = st.size;
  return {
    role: opts.role ?? 'file',
    name: opts.name ?? path.basename(filePath),
    mime: opts.mime ?? 'application/octet-stream',
    size,
    sha256: opts.sha256,
    encoding: opts.encoding ?? 'identity',
    meta: opts.meta,
    async readSlice(offset, length) {
      if (length <= 0) return new Uint8Array(0);
      const fh = await fs.open(filePath, 'r');
      try {
        const out = new Uint8Array(length);
        let readTotal = 0;
        while (readTotal < length) {
          const { bytesRead } = await fh.read(out, readTotal, length - readTotal, offset + readTotal);
          if (bytesRead === 0) break;
          readTotal += bytesRead;
        }
        return readTotal === length ? out : out.subarray(0, readTotal);
      } finally {
        await fh.close().catch(() => {});
      }
    },
  };
}

/**
 * Create a secure Node.js disk-streaming `createBlobSink` factory:
 * streams decrypted chunks to an exclusive 0600 `.part` file, `fsync`s before finish, avoids clobbering existing
 * files (`name_1.ext`), retries atomic rename on Windows AV locks, and unlinks partial files on `abort()` or failure.
 * @param {string} dirPath
 */
export function createNodeFileBlobSink(dirPath) {
  if (typeof dirPath !== 'string' || !dirPath.trim()) {
    throw new SyncError(ErrorCode.ERR_STORAGE_IO, 'createNodeFileBlobSink requires a non-empty directory path');
  }
  return async (blobDesc) => {
    const { fs, path } = await loadNodeFs();
    try {
      const st = await fs.lstat(dirPath);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new SyncError(ErrorCode.ERR_STORAGE_IO, 'output directory must be a real directory, not a symlink');
      }
    } catch (err) {
      if (err instanceof SyncError) throw err;
      if (err?.code !== 'ENOENT') {
        throw new SyncError(ErrorCode.ERR_STORAGE_IO, `lstat output dir failed: ${err.message}`, { cause: err });
      }
      await fs.mkdir(dirPath, { recursive: true, mode: 0o700 });
    }

    const baseSafe = sanitizeFileName(blobDesc?.name || 'attachment.bin');
    const tmpPath = path.join(dirPath, `.synctool-recv-${process.pid}-${bytesToHex(randomBytes(8))}.part`);
    const fh = await fs.open(tmpPath, 'wx', 0o600);
    let closed = false;
    let bytesWritten = 0;

    return {
      async write(chunk) {
        const view = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
        let written = 0;
        while (written < view.byteLength) {
          const { bytesWritten: n } = await fh.write(view, written, view.byteLength - written);
          if (!n) throw new SyncError(ErrorCode.ERR_STORAGE_IO, 'short write to partial blob file');
          written += n;
        }
        bytesWritten += view.byteLength;
      },
      async finish() {
        try {
          await fh.sync();
          await fh.close();
          closed = true;

          const dot = baseSafe.lastIndexOf('.');
          const stem = dot > 0 ? baseSafe.slice(0, dot) : baseSafe;
          const ext = dot > 0 ? baseSafe.slice(dot) : '';

          let finalPath = null;
          let finalName = baseSafe;
          for (let suffix = 0; suffix < 10_000; suffix++) {
            const candidateName = suffix === 0 ? baseSafe : `${stem}_${suffix}${ext}`;
            const candidatePath = path.join(dirPath, candidateName);
            try {
              await fs.lstat(candidatePath);
            } catch (err) {
              if (err?.code === 'ENOENT') {
                finalName = candidateName;
                finalPath = candidatePath;
                break;
              }
              throw new SyncError(ErrorCode.ERR_STORAGE_IO, `lstat output target failed: ${err.message}`, { cause: err });
            }
          }
          if (!finalPath) {
            throw new SyncError(ErrorCode.ERR_STORAGE_IO, 'unable to allocate non-clobbering filename in output directory');
          }

          await renameWithWindowsRetry(fs, tmpPath, finalPath, 5);
          await fs.chmod(finalPath, 0o600).catch(() => {});
          return { path: finalPath, safeName: finalName, bytesWritten };
        } catch (err) {
          if (!closed) {
            closed = true;
            await fh.close().catch(() => {});
          }
          await fs.unlink(tmpPath).catch(() => {});
          if (err instanceof SyncError) throw err;
          throw new SyncError(ErrorCode.ERR_STORAGE_IO, `finalize received blob file failed: ${err.message}`, { cause: err });
        }
      },
      async abort() {
        if (!closed) {
          closed = true;
          await fh.close().catch(() => {});
        }
        await fs.unlink(tmpPath).catch(() => {});
      },
    };
  };
}

/** @param {any} blobInput */
export async function computeBlobSha256(blobInput) {
  if (blobInput.sha256) return blobInput.sha256;
  const hasher = new StreamingSha256();
  let offset = 0;
  while (offset < blobInput.size) {
    const len = Math.min(CHUNK_PLAINTEXT_MAX, blobInput.size - offset);
    const slice = await blobInput.readSlice(offset, len);
    if (slice.length !== len) {
      throw new SyncError(ErrorCode.ERR_STORAGE_IO, `short read on blob "${blobInput.name}" at offset ${offset}`);
    }
    hasher.update(slice);
    offset += len;
  }
  return hasher.digestHex();
}

/**
 * Read an HTTP response body into Uint8Array with a strict maximum byte ceiling (cancels stream immediately on overflow).
 * @param {any} res
 * @param {number} maxBytes
 * @param {string} [limitCode]
 * @param {string} [limitMessage]
 * @returns {Promise<Uint8Array>}
 */
export async function readResponseBytesWithLimit(
  res,
  maxBytes,
  limitCode = ErrorCode.ERR_CHUNK_TOO_LARGE,
  limitMessage = 'relay response exceeded maximum byte budget',
) {
  if (res?.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    let completed = false;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) {
          completed = true;
          break;
        }
        const part = value instanceof Uint8Array ? value : new Uint8Array(value);
        total += part.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new SyncError(limitCode, limitMessage);
        }
        chunks.push(part);
      }
      return chunks.length === 1 ? chunks[0] : concatBytes(...chunks);
    } finally {
      if (!completed) {
        await reader.cancel().catch(() => {});
      }
      reader.releaseLock();
    }
  }
  const bytes = new Uint8Array(await res.arrayBuffer());
  if (bytes.byteLength > maxBytes) {
    throw new SyncError(limitCode, limitMessage);
  }
  return bytes;
}

/**
 * Read an HTTP response body as UTF-8 text with a strict byte ceiling.
 * @param {any} res
 * @param {number} [maxBytes]
 * @returns {Promise<string>}
 */
export async function readResponseTextWithLimit(res, maxBytes = 4 * 1024 * 1024) {
  if (res?.body && typeof res.body.getReader === 'function') {
    const bytes = await readResponseBytesWithLimit(
      res,
      maxBytes,
      ErrorCode.ERR_BAD_REQUEST,
      `relay control response exceeded ${maxBytes} byte limit`,
    );
    return utf8Decode(bytes);
  }
  const txt = await res.text();
  if (utf8Encode(txt).byteLength > maxBytes) {
    throw new SyncError(ErrorCode.ERR_BAD_REQUEST, `relay control response exceeded ${maxBytes} byte limit`);
  }
  return txt;
}
