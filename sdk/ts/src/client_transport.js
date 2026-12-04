// Internal transport, AbortSignal/timeout helpers, Node TLS 1.3 Multi-Pin SPKI Pinning & SSE parser.
// Part of synctool v1 zero-dependency cross-platform client.

import { isNodeRuntime, loadNodeNet } from '#node-platform';
import { concatBytes, constantTimeEqual, hexToBytes, utf8Encode } from './crypto.js';
import { ErrorCode, SyncError, isBareIP, normalizeSpkiPins } from './envelope.js';
import {
  DEFAULT_MAX_IN_MEMORY_BLOB_BYTES,
  StreamingSha256,
  blobFromBytes,
  blobFromNodeFile,
  blobFromSliceReader,
  blobFromWebBlob,
  computeBlobSha256,
  createNodeFileBlobSink,
  readResponseBytesWithLimit,
  readResponseTextWithLimit,
} from './client_io.js';

export {
  DEFAULT_MAX_IN_MEMORY_BLOB_BYTES,
  StreamingSha256,
  blobFromBytes,
  blobFromNodeFile,
  blobFromSliceReader,
  blobFromWebBlob,
  computeBlobSha256,
  createNodeFileBlobSink,
  isNodeRuntime,
  readResponseBytesWithLimit,
  readResponseTextWithLimit,
};

export const DEFAULT_HANDSHAKE_TIMEOUT_MS = 180_000;
export const DEFAULT_SSE_IDLE_TIMEOUT_MS = 60_000;
const TLS_HANDSHAKE_TIMEOUT_MS = 30_000;

// ============================================================================
// Backoff, Abort-Aware Sleep, Linked Signals & Bounded FIFO Dedup Ring
// ============================================================================

/** Bounded O(1) FIFO insertion-ordered deduplication set. */
export class BoundedIdSet {
  /** @param {number} [capacity=4096] */
  constructor(capacity = 4096) {
    this._cap = capacity;
    /** @type {Set<string>} */
    this._set = new Set();
  }

  /** @param {string} id */
  has(id) {
    return this._set.has(id);
  }

  /** @param {string} id */
  add(id) {
    if (!id) return;
    if (this._set.has(id)) return;
    if (this._set.size >= this._cap) {
      const oldest = this._set.values().next().value;
      if (oldest !== undefined) this._set.delete(oldest);
    }
    this._set.add(id);
  }
}

/**
 * Link two optional AbortSignals without leaking listeners; caller MUST invoke `cleanup()` in `finally`.
 * @param {AbortSignal | undefined} primary
 * @param {AbortSignal | undefined} secondary
 * @returns {{ signal: AbortSignal | undefined, cleanup: () => void }}
 */
export function linkAbortSignals(primary, secondary) {
  if (!primary) return { signal: secondary, cleanup: () => {} };
  if (!secondary) return { signal: primary, cleanup: () => {} };
  const ctrl = new AbortController();
  if (primary.aborted || secondary.aborted) {
    ctrl.abort();
    return { signal: ctrl.signal, cleanup: () => {} };
  }
  const onAbort = () => ctrl.abort();
  primary.addEventListener('abort', onAbort, { once: true });
  secondary.addEventListener('abort', onAbort, { once: true });
  return {
    signal: ctrl.signal,
    cleanup: () => {
      primary.removeEventListener('abort', onAbort);
      secondary.removeEventListener('abort', onAbort);
    },
  };
}

/**
 * Create a bounded timeout AbortSignal linked to an optional outer signal, with deterministic `clearTimeout` cleanup.
 * @param {number} ms
 * @param {AbortSignal} [outerSignal]
 */
export function createTimeoutSignal(ms, outerSignal) {
  const ctrl = new AbortController();
  if (outerSignal?.aborted) {
    ctrl.abort();
    return { signal: ctrl.signal, cleanup: () => {} };
  }
  const onOuter = () => ctrl.abort();
  const timer = setTimeout(() => ctrl.abort(), ms);
  outerSignal?.addEventListener('abort', onOuter, { once: true });
  return {
    signal: ctrl.signal,
    cleanup: () => {
      clearTimeout(timer);
      outerSignal?.removeEventListener('abort', onOuter);
    },
  };
}

/**
 * Abort-aware sleep that cleans up timers/listeners immediately.
 * @param {number} ms
 * @param {AbortSignal} [signal]
 */
export function sleepWithSignal(ms, signal) {
  if (signal?.aborted) {
    return Promise.reject(new SyncError(ErrorCode.ERR_CANCELLED, 'operation cancelled'));
  }
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(new SyncError(ErrorCode.ERR_CANCELLED, 'operation cancelled'));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Compute jittered exponential backoff in `[250ms, 5000ms]`, honoring `retry_after_sec` when present.
 * @param {number} attempt
 * @param {any} [err]
 * @param {number} [maxMs]
 */
export function computeRetryBackoffMs(attempt, err = null, maxMs = 5_000) {
  const retryAfterSec = err instanceof SyncError && typeof err.details?.retry_after_sec === 'number'
    ? err.details.retry_after_sec
    : 0;
  const expBase = Math.min(5_000, 250 * (2 ** Math.min(Math.max(0, attempt), 5)));
  const jittered = Math.round(expBase * (0.8 + 0.4 * Math.random()));
  const desired = retryAfterSec > 0 ? Math.max(jittered, Math.round(retryAfterSec * 1000)) : jittered;
  return Math.max(1, Math.min(maxMs, desired));
}

// ============================================================================
// Node.js Strict TLS 1.3 Multi-Pin SPKI Transport (Keep-Alive Per-Client Pool)
// ============================================================================

/**
 * Create a reusable keep-alive `http.Agent` that enforces TLS 1.3 + leaf validity + constant-time
 * SPKI SHA-256 verification against `1..8` configured pins BEFORE transmitting 0 bytes of HTTP headers/tokens.
 * @param {string | string[]} expectedSpkiPins
 * @param {{ handshakeTimeoutMs?: number }} [options]
 */
export async function createNodePinnedAgent(expectedSpkiPins, options = {}) {
  const { http, tls, crypto } = await loadNodeNet();
  const handshakeTimeoutMs = options.handshakeTimeoutMs ?? TLS_HANDSHAKE_TIMEOUT_MS;
  const normalizedPins = normalizeSpkiPins(expectedSpkiPins, 'spkiPins');
  if (normalizedPins.length === 0) {
    throw new SyncError(ErrorCode.ERR_URI_INVALID, 'SPKI pinning requires at least one 64-hex pin');
  }
  const expectedPinDigests = normalizedPins.map((h) => hexToBytes(h));

  const agent = new http.Agent({
    keepAlive: true,
    maxSockets: 16,
    maxFreeSockets: 4,
    keepAliveMsecs: 30_000,
  });

  agent.on('free', (sock) => {
    sock.unref?.();
  });

  agent.createConnection = (connOpts, oncreate) => {
    const rawHost = String(connOpts.host || connOpts.hostname || '').replace(/^\[|\]$/g, '');
    const port = connOpts.port ? Number(connOpts.port) : 443;
    const sock = tls.connect({
      host: rawHost,
      port,
      servername: isBareIP(rawHost) ? undefined : rawHost,
      minVersion: 'TLSv1.3',
      rejectUnauthorized: false,
    });

    let handedOff = false;
    let hsTimer = null;

    const cleanupHandshake = () => {
      if (hsTimer) {
        clearTimeout(hsTimer);
        hsTimer = null;
      }
      sock.off('secureConnect', onSecureConnect);
      sock.off('error', onError);
    };

    const failHandshake = (err) => {
      if (handedOff) return;
      handedOff = true;
      cleanupHandshake();
      sock.destroy();
      oncreate(err);
    };

    const onSecureConnect = () => {
      if (handedOff) return;
      cleanupHandshake();
      try {
        const peerCert = sock.getPeerCertificate(true);
        if (!peerCert || !peerCert.raw || peerCert.raw.length === 0) {
          handedOff = true;
          sock.destroy();
          oncreate(new SyncError(ErrorCode.ERR_TLS_CERT_INVALID, 'relay presented empty TLS certificate'));
          return;
        }
        const x509 = new crypto.X509Certificate(peerCert.raw);
        const nowMs = Date.now();
        const validFromMs = Date.parse(x509.validFrom);
        const validToMs = Date.parse(x509.validTo);
        if (Number.isNaN(validFromMs) || Number.isNaN(validToMs) || nowMs < validFromMs || nowMs > validToMs) {
          handedOff = true;
          sock.destroy();
          oncreate(new SyncError(ErrorCode.ERR_TLS_CERT_INVALID, 'relay TLS leaf certificate is expired or not yet valid'));
          return;
        }
        const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
        const actualDigest = new Uint8Array(crypto.createHash('sha256').update(spkiDer).digest());
        // Constant-time scan across all configured SPKI pins (no early break).
        let matched = false;
        for (let i = 0; i < expectedPinDigests.length; i++) {
          if (constantTimeEqual(actualDigest, expectedPinDigests[i])) {
            matched = true;
          }
        }
        if (!matched) {
          handedOff = true;
          sock.destroy();
          oncreate(new SyncError(ErrorCode.ERR_TLS_PIN_MISMATCH, 'relay TLS SPKI SHA-256 pin mismatch'));
          return;
        }
        handedOff = true;
        oncreate(null, sock);
      } catch (err) {
        handedOff = true;
        sock.destroy();
        const syncErr = err instanceof SyncError
          ? err
          : new SyncError(ErrorCode.ERR_TLS_CERT_INVALID, `TLS SPKI verification error: ${err.message}`, { cause: err });
        oncreate(syncErr);
      }
    };

    const onError = (err) => {
      const mapped = err instanceof SyncError
        ? err
        : new SyncError(ErrorCode.ERR_RELAY_UNREACHABLE, `TLS connect failed: ${err.message}`, {
            retryable: true,
            cause: err,
          });
      failHandshake(mapped);
    };

    hsTimer = setTimeout(() => {
      failHandshake(new SyncError(ErrorCode.ERR_RELAY_UNREACHABLE, 'TLS handshake timed out', { retryable: true }));
    }, handshakeTimeoutMs);

    sock.once('secureConnect', onSecureConnect);
    sock.once('error', onError);
    // Return undefined so http.Agent waits for async oncreate() strictly after pin verification!
    return undefined;
  };

  return agent;
}

/**
 * Execute an HTTPS request in Node.js with strict TLS 1.3 + leaf cert validity + Multi-Pin SPKI SHA-256 Pinning.
 */
export async function nodePinnedFetch(urlStr, init, expectedSpkiPins, sharedAgent = null) {
  if (init?.signal?.aborted) {
    throw new SyncError(ErrorCode.ERR_CANCELLED, 'request aborted');
  }

  const { http, stream } = await loadNodeNet();
  const u = new URL(urlStr);
  const hostname = u.hostname.replace(/^\[|\]$/g, '');
  const port = u.port ? Number(u.port) : 443;

  const ownedAgent = sharedAgent ? null : await createNodePinnedAgent(expectedSpkiPins);
  const pinnedAgent = sharedAgent || ownedAgent;

  return new Promise((resolve, reject) => {
    let settled = false;
    let cleanupAbort = null;

    const fail = (err) => {
      if (!settled) {
        settled = true;
        cleanupAbort?.();
        if (ownedAgent) ownedAgent.destroy();
        reject(err);
      }
    };

    const headers = {};
    if (init?.headers) {
      for (const [k, v] of Object.entries(init.headers)) {
        if (v !== undefined && v !== null) headers[k] = String(v);
      }
    }
    const body = init?.body instanceof Uint8Array ? init.body : init?.body ? utf8Encode(String(init.body)) : null;
    if (body && !headers['Content-Length'] && !headers['content-length']) {
      headers['Content-Length'] = String(body.byteLength);
    }

    const req = http.request(
      {
        hostname,
        port,
        path: u.pathname + u.search,
        method: init?.method || 'GET',
        headers,
        agent: pinnedAgent,
      },
      (res) => {
        if (settled) {
          res.resume();
          return;
        }
        settled = true;
        if (cleanupAbort) {
          res.once('close', cleanupAbort);
        }
        if (ownedAgent) {
          res.once('close', () => ownedAgent.destroy());
        }
        const headerMap = new Map();
        for (const [k, v] of Object.entries(res.headers)) {
          headerMap.set(k.toLowerCase(), Array.isArray(v) ? v.join(', ') : String(v ?? ''));
        }
        const webBody = stream.Readable.toWeb(res);
        resolve({
          status: res.statusCode ?? 0,
          headers: {
            get(name) {
              return headerMap.get(String(name).toLowerCase()) ?? null;
            },
          },
          body: webBody,
          async arrayBuffer() {
            const reader = webBody.getReader();
            const chunks = [];
            let completed = false;
            try {
              while (true) {
                const { value, done } = await reader.read();
                if (done) {
                  completed = true;
                  break;
                }
                chunks.push(value instanceof Uint8Array ? value : new Uint8Array(value));
              }
            } finally {
              if (!completed) {
                await reader.cancel().catch(() => {});
              }
              reader.releaseLock();
            }
            const joined = concatBytes(...chunks);
            return joined.buffer.slice(joined.byteOffset, joined.byteOffset + joined.byteLength);
          },
          async text() {
            const ab = await this.arrayBuffer();
            return new TextDecoder().decode(new Uint8Array(ab));
          },
          async json() {
            return JSON.parse(await this.text());
          },
        });
      },
    );

    req.on('error', (err) => {
      if (err instanceof SyncError) {
        fail(err);
      } else {
        fail(new SyncError(ErrorCode.ERR_RELAY_UNREACHABLE, `relay request failed: ${err.message}`, { retryable: true, cause: err }));
      }
    });

    req.once('socket', (sock) => {
      sock.ref?.();
    });

    const onAbort = () => {
      const err = new SyncError(ErrorCode.ERR_CANCELLED, 'request aborted');
      req.destroy(err);
      fail(err);
    };
    if (init?.signal) {
      cleanupAbort = () => {
        init.signal.removeEventListener('abort', onAbort);
        cleanupAbort = null;
      };
      if (init.signal.aborted) {
        onAbort();
        return;
      }
      init.signal.addEventListener('abort', onAbort, { once: true });
      req.once('close', cleanupAbort);
    }

    if (body) req.write(body);
    req.end();
  });
}

// ============================================================================
// Standard SSE Line Parser with Rolling 60s Idle Read Timeout & Signal Abort
// ============================================================================

export async function* iterateSSE(readableStream, signal, options = {}) {
  if (!readableStream) return;
  const idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_SSE_IDLE_TIMEOUT_MS;
  const reader = readableStream.getReader();
  const decoder = new TextDecoder('utf-8');
  let buffer = '';
  let eventName = 'message';
  let dataLines = [];
  let lastId = '';

  const flush = () => {
    if (dataLines.length === 0) return null;
    const ev = { event: eventName || 'message', data: dataLines.join('\n'), id: lastId };
    eventName = 'message';
    dataLines = [];
    return ev;
  };

  const readWithIdleTimeout = () => {
    if (signal?.aborted) {
      return Promise.reject(new SyncError(ErrorCode.ERR_CANCELLED, 'operation cancelled'));
    }
    if (!idleTimeoutMs || idleTimeoutMs <= 0) {
      if (!signal) return reader.read();
      let onAbort = null;
      return Promise.race([
        reader.read(),
        new Promise((_, reject) => {
          onAbort = () => reject(new SyncError(ErrorCode.ERR_CANCELLED, 'operation cancelled'));
          signal.addEventListener('abort', onAbort, { once: true });
        }),
      ]).finally(() => {
        if (onAbort) signal.removeEventListener('abort', onAbort);
      });
    }
    let idleTimer = null;
    let onAbort = null;
    return Promise.race([
      reader.read(),
      new Promise((_, reject) => {
        idleTimer = setTimeout(() => {
          reject(new SyncError(ErrorCode.ERR_RELAY_UNREACHABLE, `SSE stream idle timeout (${idleTimeoutMs}ms)`, { retryable: true }));
        }, idleTimeoutMs);
        if (signal) {
          onAbort = () => reject(new SyncError(ErrorCode.ERR_CANCELLED, 'operation cancelled'));
          signal.addEventListener('abort', onAbort, { once: true });
        }
      }),
    ]).finally(() => {
      if (idleTimer) clearTimeout(idleTimer);
      if (onAbort && signal) signal.removeEventListener('abort', onAbort);
    });
  };

  try {
    while (!signal?.aborted) {
      const { value, done } = await readWithIdleTimeout();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let nl;
      while ((nl = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, nl).replace(/\r$/, '');
        buffer = buffer.slice(nl + 1);
        if (line === '') {
          const ev = flush();
          if (ev) yield ev;
        } else if (line.startsWith(':')) {
          // comment / heartbeat (: ping) — resets idle timer automatically!
        } else if (line.startsWith('event:')) {
          eventName = line.slice(6).trim();
        } else if (line.startsWith('data:')) {
          dataLines.push(line.slice(5).trimStart());
        } else if (line.startsWith('id:')) {
          lastId = line.slice(3).trim();
        }
      }
    }
    const tail = flush();
    if (tail) yield tail;
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
