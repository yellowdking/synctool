// Internal room signaling & SSE / long-poll waitRoomMessage engine.
// Part of synctool v1 zero-dependency cross-platform client.

import { b64uToBytes, bytesToB64u, utf8Decode, utf8Encode, zeroBytes } from './crypto.js';
import { ErrorCode, SyncError, isAuthError, isSecurityAlert, isVersionMismatch } from './envelope.js';
import {
  DEFAULT_HANDSHAKE_TIMEOUT_MS,
  DEFAULT_SSE_IDLE_TIMEOUT_MS,
  computeRetryBackoffMs,
  createTimeoutSignal,
  iterateSSE,
  linkAbortSignals,
  sleepWithSignal,
} from './client_transport.js';

export async function closeRoom(client, roomId, roomToken, reason) {
  if (!roomId || !roomToken) return;
  const { signal: timeoutSig, cleanup } = createTimeoutSignal(5_000);
  try {
    await client._signedRequest({
      method: 'POST',
      path: `/v1/rooms/${roomId}/close`,
      roomToken,
      jsonBody: { reason },
      signal: timeoutSig,
    });
  } catch {
    // Best-effort cleanup on abort/burn
  } finally {
    cleanup();
  }
}

export async function burnOrCloseRoomOnError(client, roomId, roomToken, err, signal) {
  if (!roomId || !roomToken) return;
  if (signal?.aborted || (err instanceof SyncError && err.code === ErrorCode.ERR_CANCELLED)) {
    await closeRoom(client, roomId, roomToken, 'cancelled');
    return;
  }
  if (
    err instanceof SyncError &&
    (err.code === ErrorCode.ERR_ROOM_BURNED ||
      err.code === ErrorCode.ERR_HANDSHAKE_TIMEOUT ||
      err.code === ErrorCode.ERR_NOT_FOUND)
  ) {
    return;
  }
  await closeRoom(client, roomId, roomToken, 'verify_failed');
}

export async function postRoomMessage(client, roomId, roomToken, kind, payloadObjOrBytes, signal) {
  const raw = payloadObjOrBytes instanceof Uint8Array
    ? payloadObjOrBytes
    : utf8Encode(JSON.stringify(payloadObjOrBytes));
  const res = await client._signedRequest({
    method: 'POST',
    path: `/v1/rooms/${roomId}/messages`,
    roomToken,
    jsonBody: { kind, msg_b64: bytesToB64u(raw) },
    signal,
  });
  return res.json();
}

export function parseHandshakeJsonB64(msgB64, label) {
  try {
    return JSON.parse(utf8Decode(b64uToBytes(msgB64)));
  } catch (err) {
    throw new SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, `malformed ${label} handshake message`, { cause: err });
  }
}

export function decodeHandshakeFieldB64(str, expectedLen, label) {
  if (typeof str !== 'string') {
    throw new SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, `missing ${label} in handshake message`);
  }
  let raw;
  try {
    raw = b64uToBytes(str);
  } catch (err) {
    throw new SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, `invalid base64url ${label} in handshake message`, { cause: err });
  }
  if (raw.length !== expectedLen) {
    zeroBytes(raw);
    throw new SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, `${label} must be ${expectedLen} bytes, got ${raw.length}`);
  }
  return raw;
}

/**
 * Wait for the next room message matching predicate via SSE (with 60s idle read timeout, 90s reconnect,
 * immediate security/auth error rethrow, and jittered 250ms..5s backoff poll fallback).
 */
export async function waitRoomMessage(
  client,
  roomId,
  roomToken,
  sinceSeq,
  predicate,
  { timeoutMs = DEFAULT_HANDSHAKE_TIMEOUT_MS, preferPoll = false, signal } = {},
) {
  const { signal: effectiveSignal, cleanup: cleanupSignal } = linkAbortSignals(
    signal,
    client._closeController?.signal,
  );
  const deadline = Date.now() + timeoutMs;
  let cursor = sinceSeq;
  let usePoll = preferPoll;
  let retryAttempt = 0;

  try {
    while (Date.now() < deadline) {
      if (effectiveSignal?.aborted) throw new SyncError(ErrorCode.ERR_CANCELLED, 'operation cancelled');
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) break;
      const remainingSec = Math.max(1, Math.min(20, Math.ceil(remainingMs / 1000)));
      const mode = usePoll ? 'poll' : 'sse';
      const query = usePoll
        ? `/v1/rooms/${roomId}/events?since=${cursor}&mode=poll&wait_sec=${remainingSec}`
        : `/v1/rooms/${roomId}/events?since=${cursor}&mode=sse`;

      const { signal: iterSignal, cleanup: cleanupIter } = createTimeoutSignal(
        Math.max(250, remainingMs),
        effectiveSignal,
      );

      const reqStartMs = Date.now();
      try {
        const res = await client._signedRequest({ method: 'GET', path: query, roomToken, signal: iterSignal });
        if (mode === 'poll') {
          const data = await res.json();
          retryAttempt = 0;
          if (data.state === 'burned') {
            throw new SyncError(ErrorCode.ERR_ROOM_BURNED, `room burned: ${data.reason || 'verify_failed'}`);
          }
          for (const msg of data.messages || []) {
            cursor = Math.max(cursor, msg.seq);
            if (predicate(msg)) return { msg, seq: cursor };
          }
          if (data.state === 'closed') {
            throw new SyncError(ErrorCode.ERR_HANDSHAKE_TIMEOUT, `room closed before expected message: ${data.reason || ''}`);
          }
        } else {
          let cleanlyRotated = false;
          for await (const ev of iterateSSE(res.body, iterSignal, { idleTimeoutMs: DEFAULT_SSE_IDLE_TIMEOUT_MS })) {
            retryAttempt = 0;
            if (ev.event === 'burned') {
              throw new SyncError(ErrorCode.ERR_ROOM_BURNED, `room burned: ${ev.data}`);
            }
            if (ev.event === 'closed') {
              throw new SyncError(ErrorCode.ERR_HANDSHAKE_TIMEOUT, `room closed: ${ev.data}`);
            }
            if (ev.event === 'reconnect') {
              cleanlyRotated = true;
              try {
                const parsed = JSON.parse(ev.data);
                if (typeof parsed.since === 'number') cursor = Math.max(cursor, parsed.since);
              } catch { /* ignore */ }
              break;
            }
            if (ev.event === 'message' && ev.data) {
              const msg = JSON.parse(ev.data);
              if (typeof msg.seq === 'number') cursor = Math.max(cursor, msg.seq);
              if (predicate(msg)) {
                return { msg, seq: cursor };
              }
            }
          }
          if (effectiveSignal?.aborted) {
            throw new SyncError(ErrorCode.ERR_CANCELLED, 'operation cancelled');
          }
          // Prevent 0ms spin if SSE returned immediate EOF without a `reconnect` event.
          if (!cleanlyRotated && Date.now() - reqStartMs < 500 && Date.now() < deadline) {
            const left = deadline - Date.now();
            if (left > 0) {
              await sleepWithSignal(computeRetryBackoffMs(retryAttempt++, null, left), effectiveSignal);
            }
          }
        }
      } catch (err) {
        if (effectiveSignal?.aborted) throw new SyncError(ErrorCode.ERR_CANCELLED, 'operation cancelled', { cause: err });
        if (
          isAuthError(err) ||
          isSecurityAlert(err) ||
          isVersionMismatch(err) ||
          (err instanceof SyncError &&
            (err.code === ErrorCode.ERR_NOT_FOUND ||
              err.code === ErrorCode.ERR_HANDSHAKE_TIMEOUT ||
              err.code === ErrorCode.ERR_ROOM_BUSY ||
              err.code === ErrorCode.ERR_INVALID_STATE))
        ) {
          throw err;
        }
        if (Date.now() >= deadline) {
          throw new SyncError(ErrorCode.ERR_HANDSHAKE_TIMEOUT, 'timed out waiting for peer handshake message', {
            retryable: true,
            cause: err,
          });
        }
        const switchedFromSSE = !usePoll;
        usePoll = true;
        const left = deadline - Date.now();
        if (left <= 0) break;
        if (!switchedFromSSE || retryAttempt > 0) {
          await sleepWithSignal(computeRetryBackoffMs(retryAttempt, err, left), effectiveSignal);
        }
        retryAttempt++;
      } finally {
        cleanupIter();
      }
    }
    throw new SyncError(ErrorCode.ERR_HANDSHAKE_TIMEOUT, 'handshake wait timed out', { retryable: true });
  } finally {
    cleanupSignal();
  }
}
