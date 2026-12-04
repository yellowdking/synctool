// Internal SSE/long-poll mailbox inbox watcher with self-healing 404 scope="mailbox" & bounded dedup.
// Part of synctool v1 zero-dependency cross-platform client.

import { ErrorCode, SyncError, isAuthError, isSecurityAlert, isVersionMismatch } from './envelope.js';
import {
  BoundedIdSet,
  DEFAULT_SSE_IDLE_TIMEOUT_MS,
  computeRetryBackoffMs,
  iterateSSE,
  linkAbortSignals,
  sleepWithSignal,
} from './client_transport.js';

export function isMailboxNotFoundError(err) {
  return err instanceof SyncError && err.code === ErrorCode.ERR_NOT_FOUND && err.details?.scope === 'mailbox';
}

/**
 * Watch mailbox events via SSE (with 60s idle read timeout, `since_ts - 1` same-second safety,
 * 4096-entry FIFO `item_id` dedup, immediate TLS/Auth error rethrow, and 250ms..5s jittered backoff).
 */
export async function watchInboxImpl(client, { onItem, preferPoll = false, sinceTs, signal }) {
  const { signal: effectiveSignal, cleanup } = linkAbortSignals(signal, client._closeController?.signal);
  try {
    const mb = await client.getMailboxIdentity();
    let highWaterTs = typeof sinceTs === 'number'
      ? Math.max(0, Math.floor(sinceTs))
      : Math.max(0, client._authNowSec());
    let usePoll = preferPoll;
    let pollCyclesSinceFallback = 0;
    let retryAttempt = 0;
    let healed404 = false;
    const seenItemIds = new BoundedIdSet(4096);

    while (!effectiveSignal?.aborted) {
      const querySinceTs = Math.max(0, highWaterTs - 1);
      const path = usePoll
        ? `/v1/mailboxes/${mb.mailboxId}/events?mode=poll&wait_sec=20&since_ts=${querySinceTs}`
        : `/v1/mailboxes/${mb.mailboxId}/events?mode=sse&since_ts=${querySinceTs}`;
      const reqStartMs = Date.now();

      try {
        const res = await client._signedRequest({
          method: 'GET',
          path,
          signMailbox: true,
          mailboxId: mb.mailboxId,
          signal: effectiveSignal,
        });
        healed404 = false;
        if (usePoll) {
          const data = await res.json();
          retryAttempt = 0;
          for (const item of data.items || []) {
            if (typeof item.created_at === 'number') highWaterTs = Math.max(highWaterTs, item.created_at);
            if (item.item_id && seenItemIds.has(item.item_id)) continue;
            if (item.item_id) seenItemIds.add(item.item_id);
            await onItem(item);
          }
          if (typeof data.server_ts === 'number') highWaterTs = Math.max(highWaterTs, data.server_ts);
          if (!preferPoll) {
            pollCyclesSinceFallback++;
            if (pollCyclesSinceFallback >= 3) {
              usePoll = false;
              pollCyclesSinceFallback = 0;
            }
          }
        } else {
          let cleanlyRotated = false;
          for await (const ev of iterateSSE(res.body, effectiveSignal, { idleTimeoutMs: DEFAULT_SSE_IDLE_TIMEOUT_MS })) {
            retryAttempt = 0;
            if (ev.event === 'reconnect') {
              cleanlyRotated = true;
              break;
            }
            if (ev.event === 'new_item' && ev.data) {
              let item;
              try {
                item = JSON.parse(ev.data);
              } catch {
                continue;
              }
              if (typeof item.created_at === 'number') highWaterTs = Math.max(highWaterTs, item.created_at);
              if (item.item_id && seenItemIds.has(item.item_id)) continue;
              if (item.item_id) seenItemIds.add(item.item_id);
              await onItem(item);
            }
          }
          if (!cleanlyRotated && Date.now() - reqStartMs < 500 && !effectiveSignal?.aborted) {
            await sleepWithSignal(computeRetryBackoffMs(retryAttempt++), effectiveSignal);
          }
        }
      } catch (err) {
        if (effectiveSignal?.aborted || (err instanceof SyncError && err.code === ErrorCode.ERR_CANCELLED)) return;
        if (isMailboxNotFoundError(err) && !healed404) {
          healed404 = true;
          await client.syncMailbox({ signal: effectiveSignal });
          continue;
        }
        if (
          isAuthError(err) ||
          isSecurityAlert(err) ||
          isVersionMismatch(err) ||
          (err instanceof SyncError && (err.code === ErrorCode.ERR_SPOOL_DISABLED || err.code === ErrorCode.ERR_NOT_FOUND))
        ) {
          throw err;
        }
        usePoll = true;
        pollCyclesSinceFallback = 0;
        await sleepWithSignal(computeRetryBackoffMs(retryAttempt++, err), effectiveSignal);
      }
    }
  } finally {
    cleanup();
  }
}
