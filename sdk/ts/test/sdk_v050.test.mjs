import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { getEventListeners } from 'node:events';
import fs from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

import {
  DEFAULT_SEEN_MAX_CAPACITY,
  DEFAULT_SEEN_MIN_CAPACITY,
  ErrorCode,
  MemoryKeyStore,
  NodeFileKeyStore,
  SyncClient,
  SyncError,
  aesGcmOpen,
  aesGcmSeal,
  blobFromBytes,
  bytesToHex,
  createNodeFileBlobSink,
  ed25519KeyPairFromSeed,
  ed25519Sign,
  ed25519Verify,
  hkdfDerive,
  hkdfExpand,
  hkdfExtract,
  hmacSha256,
  readU32be,
  readU64be,
  sha256,
  u32be,
  u64be,
  utf8Encode,
  x25519KeyPairFromSk,
  x25519SharedSecret,
} from '../src/index.js';
import {
  createNodePinnedAgent,
  iterateSSE,
  nodePinnedFetch,
  readResponseBytesWithLimit,
} from '../src/client_transport.js';

function makeSubarrayView(bytes, lead = 17, trail = 23) {
  const backing = new Uint8Array(lead + bytes.length + trail);
  backing.fill(0xa5);
  backing.set(bytes, lead);
  return backing.subarray(lead, lead + bytes.length);
}

// ============================================================================
// 1. TypedArray Subarray Safety (byteOffset !== 0 & byteLength < buffer.byteLength)
// ============================================================================

test('v0.5.0 TypedArray subarray safety across WebCrypto, binary readers, BlobInput, and NodeFileBlobSink', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'synctool-v050-sub-'));
  try {
    const msg = utf8Encode('subarray-crypto-payload-0123456789');
    const msgView = makeSubarrayView(msg, 13, 19);
    const keyView = makeSubarrayView(crypto.randomBytes(32), 7, 11);
    const saltView = makeSubarrayView(crypto.randomBytes(16), 5, 9);
    const infoView = makeSubarrayView(utf8Encode('synctool-v1/subarray-test'), 3, 7);
    const nonceView = makeSubarrayView(crypto.randomBytes(12), 11, 5);
    const aadView = makeSubarrayView(utf8Encode('aad-view'), 9, 13);

    assert.deepEqual(await sha256(msgView), await sha256(msg));
    assert.deepEqual(await hmacSha256(keyView, msgView), await hmacSha256(new Uint8Array(keyView), msg));

    const prkView = await hkdfExtract(saltView, keyView);
    const prkCopy = await hkdfExtract(new Uint8Array(saltView), new Uint8Array(keyView));
    assert.deepEqual(prkView, prkCopy);

    const expView = await hkdfExpand(makeSubarrayView(prkView, 4, 8), infoView, 48);
    const derView = await hkdfDerive(saltView, keyView, infoView, 48);
    assert.deepEqual(expView, derView);

    const ct = await aesGcmSeal(keyView, nonceView, msgView, aadView);
    const pt = await aesGcmOpen(keyView, nonceView, makeSubarrayView(ct, 15, 17), aadView);
    assert.deepEqual(pt, msg);

    const edSeed = makeSubarrayView(crypto.randomBytes(32), 9, 5);
    const kp = await ed25519KeyPairFromSeed(edSeed);
    const sig = await ed25519Sign(edSeed, msgView);
    assert.equal(await ed25519Verify(makeSubarrayView(kp.publicKey, 3, 9), msgView, makeSubarrayView(sig, 6, 4)), true);

    const xSkA = makeSubarrayView(crypto.randomBytes(32), 5, 3);
    const xSkB = makeSubarrayView(crypto.randomBytes(32), 7, 11);
    const xA = await x25519KeyPairFromSk(xSkA);
    const xB = await x25519KeyPairFromSk(xSkB);
    assert.deepEqual(
      await x25519SharedSecret(xSkA, makeSubarrayView(xB.publicKey, 4, 6)),
      await x25519SharedSecret(xSkB, makeSubarrayView(xA.publicKey, 8, 2)),
    );

    assert.equal(readU32be(makeSubarrayView(u32be(0x12345678), 11, 13), 0), 0x12345678);
    assert.equal(readU64be(makeSubarrayView(u64be(9876543210123), 7, 9), 0), 9876543210123);

    const blob = blobFromBytes(msgView, { role: 'file', name: 'sub.bin' });
    assert.equal(blob.size, msg.length);
    assert.deepEqual(await blob.readSlice(3, 10), msg.subarray(3, 13));

    const sinkFactory = createNodeFileBlobSink(tmpDir);
    const sink = await sinkFactory({ name: 'sub.bin' });
    await sink.write(msgView.subarray(0, 10));
    await sink.write(msgView.subarray(10));
    const res = await sink.finish();
    assert.deepEqual(new Uint8Array(await fs.readFile(res.path)), msg);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

// ============================================================================
// 2. Socket, Timer, Reader & AbortSignal Leak Hardening
// ============================================================================

test('v0.5.0 nodePinnedFetch early-abort safety, listener cleanup & createNodePinnedAgent handshake timeout', async () => {
  // 2A. Already-aborted AbortSignal must NOT crash Node with unhandled ClientRequest 'error'
  const preAborted = new AbortController();
  preAborted.abort();
  await assert.rejects(
    () => nodePinnedFetch('https://127.0.0.1:1/v1/ping', { method: 'GET', signal: preAborted.signal }, 'a'.repeat(64)),
    (e) => e instanceof SyncError && e.code === ErrorCode.ERR_CANCELLED,
  );
  assert.equal(getEventListeners(preAborted.signal, 'abort').length, 0);

  // 2B. createNodePinnedAgent handshake timeout rejects cleanly instead of hanging forever
  const serverSockets = new Set();
  const silentTcp = net.createServer((sock) => {
    serverSockets.add(sock);
    sock.on('close', () => serverSockets.delete(sock));
  });
  await new Promise((r) => silentTcp.listen(0, '127.0.0.1', r));
  const silentPort = silentTcp.address().port;
  const fastAgent = await createNodePinnedAgent('a'.repeat(64), { handshakeTimeoutMs: 60 });
  try {
    await assert.rejects(
      () => nodePinnedFetch(`https://127.0.0.1:${silentPort}/v1/ping`, { method: 'GET' }, 'a'.repeat(64), fastAgent),
      (e) => e instanceof SyncError && e.code === ErrorCode.ERR_RELAY_UNREACHABLE,
    );
  } finally {
    fastAgent.destroy();
    for (const s of serverSockets) s.destroy();
    await new Promise((r) => silentTcp.close(r));
  }

  // 2C. iterateSSE aborts immediately on signal, unlocks reader, and removes abort listeners
  const stalled = new ReadableStream({ start() {} });
  const sseCtrl = new AbortController();
  setTimeout(() => sseCtrl.abort(), 30);
  const t0 = Date.now();
  await assert.rejects(
    async () => {
      for await (const _ev of iterateSSE(stalled, sseCtrl.signal, { idleTimeoutMs: 30_000 })) {
        // unreachable
      }
    },
    (e) => e instanceof SyncError && e.code === ErrorCode.ERR_CANCELLED,
  );
  assert.ok(Date.now() - t0 < 1_000, 'iterateSSE must abort immediately rather than waiting 30s idle timeout');
  assert.equal(stalled.locked, false, 'ReadableStream lock must be released');
  assert.equal(getEventListeners(sseCtrl.signal, 'abort').length, 0, 'abort listener must not leak');
});

test('v0.5.0 SyncClient.close() aborts active watchInbox SSE immediately with zero listener leaks', async () => {
  const sseServer = http.createServer((req, res) => {
    if (req.url === '/v1/caps') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ proto_v: 1, spool: { enabled: true }, streaming: { enabled: true, blocks_per_chunk: 4 } }));
      return;
    }
    if (req.url?.includes('/events?mode=sse')) {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
      res.write(': ping\n\n');
      // Keep stream open indefinitely until client closes
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => sseServer.listen(0, '127.0.0.1', r));
  const { port } = sseServer.address();
  const userCtrl = new AbortController();
  const client = new SyncClient({
    relay: { origin: `http://127.0.0.1:${port}`, accessKey: 'K'.repeat(43) },
  });
  try {
    const started = Date.now();
    const watchP = client.watchInbox({ onItem: () => {}, signal: userCtrl.signal });
    setTimeout(() => { void client.close(); }, 60);
    await watchP;
    assert.ok(Date.now() - started < 2_000, 'client.close() must stop active watchInbox SSE immediately');
    assert.equal(getEventListeners(userCtrl.signal, 'abort').length, 0, 'caller signal listener must be cleaned up');
  } finally {
    await client.close();
    sseServer.closeAllConnections?.();
    await new Promise((r) => sseServer.close(r));
  }
});

// ============================================================================
// 3. Strict seenMsgIds Bounding & Bounded HTTP Stream Reader
// ============================================================================

test('v0.5.0 MemoryKeyStore & NodeFileKeyStore strictly bound seenMsgIds at seenMaxCapacity and advance watermark', async () => {
  assert.equal(DEFAULT_SEEN_MIN_CAPACITY, 4096);
  assert.equal(DEFAULT_SEEN_MAX_CAPACITY, 65536);

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'synctool-v050-seen-'));
  try {
    const mks = new MemoryKeyStore({ seenRetentionSec: 86400, seenMinCapacity: 4, seenMaxCapacity: 8 });
    const nks = new NodeFileKeyStore(tmpDir, { seenRetentionSec: 86400, seenMinCapacity: 4, seenMaxCapacity: 8 });

    const now = 1_764_300_000;
    for (let i = 0; i < 12; i++) {
      const id = i.toString(16).padStart(32, '0');
      await mks.markSeenMsgID(id, now + i, now + i);
      await nks.markSeenMsgID(id, now + i, now + i);
    }

    assert.equal(mks._seenMsgIds.size, 8);
    assert.equal(await mks.getReplayWatermark(), now + 3);
    assert.equal(await mks.hasSeenMsgID('0'.repeat(32)), false);
    assert.equal(await mks.hasSeenMsgID('b'.padStart(32, '0')), true);

    const reopened = new NodeFileKeyStore(tmpDir, { seenRetentionSec: 86400, seenMinCapacity: 4, seenMaxCapacity: 8 });
    assert.equal(await reopened.getReplayWatermark(), now + 3);
    assert.equal(await reopened.hasSeenMsgID('0'.repeat(32)), false);
    assert.equal(await reopened.hasSeenMsgID('b'.padStart(32, '0')), true);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('v0.5.0 readResponseBytesWithLimit cancels oversized stream immediately', async () => {
  let cancelled = false;
  let pushed = 0;
  const hugeStream = new ReadableStream({
    pull(controller) {
      pushed++;
      controller.enqueue(new Uint8Array(1024));
    },
    cancel() {
      cancelled = true;
    },
  });
  await assert.rejects(
    () => readResponseBytesWithLimit({ body: hugeStream }, 2048, ErrorCode.ERR_MANIFEST_INVALID, 'too big'),
    (e) => e instanceof SyncError && e.code === ErrorCode.ERR_MANIFEST_INVALID,
  );
  assert.equal(cancelled, true);
  assert.equal(pushed, 3);
  assert.equal(hugeStream.locked, false);
});

// ============================================================================
// 4. Cross-SDK Parity & Package Metadata (0.5.0, synctool-ts/1.0, 404 scope="mailbox")
// ============================================================================

test('v0.5.0 metadata (version 0.5.0, zero deps, synctool-ts/1.0 UA), tlsMode validation, and strict 404 scope="mailbox" heal', async () => {
  const pkgPath = path.resolve(import.meta.dirname, '../package.json');
  const pkg = JSON.parse(await fs.readFile(pkgPath, 'utf8'));
  assert.equal(pkg.version, '0.5.0');
  assert.deepEqual(pkg.dependencies, {});

  assert.throws(
    () => new SyncClient({ relay: { origin: 'https://sync.example.com:443', accessKey: 'K'.repeat(43), tlsMode: 'insecure' } }),
    (e) => e instanceof SyncError && e.code === ErrorCode.ERR_URI_INVALID,
  );

  // Verify X-Sync-Client == synctool-ts/1.0 and strict 404 scope="mailbox" vs scope="item"
  let seenUA = '';
  let syncCalls = 0;
  let returnScope = 'item';
  const client = new SyncClient({
    relay: { origin: 'https://sync.example.com:443', accessKey: 'K'.repeat(43) },
    fetchImpl: async (urlStr, init) => {
      seenUA = init.headers['X-Sync-Client'];
      const p = new URL(urlStr).pathname;
      if (init.method === 'PUT' && p.startsWith('/v1/mailboxes/')) {
        syncCalls++;
        return {
          status: 200,
          headers: { get: () => null },
          async text() { return '{}'; },
          async json() { return { mailbox_id: p.split('/')[3], registered: true, deposit_token_count: 0 }; },
        };
      }
      if (init.method === 'GET' && p.endsWith('/items')) {
        if (returnScope === 'mailbox' && syncCalls === 0) {
          const txt = JSON.stringify({ error: 'ERR_NOT_FOUND', scope: 'mailbox', retryable: false });
          return { status: 404, headers: { get: () => null }, async text() { return txt; } };
        }
        if (returnScope === 'item') {
          const txt = JSON.stringify({ error: 'ERR_NOT_FOUND', scope: 'item', retryable: false });
          return { status: 404, headers: { get: () => null }, async text() { return txt; } };
        }
        return {
          status: 200,
          headers: { get: () => null },
          async text() { return '{"items":[]}'; },
          async json() { return { items: [] }; },
        };
      }
      const txt = JSON.stringify({ error: 'ERR_NOT_FOUND', retryable: false });
      return { status: 404, headers: { get: () => null }, async text() { return txt; } };
    },
  });

  // Non-mailbox 404 MUST NOT trigger syncMailbox self-heal
  await assert.rejects(
    () => client.listInbox(),
    (e) => e instanceof SyncError && e.code === ErrorCode.ERR_NOT_FOUND,
  );
  assert.equal(seenUA, 'synctool-ts/1.0');
  assert.equal(syncCalls, 0);

  // scope="mailbox" 404 MUST trigger syncMailbox self-heal once and succeed
  returnScope = 'mailbox';
  const items = await client.listInbox();
  assert.deepEqual(items, []);
  assert.equal(syncCalls, 1);
  await client.close();
});
