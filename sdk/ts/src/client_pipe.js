// Internal Mode A zero-disk pipe transfers (Flow 1 OneShot + Flow 2 Direct).
// Part of synctool v1 zero-dependency cross-platform client.

import { formatRoomId, generateRoomId, normalizeRoomId } from './crockford.js';
import {
  CHUNK_CIPHERTEXT_MAX,
  PROTO_VERSION,
  b64uToBytes,
  bytesToB64u,
  computeDirectAckMac,
  constantTimeEqual,
  decryptPartBytes,
  deriveBlobPartKeys,
  deriveOneshotPart0Keys,
  derivePipeCtrlKeys,
  hexToBytes,
  openPaired0RTTHeader,
  openPipeCtrlFrame,
  sealPipeCtrlFrame,
  sha256,
  unpadManifest,
  utf8Decode,
  utf8Encode,
  verifyDirectAckMac,
  zeroBytes,
} from './crypto.js';
import {
  ErrorCode,
  MAX_ENCRYPTED_MANIFEST_BYTES,
  SyncError,
  formatPairURI,
  parsePairURI,
  validateManifest,
} from './envelope.js';
import { DEFAULT_HANDSHAKE_TIMEOUT_MS } from './client_transport.js';
import { burnOrCloseRoomOnError, closeRoom, postRoomMessage, runFlow1Initiator, runFlow1Responder, waitRoomMessage } from './client_pair.js';
import {
  assertValidBlobPartLayout,
  assertValidBlocksPerChunk,
  assertValidPart0Layout,
  calcSpeedBps,
  downloadBlobStreaming,
  getPipeChunkWithRetry,
  prepareParcel,
  putPipeChunkWithRetry,
  uploadPartStreaming,
} from './client_parcel.js';

export {
  assertValidBlobPartLayout,
  assertValidBlocksPerChunk,
  assertValidPart0Layout,
  calcSpeedBps,
  downloadBlobStreaming,
  prepareParcel,
  uploadPartStreaming,
};

// ============================================================================
// Flow 1: One-Shot Mode A Streaming Send / Receive
// ============================================================================

export async function startOneShotSendImpl(client, parcel, opts = {}) {
  const caps = await client.capabilities({ signal: opts.signal });
  const blocksPerChunk = caps.streaming.blocks_per_chunk;
  const prep = await prepareParcel(client, parcel, blocksPerChunk);
  let roomId = null;
  let roomToken = null;
  let hs = null;
  let part0Key = null;
  let part0NoncePrefix = null;
  let oneshotPrk = null;
  let ctrlKey = null;
  let ctrlNoncePrefix = null;
  let ctrlPrk = null;

  try {
    const hsRes = await runFlow1Initiator(client, {
      purpose: 'oneshot',
      mode: opts.mode ?? 1,
      includeRelay: opts.includeRelay ?? false,
      ttlSec: opts.ttlSec ?? 300,
      onOfferReady: opts.onOfferReady,
      onSASInput: opts.onSASInput,
      timeoutMs: opts.timeoutMs,
      preferPoll: opts.preferPoll,
      signal: opts.signal,
    });
    roomId = hsRes.roomId;
    roomToken = hsRes.roomToken;
    hs = hsRes.hs;
    const pipeId = hsRes.pipeId;
    const s0 = hsRes.seq;

    const p0Keys = await deriveOneshotPart0Keys(hs.sessionKey, prep.msgIdRaw);
    oneshotPrk = p0Keys.oneshotPrk;
    part0Key = p0Keys.part0Key;
    part0NoncePrefix = p0Keys.part0NoncePrefix;
    const ctrlKeys = await derivePipeCtrlKeys(hs.sessionKey, hs.th);
    ctrlPrk = ctrlKeys.ctrlPrk;
    ctrlKey = ctrlKeys.ctrlKey;
    ctrlNoncePrefix = ctrlKeys.ctrlNoncePrefix;

    const startFrame = await sealPipeCtrlFrame(ctrlKey, ctrlNoncePrefix, hs.th, 0, {
      op: 'pipe_start',
      msg_id: prep.msgId,
      blocks_per_chunk: blocksPerChunk,
      parts: prep.partsMeta,
    });
    const sent = await postRoomMessage(client, roomId, roomToken, 'control', startFrame, opts.signal);

    const deadlineMs = Date.now() + (opts.timeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS);
    const startMs = Date.now();
    let bytesDone = 0;
    const emit = (stage, partId, partDone, partTotal) => {
      if (!opts.onProgress) return;
      opts.onProgress({
        type: 'event',
        event: 'transfer_progress',
        stage,
        direction: 'send',
        mode: 'pipe',
        msg_id: prep.msgId,
        part_id: partId,
        parts_total: prep.partsMeta.length,
        bytes_done: bytesDone,
        bytes_total: prep.declaredTotalBytes,
        part_bytes_done: partDone,
        part_bytes_total: partTotal,
        speed_bps: calcSpeedBps(bytesDone, startMs),
        resumed: false,
        ts: Math.floor(Date.now() / 1000),
      });
    };

    let p0Done = 0;
    await uploadPartStreaming({
      partId: 0,
      plaintextSize: prep.paddedManifest.length,
      readPlaintextSlice: async (off, len) => prep.paddedManifest.subarray(off, off + len),
      encKey: part0Key,
      noncePrefix: part0NoncePrefix,
      msgIdRaw: prep.msgIdRaw,
      blocksPerChunk,
      putChunkFn: (pid, tx, buf) => putPipeChunkWithRetry(client, pipeId, roomToken, pid, tx, buf, deadlineMs, opts.signal),
      onChunkDone: (_tx, len) => {
        bytesDone += len;
        p0Done += len;
        emit('transferring', 0, p0Done, prep.partsMeta[0].total_bytes);
      },
    });

    for (const { partId, blobKey, input } of prep.blobSecrets) {
      const { partPrk, encKey, noncePrefix } = await deriveBlobPartKeys(blobKey, prep.msgIdRaw, partId);
      let pDone = 0;
      const pTotal = prep.partsMeta[partId].total_bytes;
      try {
        await uploadPartStreaming({
          partId,
          plaintextSize: input.size,
          readPlaintextSlice: (off, len) => input.readSlice(off, len),
          encKey,
          noncePrefix,
          msgIdRaw: prep.msgIdRaw,
          blocksPerChunk,
          putChunkFn: (pid, tx, buf) => putPipeChunkWithRetry(client, pipeId, roomToken, pid, tx, buf, deadlineMs, opts.signal),
          onChunkDone: (_tx, len) => {
            bytesDone += len;
            pDone += len;
            emit('transferring', partId, pDone, pTotal);
          },
        });
      } finally {
        zeroBytes(partPrk);
        zeroBytes(encKey);
        zeroBytes(noncePrefix);
      }
    }

    const { msg: ackMsg } = await waitRoomMessage(
      client,
      roomId,
      roomToken,
      Math.max(s0, sent.seq),
      (m) => m.from === 'receiver' && m.kind === 'control',
      { timeoutMs: opts.timeoutMs, preferPoll: opts.preferPoll, signal: opts.signal },
    );
    let ackFrame;
    try {
      ackFrame = JSON.parse(utf8Decode(b64uToBytes(ackMsg.msg_b64)));
    } catch (err) {
      throw new SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, 'malformed pipe_ack frame', { cause: err });
    }
    const { payload: ackPayload } = await openPipeCtrlFrame(ctrlKey, ctrlNoncePrefix, hs.th, ackFrame, {
      expectedParity: 1,
      lastSeenSeq: -1,
    });
    if (ackPayload.op !== 'pipe_ack' || ackPayload.msg_id !== prep.msgId) {
      throw new SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, 'invalid pipe_ack payload');
    }
    emit('completed', prep.partsMeta.length - 1, 0, 0);
    await closeRoom(client, roomId, roomToken, 'completed');
    roomToken = null;
    return { mode: 'pipe', msgId: prep.msgId, totalBytes: prep.declaredTotalBytes };
  } catch (err) {
    if (roomId && roomToken) {
      await burnOrCloseRoomOnError(client, roomId, roomToken, err, opts.signal);
    }
    throw err;
  } finally {
    prep.zero();
    if (hs) {
      zeroBytes(hs.sessionKey);
      zeroBytes(hs.prk);
      zeroBytes(hs.confirmKeyA);
      zeroBytes(hs.confirmKeyB);
    }
    zeroBytes(oneshotPrk);
    zeroBytes(part0Key);
    zeroBytes(part0NoncePrefix);
    zeroBytes(ctrlPrk);
    zeroBytes(ctrlKey);
    zeroBytes(ctrlNoncePrefix);
  }
}

export async function receiveOneShotImpl(client, pairInput, handler, opts = {}) {
  return receiveOneShotJoinedImpl(client, pairInput, null, handler, opts);
}

export async function receiveOneShotJoinedImpl(client, pairInput, preJoined, handler, opts = {}) {
  const { roomId, pipeId, roomToken, seq: s0, hs } = await runFlow1Responder(client, pairInput, {
    expectedPurpose: 'oneshot',
    preJoined,
    onSASDisplay: opts.onSASDisplay,
    onSASConfirm: opts.onSASConfirm,
    timeoutMs: opts.timeoutMs,
    preferPoll: opts.preferPoll,
    signal: opts.signal,
  });
  const { ctrlPrk, ctrlKey, ctrlNoncePrefix } = await derivePipeCtrlKeys(hs.sessionKey, hs.th);
  let oneshotPrk = null;
  let part0Key = null;
  let part0NoncePrefix = null;

  try {
    const { msg: startMsg } = await waitRoomMessage(
      client,
      roomId,
      roomToken,
      s0,
      (m) => m.from === 'sender' && m.kind === 'control',
      { timeoutMs: opts.timeoutMs, preferPoll: opts.preferPoll, signal: opts.signal },
    );
    let startFrame;
    try {
      startFrame = JSON.parse(utf8Decode(b64uToBytes(startMsg.msg_b64)));
    } catch (err) {
      throw new SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, 'malformed pipe_start frame', { cause: err });
    }
    const { payload: startPayload } = await openPipeCtrlFrame(ctrlKey, ctrlNoncePrefix, hs.th, startFrame, {
      expectedParity: 0,
      lastSeenSeq: -1,
    });
    if (startPayload.op !== 'pipe_start' || typeof startPayload.msg_id !== 'string' || !/^[0-9a-f]{32}$/.test(startPayload.msg_id) || !Array.isArray(startPayload.parts)) {
      throw new SyncError(ErrorCode.ERR_MANIFEST_INVALID, 'invalid pipe_start control command');
    }
    const blocksPerChunk = startPayload.blocks_per_chunk ?? 16;
    assertValidBlocksPerChunk(blocksPerChunk, 'pipe_start.blocks_per_chunk');

    const msgIdRaw = hexToBytes(startPayload.msg_id);
    const p0Keys = await deriveOneshotPart0Keys(hs.sessionKey, msgIdRaw);
    oneshotPrk = p0Keys.oneshotPrk;
    part0Key = p0Keys.part0Key;
    part0NoncePrefix = p0Keys.part0NoncePrefix;
    const deadlineMs = Date.now() + (opts.timeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS);

    const part0Meta = startPayload.parts.find((p) => p.part_id === 0);
    assertValidPart0Layout(part0Meta, blocksPerChunk);

    const startMs = Date.now();
    const totalDeclaredBytes = startPayload.parts.reduce((acc, p) => acc + (Number.isSafeInteger(p?.total_bytes) ? p.total_bytes : 0), 0);
    let bytesDone = 0;

    const p0Chunks = [];
    let p0Total = 0;
    for (let tx = 0; tx < part0Meta.chunk_count; tx++) {
      const budget = Math.min(MAX_ENCRYPTED_MANIFEST_BYTES, part0Meta.total_bytes - p0Total);
      const ch = await getPipeChunkWithRetry(client, pipeId, roomToken, 0, tx, deadlineMs, opts.signal, budget);
      p0Total += ch.length;
      if (p0Total > MAX_ENCRYPTED_MANIFEST_BYTES || p0Total > part0Meta.total_bytes) {
        throw new SyncError(ErrorCode.ERR_MANIFEST_INVALID, 'part_id=0 stream exceeded declared manifest byte budget');
      }
      p0Chunks.push(ch);
      bytesDone += ch.length;
    }
    if (p0Total !== part0Meta.total_bytes) {
      throw new SyncError(ErrorCode.ERR_STREAM_TRUNCATED, 'part_id=0 stream shorter than declared total_bytes');
    }

    const paddedManifest = await decryptPartBytes(part0Key, part0NoncePrefix, msgIdRaw, 0, p0Chunks);
    const manifestUtf8 = unpadManifest(paddedManifest);
    const manifest = JSON.parse(utf8Decode(manifestUtf8));
    validateManifest(manifest, { expectedMsgId: startPayload.msg_id });

    for (const blobDesc of manifest.blobs) {
      const pm = startPayload.parts.find((p) => p.part_id === blobDesc.part_id);
      if (!pm) throw new SyncError(ErrorCode.ERR_MANIFEST_INVALID, `missing part_id=${blobDesc.part_id} in pipe_start`);
      assertValidBlobPartLayout(pm, blobDesc, blocksPerChunk);
    }

    const maxChunkBytes = blocksPerChunk * CHUNK_CIPHERTEXT_MAX;
    const maxInMemoryBlobBytes = opts.maxInMemoryBlobBytes ?? client._maxInMemoryBlobBytes;
    const blobs = [];
    for (const blobDesc of manifest.blobs) {
      const pm = startPayload.parts.find((p) => p.part_id === blobDesc.part_id);
      let partDone = 0;
      blobs.push(
        await downloadBlobStreaming({
          blobDesc,
          chunkCount: pm.chunk_count,
          blocksPerChunk,
          msgIdRaw,
          getChunkFn: (pid, tx) => getPipeChunkWithRetry(client, pipeId, roomToken, pid, tx, deadlineMs, opts.signal, maxChunkBytes),
          createBlobSink: opts.createBlobSink,
          maxInMemoryBlobBytes,
          onChunkDone: (_tx, len) => {
            bytesDone += len;
            partDone += len;
            opts.onProgress?.({
              type: 'event',
              event: 'transfer_progress',
              stage: 'transferring',
              direction: 'recv',
              mode: 'pipe',
              msg_id: startPayload.msg_id,
              part_id: blobDesc.part_id,
              parts_total: startPayload.parts.length,
              bytes_done: bytesDone,
              bytes_total: totalDeclaredBytes,
              part_bytes_done: partDone,
              part_bytes_total: pm.total_bytes,
              speed_bps: calcSpeedBps(bytesDone, startMs),
              resumed: false,
              ts: Math.floor(Date.now() / 1000),
            });
          },
        }),
      );
    }

    await handler({ manifest, blobs });

    const ackFrame = await sealPipeCtrlFrame(ctrlKey, ctrlNoncePrefix, hs.th, 1, {
      op: 'pipe_ack',
      msg_id: startPayload.msg_id,
    });
    await postRoomMessage(client, roomId, roomToken, 'control', ackFrame, opts.signal);
    opts.onProgress?.({
      type: 'event',
      event: 'transfer_progress',
      stage: 'completed',
      direction: 'recv',
      mode: 'pipe',
      msg_id: startPayload.msg_id,
      part_id: manifest.blobs.length,
      parts_total: startPayload.parts.length,
      bytes_done: bytesDone,
      bytes_total: totalDeclaredBytes,
      part_bytes_done: 0,
      part_bytes_total: 0,
      speed_bps: calcSpeedBps(bytesDone, startMs),
      resumed: false,
      ts: Math.floor(Date.now() / 1000),
    });
    return manifest;
  } catch (err) {
    await burnOrCloseRoomOnError(client, roomId, roomToken, err, opts.signal);
    throw err;
  } finally {
    zeroBytes(oneshotPrk);
    zeroBytes(part0Key);
    zeroBytes(part0NoncePrefix);
    zeroBytes(hs.sessionKey);
    zeroBytes(hs.prk);
    zeroBytes(hs.confirmKeyA);
    zeroBytes(hs.confirmKeyB);
    zeroBytes(ctrlPrk);
    zeroBytes(ctrlKey);
    zeroBytes(ctrlNoncePrefix);
  }
}

// ============================================================================
// Flow 2: Paired Device 0-RTT Mode A Direct Pipe Send / Receive
// ============================================================================

export async function sendDirectModeAImpl(client, prep, sealed, blocksPerChunk, opts) {
  const roomId = generateRoomId();
  const m1 = {
    proto_v: PROTO_VERSION,
    mode: 0,
    purpose: 'direct',
    sealed_header: sealed.sealedHeaderB64u,
    blocks_per_chunk: blocksPerChunk,
    parts: prep.partsMeta,
  };
  const createRes = await client._signedRequest({
    method: 'POST',
    path: '/v1/rooms',
    jsonBody: { room_id: roomId, ttl_sec: opts.ttlSec ?? 300, initial_msg_b64: bytesToB64u(utf8Encode(JSON.stringify(m1))) },
    signal: opts.signal,
  });
  const room = await createRes.json();
  let roomToken = room.sender_token;
  const pipeId = room.pipe_id;

  try {
    const pairUri = formatPairURI({
      roomId,
      mode: 0,
      purpose: 'direct',
      relayOrigin: opts.includeRelay ? client.relay.origin : null,
      spkiPin: opts.includeRelay ? client.relay.spkiPin : null,
      spkiPins: opts.includeRelay ? client.relay.spkiPins : null,
      accessKey: opts.includeRelay ? client.relay.accessKey : null,
      expiresAt: room.expires_at,
    });

    if (opts.onOfferReady) {
      await opts.onOfferReady({
        roomId,
        formattedRoomId: formatRoomId(roomId),
        pairUri,
        mode: 0,
        purpose: 'direct',
        expiresAt: room.expires_at,
      });
    }

    const deadlineMs = Date.now() + (opts.timeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS);
    const startMs = Date.now();
    let bytesDone = 0;
    const emit = (stage, partId, partDone, partTotal) => {
      if (!opts.onProgress) return;
      opts.onProgress({
        type: 'event',
        event: 'transfer_progress',
        stage,
        direction: 'send',
        mode: 'pipe',
        msg_id: prep.msgId,
        part_id: partId,
        parts_total: prep.partsMeta.length,
        bytes_done: bytesDone,
        bytes_total: prep.declaredTotalBytes,
        part_bytes_done: partDone,
        part_bytes_total: partTotal,
        speed_bps: calcSpeedBps(bytesDone, startMs),
        resumed: false,
        ts: Math.floor(Date.now() / 1000),
      });
    };

    let p0Done = 0;
    await uploadPartStreaming({
      partId: 0,
      plaintextSize: prep.paddedManifest.length,
      readPlaintextSlice: async (off, len) => prep.paddedManifest.subarray(off, off + len),
      encKey: sealed.part0Key,
      noncePrefix: sealed.part0NoncePrefix,
      msgIdRaw: prep.msgIdRaw,
      blocksPerChunk,
      putChunkFn: (pid, tx, buf) => putPipeChunkWithRetry(client, pipeId, roomToken, pid, tx, buf, deadlineMs, opts.signal),
      onChunkDone: (_tx, len) => {
        bytesDone += len;
        p0Done += len;
        emit('transferring', 0, p0Done, prep.partsMeta[0].total_bytes);
      },
    });

    for (const { partId, blobKey, input } of prep.blobSecrets) {
      const { partPrk, encKey, noncePrefix } = await deriveBlobPartKeys(blobKey, prep.msgIdRaw, partId);
      let pDone = 0;
      const pTotal = prep.partsMeta[partId].total_bytes;
      try {
        await uploadPartStreaming({
          partId,
          plaintextSize: input.size,
          readPlaintextSlice: (off, len) => input.readSlice(off, len),
          encKey,
          noncePrefix,
          msgIdRaw: prep.msgIdRaw,
          blocksPerChunk,
          putChunkFn: (pid, tx, buf) => putPipeChunkWithRetry(client, pipeId, roomToken, pid, tx, buf, deadlineMs, opts.signal),
          onChunkDone: (_tx, len) => {
            bytesDone += len;
            pDone += len;
            emit('transferring', partId, pDone, pTotal);
          },
        });
      } finally {
        zeroBytes(partPrk);
        zeroBytes(encKey);
        zeroBytes(noncePrefix);
      }
    }

    const { msg: ackMsg } = await waitRoomMessage(
      client,
      roomId,
      roomToken,
      room.seq ?? 1,
      (m) => m.from === 'receiver' && m.kind === 'control',
      { timeoutMs: opts.timeoutMs, preferPoll: opts.preferPoll, signal: opts.signal },
    );
    let ackPayload;
    try {
      ackPayload = JSON.parse(utf8Decode(b64uToBytes(ackMsg.msg_b64)));
    } catch (err) {
      throw new SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, 'malformed Flow 2 direct pipe_ack', { cause: err });
    }
    if (ackPayload.op !== 'pipe_ack' || ackPayload.msg_id !== prep.msgId || typeof ackPayload.ack_mac !== 'string') {
      throw new SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, 'malformed Flow 2 direct pipe_ack');
    }
    const ok = await verifyDirectAckMac(sealed.part0Key, prep.msgIdRaw, b64uToBytes(ackPayload.ack_mac));
    if (!ok) {
      await closeRoom(client, roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, 'Flow 2 direct ack_mac verification failed');
    }
    emit('completed', prep.partsMeta.length - 1, 0, 0);
    await closeRoom(client, roomId, roomToken, 'completed');
    roomToken = null;
    return { mode: 'pipe', roomId, msgId: prep.msgId, totalBytes: prep.declaredTotalBytes };
  } catch (err) {
    if (roomToken) {
      await burnOrCloseRoomOnError(client, roomId, roomToken, err, opts.signal);
    }
    throw err;
  }
}

export async function receiveDirectImpl(client, pairInput, handler, opts = {}) {
  const trimmed = typeof pairInput === 'string' ? pairInput.trim() : '';
  const roomId = trimmed.toLowerCase().startsWith('synctool://pair')
    ? parsePairURI(trimmed).roomId
    : normalizeRoomId(trimmed);

  const joinRes = await client._signedRequest({
    method: 'POST',
    path: `/v1/rooms/${roomId}/join`,
    jsonBody: {},
    signal: opts.signal,
  });
  const joined = await joinRes.json();
  const roomToken = joined.receiver_token;
  const m1Msg = (joined.messages || []).find((m) => m.from === 'sender' && m.kind === 'handshake');
  if (!m1Msg) {
    await closeRoom(client, roomId, roomToken, 'verify_failed');
    throw new SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, 'direct room missing initial M1');
  }
  let m1;
  try {
    m1 = JSON.parse(utf8Decode(b64uToBytes(m1Msg.msg_b64)));
  } catch (err) {
    await closeRoom(client, roomId, roomToken, 'verify_failed');
    throw new SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, 'malformed direct room M1', { cause: err });
  }
  if (Number.isInteger(m1.proto_v) && m1.proto_v > PROTO_VERSION) {
    await closeRoom(client, roomId, roomToken, 'verify_failed');
    throw new SyncError(ErrorCode.ERR_UNSUPPORTED_VERSION, `unsupported direct M1 proto_v: ${m1.proto_v}`, {
      details: { proto_v: m1.proto_v, supported_proto_v: PROTO_VERSION },
    });
  }
  return receiveDirectJoinedImpl(client, roomId, joined, m1, handler, opts);
}

export async function receiveDirectJoinedImpl(client, roomId, joined, m1, handler, opts = {}) {
  const roomToken = joined.receiver_token;
  const pipeId = joined.pipe_id;
  if (m1.proto_v !== PROTO_VERSION || m1.mode !== 0 || m1.purpose !== 'direct' || !m1.sealed_header || !Array.isArray(m1.parts)) {
    await closeRoom(client, roomId, roomToken, 'verify_failed');
    throw new SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, 'invalid direct M1 payload');
  }

  const blocksPerChunk = m1.blocks_per_chunk ?? 16;
  try {
    assertValidBlocksPerChunk(blocksPerChunk, 'direct M1 blocks_per_chunk');
  } catch (err) {
    await closeRoom(client, roomId, roomToken, 'verify_failed');
    throw err;
  }

  const [selfId, watermarkSec] = await Promise.all([
    client.getIdentity(),
    client._getReplayWatermarkSec(),
  ]);
  let header;
  try {
    header = await openPaired0RTTHeader({
      sealedHeader: m1.sealed_header,
      recipientKemSk: selfId.kemSk,
      recipientDeviceIdRaw: selfId.deviceIdRaw,
      nowSec: client._localNowSec(),
      replayWatermarkSec: watermarkSec,
      hasSeenMsgId: async (id) => client._inFlightMsgIds.has(id) || (await client.keyStore.hasSeenMsgID(id)),
      lookupSenderCard: (id) => client.keyStore.getDevice(id),
    });
  } catch (err) {
    await closeRoom(client, roomId, roomToken, 'verify_failed');
    throw err;
  }

  if (client._inFlightMsgIds.has(header.msgId)) {
    zeroBytes(header.part0Key);
    zeroBytes(header.part0NoncePrefix);
    await closeRoom(client, roomId, roomToken, 'verify_failed');
    throw new SyncError(ErrorCode.ERR_MSG_REPLAY_DETECTED, `msg_id is already in flight: ${header.msgId}`);
  }
  client._inFlightMsgIds.add(header.msgId);

  try {
    const deadlineMs = Date.now() + (opts.timeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS);
    const part0Meta = m1.parts.find((p) => p.part_id === 0);
    assertValidPart0Layout(part0Meta, blocksPerChunk);

    const startMs = Date.now();
    const totalDeclaredBytes = m1.parts.reduce((acc, p) => acc + (Number.isSafeInteger(p?.total_bytes) ? p.total_bytes : 0), 0);
    let bytesDone = 0;

    const p0Chunks = [];
    let p0Total = 0;
    for (let tx = 0; tx < part0Meta.chunk_count; tx++) {
      const budget = Math.min(MAX_ENCRYPTED_MANIFEST_BYTES, part0Meta.total_bytes - p0Total);
      const ch = await getPipeChunkWithRetry(client, pipeId, roomToken, 0, tx, deadlineMs, opts.signal, budget);
      p0Total += ch.length;
      if (p0Total > MAX_ENCRYPTED_MANIFEST_BYTES || p0Total > part0Meta.total_bytes) {
        throw new SyncError(ErrorCode.ERR_MANIFEST_INVALID, 'part_id=0 stream exceeded maximum manifest byte budget');
      }
      p0Chunks.push(ch);
      bytesDone += ch.length;
    }
    if (p0Total !== part0Meta.total_bytes) {
      throw new SyncError(ErrorCode.ERR_STREAM_TRUNCATED, 'part_id=0 stream shorter than declared total_bytes');
    }

    const paddedManifest = await decryptPartBytes(header.part0Key, header.part0NoncePrefix, header.msgIdRaw, 0, p0Chunks);
    const manifestUtf8 = unpadManifest(paddedManifest);
    const actualManifestSha = await sha256(manifestUtf8);
    if (!constantTimeEqual(actualManifestSha, header.manifestSha256)) {
      throw new SyncError(ErrorCode.ERR_HASH_MISMATCH, 'manifest SHA-256 does not match SealedHeader');
    }
    const manifest = JSON.parse(utf8Decode(manifestUtf8));
    validateManifest(manifest, { expectedMsgId: header.msgId });
    if (manifest.sender.device_id !== header.senderDeviceId || manifest.created_at !== header.createdAt) {
      throw new SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, 'manifest sender/created_at mismatch with SealedHeader');
    }

    for (const blobDesc of manifest.blobs) {
      const pm = m1.parts.find((p) => p.part_id === blobDesc.part_id);
      if (!pm) throw new SyncError(ErrorCode.ERR_MANIFEST_INVALID, `missing part_id=${blobDesc.part_id}`);
      assertValidBlobPartLayout(pm, blobDesc, blocksPerChunk);
    }

    const maxChunkBytes = blocksPerChunk * CHUNK_CIPHERTEXT_MAX;
    const maxInMemoryBlobBytes = opts.maxInMemoryBlobBytes ?? client._maxInMemoryBlobBytes;
    const blobs = [];
    for (const blobDesc of manifest.blobs) {
      const pm = m1.parts.find((p) => p.part_id === blobDesc.part_id);
      let partDone = 0;
      blobs.push(
        await downloadBlobStreaming({
          blobDesc,
          chunkCount: pm.chunk_count,
          blocksPerChunk,
          msgIdRaw: header.msgIdRaw,
          getChunkFn: (pid, tx) => getPipeChunkWithRetry(client, pipeId, roomToken, pid, tx, deadlineMs, opts.signal, maxChunkBytes),
          createBlobSink: opts.createBlobSink,
          maxInMemoryBlobBytes,
          onChunkDone: (_tx, len) => {
            bytesDone += len;
            partDone += len;
            opts.onProgress?.({
              type: 'event',
              event: 'transfer_progress',
              stage: 'transferring',
              direction: 'recv',
              mode: 'pipe',
              msg_id: header.msgId,
              part_id: blobDesc.part_id,
              parts_total: m1.parts.length,
              bytes_done: bytesDone,
              bytes_total: totalDeclaredBytes,
              part_bytes_done: partDone,
              part_bytes_total: pm.total_bytes,
              speed_bps: calcSpeedBps(bytesDone, startMs),
              resumed: false,
              ts: Math.floor(Date.now() / 1000),
            });
          },
        }),
      );
    }

    await handler({ manifest, senderCard: header.senderCard, blobs });
    await client.keyStore.markSeenMsgID(header.msgId, header.createdAt, client._localNowSec());

    const ackMac = await computeDirectAckMac(header.part0Key, header.msgIdRaw);
    await postRoomMessage(
      client,
      roomId,
      roomToken,
      'control',
      { op: 'pipe_ack', msg_id: header.msgId, ack_mac: bytesToB64u(ackMac) },
      opts.signal,
    );
    opts.onProgress?.({
      type: 'event',
      event: 'transfer_progress',
      stage: 'completed',
      direction: 'recv',
      mode: 'pipe',
      msg_id: header.msgId,
      part_id: manifest.blobs.length,
      parts_total: m1.parts.length,
      bytes_done: bytesDone,
      bytes_total: totalDeclaredBytes,
      part_bytes_done: 0,
      part_bytes_total: 0,
      speed_bps: calcSpeedBps(bytesDone, startMs),
      resumed: false,
      ts: Math.floor(Date.now() / 1000),
    });
    return manifest;
  } catch (err) {
    await burnOrCloseRoomOnError(client, roomId, roomToken, err, opts.signal);
    throw err;
  } finally {
    client._inFlightMsgIds.delete(header.msgId);
    zeroBytes(header.part0Key);
    zeroBytes(header.part0NoncePrefix);
  }
}
