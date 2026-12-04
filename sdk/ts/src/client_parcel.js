// Internal parcel preparation, streaming chunk upload/download engine & Mode A pipe chunk retries.
// Part of synctool v1 zero-dependency cross-platform client.

import {
  AEAD_TAG_LEN,
  CHUNK_CIPHERTEXT_MAX,
  CHUNK_PLAINTEXT_MAX,
  MANIFEST_PAD_BUCKET,
  b64uToBytes,
  bytesToB64u,
  bytesToHex,
  calcBlockCount,
  calcEncryptedPartSize,
  calcTransportChunkCount,
  concatBytes,
  deriveBlobPartKeys,
  openStreamBlock,
  padManifest,
  randomBytes,
  sealStreamBlock,
  sha256,
  zeroBytes,
} from './crypto.js';
import {
  ENVELOPE_VERSION,
  ErrorCode,
  MAX_ENCRYPTED_MANIFEST_BYTES,
  MAX_MANIFEST_CHUNKS,
  SyncError,
  sanitizeFileName,
  validateManifest,
} from './envelope.js';
import {
  DEFAULT_MAX_IN_MEMORY_BLOB_BYTES,
  StreamingSha256,
  computeBlobSha256,
  readResponseBytesWithLimit,
  sleepWithSignal,
} from './client_transport.js';

export function calcSpeedBps(bytesDone, startMs) {
  if (bytesDone <= 0) return 0;
  const elapsedSec = Math.max(0.001, (Date.now() - startMs) / 1000);
  return Math.round(bytesDone / elapsedSec);
}

export async function prepareParcel(client, parcel, blocksPerChunk) {
  if (!parcel || typeof parcel !== 'object') {
    throw new SyncError(ErrorCode.ERR_BAD_REQUEST, 'parcel input object is required');
  }
  const id = await client.getIdentity();
  const msgIdRaw = randomBytes(16);
  const msgId = bytesToHex(msgIdRaw);
  const createdAt = client._localNowSec(); // ST-P1-6: strictly local clock, never tainted by clockOffsetSec!
  const inputBlobs = parcel.blobs ?? [];

  const blobDescriptors = [];
  const blobSecrets = [];
  for (let i = 0; i < inputBlobs.length; i++) {
    const b = await inputBlobs[i];
    const partId = i + 1;
    const hashHex = await computeBlobSha256(b);
    const blobKey = randomBytes(32);
    blobDescriptors.push({
      part_id: partId,
      role: b.role,
      name: b.name,
      mime: b.mime || 'application/octet-stream',
      size: b.size,
      sha256: hashHex,
      key: bytesToB64u(blobKey),
      encoding: b.encoding ?? 'identity',
      ...(b.meta ? { meta: b.meta } : {}),
    });
    blobSecrets.push({ partId, blobKey, input: b });
  }

  const manifest = {
    envelope_version: ENVELOPE_VERSION,
    msg_id: msgId,
    app_id: parcel.appId ?? client.appId,
    schema: parcel.schema,
    created_at: createdAt,
    sender: {
      device_id: id.deviceId,
      label: parcel.senderLabel ?? client.label,
      platform: parcel.senderPlatform ?? client.platform,
    },
    inline_payload: parcel.inlinePayload ?? null,
    blobs: blobDescriptors,
  };

  const manifestUtf8 = validateManifest(manifest, { expectedMsgId: msgId });
  const manifestSha256 = await sha256(manifestUtf8);
  const paddedManifest = padManifest(manifestUtf8);

  const partsMeta = [
    {
      part_id: 0,
      total_bytes: calcEncryptedPartSize(paddedManifest.length),
      chunk_count: calcTransportChunkCount(paddedManifest.length, blocksPerChunk),
    },
    ...blobSecrets.map(({ partId, input }) => ({
      part_id: partId,
      total_bytes: calcEncryptedPartSize(input.size),
      chunk_count: calcTransportChunkCount(input.size, blocksPerChunk),
    })),
  ];
  const declaredTotalBytes = partsMeta.reduce((acc, p) => acc + p.total_bytes, 0);

  return {
    identity: id,
    msgIdRaw,
    msgId,
    createdAt,
    manifest,
    manifestUtf8,
    manifestSha256,
    paddedManifest,
    blobSecrets,
    partsMeta,
    declaredTotalBytes,
    zero() {
      zeroBytes(paddedManifest);
      zeroBytes(manifestUtf8);
      for (const s of blobSecrets) {
        zeroBytes(s.blobKey);
      }
    },
  };
}

/**
 * Stream-encrypt and upload one part_id chunk-by-chunk (constant memory: at most blocksPerChunk * 65,552 B).
 */
export async function uploadPartStreaming({
  partId,
  plaintextSize,
  readPlaintextSlice,
  encKey,
  noncePrefix,
  msgIdRaw,
  blocksPerChunk,
  putChunkFn,
  startTxIdx = 0,
  onChunkDone,
}) {
  const totalBlocks = calcBlockCount(plaintextSize);
  const totalChunks = Math.ceil(totalBlocks / blocksPerChunk);

  for (let txIdx = startTxIdx; txIdx < totalChunks; txIdx++) {
    const firstBlock = txIdx * blocksPerChunk;
    const lastBlock = Math.min(totalBlocks, firstBlock + blocksPerChunk) - 1;
    const ctBlocks = [];
    for (let blockIdx = firstBlock; blockIdx <= lastBlock; blockIdx++) {
      const ptStart = blockIdx * CHUNK_PLAINTEXT_MAX;
      const ptLen = plaintextSize === 0 ? 0 : Math.min(CHUNK_PLAINTEXT_MAX, plaintextSize - ptStart);
      const ptBlock = ptLen === 0 ? new Uint8Array(0) : await readPlaintextSlice(ptStart, ptLen);
      const isFinal = blockIdx === totalBlocks - 1;
      ctBlocks.push(await sealStreamBlock(encKey, noncePrefix, msgIdRaw, partId, blockIdx, isFinal, ptBlock));
    }
    const transportChunk = ctBlocks.length === 1 ? ctBlocks[0] : concatBytes(...ctBlocks);
    await putChunkFn(partId, txIdx, transportChunk);
    if (onChunkDone) onChunkDone(txIdx, transportChunk.length);
  }
}

export function assertValidBlocksPerChunk(blocksPerChunk, contextLabel = 'blocks_per_chunk') {
  if (!Number.isInteger(blocksPerChunk) || blocksPerChunk < 1 || blocksPerChunk > 64) {
    throw new SyncError(ErrorCode.ERR_MANIFEST_INVALID, `invalid ${contextLabel}: ${blocksPerChunk}`);
  }
}

export function assertValidPart0Layout(part0Meta, blocksPerChunk = null) {
  if (
    !part0Meta ||
    !Number.isSafeInteger(part0Meta.total_bytes) ||
    part0Meta.total_bytes <= 0 ||
    part0Meta.total_bytes > MAX_ENCRYPTED_MANIFEST_BYTES ||
    !Number.isInteger(part0Meta.chunk_count) ||
    part0Meta.chunk_count < 1 ||
    part0Meta.chunk_count > MAX_MANIFEST_CHUNKS
  ) {
    throw new SyncError(ErrorCode.ERR_MANIFEST_INVALID, 'part_id=0 layout missing or exceeds 128 KiB manifest bounds');
  }
  if (blocksPerChunk !== null) {
    assertValidBlocksPerChunk(blocksPerChunk);
    let validBucket = false;
    for (let padded = MANIFEST_PAD_BUCKET; padded <= 33 * MANIFEST_PAD_BUCKET; padded += MANIFEST_PAD_BUCKET) {
      if (calcEncryptedPartSize(padded) === part0Meta.total_bytes) {
        if (calcTransportChunkCount(padded, blocksPerChunk) === part0Meta.chunk_count) {
          validBucket = true;
        }
        break;
      }
    }
    if (!validBucket) {
      throw new SyncError(ErrorCode.ERR_MANIFEST_INVALID, 'part_id=0 total_bytes/chunk_count layout mismatch');
    }
  }
}

/**
 * Validate untrusted wire `PartLayout` strictly against signed `manifest.blobs[i]` BEFORE downloading chunks (ST-P0-2).
 */
export function assertValidBlobPartLayout(partMeta, blobDesc, blocksPerChunk = null) {
  if (
    !partMeta ||
    !Number.isSafeInteger(partMeta.total_bytes) ||
    partMeta.total_bytes < AEAD_TAG_LEN ||
    !Number.isInteger(partMeta.chunk_count) ||
    partMeta.chunk_count < 1
  ) {
    throw new SyncError(ErrorCode.ERR_MANIFEST_INVALID, `invalid part layout for part_id=${blobDesc.part_id}`);
  }
  const expectedTotalBytes = calcEncryptedPartSize(blobDesc.size);
  if (partMeta.total_bytes !== expectedTotalBytes) {
    throw new SyncError(
      ErrorCode.ERR_MANIFEST_INVALID,
      `part_id=${blobDesc.part_id} wire total_bytes (${partMeta.total_bytes}) does not match signed manifest size (${expectedTotalBytes})`,
    );
  }
  const totalBlocks = calcBlockCount(blobDesc.size);
  if (partMeta.chunk_count > totalBlocks) {
    throw new SyncError(
      ErrorCode.ERR_MANIFEST_INVALID,
      `part_id=${blobDesc.part_id} wire chunk_count (${partMeta.chunk_count}) exceeds total blocks (${totalBlocks})`,
    );
  }
  if (blocksPerChunk !== null) {
    assertValidBlocksPerChunk(blocksPerChunk);
    const expectedChunks = calcTransportChunkCount(blobDesc.size, blocksPerChunk);
    if (partMeta.chunk_count !== expectedChunks) {
      throw new SyncError(
        ErrorCode.ERR_MANIFEST_INVALID,
        `part_id=${blobDesc.part_id} wire chunk_count (${partMeta.chunk_count}) does not match expected (${expectedChunks})`,
      );
    }
  }
}

/**
 * Stream-download, AEAD-verify (with `sawFinal` hard stop), SHA-256-verify, and write one blob part_id chunk-by-chunk.
 */
export async function downloadBlobStreaming({
  blobDesc,
  chunkCount,
  blocksPerChunk = 16,
  msgIdRaw,
  getChunkFn,
  createBlobSink,
  maxInMemoryBlobBytes = DEFAULT_MAX_IN_MEMORY_BLOB_BYTES,
  startTxIdx = 0,
  resumePrefixBytes = null,
  resumePrefixReader = null,
  onChunkDone,
}) {
  if (!createBlobSink && blobDesc.size > maxInMemoryBlobBytes) {
    throw new SyncError(
      ErrorCode.ERR_STORAGE_IO,
      `blob "${blobDesc.name}" (${blobDesc.size} bytes) exceeds maxInMemoryBlobBytes (${maxInMemoryBlobBytes}); pass createBlobSink (e.g. createNodeFileBlobSink)`,
    );
  }
  if (!Number.isInteger(startTxIdx) || startTxIdx < 0 || startTxIdx > chunkCount) {
    throw new SyncError(ErrorCode.ERR_BAD_REQUEST, `invalid resume checkpoint startTxIdx=${startTxIdx} for part ${blobDesc.part_id}`);
  }

  const blobKey = b64uToBytes(blobDesc.key);
  const { partPrk, encKey, noncePrefix } = await deriveBlobPartKeys(blobKey, msgIdRaw, blobDesc.part_id);
  const totalBlocks = calcBlockCount(blobDesc.size);
  const expectedEncryptedBytes = calcEncryptedPartSize(blobDesc.size);
  const hasher = new StreamingSha256();
  const sink = createBlobSink ? await createBlobSink(blobDesc) : null;
  const collected = sink ? null : [];

  let blockIdx = Math.min(totalBlocks, startTxIdx * blocksPerChunk);
  let totalDecrypted = 0;
  let totalCipherSeen = 0;
  let sawFinal = false;

  try {
    if (startTxIdx > 0) {
      const expectedPrefixLen = startTxIdx === chunkCount
        ? blobDesc.size
        : blockIdx * CHUNK_PLAINTEXT_MAX;
      if (resumePrefixReader) {
        let off = 0;
        while (off < expectedPrefixLen) {
          const sliceLen = Math.min(CHUNK_PLAINTEXT_MAX, expectedPrefixLen - off);
          const slice = await resumePrefixReader(off, sliceLen);
          if (!(slice instanceof Uint8Array) || slice.length !== sliceLen) {
            throw new SyncError(
              ErrorCode.ERR_STORAGE_IO,
              `resumePrefixReader returned short slice at offset ${off} for part ${blobDesc.part_id}`,
            );
          }
          hasher.update(slice);
          totalDecrypted += slice.length;
          if (collected) collected.push(slice);
          off += sliceLen;
        }
      } else if (resumePrefixBytes instanceof Uint8Array) {
        if (resumePrefixBytes.length !== expectedPrefixLen) {
          throw new SyncError(
            ErrorCode.ERR_BAD_REQUEST,
            `resumePrefixes length (${resumePrefixBytes.length}) does not match checkpoint offset (${expectedPrefixLen}) for part ${blobDesc.part_id}`,
          );
        }
        hasher.update(resumePrefixBytes);
        totalDecrypted += resumePrefixBytes.length;
        if (collected) collected.push(resumePrefixBytes);
      } else {
        throw new SyncError(
          ErrorCode.ERR_BAD_REQUEST,
          `resumeCheckpoints for part_id=${blobDesc.part_id} requires resumePrefixReaders or resumePrefixes to verify full-blob SHA-256`,
        );
      }
      totalCipherSeen = startTxIdx === chunkCount
        ? expectedEncryptedBytes
        : blockIdx * CHUNK_CIPHERTEXT_MAX;
      if (startTxIdx === chunkCount) {
        sawFinal = true;
      }
    }

    for (let txIdx = startTxIdx; txIdx < chunkCount; txIdx++) {
      if (sawFinal || blockIdx >= totalBlocks) {
        throw new SyncError(
          ErrorCode.ERR_STREAM_TRUNCATED,
          `unexpected trailing chunk ${txIdx} after final block in part ${blobDesc.part_id}`,
        );
      }
      const chunkBytes = await getChunkFn(blobDesc.part_id, txIdx);
      if (chunkBytes.length < AEAD_TAG_LEN) {
        throw new SyncError(ErrorCode.ERR_STREAM_TRUNCATED, `chunk ${txIdx} of part ${blobDesc.part_id} too short`);
      }
      totalCipherSeen += chunkBytes.length;
      if (totalCipherSeen > expectedEncryptedBytes) {
        throw new SyncError(
          ErrorCode.ERR_STREAM_TRUNCATED,
          `part ${blobDesc.part_id} ciphertext stream exceeded signed manifest bound (${totalCipherSeen} > ${expectedEncryptedBytes})`,
        );
      }

      let offset = 0;
      while (offset < chunkBytes.length) {
        if (sawFinal || blockIdx >= totalBlocks) {
          throw new SyncError(
            ErrorCode.ERR_STREAM_TRUNCATED,
            `trailing ciphertext after final STREAM block at block ${blockIdx} of part ${blobDesc.part_id}`,
          );
        }
        const end = Math.min(offset + CHUNK_CIPHERTEXT_MAX, chunkBytes.length);
        const ctBlock = chunkBytes.subarray(offset, end);
        const isFinal = blockIdx === totalBlocks - 1;
        if (!isFinal && ctBlock.length !== CHUNK_CIPHERTEXT_MAX) {
          throw new SyncError(ErrorCode.ERR_STREAM_TRUNCATED, `unexpected non-final block length at block ${blockIdx}`);
        }
        const ptBlock = await openStreamBlock(encKey, noncePrefix, msgIdRaw, blobDesc.part_id, blockIdx, isFinal, ctBlock);
        hasher.update(ptBlock);
        totalDecrypted += ptBlock.length;
        if (sink) {
          await sink.write(ptBlock);
        } else {
          collected.push(ptBlock);
        }
        if (isFinal) sawFinal = true;
        blockIdx++;
        offset = end;
      }
      if (onChunkDone) onChunkDone(txIdx, chunkBytes.length);
    }

    if (!sawFinal || blockIdx !== totalBlocks) {
      throw new SyncError(ErrorCode.ERR_STREAM_TRUNCATED, `part ${blobDesc.part_id} truncated before final block`);
    }
    if (totalDecrypted !== blobDesc.size) {
      throw new SyncError(ErrorCode.ERR_HASH_MISMATCH, `part ${blobDesc.part_id} size mismatch: ${totalDecrypted} != ${blobDesc.size}`);
    }
    const actualSha = hasher.digestHex();
    if (actualSha !== blobDesc.sha256) {
      throw new SyncError(ErrorCode.ERR_HASH_MISMATCH, `part ${blobDesc.part_id} SHA-256 mismatch`);
    }

    const sinkResult = sink ? await sink.finish() : undefined;
    return {
      descriptor: blobDesc,
      safeName: sanitizeFileName(blobDesc.name),
      bytes: collected ? concatBytes(...collected) : undefined,
      sinkResult,
    };
  } catch (err) {
    if (sink?.abort) await sink.abort(err).catch(() => {});
    throw err;
  } finally {
    zeroBytes(partPrk);
    zeroBytes(encKey);
    zeroBytes(noncePrefix);
    zeroBytes(blobKey);
  }
}

export async function putPipeChunkWithRetry(client, pipeId, roomToken, partId, txIdx, bytes, deadlineMs, signal) {
  const maxPeerTimeoutRetries = partId === 0 && txIdx === 0 ? 12 : 2;
  let peerTimeouts = 0;
  while (true) {
    try {
      await client._signedRequest({
        method: 'PUT',
        path: `/v1/pipe/${pipeId}/parts/${partId}/chunks/${txIdx}`,
        roomToken,
        bodyBytes: bytes,
        isDataPlanePut: true,
        signal,
      });
      return;
    } catch (err) {
      if (
        err instanceof SyncError &&
        err.code === ErrorCode.ERR_PIPE_PEER_TIMEOUT &&
        peerTimeouts < maxPeerTimeoutRetries &&
        Date.now() < deadlineMs &&
        !signal?.aborted
      ) {
        peerTimeouts++;
        await sleepWithSignal(Math.min(100, Math.max(10, deadlineMs - Date.now())), signal);
        continue;
      }
      throw err;
    }
  }
}

export async function getPipeChunkWithRetry(
  client,
  pipeId,
  roomToken,
  partId,
  txIdx,
  deadlineMs,
  signal,
  maxBytes = 64 * CHUNK_CIPHERTEXT_MAX,
) {
  const maxPeerTimeoutRetries = partId === 0 && txIdx === 0 ? 12 : 2;
  let peerTimeouts = 0;
  while (true) {
    try {
      const res = await client._signedRequest({
        method: 'GET',
        path: `/v1/pipe/${pipeId}/parts/${partId}/chunks/${txIdx}`,
        roomToken,
        signal,
      });
      return await readResponseBytesWithLimit(res, maxBytes);
    } catch (err) {
      if (
        err instanceof SyncError &&
        err.code === ErrorCode.ERR_PIPE_PEER_TIMEOUT &&
        peerTimeouts < maxPeerTimeoutRetries &&
        Date.now() < deadlineMs &&
        !signal?.aborted
      ) {
        peerTimeouts++;
        await sleepWithSignal(Math.min(100, Math.max(10, deadlineMs - Date.now())), signal);
        continue;
      }
      throw err;
    }
  }
}
