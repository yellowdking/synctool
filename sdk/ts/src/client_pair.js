// Internal Flow 1A/1B handshake engine (with mandatory Responder onSASConfirm) & bidirectional DeviceBind flows.
// Part of synctool v1 zero-dependency cross-platform client.

import { formatRoomId, generateRoomId, normalizeRoomId } from './crockford.js';
import {
  PROTO_VERSION,
  b64uToBytes,
  bytesToB64u,
  bytesToHex,
  computeCommitA,
  computeCommitSasHandshake,
  computeQrOobHandshake,
  constantTimeEqual,
  deriveRelayId,
  generateX25519KeyPair,
  hashDepositToken,
  openPairBindPayload,
  randomBytes,
  sealPairBindPayload,
  signDeviceCard,
  utf8Decode,
  utf8Encode,
  verifyDeviceCard,
  x25519SharedSecret,
  zeroBytes,
} from './crypto.js';
import {
  ErrorCode,
  SyncError,
  canonicalizeRelayOrigin,
  formatPairURI,
  parsePairURI,
} from './envelope.js';
import { DEFAULT_HANDSHAKE_TIMEOUT_MS, createTimeoutSignal } from './client_transport.js';
import {
  burnOrCloseRoomOnError,
  closeRoom,
  decodeHandshakeFieldB64,
  parseHandshakeJsonB64,
  postRoomMessage,
  waitRoomMessage,
} from './client_room.js';

export { burnOrCloseRoomOnError, closeRoom, postRoomMessage, waitRoomMessage };

function zeroHandshakeSecrets(hs) {
  if (!hs) return;
  zeroBytes(hs.sessionKey);
  zeroBytes(hs.prk);
  zeroBytes(hs.confirmKeyA);
  zeroBytes(hs.confirmKeyB);
}

// ============================================================================
// Flow 1 Handshake Engine (Shared by OneShot & DeviceBind)
// ============================================================================

export async function runFlow1Initiator(
  client,
  {
    purpose,
    mode = 1,
    includeRelay = false,
    ttlSec = 300,
    onOfferReady,
    onSASInput,
    timeoutMs = DEFAULT_HANDSHAKE_TIMEOUT_MS,
    preferPoll = false,
    signal,
  },
) {
  if (mode !== 1 && mode !== 2) {
    throw new SyncError(ErrorCode.ERR_BAD_REQUEST, 'Flow 1 mode must be 1 (qr) or 2 (sas)');
  }
  const roomId = generateRoomId();
  const ephA = await generateX25519KeyPair();
  const nA = randomBytes(32);
  const oobSecret = mode === 1 ? randomBytes(16) : null;
  let roomToken = null;
  let shared = null;
  let hs = null;

  try {
    const commitA = mode === 2 ? await computeCommitA({ purpose, roomId, eA: ephA.publicKey, nA }) : null;

    const m1 = mode === 1
      ? { proto_v: PROTO_VERSION, mode: 1, purpose, e_a: bytesToB64u(ephA.publicKey), n_a: bytesToB64u(nA) }
      : { proto_v: PROTO_VERSION, mode: 2, purpose, commit_a: bytesToB64u(commitA) };

    const createRes = await client._signedRequest({
      method: 'POST',
      path: '/v1/rooms',
      jsonBody: { room_id: roomId, ttl_sec: ttlSec, initial_msg_b64: bytesToB64u(utf8Encode(JSON.stringify(m1))) },
      signal,
    });
    const room = await createRes.json();
    roomToken = room.sender_token;
    let seq = room.seq ?? 1;

    const pairUri = formatPairURI({
      roomId,
      mode,
      purpose,
      oobSecret: oobSecret ? bytesToB64u(oobSecret) : null,
      relayOrigin: includeRelay ? client.relay.origin : null,
      spkiPin: includeRelay ? client.relay.spkiPin : null,
      spkiPins: includeRelay ? client.relay.spkiPins : null,
      accessKey: includeRelay ? client.relay.accessKey : null,
      expiresAt: room.expires_at,
    });

    if (onOfferReady) {
      await onOfferReady({
        roomId,
        formattedRoomId: formatRoomId(roomId),
        pairUri,
        mode,
        purpose,
        expiresAt: room.expires_at,
      });
    }

    const { msg: m2Msg, seq: s2 } = await waitRoomMessage(
      client,
      roomId,
      roomToken,
      seq,
      (m) => m.from === 'receiver' && m.kind === 'handshake',
      { timeoutMs, preferPoll, signal },
    );
    seq = s2;
    const m2 = parseHandshakeJsonB64(m2Msg.msg_b64, 'M2');
    if (Number.isInteger(m2.proto_v) && m2.proto_v > PROTO_VERSION) {
      await closeRoom(client, roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_UNSUPPORTED_VERSION, `unsupported peer handshake proto_v: ${m2.proto_v}`, {
        details: { proto_v: m2.proto_v, supported_proto_v: PROTO_VERSION },
      });
    }
    if (m2.proto_v !== PROTO_VERSION || m2.mode !== mode) {
      await closeRoom(client, roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, 'peer handshake mode/version mismatch');
    }
    const eB = decodeHandshakeFieldB64(m2.e_b, 32, 'e_b');
    const nB = decodeHandshakeFieldB64(m2.n_b, 32, 'n_b');
    shared = await x25519SharedSecret(ephA.privateKey, eB);

    if (mode === 1) {
      hs = await computeQrOobHandshake({ purpose, roomId, shared, oobSecret, eA: ephA.publicKey, nA, eB, nB });
      const peerMacB = decodeHandshakeFieldB64(m2.mac_b, 32, 'mac_b');
      if (!constantTimeEqual(peerMacB, hs.macB)) {
        zeroHandshakeSecrets(hs);
        await closeRoom(client, roomId, roomToken, 'verify_failed');
        roomToken = null;
        throw new SyncError(ErrorCode.ERR_SAS_MISMATCH, 'QR OOB key confirmation MAC_B mismatch');
      }
      const m3Res = await postRoomMessage(
        client,
        roomId,
        roomToken,
        'handshake',
        { proto_v: PROTO_VERSION, mode: 1, mac_a: bytesToB64u(hs.macA) },
        signal,
      );
      seq = m3Res.seq;
      const finalToken = roomToken;
      roomToken = null;
      zeroBytes(hs.confirmKeyA);
      zeroBytes(hs.confirmKeyB);
      return { roomId, pipeId: room.pipe_id, roomToken: finalToken, seq, hs, mode };
    }

    // mode === 2 (Commit-Reveal X25519 + input-style 6-digit SAS)
    hs = await computeCommitSasHandshake({ purpose, roomId, shared, commitA, eA: ephA.publicKey, nA, eB, nB });
    const m3Res = await postRoomMessage(
      client,
      roomId,
      roomToken,
      'handshake',
      {
        proto_v: PROTO_VERSION,
        mode: 2,
        e_a: bytesToB64u(ephA.publicKey),
        n_a: bytesToB64u(nA),
        mac_a: bytesToB64u(hs.macA),
      },
      signal,
    );
    seq = m3Res.seq;

    const { msg: m4Msg, seq: s4 } = await waitRoomMessage(
      client,
      roomId,
      roomToken,
      seq,
      (m) => m.from === 'receiver' && m.kind === 'handshake',
      { timeoutMs, preferPoll, signal },
    );
    seq = s4;
    const m4 = parseHandshakeJsonB64(m4Msg.msg_b64, 'M4');
    if (m4.proto_v !== PROTO_VERSION || m4.mode !== 2 || typeof m4.mac_b !== 'string') {
      zeroHandshakeSecrets(hs);
      await closeRoom(client, roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, 'invalid M4 handshake frame');
    }
    const peerMacB = decodeHandshakeFieldB64(m4.mac_b, 32, 'mac_b');
    if (!constantTimeEqual(peerMacB, hs.macB)) {
      zeroHandshakeSecrets(hs);
      await closeRoom(client, roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_SAS_MISMATCH, 'Commit-SAS key confirmation MAC_B mismatch');
    }

    if (typeof onSASInput !== 'function') {
      zeroHandshakeSecrets(hs);
      await closeRoom(client, roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_SAS_MISMATCH, 'mode=2 requires onSASInput callback to verify 6-digit SAS');
    }
    const expectedSasBytes = utf8Encode(hs.sasStr);
    let verified = false;
    for (let tries = 0; tries < 3; tries++) {
      const entered = await onSASInput({ attempt: tries + 1, maxAttempts: 3 });
      if (entered == null) break;
      const cleaned = String(entered).replace(/[\s-]+/g, '');
      if (cleaned.length === 6 && constantTimeEqual(utf8Encode(cleaned), expectedSasBytes)) {
        verified = true;
        break;
      }
    }
    if (!verified) {
      zeroHandshakeSecrets(hs);
      await closeRoom(client, roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_SAS_MISMATCH, '6-digit SAS verification failed; room burned');
    }

    const finalToken = roomToken;
    roomToken = null;
    zeroBytes(hs.confirmKeyA);
    zeroBytes(hs.confirmKeyB);
    return { roomId, pipeId: room.pipe_id, roomToken: finalToken, seq, hs, mode };
  } catch (err) {
    zeroHandshakeSecrets(hs);
    if (roomToken) {
      await burnOrCloseRoomOnError(client, roomId, roomToken, err, signal);
    }
    throw err;
  } finally {
    zeroBytes(ephA.privateKey);
    zeroBytes(nA);
    zeroBytes(oobSecret);
    zeroBytes(shared);
  }
}

export async function runFlow1Responder(
  client,
  pairInput,
  {
    expectedPurpose,
    preJoined = null,
    onSASDisplay,
    onSASConfirm,
    timeoutMs = DEFAULT_HANDSHAKE_TIMEOUT_MS,
    preferPoll = false,
    signal,
  } = {},
) {
  const trimmedInput = typeof pairInput === 'string' ? pairInput.trim() : '';
  const parsed = typeof pairInput === 'object' && pairInput !== null && pairInput.roomId
    ? pairInput
    : trimmedInput.toLowerCase().startsWith('synctool://pair')
      ? parsePairURI(trimmedInput)
      : { roomId: normalizeRoomId(trimmedInput), mode: 2, purpose: expectedPurpose, oobSecret: null };

  if (expectedPurpose && parsed.purpose && parsed.purpose !== expectedPurpose) {
    throw new SyncError(ErrorCode.ERR_BAD_REQUEST, `expected purpose=${expectedPurpose}, got ${parsed.purpose}`);
  }

  let joined = preJoined;
  if (!joined) {
    const joinRes = await client._signedRequest({
      method: 'POST',
      path: `/v1/rooms/${parsed.roomId}/join`,
      jsonBody: {},
      signal,
    });
    joined = await joinRes.json();
  }
  let roomToken = joined.receiver_token;
  let seq = joined.seq ?? 0;

  const ephB = await generateX25519KeyPair();
  const nB = randomBytes(32);
  let shared = null;
  let oobBytes = null;
  let hs = null;

  try {
    let m1Msg = (joined.messages || []).find((m) => m.from === 'sender' && m.kind === 'handshake');
    if (!m1Msg) {
      const waited = await waitRoomMessage(
        client,
        parsed.roomId,
        roomToken,
        seq,
        (m) => m.from === 'sender' && m.kind === 'handshake',
        { timeoutMs, preferPoll, signal },
      );
      m1Msg = waited.msg;
      seq = waited.seq;
    }
    const m1 = parseHandshakeJsonB64(m1Msg.msg_b64, 'M1');
    const mode = m1.mode;
    const purpose = m1.purpose;
    if (Number.isInteger(m1.proto_v) && m1.proto_v > PROTO_VERSION) {
      await closeRoom(client, parsed.roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_UNSUPPORTED_VERSION, `unsupported M1 proto_v: ${m1.proto_v}`, {
        details: { proto_v: m1.proto_v, supported_proto_v: PROTO_VERSION },
      });
    }
    if (m1.proto_v !== PROTO_VERSION || (mode !== 1 && mode !== 2) || (expectedPurpose && purpose !== expectedPurpose)) {
      await closeRoom(client, parsed.roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, 'invalid M1 handshake parameters');
    }

    if (mode === 1) {
      if (!parsed.oobSecret) {
        await closeRoom(client, parsed.roomId, roomToken, 'verify_failed');
        roomToken = null;
        throw new SyncError(ErrorCode.ERR_URI_INVALID, 'room requires mode=1 QR oob_secret (#s=)');
      }
      const eA = decodeHandshakeFieldB64(m1.e_a, 32, 'e_a');
      const nA = decodeHandshakeFieldB64(m1.n_a, 32, 'n_a');
      oobBytes = decodeHandshakeFieldB64(parsed.oobSecret, 16, 'oob_secret');
      shared = await x25519SharedSecret(ephB.privateKey, eA);
      hs = await computeQrOobHandshake({
        purpose,
        roomId: parsed.roomId,
        shared,
        oobSecret: oobBytes,
        eA,
        nA,
        eB: ephB.publicKey,
        nB,
      });
      const m2Res = await postRoomMessage(
        client,
        parsed.roomId,
        roomToken,
        'handshake',
        {
          proto_v: PROTO_VERSION,
          mode: 1,
          e_b: bytesToB64u(ephB.publicKey),
          n_b: bytesToB64u(nB),
          mac_b: bytesToB64u(hs.macB),
        },
        signal,
      );
      seq = m2Res.seq;

      const { msg: m3Msg, seq: s3 } = await waitRoomMessage(
        client,
        parsed.roomId,
        roomToken,
        seq,
        (m) => m.from === 'sender' && m.kind === 'handshake',
        { timeoutMs, preferPoll, signal },
      );
      seq = s3;
      const m3 = parseHandshakeJsonB64(m3Msg.msg_b64, 'M3');
      if (m3.proto_v !== PROTO_VERSION || m3.mode !== 1 || typeof m3.mac_a !== 'string') {
        zeroHandshakeSecrets(hs);
        await closeRoom(client, parsed.roomId, roomToken, 'verify_failed');
        roomToken = null;
        throw new SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, 'invalid M3 handshake frame');
      }
      const peerMacA = decodeHandshakeFieldB64(m3.mac_a, 32, 'mac_a');
      if (!constantTimeEqual(peerMacA, hs.macA)) {
        zeroHandshakeSecrets(hs);
        await closeRoom(client, parsed.roomId, roomToken, 'verify_failed');
        roomToken = null;
        throw new SyncError(ErrorCode.ERR_SAS_MISMATCH, 'QR OOB key confirmation MAC_A mismatch');
      }
      const finalToken = roomToken;
      roomToken = null;
      zeroBytes(hs.confirmKeyA);
      zeroBytes(hs.confirmKeyB);
      return { roomId: parsed.roomId, pipeId: joined.pipe_id, roomToken: finalToken, seq, hs, mode, purpose };
    }

    if (typeof onSASConfirm !== 'function') {
      await closeRoom(client, parsed.roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(
        ErrorCode.ERR_SAS_MISMATCH,
        'mode=2 responder requires onSASConfirm({ sas, formattedSas }) => boolean | Promise<boolean>',
      );
    }

    const commitA = decodeHandshakeFieldB64(m1.commit_a, 32, 'commit_a');
    const m2Res = await postRoomMessage(
      client,
      parsed.roomId,
      roomToken,
      'handshake',
      { proto_v: PROTO_VERSION, mode: 2, e_b: bytesToB64u(ephB.publicKey), n_b: bytesToB64u(nB) },
      signal,
    );
    seq = m2Res.seq;

    const { msg: m3Msg, seq: s3 } = await waitRoomMessage(
      client,
      parsed.roomId,
      roomToken,
      seq,
      (m) => m.from === 'sender' && m.kind === 'handshake',
      { timeoutMs, preferPoll, signal },
    );
    seq = s3;
    const m3 = parseHandshakeJsonB64(m3Msg.msg_b64, 'M3');
    if (m3.proto_v !== PROTO_VERSION || m3.mode !== 2) {
      await closeRoom(client, parsed.roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_CRYPTO_HANDSHAKE_FAILED, 'invalid M3 handshake frame');
    }
    const eA = decodeHandshakeFieldB64(m3.e_a, 32, 'e_a');
    const nA = decodeHandshakeFieldB64(m3.n_a, 32, 'n_a');
    const peerMacA = decodeHandshakeFieldB64(m3.mac_a, 32, 'mac_a');

    const recomputedCommit = await computeCommitA({ purpose, roomId: parsed.roomId, eA, nA });
    if (!constantTimeEqual(recomputedCommit, commitA)) {
      await closeRoom(client, parsed.roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_SAS_MISMATCH, 'Commit-Reveal commit_a verification failed; room burned');
    }

    shared = await x25519SharedSecret(ephB.privateKey, eA);
    hs = await computeCommitSasHandshake({
      purpose,
      roomId: parsed.roomId,
      shared,
      commitA,
      eA,
      nA,
      eB: ephB.publicKey,
      nB,
    });
    if (!constantTimeEqual(peerMacA, hs.macA)) {
      zeroHandshakeSecrets(hs);
      await closeRoom(client, parsed.roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_SAS_MISMATCH, 'Commit-SAS key confirmation MAC_A mismatch');
    }

    const m4Res = await postRoomMessage(
      client,
      parsed.roomId,
      roomToken,
      'handshake',
      { proto_v: PROTO_VERSION, mode: 2, mac_b: bytesToB64u(hs.macB) },
      signal,
    );
    seq = m4Res.seq;

    const formattedSas = `${hs.sasStr.slice(0, 3)} ${hs.sasStr.slice(3)}`;
    const sasInfo = { sas: hs.sasStr, formatted: formattedSas, formattedSas };
    if (onSASDisplay) {
      await onSASDisplay(sasInfo);
    }

    let confirmed = false;
    try {
      confirmed = (await onSASConfirm(sasInfo)) === true;
    } catch (confirmErr) {
      zeroHandshakeSecrets(hs);
      await closeRoom(client, parsed.roomId, roomToken, 'verify_failed');
      roomToken = null;
      if (confirmErr instanceof SyncError) throw confirmErr;
      throw new SyncError(ErrorCode.ERR_SAS_MISMATCH, 'responder SAS confirmation rejected; room burned', {
        cause: confirmErr,
      });
    }
    if (!confirmed) {
      zeroHandshakeSecrets(hs);
      await closeRoom(client, parsed.roomId, roomToken, 'verify_failed');
      roomToken = null;
      throw new SyncError(ErrorCode.ERR_SAS_MISMATCH, 'responder rejected 6-digit SAS verification; room burned');
    }

    const finalToken = roomToken;
    roomToken = null;
    zeroBytes(hs.confirmKeyA);
    zeroBytes(hs.confirmKeyB);
    return { roomId: parsed.roomId, pipeId: joined.pipe_id, roomToken: finalToken, seq, hs, mode, purpose };
  } catch (err) {
    zeroHandshakeSecrets(hs);
    if (roomToken) {
      await burnOrCloseRoomOnError(client, parsed.roomId, roomToken, err, signal);
    }
    throw err;
  } finally {
    zeroBytes(ephB.privateKey);
    zeroBytes(nB);
    zeroBytes(oobBytes);
    zeroBytes(shared);
  }
}

// ============================================================================
// Flow 1: Device Binding (Supports Both Spool Enabled & --spool=off)
// ============================================================================

async function bestEffortDeleteDepositToken(client, tokenId) {
  if (!tokenId) return true;
  const { signal: timeoutSig, cleanup } = createTimeoutSignal(5_000);
  try {
    const mb = await client.getMailboxIdentity();
    await client._signedRequest({
      method: 'DELETE',
      path: `/v1/mailboxes/${mb.mailboxId}/deposit-tokens/${tokenId}`,
      signMailbox: true,
      mailboxId: mb.mailboxId,
      signal: timeoutSig,
    });
    return true;
  } catch (err) {
    if (err instanceof SyncError && (err.code === ErrorCode.ERR_NOT_FOUND || err.code === ErrorCode.ERR_SPOOL_DISABLED)) {
      return true;
    }
    return false;
  } finally {
    cleanup();
  }
}

async function buildSelfBindPayload(client, caps, label, platform, signal) {
  const id = await client.getIdentity();
  const issuedAt = client._localNowSec();
  const cardSig = await signDeviceCard(id.signSeed, id.signPk, id.kemPk, issuedAt);
  const deviceCard = {
    device_id: id.deviceId,
    sign_pk: bytesToB64u(id.signPk),
    kem_pk: bytesToB64u(id.kemPk),
    issued_at: issuedAt,
    card_sig: bytesToB64u(cardSig),
    label: label || client.label,
    platform: platform || client.platform,
  };

  let mailbox = null;
  let inboundTokenId = null;
  let inboundTokenHash = null;
  if (caps?.spool?.enabled) {
    try {
      const mb = await client.getMailboxIdentity();
      const regRes = await client.registerMailbox({ signal });
      if (regRes?.registered !== false) {
        const rawDepositToken = bytesToB64u(randomBytes(32));
        const candidateTokenId = `dt_${bytesToHex(randomBytes(8))}`;
        const tokenHashHex = await hashDepositToken(rawDepositToken);
        await client._signedRequest({
          method: 'POST',
          path: `/v1/mailboxes/${mb.mailboxId}/deposit-tokens`,
          jsonBody: { token_id: candidateTokenId, token_hash_hex: tokenHashHex },
          signMailbox: true,
          mailboxId: mb.mailboxId,
          signal,
        });
        inboundTokenId = candidateTokenId;
        inboundTokenHash = tokenHashHex;
        mailbox = {
          relay_origin: client.relay.origin,
          mailbox_id: mb.mailboxId,
          deposit_token: rawDepositToken,
        };
      }
    } catch (err) {
      if (!(err instanceof SyncError && err.code === ErrorCode.ERR_SPOOL_DISABLED)) {
        throw err;
      }
      mailbox = null;
      inboundTokenId = null;
      inboundTokenHash = null;
    }
  }

  return {
    payload: mailbox ? { device_card: deviceCard, mailbox } : { device_card: deviceCard, mailbox: null },
    inboundTokenId,
    inboundTokenHash,
  };
}

async function storePeerBindPayload(client, peerPayload, inboundTokenId, inboundTokenHash) {
  const dc = peerPayload?.device_card;
  if (!dc || !(await verifyDeviceCard(dc))) {
    throw new SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, 'peer DeviceCard signature verification failed');
  }
  const peerDeviceId = dc.device_id.toLowerCase();
  const prevCard = await client.keyStore.getDevice(peerDeviceId);
  const oldTokenId = prevCard?.inbound_token_id && prevCard.inbound_token_id !== inboundTokenId
    ? prevCard.inbound_token_id
    : null;

  const mb = peerPayload.mailbox ?? null;
  const peerRelayOrigin = mb?.relay_origin ? canonicalizeRelayOrigin(mb.relay_origin).origin : client.relay.origin;
  const peerRelayId = await deriveRelayId(peerRelayOrigin);

  const staleTokenIds = Array.isArray(prevCard?.stale_inbound_token_ids)
    ? [...prevCard.stale_inbound_token_ids]
    : [];
  if (oldTokenId) {
    const deleted = await bestEffortDeleteDepositToken(client, oldTokenId);
    if (!deleted && !staleTokenIds.includes(oldTokenId)) {
      staleTokenIds.push(oldTokenId);
    }
  }

  const card = {
    device_id: peerDeviceId,
    label: dc.label || 'Peer Device',
    platform: dc.platform || 'unknown',
    sign_pk: dc.sign_pk,
    kem_pk: dc.kem_pk,
    issued_at: dc.issued_at,
    card_sig: dc.card_sig,
    relay_origin: peerRelayOrigin,
    relay_id: peerRelayId,
    mailbox_id: mb?.mailbox_id ?? null,
    outbound_deposit_token: mb?.deposit_token ?? null,
    inbound_token_id: inboundTokenId ?? null,
    inbound_token_hash: inboundTokenHash ?? null,
    paired_at: client._localNowSec(),
    revoked: false,
    ...(staleTokenIds.length > 0 ? { stale_inbound_token_ids: staleTokenIds } : {}),
  };
  await client.keyStore.putDevice(card);
  return card;
}

function encodePairBindMessage(ctBytes) {
  return { proto_v: PROTO_VERSION, op: 'pair_bind', ct: bytesToB64u(ctBytes) };
}

function extractPairBindCiphertext(msgB64) {
  let raw;
  try {
    raw = b64uToBytes(msgB64);
  } catch (err) {
    throw new SyncError(ErrorCode.ERR_CRYPTO_DECRYPT_FAILED, 'invalid base64url in pair_bind frame', { cause: err });
  }
  if (raw.length > 0 && raw[0] === 0x7b /* '{' */) {
    try {
      const parsed = JSON.parse(utf8Decode(raw));
      if (parsed && typeof parsed.ct === 'string') return b64uToBytes(parsed.ct);
      if (parsed && typeof parsed.bind_ct === 'string') return b64uToBytes(parsed.bind_ct);
    } catch { /* fall through to raw ciphertext */ }
  }
  return raw;
}

export async function startDeviceBindImpl(client, opts = {}) {
  const caps = await client.capabilities({ signal: opts.signal });
  const { roomId, roomToken, seq: s0, hs } = await runFlow1Initiator(client, {
    purpose: 'pair',
    mode: opts.mode ?? 1,
    includeRelay: opts.includeRelay ?? false,
    ttlSec: opts.ttlSec ?? 300,
    onOfferReady: opts.onOfferReady,
    onSASInput: opts.onSASInput,
    timeoutMs: opts.timeoutMs,
    preferPoll: opts.preferPoll,
    signal: opts.signal,
  });
  let createdTokenId = null;
  let saved = false;
  try {
    const { payload, inboundTokenId, inboundTokenHash } = await buildSelfBindPayload(
      client,
      caps,
      opts.label,
      opts.platform,
      opts.signal,
    );
    createdTokenId = inboundTokenId;
    const ctA = await sealPairBindPayload(hs.sessionKey, hs.prk, hs.th, 'a', payload);
    const sent = await postRoomMessage(client, roomId, roomToken, 'handshake', encodePairBindMessage(ctA), opts.signal);
    const { msg: peerMsg } = await waitRoomMessage(
      client,
      roomId,
      roomToken,
      Math.max(s0, sent.seq),
      (m) => m.from === 'receiver' && m.kind === 'handshake',
      { timeoutMs: opts.timeoutMs, preferPoll: opts.preferPoll, signal: opts.signal },
    );
    const peerCt = extractPairBindCiphertext(peerMsg.msg_b64);
    const peerPayload = await openPairBindPayload(hs.sessionKey, hs.prk, hs.th, 'b', peerCt);
    const card = await storePeerBindPayload(client, peerPayload, inboundTokenId, inboundTokenHash);
    saved = true;
    await closeRoom(client, roomId, roomToken, 'completed');
    return card;
  } catch (err) {
    if (!saved && createdTokenId) {
      await bestEffortDeleteDepositToken(client, createdTokenId);
    }
    await burnOrCloseRoomOnError(client, roomId, roomToken, err, opts.signal);
    throw err;
  } finally {
    zeroHandshakeSecrets(hs);
  }
}

export async function acceptDeviceBindImpl(client, pairInput, opts = {}) {
  const caps = await client.capabilities({ signal: opts.signal });
  const { roomId, roomToken, seq: s0, hs } = await runFlow1Responder(client, pairInput, {
    expectedPurpose: 'pair',
    onSASDisplay: opts.onSASDisplay,
    onSASConfirm: opts.onSASConfirm,
    timeoutMs: opts.timeoutMs,
    preferPoll: opts.preferPoll,
    signal: opts.signal,
  });
  let createdTokenId = null;
  let saved = false;
  try {
    const { msg: peerMsg } = await waitRoomMessage(
      client,
      roomId,
      roomToken,
      s0,
      (m) => m.from === 'sender' && m.kind === 'handshake',
      { timeoutMs: opts.timeoutMs, preferPoll: opts.preferPoll, signal: opts.signal },
    );
    const peerCt = extractPairBindCiphertext(peerMsg.msg_b64);
    const peerPayload = await openPairBindPayload(hs.sessionKey, hs.prk, hs.th, 'a', peerCt);
    if (!peerPayload?.device_card || !(await verifyDeviceCard(peerPayload.device_card))) {
      throw new SyncError(ErrorCode.ERR_CRYPTO_SIGNATURE_INVALID, 'peer DeviceCard signature verification failed');
    }
    const { payload, inboundTokenId, inboundTokenHash } = await buildSelfBindPayload(
      client,
      caps,
      opts.label,
      opts.platform,
      opts.signal,
    );
    createdTokenId = inboundTokenId;
    const card = await storePeerBindPayload(client, peerPayload, inboundTokenId, inboundTokenHash);
    saved = true;
    const ctB = await sealPairBindPayload(hs.sessionKey, hs.prk, hs.th, 'b', payload);
    await postRoomMessage(client, roomId, roomToken, 'handshake', encodePairBindMessage(ctB), opts.signal);
    return card;
  } catch (err) {
    if (!saved && createdTokenId) {
      await bestEffortDeleteDepositToken(client, createdTokenId);
    }
    await burnOrCloseRoomOnError(client, roomId, roomToken, err, opts.signal);
    throw err;
  } finally {
    zeroHandshakeSecrets(hs);
  }
}
