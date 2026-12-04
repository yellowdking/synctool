package com.yellowdking.synctool.crypto

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.math.ec.rfc7748.X25519
import org.bouncycastle.math.ec.rfc8032.Ed25519

sealed class CryptoException(message: String, cause: Throwable? = null) : Exception(message, cause) {
    class InvalidSeed(message: String = "device_master_seed must be 32 bytes") : CryptoException(message)
    class InvalidKeyLength(message: String = "invalid key length") : CryptoException(message)
    class AllZeroSharedKey(message: String = "x25519 shared secret is all zeros") : CryptoException(message)
    class InvalidRelayUrl(message: String = "invalid canonical relay origin") : CryptoException(message)
    class InvalidSignature(message: String = "invalid ed25519 signature") : CryptoException(message)
    class DeviceIdMismatch(message: String = "device_id does not match sign_pk") : CryptoException(message)
    class MailboxIdMismatch(message: String = "mailbox_id does not match mailbox_auth_pk") : CryptoException(message)
    class InvalidRoomId(message: String = "invalid crockford base32 room_id") : CryptoException(message)
    class InvalidPurpose(message: String = "invalid handshake purpose") : CryptoException(message)
    class CommitMismatch(message: String = "handshake commit_a verification failed") : CryptoException(message)
    class MacMismatch(message: String = "handshake key confirmation mac mismatch") : CryptoException(message)
    class SasMismatch(message: String = "handshake sas mismatch") : CryptoException(message)
    class DecryptFailed(message: String = "aead decryption failed", cause: Throwable? = null) : CryptoException(message, cause)
    class InvalidCtrlSeq(message: String = "invalid pipe control sequence number") : CryptoException(message)
    class InvalidOobSecret(message: String = "oob_secret must be 16 bytes") : CryptoException(message)
    class InvalidSealedHeader(message: String = "invalid 208-byte sealed header") : CryptoException(message)
    class RecipientMismatch(message: String = "sealed header recipient_device_id mismatch") : CryptoException(message)
    class UntrustedSender(message: String = "sealed header sender_device_id not trusted") : CryptoException(message)
    class StreamTruncated(message: String = "stream truncated: missing authenticated final block", cause: Throwable? = null) : CryptoException(message, cause)
    class StreamTooLarge(message: String = "stream exceeds maximum 2^32 block limit") : CryptoException(message)
    class InvalidPadding(message: String = "invalid manifest 4 KiB padding") : CryptoException(message)
    class InvalidBlockSize(message: String = "invalid ciphertext block length") : CryptoException(message)
    class InvalidPartId(message: String = "part_id out of range 0..63") : CryptoException(message)
}

class DeviceKeys(
    val masterSeed: ByteArray,
    val masterPrk: ByteArray,
    val signSeed: ByteArray,
    val signPub: ByteArray,
    val kemPrivBytes: ByteArray,
    val kemPubBytes: ByteArray,
    val localMetaKey: ByteArray,
    val deviceIdRaw: ByteArray,
    val deviceId: String,
) {
    fun deriveMailboxKeys(relayId: String): MailboxKeys {
        return KeysAndAuth.deriveMailboxKeys(masterPrk, relayId)
    }

    fun zero() {
        KeysAndAuth.zeroBytes(masterSeed, masterPrk, signSeed, kemPrivBytes, localMetaKey)
    }
}

class MailboxKeys(
    val relayId: String,
    val authSeed: ByteArray,
    val authPub: ByteArray,
    val mailboxId: String,
) {
    fun zero() {
        KeysAndAuth.zeroBytes(authSeed)
    }
}

object KeysAndAuth {
    const val MASTER_SEED_SIZE: Int = 32
    const val DEVICE_ID_RAW_SIZE: Int = 16
    const val MSG_ID_RAW_SIZE: Int = 16

    const val HEADER_RELAY_TS: String = "X-Sync-TS"
    const val HEADER_RELAY_NONCE: String = "X-Sync-Nonce"
    const val HEADER_RELAY_SIG: String = "X-Sync-Sig"
    const val HEADER_ROOM_TOKEN: String = "X-Sync-Room-Token"
    const val HEADER_MAILBOX_SIG: String = "X-Sync-Mailbox-Sig"
    const val HEADER_DEPOSIT_TOKEN: String = "X-Sync-Deposit-Token"
    const val HEADER_UPLOAD_TOKEN: String = "X-Sync-Upload-Token"
    const val HEADER_CLIENT_AGENT: String = "X-Sync-Client"

    private val MASTER_SEED_SALT = "synctool-v1/master-seed-salt".toByteArray(StandardCharsets.UTF_8)
    private val INFO_ED25519_SIGN = "synctool-v1/ed25519-sign".toByteArray(StandardCharsets.UTF_8)
    private val INFO_X25519_KEM = "synctool-v1/x25519-kem".toByteArray(StandardCharsets.UTF_8)
    private const val INFO_MAILBOX_AUTH_PFX = "synctool-v1/mailbox-auth/"
    private val INFO_LOCAL_META_KEY = "synctool-v1/local-storage-key".toByteArray(StandardCharsets.UTF_8)

    private val PREFIX_RELAY_ID = "synctool-v1/relay-id:".toByteArray(StandardCharsets.UTF_8)
    private val PREFIX_DEVICE_ID = "synctool-v1/device-id:".toByteArray(StandardCharsets.UTF_8)
    private val PREFIX_MAILBOX_ID = "synctool-v1/mailbox-id:".toByteArray(StandardCharsets.UTF_8)
    private val PREFIX_DEVICE_CARD = "synctool-v1/device-card\n".toByteArray(StandardCharsets.UTF_8)

    // RFC 8410 DER prefixes (CRYPTO_AND_AUTH.md §2.2)
    val ED25519_PKCS8_PREFIX: ByteArray = byteArrayOf(
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20
    )
    val X25519_PKCS8_PREFIX: ByteArray = byteArrayOf(
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20
    )
    val ED25519_SPKI_PREFIX: ByteArray = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    )
    val X25519_SPKI_PREFIX: ByteArray = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00
    )

    // Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493
    private val ED25519_ORDER_L = BigInteger("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", 16)
    // Ed25519 field prime p = 2^255 - 19
    private val ED25519_FIELD_P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))

    // Canonical & sign-flipped encodings of all 8 Ed25519 small-order torsion points
    private val ED25519_SMALL_ORDER_PKS: List<ByteArray> = listOf(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ).map { fromHex(it) }

    private val ZERO_32 = ByteArray(32)
    private val HEX_CHARS = "0123456789abcdef".toCharArray()
    private val B64U_ENCODER = Base64.getUrlEncoder().withoutPadding()
    private val B64U_DECODER = Base64.getUrlDecoder()
    private val csprng = SecureRandom()

    fun randomBytes(n: Int): ByteArray {
        require(n >= 0) { "negative byte length" }
        val buf = ByteArray(n)
        if (n > 0) csprng.nextBytes(buf)
        return buf
    }

    fun generateMasterSeed(): ByteArray = randomBytes(MASTER_SEED_SIZE)

    fun zeroBytes(vararg arrays: ByteArray?) {
        for (a in arrays) {
            a?.fill(0)
        }
    }

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        return a.size == b.size && MessageDigest.isEqual(a, b)
    }

    fun toLowerHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xff
            out[i * 2] = HEX_CHARS[v ushr 4]
            out[i * 2 + 1] = HEX_CHARS[v and 0x0f]
        }
        return String(out)
    }

    fun fromHex(hex: String): ByteArray {
        if (hex.length % 2 != 0) {
            throw IllegalArgumentException("odd-length hex string")
        }
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = hexDigit(hex[i * 2])
            val lo = hexDigit(hex[i * 2 + 1])
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    private fun hexDigit(c: Char): Int = when (c) {
        in '0'..'9' -> c.code - '0'.code
        in 'a'..'f' -> c.code - 'a'.code + 10
        in 'A'..'F' -> c.code - 'A'.code + 10
        else -> throw IllegalArgumentException("invalid hex char")
    }

    fun isLowerHex(s: String, wantLen: Int): Boolean {
        if (s.length != wantLen) return false
        for (i in s.indices) {
            val c = s[i]
            if (c !in '0'..'9' && c !in 'a'..'f') return false
        }
        return true
    }

    fun b64uEncode(bytes: ByteArray): String = B64U_ENCODER.encodeToString(bytes)

    fun b64uDecode(s: String): ByteArray {
        if (s.isEmpty()) return ByteArray(0)
        for (i in s.indices) {
            val c = s[i]
            val ok = (c in 'A'..'Z') || (c in 'a'..'z') || (c in '0'..'9') || c == '-' || c == '_'
            if (!ok) throw IllegalArgumentException("invalid unpadded base64url character")
        }
        if (s.length % 4 == 1) {
            throw IllegalArgumentException("invalid base64url length")
        }
        val decoded = B64U_DECODER.decode(s)
        // Enforce canonical unpadded base64url (reject non-zero trailing pad bits)
        if (B64U_ENCODER.encodeToString(decoded) != s) {
            throw IllegalArgumentException("non-canonical base64url encoding")
        }
        return decoded
    }

    fun sha256(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        for (p in parts) {
            md.update(p)
        }
        return md.digest()
    }

    fun hmacSha256(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        val actualKey = if (key.isEmpty()) ZERO_32 else key
        mac.init(SecretKeySpec(actualKey, "HmacSHA256"))
        for (p in parts) {
            mac.update(p)
        }
        return mac.doFinal()
    }

    /**
     * RFC 5869 HKDF-Extract(salt, ikm) with SHA-256.
     */
    fun hkdfExtract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val actualSalt = if (salt.isEmpty()) ZERO_32 else salt
        return hmacSha256(actualSalt, ikm)
    }

    /**
     * RFC 5869 HKDF-Expand(prk, info, length) with SHA-256.
     */
    fun hkdfExpand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        if (prk.size != 32) throw CryptoException.InvalidKeyLength("HKDF PRK must be 32 bytes")
        require(length in 0..(255 * 32)) { "HKDF length out of bounds: $length" }
        if (length == 0) return ByteArray(0)

        val mac = Mac.getInstance("HmacSHA256")
        val keySpec = SecretKeySpec(prk, "HmacSHA256")
        val out = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        try {
            while (offset < length) {
                mac.init(keySpec)
                if (t.isNotEmpty()) mac.update(t)
                if (info.isNotEmpty()) mac.update(info)
                mac.update(counter.toByte())
                val nextT = mac.doFinal()
                zeroBytes(t)
                t = nextT
                val take = minOf(32, length - offset)
                System.arraycopy(t, 0, out, offset, take)
                offset += take
                counter++
            }
        } finally {
            zeroBytes(t)
        }
        return out
    }

    fun aesGcmSeal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray?): ByteArray {
        if (key.size != 32 || nonce.size != 12) {
            throw CryptoException.InvalidKeyLength("AES-256-GCM requires 32B key and 12B nonce")
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(plaintext)
    }

    fun aesGcmOpen(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray?): ByteArray {
        if (key.size != 32 || nonce.size != 12) {
            throw CryptoException.InvalidKeyLength("AES-256-GCM requires 32B key and 12B nonce")
        }
        if (ciphertext.size < 16) {
            throw CryptoException.DecryptFailed("ciphertext shorter than 16B GCM tag")
        }
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            if (aad != null && aad.isNotEmpty()) {
                cipher.updateAAD(aad)
            }
            cipher.doFinal(ciphertext)
        } catch (e: GeneralSecurityException) {
            throw CryptoException.DecryptFailed("AES-256-GCM authentication failed", e)
        }
    }

    // --- Direct Low-Level BouncyCastle X25519 & Ed25519 (ZERO JCA Provider Registration!) ---

    fun generateEphemeralX25519(): Pair<ByteArray, ByteArray> {
        val sk = randomBytes(32)
        val pk = x25519PublicKeyFromPrivate(sk)
        return sk to pk
    }

    fun x25519PublicKeyFromPrivate(sk32: ByteArray): ByteArray {
        if (sk32.size != 32) throw CryptoException.InvalidKeyLength("X25519 private key must be 32 bytes")
        val pk = ByteArray(32)
        X25519.scalarMultBase(sk32, 0, pk, 0)
        return pk
    }

    fun x25519SharedSecret(localPriv32: ByteArray, peerPub32: ByteArray): ByteArray {
        if (localPriv32.size != 32 || peerPub32.size != 32) {
            throw CryptoException.InvalidKeyLength("X25519 keys must be 32 bytes")
        }
        val shared = ByteArray(32)
        X25519.scalarMult(localPriv32, 0, peerPub32, 0, shared, 0)
        if (MessageDigest.isEqual(shared, ZERO_32)) {
            zeroBytes(shared)
            throw CryptoException.AllZeroSharedKey()
        }
        return shared
    }

    fun ed25519PublicKeyFromSeed(seed32: ByteArray): ByteArray {
        if (seed32.size != 32) throw CryptoException.InvalidKeyLength("Ed25519 seed must be 32 bytes")
        val pk = ByteArray(32)
        Ed25519.generatePublicKey(seed32, 0, pk, 0)
        return pk
    }

    fun ed25519Sign(seed32: ByteArray, message: ByteArray): ByteArray {
        if (seed32.size != 32) throw CryptoException.InvalidKeyLength("Ed25519 seed must be 32 bytes")
        val sig = ByteArray(64)
        Ed25519.sign(seed32, 0, message, 0, message.size, sig, 0)
        return sig
    }

    fun isSmallOrderOrNonCanonicalEd25519Pk(pk32: ByteArray): Boolean {
        if (pk32.size != 32) return true
        for (torsion in ED25519_SMALL_ORDER_PKS) {
            if (MessageDigest.isEqual(pk32, torsion)) {
                return true
            }
        }
        // Check canonical y < 2^255 - 19 (little-endian with sign bit cleared)
        val yBigEndian = ByteArray(32)
        for (i in 0 until 32) {
            yBigEndian[i] = pk32[31 - i]
        }
        yBigEndian[0] = (yBigEndian[0].toInt() and 0x7f).toByte()
        val y = BigInteger(1, yBigEndian)
        return y >= ED25519_FIELD_P
    }

    fun isCanonicalEd25519Scalar(sig64: ByteArray, scalarOffset: Int = 32): Boolean {
        if (sig64.size < scalarOffset + 32) return false
        val sBigEndian = ByteArray(32)
        for (i in 0 until 32) {
            sBigEndian[i] = sig64[scalarOffset + 31 - i]
        }
        val s = BigInteger(1, sBigEndian)
        return s >= BigInteger.ZERO && s < ED25519_ORDER_L
    }

    fun ed25519VerifyStrict(pk32: ByteArray, message: ByteArray, sig64: ByteArray): Boolean {
        if (pk32.size != 32 || sig64.size != 64) return false
        if (isSmallOrderOrNonCanonicalEd25519Pk(pk32)) return false
        if (!isCanonicalEd25519Scalar(sig64, 32)) return false
        return Ed25519.verify(sig64, 0, pk32, 0, message, 0, message.size)
    }

    // --- Single-Seed Key Hierarchy (CRYPTO_AND_AUTH.md §3) ---

    fun deriveDeviceKeys(seed: ByteArray): DeviceKeys {
        if (seed.size != MASTER_SEED_SIZE) {
            throw CryptoException.InvalidSeed()
        }
        val masterPrk = hkdfExtract(MASTER_SEED_SALT, seed)
        val signSeed = hkdfExpand(masterPrk, INFO_ED25519_SIGN, 32)
        val kemSk = hkdfExpand(masterPrk, INFO_X25519_KEM, 32)
        val localMeta = hkdfExpand(masterPrk, INFO_LOCAL_META_KEY, 32)
        val signPub = ed25519PublicKeyFromSeed(signSeed)
        val kemPub = x25519PublicKeyFromPrivate(kemSk)
        val (devRaw, devHex) = deriveDeviceId(signPub)
        return DeviceKeys(
            masterSeed = seed.copyOf(),
            masterPrk = masterPrk,
            signSeed = signSeed,
            signPub = signPub,
            kemPrivBytes = kemSk,
            kemPubBytes = kemPub,
            localMetaKey = localMeta,
            deviceIdRaw = devRaw,
            deviceId = devHex,
        )
    }

    fun deriveMailboxKeys(masterPrk: ByteArray, relayId: String): MailboxKeys {
        if (masterPrk.size != 32) throw CryptoException.InvalidSeed("masterPrk must be 32 bytes")
        require(relayId.isNotEmpty()) { "relay_id must not be empty" }
        val info = (INFO_MAILBOX_AUTH_PFX + relayId).toByteArray(StandardCharsets.UTF_8)
        val authSeed = hkdfExpand(masterPrk, info, 32)
        val authPub = ed25519PublicKeyFromSeed(authSeed)
        val mailboxId = deriveMailboxId(authPub)
        return MailboxKeys(
            relayId = relayId,
            authSeed = authSeed,
            authPub = authPub,
            mailboxId = mailboxId,
        )
    }

    fun deriveRelayId(canonicalOrigin: String): String {
        val sum = sha256(PREFIX_RELAY_ID, canonicalOrigin.toByteArray(StandardCharsets.UTF_8))
        return toLowerHex(sum.copyOfRange(0, 16))
    }

    fun deriveDeviceId(signPk: ByteArray): Pair<ByteArray, String> {
        if (signPk.size != 32) throw CryptoException.InvalidKeyLength("sign_pk must be 32 bytes")
        val sum = sha256(PREFIX_DEVICE_ID, signPk)
        val raw = sum.copyOfRange(0, 16)
        return raw to toLowerHex(raw)
    }

    fun deriveMailboxId(mailboxAuthPk: ByteArray): String {
        if (mailboxAuthPk.size != 32) throw CryptoException.InvalidKeyLength("mailbox_auth_pk must be 32 bytes")
        val sum = sha256(PREFIX_MAILBOX_ID, mailboxAuthPk)
        return toLowerHex(sum.copyOfRange(0, 16))
    }

    fun deviceCardSignInput(signPk: ByteArray, kemPk: ByteArray, issuedAt: Long): ByteArray {
        if (signPk.size != 32 || kemPk.size != 32) {
            throw CryptoException.InvalidKeyLength("sign_pk and kem_pk must be 32 bytes")
        }
        if (issuedAt < 0L) {
            throw IllegalArgumentException("issued_at must be non-negative")
        }
        val buf = ByteBuffer.allocate(PREFIX_DEVICE_CARD.size + 32 + 32 + 8)
        buf.put(PREFIX_DEVICE_CARD)
        buf.put(signPk)
        buf.put(kemPk)
        buf.putLong(issuedAt)
        return buf.array()
    }

    fun signDeviceCard(signSeed32: ByteArray, kemPk32: ByteArray, issuedAt: Long): ByteArray {
        if (signSeed32.size != 32) throw CryptoException.InvalidKeyLength("signSeed must be 32 bytes")
        val signPk = ed25519PublicKeyFromSeed(signSeed32)
        val input = deviceCardSignInput(signPk, kemPk32, issuedAt)
        return ed25519Sign(signSeed32, input)
    }

    fun verifyDeviceCard(
        deviceId: String,
        signPk: ByteArray,
        kemPk: ByteArray,
        issuedAt: Long,
        cardSig: ByteArray,
    ) {
        if (signPk.size != 32 || kemPk.size != 32 || cardSig.size != 64) {
            throw CryptoException.InvalidKeyLength()
        }
        if (!isLowerHex(deviceId, 32)) {
            throw CryptoException.DeviceIdMismatch()
        }
        val (_, expectedId) = deriveDeviceId(signPk)
        if (!constantTimeEquals(
                deviceId.toByteArray(StandardCharsets.US_ASCII),
                expectedId.toByteArray(StandardCharsets.US_ASCII)
            )
        ) {
            throw CryptoException.DeviceIdMismatch()
        }
        if (issuedAt < 0L) {
            throw CryptoException.InvalidSignature("issued_at must be non-negative")
        }
        val input = deviceCardSignInput(signPk, kemPk, issuedAt)
        if (!ed25519VerifyStrict(signPk, input, cardSig)) {
            throw CryptoException.InvalidSignature()
        }
    }

    fun encodeEd25519Pkcs8(seed32: ByteArray): ByteArray {
        if (seed32.size != 32) throw CryptoException.InvalidKeyLength()
        return ED25519_PKCS8_PREFIX + seed32
    }

    fun encodeX25519Pkcs8(sk32: ByteArray): ByteArray {
        if (sk32.size != 32) throw CryptoException.InvalidKeyLength()
        return X25519_PKCS8_PREFIX + sk32
    }

    fun encodeEd25519Spki(pk32: ByteArray): ByteArray {
        if (pk32.size != 32) throw CryptoException.InvalidKeyLength()
        return ED25519_SPKI_PREFIX + pk32
    }

    fun encodeX25519Spki(pk32: ByteArray): ByteArray {
        if (pk32.size != 32) throw CryptoException.InvalidKeyLength()
        return X25519_SPKI_PREFIX + pk32
    }

    // --- Canonical Relay Origin & IP Helpers (Never echoes raw input in exceptions!) ---

    fun canonicalRelayOrigin(raw: String): String = RelayOrigin.canonicalRelayOrigin(raw)

    fun isLoopbackHost(host: String): Boolean = RelayOrigin.isLoopbackHost(host)

    fun isIpHost(host: String): Boolean = RelayOrigin.isIpHost(host)

    // --- Relay Access & Mailbox Ownership Request Signing (CRYPTO_AND_AUTH.md §7) ---

    fun deriveRelayHmacKey(accessKey: String): ByteArray = RelayAuth.deriveRelayHmacKey(accessKey)

    fun hashDepositToken(rawToken: String): String = RelayAuth.hashDepositToken(rawToken)

    fun hashUploadToken(rawToken: String): String = RelayAuth.hashUploadToken(rawToken)

    fun bodyBindingControl(rawBody: ByteArray?): String = RelayAuth.bodyBindingControl(rawBody)

    fun bodyBindingStream(contentLength: Long): String = RelayAuth.bodyBindingStream(contentLength)

    fun extraTokenBinding(depositToken: String = "", uploadToken: String = ""): String =
        RelayAuth.extraTokenBinding(depositToken, uploadToken)

    fun buildCanonicalRequest(
        method: String,
        pathAndRawQuery: String,
        ts: String,
        nonce: String,
        bodyBinding: String,
        extraTokenBinding: String,
    ): String = RelayAuth.buildCanonicalRequest(method, pathAndRawQuery, ts, nonce, bodyBinding, extraTokenBinding)

    fun signRelayRequest(
        accessKey: String,
        method: String,
        pathAndRawQuery: String,
        ts: String,
        nonce: String,
        bodyBinding: String,
        extraTokenBinding: String,
    ): String = RelayAuth.signRelayRequest(accessKey, method, pathAndRawQuery, ts, nonce, bodyBinding, extraTokenBinding)

    fun verifyRelayRequest(
        accessKey: String,
        method: String,
        pathAndRawQuery: String,
        ts: String,
        nonce: String,
        bodyBinding: String,
        extraTokenBinding: String,
        sigHex: String,
    ): Boolean = RelayAuth.verifyRelayRequest(accessKey, method, pathAndRawQuery, ts, nonce, bodyBinding, extraTokenBinding, sigHex)

    fun buildMailboxSigInput(
        method: String,
        pathAndRawQuery: String,
        mailboxId: String,
        ts: String,
        nonce: String,
        bodyBinding: String,
    ): String = RelayAuth.buildMailboxSigInput(method, pathAndRawQuery, mailboxId, ts, nonce, bodyBinding)

    fun signMailboxRequest(
        mailboxAuthSeed32: ByteArray,
        method: String,
        pathAndRawQuery: String,
        mailboxId: String,
        ts: String,
        nonce: String,
        bodyBinding: String,
    ): String = RelayAuth.signMailboxRequest(mailboxAuthSeed32, method, pathAndRawQuery, mailboxId, ts, nonce, bodyBinding)

    fun verifyMailboxRequest(
        mailboxAuthPk32: ByteArray,
        method: String,
        pathAndRawQuery: String,
        mailboxId: String,
        ts: String,
        nonce: String,
        bodyBinding: String,
        sigB64u: String,
    ): Boolean = RelayAuth.verifyMailboxRequest(mailboxAuthPk32, method, pathAndRawQuery, mailboxId, ts, nonce, bodyBinding, sigB64u)

    fun generateNonceHex(): String {
        val b = randomBytes(16)
        try {
            return toLowerHex(b)
        } finally {
            zeroBytes(b)
        }
    }

    fun generateTokenB64u(): String {
        val b = randomBytes(32)
        try {
            return b64uEncode(b)
        } finally {
            zeroBytes(b)
        }
    }
}
