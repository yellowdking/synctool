package com.yellowdking.synctool.crypto

import java.nio.charset.StandardCharsets

internal object RelayAuth {
    private val PREFIX_ACCESS_KEY = "synctool-v1/access-key:".toByteArray(StandardCharsets.UTF_8)
    private val PREFIX_DEPOSIT_TOKEN = "synctool-v1/deposit-token:".toByteArray(StandardCharsets.UTF_8)
    private val PREFIX_UPLOAD_TOKEN = "synctool-v1/upload-token:".toByteArray(StandardCharsets.UTF_8)
    private const val PREFIX_MAILBOX_AUTH_IN = "synctool-v1/mailbox-auth\n"

    fun deriveRelayHmacKey(accessKey: String): ByteArray {
        return KeysAndAuth.sha256(PREFIX_ACCESS_KEY, accessKey.toByteArray(StandardCharsets.UTF_8))
    }

    fun hashDepositToken(rawToken: String): String {
        return KeysAndAuth.toLowerHex(KeysAndAuth.sha256(PREFIX_DEPOSIT_TOKEN, rawToken.toByteArray(StandardCharsets.UTF_8)))
    }

    fun hashUploadToken(rawToken: String): String {
        return KeysAndAuth.toLowerHex(KeysAndAuth.sha256(PREFIX_UPLOAD_TOKEN, rawToken.toByteArray(StandardCharsets.UTF_8)))
    }

    fun bodyBindingControl(rawBody: ByteArray?): String {
        val sum = KeysAndAuth.sha256(rawBody ?: ByteArray(0))
        return "sha256:${KeysAndAuth.toLowerHex(sum)}"
    }

    fun bodyBindingStream(contentLength: Long): String {
        return "stream:$contentLength"
    }

    fun extraTokenBinding(depositToken: String = "", uploadToken: String = ""): String {
        if (depositToken.isNotEmpty()) {
            return "deposit:${hashDepositToken(depositToken)}"
        }
        if (uploadToken.isNotEmpty()) {
            return "upload:${hashUploadToken(uploadToken)}"
        }
        return ""
    }

    fun buildCanonicalRequest(
        method: String,
        pathAndRawQuery: String,
        ts: String,
        nonce: String,
        bodyBinding: String,
        extraTokenBinding: String,
    ): String {
        return buildString(
            method.length + pathAndRawQuery.length + ts.length + nonce.length +
                bodyBinding.length + extraTokenBinding.length + 5
        ) {
            append(method.uppercase())
            append('\n')
            append(pathAndRawQuery)
            append('\n')
            append(ts)
            append('\n')
            append(nonce)
            append('\n')
            append(bodyBinding)
            append('\n')
            append(extraTokenBinding)
        }
    }

    fun signRelayRequest(
        accessKey: String,
        method: String,
        pathAndRawQuery: String,
        ts: String,
        nonce: String,
        bodyBinding: String,
        extraTokenBinding: String,
    ): String {
        val hmacKey = deriveRelayHmacKey(accessKey)
        try {
            val canon = buildCanonicalRequest(method, pathAndRawQuery, ts, nonce, bodyBinding, extraTokenBinding)
            val mac = KeysAndAuth.hmacSha256(hmacKey, canon.toByteArray(StandardCharsets.UTF_8))
            return KeysAndAuth.toLowerHex(mac)
        } finally {
            KeysAndAuth.zeroBytes(hmacKey)
        }
    }

    fun verifyRelayRequest(
        accessKey: String,
        method: String,
        pathAndRawQuery: String,
        ts: String,
        nonce: String,
        bodyBinding: String,
        extraTokenBinding: String,
        sigHex: String,
    ): Boolean {
        if (!KeysAndAuth.isLowerHex(sigHex, 64)) return false
        val got = try {
            KeysAndAuth.fromHex(sigHex)
        } catch (_: Exception) {
            return false
        }
        val hmacKey = deriveRelayHmacKey(accessKey)
        try {
            val canon = buildCanonicalRequest(method, pathAndRawQuery, ts, nonce, bodyBinding, extraTokenBinding)
            val expected = KeysAndAuth.hmacSha256(hmacKey, canon.toByteArray(StandardCharsets.UTF_8))
            return KeysAndAuth.constantTimeEquals(expected, got)
        } finally {
            KeysAndAuth.zeroBytes(hmacKey)
        }
    }

    fun buildMailboxSigInput(
        method: String,
        pathAndRawQuery: String,
        mailboxId: String,
        ts: String,
        nonce: String,
        bodyBinding: String,
    ): String {
        return buildString {
            append(PREFIX_MAILBOX_AUTH_IN)
            append(method.uppercase())
            append('\n')
            append(pathAndRawQuery)
            append('\n')
            append(mailboxId)
            append('\n')
            append(ts)
            append('\n')
            append(nonce)
            append('\n')
            append(bodyBinding)
        }
    }

    fun signMailboxRequest(
        mailboxAuthSeed32: ByteArray,
        method: String,
        pathAndRawQuery: String,
        mailboxId: String,
        ts: String,
        nonce: String,
        bodyBinding: String,
    ): String {
        val input = buildMailboxSigInput(method, pathAndRawQuery, mailboxId, ts, nonce, bodyBinding)
        val sig = KeysAndAuth.ed25519Sign(mailboxAuthSeed32, input.toByteArray(StandardCharsets.UTF_8))
        return KeysAndAuth.b64uEncode(sig)
    }

    fun verifyMailboxRequest(
        mailboxAuthPk32: ByteArray,
        method: String,
        pathAndRawQuery: String,
        mailboxId: String,
        ts: String,
        nonce: String,
        bodyBinding: String,
        sigB64u: String,
    ): Boolean {
        if (mailboxAuthPk32.size != 32) return false
        val sig = try {
            KeysAndAuth.b64uDecode(sigB64u)
        } catch (_: Exception) {
            return false
        }
        if (sig.size != 64) return false
        val input = buildMailboxSigInput(method, pathAndRawQuery, mailboxId, ts, nonce, bodyBinding)
        return KeysAndAuth.ed25519VerifyStrict(mailboxAuthPk32, input.toByteArray(StandardCharsets.UTF_8), sig)
    }
}
