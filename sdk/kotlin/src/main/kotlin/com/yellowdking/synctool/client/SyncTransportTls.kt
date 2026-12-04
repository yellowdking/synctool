package com.yellowdking.synctool.client

import com.yellowdking.synctool.crypto.KeysAndAuth
import com.yellowdking.synctool.envelope.ErrorCode
import com.yellowdking.synctool.envelope.ManifestCodec
import com.yellowdking.synctool.envelope.SyncError
import com.yellowdking.synctool.envelope.TlsMode
import java.io.IOException
import java.io.InputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.longOrNull
import okhttp3.ConnectionSpec
import okhttp3.Headers
import okhttp3.MediaType
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.RequestBody
import okhttp3.TlsVersion
import okio.BufferedSink

internal class PinnedTlsException(
    val syncCode: String,
    val cleanReason: String,
    val details: Map<String, JsonElement>? = null,
    cause: Throwable? = null,
) : CertificateException(cleanReason, cause)

internal data class RequestAuthOptions(
    val contentType: String = "",
    val roomToken: String = "",
    val depositToken: String = "",
    val uploadToken: String = "",
    val mailboxId: String = "",
    val mailboxAuthSeed32: ByteArray? = null,
    val isStream: Boolean = false,
    val streamLength: Long = 0L,
    val streamFactory: (() -> InputStream)? = null,
    val acceptSse: Boolean = false,
)

internal class RawHttpResponse(
    val statusCode: Int,
    val headers: Headers,
    val body: ByteArray,
)

internal data class SseEvent(
    val id: String = "",
    val event: String = "",
    val data: String = "",
)

internal object StopSseException : Exception("stop sse") {
    private fun readResolve(): Any = StopSseException
}

/**
 * O(1)-heap streaming RequestBody with explicit Content-Length (never Transfer-Encoding: chunked).
 */
internal class ChunkStreamRequestBody(
    private val byteLength: Long,
    private val streamFactory: () -> InputStream,
) : RequestBody() {
    override fun contentType(): MediaType = OCTET_STREAM

    override fun contentLength(): Long = byteLength

    override fun writeTo(sink: BufferedSink) {
        streamFactory().use { input ->
            val buf = ByteArray(32 * 1024)
            var remaining = byteLength
            while (remaining > 0L) {
                val want = minOf(buf.size.toLong(), remaining).toInt()
                val read = input.read(buf, 0, want)
                if (read < 0) {
                    throw IOException("stream ended prematurely ($remaining bytes remaining)")
                }
                if (read > 0) {
                    sink.write(buf, 0, read)
                    remaining -= read.toLong()
                }
            }
        }
    }

    companion object {
        private val OCTET_STREAM: MediaType = "application/octet-stream".toMediaType()
    }
}

internal object SyncTransportTls {
    private const val MIN_VALID_SERVER_TS: Long = 1_700_000_000L
    private const val MAX_VALID_SERVER_TS: Long = 4_102_444_800L

    fun buildOkHttpClient(
        scheme: String,
        tlsMode: String,
        validatedPins: List<String>,
        sharedClient: OkHttpClient?,
    ): OkHttpClient {
        val builder = (sharedClient?.newBuilder() ?: OkHttpClient.Builder())
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(35, TimeUnit.SECONDS)
            .writeTimeout(35, TimeUnit.SECONDS)
            .callTimeout(0, TimeUnit.MILLISECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)

        if (scheme == "http") {
            builder.connectionSpecs(listOf(ConnectionSpec.CLEARTEXT))
            return builder.build()
        }

        val tls13Only = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_3)
            .build()
        builder.connectionSpecs(listOf(tls13Only))

        if (tlsMode == TlsMode.SPKI_PIN) {
            val expectedPinPairs = validatedPins.map { it to KeysAndAuth.fromHex(it) }
            val expectedPinsJson = JsonArray(validatedPins.map { JsonPrimitive(it) })
            val trustManager = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    throw CertificateException("client certificates unsupported")
                }

                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                    if (chain.isNullOrEmpty()) {
                        throw PinnedTlsException(
                            syncCode = ErrorCode.ERR_TLS_CERT_INVALID,
                            cleanReason = "relay presented no TLS certificate",
                        )
                    }
                    val leaf = chain[0]
                    try {
                        leaf.checkValidity()
                    } catch (e: CertificateException) {
                        throw PinnedTlsException(
                            syncCode = ErrorCode.ERR_TLS_CERT_INVALID,
                            cleanReason = "relay certificate expired or not yet valid",
                            cause = e,
                        )
                    }
                    val spkiDer = leaf.publicKey?.encoded
                        ?: throw PinnedTlsException(
                            syncCode = ErrorCode.ERR_TLS_CERT_INVALID,
                            cleanReason = "relay leaf certificate missing SPKI",
                        )
                    val gotDigest = KeysAndAuth.sha256(spkiDer)
                    var matched = false
                    for ((_, wantDigest) in expectedPinPairs) {
                        if (MessageDigest.isEqual(gotDigest, wantDigest)) {
                            matched = true
                        }
                    }
                    if (!matched) {
                        val gotHex = KeysAndAuth.toLowerHex(gotDigest)
                        throw PinnedTlsException(
                            syncCode = ErrorCode.ERR_TLS_PIN_MISMATCH,
                            cleanReason = "relay leaf SPKI SHA-256 pin mismatch",
                            details = mapOf(
                                "expected_pin" to JsonPrimitive(expectedPinPairs.first().first),
                                "expected_pins" to expectedPinsJson,
                                "got_pin" to JsonPrimitive(gotHex),
                            ),
                        )
                    }
                }

                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }

            val sslContext = SSLContext.getInstance("TLSv1.3")
            sslContext.init(null, arrayOf(trustManager), SecureRandom())
            builder.sslSocketFactory(sslContext.socketFactory, trustManager)

            // Re-verify certificate validity and SPKI pin on the TLS session (guards session resumption too).
            builder.hostnameVerifier { _, session ->
                val peerCerts = try {
                    session.peerCertificates
                } catch (_: SSLPeerUnverifiedException) {
                    return@hostnameVerifier false
                }
                val leaf = peerCerts.firstOrNull() as? X509Certificate ?: return@hostnameVerifier false
                if (runCatching { leaf.checkValidity() }.isFailure) {
                    return@hostnameVerifier false
                }
                val spkiDer = leaf.publicKey?.encoded ?: return@hostnameVerifier false
                val gotDigest = KeysAndAuth.sha256(spkiDer)
                var matched = false
                for ((_, wantDigest) in expectedPinPairs) {
                    if (MessageDigest.isEqual(gotDigest, wantDigest)) {
                        matched = true
                    }
                }
                matched
            }
        } else {
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(null as KeyStore?)
            val sysTrustManager = tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
                ?: throw SyncError(ErrorCode.ERR_TLS_CERT_INVALID, rawMessage = "no system X509TrustManager available")
            val sslContext = SSLContext.getInstance("TLSv1.3")
            sslContext.init(null, arrayOf(sysTrustManager), SecureRandom())
            builder.sslSocketFactory(sslContext.socketFactory, sysTrustManager)
            // Keep OkHttp's built-in OkHostnameVerifier (verifies DNS & IP SANs on both JVM and Android).
        }

        return builder.build()
    }

    fun decodeWireError(statusCode: Int, headers: Headers, body: ByteArray): SyncError {
        val trimmed = String(body, java.nio.charset.StandardCharsets.UTF_8).trim()
        if (statusCode == 404 && trimmed.isEmpty()) {
            return SyncError(
                code = ErrorCode.ERR_AUTH_FAILED,
                retryable = false,
                httpStatus = statusCode,
                rawMessage = "relay rejected authentication (silent 404)",
            )
        }
        if (trimmed.isNotEmpty()) {
            val obj = try {
                ManifestCodec.json.parseToJsonElement(trimmed) as? JsonObject
            } catch (_: Exception) {
                null
            }
            val wireCode = (obj?.get("error") as? JsonPrimitive)?.contentOrNull.orEmpty()
            if (wireCode.isNotEmpty()) {
                val msg = (obj?.get("message") as? JsonPrimitive)?.contentOrNull.orEmpty()
                val retryable = (obj?.get("retryable") as? JsonPrimitive)?.booleanOrNull ?: false
                val details = LinkedHashMap<String, JsonElement>()
                for ((k, v) in obj.orEmpty()) {
                    if (k == "error" || k == "message" || k == "retryable") continue
                    details[k] = v
                }
                val retryAfter = headers["Retry-After"]
                if (!retryAfter.isNullOrBlank()) {
                    details["retry_after"] = JsonPrimitive(retryAfter.trim())
                    retryAfter.trim().toLongOrNull()?.let { sec ->
                        details["retry_after_sec"] = JsonPrimitive(sec)
                    }
                }
                return SyncError(
                    code = wireCode,
                    retryable = retryable,
                    httpStatus = statusCode,
                    rawMessage = msg,
                    rawDetails = details.takeIf { it.isNotEmpty() },
                )
            }
        }
        if (statusCode == 404) {
            return SyncError(
                code = ErrorCode.ERR_AUTH_FAILED,
                retryable = false,
                httpStatus = statusCode,
                rawMessage = "relay returned stealth 404",
            )
        }
        return SyncError(
            code = ErrorCode.ERR_RELAY_UNREACHABLE,
            retryable = statusCode >= 500,
            httpStatus = statusCode,
            rawMessage = "unexpected relay status $statusCode",
        )
    }

    fun extractBoundedServerTs(details: Map<String, JsonElement>?): Long? {
        val prim = (details?.get("server_ts") as? JsonPrimitive)
            ?: (details?.get("server_unix") as? JsonPrimitive)
            ?: return null
        val asLong = prim.longOrNull ?: prim.doubleOrNull?.takeIf { it.isFinite() }?.toLong() ?: return null
        return asLong.takeIf { it in MIN_VALID_SERVER_TS..MAX_VALID_SERVER_TS }
    }
}
