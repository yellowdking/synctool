package com.yellowdking.synctool.crypto

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI

/**
 * Canonical relay origin & IP literal normalization (never echoes raw secret-bearing input in exceptions).
 */
internal object RelayOrigin {
    fun canonicalRelayOrigin(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            throw CryptoException.InvalidRelayUrl("empty URL")
        }
        for (i in trimmed.indices) {
            val c = trimmed[i].code
            if (c <= 0x20 || c >= 0x7f) {
                throw CryptoException.InvalidRelayUrl("URL contains control, whitespace, or non-ASCII characters")
            }
        }
        if ('#' in trimmed || '?' in trimmed) {
            throw CryptoException.InvalidRelayUrl("origin must not contain query or fragment")
        }
        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            throw CryptoException.InvalidRelayUrl("malformed URL")
        }
        val scheme = uri.scheme?.lowercase()
            ?: throw CryptoException.InvalidRelayUrl("missing scheme")
        if (scheme != "https" && scheme != "http") {
            throw CryptoException.InvalidRelayUrl("unsupported scheme")
        }
        if (uri.isOpaque || uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) {
            throw CryptoException.InvalidRelayUrl("origin must not contain userinfo, query, or fragment")
        }
        val rawPath = uri.rawPath ?: ""
        if (rawPath.isNotEmpty() && rawPath != "/") {
            throw CryptoException.InvalidRelayUrl("origin must not contain path")
        }
        val authority = uri.rawAuthority
            ?: throw CryptoException.InvalidRelayUrl("missing host authority")
        if ('@' in authority || '%' in authority) {
            throw CryptoException.InvalidRelayUrl("origin authority must not contain userinfo or zone/percent escapes")
        }

        val (rawHost, rawPortStr) = splitHostPortAuthority(authority)
        if (rawHost.isEmpty() || '/' in rawHost || '\\' in rawHost) {
            throw CryptoException.InvalidRelayUrl("invalid host")
        }

        val canonicalHost = canonicalizeHost(rawHost)
        val portNum = if (rawPortStr == null) {
            if (scheme == "https") 443 else 80
        } else {
            if (rawPortStr.isEmpty() || !rawPortStr.all { it in '0'..'9' }) {
                throw CryptoException.InvalidRelayUrl("invalid port")
            }
            val parsed = rawPortStr.toIntOrNull()
                ?: throw CryptoException.InvalidRelayUrl("port out of range")
            if (parsed !in 1..65535) {
                throw CryptoException.InvalidRelayUrl("port must be in 1..65535")
            }
            parsed
        }

        if (scheme == "http" && !isLoopbackHost(canonicalHost)) {
            throw CryptoException.InvalidRelayUrl("http scheme only permitted for loopback")
        }

        val formattedHost = if (':' in canonicalHost && !canonicalHost.startsWith("[")) {
            "[$canonicalHost]"
        } else {
            canonicalHost
        }
        return "$scheme://$formattedHost:$portNum"
    }

    private fun splitHostPortAuthority(authority: String): Pair<String, String?> {
        if (authority.startsWith("[")) {
            val closeIdx = authority.indexOf(']')
            if (closeIdx < 0) {
                throw CryptoException.InvalidRelayUrl("unclosed IPv6 bracket")
            }
            val inside = authority.substring(1, closeIdx)
            if (inside.isEmpty()) {
                throw CryptoException.InvalidRelayUrl("empty IPv6 literal")
            }
            val rest = authority.substring(closeIdx + 1)
            return when {
                rest.isEmpty() -> "[${inside}]" to null
                rest.startsWith(":") -> {
                    val portPart = rest.substring(1)
                    if (portPart.isEmpty()) {
                        throw CryptoException.InvalidRelayUrl("empty port after colon")
                    }
                    "[${inside}]" to portPart
                }
                else -> throw CryptoException.InvalidRelayUrl("invalid characters after IPv6 literal")
            }
        }
        val firstColon = authority.indexOf(':')
        if (firstColon < 0) {
            return authority to null
        }
        if (authority.indexOf(':', firstColon + 1) >= 0) {
            throw CryptoException.InvalidRelayUrl("unbracketed IPv6 literal")
        }
        val hostPart = authority.substring(0, firstColon)
        val portPart = authority.substring(firstColon + 1)
        if (portPart.isEmpty()) {
            throw CryptoException.InvalidRelayUrl("empty port after colon")
        }
        return hostPart to portPart
    }

    private fun canonicalizeHost(rawHost: String): String {
        if (rawHost.startsWith("[") && rawHost.endsWith("]")) {
            val inner = rawHost.substring(1, rawHost.length - 1)
            if ('%' in inner || inner.isEmpty()) {
                throw CryptoException.InvalidRelayUrl("invalid IPv6 literal")
            }
            val bytes16 = parseStrictIpv6(inner)
                ?: throw CryptoException.InvalidRelayUrl("invalid IPv6 literal")
            return formatRfc5952Ipv6(bytes16)
        }
        val lower = rawHost.lowercase()
        val ipv4 = parseStrictIpv4(lower)
        if (ipv4 != null) {
            return "${ipv4[0].toInt() and 0xff}.${ipv4[1].toInt() and 0xff}.${ipv4[2].toInt() and 0xff}.${ipv4[3].toInt() and 0xff}"
        }
        for (c in lower) {
            val ok = (c in 'a'..'z') || (c in '0'..'9') || c == '.' || c == '-'
            if (!ok) throw CryptoException.InvalidRelayUrl("invalid hostname character")
        }
        return lower
    }

    fun isLoopbackHost(host: String): Boolean {
        val h = host.trim().removeSurrounding("[", "]").lowercase()
        if (h == "localhost") return true
        val v4 = parseStrictIpv4(h)
        if (v4 != null) {
            return (v4[0].toInt() and 0xff) == 127
        }
        val v6 = parseStrictIpv6(h) ?: return false
        var allZeroPrefix = true
        for (i in 0 until 15) {
            if (v6[i].toInt() != 0) {
                allZeroPrefix = false
                break
            }
        }
        if (allZeroPrefix && v6[15].toInt() == 1) return true
        if (isIpv4MappedIpv6(v6) && (v6[12].toInt() and 0xff) == 127) {
            return true
        }
        return false
    }

    fun isIpHost(host: String): Boolean {
        var h = host.trim().removeSurrounding("[", "]")
        val pct = h.indexOf('%')
        if (pct >= 0) h = h.substring(0, pct)
        if (h.isEmpty()) return false
        return parseStrictIpv4(h) != null || parseStrictIpv6(h) != null
    }

    private fun parseStrictIpv4(s: String): ByteArray? {
        val parts = s.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val p = parts[i]
            if (p.isEmpty() || p.length > 3 || !p.all { it in '0'..'9' }) return null
            if (p.length > 1 && p.startsWith("0")) return null
            val n = p.toIntOrNull() ?: return null
            if (n !in 0..255) return null
            out[i] = n.toByte()
        }
        return out
    }

    private fun parseStrictIpv6(s: String): ByteArray? {
        if (s.isEmpty() || '%' in s) return null
        for (c in s) {
            val ok = (c in '0'..'9') || (c in 'a'..'f') || (c in 'A'..'F') || c == ':' || c == '.'
            if (!ok) return null
        }
        if (':' !in s) return null
        return try {
            val addr = InetAddress.getByName("[$s]")
            when (addr) {
                is Inet6Address -> addr.address
                is Inet4Address -> {
                    val v4 = addr.address
                    ByteArray(16).also { b ->
                        b[10] = 0xff.toByte()
                        b[11] = 0xff.toByte()
                        System.arraycopy(v4, 0, b, 12, 4)
                    }
                }
                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun isIpv4MappedIpv6(bytes16: ByteArray): Boolean {
        for (i in 0 until 10) {
            if (bytes16[i].toInt() != 0) return false
        }
        return (bytes16[10].toInt() and 0xff) == 0xff && (bytes16[11].toInt() and 0xff) == 0xff
    }

    private fun formatRfc5952Ipv6(bytes16: ByteArray): String {
        if (isIpv4MappedIpv6(bytes16)) {
            val a = bytes16[12].toInt() and 0xff
            val b = bytes16[13].toInt() and 0xff
            val c = bytes16[14].toInt() and 0xff
            val d = bytes16[15].toInt() and 0xff
            return "::ffff:$a.$b.$c.$d"
        }
        val groups = IntArray(8)
        for (i in 0 until 8) {
            groups[i] = ((bytes16[i * 2].toInt() and 0xff) shl 8) or (bytes16[i * 2 + 1].toInt() and 0xff)
        }
        var bestStart = -1
        var bestLen = 0
        var curStart = -1
        var curLen = 0
        for (i in 0 until 8) {
            if (groups[i] == 0) {
                if (curStart < 0) {
                    curStart = i
                    curLen = 1
                } else {
                    curLen++
                }
                if (curLen > bestLen && curLen >= 2) {
                    bestStart = curStart
                    bestLen = curLen
                }
            } else {
                curStart = -1
                curLen = 0
            }
        }
        val sb = StringBuilder()
        var i = 0
        while (i < 8) {
            if (i == bestStart) {
                sb.append("::")
                i += bestLen
                continue
            }
            if (sb.isNotEmpty() && !sb.endsWith("::")) {
                sb.append(':')
            }
            sb.append(groups[i].toString(16))
            i++
        }
        return sb.toString()
    }
}
