package dev.bloodstone.av.core

import java.net.URLDecoder
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** TOTP/HOTP (RFC 4226 / RFC 6238), Base32 (RFC 4648) and otpauth:// parsing. Mirrors the desktop engine. */
enum class Algorithm(val mac: String) {
    SHA1("HmacSHA1"), SHA256("HmacSHA256"), SHA512("HmacSHA512");

    companion object {
        fun parse(s: String): Algorithm? = entries.firstOrNull { it.name.equals(s.replace("-", ""), ignoreCase = true) }
    }
}

data class Account(
    val issuer: String,
    val name: String,
    val secret: ByteArray,
    val algorithm: Algorithm = Algorithm.SHA1,
    val digits: Int = 6,
    val period: Int = 30,
) {
    val label: String
        get() = when {
            issuer.isNotEmpty() && name.isNotEmpty() -> "$issuer ($name)"
            issuer.isNotEmpty() -> issuer
            name.isNotEmpty() -> name
            else -> "Unnamed"
        }

    fun codeAt(unixSeconds: Long): String = Totp.hotp(secret, unixSeconds / period.coerceAtLeast(1), digits, algorithm)
    fun code(nowSeconds: Long = Totp.now()): String = codeAt(nowSeconds)
    fun remaining(nowSeconds: Long = Totp.now()): Int = period - (nowSeconds % period).toInt()

    // ByteArray needs content-based equality for duplicate detection.
    override fun equals(other: Any?): Boolean = other is Account && issuer == other.issuer && name == other.name &&
        secret.contentEquals(other.secret) && algorithm == other.algorithm && digits == other.digits && period == other.period
    override fun hashCode(): Int = (issuer.hashCode() * 31 + name.hashCode()) * 31 + secret.contentHashCode()
}

object Totp {
    fun now(): Long = System.currentTimeMillis() / 1000

    fun hotp(secret: ByteArray, counter: Long, digits: Int, alg: Algorithm): String {
        val mac = Mac.getInstance(alg.mac)
        // HMAC accepts any key length; an empty key is padded internally, so give it at least one byte.
        mac.init(SecretKeySpec(if (secret.isEmpty()) ByteArray(1) else secret, alg.mac))
        val h = mac.doFinal(java.nio.ByteBuffer.allocate(8).putLong(counter).array())
        val off = h.last().toInt() and 0x0f
        val bin = ((h[off].toInt() and 0x7f) shl 24) or ((h[off + 1].toInt() and 0xff) shl 16) or
            ((h[off + 2].toInt() and 0xff) shl 8) or (h[off + 3].toInt() and 0xff)
        val d = digits.coerceIn(6, 10)
        var mod = 1L
        repeat(d) { mod *= 10 }
        return (bin.toLong() % mod).toString().padStart(d, '0')
    }

    private const val B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun base32Decode(s: String): ByteArray? {
        val out = java.io.ByteArrayOutputStream()
        var buf = 0L
        var bits = 0
        for (c in s) {
            if (c.isWhitespace() || c == '-' || c == '=') continue
            val v = B32.indexOf(c.uppercaseChar())
            if (v < 0) return null
            buf = (buf shl 5) or v.toLong()
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out.write(((buf shr bits) and 0xff).toInt())
                buf = buf and ((1L shl bits) - 1)
            }
        }
        return out.toByteArray().takeIf { it.isNotEmpty() }
    }

    fun base32Encode(data: ByteArray): String {
        val sb = StringBuilder()
        var buf = 0L
        var bits = 0
        for (b in data) {
            buf = (buf shl 8) or (b.toLong() and 0xff)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                sb.append(B32[((buf shr bits) and 31).toInt()])
            }
        }
        if (bits > 0) sb.append(B32[((buf shl (5 - bits)) and 31).toInt()])
        return sb.toString()
    }

    fun fromBase32(issuer: String, name: String, secret: String): Account {
        val bytes = base32Decode(secret) ?: throw IllegalArgumentException("The setup key isn't valid. It should contain only letters A–Z and digits 2–7.")
        require(bytes.size >= 5) { "The setup key is too short." }
        return Account(issuer.trim(), name.trim(), bytes)
    }

    private fun dec(s: String) = URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")

    fun parseOtpauth(uri: String): Account {
        val u = uri.trim()
        require(!u.startsWith("otpauth-migration://")) {
            "Google Authenticator export codes aren't supported yet. Export accounts one at a time."
        }
        require(u.startsWith("otpauth://", ignoreCase = true)) { "This QR code isn't a two-factor setup code." }
        val rest = u.substring("otpauth://".length)
        val slash = rest.indexOf('/')
        require(slash > 0) { "The setup link is malformed." }
        val kind = rest.substring(0, slash)
        require(kind.equals("totp", ignoreCase = true)) { "Only time-based codes (TOTP) are supported." }
        val (labelRaw, query) = rest.substring(slash + 1).split("?", limit = 2).let { it[0] to it.getOrElse(1) { "" } }
        val label = dec(labelRaw)
        var issuer = label.substringBefore(':', "").trim()
        val name = (if (':' in label) label.substringAfter(':') else label).trim()
        var secret: String? = null
        var alg = Algorithm.SHA1
        var digits = 6
        var period = 30
        for (kv in query.split('&').filter { it.isNotEmpty() }) {
            val k = kv.substringBefore('=').lowercase()
            val v = dec(kv.substringAfter('=', ""))
            when (k) {
                "secret" -> secret = v
                "issuer" -> issuer = v
                "algorithm" -> alg = Algorithm.parse(v) ?: throw IllegalArgumentException("Unsupported algorithm $v.")
                "digits" -> digits = v.toIntOrNull()?.takeIf { it in 6..10 } ?: throw IllegalArgumentException("Digits must be 6–10.")
                "period" -> period = v.toIntOrNull()?.takeIf { it > 0 } ?: throw IllegalArgumentException("Invalid period.")
            }
        }
        val bytes = base32Decode(secret ?: throw IllegalArgumentException("The setup link has no secret."))
            ?: throw IllegalArgumentException("The secret in the setup link isn't valid.")
        return Account(issuer, name, bytes, alg, digits, period)
    }

    /** Whatever a person pastes: an otpauth:// link or a bare Base32 key. */
    fun parseInput(issuer: String, name: String, input: String): Account =
        if (input.trimStart().startsWith("otpauth", ignoreCase = true)) {
            parseOtpauth(input).let { a ->
                a.copy(issuer = issuer.trim().ifEmpty { a.issuer }, name = name.trim().ifEmpty { a.name })
            }
        } else fromBase32(issuer, name, input)
}
