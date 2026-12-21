package dev.bloodstone.av.core

import java.io.InputStream
import java.security.MessageDigest

/** MD5, SHA-1, SHA-256 and SHA-512 of a stream in one pass. */
data class Checksums(val md5: String, val sha1: String, val sha256: String, val sha512: String, val size: Long) {
    /** Which algorithm matches an expected hex digest (case and spaces ignored), or null. */
    fun matches(expected: String): String? {
        val e = expected.filterNot { it.isWhitespace() }.lowercase()
        if (e.isEmpty()) return null
        return listOf("MD5" to md5, "SHA-1" to sha1, "SHA-256" to sha256, "SHA-512" to sha512).firstOrNull { it.second == e }?.first
    }

    companion object {
        fun of(input: InputStream): Checksums {
            val algs = listOf("MD5", "SHA-1", "SHA-256", "SHA-512").map { MessageDigest.getInstance(it) }
            val buf = ByteArray(1 shl 16)
            var size = 0L
            input.use {
                while (true) {
                    val n = it.read(buf)
                    if (n < 0) break
                    size += n
                    algs.forEach { a -> a.update(buf, 0, n) }
                }
            }
            val hex = algs.map { a -> a.digest().joinToString("") { "%02x".format(it) } }
            return Checksums(hex[0], hex[1], hex[2], hex[3], size)
        }
    }
}
