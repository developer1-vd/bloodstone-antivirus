package dev.bloodstone.av.core

import java.security.SecureRandom
import kotlin.math.ln

/** Password generator and strength estimate (same rules as the desktop app). */
object PasswordTools {
    data class Options(
        val length: Int = 20,
        val lower: Boolean = true,
        val upper: Boolean = true,
        val digits: Boolean = true,
        val symbols: Boolean = true,
        val avoidAmbiguous: Boolean = false,
    )

    enum class Strength(val label: String) { VERY_WEAK("Very weak"), WEAK("Weak"), FAIR("Fair"), STRONG("Strong"), VERY_STRONG("Very strong") }

    private const val SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/~"
    private const val AMBIGUOUS = "0O1lI|"
    private val rng = SecureRandom()

    fun generate(o: Options): String {
        val classes = listOfNotNull(
            "abcdefghijklmnopqrstuvwxyz".takeIf { o.lower }, "ABCDEFGHIJKLMNOPQRSTUVWXYZ".takeIf { o.upper },
            "0123456789".takeIf { o.digits }, SYMBOLS.takeIf { o.symbols },
        ).map { cls -> cls.filter { !o.avoidAmbiguous || it !in AMBIGUOUS } }
        require(classes.isNotEmpty()) { "Pick at least one character type." }
        val len = o.length.coerceIn(maxOf(4, classes.size), 256)
        val all = classes.joinToString("")
        val pw = classes.map { it[rng.nextInt(it.length)] }.toMutableList()
        while (pw.size < len) pw += all[rng.nextInt(all.length)]
        for (i in pw.indices.reversed()) { val j = rng.nextInt(i + 1); val t = pw[i]; pw[i] = pw[j]; pw[j] = t }
        return pw.joinToString("")
    }

    private val COMMON = listOf("password", "123456", "12345678", "qwerty", "letmein", "welcome", "admin", "iloveyou", "monkey",
        "dragon", "football", "baseball", "abc123", "111111", "sunshine", "princess", "master", "login", "passw0rd", "starwars")

    fun strength(pw: String): Pair<Double, Strength> {
        if (pw.isEmpty()) return 0.0 to Strength.VERY_WEAK
        if (pw.length < 16 && COMMON.any { pw.lowercase().contains(it) }) return 8.0 to Strength.VERY_WEAK
        var pool = 0.0
        if (pw.any { it in 'a'..'z' }) pool += 26
        if (pw.any { it in 'A'..'Z' }) pool += 26
        if (pw.any { it in '0'..'9' }) pool += 10
        if (pw.any { it == ' ' || (it.code in 33..126 && !it.isLetterOrDigit()) }) pool += 33
        if (pw.any { it.code > 127 }) pool += 100
        var effective = 0.0
        for (i in pw.indices) {
            val boring = i >= 1 && kotlin.math.abs(pw[i].code - pw[i - 1].code) <= 1
            effective += if (boring) 0.25 else 1.0
        }
        val bits = effective * ln(maxOf(pool, 1.0)) / ln(2.0)
        val s = when {
            bits < 28 -> Strength.VERY_WEAK
            bits < 40 -> Strength.WEAK
            bits < 60 -> Strength.FAIR
            bits < 90 -> Strength.STRONG
            else -> Strength.VERY_STRONG
        }
        return bits to s
    }
}
