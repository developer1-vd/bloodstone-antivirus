package dev.bloodstone.av.core

import org.json.JSONObject
import java.io.InputStream
import java.security.MessageDigest
import java.util.regex.Pattern

/**
 * File scanner using the same rules as the desktop engine (`signatures/builtin.json`):
 * SHA-256 blocklist -> regex signatures -> light heuristics.
 */
class Signatures(json: String) {
    data class Rule(val name: String, val pattern: Pattern, val severity: Int, val description: String)

    val hashes: Map<String, String>
    /** BloodStone's own released files, never reported. */
    val trusted: Map<String, String>
    val rules: List<Rule>

    init {
        val o = JSONObject(json)
        val h = o.optJSONObject("hashes")
        hashes = h?.keys()?.asSequence()?.associate { it.lowercase() to h.getString(it) } ?: emptyMap()
        val t = o.optJSONObject("trusted")
        trusted = t?.keys()?.asSequence()?.filterNot { it.startsWith("_") }?.associate { it.lowercase() to t.getString(it) } ?: emptyMap()
        val arr = o.getJSONArray("patterns")
        rules = (0 until arr.length()).map {
            val p = arr.getJSONObject(it)
            Rule(p.getString("name"), Pattern.compile(p.getString("regex"), Pattern.CASE_INSENSITIVE or Pattern.DOTALL),
                p.optInt("severity", 5), p.optString("description"))
        }
    }

    companion object {
        const val MAX_SAMPLE = 8 * 1024 * 1024
        const val THRESHOLD = 7
        private val EXEC = setOf("exe", "dll", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "msi", "jar", "apk", "sh", "hta", "lnk")
        private val DOCS = setOf("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "mp3", "mp4", "zip")
    }

    enum class Verdict { CLEAN, SUSPICIOUS, THREAT }
    data class Result(val name: String, val verdict: Verdict, val threat: String, val sha256: String, val reasons: List<String>)

    fun scan(name: String, input: InputStream): Result {
        val md = MessageDigest.getInstance("SHA-256")
        val sample = java.io.ByteArrayOutputStream()
        val buf = ByteArray(1 shl 16)
        input.use {
            while (true) {
                val n = it.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
                if (sample.size() < MAX_SAMPLE) sample.write(buf, 0, minOf(n, MAX_SAMPLE - sample.size()))
            }
        }
        val sha = md.digest().joinToString("") { "%02x".format(it) }
        return judge(name, sha, sample.toByteArray())
    }

    fun judge(name: String, sha256: String, sample: ByteArray): Result {
        trusted[sha256]?.let { return Result(name, Verdict.CLEAN, "", sha256, listOf("$it, part of BloodStone itself")) }
        hashes[sha256]?.let { return Result(name, Verdict.THREAT, it, sha256, listOf("Matches a known-bad file")) }
        // ISO-8859-1 maps every byte to one char, so byte-oriented regexes behave like the desktop engine.
        val text = String(sample, Charsets.ISO_8859_1)
        val reasons = mutableListOf<String>()
        var sev = 0
        var threat = ""
        for (r in rules) if (r.pattern.matcher(text).find()) {
            reasons += r.description
            if (r.severity > sev) { sev = r.severity; threat = r.name }
        }
        if (sev >= 8) return Result(name, Verdict.THREAT, threat, sha256, reasons)
        var score = 0
        val parts = name.lowercase().split('.')
        if (parts.size >= 3 && parts.last() in EXEC && parts[parts.size - 2] in DOCS) {
            score += 4; reasons += "Double file extension hides an executable"
        }
        val exe = sample.size >= 4 && ((sample[0] == 'M'.code.toByte() && sample[1] == 'Z'.code.toByte()) ||
            (sample[0] == 0x7f.toByte() && sample[1] == 'E'.code.toByte() && sample[2] == 'L'.code.toByte() && sample[3] == 'F'.code.toByte()))
        if (exe && parts.size >= 2 && parts.last() in DOCS) {
            score += 5; reasons += "Program disguised as a .${parts.last()} file"
        } else if (exe && score > 0) {
            score += 3; reasons += "Contains a Windows or Linux program"
        }
        if ('\u202e' in name) { score += 5; reasons += "Filename uses a right-to-left override character" }
        val verdict = when {
            score + sev >= THRESHOLD -> Verdict.SUSPICIOUS
            sev > 0 -> Verdict.SUSPICIOUS
            else -> Verdict.CLEAN
        }
        return Result(name, verdict, threat.ifEmpty { if (verdict == Verdict.CLEAN) "" else "Heur.Suspicious" }, sha256, reasons)
    }
}
