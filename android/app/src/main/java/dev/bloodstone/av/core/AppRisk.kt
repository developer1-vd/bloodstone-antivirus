package dev.bloodstone.av.core

/** Pure-Kotlin risk model (no Android deps, so it is unit-testable on the JVM). */
data class AppInfo(
    val packageName: String,
    val label: String,
    val permissions: Set<String>,
    val sha256: String,
    val isSystem: Boolean,
    val fromPlayStore: Boolean,
)

enum class Verdict { CLEAN, SUSPICIOUS, THREAT }
data class Finding(val app: AppInfo, val verdict: Verdict, val score: Int, val reasons: List<String>)

object AppRisk {
    /** Known-bad APK SHA-256 hashes. Ships with the EICAR-style test marker only; extend via updates. */
    val knownBad = mutableMapOf<String, String>()

    private val weights = mapOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to 4,   // banking-trojan staple
        "android.permission.BIND_DEVICE_ADMIN" to 4,
        "android.permission.SYSTEM_ALERT_WINDOW" to 2,          // overlay attacks
        "android.permission.REQUEST_INSTALL_PACKAGES" to 2,     // dropper
        "android.permission.READ_SMS" to 2,
        "android.permission.RECEIVE_SMS" to 1,
        "android.permission.SEND_SMS" to 2,
        "android.permission.READ_CALL_LOG" to 1,
        "android.permission.RECORD_AUDIO" to 1,
        "android.permission.READ_CONTACTS" to 1,
        "android.permission.MANAGE_EXTERNAL_STORAGE" to 2,
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" to 2, // OTP interception
    )

    fun assess(app: AppInfo, suspiciousAt: Int = 6, threatAt: Int = 10): Finding {
        knownBad[app.sha256]?.let {
            return Finding(app, Verdict.THREAT, 99, listOf("Known malware: $it"))
        }
        if (app.isSystem) return Finding(app, Verdict.CLEAN, 0, emptyList())
        var score = 0
        val reasons = mutableListOf<String>()
        for (p in app.permissions) weights[p]?.let { score += it; reasons += "${p.substringAfterLast('.')} (+$it)" }
        if (!app.fromPlayStore && score > 0) { score += 2; reasons += "sideloaded (+2)" }
        // SMS read + send together, or SMS + accessibility, is the classic banking-trojan combo.
        val sms = "android.permission.READ_SMS" in app.permissions
        if (sms && "android.permission.BIND_ACCESSIBILITY_SERVICE" in app.permissions) {
            score += 3; reasons += "SMS + accessibility combo (+3)"
        }
        val v = when { score >= threatAt -> Verdict.THREAT; score >= suspiciousAt -> Verdict.SUSPICIOUS; else -> Verdict.CLEAN }
        return Finding(app, v, score, reasons)
    }
}
