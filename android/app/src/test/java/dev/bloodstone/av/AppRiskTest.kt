package dev.bloodstone.av

import org.junit.Assert.assertEquals
import org.junit.Test
import dev.bloodstone.av.core.*

class AppRiskTest {
    private fun app(vararg p: String, play: Boolean = false, sys: Boolean = false) =
        AppInfo("x.y", "X", p.toSet(), "00", sys, play)

    @Test fun bankingTrojanCombo() {
        val f = AppRisk.assess(app("android.permission.READ_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.SYSTEM_ALERT_WINDOW"))
        assertEquals(Verdict.THREAT, f.verdict)
    }
    @Test fun plainAppIsClean() = assertEquals(Verdict.CLEAN, AppRisk.assess(app("android.permission.INTERNET")).verdict)
    @Test fun systemAppsIgnored() = assertEquals(Verdict.CLEAN, AppRisk.assess(app("android.permission.READ_SMS", sys = true)).verdict)
}
