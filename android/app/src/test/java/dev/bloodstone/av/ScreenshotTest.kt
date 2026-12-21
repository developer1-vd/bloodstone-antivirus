package dev.bloodstone.av

import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onRoot
import com.github.takahirom.roborazzi.captureRoboImage
import dev.bloodstone.av.core.Checksums
import dev.bloodstone.av.core.Totp
import dev.bloodstone.av.data.AppItem
import dev.bloodstone.av.data.FileItem
import dev.bloodstone.av.data.LastScan
import dev.bloodstone.av.data.Level
import dev.bloodstone.av.data.QItem
import dev.bloodstone.av.ui.AppScaffold
import dev.bloodstone.av.ui.AuthUi
import dev.bloodstone.av.ui.AuthenticatorScreen
import dev.bloodstone.av.ui.BloodStoneTheme
import dev.bloodstone.av.ui.ChecksumUi
import dev.bloodstone.av.ui.OverviewScreen
import dev.bloodstone.av.ui.ScanScreen
import dev.bloodstone.av.ui.ScanUi
import dev.bloodstone.av.ui.Tab
import dev.bloodstone.av.ui.ToolsScreen
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayInputStream

/** Renders each screen on the JVM; images land in app/build/outputs/roborazzi. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], qualifiers = "w400dp-h860dp-xhdpi")
class ScreenshotTest {
    @get:Rule val rule = createComposeRule()

    private val now = 1_766_300_000_000L
    private val clean = ScanUi(LastScan(now - 12 * 60_000, 143, 212, emptyList(), emptyList(), true), folders = listOf("Download"), scheduleEnabled = true, intervalMinutes = 180)
    private val found = ScanUi(
        LastScan(
            now - 3 * 60_000, 143, 212,
            listOf(AppItem("com.example.flashlight", "Flashlight Pro", Level.SUSPICIOUS, listOf("BIND_ACCESSIBILITY_SERVICE (+4)", "SYSTEM_ALERT_WINDOW (+2)", "sideloaded (+2)"))),
            listOf(
                FileItem("u1", "p", "invoice.pdf.exe", Level.SUSPICIOUS, "Heur.Suspicious", listOf("Double file extension hides an executable", "Contains a Windows or Linux program")),
                FileItem("u2", "p", "eicar.com", Level.THREAT, "Test.EICAR", listOf("EICAR antivirus test file"), "q1"),
            ),
            false,
        ),
        folders = listOf("Download", "DCIM"),
        quarantine = listOf(QItem("q1", "eicar.com", "Test.EICAR", "p", now - 3 * 60_000)),
    )
    private val accounts = listOf(
        Totp.parseOtpauth("otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"),
        Totp.parseOtpauth("otpauth://totp/Proton:alice@proton.me?secret=GEZDGNBVGY3TQOJQ&issuer=Proton"),
        Totp.fromBase32("Cloudflare", "", "KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ"),
    )

    private fun shot(name: String, dark: Boolean, tab: Tab, unlocked: Boolean = false, body: @Composable () -> Unit) {
        rule.setContent {
            BloodStoneTheme(dark = dark) {
                AppScaffold(tab, {}, unlocked, {}, {}, SnackbarHostState()) { body() }
            }
        }
        rule.onRoot().captureRoboImage("build/outputs/roborazzi/$name.png")
    }

    @Test fun overviewClean() = shot("overview-light", false, Tab.OVERVIEW) { OverviewScreen(clean, {}, {}, {}, {}, {}, {}, now = now) }
    @Test fun overviewFoundDark() = shot("overview-dark", true, Tab.OVERVIEW) { OverviewScreen(found, {}, {}, {}, {}, {}, {}, now = now) }
    @Test fun overviewScanning() = shot("overview-scanning", false, Tab.OVERVIEW) {
        OverviewScreen(ScanUi(running = true, progress = "Checking files (48) · holiday.jpg"), {}, {}, {}, {}, {}, {}, now = now)
    }
    @Test fun scanResults() = shot("scan-light", false, Tab.SCAN) { ScanScreen(found, {}, {}, {}, {}, {}, {}, {}, {}, now = now) }
    @Test fun scanResultsDark() = shot("scan-dark", true, Tab.SCAN) { ScanScreen(found, {}, {}, {}, {}, {}, {}, {}, {}, now = now) }
    @Test fun authenticator() = shot("authenticator-dark", true, Tab.AUTH, unlocked = true) {
        AuthenticatorScreen(AuthUi.Unlocked(accounts), now + 26_000, {}, {}, {}, {})
    }
    @Test fun authenticatorLight() = shot("authenticator-light", false, Tab.AUTH, unlocked = true) {
        AuthenticatorScreen(AuthUi.Unlocked(accounts), now + 4_000, {}, {}, {}, {})
    }
    @Test fun authenticatorLocked() = shot("authenticator-locked", false, Tab.AUTH) { AuthenticatorScreen(AuthUi.Locked, now, {}, {}, {}, {}) }
    @Test fun tools() = shot("tools-light", false, Tab.TOOLS) {
        val c = Checksums.of(ByteArrayInputStream("BloodStone".toByteArray()))
        ToolsScreen(ChecksumUi("bloodstone-0.0.4.apk", result = c), { _, _, _ -> }, {}, initialPassword = "vT7#qL2m!Rz9@wXc4pKe")
    }
}
