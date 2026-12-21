package dev.bloodstone.av

import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import androidx.test.core.app.ApplicationProvider
import dev.bloodstone.av.data.Level
import dev.bloodstone.av.data.ScanStore
import dev.bloodstone.av.scan.DeviceScanner
import dev.bloodstone.av.scan.ScanWorker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DeviceScannerTest {
    private val ctx = ApplicationProvider.getApplicationContext<android.app.Application>()

    private fun install(pkg: String, label: String, vararg perms: String, system: Boolean = false) {
        val ai = ApplicationInfo().apply {
            packageName = pkg
            nonLocalizedLabel = label
            flags = if (system) ApplicationInfo.FLAG_SYSTEM else 0
            sourceDir = "/nonexistent/$pkg.apk"
        }
        shadowOf(ctx.packageManager).installPackage(PackageInfo().apply {
            packageName = pkg
            applicationInfo = ai
            requestedPermissions = arrayOf(*perms)
        })
    }

    @Test fun flagsRiskyAppsOnly() {
        install("com.example.notes", "Notes", "android.permission.INTERNET")
        install("com.example.flashlight", "Flashlight Pro",
            "android.permission.READ_SMS", "android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.SYSTEM_ALERT_WINDOW")
        install("com.android.phone", "Phone", "android.permission.READ_SMS", "android.permission.SEND_SMS", system = true)

        val result = DeviceScanner(ctx).scanAll(scheduled = false)
        assertTrue(result.appsChecked >= 3)
        assertEquals(listOf("com.example.flashlight"), result.apps.map { it.packageName })
        assertEquals(Level.THREAT, result.apps.single().level)
        assertEquals(0, result.filesChecked) // no folder chosen

        // What the worker persists is what the UI shows.
        val store = ScanStore(ScanWorker.storeFile(ctx))
        store.save(result)
        assertEquals(result, store.load())
    }
}
