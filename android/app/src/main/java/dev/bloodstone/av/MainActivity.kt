package dev.bloodstone.av

import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.security.MessageDigest
import kotlin.concurrent.thread

class MainActivity : Activity() {
    private lateinit var list: LinearLayout
    private lateinit var status: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setBackgroundColor(Color.parseColor("#120508")); setPadding(40, 80, 40, 40)
        }
        root.addView(TextView(this).apply {
            text = "◆ BloodStone"; textSize = 30f; setTextColor(Color.parseColor("#E5233B")); typeface = Typeface.DEFAULT_BOLD
        })
        status = TextView(this).apply { text = "Tap Scan to audit installed apps."; setTextColor(Color.LTGRAY); setPadding(0, 20, 0, 20) }
        root.addView(status)
        root.addView(Button(this).apply { text = "Scan installed apps"; setOnClickListener { scan() } })
        list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(ScrollView(this).apply { addView(list) })
        setContentView(root)
    }

    private fun scan() {
        status.text = "Scanning…"; list.removeAllViews()
        thread {
            val pm = packageManager
            val findings = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS).mapNotNull { pi ->
                val ai = pi.applicationInfo ?: return@mapNotNull null
                val info = AppInfo(
                    pi.packageName, pm.getApplicationLabel(ai).toString(),
                    pi.requestedPermissions?.toSet() ?: emptySet(),
                    sha256(File(ai.sourceDir)),
                    (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                    installer(pi.packageName) == "com.android.vending",
                )
                AppRisk.assess(info)
            }.filter { it.verdict != Verdict.CLEAN }.sortedByDescending { it.score }
            runOnUiThread { show(findings) }
        }
    }

    private fun installer(pkg: String): String? = try {
        if (android.os.Build.VERSION.SDK_INT >= 30) packageManager.getInstallSourceInfo(pkg).installingPackageName
        else @Suppress("DEPRECATION") packageManager.getInstallerPackageName(pkg)
    } catch (e: Exception) { null }

    private fun show(findings: List<Finding>) {
        status.text = if (findings.isEmpty()) "✔ No risky apps found." else "${findings.size} app(s) need review"
        for (f in findings) {
            val color = if (f.verdict == Verdict.THREAT) "#E5233B" else "#E8A33D"
            list.addView(TextView(this).apply {
                text = "${f.app.label}  [${f.verdict}]\n${f.app.packageName}\n" + f.reasons.joinToString(", ")
                setTextColor(Color.parseColor(color)); setPadding(0, 24, 0, 8)
            })
            list.addView(Button(this).apply {
                text = "Uninstall"
                setOnClickListener { startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:${f.app.packageName}"))) }
            })
        }
    }

    private fun sha256(f: File): String = try {
        val md = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { s -> val b = ByteArray(1 shl 16); while (true) { val n = s.read(b); if (n < 0) break; md.update(b, 0, n) } }
        md.digest().joinToString("") { "%02x".format(it) }
    } catch (e: Exception) { "" }
}
