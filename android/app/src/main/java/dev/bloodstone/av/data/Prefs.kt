package dev.bloodstone.av.data

import android.content.Context
import android.net.Uri

/** Small persistent settings (SharedPreferences). */
class Prefs(context: Context) {
    private val p = context.getSharedPreferences("bloodstone", Context.MODE_PRIVATE)

    var scheduleEnabled: Boolean
        get() = p.getBoolean("schedule_enabled", false)
        set(v) = p.edit().putBoolean("schedule_enabled", v).apply()

    /** Minutes between scheduled scans. Android's minimum for periodic work is 15. */
    var intervalMinutes: Int
        get() = p.getInt("interval_minutes", 60)
        set(v) = p.edit().putInt("interval_minutes", v.coerceAtLeast(15)).apply()

    /** Folder chosen with the system picker (persisted URI permission), scanned along with installed apps. */
    var folder: Uri?
        get() = p.getString("folder", null)?.let(Uri::parse)
        set(v) = p.edit().putString("folder", v?.toString()).apply()

    var folderName: String?
        get() = p.getString("folder_name", null)
        set(v) = p.edit().putString("folder_name", v).apply()

    var autoQuarantine: Boolean
        get() = p.getBoolean("auto_quarantine", true)
        set(v) = p.edit().putBoolean("auto_quarantine", v).apply()

    companion object {
        val INTERVALS = listOf(15 to "15 minutes", 30 to "30 minutes", 60 to "1 hour", 180 to "3 hours", 360 to "6 hours", 720 to "12 hours", 1440 to "24 hours")
    }
}
