package dev.bloodstone.av.data

import android.content.Context
import android.net.Uri
import org.json.JSONArray
import org.json.JSONObject

data class Folder(val uri: Uri, val name: String)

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

    /**
     * Folders chosen with the system picker (each with a persisted URI permission), scanned along
     * with installed apps. Older versions kept a single folder; it is carried over.
     */
    var folders: List<Folder>
        get() {
            p.getString("folders", null)?.let { json ->
                return runCatching {
                    val a = JSONArray(json)
                    (0 until a.length()).map { a.getJSONObject(it) }.map { Folder(Uri.parse(it.getString("uri")), it.getString("name")) }
                }.getOrDefault(emptyList())
            }
            val old = p.getString("folder", null) ?: return emptyList()
            return listOf(Folder(Uri.parse(old), p.getString("folder_name", null) ?: "Selected folder"))
        }
        set(v) {
            val a = JSONArray().apply { v.forEach { put(JSONObject().put("uri", it.uri.toString()).put("name", it.name)) } }
            p.edit().putString("folders", a.toString()).remove("folder").remove("folder_name").apply()
        }

    var autoQuarantine: Boolean
        get() = p.getBoolean("auto_quarantine", true)
        set(v) = p.edit().putBoolean("auto_quarantine", v).apply()

    companion object {
        val INTERVALS = listOf(15 to "15 minutes", 30 to "30 minutes", 60 to "1 hour", 180 to "3 hours", 360 to "6 hours", 720 to "12 hours", 1440 to "24 hours")
    }
}
