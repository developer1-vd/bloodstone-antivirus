package dev.bloodstone.av.data

import org.json.JSONArray
import org.json.JSONObject
import java.io.File

enum class Level { THREAT, SUSPICIOUS }

data class AppItem(val packageName: String, val label: String, val level: Level, val reasons: List<String>)
data class FileItem(val uri: String, val parentUri: String, val name: String, val level: Level, val threat: String, val reasons: List<String>, val quarantinedId: String? = null)

data class LastScan(
    val time: Long,
    val appsChecked: Int,
    val filesChecked: Int,
    val apps: List<AppItem>,
    val files: List<FileItem>,
    val scheduled: Boolean,
    /** A full scan of shared storage, not just the chosen folders. */
    val full: Boolean = false,
) {
    /** Files still needing attention (not moved to quarantine). */
    val openFiles get() = files.filter { it.quarantinedId == null }
    val threats get() = apps.count { it.level == Level.THREAT } + openFiles.count { it.level == Level.THREAT }
    val toReview get() = apps.count { it.level == Level.SUSPICIOUS } + openFiles.count { it.level == Level.SUSPICIOUS }
    val quarantined get() = files.count { it.quarantinedId != null }
}

/** Persists the latest scan so the UI, the background worker and notifications agree. */
class ScanStore(private val file: File) {
    private fun strs(a: JSONArray) = (0 until a.length()).map { a.getString(it) }

    fun load(): LastScan? = runCatching {
        if (!file.exists()) return null
        val o = JSONObject(file.readText())
        val apps = o.getJSONArray("apps").let { a ->
            (0 until a.length()).map { a.getJSONObject(it) }.map {
                AppItem(it.getString("pkg"), it.getString("label"), Level.valueOf(it.getString("level")), strs(it.getJSONArray("reasons")))
            }
        }
        val files = o.getJSONArray("files").let { a ->
            (0 until a.length()).map { a.getJSONObject(it) }.map {
                FileItem(it.getString("uri"), it.getString("parent"), it.getString("name"), Level.valueOf(it.getString("level")),
                    it.getString("threat"), strs(it.getJSONArray("reasons")), it.optString("qid").ifEmpty { null })
            }
        }
        LastScan(o.getLong("time"), o.getInt("appsChecked"), o.getInt("filesChecked"), apps, files, o.optBoolean("scheduled"), o.optBoolean("full"))
    }.getOrNull()

    fun save(s: LastScan) {
        val o = JSONObject().put("time", s.time).put("appsChecked", s.appsChecked).put("filesChecked", s.filesChecked).put("scheduled", s.scheduled).put("full", s.full)
        o.put("apps", JSONArray().apply {
            s.apps.forEach { put(JSONObject().put("pkg", it.packageName).put("label", it.label).put("level", it.level.name).put("reasons", JSONArray(it.reasons))) }
        })
        o.put("files", JSONArray().apply {
            s.files.forEach {
                put(JSONObject().put("uri", it.uri).put("parent", it.parentUri).put("name", it.name).put("level", it.level.name)
                    .put("threat", it.threat).put("reasons", JSONArray(it.reasons)).put("qid", it.quarantinedId ?: ""))
            }
        })
        file.parentFile?.mkdirs()
        file.writeText(o.toString())
    }

    fun update(f: (LastScan) -> LastScan) { load()?.let { save(f(it)) } }
}
