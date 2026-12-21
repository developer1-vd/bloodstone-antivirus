package dev.bloodstone.av.data

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.util.UUID

data class QItem(val id: String, val name: String, val threat: String, val parentUri: String, val time: Long)

/**
 * Quarantine vault in app-private storage. Files are XOR-encoded so nothing can execute or open them,
 * and keep enough metadata to be restored into the folder they came from.
 */
class Quarantine(private val dir: File) {
    private val index = File(dir, "index.json")

    fun list(): List<QItem> = runCatching {
        val a = JSONArray(index.readText())
        (0 until a.length()).map { a.getJSONObject(it) }.map {
            QItem(it.getString("id"), it.getString("name"), it.getString("threat"), it.getString("parent"), it.getLong("time"))
        }
    }.getOrDefault(emptyList())

    private fun save(items: List<QItem>) {
        dir.mkdirs()
        index.writeText(JSONArray().apply {
            items.forEach { put(JSONObject().put("id", it.id).put("name", it.name).put("threat", it.threat).put("parent", it.parentUri).put("time", it.time)) }
        }.toString())
    }

    private fun xor(input: InputStream, output: OutputStream) {
        val buf = ByteArray(1 shl 16)
        input.use { i -> output.use { o ->
            while (true) {
                val n = i.read(buf)
                if (n < 0) break
                for (k in 0 until n) buf[k] = (buf[k].toInt() xor KEY).toByte()
                o.write(buf, 0, n)
            }
        } }
    }

    /** Stores an encoded copy. The caller deletes the original only after this succeeds. */
    fun add(name: String, threat: String, parentUri: String, content: InputStream): QItem {
        dir.mkdirs()
        val item = QItem(UUID.randomUUID().toString().take(12), name, threat, parentUri, System.currentTimeMillis())
        xor(content, File(dir, "${item.id}.bsq").outputStream())
        save(list() + item)
        return item
    }

    /** Decodes the item into `out`, then removes it from quarantine. */
    fun restore(id: String, out: OutputStream) {
        xor(File(dir, "$id.bsq").inputStream(), out)
        delete(id)
    }

    fun delete(id: String) {
        File(dir, "$id.bsq").delete()
        save(list().filter { it.id != id })
    }

    companion object { private const val KEY = 0xB5 }
}
