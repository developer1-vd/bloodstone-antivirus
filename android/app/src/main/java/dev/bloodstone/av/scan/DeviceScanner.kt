package dev.bloodstone.av.scan

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.DocumentsContract
import dev.bloodstone.av.core.AppInfo
import dev.bloodstone.av.core.AppRisk
import dev.bloodstone.av.core.Signatures
import dev.bloodstone.av.core.Verdict
import dev.bloodstone.av.data.AppItem
import dev.bloodstone.av.data.FileItem
import dev.bloodstone.av.data.LastScan
import dev.bloodstone.av.data.Level
import dev.bloodstone.av.data.Prefs
import dev.bloodstone.av.data.Quarantine
import java.io.File
import java.security.MessageDigest

/** Audits installed apps and scans a user-chosen folder (via the Storage Access Framework). */
class DeviceScanner(private val ctx: Context) {
    private val signatures by lazy { Signatures(ctx.assets.open("builtin.json").bufferedReader().readText()) }

    fun interface Progress { fun update(text: String) }

    fun scanAll(scheduled: Boolean, progress: Progress = Progress {}): LastScan {
        val prefs = Prefs(ctx)
        val (appsChecked, apps) = scanApps(progress)
        var filesChecked = 0
        var files = emptyList<FileItem>()
        prefs.folder?.let { tree ->
            val r = scanFolder(tree, progress)
            filesChecked = r.first
            files = r.second
        }
        if (prefs.autoQuarantine) files = files.map { if (it.level == Level.THREAT) quarantine(it) ?: it else it }
        return LastScan(System.currentTimeMillis(), appsChecked, filesChecked, apps, files, scheduled)
    }

    private fun installer(pkg: String): String? = runCatching {
        if (Build.VERSION.SDK_INT >= 30) ctx.packageManager.getInstallSourceInfo(pkg).installingPackageName
        else @Suppress("DEPRECATION") ctx.packageManager.getInstallerPackageName(pkg)
    }.getOrNull()

    private fun sha256(f: File): String = runCatching {
        val md = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { s -> val b = ByteArray(1 shl 16); while (true) { val n = s.read(b); if (n < 0) break; md.update(b, 0, n) } }
        md.digest().joinToString("") { "%02x".format(it) }
    }.getOrDefault("")

    fun scanApps(progress: Progress): Pair<Int, List<AppItem>> {
        val pm = ctx.packageManager
        val pkgs = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        val out = mutableListOf<AppItem>()
        pkgs.forEachIndexed { i, pi ->
            val ai = pi.applicationInfo ?: return@forEachIndexed
            val system = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (!system) progress.update("Checking apps (${i + 1} of ${pkgs.size})")
            val info = AppInfo(
                pi.packageName, pm.getApplicationLabel(ai).toString(), pi.requestedPermissions?.toSet() ?: emptySet(),
                if (system) "" else sha256(File(ai.sourceDir)), system, installer(pi.packageName) == "com.android.vending",
            )
            val f = AppRisk.assess(info)
            if (f.verdict != Verdict.CLEAN) {
                out += AppItem(info.packageName, info.label, if (f.verdict == Verdict.THREAT) Level.THREAT else Level.SUSPICIOUS, f.reasons)
            }
        }
        return pkgs.size to out.sortedBy { it.level }
    }

    /** Recursively scans the folder tree. Returns (files checked, findings). */
    fun scanFolder(tree: Uri, progress: Progress): Pair<Int, List<FileItem>> {
        val cr = ctx.contentResolver
        val out = mutableListOf<FileItem>()
        var count = 0
        val stack = ArrayDeque(listOf(DocumentsContract.getTreeDocumentId(tree)))
        val cols = arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_MIME_TYPE)
        while (stack.isNotEmpty()) {
            val parentId = stack.removeFirst()
            val parentUri = DocumentsContract.buildDocumentUriUsingTree(tree, parentId)
            runCatching {
                cr.query(DocumentsContract.buildChildDocumentsUriUsingTree(tree, parentId), cols, null, null, null)?.use { c ->
                    while (c.moveToNext()) {
                        val id = c.getString(0)
                        val name = c.getString(1) ?: continue
                        if (c.getString(2) == DocumentsContract.Document.MIME_TYPE_DIR) { stack += id; continue }
                        val uri = DocumentsContract.buildDocumentUriUsingTree(tree, id)
                        count++
                        progress.update("Checking files ($count) · $name")
                        val r = runCatching { cr.openInputStream(uri)?.let { signatures.scan(name, it) } }.getOrNull() ?: continue
                        if (r.verdict != Signatures.Verdict.CLEAN) {
                            out += FileItem(uri.toString(), parentUri.toString(), name,
                                if (r.verdict == Signatures.Verdict.THREAT) Level.THREAT else Level.SUSPICIOUS, r.threat, r.reasons)
                        }
                    }
                }
            }
        }
        return count to out
    }

    /** Moves a file into quarantine. Returns the updated item, or null if the move failed. */
    fun quarantine(item: FileItem): FileItem? = runCatching {
        val cr = ctx.contentResolver
        val uri = Uri.parse(item.uri)
        val q = Quarantine(File(ctx.filesDir, "quarantine"))
        val stored = q.add(item.name, item.threat, item.parentUri, cr.openInputStream(uri)!!)
        if (!DocumentsContract.deleteDocument(cr, uri)) {
            q.delete(stored.id)
            return null
        }
        item.copy(quarantinedId = stored.id)
    }.getOrNull()

    /** Restores a quarantined file into its original folder. */
    fun restore(id: String): Result<String> = runCatching {
        val q = Quarantine(File(ctx.filesDir, "quarantine"))
        val item = q.list().first { it.id == id }
        val cr = ctx.contentResolver
        val dest = DocumentsContract.createDocument(cr, Uri.parse(item.parentUri), "application/octet-stream", item.name)
            ?: error("Couldn't create the file in its original folder.")
        q.restore(id, cr.openOutputStream(dest)!!)
        item.name
    }
}
