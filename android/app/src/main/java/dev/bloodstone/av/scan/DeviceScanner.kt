package dev.bloodstone.av.scan

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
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

/**
 * Audits installed apps and scans files: the folders the user chose (Storage Access Framework), or
 * for a full scan all shared storage (internal storage and SD cards, read directly as files).
 */
class DeviceScanner(private val ctx: Context) {
    private val signatures by lazy { Signatures(ctx.assets.open("builtin.json").bufferedReader().readText()) }

    fun interface Progress { fun update(text: String) }

    fun scanAll(scheduled: Boolean, full: Boolean = false, progress: Progress = Progress {}): LastScan {
        val prefs = Prefs(ctx)
        val (appsChecked, apps) = scanApps(progress)
        var filesChecked = 0
        val files = mutableListOf<FileItem>()
        val fullScan = full && hasStorageAccess(ctx)
        if (fullScan) {
            // Chosen folders live in shared storage too, so they're covered here.
            for (root in storageRoots()) {
                val r = scanStorage(root, progress, filesChecked)
                filesChecked = r.first
                files += r.second
            }
        } else for (folder in prefs.folders) {
            val r = scanFolder(folder.uri, progress, filesChecked)
            filesChecked = r.first
            files += r.second
        }
        val result = if (prefs.autoQuarantine) files.map { if (it.level == Level.THREAT) quarantine(it) ?: it else it } else files
        return LastScan(System.currentTimeMillis(), appsChecked, filesChecked, apps, result, scheduled, fullScan)
    }

    /** Internal shared storage plus any SD cards (each app-specific dir is `<root>/Android/data/<pkg>/files`). */
    fun storageRoots(): List<File> =
        (listOf(Environment.getExternalStorageDirectory()) + ctx.getExternalFilesDirs(null).filterNotNull().map { File(it.path.substringBefore("/Android/")) })
            .distinctBy { it.absolutePath }.filter { it.canRead() }

    /** Walks a storage root as plain files. Returns (files checked so far, findings). */
    fun scanStorage(root: File, progress: Progress, startCount: Int = 0): Pair<Int, List<FileItem>> {
        val out = mutableListOf<FileItem>()
        var count = startCount
        // Other apps' private folders: unreadable on Android 11+, and not shared files.
        val skip = setOf(File(root, "Android/data").absolutePath, File(root, "Android/obb").absolutePath)
        val stack = ArrayDeque(listOf(root))
        while (stack.isNotEmpty()) {
            val dir = stack.removeLast()
            val children = dir.listFiles() ?: continue
            for (f in children) {
                if (java.nio.file.Files.isSymbolicLink(f.toPath())) continue
                if (f.isDirectory) { if (f.absolutePath !in skip) stack += f; continue }
                if (!f.isFile || f.length() > MAX_FILE) continue
                count++
                progress.update("Checking files ($count) · ${f.name}")
                val r = runCatching { f.inputStream().let { signatures.scan(f.name, it) } }.getOrNull() ?: continue
                if (r.verdict != Signatures.Verdict.CLEAN) {
                    out += FileItem(Uri.fromFile(f).toString(), Uri.fromFile(dir).toString(), f.name,
                        if (r.verdict == Signatures.Verdict.THREAT) Level.THREAT else Level.SUSPICIOUS, r.threat, r.reasons)
                }
            }
        }
        return count to out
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
    fun scanFolder(tree: Uri, progress: Progress, startCount: Int = 0): Pair<Int, List<FileItem>> {
        val cr = ctx.contentResolver
        val out = mutableListOf<FileItem>()
        var count = startCount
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
        val deleted = if (uri.scheme == "file") File(uri.path!!).delete() else DocumentsContract.deleteDocument(cr, uri)
        if (!deleted) {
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
        val parent = Uri.parse(item.parentUri)
        val out = if (parent.scheme == "file") {
            val dir = File(parent.path!!)
            val (base, ext) = File(item.name).let { it.nameWithoutExtension to it.extension }
            var dest = File(dir, item.name)
            var n = 1
            // Never overwrite a file that took its place.
            while (dest.exists()) dest = File(dir, if (ext.isEmpty()) "$base (${n++})" else "$base (${n++}).$ext")
            dir.mkdirs()
            dest.outputStream()
        } else {
            val dest = DocumentsContract.createDocument(cr, parent, "application/octet-stream", item.name)
                ?: error("Couldn't create the file in its original folder.")
            cr.openOutputStream(dest)!!
        }
        q.restore(id, out)
        item.name
    }

    companion object {
        /** Same limit as the desktop engine: bigger files (videos, disk images) are skipped. */
        const val MAX_FILE = 512L * 1024 * 1024

        /** Whether a full scan can read shared storage. */
        fun hasStorageAccess(ctx: Context): Boolean =
            if (Build.VERSION.SDK_INT >= 30) Environment.isExternalStorageManager()
            else ctx.checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
    }
}
