package dev.bloodstone.av.ui

import android.app.Application
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import androidx.work.WorkInfo
import androidx.work.WorkManager
import dev.bloodstone.av.core.Account
import dev.bloodstone.av.core.Checksums
import dev.bloodstone.av.core.QrDecode
import dev.bloodstone.av.core.Totp
import dev.bloodstone.av.data.FileItem
import dev.bloodstone.av.data.KeystoreBox
import dev.bloodstone.av.data.Prefs
import dev.bloodstone.av.data.QItem
import dev.bloodstone.av.data.Quarantine
import dev.bloodstone.av.data.ScanStore
import dev.bloodstone.av.data.Vault
import dev.bloodstone.av.data.LastScan
import dev.bloodstone.av.scan.DeviceScanner
import dev.bloodstone.av.scan.ScanWorker
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

data class ScanUi(
    val last: LastScan? = null,
    val running: Boolean = false,
    val progress: String? = null,
    /** Names of the folders chosen for scanning. */
    val folders: List<String> = emptyList(),
    /** Whether a full scan may read all shared storage (All files access / storage permission). */
    val storageAccess: Boolean = false,
    val scheduleEnabled: Boolean = false,
    val intervalMinutes: Int = 60,
    val autoQuarantine: Boolean = true,
    val quarantine: List<QItem> = emptyList(),
)

sealed interface AuthUi {
    /** The device has no screen lock, so the authenticator can't be protected. */
    data object NoScreenLock : AuthUi
    data object Locked : AuthUi
    data class Unlocked(val accounts: List<Account>) : AuthUi
}

data class ChecksumUi(val fileName: String? = null, val busy: Boolean = false, val result: Checksums? = null, val error: String? = null)

class AppViewModel(app: Application) : AndroidViewModel(app) {
    private val ctx get() = getApplication<Application>()
    private val prefs = Prefs(app)
    private val store = ScanStore(ScanWorker.storeFile(app))
    private val quarantine = Quarantine(File(app.filesDir, "quarantine"))
    private val vault = Vault(File(app.filesDir, "authenticator.vault"), KeystoreBox())

    private val _scan = MutableStateFlow(ScanUi())
    val scan: StateFlow<ScanUi> = _scan
    private val _auth = MutableStateFlow<AuthUi>(AuthUi.Locked)
    val auth: StateFlow<AuthUi> = _auth
    private val _checksum = MutableStateFlow(ChecksumUi())
    val checksum: StateFlow<ChecksumUi> = _checksum

    private val _messages = Channel<String>(Channel.BUFFERED)
    val messages = _messages.receiveAsFlow()
    fun say(s: String) { _messages.trySend(s) }

    /** An image shared to the app, imported as soon as the authenticator is unlocked. */
    var pendingShare: Uri? = null

    init {
        reload()
        val wm = WorkManager.getInstance(app)
        viewModelScope.launch {
            combine(wm.getWorkInfosForUniqueWorkFlow(ScanWorker.MANUAL), wm.getWorkInfosForUniqueWorkFlow(ScanWorker.PERIODIC)) { a, b -> a + b }
                .collect { infos ->
                    val running = infos.firstOrNull { it.state == WorkInfo.State.RUNNING }
                    val wasRunning = _scan.value.running
                    _scan.update { it.copy(running = running != null, progress = running?.progress?.getString(ScanWorker.KEY_PROGRESS)) }
                    if (wasRunning && running == null) reload()
                }
        }
    }

    // ---- scanning -------------------------------------------------------------------------

    fun reload() {
        viewModelScope.launch(Dispatchers.IO) {
            val pm = ctx.packageManager
            // Drop apps that were uninstalled since the scan.
            val last = store.load()?.let { s ->
                val apps = s.apps.filter { runCatching { pm.getPackageInfo(it.packageName, 0) }.isSuccess }
                if (apps.size != s.apps.size) s.copy(apps = apps).also(store::save) else s
            }
            _scan.update {
                it.copy(
                    last = last, folders = prefs.folders.map { f -> f.name }, storageAccess = DeviceScanner.hasStorageAccess(ctx), scheduleEnabled = prefs.scheduleEnabled,
                    intervalMinutes = prefs.intervalMinutes, autoQuarantine = prefs.autoQuarantine, quarantine = quarantine.list().sortedByDescending { q -> q.time },
                )
            }
        }
    }

    fun scanNow(full: Boolean = false) {
        _scan.update { it.copy(running = true, progress = if (full) "Starting full scan" else "Starting") }
        ScanWorker.scanNow(ctx, full)
    }

    fun refreshStorageAccess() = _scan.update { it.copy(storageAccess = DeviceScanner.hasStorageAccess(ctx)) }

    fun setSchedule(on: Boolean) {
        prefs.scheduleEnabled = on
        ScanWorker.applySchedule(ctx)
        _scan.update { it.copy(scheduleEnabled = on) }
        if (on) say("Scheduled scan is on. The first scan starts now.")
    }

    fun setInterval(minutes: Int) {
        prefs.intervalMinutes = minutes
        if (prefs.scheduleEnabled) ScanWorker.applySchedule(ctx)
        _scan.update { it.copy(intervalMinutes = minutes) }
    }

    fun setAutoQuarantine(on: Boolean) {
        prefs.autoQuarantine = on
        _scan.update { it.copy(autoQuarantine = on) }
    }

    fun addFolder(uri: Uri) {
        runCatching { ctx.contentResolver.takePersistableUriPermission(uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION or android.content.Intent.FLAG_GRANT_WRITE_URI_PERMISSION) }
        val list = prefs.folders
        if (list.any { it.uri == uri }) { say("That folder is already in the list"); return }
        val name = androidx.documentfile.provider.DocumentFile.fromTreeUri(ctx, uri)?.name ?: "Selected folder"
        prefs.folders = list + dev.bloodstone.av.data.Folder(uri, name)
        _scan.update { it.copy(folders = prefs.folders.map { f -> f.name }) }
    }

    fun removeFolder(index: Int) {
        val list = prefs.folders
        val f = list.getOrNull(index) ?: return
        runCatching { ctx.contentResolver.releasePersistableUriPermission(f.uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION or android.content.Intent.FLAG_GRANT_WRITE_URI_PERMISSION) }
        prefs.folders = list.filterIndexed { i, _ -> i != index }
        _scan.update { it.copy(folders = prefs.folders.map { x -> x.name }) }
    }

    fun quarantineFile(item: FileItem) {
        viewModelScope.launch(Dispatchers.IO) {
            val moved = DeviceScanner(ctx).quarantine(item)
            if (moved == null) { say("Couldn't move ${item.name}. It may have been moved or deleted already."); return@launch }
            store.update { s -> s.copy(files = s.files.map { if (it.uri == item.uri) moved else it }) }
            say("${item.name} moved to quarantine")
            reload()
        }
    }

    fun restore(q: QItem) {
        viewModelScope.launch(Dispatchers.IO) {
            DeviceScanner(ctx).restore(q.id)
                .onSuccess { name ->
                    store.update { s -> s.copy(files = s.files.filter { it.quarantinedId != q.id }) }
                    say("$name restored")
                }
                .onFailure { say(it.message ?: "Couldn't restore ${q.name}") }
            reload()
        }
    }

    fun deleteQuarantined(q: QItem) {
        viewModelScope.launch(Dispatchers.IO) {
            quarantine.delete(q.id)
            store.update { s -> s.copy(files = s.files.filter { it.quarantinedId != q.id }) }
            say("${q.name} deleted")
            reload()
        }
    }

    // ---- authenticator --------------------------------------------------------------------

    fun setScreenLockAvailable(available: Boolean) {
        _auth.update { cur -> if (!available) AuthUi.NoScreenLock else if (cur is AuthUi.NoScreenLock) AuthUi.Locked else cur }
    }

    /** Called after the system prompt confirmed the user. */
    fun unlocked() {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { vault.load() }
                .onSuccess { list ->
                    _auth.value = AuthUi.Unlocked(list)
                    pendingShare?.let { pendingShare = null; addFromImage(it) }
                }
                .onFailure { say("Couldn't open the authenticator: ${it.message}") }
        }
    }

    fun lock() { if (_auth.value is AuthUi.Unlocked) _auth.value = AuthUi.Locked }

    private fun add(a: Account) {
        runCatching { vault.add(a) }
            .onSuccess { _auth.value = AuthUi.Unlocked(it); say("Added ${a.label}") }
            .onFailure { say(it.message ?: "Couldn't add the account") }
    }

    fun addFromKey(issuer: String, name: String, key: String): String? = try {
        val a = Totp.parseInput(issuer.trim(), name.trim(), key)
        viewModelScope.launch(Dispatchers.IO) { add(a) }
        null
    } catch (e: IllegalArgumentException) { e.message }

    fun addFromImage(uri: Uri) {
        if (_auth.value !is AuthUi.Unlocked) { pendingShare = uri; return }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val text = decodeQr(uri)
                add(Totp.parseOtpauth(text))
            } catch (e: IllegalArgumentException) {
                say(e.message ?: "That image couldn't be read")
            } catch (e: Exception) {
                say("That image couldn't be opened")
            }
        }
    }

    /** Clipboard may hold a copied image (as a content URI) or an otpauth:// link. */
    fun addFromClipboard() {
        val cm = ctx.getSystemService(ClipboardManager::class.java)
        val clip = cm.primaryClip
        val item = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)
        when {
            item == null -> say("The clipboard is empty")
            item.uri != null -> addFromImage(item.uri)
            !item.text.isNullOrBlank() -> {
                val t = item.text.toString().trim()
                try {
                    val a = if (t.startsWith("otpauth", true)) Totp.parseOtpauth(t) else throw IllegalArgumentException("The clipboard has text, not a QR image or an otpauth:// link. To use a setup key, choose Enter setup key.")
                    viewModelScope.launch(Dispatchers.IO) { add(a) }
                } catch (e: IllegalArgumentException) { say(e.message ?: "Couldn't read the clipboard") }
            }
            else -> say("The clipboard doesn't contain an image")
        }
    }

    private fun decodeQr(uri: Uri): String {
        val cr = ctx.contentResolver
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        cr.openInputStream(uri)!!.use { BitmapFactory.decodeStream(it, null, bounds) }
        var sample = 1
        while (maxOf(bounds.outWidth, bounds.outHeight) / sample > 2000) sample *= 2
        val bmp = cr.openInputStream(uri)!!.use { BitmapFactory.decodeStream(it, null, BitmapFactory.Options().apply { inSampleSize = sample }) }
            ?: throw IllegalArgumentException("That file isn't an image BloodStone can read.")
        val px = IntArray(bmp.width * bmp.height)
        bmp.getPixels(px, 0, bmp.width, 0, 0, bmp.width, bmp.height)
        return QrDecode.decode(bmp.width, bmp.height, px)
    }

    fun remove(index: Int) {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { vault.remove(index) }.onSuccess { _auth.value = AuthUi.Unlocked(it) }
        }
    }

    private var clearJob: Job? = null

    /** Copies a secret-ish value, marked sensitive so it isn't shown in clipboard previews; cleared after 45 s. */
    fun copy(label: String, text: String, sensitive: Boolean = true) {
        val cm = ctx.getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText(label, text)
        if (sensitive) clip.description.extras = PersistableBundle().apply {
            putBoolean(if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE else "android.content.extra.IS_SENSITIVE", true)
        }
        cm.setPrimaryClip(clip)
        // Android 13+ shows its own confirmation.
        if (Build.VERSION.SDK_INT < 33) say("Copied")
        if (sensitive && Build.VERSION.SDK_INT >= 28) {
            clearJob?.cancel()
            clearJob = viewModelScope.launch {
                delay(45_000)
                val cur = cm.primaryClip
                if (cur?.description?.label == label && cur.getItemAt(0)?.text?.toString() == text) cm.clearPrimaryClip()
            }
        }
    }

    // ---- tools ----------------------------------------------------------------------------

    fun checksum(uri: Uri) {
        val name = ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        } ?: uri.lastPathSegment ?: "file"
        _checksum.value = ChecksumUi(fileName = name, busy = true)
        viewModelScope.launch {
            val r = withContext(Dispatchers.IO) { runCatching { Checksums.of(ctx.contentResolver.openInputStream(uri)!!) } }
            _checksum.value = r.fold({ ChecksumUi(name, false, it) }, { ChecksumUi(name, false, null, "Couldn't read $name") })
        }
    }

    fun isInstalled(pkg: String) = runCatching { ctx.packageManager.getPackageInfo(pkg, PackageManager.GET_META_DATA) }.isSuccess
}
