package dev.bloodstone.av

import android.Manifest
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import dev.bloodstone.av.scan.DeviceScanner
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.bloodstone.av.ui.AddAccountSheet
import dev.bloodstone.av.ui.AppScaffold
import dev.bloodstone.av.ui.AppViewModel
import dev.bloodstone.av.ui.AuthUi
import dev.bloodstone.av.ui.AuthenticatorScreen
import dev.bloodstone.av.ui.BloodStoneTheme
import dev.bloodstone.av.ui.OverviewScreen
import dev.bloodstone.av.ui.ScanScreen
import dev.bloodstone.av.ui.SetupKeyDialog
import dev.bloodstone.av.ui.Tab
import dev.bloodstone.av.ui.ToolsScreen
import kotlinx.coroutines.delay

class MainActivity : FragmentActivity() {
    private val vm: AppViewModel by viewModels()
    private var tab by mutableStateOf(Tab.OVERVIEW)

    /** True while a system picker we opened is in front, so leaving for it doesn't lock the authenticator. */
    private var inPicker = false

    private val pickImage = registerForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
        inPicker = false
        uri?.let(vm::addFromImage)
    }
    private val pickFolder = registerForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        inPicker = false
        uri?.let(vm::addFolder)
    }
    private val pickFile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        inPicker = false
        uri?.let(vm::checksum)
    }
    private val askNotifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}
    private val askStorage = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        inPicker = false
        afterStorageRequest(granted)
    }

    /** A full scan waits for storage access (granted in Settings on Android 11+). */
    private var fullScanPending = false
    private var explainFullScan by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleIntent(intent)

        setContent {
            BloodStoneTheme {
                val scan by vm.scan.collectAsStateWithLifecycle()
                val auth by vm.auth.collectAsStateWithLifecycle()
                val checksum by vm.checksum.collectAsStateWithLifecycle()
                val snackbar = remember { SnackbarHostState() }
                var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
                var adding by remember { mutableStateOf(false) }
                var keyDialog by remember { mutableStateOf(false) }

                LaunchedEffect(Unit) { vm.messages.collect { snackbar.showSnackbar(it) } }
                LaunchedEffect(Unit) {
                    while (true) { now = System.currentTimeMillis(); delay(1000 - now % 1000) }
                }
                // Keep codes out of screenshots and the recent-apps preview.
                val secure = tab == Tab.AUTH && auth is AuthUi.Unlocked
                LaunchedEffect(secure) {
                    if (secure) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }

                AppScaffold(tab, { tab = it }, auth is AuthUi.Unlocked, vm::lock, { adding = true }, snackbar) {
                    when (tab) {
                        Tab.OVERVIEW -> OverviewScreen(
                            scan, { vm.scanNow() }, onFullScan = ::fullScan,
                            onSchedule = { on -> if (on) requestNotifications(); vm.setSchedule(on) },
                            onInterval = vm::setInterval, onReview = { tab = Tab.SCAN }, onChooseFolder = ::chooseFolder, now = now,
                        )
                        Tab.SCAN -> ScanScreen(
                            scan,
                            onUninstall = { startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:${it.packageName}"))) },
                            onAppDetails = { startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${it.packageName}"))) },
                            onQuarantine = vm::quarantineFile, onRestore = vm::restore, onDelete = vm::deleteQuarantined,
                            onChooseFolder = ::chooseFolder, onRemoveFolder = vm::removeFolder, onAutoQuarantine = vm::setAutoQuarantine, now = now,
                        )
                        Tab.AUTH -> AuthenticatorScreen(
                            auth, now, ::unlock,
                            onOpenSecuritySettings = { startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS)) },
                            onCopy = { vm.copy("Code", it.codeAt(now / 1000)) }, onRemove = vm::remove,
                        )
                        Tab.TOOLS -> ToolsScreen(checksum, vm::copy, onChooseFile = { inPicker = true; pickFile.launch(arrayOf("*/*")) })
                    }
                }
                if (adding) AddAccountSheet(
                    onDismiss = { adding = false },
                    onImage = { inPicker = true; pickImage.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)) },
                    onPaste = vm::addFromClipboard,
                    onKey = { keyDialog = true },
                )
                if (keyDialog) SetupKeyDialog({ keyDialog = false }, vm::addFromKey)
                if (explainFullScan) AlertDialog(
                    onDismissRequest = { explainFullScan = false },
                    title = { Text("Allow access to all files?") },
                    text = {
                        Text(
                            "A full scan reads every file in your phone's storage and SD card to check it, and moves threats to quarantine. " +
                                "Files are checked on the phone; nothing is uploaded." +
                                if (Build.VERSION.SDK_INT >= 30) "\n\nAndroid will open a settings page. Turn on \"Allow access to manage all files\", then come back." else ""
                        )
                    },
                    confirmButton = { TextButton({ explainFullScan = false; requestStorage() }) { Text("Continue") } },
                    dismissButton = { TextButton({ explainFullScan = false }) { Text("Not now") } },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        intent ?: return
        if (intent.getStringExtra(EXTRA_TAB) == "scan") tab = Tab.SCAN
        if (intent.action == Intent.ACTION_SEND && intent.type?.startsWith("image/") == true) {
            val uri = if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            else @Suppress("DEPRECATION") intent.getParcelableExtra(Intent.EXTRA_STREAM)
            if (uri != null) {
                tab = Tab.AUTH
                vm.addFromImage(uri) // waits for unlock if needed
                if (vm.auth.value is AuthUi.Locked) window.decorView.post { unlock() }
            }
            setIntent(Intent(this, MainActivity::class.java))
        }
    }

    override fun onResume() {
        super.onResume()
        vm.reload()
        if (fullScanPending && Build.VERSION.SDK_INT >= 30) { inPicker = false; afterStorageRequest(DeviceScanner.hasStorageAccess(this)) }
        val can = BiometricManager.from(this).canAuthenticate(BIOMETRIC_WEAK or DEVICE_CREDENTIAL)
        vm.setScreenLockAvailable(can == BiometricManager.BIOMETRIC_SUCCESS)
    }

    override fun onStop() {
        super.onStop()
        if (!inPicker && !isChangingConfigurations) vm.lock()
    }

    private fun chooseFolder() {
        inPicker = true
        pickFolder.launch(null)
    }

    private fun fullScan() {
        if (DeviceScanner.hasStorageAccess(this)) vm.scanNow(full = true) else explainFullScan = true
    }

    private fun requestStorage() {
        fullScanPending = true
        inPicker = true
        if (Build.VERSION.SDK_INT >= 30) {
            val own = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$packageName"))
            runCatching { startActivity(own) }.onFailure { startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION)) }
        } else askStorage.launch(Manifest.permission.WRITE_EXTERNAL_STORAGE)
    }

    private fun afterStorageRequest(granted: Boolean) {
        if (!fullScanPending) return
        fullScanPending = false
        vm.refreshStorageAccess()
        if (granted) vm.scanNow(full = true)
        else vm.say("Full scan needs access to all files. Scan now still checks your apps and chosen folders.")
    }

    private fun requestNotifications() {
        if (Build.VERSION.SDK_INT >= 33 && ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            askNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun unlock() {
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = vm.unlocked()
        })
        prompt.authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle("Unlock authenticator")
                .setSubtitle("Confirm it's you to see your codes")
                .setAllowedAuthenticators(BIOMETRIC_WEAK or DEVICE_CREDENTIAL)
                .build()
        )
    }

    companion object { const val EXTRA_TAB = "tab" }
}
