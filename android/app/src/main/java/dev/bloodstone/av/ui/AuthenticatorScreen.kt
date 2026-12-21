package dev.bloodstone.av.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.Image
import androidx.compose.material.icons.outlined.Keyboard
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.bloodstone.av.core.Account

/** Groups a code for reading: 123 456, 1234 5678. */
fun grouped(code: String) = if (code.length >= 6) code.chunked((code.length + 1) / 2).joinToString(" ") else code

@Composable
fun AuthenticatorScreen(
    auth: AuthUi,
    now: Long,
    onUnlock: () -> Unit,
    onOpenSecuritySettings: () -> Unit,
    onCopy: (Account) -> Unit,
    onRemove: (Int) -> Unit,
) {
    when (auth) {
        AuthUi.NoScreenLock -> Centered(
            "Set a screen lock first",
            "The authenticator is protected by your device's screen lock. Add a PIN, pattern, password or fingerprint, then come back.",
            "Open security settings", onOpenSecuritySettings,
        )
        AuthUi.Locked -> Centered(
            "Authenticator is locked",
            "Confirm it's you to see your codes. It locks again when you leave the app.",
            "Unlock", onUnlock,
        )
        is AuthUi.Unlocked -> if (auth.accounts.isEmpty()) Centered(
            "No accounts yet",
            "When a site shows a QR code for two-factor authentication, take a screenshot and tap Add. You can also share the screenshot to BloodStone, or type the setup key.",
            null, {},
        ) else CodeList(auth.accounts, now, onCopy, onRemove)
    }
}

@Composable
private fun Centered(title: String, body: String, action: String?, onAction: () -> Unit) {
    Box(Modifier.fillMaxSize().padding(32.dp), contentAlignment = Alignment.Center) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(title, style = MaterialTheme.typography.titleLarge, textAlign = TextAlign.Center)
            Spacer(Modifier.height(8.dp))
            Muted(body, Modifier.padding(horizontal = 8.dp))
            if (action != null) {
                Spacer(Modifier.height(20.dp))
                Button(onAction) { Text(action) }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun CodeList(accounts: List<Account>, nowMs: Long, onCopy: (Account) -> Unit, onRemove: (Int) -> Unit) {
    var confirm by remember { mutableStateOf<Int?>(null) }
    val sec = nowMs / 1000
    LazyColumn(contentPadding = PaddingValues(16.dp, 16.dp, 16.dp, 96.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        itemsIndexed(accounts) { i, a ->
            var menu by remember { mutableStateOf(false) }
            val left = a.remaining(sec)
            val soon = left <= 5
            Panel(Modifier.combinedClickable(onClick = { onCopy(a) }, onLongClick = { menu = true })) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(a.issuer.ifBlank { a.name }, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        if (a.issuer.isNotBlank() && a.name.isNotBlank()) Muted(a.name, Modifier.padding(bottom = 2.dp))
                        Text(
                            grouped(a.codeAt(sec)), style = Mono.copy(fontSize = 30.sp, letterSpacing = 1.sp),
                            color = if (soon) LocalStatus.current.warn else MaterialTheme.colorScheme.onSurface,
                        )
                    }
                    Box(contentAlignment = Alignment.Center) {
                        CircularProgressIndicator(
                            progress = { left / a.period.toFloat() }, modifier = Modifier.size(34.dp), strokeWidth = 3.dp,
                            color = if (soon) LocalStatus.current.warn else MaterialTheme.colorScheme.onSurfaceVariant,
                            trackColor = MaterialTheme.colorScheme.outlineVariant,
                        )
                        Text("$left", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Box {
                        IconButton({ menu = true }) { Icon(Icons.Outlined.MoreVert, "More for ${a.label}") }
                        DropdownMenu(menu, { menu = false }) {
                            DropdownMenuItem({ Text("Copy code") }, { menu = false; onCopy(a) })
                            DropdownMenuItem({ Text("Remove") }, { menu = false; confirm = i })
                        }
                    }
                }
            }
        }
        item { Muted("Tap a code to copy it. The clipboard is cleared after 45 seconds.", Modifier.padding(horizontal = 4.dp, vertical = 4.dp)) }
    }
    confirm?.let { i ->
        val a = accounts.getOrNull(i) ?: return@let
        AlertDialog(
            onDismissRequest = { confirm = null },
            title = { Text("Remove ${a.label}?") },
            text = { Text("Make sure you've turned off two-factor authentication on that site or have another way to sign in. Otherwise you could be locked out.") },
            confirmButton = { TextButton({ confirm = null; onRemove(i) }) { Text("Remove", color = LocalStatus.current.danger) } },
            dismissButton = { TextButton({ confirm = null }) { Text("Cancel") } },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AddAccountSheet(onDismiss: () -> Unit, onImage: () -> Unit, onPaste: () -> Unit, onKey: () -> Unit) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(Modifier.padding(bottom = 24.dp)) {
            Text("Add account", style = MaterialTheme.typography.titleLarge, modifier = Modifier.padding(horizontal = 24.dp, vertical = 8.dp))
            val colors = ListItemDefaults.colors(containerColor = androidx.compose.ui.graphics.Color.Transparent)
            ListItem({ Text("Choose a QR code image") }, Modifier.clickable { onDismiss(); onImage() },
                supportingContent = { Text("A screenshot or photo of the code") }, leadingContent = { Icon(Icons.Outlined.Image, null) }, colors = colors)
            ListItem({ Text("Paste from clipboard") }, Modifier.clickable { onDismiss(); onPaste() },
                supportingContent = { Text("A copied QR image or otpauth:// link") }, leadingContent = { Icon(Icons.Outlined.ContentPaste, null) }, colors = colors)
            ListItem({ Text("Enter setup key") }, Modifier.clickable { onDismiss(); onKey() },
                supportingContent = { Text("The text code shown under the QR") }, leadingContent = { Icon(Icons.Outlined.Keyboard, null) }, colors = colors)
        }
    }
}

/** Returns an error message to show, or null on success. */
@Composable
fun SetupKeyDialog(onDismiss: () -> Unit, onAdd: (issuer: String, name: String, key: String) -> String?) {
    var issuer by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    var key by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Enter setup key") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(issuer, { issuer = it }, label = { Text("Service (e.g. GitHub)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(name, { name = it }, label = { Text("Account (optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(
                    key, { key = it; error = null }, label = { Text("Setup key or otpauth:// link") }, singleLine = true, isError = error != null,
                    supportingText = error?.let { { Text(it) } }, textStyle = Mono, modifier = Modifier.fillMaxWidth(),
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters, autoCorrectEnabled = false),
                )
            }
        },
        confirmButton = {
            TextButton({
                error = when {
                    key.isBlank() -> "Enter the setup key"
                    issuer.isBlank() && !key.trim().startsWith("otpauth", true) -> "Enter the service name"
                    else -> onAdd(issuer, name, key)
                }
                if (error == null) onDismiss()
            }) { Text("Add") }
        },
        dismissButton = { TextButton(onDismiss) { Text("Cancel") } },
    )
}
