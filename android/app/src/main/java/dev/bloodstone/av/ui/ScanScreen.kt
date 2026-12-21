package dev.bloodstone.av.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.bloodstone.av.data.AppItem
import dev.bloodstone.av.data.FileItem
import dev.bloodstone.av.data.QItem

@Composable
fun ScanScreen(
    s: ScanUi,
    onUninstall: (AppItem) -> Unit,
    onAppDetails: (AppItem) -> Unit,
    onQuarantine: (FileItem) -> Unit,
    onRestore: (QItem) -> Unit,
    onDelete: (QItem) -> Unit,
    onChooseFolder: () -> Unit,
    onRemoveFolder: (Int) -> Unit,
    onAutoQuarantine: (Boolean) -> Unit,
    now: Long = System.currentTimeMillis(),
) {
    var confirmDelete by remember { mutableStateOf<QItem?>(null) }
    val last = s.last
    LazyColumn(Modifier.fillMaxWidth(), contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { Header("Results") }
        if (last == null) item { Panel { Muted("No scan yet. Start one from Overview.") } }
        else if (last.apps.isEmpty() && last.openFiles.isEmpty()) item {
            Panel {
                Text("Nothing found", style = MaterialTheme.typography.titleMedium)
                Muted("${ago(last.time, now).replaceFirstChar { it.uppercase() }} · ${plural(last.appsChecked, "app")} and ${plural(last.filesChecked, "file")} checked")
            }
        }
        if (last != null) {
            items(last.apps, key = { "a:" + it.packageName }) { app ->
                Panel {
                    FindingHeader(app.label, app.packageName, app.level)
                    Reasons(app.reasons)
                    Spacer(Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button({ onUninstall(app) }) { Text("Uninstall") }
                        OutlinedButton({ onAppDetails(app) }) { Text("App info") }
                    }
                }
            }
            items(last.openFiles, key = { "f:" + it.uri }) { f ->
                Panel {
                    FindingHeader(f.name, f.threat, f.level)
                    Reasons(f.reasons)
                    Spacer(Modifier.height(12.dp))
                    Button({ onQuarantine(f) }) { Text("Move to quarantine") }
                }
            }
        }

        item { Spacer(Modifier.height(8.dp)); Header("Quarantine") }
        if (s.quarantine.isEmpty()) item { Panel { Muted("Quarantine is empty. Files moved here are encoded so they can't be opened or run, and can be restored to their folder.") } }
        items(s.quarantine, key = { "q:" + it.id }) { q ->
            Panel {
                Text(q.name, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Muted("${q.threat} · ${ago(q.time, now)}")
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton({ onRestore(q) }) { Text("Restore") }
                    TextButton({ confirmDelete = q }) { Text("Delete", color = LocalStatus.current.danger) }
                }
            }
        }

        item { Spacer(Modifier.height(8.dp)); Header("Options") }
        item {
            Panel {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Folders to scan", style = MaterialTheme.typography.bodyLarge)
                        if (s.folders.isEmpty()) Muted("None. Scan now checks installed apps only; Full scan checks all storage.")
                    }
                    TextButton(onChooseFolder) { Text("Add folder") }
                }
                s.folders.forEachIndexed { i, name ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(name, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        TextButton({ onRemoveFolder(i) }) { Text("Remove") }
                    }
                }
                HorizontalDivider(Modifier.padding(vertical = 12.dp), color = MaterialTheme.colorScheme.outlineVariant)
                Text("Full scan access", style = MaterialTheme.typography.bodyLarge)
                Muted(if (s.storageAccess) "Allowed. Full scan reads every file in shared storage to check it; nothing leaves your phone."
                      else "Not allowed yet. You'll be asked the first time you start a full scan.")
                HorizontalDivider(Modifier.padding(vertical = 12.dp), color = MaterialTheme.colorScheme.outlineVariant)
                SwitchRow("Quarantine threats automatically", "Files rated as threats are moved to quarantine during a scan. Apps are never removed without you.", s.autoQuarantine, onAutoQuarantine)
            }
        }
    }

    confirmDelete?.let { q ->
        AlertDialog(
            onDismissRequest = { confirmDelete = null },
            title = { Text("Delete ${q.name}?") },
            text = { Text("It will be removed permanently and can't be restored.") },
            confirmButton = { TextButton({ confirmDelete = null; onDelete(q) }) { Text("Delete", color = LocalStatus.current.danger) } },
            dismissButton = { TextButton({ confirmDelete = null }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun Header(t: String) = Text(t, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.padding(start = 4.dp))

@Composable
private fun FindingHeader(title: String, subtitle: String, level: dev.bloodstone.av.data.Level) {
    Row(verticalAlignment = Alignment.Top) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
            Muted(subtitle)
        }
        Spacer(Modifier.padding(4.dp))
        LevelPill(level)
    }
}

@Composable
private fun Reasons(reasons: List<String>) {
    if (reasons.isEmpty()) return
    Spacer(Modifier.height(8.dp))
    reasons.take(6).forEach { Text("· $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
    if (reasons.size > 6) Muted("and ${reasons.size - 6} more")
}
