package dev.bloodstone.av.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.unit.dp
import dev.bloodstone.av.data.Prefs

@Composable
fun OverviewScreen(
    s: ScanUi,
    onScan: () -> Unit,
    onFullScan: () -> Unit,
    onSchedule: (Boolean) -> Unit,
    onInterval: (Int) -> Unit,
    onReview: () -> Unit,
    onChooseFolder: () -> Unit,
    now: Long = System.currentTimeMillis(),
) {
    val status = LocalStatus.current
    Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(20.dp)) {
        Panel {
            val last = s.last
            val attention = (last?.threats ?: 0) + (last?.toReview ?: 0)
            val (title, color) = when {
                last == null -> "No scan yet" to MaterialTheme.colorScheme.onSurfaceVariant
                (last.threats) > 0 -> "${plural(attention, "item needs", "items need")} your attention" to status.danger
                attention > 0 -> "${plural(attention, "item")} to review" to status.warn
                else -> "Nothing needs your attention" to status.good
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Dot(color)
                Text(title, style = MaterialTheme.typography.titleLarge, modifier = Modifier.padding(start = 10.dp))
            }
            Spacer(Modifier.height(6.dp))
            if (last == null) Muted("Run a scan to check your installed apps" + if (s.folders.isNotEmpty()) " and ${folderList(s.folders)}." else ".")
            else {
                val what = buildList {
                    add(plural(last.appsChecked, "app"))
                    if (last.filesChecked > 0 || s.folders.isNotEmpty() || last.full) add(plural(last.filesChecked, "file"))
                }.joinToString(" and ")
                val kind = when { last.full -> "Full scan"; last.scheduled -> "Scheduled scan"; else -> "Last scan" }
                Muted("$kind ${ago(last.time, now)} · $what checked")
                if (last.quarantined > 0) Muted("${plural(last.quarantined, "file")} moved to quarantine")
            }
            Spacer(Modifier.height(16.dp))
            if (s.running) {
                LinearProgressIndicator(Modifier.fillMaxWidth())
                Spacer(Modifier.height(8.dp))
                Muted(s.progress ?: "Scanning")
            } else Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onScan) { Text("Scan now") }
                OutlinedButton(onFullScan) { Text("Full scan") }
                if (attention > 0) TextButton(onReview) { Text("Review") }
            }
            if (!s.running) {
                Spacer(Modifier.height(6.dp))
                Muted("Full scan checks every file in your phone's storage and SD card. It can take a while.")
            }
        }

        Section("Scheduled scan") {
            SwitchRow(
                "Scan automatically",
                if (s.scheduleEnabled) "Scans now, then every ${intervalLabel(s.intervalMinutes)}" else "Off",
                s.scheduleEnabled, onSchedule,
            )
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = MaterialTheme.colorScheme.outlineVariant)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Interval", Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                var open by remember { mutableStateOf(false) }
                Box {
                    TextButton({ open = true }) { Text(intervalLabel(s.intervalMinutes)) }
                    DropdownMenu(open, { open = false }) {
                        Prefs.INTERVALS.forEach { (m, label) ->
                            DropdownMenuItem({ Text(label) }, { open = false; onInterval(m) })
                        }
                    }
                }
            }
            Muted("Android may delay background scans to save battery. You'll get a notification only if something is found.")
        }

        Section("What's checked") {
            Text("Installed apps", style = MaterialTheme.typography.bodyLarge)
            Muted("Permissions that are often abused, sideloading, and known-bad packages")
            HorizontalDivider(Modifier.padding(vertical = 12.dp), color = MaterialTheme.colorScheme.outlineVariant)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Files", style = MaterialTheme.typography.bodyLarge)
                    Muted(if (s.folders.isEmpty()) "No folders chosen. A full scan checks all of them." else "In ${folderList(s.folders)} and ${if (s.folders.size == 1) "its" else "their"} subfolders")
                }
                TextButton(onChooseFolder) { Text("Add folder") }
            }
        }
    }
}

/** "Download", "Download and DCIM", "Download, DCIM and 2 more". */
internal fun folderList(names: List<String>): String = when (names.size) {
    0 -> ""
    1 -> names[0]
    2 -> "${names[0]} and ${names[1]}"
    3 -> "${names[0]}, ${names[1]} and ${names[2]}"
    else -> "${names[0]}, ${names[1]} and ${names.size - 2} more"
}
