package dev.bloodstone.av.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import dev.bloodstone.av.core.PasswordTools

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ToolsScreen(
    checksum: ChecksumUi,
    onCopy: (label: String, text: String, sensitive: Boolean) -> Unit,
    onChooseFile: () -> Unit,
    initialPassword: String? = null,
) {
    Column(Modifier.verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(20.dp)) {
        // Password generator
        var opts by remember { mutableStateOf(PasswordTools.Options()) }
        var pw by rememberSaveable { mutableStateOf(initialPassword ?: PasswordTools.generate(PasswordTools.Options())) }
        fun regen(o: PasswordTools.Options) { opts = o; pw = PasswordTools.generate(o) }
        Section("Password generator") {
            SelectionContainer { Text(pw, style = Mono.copy(fontSize = MaterialTheme.typography.titleMedium.fontSize)) }
            Spacer(Modifier.height(4.dp))
            StrengthMeter(pw)
            Spacer(Modifier.height(12.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Length", Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                Text("${opts.length}", style = MaterialTheme.typography.bodyLarge)
            }
            Slider(opts.length.toFloat(), { regen(opts.copy(length = it.toInt())) }, valueRange = 8f..64f)
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                val sets = listOf<Triple<String, Boolean, (Boolean) -> PasswordTools.Options>>(
                    Triple("a–z", opts.lower) { opts.copy(lower = it) },
                    Triple("A–Z", opts.upper) { opts.copy(upper = it) },
                    Triple("0–9", opts.digits) { opts.copy(digits = it) },
                    Triple("Symbols", opts.symbols) { opts.copy(symbols = it) },
                )
                sets.forEach { (label, on, f) ->
                    // Keep at least one character set selected.
                    FilterChip(on, { val n = f(!on); if (n.lower || n.upper || n.digits || n.symbols) regen(n) }, { Text(label) })
                }
                FilterChip(opts.avoidAmbiguous, { regen(opts.copy(avoidAmbiguous = !opts.avoidAmbiguous)) }, { Text("No look-alikes") })
            }
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button({ onCopy("Password", pw, true) }) { Text("Copy") }
                OutlinedButton({ regen(opts) }) { Text("New password") }
            }
        }

        // Strength checker
        Section("Check a password") {
            var text by rememberSaveable { mutableStateOf("") }
            var show by remember { mutableStateOf(false) }
            OutlinedTextField(
                text, { text = it }, Modifier.fillMaxWidth(), label = { Text("Password") }, singleLine = true,
                visualTransformation = if (show) VisualTransformation.None else PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
                trailingIcon = { TextButton({ show = !show }) { Text(if (show) "Hide" else "Show") } },
            )
            Spacer(Modifier.height(8.dp))
            if (text.isEmpty()) Muted("Checked on this device only. Nothing is sent anywhere.") else StrengthMeter(text)
        }

        // Checksums
        Section("File checksum") {
            var expected by rememberSaveable { mutableStateOf("") }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(checksum.fileName ?: "No file chosen", style = MaterialTheme.typography.bodyLarge)
                    checksum.result?.let { Muted(sizeLabel(it.size)) }
                }
                OutlinedButton(onChooseFile, enabled = !checksum.busy) { Text("Choose file") }
            }
            if (checksum.busy) { Spacer(Modifier.height(12.dp)); LinearProgressIndicator(Modifier.fillMaxWidth()) }
            checksum.error?.let { Spacer(Modifier.height(8.dp)); Text(it, color = LocalStatus.current.danger) }
            checksum.result?.let { r ->
                Spacer(Modifier.height(12.dp))
                listOf("SHA-256" to r.sha256, "SHA-1" to r.sha1, "MD5" to r.md5, "SHA-512" to r.sha512).forEach { (k, v) ->
                    Row(verticalAlignment = Alignment.Top) {
                        Column(Modifier.weight(1f).padding(vertical = 4.dp)) {
                            Text(k, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            SelectionContainer { Text(v, style = Mono.copy(fontSize = MaterialTheme.typography.bodySmall.fontSize)) }
                        }
                        TextButton({ onCopy(k, v, false) }) { Text("Copy") }
                    }
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(expected, { expected = it.trim() }, Modifier.fillMaxWidth(), label = { Text("Expected checksum (optional)") }, singleLine = true, textStyle = Mono)
                if (expected.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    val m = r.matches(expected)
                    val s = LocalStatus.current
                    Text(if (m != null) "Matches the $m checksum" else "Doesn't match any checksum of this file", color = if (m != null) s.good else s.danger)
                }
            }
        }
    }
}

@Composable
private fun StrengthMeter(pw: String) {
    val (bits, strength) = PasswordTools.strength(pw)
    val s = LocalStatus.current
    val c = when (strength) {
        PasswordTools.Strength.VERY_WEAK, PasswordTools.Strength.WEAK -> s.danger
        PasswordTools.Strength.FAIR -> s.warn
        else -> s.good
    }
    LinearProgressIndicator(
        progress = { (strength.ordinal + 1) / 5f }, modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
        color = c, trackColor = MaterialTheme.colorScheme.outlineVariant, drawStopIndicator = {},
    )
    Muted("${strength.label} · about ${bits.toInt()} bits")
}

private fun sizeLabel(b: Long): String = when {
    b < 1024 -> "$b bytes"
    b < 1024 * 1024 -> "%.1f KB".format(b / 1024.0)
    b < 1024L * 1024 * 1024 -> "%.1f MB".format(b / 1048576.0)
    else -> "%.2f GB".format(b / 1073741824.0)
}
