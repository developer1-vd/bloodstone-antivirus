package dev.bloodstone.av.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/** Status colours beyond Material's roles. Red is reserved for real threats. */
@Immutable
data class StatusColors(val good: Color, val warn: Color, val danger: Color, val muted: Color)

val LocalStatus = staticCompositionLocalOf { StatusColors(Color.Green, Color.Yellow, Color.Red, Color.Gray) }

private val Light: ColorScheme = lightColorScheme(
    primary = Color(158, 43, 58),
    onPrimary = Color.White,
    primaryContainer = Color(248, 228, 230),
    onPrimaryContainer = Color(70, 14, 22),
    secondary = Color(92, 92, 102),
    secondaryContainer = Color(234, 234, 238),
    onSecondaryContainer = Color(28, 28, 32),
    background = Color(250, 250, 251),
    onBackground = Color(28, 28, 32),
    surface = Color(250, 250, 251),
    onSurface = Color(28, 28, 32),
    surfaceVariant = Color(238, 238, 241),
    onSurfaceVariant = Color(92, 92, 102),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(255, 255, 255),
    surfaceContainer = Color(244, 244, 246),
    surfaceContainerHigh = Color(238, 238, 241),
    surfaceContainerHighest = Color(232, 232, 236),
    outline = Color(196, 196, 204),
    outlineVariant = Color(224, 224, 229),
    error = Color(186, 38, 38),
)

private val Dark: ColorScheme = darkColorScheme(
    primary = Color(194, 65, 79),
    onPrimary = Color.White,
    primaryContainer = Color(74, 28, 34),
    onPrimaryContainer = Color(250, 218, 222),
    secondary = Color(170, 170, 180),
    secondaryContainer = Color(44, 44, 50),
    onSecondaryContainer = Color(226, 226, 232),
    background = Color(20, 20, 23),
    onBackground = Color(228, 228, 233),
    surface = Color(20, 20, 23),
    onSurface = Color(228, 228, 233),
    surfaceVariant = Color(38, 38, 43),
    onSurfaceVariant = Color(160, 160, 170),
    surfaceContainerLowest = Color(16, 16, 19),
    surfaceContainerLow = Color(27, 27, 31),
    surfaceContainer = Color(30, 30, 34),
    surfaceContainerHigh = Color(36, 36, 41),
    surfaceContainerHighest = Color(44, 44, 50),
    outline = Color(74, 74, 82),
    outlineVariant = Color(50, 50, 57),
    error = Color(232, 92, 92),
)

private val base = Typography()
private val Type = base.copy(
    headlineSmall = base.headlineSmall.copy(fontWeight = FontWeight.SemiBold, fontSize = 22.sp),
    titleLarge = base.titleLarge.copy(fontWeight = FontWeight.SemiBold, fontSize = 20.sp),
    titleMedium = base.titleMedium.copy(fontWeight = FontWeight.Medium),
)

val Mono = TextStyle(fontFamily = FontFamily.Monospace)

@Composable
fun BloodStoneTheme(dark: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    val status = if (dark) StatusColors(Color(88, 190, 128), Color(222, 170, 70), Color(232, 92, 92), Color(150, 150, 160))
    else StatusColors(Color(32, 128, 72), Color(168, 108, 0), Color(186, 38, 38), Color(110, 110, 120))
    androidx.compose.runtime.CompositionLocalProvider(LocalStatus provides status) {
        MaterialTheme(colorScheme = if (dark) Dark else Light, typography = Type, content = content)
    }
}
