package work.chromoly.rga.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val Scheme = darkColorScheme(
    primary = Color(0xFF4C8DFF),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF1B2A44),
    onPrimaryContainer = Color(0xFFD6E3FF),
    background = Color(0xFF0F1115),
    onBackground = Color(0xFFE8EAED),
    surface = Color(0xFF151922),
    onSurface = Color(0xFFE8EAED),
    surfaceVariant = Color(0xFF1A1D24),
    onSurfaceVariant = Color(0xFFA5ABB6),
    outline = Color(0xFF3A3F4A),
    error = Color(0xFFFF6B6B),
)

@Composable
fun RgaTheme(content: @Composable () -> Unit) {
    @Suppress("UNUSED_EXPRESSION")
    isSystemInDarkTheme()
    MaterialTheme(colorScheme = Scheme, content = content)
}
