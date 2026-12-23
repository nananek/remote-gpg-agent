package work.chromoly.rga.desktop

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** PWA と同じ明るい配色。デスクトップでも端末設定で勝手に暗くしない。 */
object Pwa {
    val Bg = Color(0xFFF7F8F9)
    val Surface = Color(0xFFFFFFFF)
    val Text = Color(0xFF16181A)
    val Muted = Color(0xFF5B636B)
    val Line = Color(0xFFE3E6E8)
    val Accent = Color(0xFF2F6FEB)
    val Danger = Color(0xFFB3261E)
    val WarnLine = Color(0xFFB26A00)
    val WarnBg = Color(0xFFFFF8E8)
    val WarnText = Color(0xFF6B4100)
    val Ok = Color(0xFF1A7F37)
}

private val Colors = lightColorScheme(
    primary = Pwa.Accent,
    onPrimary = Color.White,
    background = Pwa.Bg,
    onBackground = Pwa.Text,
    surface = Pwa.Surface,
    onSurface = Pwa.Text,
    surfaceVariant = Pwa.Bg,
    onSurfaceVariant = Pwa.Muted,
    outline = Pwa.Line,
    error = Pwa.Danger,
)

private val Shapes = Shapes(
    extraSmall = RoundedCornerShape(10.dp),
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(12.dp),
    extraLarge = RoundedCornerShape(12.dp),
)

private val Font = Typography(
    headlineSmall = TextStyle(fontSize = 24.sp, lineHeight = 31.sp, fontWeight = FontWeight.SemiBold),
    titleLarge = TextStyle(fontSize = 19.sp, lineHeight = 26.sp, fontWeight = FontWeight.SemiBold),
    titleMedium = TextStyle(fontSize = 19.sp, lineHeight = 26.sp, fontWeight = FontWeight.SemiBold),
    bodyLarge = TextStyle(fontSize = 17.sp, lineHeight = 26.sp),
    bodyMedium = TextStyle(fontSize = 17.sp, lineHeight = 26.sp),
    bodySmall = TextStyle(fontSize = 15.sp, lineHeight = 23.sp),
    labelLarge = TextStyle(fontSize = 17.sp, lineHeight = 24.sp, fontWeight = FontWeight.Medium),
)

@Composable
fun RgaTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = Colors, shapes = Shapes, typography = Font, content = content)
}
