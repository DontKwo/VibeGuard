package dev.dontkwo.vibeguard.ui

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

object MotionThemeTokens {
    val MinTouchTarget: Dp = 48.dp
    val BlurInactive: Dp = 3.dp
    val BlurActive: Dp = 0.dp
    val SpacingSmall: Dp = 8.dp
    val SpacingMedium: Dp = 16.dp
    val DarkBg = Color(0xFF090D16)
    val DarkSurface = Color(0xFF121A2B)
    val DarkText = Color(0xFFF1F5F9)
    val LightBg = Color(0xFFF5F7FB)
    val LightSurface = Color(0xFFFFFFFF)
    val LightText = Color(0xFF0F172A)
    val Accent = Color(0xFF1D4ED8)
    val Danger = Color(0xFFEF4444)
    val Warn = Color(0xFFF59E0B)
    val Scrim = Color(0xB8020617)
}

fun vibeGuardColorScheme(darkTheme: Boolean): ColorScheme {
    return if (darkTheme) {
        darkColorScheme(
            primary = MotionThemeTokens.Accent,
            background = MotionThemeTokens.DarkBg,
            surface = MotionThemeTokens.DarkSurface,
            onBackground = MotionThemeTokens.DarkText,
            onSurface = MotionThemeTokens.DarkText,
            error = MotionThemeTokens.Danger,
        )
    } else {
        lightColorScheme(
            primary = MotionThemeTokens.Accent,
            background = MotionThemeTokens.LightBg,
            surface = MotionThemeTokens.LightSurface,
            onBackground = MotionThemeTokens.LightText,
            onSurface = MotionThemeTokens.LightText,
            error = MotionThemeTokens.Danger,
        )
    }
}
