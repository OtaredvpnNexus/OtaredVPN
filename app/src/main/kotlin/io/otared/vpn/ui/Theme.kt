package io.otared.vpn.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import io.otared.vpn.R

/**
 * OTARED VPN Unified Design System (v2.1.0) — cohesive Material 3 color tokens
 * with high-contrast Light & Dark palettes, luxury-minimal graphite/champagne-gold
 * accents, and explicit semantic connection state roles.
 */
@Immutable
data class OtaredSemanticTokens(
    val background: Color,
    val surface: Color,
    val surfaceElevated: Color,
    val primary: Color,
    val secondary: Color,
    val accent: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val border: Color,
    val divider: Color,
    val inputBackground: Color,
    val inputBorder: Color,
    val buttonPrimary: Color,
    val buttonSecondary: Color,
    val selectedBackground: Color,
    val disabled: Color,
    val success: Color,
    val warning: Color,
    val error: Color,
    val connecting: Color,
    val connected: Color,
    val disconnected: Color,
)

object OtaredColors {
    // Light palette (clean alabaster + pure white cards + warm graphite & champagne gold)
    val Paper = Color(0xFFFFFFFF)
    val PaperDim = Color(0xFFF6F6F3)
    val Mist = Color(0xFFECECE7)
    val BorderLight = Color(0xFFE1E1DB)
    val Ink = Color(0xFF151513)
    val InkSoft = Color(0xFF53534E)
    val InkFaint = Color(0xFF888881)
    val Accent = Color(0xFF23221F)
    val AccentGold = Color(0xFFB59352)
    val Live = Color(0xFF1E8E5A)
    val WarningLight = Color(0xFFD97706)
    val Danger = Color(0xFFC94A42)

    // Dark palette (obsidian + charcoal elevated surfaces + luminous ink & champagne gold)
    val NightBg = Color(0xFF0E0F11)
    val NightSurface = Color(0xFF16181C)
    val NightSurfaceHi = Color(0xFF202329)
    val NightBorder = Color(0xFF2B2F37)
    val NightInk = Color(0xFFF0F0ED)
    val NightInkSoft = Color(0xFF9C9DA3)
    val NightInkFaint = Color(0xFF6B6E75)
    val NightAccentGold = Color(0xFFD4B578)
    val NightLive = Color(0xFF34D399)
    val WarningDark = Color(0xFFFBBF24)
    val DangerDark = Color(0xFFF87171)

    // legacy aliases kept for older screens
    val Teal get() = AccentGold
    val TealBright get() = AccentGold
    val Gold get() = AccentGold
    val GoldBright get() = AccentGold
    val Silver get() = InkSoft
    val SilverDim get() = InkFaint
    val Graphite get() = NightSurface
}

private val LightTokens = OtaredSemanticTokens(
    background = OtaredColors.PaperDim,
    surface = OtaredColors.Paper,
    surfaceElevated = OtaredColors.Mist,
    primary = OtaredColors.Accent,
    secondary = OtaredColors.AccentGold,
    accent = OtaredColors.AccentGold,
    textPrimary = OtaredColors.Ink,
    textSecondary = OtaredColors.InkSoft,
    border = OtaredColors.BorderLight,
    divider = OtaredColors.Mist,
    inputBackground = OtaredColors.PaperDim,
    inputBorder = OtaredColors.BorderLight,
    buttonPrimary = OtaredColors.Accent,
    buttonSecondary = OtaredColors.Mist,
    selectedBackground = OtaredColors.AccentGold.copy(alpha = 0.14f),
    disabled = OtaredColors.InkFaint,
    success = OtaredColors.Live,
    warning = OtaredColors.WarningLight,
    error = OtaredColors.Danger,
    connecting = OtaredColors.WarningLight,
    connected = OtaredColors.Live,
    disconnected = OtaredColors.InkSoft,
)

private val DarkTokens = OtaredSemanticTokens(
    background = OtaredColors.NightBg,
    surface = OtaredColors.NightSurface,
    surfaceElevated = OtaredColors.NightSurfaceHi,
    primary = OtaredColors.NightInk,
    secondary = OtaredColors.NightAccentGold,
    accent = OtaredColors.NightAccentGold,
    textPrimary = OtaredColors.NightInk,
    textSecondary = OtaredColors.NightInkSoft,
    border = OtaredColors.NightBorder,
    divider = OtaredColors.NightSurfaceHi,
    inputBackground = OtaredColors.NightSurfaceHi,
    inputBorder = OtaredColors.NightBorder,
    buttonPrimary = OtaredColors.NightInk,
    buttonSecondary = OtaredColors.NightSurfaceHi,
    selectedBackground = OtaredColors.NightAccentGold.copy(alpha = 0.16f),
    disabled = OtaredColors.NightInkFaint,
    success = OtaredColors.NightLive,
    warning = OtaredColors.WarningDark,
    error = OtaredColors.DangerDark,
    connecting = OtaredColors.WarningDark,
    connected = OtaredColors.NightLive,
    disconnected = OtaredColors.NightInkSoft,
)

val LocalOtaredTokens = staticCompositionLocalOf { LightTokens }

private val Vazirmatn = FontFamily(
    Font(R.font.vazirmatn_thin, FontWeight.Thin),
    Font(R.font.vazirmatn_extralight, FontWeight.ExtraLight),
    Font(R.font.vazirmatn_light, FontWeight.Light),
    Font(R.font.vazirmatn_regular, FontWeight.Normal),
    Font(R.font.vazirmatn_medium, FontWeight.Medium),
    Font(R.font.vazirmatn_semibold, FontWeight.SemiBold),
    Font(R.font.vazirmatn_bold, FontWeight.Bold),
)

object OtaredTypography {
    /** Brand wordmark: extremely thin, wide letter-spacing. */
    val wordmark = TextStyle(fontFamily = Vazirmatn, fontWeight = FontWeight.ExtraLight, fontSize = 21.sp, lineHeight = 30.sp)
    val wordmarkLarge = TextStyle(fontFamily = Vazirmatn, fontWeight = FontWeight.ExtraLight, fontSize = 34.sp, lineHeight = 42.sp)
    val display = TextStyle(fontFamily = Vazirmatn, fontWeight = FontWeight.Light, fontSize = 25.sp, lineHeight = 34.sp)
    val title = TextStyle(fontFamily = Vazirmatn, fontWeight = FontWeight.Medium, fontSize = 17.sp, lineHeight = 25.sp)
    val body = TextStyle(fontFamily = Vazirmatn, fontWeight = FontWeight.Normal, fontSize = 15.sp, lineHeight = 24.sp)
    val label = TextStyle(fontFamily = Vazirmatn, fontWeight = FontWeight.Medium, fontSize = 12.sp, lineHeight = 18.sp)
    val mono = TextStyle(fontFamily = Vazirmatn, fontWeight = FontWeight.Light, fontSize = 13.sp)
}

private val LightScheme = lightColorScheme(
    primary = OtaredColors.Accent,
    onPrimary = Color.White,
    secondary = OtaredColors.AccentGold,
    onSecondary = Color.White,
    background = OtaredColors.PaperDim,
    onBackground = OtaredColors.Ink,
    surface = OtaredColors.Paper,
    onSurface = OtaredColors.Ink,
    surfaceVariant = OtaredColors.Mist,
    onSurfaceVariant = OtaredColors.InkSoft,
    outlineVariant = OtaredColors.BorderLight,
    outline = OtaredColors.BorderLight,
    error = OtaredColors.Danger,
    onError = Color.White,
)

private val DarkScheme = darkColorScheme(
    primary = OtaredColors.NightInk,
    onPrimary = OtaredColors.NightBg,
    secondary = OtaredColors.NightAccentGold,
    onSecondary = OtaredColors.NightBg,
    background = OtaredColors.NightBg,
    onBackground = OtaredColors.NightInk,
    surface = OtaredColors.NightSurface,
    onSurface = OtaredColors.NightInk,
    surfaceVariant = OtaredColors.NightSurfaceHi,
    onSurfaceVariant = OtaredColors.NightInkSoft,
    outlineVariant = OtaredColors.NightBorder,
    outline = OtaredColors.NightBorder,
    error = OtaredColors.DangerDark,
    onError = OtaredColors.NightBg,
)

@Composable
fun OtaredTheme(
    themeSetting: String, // system | dark | light
    content: @Composable () -> Unit,
) {
    val dark = when (themeSetting) {
        "dark" -> true
        "light" -> false
        else -> isSystemInDarkTheme()
    }
    val tokens = if (dark) DarkTokens else LightTokens
    CompositionLocalProvider(LocalOtaredTokens provides tokens) {
        MaterialTheme(
            colorScheme = if (dark) DarkScheme else LightScheme,
            typography = androidx.compose.material3.Typography(
                displayLarge = OtaredTypography.display,
                displayMedium = OtaredTypography.display,
                headlineMedium = OtaredTypography.title,
                titleLarge = OtaredTypography.title,
                titleMedium = OtaredTypography.title,
                bodyLarge = OtaredTypography.body,
                bodyMedium = OtaredTypography.body,
                bodySmall = OtaredTypography.label,
                labelLarge = OtaredTypography.label,
                labelMedium = OtaredTypography.label,
                labelSmall = OtaredTypography.label,
            ),
            content = content,
        )
    }
}
