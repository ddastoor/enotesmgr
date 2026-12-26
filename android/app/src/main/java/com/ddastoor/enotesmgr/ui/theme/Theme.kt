package com.ddastoor.enotesmgr.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// Core brand palette matching eNotesMgr Material 3 Expressive design tokens.
val BrandIndigoLight = Color(0xFF4F46E5)
val BrandIndigoDark = Color(0xFFA5B4FC)
val BrandVioletLight = Color(0xFF7C3AED)
val BrandVioletDark = Color(0xFFC4B5FD)

val LavenderBackgroundLight = Color(0xFFF4F1FB)
val SurfaceWhiteLight = Color(0xFFFFFFFF)
val SurfaceVariantLight = Color(0xFFECE7F8)
val OnSurfaceLight = Color(0xFF1C1B1F)
val OnSurfaceMutedLight = Color(0xFF5F5B6B)
val OutlineLight = Color(0xFFD9D4E6)

val IndigoSlateBackgroundDark = Color(0xFF11101C)
val IndigoSlateSurfaceDark = Color(0xFF1B192B)
val IndigoSlateSurfaceVariantDark = Color(0xFF26233B)
val OnSurfaceDark = Color(0xFFECE8F3)
val OnSurfaceMutedDark = Color(0xFFA9A2BD)
val OutlineDark = Color(0xFF3A3450)

// Semantic accents (Sensitive Notes amber, user name teal, crisp error red).
val SensitiveAmberLight = Color(0xFFD97706)
val SensitiveAmberContainerLight = Color(0xFFFEF3C7)
val OnSensitiveAmberContainerLight = Color(0xFF78350F)

val SensitiveAmberDark = Color(0xFFF59E0B)
val SensitiveAmberContainerDark = Color(0xFF3D2A09)
val OnSensitiveAmberContainerDark = Color(0xFFFDE68A)

val ErrorRedLight = Color(0xFFDC2626)
val ErrorContainerLight = Color(0xFFFEE2E2)
val OnErrorContainerLight = Color(0xFF7F1D1D)

val ErrorRedDark = Color(0xFFF87171)
val ErrorContainerDark = Color(0xFF451212)
val OnErrorContainerDark = Color(0xFFFECACA)

val NameTealLight = Color(0xFF2F9E91)
val NameTealDark = Color(0xFF7FE3D4)
val HintBlueLight = Color(0xFF3B6FD1)
val HintBlueDark = Color(0xFF8DB4F6)
val SuccessGreenLight = Color(0xFF15803D)
val SuccessGreenDark = Color(0xFF4ADE80)

/**
 * Semantic accent colors extending Material 3 [ColorScheme] for Sensitive Notes,
 * user identity highlights, and vault hygiene indicators.
 */
@Immutable
data class ENotesExtendedColors(
    val sensitive: Color,
    val sensitiveContainer: Color,
    val onSensitiveContainer: Color,
    val nameAccent: Color,
    val hintAccent: Color,
    val success: Color,
    val secretMaskBackground: Color,
    val secretMaskBorder: Color,
)

val LightExtendedColors = ENotesExtendedColors(
    sensitive = SensitiveAmberLight,
    sensitiveContainer = SensitiveAmberContainerLight,
    onSensitiveContainer = OnSensitiveAmberContainerLight,
    nameAccent = NameTealLight,
    hintAccent = HintBlueLight,
    success = SuccessGreenLight,
    secretMaskBackground = Color(0xFFEDE9FE),
    secretMaskBorder = Color(0xFFB69DF0),
)

val DarkExtendedColors = ENotesExtendedColors(
    sensitive = SensitiveAmberDark,
    sensitiveContainer = SensitiveAmberContainerDark,
    onSensitiveContainer = OnSensitiveAmberContainerDark,
    nameAccent = NameTealDark,
    hintAccent = HintBlueDark,
    success = SuccessGreenDark,
    secretMaskBackground = Color(0xFF2E2646),
    secretMaskBorder = Color(0xFF7C5FD0),
)

val LocalENotesExtendedColors = staticCompositionLocalOf { LightExtendedColors }

/**
 * Maps `settings.json`'s `note_font_size` (`"Compact"`, `"Normal"`, `"Large"`)
 * to readable body, heading, and line-height typography dimensions.
 */
enum class NoteFontScale(
    val settingValue: String,
    val bodySp: TextUnit,
    val lineHeightSp: TextUnit,
    val heading1Sp: TextUnit,
    val heading2Sp: TextUnit,
    val heading3Sp: TextUnit,
) {
    COMPACT(
        settingValue = "Compact",
        bodySp = 14.sp,
        lineHeightSp = 21.sp,
        heading1Sp = 21.sp,
        heading2Sp = 18.sp,
        heading3Sp = 16.sp,
    ),
    NORMAL(
        settingValue = "Normal",
        bodySp = 16.sp,
        lineHeightSp = 25.sp,
        heading1Sp = 24.sp,
        heading2Sp = 20.sp,
        heading3Sp = 18.sp,
    ),
    LARGE(
        settingValue = "Large",
        bodySp = 19.sp,
        lineHeightSp = 30.sp,
        heading1Sp = 28.sp,
        heading2Sp = 24.sp,
        heading3Sp = 21.sp,
    ),
    ;

    fun headingSp(level: Int): TextUnit = when (level) {
        1 -> heading1Sp
        2 -> heading2Sp
        3 -> heading3Sp
        else -> bodySp
    }

    companion object {
        fun fromSetting(value: String?): NoteFontScale = when (value?.trim()?.lowercase()) {
            "compact" -> COMPACT
            "large" -> LARGE
            else -> NORMAL
        }
    }
}

private val LightColorScheme = lightColorScheme(
    primary = BrandIndigoLight,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE0E7FF),
    onPrimaryContainer = Color(0xFF1E1B4B),
    secondary = BrandVioletLight,
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFEDE9FE),
    onSecondaryContainer = Color(0xFF2E1065),
    tertiary = SensitiveAmberLight,
    onTertiary = Color.White,
    tertiaryContainer = SensitiveAmberContainerLight,
    onTertiaryContainer = OnSensitiveAmberContainerLight,
    background = LavenderBackgroundLight,
    onBackground = OnSurfaceLight,
    surface = SurfaceWhiteLight,
    onSurface = OnSurfaceLight,
    surfaceVariant = SurfaceVariantLight,
    onSurfaceVariant = OnSurfaceMutedLight,
    surfaceContainerLowest = SurfaceWhiteLight,
    surfaceContainerLow = Color(0xFFF8F6FD),
    surfaceContainer = LavenderBackgroundLight,
    surfaceContainerHigh = Color(0xFFECE7F8),
    surfaceContainerHighest = Color(0xFFE4DDF4),
    outline = OutlineLight,
    outlineVariant = Color(0xFFE8E3F2),
    error = ErrorRedLight,
    onError = Color.White,
    errorContainer = ErrorContainerLight,
    onErrorContainer = OnErrorContainerLight,
    inverseSurface = IndigoSlateSurfaceDark,
    inverseOnSurface = OnSurfaceDark,
    inversePrimary = BrandIndigoDark,
)

private val DarkColorScheme = darkColorScheme(
    primary = BrandIndigoDark,
    onPrimary = Color(0xFF1A1652),
    primaryContainer = Color(0xFF312E81),
    onPrimaryContainer = Color(0xFFE0E7FF),
    secondary = BrandVioletDark,
    onSecondary = Color(0xFF2E1065),
    secondaryContainer = Color(0xFF3B2475),
    onSecondaryContainer = Color(0xFFEDE9FE),
    tertiary = SensitiveAmberDark,
    onTertiary = Color(0xFF2E1B02),
    tertiaryContainer = SensitiveAmberContainerDark,
    onTertiaryContainer = OnSensitiveAmberContainerDark,
    background = IndigoSlateBackgroundDark,
    onBackground = OnSurfaceDark,
    surface = IndigoSlateSurfaceDark,
    onSurface = OnSurfaceDark,
    surfaceVariant = IndigoSlateSurfaceVariantDark,
    onSurfaceVariant = OnSurfaceMutedDark,
    surfaceContainerLowest = Color(0xFF0C0B14),
    surfaceContainerLow = IndigoSlateBackgroundDark,
    surfaceContainer = IndigoSlateSurfaceDark,
    surfaceContainerHigh = Color(0xFF221F35),
    surfaceContainerHighest = IndigoSlateSurfaceVariantDark,
    outline = OutlineDark,
    outlineVariant = Color(0xFF2D2842),
    error = ErrorRedDark,
    onError = Color(0xFF3B0909),
    errorContainer = ErrorContainerDark,
    onErrorContainer = OnErrorContainerDark,
    inverseSurface = Color(0xFFECE8F3),
    inverseOnSurface = OnSurfaceLight,
    inversePrimary = BrandIndigoLight,
)

private val ExpressiveShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(26.dp),
    extraLarge = RoundedCornerShape(32.dp),
)

private val ExpressiveTypography = Typography(
    headlineLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 30.sp,
        lineHeight = 36.sp,
        letterSpacing = (-0.5).sp,
    ),
    headlineMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Bold,
        fontSize = 24.sp,
        lineHeight = 30.sp,
        letterSpacing = (-0.25).sp,
    ),
    headlineSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 26.sp,
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 18.sp,
        lineHeight = 24.sp,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.sp,
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    bodyLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 16.sp,
        lineHeight = 24.sp,
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 16.sp,
    ),
    labelLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
    ),
    labelSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 14.sp,
    ),
)

@Composable
fun ENotesMgrTheme(
    darkTheme: Boolean = false,
    content: @Composable () -> Unit,
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme
    val extendedColors = if (darkTheme) DarkExtendedColors else LightExtendedColors

    CompositionLocalProvider(LocalENotesExtendedColors provides extendedColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = ExpressiveTypography,
            shapes = ExpressiveShapes,
            content = content,
        )
    }
}
