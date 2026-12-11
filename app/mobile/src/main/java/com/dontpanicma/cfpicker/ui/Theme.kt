package com.dontpanicma.cfpicker.ui

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val LightColors = lightColorScheme(
    primary = Color(0xFF1F6FEB),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFD6E4FF),
    onPrimaryContainer = Color(0xFF06224A),
    secondary = Color(0xFF3C4A5C),
    secondaryContainer = Color(0xFFE2E9F3),
    onSecondaryContainer = Color(0xFF17212C),
    tertiary = Color(0xFF1C6B4A),
    tertiaryContainer = Color(0xFFCCF0DD),
    onTertiaryContainer = Color(0xFF04271A),
    background = Color(0xFFF8F9FC),
    surface = Color(0xFFF8F9FC),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFFFFFF),
    surfaceContainer = Color(0xFFF1F3F8),
    surfaceContainerHigh = Color(0xFFE9EDF4),
    surfaceVariant = Color(0xFFEDF0F4),
    onSurfaceVariant = Color(0xFF4A5361),
    outline = Color(0xFFC7CED8),
    outlineVariant = Color(0xFFDDE3EB),
    error = Color(0xFFB3261E),
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF6EA8FF),
    onPrimary = Color(0xFF06121F),
    primaryContainer = Color(0xFF13315C),
    onPrimaryContainer = Color(0xFFD6E4FF),
    secondary = Color(0xFFAFBED1),
    secondaryContainer = Color(0xFF27313D),
    onSecondaryContainer = Color(0xFFD6E0EE),
    tertiary = Color(0xFF7ED8AC),
    tertiaryContainer = Color(0xFF0E3A28),
    onTertiaryContainer = Color(0xFFCCF0DD),
    background = Color(0xFF0D1117),
    surface = Color(0xFF0D1117),
    surfaceContainerLowest = Color(0xFF080B0F),
    surfaceContainerLow = Color(0xFF141A21),
    surfaceContainer = Color(0xFF181F28),
    surfaceContainerHigh = Color(0xFF1F2731),
    surfaceVariant = Color(0xFF1E2630),
    onSurfaceVariant = Color(0xFFB6C0CE),
    outline = Color(0xFF3A4553),
    outlineVariant = Color(0xFF2A3340),
    error = Color(0xFFFFB4AB),
    errorContainer = Color(0xFF5C1512),
    onErrorContainer = Color(0xFFFFDAD6),
)

private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(10.dp),
    small = RoundedCornerShape(14.dp),
    medium = RoundedCornerShape(20.dp),
    large = RoundedCornerShape(26.dp),
    extraLarge = RoundedCornerShape(32.dp),
)

private val baseTypography = Typography()

private val AppTypography = Typography(
    displaySmall = baseTypography.displaySmall.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp),
    headlineMedium = baseTypography.headlineMedium.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.25).sp),
    headlineSmall = baseTypography.headlineSmall.copy(fontWeight = FontWeight.SemiBold),
    titleLarge = baseTypography.titleLarge.copy(fontWeight = FontWeight.SemiBold),
    titleMedium = baseTypography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
    titleSmall = baseTypography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
    labelLarge = baseTypography.labelLarge.copy(fontWeight = FontWeight.SemiBold),
)

/**
 * Material 3 with the Pixel flavour: on Android 12+ the palette comes from the
 * wallpaper (Material You), otherwise a neutral blue scheme is used. Shapes are
 * the expressive rounded ones, so cards and buttons read like the system UI.
 */
@Composable
fun CfPickerTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    dynamicColor: Boolean = true,
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)

        darkTheme -> DarkColors
        else -> LightColors
    }

    MaterialTheme(
        colorScheme = colorScheme,
        shapes = AppShapes,
        typography = AppTypography,
        content = content,
    )
}
