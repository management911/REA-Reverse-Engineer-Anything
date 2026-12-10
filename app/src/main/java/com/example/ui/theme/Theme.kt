package com.example.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val ReaDarkColorScheme = darkColorScheme(
    primary = EmeraldAccent,
    onPrimary = OnEmerald,
    primaryContainer = EmeraldContainer,
    onPrimaryContainer = EmeraldAccent,
    secondary = CyanSignal,
    onSecondary = Color(0xFF002438),
    secondaryContainer = CyanContainer,
    onSecondaryContainer = CyanSignal,
    tertiary = AmberWarn,
    onTertiary = Color(0xFF281800),
    tertiaryContainer = AmberContainer,
    onTertiaryContainer = AmberWarn,
    error = CoralDanger,
    onError = Color(0xFF2E0808),
    errorContainer = CoralContainer,
    onErrorContainer = CoralDanger,
    background = ObsidianBg,
    onBackground = SlateTextPrimary,
    surface = ObsidianSurface,
    onSurface = SlateTextPrimary,
    surfaceVariant = ObsidianSurfaceVariant,
    onSurfaceVariant = SlateTextSecondary,
    surfaceContainerLowest = ObsidianBg,
    surfaceContainerLow = ObsidianSurface,
    surfaceContainer = ObsidianSurfaceElevated,
    surfaceContainerHigh = ObsidianSurfaceVariant,
    outline = ObsidianOutline,
    outlineVariant = Color(0xFF1F3140)
)

private val ReaLightColorScheme = lightColorScheme(
    primary = LabLightPrimary,
    onPrimary = Color.White,
    primaryContainer = LabLightPrimaryContainer,
    onPrimaryContainer = Color(0xFF003826),
    secondary = LabLightSecondary,
    onSecondary = Color.White,
    secondaryContainer = LabLightSecondaryContainer,
    onSecondaryContainer = Color(0xFF002E4A),
    tertiary = Color(0xFFB45309),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFFEF3C7),
    onTertiaryContainer = Color(0xFF451A03),
    error = Color(0xFFDC2626),
    onError = Color.White,
    background = LabLightBg,
    onBackground = LabLightTextPrimary,
    surface = LabLightSurface,
    onSurface = LabLightTextPrimary,
    surfaceVariant = LabLightSurfaceVariant,
    onSurfaceVariant = LabLightTextSecondary,
    outline = LabLightOutline
)

@Composable
fun ReaInspectorTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) ReaDarkColorScheme else ReaLightColorScheme

    MaterialTheme(
        colorScheme = colorScheme,
        typography = AppTypography,
        content = content
    )
}
