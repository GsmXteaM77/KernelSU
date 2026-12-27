package me.weishu.kernelsu.ui.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.core.view.WindowInsetsControllerCompat
import com.materialkolor.dynamiccolor.ColorSpec
import me.weishu.kernelsu.ui.webui.MonetColorsProvider
import top.yukonga.miuix.kmp.theme.ColorSchemeMode
import top.yukonga.miuix.kmp.theme.Colors
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.ThemeColorSpec
import top.yukonga.miuix.kmp.theme.ThemeController
import top.yukonga.miuix.kmp.theme.TextStyles
import top.yukonga.miuix.kmp.theme.ThemePaletteStyle
import top.yukonga.miuix.kmp.theme.defaultTextStyles

@Composable
fun MiuixKernelSUTheme(
    appSettings: AppSettings,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val systemDarkTheme = isSystemInDarkTheme()
    val darkTheme = appSettings.colorMode.isDark || (appSettings.colorMode.isSystem && systemDarkTheme)
    val controller = rememberMiuixThemeController(appSettings, darkTheme)
    val themeEngine = LocalThemeEngine.current
    val themeFontFamily = rememberThemeFontFamily(themeEngine)
    val textStyles = remember(themeFontFamily) { miuixTextStylesWithFont(themeFontFamily) }

    MiuixTheme(
        controller = controller,
        textStyles = textStyles,
        content = {
            LaunchedEffect(darkTheme) {
                val window = (context as? Activity)?.window ?: return@LaunchedEffect
                WindowInsetsControllerCompat(window, window.decorView).apply {
                    isAppearanceLightStatusBars = !darkTheme
                    isAppearanceLightNavigationBars = !darkTheme
                }
            }
            val colors = MiuixTheme.colorScheme
            val pureBlack = appSettings.miuixPureBlack && appSettings.colorMode.isMonet && darkTheme
            val themedColors = (if (pureBlack) colors.withPureBlackBackground() else colors)
                .withThemeSurfaceOpacity(themeEngine.surfaceOpacity, themeEngine.wallpaperVersion > 0)
            MiuixTheme(colors = themedColors, textStyles = textStyles) {
                MonetColorsProvider.UpdateCss()
                content()
            }
        }
    )
}

@Composable
internal fun rememberMiuixThemeController(appSettings: AppSettings, darkTheme: Boolean): ThemeController {
    val context = LocalContext.current
    val seed = when {
        appSettings.keyColor != 0 -> Color(appSettings.keyColor)
        appSettings.colorMode.isMonet ->
            (if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)).primary
        else -> null
    }
    return remember(appSettings, darkTheme, seed) {
        ThemeController(
            colorSchemeMode = when (appSettings.colorMode) {
                ColorMode.SYSTEM -> ColorSchemeMode.System
                ColorMode.LIGHT -> ColorSchemeMode.Light
                ColorMode.DARK -> ColorSchemeMode.Dark
                ColorMode.MONET_SYSTEM -> ColorSchemeMode.MonetSystem
                ColorMode.MONET_LIGHT -> ColorSchemeMode.MonetLight
                ColorMode.MONET_DARK, ColorMode.DARK_AMOLED -> ColorSchemeMode.MonetDark
            },
            keyColor = seed,
            isDark = darkTheme,
            paletteStyle = ThemePaletteStyle.valueOf(appSettings.paletteStyle.name),
            colorSpec = if (appSettings.colorSpec.effectiveFor(appSettings.paletteStyle) == ColorSpec.SpecVersion.SPEC_2025) {
                ThemeColorSpec.Spec2025
            } else {
                ThemeColorSpec.Spec2021
            },
        )
    }
}

internal fun Colors.withPureBlackBackground(): Colors = copy(background = Color.Black, surface = Color.Black)

internal fun Colors.withThemeSurfaceOpacity(opacity: Float, hasWallpaper: Boolean): Colors {
    if (!hasWallpaper) return this
    val alpha = opacity.coerceIn(0.35f, 1f)
    fun Color.semi(): Color = copy(alpha = alpha)
    return copy(
        background = background.copy(alpha = 0f),
        surface = surface.semi(),
        surfaceVariant = surfaceVariant.semi(),
        surfaceContainer = surfaceContainer.semi(),
        surfaceContainerHigh = surfaceContainerHigh.semi(),
        surfaceContainerHighest = surfaceContainerHighest.semi(),
        secondaryContainer = secondaryContainer.semi(),
        secondaryContainerVariant = secondaryContainerVariant.semi(),
        tertiaryContainer = tertiaryContainer.semi(),
        tertiaryContainerVariant = tertiaryContainerVariant.semi(),
    )
}

internal fun miuixTextStylesWithFont(fontFamily: FontFamily?): TextStyles {
    if (fontFamily == null) return defaultTextStyles()
    val style = TextStyle(fontFamily = fontFamily)
    return defaultTextStyles(
        main = style.copy(fontSize = defaultTextStyles().main.fontSize),
        paragraph = style.copy(
            fontSize = defaultTextStyles().paragraph.fontSize,
            lineHeight = defaultTextStyles().paragraph.lineHeight,
        ),
        body1 = style.copy(fontSize = defaultTextStyles().body1.fontSize),
        body2 = style.copy(fontSize = defaultTextStyles().body2.fontSize),
        button = style.copy(fontSize = defaultTextStyles().button.fontSize),
        footnote1 = style.copy(fontSize = defaultTextStyles().footnote1.fontSize),
        footnote2 = style.copy(fontSize = defaultTextStyles().footnote2.fontSize),
        headline1 = style.copy(fontSize = defaultTextStyles().headline1.fontSize),
        headline2 = style.copy(fontSize = defaultTextStyles().headline2.fontSize),
        subtitle = style.copy(
            fontSize = defaultTextStyles().subtitle.fontSize,
            fontWeight = defaultTextStyles().subtitle.fontWeight,
        ),
        title1 = style.copy(fontSize = defaultTextStyles().title1.fontSize),
        title2 = style.copy(fontSize = defaultTextStyles().title2.fontSize),
        title3 = style.copy(fontSize = defaultTextStyles().title3.fontSize),
        title4 = style.copy(fontSize = defaultTextStyles().title4.fontSize),
    )
}
