package me.weishu.kernelsu.ui.screen.themeengine

import android.net.Uri
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import me.weishu.kernelsu.R
import me.weishu.kernelsu.data.model.Module
import me.weishu.kernelsu.data.repository.SettingsRepositoryImpl
import me.weishu.kernelsu.ui.LocalUiMode
import me.weishu.kernelsu.ui.UiMode
import me.weishu.kernelsu.ui.navigation3.LocalNavigator
import me.weishu.kernelsu.ui.screen.module.ModuleBanner
import me.weishu.kernelsu.ui.screen.module.ModuleBannerMode
import me.weishu.kernelsu.ui.screen.module.ModuleBannerStyle
import me.weishu.kernelsu.ui.theme.LocalThemeEngine
import me.weishu.kernelsu.ui.theme.ThemeEngineAccentColors
import me.weishu.kernelsu.ui.theme.ThemeEnginePresets
import me.weishu.kernelsu.ui.theme.ThemeEngineSettings
import me.weishu.kernelsu.ui.theme.ThemeEngineStorage
import me.weishu.kernelsu.ui.theme.rememberThemeFontFamily
import me.weishu.kernelsu.ui.theme.themeEnginePreset
import me.weishu.kernelsu.ui.theme.typographyWithThemeFont
import kotlin.math.roundToInt

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ThemeEngineScreen() {
    val repo = remember { SettingsRepositoryImpl() }
    val context = LocalContext.current
    val navigator = LocalNavigator.current
    val scope = rememberCoroutineScope()
    val initial = LocalThemeEngine.current
    var settings by remember { mutableStateOf(initial.sanitized()) }
    var keyColor by remember { mutableIntStateOf(repo.keyColor) }
    var bannerStyle by remember { mutableIntStateOf(repo.moduleBannerStyle) }
    var previewSwitch by remember { mutableStateOf(true) }
    val fontFamily = rememberThemeFontFamily(settings)
    val dark = isSystemInDarkTheme()
    val accent = if (keyColor != 0) Color(keyColor) else MaterialTheme.colorScheme.primary

    fun save(next: ThemeEngineSettings) {
        val safe = next.sanitized()
        settings = safe
        repo.themeEnginePreset = safe.preset
        repo.themeWallpaperDim = safe.wallpaperDim
        repo.themeWallpaperBlur = safe.wallpaperBlur
        repo.themeSurfaceOpacity = safe.surfaceOpacity
        repo.themeWallpaperVersion = safe.wallpaperVersion
        repo.themeFontVersion = safe.fontVersion
        repo.themeFontName = safe.fontName
    }

    fun applyPreset(id: Int) {
        val preset = themeEnginePreset(id)
        repo.keyColor = preset.keyColor
        repo.moduleBannerStyle = preset.bannerStyle
        keyColor = preset.keyColor
        bannerStyle = preset.bannerStyle
        if (preset.amoled) {
            repo.themeMode = 6
            repo.miuixMonet = true
            repo.miuixPureBlack = true
        }
        save(
            settings.copy(
                preset = preset.id,
                wallpaperDim = preset.wallpaperDim,
                wallpaperBlur = preset.wallpaperBlur,
                surfaceOpacity = preset.surfaceOpacity,
            )
        )
    }

    fun resetTheme() {
        ThemeEngineStorage.deleteWallpaper(context)
        ThemeEngineStorage.deleteFont(context)
        repo.keyColor = 0
        repo.moduleBannerStyle = 0
        keyColor = 0
        bannerStyle = 0
        save(ThemeEngineSettings())
    }

    val wallpaperLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = ThemeEngineStorage.importWallpaper(context, uri)
            if (ok) {
                save(settings.copy(wallpaperVersion = settings.wallpaperVersion + 1))
            }
            Toast.makeText(
                context,
                if (ok) R.string.theme_engine_wallpaper_applied else R.string.theme_engine_import_failed,
                Toast.LENGTH_SHORT,
            ).show()
        }
    }

    val fontLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = ThemeEngineStorage.importFont(context, uri)
            if (ok) {
                save(
                    settings.copy(
                        fontVersion = settings.fontVersion + 1,
                        fontName = displayName(context, uri),
                    )
                )
            }
            Toast.makeText(
                context,
                if (ok) R.string.theme_engine_font_applied else R.string.theme_engine_import_failed,
                Toast.LENGTH_SHORT,
            ).show()
        }
    }

    val content: @Composable () -> Unit = {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = { navigator.pop() }) {
                    Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = null)
                }
                Column {
                    Text(
                        text = stringResource(R.string.theme_engine_title),
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = stringResource(R.string.theme_engine_summary),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            // Live preview
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surface.copy(alpha = settings.surfaceOpacity)
                ),
                shape = RoundedCornerShape(24.dp),
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text(
                        text = stringResource(R.string.theme_engine_preview),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    ModuleBanner(
                        module = previewModule(),
                        mode = ModuleBannerMode.Large,
                        hasUpdate = true,
                        style = ModuleBannerStyle.fromValue(bannerStyle),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("GsmXteaM Theme", fontWeight = FontWeight.SemiBold)
                            Text(
                                text = themeEnginePreset(settings.preset).name,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        Switch(checked = previewSwitch, onCheckedChange = { previewSwitch = it })
                    }
                    Button(onClick = { previewSwitch = !previewSwitch }) {
                        Text(stringResource(R.string.theme_engine_preview_button))
                    }
                }
            }

            SectionTitle(stringResource(R.string.theme_engine_presets))
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                ThemeEnginePresets.forEach { preset ->
                    FilterChip(
                        selected = settings.preset == preset.id,
                        onClick = { applyPreset(preset.id) },
                        label = { Text(preset.name) },
                    )
                }
            }

            SectionTitle(stringResource(R.string.theme_engine_wallpaper))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(onClick = { wallpaperLauncher.launch("image/*") }) {
                    Text(stringResource(R.string.theme_engine_pick_wallpaper))
                }
                OutlinedButton(
                    enabled = settings.wallpaperVersion > 0,
                    onClick = {
                        ThemeEngineStorage.deleteWallpaper(context)
                        save(settings.copy(wallpaperVersion = 0))
                    },
                ) {
                    Text(stringResource(R.string.theme_engine_remove_wallpaper))
                }
            }
            LabeledSlider(
                label = stringResource(R.string.theme_engine_dim),
                value = settings.wallpaperDim,
                valueText = "${(settings.wallpaperDim * 100).roundToInt()}%",
                range = 0f..0.85f,
                onChange = { save(settings.copy(wallpaperDim = it)) },
            )
            LabeledSlider(
                label = stringResource(R.string.theme_engine_blur),
                value = settings.wallpaperBlur,
                valueText = "${settings.wallpaperBlur.roundToInt()} dp",
                range = 0f..32f,
                onChange = { save(settings.copy(wallpaperBlur = it)) },
            )
            LabeledSlider(
                label = stringResource(R.string.theme_engine_surface_opacity),
                value = settings.surfaceOpacity,
                valueText = "${(settings.surfaceOpacity * 100).roundToInt()}%",
                range = 0.35f..1f,
                onChange = { save(settings.copy(surfaceOpacity = it)) },
            )

            SectionTitle(stringResource(R.string.theme_engine_accent))
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                ThemeEngineAccentColors.forEach { color ->
                    val selected = keyColor == color
                    Box(
                        modifier = Modifier
                            .size(38.dp)
                            .clip(CircleShape)
                            .background(
                                if (color == 0) {
                                    Brush.linearGradient(
                                        listOf(Color(0xFF7C4DFF), Color(0xFF00BFA5), Color(0xFFFF7BAC))
                                    )
                                } else {
                                    Brush.linearGradient(listOf(Color(color), Color(color)))
                                }
                            )
                            .border(
                                width = if (selected) 3.dp else 1.dp,
                                color = if (selected) MaterialTheme.colorScheme.onSurface else Color.White.copy(alpha = 0.35f),
                                shape = CircleShape,
                            )
                            .clickable {
                                repo.keyColor = color
                                keyColor = color
                            },
                        contentAlignment = Alignment.Center,
                    ) {
                        if (color == 0) {
                            Text("A", color = Color.White, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
            Text(
                text = stringResource(R.string.theme_engine_accent_system),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            SectionTitle(stringResource(R.string.theme_engine_font))
            Text(
                text = if (settings.fontVersion > 0) {
                    settings.fontName.ifBlank { stringResource(R.string.theme_engine_font_custom) }
                } else {
                    stringResource(R.string.theme_engine_font_default)
                },
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(onClick = { fontLauncher.launch("*/*") }) {
                    Text(stringResource(R.string.theme_engine_pick_font))
                }
                OutlinedButton(
                    enabled = settings.fontVersion > 0,
                    onClick = {
                        ThemeEngineStorage.deleteFont(context)
                        save(settings.copy(fontVersion = 0, fontName = ""))
                    },
                ) {
                    Text(stringResource(R.string.theme_engine_reset_font))
                }
            }

            Spacer(Modifier.height(4.dp))
            OutlinedButton(onClick = { resetTheme() }, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.theme_engine_reset))
            }
            Spacer(Modifier.height(28.dp))
        }
    }

    if (LocalUiMode.current == UiMode.Material) {
        content()
    } else {
        MaterialTheme(
            colorScheme = if (dark) {
                darkColorScheme(primary = accent)
            } else {
                lightColorScheme(primary = accent)
            },
            typography = typographyWithThemeFont(fontFamily),
            content = content,
        )
    }
}

@Composable
private fun SectionTitle(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.SemiBold,
    )
}

@Composable
private fun LabeledSlider(
    label: String,
    value: Float,
    valueText: String,
    range: ClosedFloatingPointRange<Float>,
    onChange: (Float) -> Unit,
) {
    Column {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(label)
            Text(valueText, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Slider(value = value, onValueChange = onChange, valueRange = range)
    }
}

private fun previewModule(): Module = Module(
    id = "gsmxteam_theme_preview",
    name = "DeviceID/SSAID Changer",
    author = "GsmXteaM",
    version = "v1.2.1",
    versionCode = 121,
    description = "Theme Engine preview",
    enabled = true,
    update = true,
    remove = false,
    updateJson = "",
    hasWebUi = true,
    hasActionScript = false,
    metamodule = false,
    actionIconPath = null,
    webUiIconPath = null,
)

private fun displayName(context: android.content.Context, uri: Uri): String {
    var name = ""
    context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
        if (cursor.moveToFirst()) {
            val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (index >= 0) name = cursor.getString(index).orEmpty()
        }
    }
    return name.take(80)
}
