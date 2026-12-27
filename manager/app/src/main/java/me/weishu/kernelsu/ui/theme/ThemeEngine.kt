package me.weishu.kernelsu.ui.theme

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.Typography
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.blur
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import kotlin.math.max

/**
 * GsmXteaM Theme Engine V1.
 *
 * Original implementation inspired by the general concept of themable root
 * managers. No FinaSU code or assets are used here.
 */
data class ThemeEngineSettings(
    val preset: Int = 0,
    val wallpaperDim: Float = 0.45f,
    val wallpaperBlur: Float = 12f,
    val surfaceOpacity: Float = 0.82f,
    val wallpaperVersion: Int = 0,
    val fontVersion: Int = 0,
    val fontName: String = "",
) {
    fun sanitized(): ThemeEngineSettings = copy(
        preset = preset.coerceIn(0, ThemeEnginePresets.lastIndex),
        wallpaperDim = wallpaperDim.coerceIn(0f, 0.85f),
        wallpaperBlur = wallpaperBlur.coerceIn(0f, 32f),
        surfaceOpacity = surfaceOpacity.coerceIn(0.35f, 1f),
        wallpaperVersion = wallpaperVersion.coerceAtLeast(0),
        fontVersion = fontVersion.coerceAtLeast(0),
    )
}

val LocalThemeEngine = staticCompositionLocalOf { ThemeEngineSettings() }

data class ThemeEnginePreset(
    val id: Int,
    val name: String,
    val keyColor: Int,
    val bannerStyle: Int,
    val wallpaperDim: Float,
    val wallpaperBlur: Float,
    val surfaceOpacity: Float,
    val amoled: Boolean = false,
)

val ThemeEnginePresets = listOf(
    ThemeEnginePreset(0, "GsmXteaM Neon", 0xFF7C4DFF.toInt(), 1, 0.50f, 14f, 0.78f),
    ThemeEnginePreset(1, "Sakura", 0xFFFF7BAC.toInt(), 3, 0.35f, 18f, 0.84f),
    ThemeEnginePreset(2, "Ocean", 0xFF0091EA.toInt(), 3, 0.42f, 16f, 0.82f),
    ThemeEnginePreset(3, "Monochrome", 0xFF9E9E9E.toInt(), 2, 0.55f, 8f, 0.90f),
    ThemeEnginePreset(4, "AMOLED", 0xFF00E5FF.toInt(), 1, 0.68f, 10f, 0.72f, amoled = true),
)

fun themeEnginePreset(id: Int): ThemeEnginePreset =
    ThemeEnginePresets.getOrElse(id) { ThemeEnginePresets.first() }

val ThemeEngineAccentColors = listOf(
    0,
    0xFF7C4DFF.toInt(),
    0xFFFF7BAC.toInt(),
    0xFF0091EA.toInt(),
    0xFF00BFA5.toInt(),
    0xFFFF9100.toInt(),
    0xFFFF1744.toInt(),
    0xFF9E9E9E.toInt(),
)

internal fun isSupportedFontMagic(bytes: ByteArray): Boolean {
    if (bytes.size < 4) return false
    val tag = bytes.copyOfRange(0, 4)
    return tag.contentEquals(byteArrayOf(0, 1, 0, 0)) || // TrueType
        tag.contentEquals("OTTO".toByteArray()) || // OpenType/CFF
        tag.contentEquals("true".toByteArray()) ||
        tag.contentEquals("typ1".toByteArray())
}

object ThemeEngineStorage {
    private const val MAX_WALLPAPER_BYTES = 24L * 1024 * 1024
    private const val MAX_FONT_BYTES = 10L * 1024 * 1024
    private const val MAX_WALLPAPER_EDGE = 1920
    private const val MAX_DECODE_EDGE = 1600

    private fun dir(context: Context): File =
        File(context.filesDir, "theme_engine").apply { mkdirs() }

    fun wallpaperFile(context: Context): File = File(dir(context), "wallpaper.img")
    fun fontFile(context: Context): File = File(dir(context), "custom_font")

    suspend fun importWallpaper(context: Context, uri: Uri): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            context.contentResolver.openInputStream(uri)?.use {
                BitmapFactory.decodeStream(it, null, bounds)
            } ?: return@runCatching false
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return@runCatching false

            val options = BitmapFactory.Options().apply {
                inSampleSize = sampleSize(bounds.outWidth, bounds.outHeight, MAX_WALLPAPER_EDGE)
                inPreferredConfig = Bitmap.Config.ARGB_8888
            }
            val decoded = context.contentResolver.openInputStream(uri)?.use {
                BitmapFactory.decodeStream(it, null, options)
            } ?: return@runCatching false
            val scaled = scaleDown(decoded, MAX_WALLPAPER_EDGE)
            val target = wallpaperFile(context)
            val tmp = File(target.parentFile, "wallpaper.tmp")
            FileOutputStream(tmp).use { out ->
                val format = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    Bitmap.CompressFormat.WEBP_LOSSY
                } else {
                    Bitmap.CompressFormat.JPEG
                }
                check(scaled.compress(format, 88, out))
            }
            if (scaled !== decoded) decoded.recycle()
            scaled.recycle()
            check(tmp.length() in 1..MAX_WALLPAPER_BYTES)
            if (target.exists()) target.delete()
            check(tmp.renameTo(target))
            true
        }.getOrDefault(false)
    }

    suspend fun importFont(context: Context, uri: Uri): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            val bytes = context.contentResolver.openInputStream(uri)?.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    total += read
                    if (total > MAX_FONT_BYTES) return@runCatching false
                    out.write(buffer, 0, read)
                }
                out.toByteArray()
            } ?: return@runCatching false
            if (!isSupportedFontMagic(bytes)) return@runCatching false
            val target = fontFile(context)
            val tmp = File(target.parentFile, "custom_font.tmp")
            tmp.writeBytes(bytes)
            val typeface = runCatching { Typeface.createFromFile(tmp) }.getOrNull()
            if (typeface == null) {
                tmp.delete()
                return@runCatching false
            }
            if (target.exists()) target.delete()
            check(tmp.renameTo(target))
            true
        }.getOrDefault(false)
    }

    fun deleteWallpaper(context: Context) {
        wallpaperFile(context).delete()
    }

    fun deleteFont(context: Context) {
        fontFile(context).delete()
    }

    internal fun loadWallpaper(context: Context): Bitmap? {
        val file = wallpaperFile(context)
        if (!file.isFile || file.length() !in 1..MAX_WALLPAPER_BYTES) return null
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeFile(file.absolutePath, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        val options = BitmapFactory.Options().apply {
            inSampleSize = sampleSize(bounds.outWidth, bounds.outHeight, MAX_DECODE_EDGE)
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        return BitmapFactory.decodeFile(file.absolutePath, options)
    }

    internal fun loadFontFamily(context: Context): FontFamily? {
        val file = fontFile(context)
        if (!file.isFile || file.length() !in 1..MAX_FONT_BYTES) return null
        val header = ByteArray(4)
        file.inputStream().use { if (it.read(header) != 4) return null }
        if (!isSupportedFontMagic(header)) return null
        val typeface = runCatching { Typeface.createFromFile(file) }.getOrNull() ?: return null
        return FontFamily(typeface)
    }

    private fun sampleSize(width: Int, height: Int, maxEdge: Int): Int {
        var sample = 1
        while (max(width, height) / (sample * 2) >= maxEdge) sample *= 2
        return sample
    }

    private fun scaleDown(bitmap: Bitmap, maxEdge: Int): Bitmap {
        val edge = max(bitmap.width, bitmap.height)
        if (edge <= maxEdge) return bitmap
        val scale = maxEdge.toFloat() / edge
        return Bitmap.createScaledBitmap(
            bitmap,
            (bitmap.width * scale).toInt().coerceAtLeast(1),
            (bitmap.height * scale).toInt().coerceAtLeast(1),
            true,
        )
    }
}

@Composable
fun rememberThemeWallpaper(settings: ThemeEngineSettings): Bitmap? {
    val context = LocalContext.current
    val bitmap by produceState<Bitmap?>(initialValue = null, settings.wallpaperVersion) {
        value = if (settings.wallpaperVersion > 0) {
            withContext(Dispatchers.IO) { ThemeEngineStorage.loadWallpaper(context) }
        } else {
            null
        }
    }
    return bitmap
}

@Composable
fun rememberThemeFontFamily(settings: ThemeEngineSettings): FontFamily? {
    val context = LocalContext.current
    val family by produceState<FontFamily?>(initialValue = null, settings.fontVersion) {
        value = if (settings.fontVersion > 0) {
            withContext(Dispatchers.IO) { ThemeEngineStorage.loadFontFamily(context) }
        } else {
            null
        }
    }
    return family
}

@Composable
fun ThemeEngineBackground(
    settings: ThemeEngineSettings,
    darkTheme: Boolean,
    content: @Composable () -> Unit,
) {
    val safe = settings.sanitized()
    val wallpaper = rememberThemeWallpaper(safe)
    Box(modifier = Modifier.fillMaxSize()) {
        if (wallpaper != null) {
            Image(
                bitmap = wallpaper.asImageBitmap(),
                contentDescription = null,
                contentScale = ContentScale.Crop,
                modifier = Modifier
                    .fillMaxSize()
                    .then(
                        if (safe.wallpaperBlur > 0.5f) {
                            Modifier.blur(safe.wallpaperBlur.dp)
                        } else {
                            Modifier
                        }
                    ),
            )
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(
                        (if (darkTheme) Color.Black else Color.White)
                            .copy(alpha = safe.wallpaperDim)
                    )
            )
        }
        content()
    }
}

fun ColorScheme.withThemeSurfaceOpacity(opacity: Float, hasWallpaper: Boolean): ColorScheme {
    if (!hasWallpaper) return this
    val alpha = opacity.coerceIn(0.35f, 1f)
    fun Color.semi(): Color = copy(alpha = alpha)
    return copy(
        background = background.copy(alpha = 0f),
        surface = surface.semi(),
        surfaceVariant = surfaceVariant.semi(),
        surfaceBright = surfaceBright.semi(),
        surfaceDim = surfaceDim.semi(),
        surfaceContainerLowest = surfaceContainerLowest.semi(),
        surfaceContainerLow = surfaceContainerLow.semi(),
        surfaceContainer = surfaceContainer.semi(),
        surfaceContainerHigh = surfaceContainerHigh.semi(),
        surfaceContainerHighest = surfaceContainerHighest.semi(),
    )
}

fun typographyWithThemeFont(fontFamily: FontFamily?): Typography {
    val base = Typography
    if (fontFamily == null) return base
    return Typography(
        displayLarge = base.displayLarge.copy(fontFamily = fontFamily),
        displayMedium = base.displayMedium.copy(fontFamily = fontFamily),
        displaySmall = base.displaySmall.copy(fontFamily = fontFamily),
        headlineLarge = base.headlineLarge.copy(fontFamily = fontFamily),
        headlineMedium = base.headlineMedium.copy(fontFamily = fontFamily),
        headlineSmall = base.headlineSmall.copy(fontFamily = fontFamily),
        titleLarge = base.titleLarge.copy(fontFamily = fontFamily),
        titleMedium = base.titleMedium.copy(fontFamily = fontFamily),
        titleSmall = base.titleSmall.copy(fontFamily = fontFamily),
        bodyLarge = base.bodyLarge.copy(fontFamily = fontFamily),
        bodyMedium = base.bodyMedium.copy(fontFamily = fontFamily),
        bodySmall = base.bodySmall.copy(fontFamily = fontFamily),
        labelLarge = base.labelLarge.copy(fontFamily = fontFamily),
        labelMedium = base.labelMedium.copy(fontFamily = fontFamily),
        labelSmall = base.labelSmall.copy(fontFamily = fontFamily),
    )
}
