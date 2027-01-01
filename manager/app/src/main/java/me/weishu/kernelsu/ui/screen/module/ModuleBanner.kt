package me.weishu.kernelsu.ui.screen.module

import android.graphics.BitmapFactory
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.Extension
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.MusicNote
import androidx.compose.material.icons.filled.Palette
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.topjohnwu.superuser.io.SuFile
import com.topjohnwu.superuser.io.SuFileInputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import me.weishu.kernelsu.data.model.Module
import me.weishu.kernelsu.ui.component.svg.SvgInput
import me.weishu.kernelsu.ui.component.svg.renderSvg
import me.weishu.kernelsu.ui.util.getRootShell
import kotlin.math.abs

enum class ModuleBannerMode {
    Large,
    Compact,
    Off;

    companion object {
        fun fromValue(value: Int): ModuleBannerMode = entries.getOrElse(value) { Large }
    }
}

enum class ModuleBannerStyle {
    Auto,
    Cyber,
    Minimal,
    Glass;

    companion object {
        fun fromValue(value: Int): ModuleBannerStyle = entries.getOrElse(value) { Auto }
    }
}

internal data class ModuleBannerStyleSpec(
    val saturation: Float,
    val middleHueShift: Float,
    val endHueShift: Float,
    val startValue: Float,
    val middleValue: Float,
    val endValue: Float,
    val pattern: Int,
    val imageOverlayStartAlpha: Float,
    val imageOverlayMiddleAlpha: Float,
    val imageOverlayEndAlpha: Float,
    val iconContainerAlpha: Float,
    val iconBorderAlpha: Float,
    val chipContainerAlpha: Float,
    val chipBorderAlpha: Float,
    val outerBorderAlpha: Float,
    val frostedLayers: Boolean,
)

internal fun moduleBannerStyleSpec(style: ModuleBannerStyle): ModuleBannerStyleSpec = when (style) {
    ModuleBannerStyle.Minimal -> ModuleBannerStyleSpec(
        saturation = 0.22f,
        middleHueShift = 8f,
        endHueShift = 3f,
        startValue = 0.34f,
        middleValue = 0.38f,
        endValue = 0.32f,
        pattern = -1,
        imageOverlayStartAlpha = 0.52f,
        imageOverlayMiddleAlpha = 0.24f,
        imageOverlayEndAlpha = 0.06f,
        iconContainerAlpha = 0.10f,
        iconBorderAlpha = 0.20f,
        chipContainerAlpha = 0.12f,
        chipBorderAlpha = 0.30f,
        outerBorderAlpha = 0.10f,
        frostedLayers = false,
    )
    ModuleBannerStyle.Glass -> ModuleBannerStyleSpec(
        saturation = 0.62f,
        middleHueShift = 68f,
        endHueShift = 126f,
        startValue = 0.44f,
        middleValue = 0.68f,
        endValue = 0.38f,
        pattern = 0,
        imageOverlayStartAlpha = 0.62f,
        imageOverlayMiddleAlpha = 0.30f,
        imageOverlayEndAlpha = 0.12f,
        iconContainerAlpha = 0.34f,
        iconBorderAlpha = 0.58f,
        chipContainerAlpha = 0.24f,
        chipBorderAlpha = 0.48f,
        outerBorderAlpha = 0.48f,
        frostedLayers = true,
    )
    ModuleBannerStyle.Cyber -> ModuleBannerStyleSpec(
        saturation = 0.86f,
        middleHueShift = 48f,
        endHueShift = 96f,
        startValue = 0.40f,
        middleValue = 0.60f,
        endValue = 0.32f,
        pattern = 1,
        imageOverlayStartAlpha = 0.72f,
        imageOverlayMiddleAlpha = 0.34f,
        imageOverlayEndAlpha = 0.10f,
        iconContainerAlpha = 0.20f,
        iconBorderAlpha = 0.22f,
        chipContainerAlpha = 0.34f,
        chipBorderAlpha = 0.16f,
        outerBorderAlpha = 0.14f,
        frostedLayers = false,
    )
    ModuleBannerStyle.Auto -> ModuleBannerStyleSpec(
        saturation = 0.72f,
        middleHueShift = 48f,
        endHueShift = 96f,
        startValue = 0.40f,
        middleValue = 0.60f,
        endValue = 0.32f,
        pattern = -2,
        imageOverlayStartAlpha = 0.72f,
        imageOverlayMiddleAlpha = 0.34f,
        imageOverlayEndAlpha = 0.10f,
        iconContainerAlpha = 0.20f,
        iconBorderAlpha = 0.22f,
        chipContainerAlpha = 0.34f,
        chipBorderAlpha = 0.16f,
        outerBorderAlpha = 0.14f,
        frostedLayers = false,
    )
}

internal enum class ModuleBannerCategory(
    val label: String,
    val icon: ImageVector,
    val hue: Float,
) {
    Security("Keamanan", Icons.Filled.Security, 150f),
    Identity("Identitas", Icons.Filled.Fingerprint, 188f),
    Audio("Audio", Icons.Filled.MusicNote, 275f),
    Camera("Kamera", Icons.Filled.CameraAlt, 205f),
    Performance("Performa", Icons.Filled.Bolt, 32f),
    Appearance("Tampilan", Icons.Filled.Palette, 322f),
    Network("Jaringan", Icons.Filled.Wifi, 190f),
    System("Sistem", Icons.Filled.Memory, 225f),
    Generic("Modul", Icons.Filled.Extension, 255f),
}

internal fun classifyModuleBannerCategory(
    id: String,
    name: String,
    description: String,
    metamodule: Boolean = false,
): ModuleBannerCategory {
    val text = "$id $name $description".lowercase()
    val tokens = text.split(Regex("[^a-z0-9]+")).filter { it.isNotBlank() }.toSet()
    fun has(vararg words: String) = words.any { word ->
        if (' ' in word || '-' in word) word in text else word in tokens
    }
    return when {
        // Identity first: DeviceID/SSAID modules often also mention root hiding.
        has(
            "deviceid", "device id", "ssaid", "android id", "identity", "identitas",
            "privacy", "privasi", "imei", "serial number", "fingerprint spoof",
        ) -> ModuleBannerCategory.Identity
        // Mount/metamodule before appearance: OverlayFS is a system mechanism,
        // not a visual overlay theme.
        metamodule || has(
            "metamodule", "hybrid mount", "hybrid_mount", "mount", "overlayfs",
            "bind mount", "magic mount",
        ) -> ModuleBannerCategory.System
        has(
            "security", "secure", "selinux", "susfs", "hide", "hiding", "root hide",
            "bank", "banking", "safety", "keamanan", "sembunyi", "menyembunyikan",
        ) -> ModuleBannerCategory.Security
        has(
            "debloat", "debloater", "bloatware", "hapus aplikasi", "lsposed", "xposed",
            "zygisk", "detach",
        ) -> ModuleBannerCategory.System
        has(
            "kcal", "display", "layar", "color", "colour", "warna", "srgb", "gamma",
            "saturation", "saturasi", "contrast", "kontras", "brightness", "kecerahan",
            "theme", "tema", "icon", "ikon", "font", "emoji", "wallpaper", "overlay",
            "tampilan", "preset layar", "screen", "oled", "amoled",
        ) -> ModuleBannerCategory.Appearance
        has(
            "system", "sistem", "kernel", "magisk", "kernelsu",
            "apatch", "init", "boot", "selinux policy",
        ) -> ModuleBannerCategory.System
        has(
            "audio", "sound", "suara", "music", "musik", "dolby", "viper", "equalizer",
            "speaker", "headphone", "bluetooth audio",
        ) -> ModuleBannerCategory.Audio
        has(
            "camera", "kamera", "gcam", "photo", "foto", "video", "lens", "lensa",
        ) -> ModuleBannerCategory.Camera
        has(
            "performance", "performa", "gaming", "game", "fps", "cpu", "gpu", "thermal",
            "battery", "baterai", "charging", "pengisian", "overclock", "undervolt",
        ) -> ModuleBannerCategory.Performance
        has(
            "network", "jaringan", "wifi", "dns", "vpn", "proxy", "internet", "sinyal",
            "signal", "data seluler", "hotspot",
        ) -> ModuleBannerCategory.Network
        else -> ModuleBannerCategory.Generic
    }
}

private fun Module.bannerCategory(): ModuleBannerCategory =
    classifyModuleBannerCategory(id, name, description, metamodule)

private fun Module.bannerInitials(): String {
    val words = name.ifBlank { id }
        .split(Regex("[^\\p{L}\\p{N}]+"))
        .filter { it.isNotBlank() }
    return when {
        words.size >= 2 -> "${words[0].first()}${words[1].first()}".uppercase()
        words.size == 1 -> words[0].take(2).uppercase()
        else -> "KS"
    }
}

private object ModuleBannerImageCache {
    private const val MAX_ENTRIES = 24
    private val cache = LinkedHashMap<String, ImageBitmap>(MAX_ENTRIES, 0.75f, true)

    @Synchronized
    fun get(path: String): ImageBitmap? = cache[path]

    @Synchronized
    fun put(path: String, bitmap: ImageBitmap) {
        cache[path] = bitmap
        while (cache.size > MAX_ENTRIES) {
            cache.remove(cache.keys.first())
        }
    }
}

// Priority order shared with ksud: existing bitmap banners keep winning,
// SVG is only used when no bitmap banner is present.
internal val MODULE_BANNER_FILE_NAMES =
    listOf("banner.webp", "banner.png", "banner.jpg", "banner.jpeg", "banner.svg")

internal const val MODULE_BANNER_BITMAP_MAX_BYTES = 8L * 1024L * 1024L
internal const val MODULE_BANNER_SVG_MAX_BYTES = 2L * 1024L * 1024L

internal fun moduleBannerMaxBytes(fileName: String): Long =
    if (fileName == "banner.svg") MODULE_BANNER_SVG_MAX_BYTES else MODULE_BANNER_BITMAP_MAX_BYTES

internal fun String.isSafeModuleBannerPath(): Boolean {
    // Exactly /data/adb/modules/<id>/<banner.*>: no ".", "..", empty
    // segments, or extra slashes anywhere in the path.
    val prefix = "/data/adb/modules/"
    if (!startsWith(prefix)) return false
    val parts = removePrefix(prefix).split('/')
    if (parts.size != 2) return false
    val (moduleId, fileName) = parts
    if (!MODULE_ID_PATTERN.matches(moduleId)) return false
    return fileName in MODULE_BANNER_FILE_NAMES
}

private val MODULE_ID_PATTERN = Regex("[A-Za-z0-9][A-Za-z0-9._-]*")

private fun readModuleBannerSvg(file: SuFile): ImageBitmap? {
    // Read with a hard cap so a file that grows after the length check
    // cannot exhaust memory. The strict Readme SVG profile rejects
    // scripts, styles, embedded images and external references, and the
    // renderer enforces its own element/work/pixel budgets; anything
    // invalid returns null and the generated banner stays as fallback.
    val bytes = SuFileInputStream.open(file).use { input ->
        val buffer = ByteArray(64 * 1024)
        val out = java.io.ByteArrayOutputStream()
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            if (out.size() + read > MODULE_BANNER_SVG_MAX_BYTES) return null
            out.write(buffer, 0, read)
        }
        out.toByteArray()
    }
    if (bytes.isEmpty()) return null
    val raster = renderSvg(
        bytes = bytes,
        maxBytes = MODULE_BANNER_SVG_MAX_BYTES.toInt(),
        maxSide = 8192,
        rasterSide = 1600,
        input = SvgInput.Readme,
    ) ?: return null
    return raster.bitmap.asImageBitmap()
}

private suspend fun loadModuleBanner(path: String?): ImageBitmap? {
    if (path.isNullOrBlank() || !path.isSafeModuleBannerPath()) return null
    ModuleBannerImageCache.get(path)?.let { return it }
    return withContext(Dispatchers.IO) {
        runCatching {
            val file = SuFile(path).apply { shell = getRootShell(true) }
            val fileName = path.substringAfterLast('/')
            if (!file.isFile || file.length() !in 1..moduleBannerMaxBytes(fileName)) {
                return@runCatching null
            }
            if (fileName == "banner.svg") {
                return@runCatching readModuleBannerSvg(file)
                    ?.also { ModuleBannerImageCache.put(path, it) }
            }

            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            SuFileInputStream.open(file).use { BitmapFactory.decodeStream(it, null, bounds) }
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return@runCatching null

            var sample = 1
            while (bounds.outWidth / sample > 1600 || bounds.outHeight / sample > 720) {
                sample *= 2
            }
            val options = BitmapFactory.Options().apply { inSampleSize = sample }
            val bitmap = SuFileInputStream.open(file).use {
                BitmapFactory.decodeStream(it, null, options)
            } ?: return@runCatching null
            bitmap.asImageBitmap().also { ModuleBannerImageCache.put(path, it) }
        }.getOrNull()
    }
}

@Composable
fun ModuleBanner(
    module: Module,
    mode: ModuleBannerMode,
    hasUpdate: Boolean,
    modifier: Modifier = Modifier,
    style: ModuleBannerStyle = ModuleBannerStyle.Auto,
) {
    if (mode == ModuleBannerMode.Off) return

    val compact = mode == ModuleBannerMode.Compact
    val category = remember(module.id, module.name, module.description, module.metamodule) {
        module.bannerCategory()
    }
    val initials = remember(module.id, module.name) { module.bannerInitials() }
    val seed = remember(module.id) { abs(module.id.hashCode()) }
    val hueShift = (seed % 61) - 30
    val styleSpec = remember(style) { moduleBannerStyleSpec(style) }
    val colors = remember(category, hueShift, styleSpec) {
        listOf(
            Color.hsv(
                (category.hue + hueShift + 360f) % 360f,
                styleSpec.saturation,
                styleSpec.startValue,
            ),
            Color.hsv(
                (category.hue + hueShift + styleSpec.middleHueShift + 360f) % 360f,
                (styleSpec.saturation + 0.06f).coerceAtMost(1f),
                styleSpec.middleValue,
            ),
            Color.hsv(
                (category.hue + hueShift + styleSpec.endHueShift + 360f) % 360f,
                (styleSpec.saturation - 0.06f).coerceAtLeast(0f),
                styleSpec.endValue,
            ),
        )
    }
    val bannerImage by produceState<ImageBitmap?>(initialValue = null, module.bannerPath) {
        value = loadModuleBanner(module.bannerPath)
    }
    val status = when {
        module.remove -> "AKAN DIHAPUS"
        module.enabled -> "AKTIF"
        else -> "NONAKTIF"
    }
    val description = "Banner modul ${module.name}, kategori ${category.label}, $status"
    val pattern = if (styleSpec.pattern == -2) seed % 4 else styleSpec.pattern

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(if (compact) 48.dp else 98.dp)
            .clip(RoundedCornerShape(if (compact) 14.dp else 18.dp))
            .background(Brush.linearGradient(colors))
            .border(
                width = if (style == ModuleBannerStyle.Glass) 1.dp else 0.5.dp,
                color = Color.White.copy(alpha = styleSpec.outerBorderAlpha),
                shape = RoundedCornerShape(if (compact) 14.dp else 18.dp),
            )
            .alpha(if (module.enabled && !module.remove) 1f else 0.58f)
            .semantics { contentDescription = description },
    ) {
        bannerImage?.let { image ->
            Image(
                bitmap = image,
                contentDescription = null,
                modifier = Modifier.fillMaxSize(),
                contentScale = ContentScale.Crop,
            )
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(
                        Brush.horizontalGradient(
                            listOf(
                                Color.Black.copy(alpha = styleSpec.imageOverlayStartAlpha),
                                Color.Black.copy(alpha = styleSpec.imageOverlayMiddleAlpha),
                                Color.Black.copy(alpha = styleSpec.imageOverlayEndAlpha),
                            )
                        )
                    )
            )
        }

        Canvas(modifier = Modifier.fillMaxSize()) {
            val ink = Color.White
            when (pattern) {
                0 -> { // circles
                    drawCircle(
                        color = ink.copy(alpha = 0.13f),
                        radius = size.height * (0.55f + (seed % 20) / 100f),
                        center = Offset(size.width * 0.88f, size.height * 0.12f),
                    )
                    drawCircle(
                        color = ink.copy(alpha = 0.09f),
                        radius = size.height * 0.42f,
                        center = Offset(size.width * 0.68f, size.height * 1.05f),
                    )
                }
                1 -> { // diagonal cyber lines
                    repeat(7) { index ->
                        val x = size.width * (0.42f + index * 0.09f)
                        drawLine(
                            color = ink.copy(alpha = if (style == ModuleBannerStyle.Cyber) 0.16f else 0.10f),
                            start = Offset(x, size.height),
                            end = Offset(x + size.height * 0.55f, 0f),
                            strokeWidth = if (index % 3 == 0) 2.2f else 1.1f,
                        )
                    }
                }
                2 -> { // soft grid dots
                    val step = size.height / 4f
                    var row = 0
                    while (row < 4) {
                        var col = 0
                        while (col < 10) {
                            drawCircle(
                                color = ink.copy(alpha = 0.10f),
                                radius = 2.2f,
                                center = Offset(size.width * 0.52f + col * step, step * (row + 0.5f)),
                            )
                            col++
                        }
                        row++
                    }
                }
                3 -> { // waves
                    repeat(3) { index ->
                        val baseY = size.height * (0.30f + index * 0.24f)
                        var x = size.width * 0.45f
                        while (x < size.width) {
                            drawLine(
                                color = ink.copy(alpha = 0.11f),
                                start = Offset(x, baseY),
                                end = Offset(x + 18f, baseY - 8f),
                                strokeWidth = 1.4f,
                            )
                            drawLine(
                                color = ink.copy(alpha = 0.11f),
                                start = Offset(x + 18f, baseY - 8f),
                                end = Offset(x + 36f, baseY),
                                strokeWidth = 1.4f,
                            )
                            x += 36f
                        }
                    }
                }
                else -> Unit // Minimal intentionally has no decorative pattern.
            }
            if (styleSpec.frostedLayers) {
                // Simulated glassmorphism: translucent layers and highlights,
                // not a real backdrop blur.
                drawRect(
                    brush = Brush.verticalGradient(
                        listOf(
                            Color.White.copy(alpha = 0.30f),
                            Color.White.copy(alpha = 0.08f),
                            Color.Transparent,
                        )
                    ),
                    size = androidx.compose.ui.geometry.Size(size.width, size.height * 0.58f),
                )
                val highlight = Path().apply {
                    moveTo(size.width * 0.46f, 0f)
                    lineTo(size.width * 0.72f, 0f)
                    lineTo(size.width * 0.52f, size.height)
                    lineTo(size.width * 0.30f, size.height)
                    close()
                }
                drawPath(
                    path = highlight,
                    brush = Brush.linearGradient(
                        listOf(
                            Color.White.copy(alpha = 0.24f),
                            Color.White.copy(alpha = 0.04f),
                        )
                    ),
                )
                drawCircle(
                    color = Color.White.copy(alpha = 0.20f),
                    radius = size.height * 0.46f,
                    center = Offset(size.width * 0.84f, size.height * 0.18f),
                    style = Stroke(width = 1.4f),
                )
                drawCircle(
                    color = Color.White.copy(alpha = 0.14f),
                    radius = size.height * 0.30f,
                    center = Offset(size.width * 0.66f, size.height * 0.92f),
                    style = Stroke(width = 1.1f),
                )
                drawLine(
                    color = Color.White.copy(alpha = 0.42f),
                    start = Offset(0f, 1f),
                    end = Offset(size.width, 1f),
                    strokeWidth = 1.4f,
                )
            }
        }

        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 14.dp, vertical = if (compact) 6.dp else 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(if (compact) 36.dp else 54.dp)
                    .clip(CircleShape)
                    .background(Color.White.copy(alpha = styleSpec.iconContainerAlpha))
                    .border(
                        width = if (style == ModuleBannerStyle.Glass) 1.dp else 0.5.dp,
                        color = Color.White.copy(alpha = styleSpec.iconBorderAlpha),
                        shape = CircleShape,
                    ),
                contentAlignment = Alignment.Center,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(
                        imageVector = category.icon,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(if (compact) 16.dp else 21.dp),
                    )
                    if (!compact) {
                        Text(
                            text = initials,
                            color = Color.White,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                        )
                    }
                }
            }

            Spacer(Modifier.width(12.dp))

            if (compact) {
                // Compact is only a category/status strip; the card below keeps
                // the module name, version, and author exactly once.
                Text(
                    text = category.label.uppercase(),
                    color = Color.White,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    BannerChip(status, styleSpec)
                    if (hasUpdate) BannerChip("UPDATE", styleSpec)
                    if (module.metamodule) BannerChip("META", styleSpec)
                }
            } else {
                // Large is the card header: name/author/version live here and
                // are not repeated in the card body.
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = category.label.uppercase(),
                        color = Color.White.copy(alpha = 0.86f),
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = module.name.ifBlank { module.id },
                        color = Color.White,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = listOf(module.author, module.version)
                            .filter { it.isNotBlank() }
                            .joinToString("  •  "),
                        color = Color.White.copy(alpha = 0.90f),
                        fontSize = 12.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }

                Column(
                    horizontalAlignment = Alignment.End,
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    BannerChip(status, styleSpec)
                    if (hasUpdate) BannerChip("UPDATE", styleSpec)
                    if (module.metamodule) BannerChip("META", styleSpec)
                    if (module.hasWebUi) BannerChip("WEBUI", styleSpec)
                }
            }
        }
    }
}

@Composable
private fun BannerChip(text: String, styleSpec: ModuleBannerStyleSpec) {
    val chipColor = if (styleSpec.frostedLayers) Color.White else Color.Black
    Text(
        text = text,
        color = Color.White,
        fontSize = 10.sp,
        fontWeight = FontWeight.Bold,
        maxLines = 1,
        modifier = Modifier
            .clip(RoundedCornerShape(999.dp))
            .background(chipColor.copy(alpha = styleSpec.chipContainerAlpha))
            .border(
                width = 0.5.dp,
                color = Color.White.copy(alpha = styleSpec.chipBorderAlpha),
                shape = RoundedCornerShape(999.dp),
            )
            .padding(horizontal = 8.dp, vertical = 3.dp),
    )
}

