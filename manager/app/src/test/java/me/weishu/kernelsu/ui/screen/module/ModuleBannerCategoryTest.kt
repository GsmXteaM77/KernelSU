package me.weishu.kernelsu.ui.screen.module

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ModuleBannerCategoryTest {
    @Test
    fun `screenshot modules classify as expected`() {
        assertEquals(
            ModuleBannerCategory.System,
            classifyModuleBannerCategory(
                id = "hybrid_mount",
                name = "Hybrid Mount",
                description = "OverlayFS: 2 | Magic Mount: 0 | VFS: 0",
                metamodule = true,
            ),
        )
        assertEquals(
            ModuleBannerCategory.System,
            classifyModuleBannerCategory(
                id = "debloat",
                name = "Debloater Permanent Delete",
                description = "Overlay hapus permanen Android-Debloater",
            ),
        )
        assertEquals(
            ModuleBannerCategory.Identity,
            classifyModuleBannerCategory(
                id = "deviceid",
                name = "DeviceID/SSAID Changer",
                description = "Modul WebUI untuk mengubah SSAID/DeviceID",
            ),
        )
        assertEquals(
            ModuleBannerCategory.Security,
            classifyModuleBannerCategory(
                id = "hma_oss_zygisk",
                name = "HMA-OSS Zygisk",
                description = "A Zygisk module to hide your app list",
            ),
        )
        assertEquals(
            ModuleBannerCategory.Appearance,
            classifyModuleBannerCategory(
                id = "kcal_presets",
                name = "KCAL Presets",
                description = "sRGB & KCAL Presets (command kcal)",
            ),
        )
        assertEquals(
            ModuleBannerCategory.System,
            classifyModuleBannerCategory(
                id = "lsposed",
                name = "LSPosed",
                description = "Another enhanced implementation of Xposed Framework",
            ),
        )
        assertEquals(
            ModuleBannerCategory.System,
            classifyModuleBannerCategory(
                id = "zygisk_detach",
                name = "zygisk-detach",
                description = "Detaches installed apps from Play Store",
            ),
        )
        assertEquals(
            ModuleBannerCategory.System,
            classifyModuleBannerCategory(
                id = "zygisksu",
                name = "Zygisk Next",
                description = "Standalone implementation of Zygisk",
            ),
        )
    }

    @Test
    fun `visual overlay theme stays appearance`() {
        assertEquals(
            ModuleBannerCategory.Appearance,
            classifyModuleBannerCategory(
                id = "theme_overlay",
                name = "Theme Overlay",
                description = "Overlay tema dan ikon",
            ),
        )
    }
    @Test
    fun `minimal and glass styles are visually distinct`() {
        val minimal = moduleBannerStyleSpec(ModuleBannerStyle.Minimal)
        val glass = moduleBannerStyleSpec(ModuleBannerStyle.Glass)

        assertEquals(-1, minimal.pattern)
        assertFalse(minimal.frostedLayers)
        assertTrue(minimal.saturation < glass.saturation)
        assertTrue(minimal.endHueShift < 16f)

        assertEquals(0, glass.pattern)
        assertTrue(glass.frostedLayers)
        assertTrue(glass.endHueShift > 96f)
        assertTrue(glass.iconContainerAlpha > minimal.iconContainerAlpha)
        assertTrue(glass.iconBorderAlpha > minimal.iconBorderAlpha)
        assertTrue(glass.chipBorderAlpha > minimal.chipBorderAlpha)
        assertTrue(glass.outerBorderAlpha > minimal.outerBorderAlpha)
    }

    @Test
    fun `svg banner is lowest priority with tighter size cap`() {
        assertEquals(
            listOf("banner.webp", "banner.png", "banner.jpg", "banner.jpeg", "banner.svg"),
            MODULE_BANNER_FILE_NAMES,
        )
        assertTrue("/data/adb/modules/demo/banner.svg".isSafeModuleBannerPath())
        assertTrue("/data/adb/modules/demo/banner.webp".isSafeModuleBannerPath())
        assertFalse("/data/adb/modules/demo/evil.svg".isSafeModuleBannerPath())
        assertFalse("/sdcard/banner.svg".isSafeModuleBannerPath())
        assertEquals(2L * 1024L * 1024L, moduleBannerMaxBytes("banner.svg"))
        assertEquals(8L * 1024L * 1024L, moduleBannerMaxBytes("banner.webp"))
    }
}
