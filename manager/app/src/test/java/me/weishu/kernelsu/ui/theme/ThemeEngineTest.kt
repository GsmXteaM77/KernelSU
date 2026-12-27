package me.weishu.kernelsu.ui.theme

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThemeEngineTest {
    @Test
    fun presetsAreDistinctAndValid() {
        assertEquals(5, ThemeEnginePresets.size)
        assertEquals(ThemeEnginePresets.size, ThemeEnginePresets.map { it.name }.toSet().size)
        ThemeEnginePresets.forEach { preset ->
            assertTrue(preset.keyColor != 0)
            assertTrue(preset.bannerStyle in 0..3)
            assertTrue(preset.wallpaperDim in 0f..0.85f)
            assertTrue(preset.wallpaperBlur in 0f..32f)
            assertTrue(preset.surfaceOpacity in 0.35f..1f)
        }
        assertEquals("Sakura", themeEnginePreset(1).name)
        assertEquals("GsmXteaM Neon", themeEnginePreset(99).name)
    }

    @Test
    fun settingsAreSanitized() {
        val safe = ThemeEngineSettings(
            preset = 99,
            wallpaperDim = 2f,
            wallpaperBlur = -4f,
            surfaceOpacity = 0.1f,
            wallpaperVersion = -1,
            fontVersion = -2,
        ).sanitized()
        assertEquals(ThemeEnginePresets.lastIndex, safe.preset)
        assertEquals(0.85f, safe.wallpaperDim)
        assertEquals(0f, safe.wallpaperBlur)
        assertEquals(0.35f, safe.surfaceOpacity)
        assertEquals(0, safe.wallpaperVersion)
        assertEquals(0, safe.fontVersion)
    }

    @Test
    fun fontMagicValidation() {
        assertTrue(isSupportedFontMagic(byteArrayOf(0, 1, 0, 0, 9)))
        assertTrue(isSupportedFontMagic("OTTOxxxx".toByteArray()))
        assertTrue(isSupportedFontMagic("truexxxx".toByteArray()))
        assertFalse(isSupportedFontMagic("PK\u0003\u0004xxxx".toByteArray()))
        assertFalse(isSupportedFontMagic(byteArrayOf(1, 2)))
    }
}
