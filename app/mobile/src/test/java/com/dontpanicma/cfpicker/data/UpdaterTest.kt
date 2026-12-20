package com.dontpanicma.cfpicker.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdaterTest {

    @Test
    fun isNewerComparesNumbersOneByOne() {
        assertTrue(Updater.isNewer("0.1.42", "0.1.41"))
        assertTrue(Updater.isNewer("0.2.0", "0.1.99"))
        assertTrue(Updater.isNewer("0.1.10", "0.1.9"))
        assertTrue(Updater.isNewer("1.0", "0.9.9"))
        assertFalse(Updater.isNewer("0.1.41", "0.1.41"))
        assertFalse(Updater.isNewer("0.1.40", "0.1.41"))
        assertFalse(Updater.isNewer("1.0.0", "1.0"))
        assertFalse(Updater.isNewer("0.1.41", "0.1.41.1"))
    }

    @Test
    fun pickAssetMatchesBuildVariant() {
        val names = listOf(
            "Tunnel-android-arm64.apk",
            "Tunnel-android-armv7a.apk",
            "Tunnel-F22-armv7a.apk",
            "notes.txt",
        )
        assertEquals("Tunnel-F22-armv7a.apk", Updater.pickAsset(names, f22 = true, arm64 = true))
        assertEquals("Tunnel-android-arm64.apk", Updater.pickAsset(names, f22 = false, arm64 = true))
        assertEquals("Tunnel-android-armv7a.apk", Updater.pickAsset(names, f22 = false, arm64 = false))
    }

    @Test
    fun pickAssetFallsBackToFirstApk() {
        val names = listOf("notes.txt", "Tunnel-android-arm64.apk")
        assertEquals(
            "Tunnel-android-arm64.apk",
            Updater.pickAsset(names, f22 = false, arm64 = false),
        )
        assertNull(Updater.pickAsset(listOf("notes.txt"), f22 = false, arm64 = true))
    }
}
