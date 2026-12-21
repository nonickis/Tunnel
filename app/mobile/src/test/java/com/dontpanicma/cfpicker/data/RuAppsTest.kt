package com.dontpanicma.cfpicker.data

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Detecting Russian apps for the wizard split-tunneling suggestion. */
class RuAppsTest {

    @Test
    fun knownRussianPackages() {
        assertTrue(RuApps.isRu("ru.ozon.app.android", "Ozon"))
        assertTrue(RuApps.isRu("com.vkontakte.android", "VK"))
        assertTrue(RuApps.isRu("ru.yandex.taxi", "Яндекс Go"))
        assertTrue(RuApps.isRu("ru.sberbankmobile", "СберБанк"))
        assertTrue(RuApps.isRu("com.idamob.tinkoff.android", "Тинькофф"))
        assertTrue(RuApps.isRu("ru.gosuslugi", "Госуслуги"))
    }

    @Test
    fun cyrillicNameCountsAsRussian() {
        assertTrue(RuApps.isRu("com.example.pochta", "Почта России"))
        assertTrue(RuApps.isRu("com.unknown.app", "Мой банк"))
    }

    @Test
    fun foreignAppsStayOut() {
        assertFalse(RuApps.isRu("com.whatsapp", "WhatsApp"))
        assertFalse(RuApps.isRu("org.telegram.messenger", "Telegram"))
        assertFalse(RuApps.isRu("com.android.chrome", "Chrome"))
        assertFalse(RuApps.isRu("com.spotify.music", "Spotify"))
    }
}
