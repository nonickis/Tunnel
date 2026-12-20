package com.dontpanicma.cfpicker.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class ShareLinksTest {

    @Test
    fun decodesPlainAndPaddedBase64() {
        assertEquals("hello", ShareLinks.decodeBase64("aGVsbG8="))
        assertEquals("hello", ShareLinks.decodeBase64("aGVsbG8"))
        assertEquals("vless://x", ShareLinks.decodeBase64("dmxlc3M6Ly94"))
        assertNull(ShareLinks.decodeBase64("   "))
        assertNull(ShareLinks.decodeBase64("!!!"))
    }

    @Test
    fun emptyInputGivesEmptyBatch() {
        assertTrue(ShareLinks.parse("   \n ").isEmpty)
    }

    @Test
    fun reportsLinksThatNeedAnotherEngine() {
        val batch = ShareLinks.parse(
            "hysteria2://pass@example.com:443\n" +
                "tuic://uuid:pass@example.com:443\n" +
                "wireguard://key@example.com:51820",
        )
        assertTrue(batch.profiles.isEmpty())
        assertEquals(3, batch.skipped.size)
        assertTrue(batch.skipped[0].startsWith("hysteria2:"))
        assertTrue(batch.skipped[1].startsWith("tuic:"))
        assertTrue(batch.skipped[2].startsWith("wireguard:"))
    }

    @Test
    fun parsesBase64SubscriptionBody() {
        val body = "hysteria2://a@example.com:443\nnot-a-link"
        val encoded = Base64.getEncoder().encodeToString(body.toByteArray(Charsets.UTF_8))
        val batch = ShareLinks.parse(encoded)
        assertTrue(batch.profiles.isEmpty())
        assertEquals(2, batch.skipped.size)
        assertTrue(batch.skipped[1].contains("неизвестная ссылка"))
    }
}
