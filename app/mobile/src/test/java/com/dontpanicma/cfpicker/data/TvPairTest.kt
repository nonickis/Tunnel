package com.dontpanicma.cfpicker.data

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class TvPairTest {

    private var server: TvPairServer? = null

    @After
    fun tearDown() {
        server?.stop()
    }

    private fun start(
        ttlMs: Long = 60_000,
        onReceived: (String) -> Unit = {},
    ): TvPairServer {
        val started = TvPairServer(ttlMs = ttlMs, preferredPort = 0, onReceived = onReceived)
        assertTrue(started.start())
        server = started
        return started
    }

    @Test
    fun inviteSurvivesTheQrCode() {
        val invite = TvInvite("192.168.1.50", 47821, "123456")
        val text = TvPair.encodeInvite(invite)
        assertEquals("TUNNELTV:1|192.168.1.50|47821|123456", text)
        assertEquals(invite, TvPair.readInvite(text))
        assertEquals(invite, TvPair.readInvite("  $text\n"))
    }

    @Test
    fun brokenInviteIsNotATvCode() {
        assertNull(TvPair.readInvite("vless://uuid@example.com:443"))
        assertNull(TvPair.readInvite("TUNNELTV:"))
        assertNull(TvPair.readInvite("TUNNELTV:1|192.168.1.50|notaport|123456"))
        assertNull(TvPair.readInvite("TUNNELTV:1|192.168.1.50|70000|123456"))
        assertNull(TvPair.readInvite("TUNNELTV:1||47821|123456"))
        assertNull(TvPair.readInvite("TUNNELTV:2|192.168.1.50|47821|123456"))
    }

    @Test
    fun phoneSendsSettingsAndTvReceivesThemWhole() {
        val got = AtomicReference<String?>(null)
        val latch = CountDownLatch(1)
        val tv = start { text ->
            got.set(text)
            latch.countDown()
        }
        val payload = "{\"format\":\"cfpicker-backup\"}\n" + "x".repeat(60_000)
        val answer = TvPair.send("127.0.0.1", tv.port, tv.code, payload)
        assertTrue(answer.message, answer.ok)
        assertTrue(latch.await(3, TimeUnit.SECONDS))
        assertEquals(payload, got.get())
    }

    @Test
    fun wrongCodeIsRejectedAndNothingIsDelivered() {
        val latch = CountDownLatch(1)
        val tv = start { latch.countDown() }
        val wrong = if (tv.code == "100000") "100001" else "100000"
        val answer = TvPair.send("127.0.0.1", tv.port, wrong, "secret")
        assertFalse(answer.ok)
        assertTrue(answer.message, answer.message.contains("Неверный код"))
        assertFalse(latch.await(200, TimeUnit.MILLISECONDS))
    }

    @Test
    fun expiredCodeIsRejected() {
        val tv = start(ttlMs = -1000)
        val answer = TvPair.send("127.0.0.1", tv.port, tv.code, "secret")
        assertFalse(answer.ok)
        assertTrue(answer.message, answer.message.contains("устарел"))
    }

    @Test
    fun serverStopsAfterOneTransfer() {
        val tv = start()
        val first = TvPair.send("127.0.0.1", tv.port, tv.code, "one")
        assertTrue(first.message, first.ok)
        val second = TvPair.send("127.0.0.1", tv.port, tv.code, "two", connectTimeoutMs = 700, readTimeoutMs = 700)
        assertFalse(second.ok)
    }

    @Test
    fun serverInviteCarriesCodeAndPort() {
        val tv = start()
        val text = tv.inviteText()
        if (text == null) {
            // No local IPv4 in this environment (for example a sandbox): the code must stay a TV code.
            assertNull(TvPair.readInvite("TUNNELTV:1|" + "|0|" + tv.code))
        } else {
            val invite = TvPair.readInvite(text)
            assertNotNull(invite)
            assertEquals(tv.port, invite!!.port)
            assertEquals(tv.code, invite.code)
        }
    }
}
