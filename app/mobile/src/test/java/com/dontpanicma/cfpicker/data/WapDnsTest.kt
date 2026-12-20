package com.dontpanicma.cfpicker.data

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayOutputStream

class WapDnsTest {

    private fun query(name: String, type: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0))
        name.split('.').forEach { label ->
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0)
        out.write(byteArrayOf(0, type.toByte(), 0, 1))
        return out.toByteArray()
    }

    @Test
    fun parsesStandardQuery() {
        val packet = query("example.com", 1)
        val parsed = WapDns.question(packet)
        assertNotNull(parsed)
        assertEquals("example.com", parsed!!.name)
        assertEquals(1, parsed.type)
        assertEquals(packet.size, parsed.end)
    }

    @Test
    fun parsesOtherQueryTypes() {
        val parsed = WapDns.question(query("a.b.example.org", 28))
        assertEquals("a.b.example.org", parsed?.name)
        assertEquals(28, parsed?.type)
    }

    @Test
    fun rejectsBrokenPackets() {
        assertNull(WapDns.question(ByteArray(8)))
        assertNull(WapDns.question(byteArrayOf(0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1)))
        // A response packet is not a question for this server.
        val response = query("example.com", 1).also { it[2] = 0x81.toByte() }
        assertNull(WapDns.question(response))
    }

    @Test
    fun buildsAnswerWithAddressRecord() {
        val packet = query("example.com", 1)
        val parsed = WapDns.question(packet)!!
        val ip = byteArrayOf(93, 184.toByte(), 216.toByte(), 34)
        val answer = WapDns.Answer(listOf(ip), 0, 1_000L)
        val reply = WapDns.reply(packet, parsed, answer)

        assertEquals(0x12, reply[0].toInt() and 0xff)
        assertEquals(0x34, reply[1].toInt() and 0xff)
        assertEquals(0x81, reply[2].toInt() and 0xff)
        assertEquals(0x80, reply[3].toInt() and 0xff)
        // One answer record.
        assertEquals(0, reply[6].toInt() and 0xff)
        assertEquals(1, reply[7].toInt() and 0xff)
        // Record starts after the header and the echoed question.
        val at = 12 + (parsed.end - 12)
        assertEquals(0xc0, reply[at].toInt() and 0xff)
        assertEquals(0x0c, reply[at + 1].toInt() and 0xff)
        assertEquals(0, reply[at + 2].toInt() and 0xff)
        assertEquals(1, reply[at + 3].toInt() and 0xff)
        assertEquals(120, reply[at + 9].toInt() and 0xff)
        assertArrayEquals(ip, reply.copyOfRange(reply.size - 4, reply.size))
    }

    @Test
    fun emptyAnswerKeepsErrorCode() {
        val packet = query("missing.example", 1)
        val parsed = WapDns.question(packet)!!
        val reply = WapDns.reply(packet, parsed, WapDns.Answer(emptyList(), 3, 1_000L))
        assertEquals(0x83, reply[3].toInt() and 0xff)
        assertEquals(0, reply[7].toInt() and 0xff)
        assertEquals(parsed.end, reply.size)
    }
}
