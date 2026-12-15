package com.dontpanicma.wap

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.SocketAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors

/**
 * A small DNS server on the phone itself, for the tunnel's resolver.
 *
 * The chain is slow: a name looked up through wap and the server costs a few
 * hundred milliseconds, and a page asks for many names at once. This server
 * answers from the phone's own resolver instead, which uses the wap APN and
 * never crosses the chain, so a lookup takes milliseconds. The app itself is
 * outside its own tunnel, so these lookups reach the operator directly.
 *
 * Only IPv4 answers are given on purpose: the wap chain carries IPv4 alone, and
 * an IPv6 answer would send an app into a connection that cannot work.
 *
 * When a name does not resolve here, the core goes on to its DoH servers, so a
 * name the operator blocks is still looked up through the chain.
 */
object DnsRelay {

    // Not 53 and not 5353: the phone uses 5353 for its own name service, and a
    // second listener on that port may be refused.
    const val PORT = 15353

    private const val TTL_MS = 120_000L
    // A failure is kept for a moment only: after the screen unlocks or the link
    // comes back the very same name must be asked again at once.
    private const val FAIL_MS = 3_000L
    private const val TYPE_A = 1
    private const val RCODE_OK = 0
    private const val RCODE_NXDOMAIN = 3

    /** One cached reply: address records, reply code and when it stops being used. */
    private data class Answer(val records: List<ByteArray>, val code: Int, val until: Long)

    private class Question(val name: String, val type: Int, val end: Int)

    private var socket: DatagramSocket? = null
    private val cache = ConcurrentHashMap<String, Answer>()

    /** Lookups block in the system resolver, so each one gets its own short thread. */
    private val pool = Executors.newCachedThreadPool { task ->
        Thread(task, "dns-relay-query").apply { isDaemon = true }
    }

    fun start() {
        if (socket != null) return
        val bound = runCatching {
            DatagramSocket(null).apply {
                reuseAddress = true
                bind(java.net.InetSocketAddress(InetAddress.getByName("127.0.0.1"), PORT))
            }
        }.getOrNull() ?: return
        socket = bound
        Thread({
            val buffer = ByteArray(2_048)
            while (!bound.isClosed) {
                val packet = DatagramPacket(buffer, buffer.size)
                if (runCatching { bound.receive(packet) }.isFailure) break
                // The buffer is reused, so the bytes must be copied before the next read.
                val query = packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
                val target = packet.socketAddress
                pool.execute { handle(bound, target, query) }
            }
        }, "dns-relay-reader").apply { isDaemon = true }.start()
    }

    fun stop() {
        socket?.let { runCatching { it.close() } }
        socket = null
        cache.clear()
    }

    fun isRunning(): Boolean = socket != null

    private fun handle(sock: DatagramSocket, target: SocketAddress, query: ByteArray) {
        val question = question(query) ?: return
        val now = System.currentTimeMillis()
        val key = "${question.type}|${question.name}"
        val cached = cache[key]
        // A known name is answered at once, even when its record is old. After a
        // sleep the phone may be slow to ask again, and a page must not wait for
        // that: the old record goes out now and is refreshed in the background.
        if (cached != null && cached.records.isNotEmpty()) {
            send(sock, target, reply(query, question, cached))
            if (cached.until <= now) pool.execute { refresh(question, key) }
            return
        }
        val answer = if (cached != null && cached.until > now) cached else lookup(question)
        cache[key] = answer
        send(sock, target, reply(query, question, answer))
    }

    /**
     * New answer for an old name. A failed look-up keeps the old record, so a
     * short loss of the link never leaves a name with nothing to answer.
     */
    private fun refresh(question: Question, key: String) {
        val answer = lookup(question)
        if (answer.records.isNotEmpty()) cache[key] = answer
    }

    private fun send(sock: DatagramSocket, target: SocketAddress, data: ByteArray) {
        runCatching { sock.send(DatagramPacket(data, data.size, target)) }
    }

    private fun lookup(question: Question): Answer {
        val failed = Answer(emptyList(), RCODE_OK, System.currentTimeMillis() + FAIL_MS)
        // An empty answer without an error code makes the app go on to IPv4.
        if (question.type != TYPE_A) return failed
        val addresses = runCatching { InetAddress.getAllByName(question.name) }.getOrNull()
            ?: return Answer(emptyList(), RCODE_NXDOMAIN, System.currentTimeMillis() + FAIL_MS)
        val records = addresses.filterIsInstance<Inet4Address>().map { it.address }
        return Answer(records, RCODE_OK, System.currentTimeMillis() + TTL_MS)
    }

    /** Reads the one question of a standard query packet; null for anything else. */
    private fun question(packet: ByteArray): Question? {
        if (packet.size < 17) return null
        if (u16(packet, 0) and 0x8000 != 0) return null
        if (u16(packet, 4) != 1) return null
        var at = 12
        val name = StringBuilder()
        while (at < packet.size) {
            val length = packet[at].toInt() and 0xff
            if (length == 0) {
                at++
                break
            }
            // A compressed name is not expected in a query and is not handled.
            if (length and 0xc0 != 0) return null
            if (at + 1 + length > packet.size) return null
            if (name.isNotEmpty()) name.append('.')
            name.append(String(packet, at + 1, length, Charsets.US_ASCII))
            at += 1 + length
        }
        if (name.isEmpty() || at + 4 > packet.size) return null
        return Question(name.toString(), u16(packet, at), at + 4)
    }

    private fun reply(query: ByteArray, question: Question, answer: Answer): ByteArray {
        val out = ByteArrayOutputStream()
        val header = query.copyOfRange(0, 12)
        // Answer bit, recursion available, the caller's own recursion-desired bit kept.
        header[2] = (0x80 or (header[2].toInt() and 0x01)).toByte()
        header[3] = (0x80 or answer.code).toByte()
        putU16(header, 6, answer.records.size)
        putU16(header, 8, 0)
        putU16(header, 10, 0)
        out.write(header)
        // The question is copied as it came in, without any extra records after it.
        out.write(query, 12, question.end - 12)
        answer.records.forEach { address ->
            out.write(0xc0)
            out.write(0x0c)
            putU16(out, question.type)
            putU16(out, 1)
            out.write(
                byteArrayOf(
                    ((TTL_MS / 1000) ushr 24).toByte(),
                    ((TTL_MS / 1000) ushr 16).toByte(),
                    ((TTL_MS / 1000) ushr 8).toByte(),
                    (TTL_MS / 1000).toByte(),
                ),
            )
            putU16(out, address.size)
            out.write(address)
        }
        return out.toByteArray()
    }

    private fun u16(packet: ByteArray, at: Int): Int =
        ((packet[at].toInt() and 0xff) shl 8) or (packet[at + 1].toInt() and 0xff)

    private fun putU16(target: ByteArray, at: Int, value: Int) {
        target[at] = (value ushr 8).toByte()
        target[at + 1] = value.toByte()
    }

    private fun putU16(target: ByteArrayOutputStream, value: Int) {
        target.write(value ushr 8)
        target.write(value and 0xff)
    }
}
