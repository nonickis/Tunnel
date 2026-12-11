package com.dontpanicma.cfpicker.data

import java.io.Closeable
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import kotlin.concurrent.thread

/**
 * A loopback TCP relay to one edge address over one chosen network.
 *
 * The scan proof runs inside the bundled core, and the core picks the system
 * default network. To prove an address over cellular the bytes have to leave from
 * this process, which does know how to use the cellular network: the core dials
 * 127.0.0.1, and this relay opens the real connection on the wanted network.
 */
class Relay(
    private val link: CellularLink?,
    private val host: String,
    private val port: Int,
) : Closeable {

    private val server = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
    val localPort: Int = server.localPort

    private val sockets = Collections.synchronizedList(ArrayList<Socket>())

    @Volatile
    private var closed = false

    private val acceptor = thread(name = "cf-relay-accept", isDaemon = true) {
        while (!closed) {
            val client = try {
                server.accept()
            } catch (error: Throwable) {
                break
            }
            sockets += client
            thread(name = "cf-relay-pump", isDaemon = true) { pump(client) }
        }
    }

    private fun pump(client: Socket) {
        var upstream: Socket? = null
        try {
            upstream = link?.socket(host, port, CONNECT_TIMEOUT_MS)
                ?: Socket().apply { connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS) }
            sockets += upstream

            // Dial response: upstream to client.
            val down = upstream
            thread(name = "cf-relay-down", isDaemon = true) {
                runCatching { down.getInputStream().copyTo(client.getOutputStream()) }
                runCatching { client.close() }
                runCatching { down.close() }
            }

            client.getInputStream().copyTo(upstream.getOutputStream())
        } catch (error: Throwable) {
            runCatching { client.close() }
            runCatching { upstream?.close() }
        }
    }

    override fun close() {
        closed = true
        runCatching { server.close() }
        runCatching { acceptor.interrupt() }
        synchronized(sockets) {
            sockets.forEach { socket -> runCatching { socket.close() } }
            sockets.clear()
        }
    }

    private companion object {
        const val CONNECT_TIMEOUT_MS = 5_000
    }
}
