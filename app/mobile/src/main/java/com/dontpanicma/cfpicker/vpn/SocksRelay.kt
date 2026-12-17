package com.dontpanicma.cfpicker.vpn

import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * A plain TCP relay between a fixed local port and an Xray inbound.
 *
 * The TUN is built once against one fixed port, so a switch of the core would
 * normally need the TUN to be rebuilt. With this relay the TUN keeps its port
 * and only the upstream side moves: a proven spare core is promoted, the target
 * is changed, and new connections take the new address at once. Old flows keep
 * their pipe until they close, so nothing is cut while they are still alive.
 *
 * The relay does not speak SOCKS: it copies bytes both ways, so the handshake
 * passes through untouched.
 */
class SocksRelay(private val listenPort: Int) {

    /** SOCKS port of the core that new connections must reach. */
    @Volatile
    var targetPort: Int = 0

    private var server: ServerSocket? = null

    @Volatile
    private var running = false

    /** Flows open right now: how many connections hang on the core at an outage. */
    private val flows = java.util.concurrent.atomic.AtomicInteger(0)

    private var thread: Thread? = null

    /** Binds the port and starts accepting. False when the port is not free. */
    fun start(target: Int): Boolean {
        targetPort = target
        return try {
            server = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress("127.0.0.1", listenPort))
            }
            running = true
            thread = Thread({ acceptLoop() }, "socks-relay-$listenPort").apply {
                isDaemon = true
                start()
            }
            true
        } catch (error: Throwable) {
            stop()
            false
        }
    }

    fun isRunning(): Boolean = running

    /** Live flows, for the drop log. */
    fun liveFlows(): Int = flows.get()

    fun stop() {
        running = false
        runCatching { server?.close() }
        server = null
        thread = null
    }

    private fun acceptLoop() {
        val socket = server ?: return
        while (running) {
            val client = try {
                socket.accept()
            } catch (error: Throwable) {
                break
            }
            val upstreamPort = targetPort
            if (upstreamPort <= 0) {
                runCatching { client.close() }
                continue
            }
            Thread({ pipe(client, upstreamPort) }, "relay-flow").apply {
                isDaemon = true
                start()
            }
        }
    }

    private fun pipe(client: Socket, upstreamPort: Int) {
        val upstream = try {
            Socket().apply {
                connect(InetSocketAddress("127.0.0.1", upstreamPort), CONNECT_TIMEOUT_MS)
            }
        } catch (error: Throwable) {
            runCatching { client.close() }
            return
        }
        flows.incrementAndGet()
        try {
            val up = Thread { copy(client, upstream) }.apply { isDaemon = true; start() }
            copy(upstream, client)
            runCatching { up.join(1_000) }
        } finally {
            flows.decrementAndGet()
            runCatching { client.close() }
            runCatching { upstream.close() }
        }
    }

    private fun copy(from: Socket, to: Socket) {
        try {
            val input = from.getInputStream()
            val output = to.getOutputStream()
            val buffer = ByteArray(16 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                output.write(buffer, 0, read)
                output.flush()
            }
        } catch (error: Throwable) {
            // One side closed: the other one is closed by the caller.
        } finally {
            runCatching { to.shutdownOutput() }
        }
    }

    companion object {
        /** Port the TUN aims at; it never changes while the tunnel lives. */
        const val RELAY_PORT = 10805

        private const val CONNECT_TIMEOUT_MS = 5_000
    }
}
