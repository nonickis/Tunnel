package com.dontpanicma.cfpicker.data

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Transfer of settings from the phone to the TV without a camera on the TV.
 *
 * The TV listens on the local network and shows a QR code with its address and
 * a one-time code. The phone scans that code, sends its backup over the same
 * Wi-Fi and the TV asks the owner to apply it. The QR carries only the address,
 * the data goes directly between the two devices.
 */
data class TvInvite(val host: String, val port: Int, val code: String)

/** Result of sending the settings to the TV, in words for the phone screen. */
data class TvPushResult(val ok: Boolean, val message: String)

object TvPair {

    /** First text of the pairing QR: `TUNNELTV:1|<host>|<port>|<code>`. */
    const val PREFIX = "TUNNELTV:"

    /** How long the one-time code of the TV stays valid. */
    const val CODE_TTL_MS = 180_000L

    /** Port the TV tries first; a free port is taken when it is busy. */
    const val DEFAULT_PORT = 47821

    /** Largest settings text one transfer may carry (a backup with pools fits many times). */
    const val MAX_PAYLOAD = 8 * 1024 * 1024

    fun encodeInvite(invite: TvInvite): String =
        PREFIX + "1|" + invite.host + "|" + invite.port + "|" + invite.code

    /** Reads a pairing code; null for any other QR text or a broken code. */
    fun readInvite(text: String): TvInvite? {
        val trimmed = text.trim()
        if (!trimmed.startsWith(PREFIX)) return null
        val parts = trimmed.removePrefix(PREFIX).split('|')
        if (parts.size != 4 || parts[0] != "1") return null
        val host = parts[1].trim()
        val port = parts[2].trim().toIntOrNull()
        val code = parts[3].trim()
        if (host.isEmpty() || port == null || port !in 1..65535 || code.isEmpty()) return null
        return TvInvite(host, port, code)
    }

    /**
     * Sends [payload] to the TV that showed [invite]. Runs on a worker thread:
     * call it from [kotlinx.coroutines.Dispatchers.IO].
     */
    fun send(
        host: String,
        port: Int,
        code: String,
        payload: String,
        connectTimeoutMs: Int = 4000,
        readTimeoutMs: Int = 25000,
    ): TvPushResult {
        val body = (code + "\n" + payload).toByteArray(Charsets.UTF_8)
        if (body.size > MAX_PAYLOAD) {
            return TvPushResult(false, "Слишком много данных для одной передачи (больше 8 МБ).")
        }
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), connectTimeoutMs)
                socket.soTimeout = readTimeoutMs
                val head = "POST /push HTTP/1.1\r\n" +
                    "Host: $host:$port\r\n" +
                    "Content-Type: text/plain; charset=utf-8\r\n" +
                    "Content-Length: ${body.size}\r\n" +
                    "Connection: close\r\n\r\n"
                val out = socket.getOutputStream()
                out.write(head.toByteArray(Charsets.ISO_8859_1))
                out.write(body)
                out.flush()
                val answer = String(socket.getInputStream().readBytes(), Charsets.UTF_8)
                val split = answer.indexOf("\r\n\r\n")
                val status = answer.substringBefore("\r\n")
                val text = (if (split >= 0) answer.substring(split + 4) else answer).trim()
                if (status.startsWith("HTTP/1.1 200")) {
                    TvPushResult(true, text.ifEmpty { "Данные отправлены на ТВ." })
                } else {
                    TvPushResult(false, text.ifEmpty { "ТВ отклонил данные." })
                }
            }
        } catch (e: SocketTimeoutException) {
            TvPushResult(false, "ТВ не ответил вовремя. Проверьте, что телефон и ТВ в одной сети Wi-Fi.")
        } catch (e: Throwable) {
            TvPushResult(false, "Не удалось связаться с ТВ. Проверьте, что телефон и ТВ в одной сети Wi-Fi.")
        }
    }

    /** Local IPv4 addresses of this device, the ones a phone in the same Wi-Fi can reach. */
    fun lanAddresses(): List<String> = runCatching {
        val all = ArrayList<Inet4Address>()
        val interfaces = NetworkInterface.getNetworkInterfaces() ?: return@runCatching emptyList()
        while (interfaces.hasMoreElements()) {
            val iface = interfaces.nextElement()
            if (!iface.isUp || iface.isLoopback) continue
            val addresses = iface.inetAddresses
            while (addresses.hasMoreElements()) {
                val address = addresses.nextElement() as? Inet4Address ?: continue
                if (address.isLoopbackAddress || address.isLinkLocalAddress) continue
                all += address
            }
        }
        all.sortedBy { if (it.isSiteLocalAddress) 0 else 1 }
            .mapNotNull { it.hostAddress }
            .filter { it.isNotEmpty() }
            .distinct()
    }.getOrDefault(emptyList())
}

/**
 * Small HTTP server on the TV: accepts one settings text from the phone while
 * the pairing screen is open, checks the one-time code and stops by itself.
 */
class TvPairServer(
    ttlMs: Long = TvPair.CODE_TTL_MS,
    private val preferredPort: Int = TvPair.DEFAULT_PORT,
    private val onReceived: (String) -> Unit = {},
) {
    private val random = SecureRandom()
    val code: String = (100000 + random.nextInt(900000)).toString()
    val expiresAt: Long = System.currentTimeMillis() + ttlMs

    @Volatile
    private var running = false
    private var server: ServerSocket? = null
    private val delivered = AtomicBoolean(false)

    var port: Int = 0
        private set

    /** Opens the port and starts waiting; false when no port could be opened. */
    fun start(): Boolean {
        if (running) return true
        val opened = runCatching { ServerSocket(preferredPort) }.getOrNull()
            ?: runCatching { ServerSocket(0) }.getOrNull()
            ?: return false
        server = opened
        port = opened.localPort
        running = true
        Thread({ acceptLoop(opened) }, "tunnel-tv-pair").apply {
            isDaemon = true
            start()
        }
        return true
    }

    fun stop() {
        running = false
        runCatching { server?.close() }
        server = null
    }

    /** Text for the QR code, or null when this device has no local network address. */
    fun inviteText(): String? {
        if (port <= 0) return null
        val host = TvPair.lanAddresses().firstOrNull() ?: return null
        return TvPair.encodeInvite(TvInvite(host, port, code))
    }

    private fun acceptLoop(socket: ServerSocket) {
        while (running) {
            val client = try {
                socket.accept()
            } catch (e: Throwable) {
                break
            }
            try {
                handle(client)
            } catch (_: Throwable) {
                // A broken request from one client must not stop the wait for the phone.
            } finally {
                runCatching { client.close() }
            }
        }
    }

    private fun handle(client: Socket) {
        client.soTimeout = 5000
        val input = BufferedInputStream(client.getInputStream())
        val out = client.getOutputStream()
        val head = readHead(input) ?: return
        val lines = head.split("\r\n", "\n")
        val request = lines.firstOrNull().orEmpty().split(" ")
        val method = request.getOrNull(0).orEmpty()
        val path = request.getOrNull(1).orEmpty().substringBefore('?')
        if (method != "POST" || path != "/push") {
            respond(out, 404, "Not Found", "ERR Это не адрес приёма данных.")
            return
        }
        val length = lines.drop(1)
            .firstOrNull { it.startsWith("Content-Length:", ignoreCase = true) }
            ?.substringAfter(':')
            ?.trim()
            ?.toIntOrNull()
            ?: 0
        if (length <= 0) {
            respond(out, 400, "Bad Request", "ERR Пустой запрос.")
            return
        }
        if (length > TvPair.MAX_PAYLOAD) {
            respond(out, 413, "Payload Too Large", "ERR Слишком много данных для одной передачи.")
            return
        }
        if (System.currentTimeMillis() > expiresAt || !running) {
            respond(out, 410, "Gone", "ERR Код устарел — нажмите «Обновить код» на телевизоре.")
            return
        }
        val body = readBody(input, length) ?: return
        val text = String(body, Charsets.UTF_8)
        val code = text.substringBefore('\n').trim()
        val payload = text.substringAfter('\n', "")
        if (code != this.code) {
            respond(out, 403, "Forbidden", "ERR Неверный код. Отсканируйте код на телевизоре заново.")
            return
        }
        if (payload.isBlank()) {
            respond(out, 400, "Bad Request", "ERR Пустой текст настроек.")
            return
        }
        if (!delivered.compareAndSet(false, true)) return
        respond(out, 200, "OK", "OK Данные приняты. Подтвердите загрузку на телевизоре.")
        stop()
        runCatching { onReceived(payload) }
    }

    /** Reads the request head up to the empty line; null when the client went away. */
    private fun readHead(input: InputStream): String? {
        val head = ByteArrayOutputStream()
        var tail = 0
        while (head.size() < MAX_HEAD) {
            val b = input.read()
            if (b < 0) return null
            head.write(b)
            tail = (tail shl 8) or b
            if (head.size() >= 4 && tail == 0x0D0A0D0A) {
                return head.toString(Charsets.ISO_8859_1.name())
            }
            if (head.size() >= 2 && (tail and 0xFFFF) == 0x0A0A) {
                return head.toString(Charsets.ISO_8859_1.name())
            }
        }
        return null
    }

    private fun readBody(input: InputStream, length: Int): ByteArray? {
        val body = ByteArray(length)
        var read = 0
        while (read < length) {
            val got = input.read(body, read, length - read)
            if (got < 0) return null
            read += got
        }
        return body
    }

    private fun respond(out: OutputStream, status: Int, reason: String, message: String) {
        val body = message.toByteArray(Charsets.UTF_8)
        val head = "HTTP/1.1 $status $reason\r\n" +
            "Content-Type: text/plain; charset=utf-8\r\n" +
            "Content-Length: ${body.size}\r\n" +
            "Connection: close\r\n\r\n"
        out.write(head.toByteArray(Charsets.ISO_8859_1))
        out.write(body)
        out.flush()
    }

    private companion object {
        const val MAX_HEAD = 16 * 1024
    }
}
