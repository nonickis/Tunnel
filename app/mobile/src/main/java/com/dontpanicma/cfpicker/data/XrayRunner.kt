package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.util.concurrent.TimeUnit

/** Result of a real request that went through the tunnel. */
data class TraceResult(
    val ok: Boolean,
    val exitIp: String?,
    val colo: String?,
    val latencyMs: Long,
    val message: String,
    /** Measured download speed in kbit/s; 0 when it was not measured. */
    val speedKbps: Long = 0,
)

/**
 * Owns the Xray process.
 *
 * The core ships in the APK as a native library (that is the only place Android
 * lets us keep an executable) and is started from the read-only library
 * directory with a generated config, so every protocol and transport is exactly
 * what the upstream core supports.
 */
class XrayRunner(private val context: Context) {

    var status by mutableStateOf("Отключено")
        private set

    var running by mutableStateOf(false)
        private set

    var lastTrace by mutableStateOf<TraceResult?>(null)
        private set

    var socksPort by mutableStateOf(DEFAULT_PORT)
        private set

    private var process: Process? = null

    /** Starts the core for [profile] and waits until its SOCKS port accepts. */
    suspend fun start(profile: Profile, port: Int = DEFAULT_PORT): String? = withContext(Dispatchers.IO) {
        stopInternal()

        val binary = try {
            coreBinary()
        } catch (error: Throwable) {
            running = false
            status = "Ядро недоступно: ${error.message}"
            return@withContext error.message ?: "ядро недоступно"
        }

        socksPort = port
        val configFile = File(context.filesDir, "xray-config.json")
        val logFile = File(context.filesDir, "xray.log")
        configFile.writeText(
            XrayConfig.build(profile, port, logFile.absolutePath, fragment = AntiDpi.shared(context).fragment()),
        )

        val started = try {
            ProcessBuilder(binary.absolutePath, "run", "-c", configFile.absolutePath)
                .redirectErrorStream(true)
                .redirectOutput(logFile)
                .start()
        } catch (error: Throwable) {
            running = false
            status = "Ядро не запустилось: ${error.message}"
            return@withContext error.message ?: "ядро не запустилось"
        }
        process = started

        if (!waitForPort(started, port, READY_TIMEOUT_MS)) {
            val tail = runCatching { logFile.readText().takeLast(700) }.getOrDefault("")
            stopInternal()
            status = "Ядро не подняло SOCKS за ${READY_TIMEOUT_MS / 1000} с"
            return@withContext tail.ifEmpty { "ядро не подняло SOCKS-порт" }
        }

        running = true
        status = "Ядро работает · SOCKS 127.0.0.1:$port · ${profile.summary}"
        null
    }

    /**
     * One-shot probe used by the picker: starts the core on its own port, asks
     * the tunnel for a trace, stops it. UI state is left untouched so a scan run
     * does not fight with the "Подключение" screen.
     */
    suspend fun probe(
        profile: Profile,
        port: Int = PROBE_PORT,
        speedProbe: Boolean = false,
        deepSpeed: Boolean = false,
    ): TraceResult = withContext(Dispatchers.IO) {
        val binary = try {
            coreBinary()
        } catch (error: Throwable) {
            return@withContext TraceResult(false, null, null, 0, error.message ?: "ядро недоступно")
        }

        // One probe per worker runs at a time, so the port keeps the files apart.
        val configFile = File(context.filesDir, "probe-$port.json")
        val logFile = File(context.filesDir, "probe-$port.log")
        // Probes talk to untrusted candidates: keep the core verbose so a failed
        // dial shows the reason instead of a bare timeout.
        configFile.writeText(
            XrayConfig.build(
                profile,
                port,
                logFile.absolutePath,
                logLevel = "info",
                fragment = AntiDpi.shared(context).fragment(),
            ),
        )

        val started = try {
            ProcessBuilder(binary.absolutePath, "run", "-c", configFile.absolutePath)
                .redirectErrorStream(true)
                .redirectOutput(logFile)
                .start()
        } catch (error: Throwable) {
            return@withContext TraceResult(false, null, null, 0, "ядро не запустилось: ${error.message}")
        }

        try {
            if (!waitForPort(started, port, PROBE_READY_TIMEOUT_MS)) {
                val tail = runCatching { logFile.readText().takeLast(300) }.getOrDefault("")
                return@withContext TraceResult(
                    false, null, null, 0,
                    tail.ifEmpty { "ядро не подняло SOCKS на порту $port" },
                )
            }
            val trace = traceVia(port, PROBE_REQUEST_TIMEOUT_MS)
            // Only an address that already answered earns the extra download: a
            // dead dial costs nothing, and a scan would otherwise waste traffic.
            if (!trace.ok || !speedProbe) {
                trace
            } else {
                trace.copy(speedKbps = if (deepSpeed) measureSpeed(port) else downloadSpeed(port))
            }
        } finally {
            started.destroy()
            if (!started.waitFor(2, TimeUnit.SECONDS)) started.destroyForcibly()
        }
    }

    fun stop() {
        stopInternal()
        status = "Отключено"
    }

    /**
     * Download speed through a running core, in kbit/s; 0 when it did not answer.
     *
     * A fixed amount is read while the clock is capped, so a fast link is not
     * measured longer than a slow one. The handshake is left out of the clock,
     * but the first slow packets are not, so it still reads lower than a plain
     * speed test: it compares one address with another, it is not a marketing
     * figure.
     */
    fun downloadSpeed(
        port: Int,
        budgetMs: Long = SPEED_BUDGET_MS,
        capBytes: Int = SPEED_CAP_BYTES,
    ): Long = transfer(port, budgetMs, capBytes)?.kbps ?: 0L

    /** One speed read. [full] means the whole [capBytes] arrived before the clock. */
    private class Transfer(val kbps: Long, val full: Boolean)

    /**
     * The clock starts at the first byte of the body, not at the TCP and TLS
     * handshake: a 400 ms handshake on a 300 Mbit/s link would otherwise turn a
     * 600 KB read into a "9 Mbit/s" figure.
     */
    private fun transfer(port: Int, budgetMs: Long, capBytes: Int): Transfer? {
        val started = System.nanoTime()
        var firstAt = 0L
        var bytes = 0L
        var full = false
        var connection: HttpURLConnection? = null
        return try {
            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
            connection = (URL("$SPEED_URL?bytes=$capBytes").openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = SPEED_TIMEOUT_MS
                readTimeout = SPEED_TIMEOUT_MS
                instanceFollowRedirects = true
            }
            if (connection.responseCode !in 200..299) return null
            connection.inputStream.use { input ->
                val buffer = ByteArray(16 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    if (firstAt == 0L) firstAt = System.nanoTime()
                    bytes += read
                    if (bytes >= capBytes) {
                        full = true
                        break
                    }
                    if ((System.nanoTime() - started) / 1_000_000 >= budgetMs && bytes >= SPEED_MIN_BYTES) break
                }
            }
            val span = if (firstAt > 0L) (System.nanoTime() - firstAt) / 1_000_000 else 0L
            if (bytes < SPEED_MIN_BYTES || span <= 0L) null else Transfer(bytes * 8L / span, full)
        } catch (error: Throwable) {
            null
        } finally {
            runCatching { connection?.disconnect() }
        }
    }

    /**
     * Speed of one address in kbit/s, in two reads.
     *
     * The first read is small, so a slow or dead address costs almost nothing.
     * Such a read is over before TCP reaches full speed: it cannot tell 60 Mbit/s
     * from 300. So a second, bigger read is spent whenever the small one brought
     * the whole 600 KB at a usable rate. Only a link that could not finish the
     * small read skips it: there the small figure already is the real one.
     */
    fun measureSpeed(port: Int): Long {
        val small = transfer(port, SPEED_BUDGET_MS, SPEED_CAP_BYTES) ?: return 0L
        // The small read cannot show the channel: 600 KB is 4.8 Mbit and TCP is
        // still ramping up, so a 300 Mbit/s link is measured at about 9 Mbit/s
        // here. The proof of a slow link is that it could not deliver the whole
        // 600 KB in time, not the figure itself.
        if (!small.full || small.kbps < SPEED_FAST_KBPS) return small.kbps
        val big = transfer(port, SPEED_BIG_BUDGET_MS, SPEED_BIG_CAP_BYTES)
        return if (big != null && big.kbps > 0) big.kbps else small.kbps
    }

    /** Real end-to-end check of the running tunnel: HTTPS request, read the exit IP. */
    suspend fun trace(): TraceResult = withContext(Dispatchers.IO) {
        val result = traceVia(socksPort)
        lastTrace = result
        status = if (result.ok) {
            "Туннель работает · выход ${result.exitIp}"
        } else {
            "Проверка не прошла · ${result.message}"
        }
        result
    }

    private fun traceVia(port: Int, timeoutMs: Int = REQUEST_TIMEOUT_MS): TraceResult {
        val started = System.currentTimeMillis()
        return try {
            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
            val connection = (URL(TRACE_URL).openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = true
            }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val body = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            connection.disconnect()

            val fields = body.lineSequence()
                .mapNotNull { line ->
                    val split = line.indexOf('=')
                    if (split > 0) line.substring(0, split) to line.substring(split + 1) else null
                }
                .toMap()

            val exitIp = fields["ip"]
            val ok = code == 200 && !exitIp.isNullOrEmpty()
            TraceResult(
                ok = ok,
                exitIp = exitIp,
                colo = fields["colo"],
                latencyMs = System.currentTimeMillis() - started,
                message = if (ok) "HTTP $code" else "HTTP $code · ${body.take(160)}",
            )
        } catch (error: Throwable) {
            TraceResult(
                ok = false,
                exitIp = null,
                colo = null,
                latencyMs = System.currentTimeMillis() - started,
                message = "${error.javaClass.simpleName}: ${error.message.orEmpty()}".trim(),
            )
        }
    }

    private fun stopInternal() {
        process?.let { proc ->
            proc.destroy()
            if (!proc.waitFor(2, TimeUnit.SECONDS)) proc.destroyForcibly()
        }
        process = null
        running = false
    }

    /**
     * Android 10+ refuses to execute anything from the app's writable data dir
     * (SELinux W^X), so the core must run from the read-only native library
     * directory where the APK unpacked it.
     */
    private fun coreBinary(): File {
        val packaged = File(context.applicationInfo.nativeLibraryDir, BINARY_NAME)
        if (packaged.exists() && packaged.length() > MIN_BINARY_BYTES) {
            File(context.filesDir, "xray").takeIf { it.exists() }?.delete()
            return packaged
        }
        throw IllegalStateException("в APK нет ядра Xray для этой архитектуры")
    }

    private fun waitForPort(proc: Process, port: Int, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (!proc.isAlive) return false
            runCatching { Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 250) } }
                .onSuccess { return true }
            Thread.sleep(150)
        }
        return false
    }

    companion object {
        /**
         * One runner per process: the UI and the Quick Settings tile both drive
         * the same Xray child, so a second instance cannot fight over the port.
         */
        private var shared: XrayRunner? = null

        fun shared(context: Context): XrayRunner =
            shared ?: XrayRunner(context.applicationContext).also { shared = it }

        const val DEFAULT_PORT = 10808
        const val PROBE_PORT = 10820

        private const val BINARY_NAME = "libxray.so"
        private const val TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
        private const val READY_TIMEOUT_MS = 12_000L
        private const val PROBE_READY_TIMEOUT_MS = 6_000L
        private const val REQUEST_TIMEOUT_MS = 12_000
        private const val PROBE_REQUEST_TIMEOUT_MS = 3_000
        private const val MIN_BINARY_BYTES = 1_000_000L

        /** A Cloudflare endpoint that returns as many bytes as asked for. */
        private const val SPEED_URL = "https://speed.cloudflare.com/__down"

        /** Most bytes one measurement may read, so a fast link does not burn data. */
        const val SPEED_CAP_BYTES = 600_000

        /**
         * Read size of the second pass. 600 KB is 4.8 Mbit: on 300 Mbit/s that is
         * 20 ms, all handshake and no throughput. 10 MB shows the real channel.
         */
        private const val SPEED_BIG_CAP_BYTES = 10_000_000

        /** Below this the small read is already the answer; no second read is spent. */
        private const val SPEED_FAST_KBPS = 4_000L
        private const val SPEED_BIG_BUDGET_MS = 8_000L

        /** Below this many bytes the result says nothing and is thrown away. */
        private const val SPEED_MIN_BYTES = 24_000
        private const val SPEED_BUDGET_MS = 4_000L
        private const val SPEED_TIMEOUT_MS = 8_000
    }
}
