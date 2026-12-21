package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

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

    /**
     * Called with the new SOCKS port whenever the live core moves. The VPN
     * service uses it to point its relay at the core at once, without a gap.
     */
    var onPortChanged: ((Int) -> Unit)? = null

    /** PID of the live core, or -1 when no core is running. For the log. */
    fun corePid(): Long {
        val proc = process?.takeIf { it.isAlive } ?: return -1L
        // pid() is not in the compile SDK: ask the running class instead.
        return runCatching { proc.javaClass.getMethod("pid").invoke(proc) as Long }.getOrDefault(-1L)
    }

    private var process: Process? = null

    /** Second core, proven in the background and promoted when a switch is needed. */
    private var spareProcess: Process? = null
    private var sparePort = 0

    /** One-shot cores of the stability run, keyed by their own SOCKS port. */
    private val probeCores = HashMap<Int, Process>()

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
        onPortChanged?.invoke(port)
        val configFile = File(context.filesDir, "xray-config.json")
        val logFile = File(context.filesDir, "xray.log")
        // A profile may carry {hwid} in its path: resolve it for this device.
        val target = Hwid.fill(profile, Hwid.value(context))
        configFile.writeText(
            XrayConfig.build(
                target,
                port,
                logFile.absolutePath,
                fragment = AntiDpi.shared(context).fragment(),
                blockAds = Ads.shared(context).enabled,
                route = RuDirect.shared(context).route,
                // The VPN points apps at this HTTP proxy, so they skip the
                // operator's APN proxy and enter the core.
                httpPort = port + 1,
            ),
        )

        copyGeoFile()
        // geoip:ru is a routing rule of the config, so the data must be readable.
        val started = try {
            ProcessBuilder(binary.absolutePath, "run", "-c", configFile.absolutePath)
                .directory(context.filesDir)
                .also { it.environment()["XRAY_LOCATION_ASSET"] = context.filesDir.absolutePath }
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
        timeoutMs: Int = PROBE_REQUEST_TIMEOUT_MS,
        fragment: Fragment? = AntiDpi.shared(context).fragment(),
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
        val target = Hwid.fill(profile, Hwid.value(context))
        configFile.writeText(
            XrayConfig.build(
                target,
                port,
                logFile.absolutePath,
                logLevel = "info",
                fragment = fragment,
                blockAds = Ads.shared(context).enabled,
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
            val trace = traceVia(port, timeoutMs)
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

    /**
     * One-shot probe through the wap chain: the operator proxy in front of
     * [profile]. In WAP mode the phone has no direct route, so a group check
     * must dial the server the same way the chain does.
     */
    suspend fun probeWap(
        profile: Profile,
        port: Int = PROBE_PORT,
        speedProbe: Boolean = false,
    ): TraceResult = withContext(Dispatchers.IO) {
        val binary = try {
            coreBinary()
        } catch (error: Throwable) {
            return@withContext TraceResult(false, null, null, 0, error.message ?: "ядро недоступно")
        }
        val configFile = File(context.filesDir, "probe-wap-$port.json")
        val logFile = File(context.filesDir, "probe-wap-$port.log")
        val plan = WapPlan(
            ru = profile,
            abroad = profile,
            ruDomains = emptyList(),
            abroadDomains = emptyList(),
            blockAds = false,
        )
        configFile.writeText(WapChain.config(plan, logFile.absolutePath, port))
        copyGeoFile()
        val started = try {
            ProcessBuilder(binary.absolutePath, "run", "-c", configFile.absolutePath)
                .directory(context.filesDir)
                .also { it.environment()["XRAY_LOCATION_ASSET"] = context.filesDir.absolutePath }
                .redirectErrorStream(true)
                .redirectOutput(logFile)
                .start()
        } catch (error: Throwable) {
            return@withContext TraceResult(false, null, null, 0, "ядро не запустилось: ${error.message}")
        }
        try {
            if (!waitForPort(started, port, READY_TIMEOUT_MS)) {
                val tail = runCatching { logFile.readText().takeLast(300) }.getOrDefault("")
                return@withContext TraceResult(
                    false, null, null, 0,
                    tail.ifEmpty { "ядро не подняло SOCKS на порту $port" },
                )
            }
            val trace = traceVia(port, WAP_PROBE_REQUEST_TIMEOUT_MS)
            if (!trace.ok || !speedProbe) {
                trace
            } else {
                trace.copy(speedKbps = downloadSpeed(port))
            }
        } finally {
            started.destroy()
            if (!started.waitFor(2, TimeUnit.SECONDS)) started.destroyForcibly()
        }
    }

    /**
     * Starts the core for the wap chain: two profiles, the operator proxy and
     * the local DNS server in one config. Waits until its SOCKS port accepts.
     */
    suspend fun startWap(plan: WapPlan, port: Int = DEFAULT_PORT): String? = withContext(Dispatchers.IO) {
        stopInternal()
        val binary = try {
            coreBinary()
        } catch (error: Throwable) {
            running = false
            status = "Ядро недоступно: ${error.message}"
            return@withContext error.message ?: "ядро недоступно"
        }

        socksPort = port
        onPortChanged?.invoke(port)
        val configFile = File(context.filesDir, "xray-config.json")
        // Kept out of the private folder so adb can read it on a phone without
        // root: a chain failure is impossible to see any other way.
        val logFile = File(context.getExternalFilesDir(null) ?: context.filesDir, "xray-wap.log")
        // The VPN points apps at this HTTP proxy, so they skip the operator's
        // APN proxy and enter the chain.
        configFile.writeText(WapChain.config(plan, logFile.absolutePath, port, port + 1))
        // The country data ships in assets; the core reads it from a folder it may open.
        copyGeoFile()

        val started = try {
            ProcessBuilder(binary.absolutePath, "run", "-c", configFile.absolutePath)
                .directory(context.filesDir)
                .also { it.environment()["XRAY_LOCATION_ASSET"] = context.filesDir.absolutePath }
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
        status = "Ядро работает · wap → ${plan.abroad.name}"
        null
    }

    /** Last lines of the wap chain log, for the screen when a check fails. */
    fun wapLogTail(chars: Int = 300): String = runCatching {
        File(context.getExternalFilesDir(null) ?: context.filesDir, "xray-wap.log")
            .readText().takeLast(chars).lines().joinToString(" ")
    }.getOrDefault("")

    /** Puts the country data where the core looks for it. */
    private fun copyGeoFile() {
        val target = File(context.filesDir, "geoip.dat")
        runCatching {
            context.assets.open("geoip.dat").use { input ->
                target.outputStream().use { input.copyTo(it) }
            }
        }
    }

    fun stop() {
        stopInternal()
        stopSpare()
        status = "Отключено"
    }

    /** Real check through any running port, e.g. to prove a spare core. */
    suspend fun traceOn(port: Int, timeoutMs: Int = PROBE_REQUEST_TIMEOUT_MS): TraceResult =
        withContext(Dispatchers.IO) { traceVia(port, timeoutMs) }

    /**
     * Starts a core for one stability worker and keeps it alive for the whole
     * series of probes. Returns null on success or the error text.
     */
    suspend fun startProbeCore(
        profile: Profile,
        port: Int,
        tag: String = "stability",
        fragment: Fragment? = AntiDpi.shared(context).fragment(),
    ): String? =
        withContext(Dispatchers.IO) {
            stopProbeCore(port)
            val binary = try {
                coreBinary()
            } catch (error: Throwable) {
                return@withContext error.message ?: "ядро недоступно"
            }
            val configFile = File(context.filesDir, "$tag-$port.json")
            val logFile = File(context.filesDir, "$tag-$port.log")
            val target = Hwid.fill(profile, Hwid.value(context))
            configFile.writeText(
                XrayConfig.build(
                    target,
                    port,
                    logFile.absolutePath,
                    logLevel = "info",
                    fragment = fragment,
                    blockAds = Ads.shared(context).enabled,
                ),
            )
            val started = try {
                ProcessBuilder(binary.absolutePath, "run", "-c", configFile.absolutePath)
                    .redirectErrorStream(true)
                    .redirectOutput(logFile)
                    .start()
            } catch (error: Throwable) {
                return@withContext error.message ?: "ядро не запустилось"
            }
            if (!waitForPort(started, port, PROBE_READY_TIMEOUT_MS)) {
                runCatching { started.destroyForcibly() }
                val tail = runCatching { logFile.readText().takeLast(300) }.getOrDefault("")
                return@withContext tail.ifEmpty { "ядро не подняло SOCKS на порту $port" }
            }
            synchronized(probeCores) { probeCores[port] = started }
            null
        }

    /** Name of the anti-DPI rule the live core uses now. */
    fun dpiKey(): String = AntiDpi.shared(context).key()

    /**
     * Starts one-shot core with an explicit DPI rule, for the strategy tester.
     * Returns null on success or the error text.
     */
    suspend fun startStrategyCore(profile: Profile, port: Int, fragment: Fragment?): String? =
        withContext(Dispatchers.IO) {
            stopProbeCore(port)
            val binary = try {
                coreBinary()
            } catch (error: Throwable) {
                return@withContext error.message ?: "ядро недоступно"
            }
            val configFile = File(context.filesDir, "strategy-$port.json")
            val logFile = File(context.filesDir, "strategy-$port.log")
            val target = Hwid.fill(profile, Hwid.value(context))
            configFile.writeText(
                XrayConfig.build(
                    target,
                    port,
                    logFile.absolutePath,
                    logLevel = "info",
                    fragment = fragment,
                    blockAds = false,
                ),
            )
            val started = try {
                ProcessBuilder(binary.absolutePath, "run", "-c", configFile.absolutePath)
                    .redirectErrorStream(true)
                    .redirectOutput(logFile)
                    .start()
            } catch (error: Throwable) {
                return@withContext error.message ?: "ядро не запустилось"
            }
            if (!waitForPort(started, port, PROBE_READY_TIMEOUT_MS)) {
                runCatching { started.destroyForcibly() }
                val tail = runCatching { logFile.readText().takeLast(300) }.getOrDefault("")
                return@withContext tail.ifEmpty { "ядро не подняло SOCKS на порту $port" }
            }
            synchronized(probeCores) { probeCores[port] = started }
            null
        }

    /** Stops the one-shot core of a stability worker. */
    fun stopProbeCore(port: Int) {
        val proc = synchronized(probeCores) { probeCores.remove(port) }
        proc?.let { runCatching { it.destroy() } }
        if (proc != null && runCatching { proc.waitFor(1, TimeUnit.SECONDS) }.getOrDefault(false) == false) {
            runCatching { proc.destroyForcibly() }
        }
    }

    /** A TLS keep-alive connection used to check that an idle stream survives. */
    class IdleChannel internal constructor(
        private val ssl: SSLSocket,
        private val input: BufferedInputStream,
        private val output: OutputStream,
        private val host: String,
    ) {
        /** Sends one small request; true when the same connection still answers. */
        fun stillAlive(): Boolean = headRequest(output, input, host)

        fun close() {
            runCatching { ssl.close() }
        }
    }

    /**
     * Opens a TLS connection through the tunnel and makes sure it answers once
     * before the caller leaves it idle.
     */
    fun openIdleChannel(port: Int): IdleChannel? {
        val host = "www.cloudflare.com"
        return try {
            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
            val plain = Socket(proxy)
            plain.connect(InetSocketAddress(host, 443), 8000)
            plain.soTimeout = 8000
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(plain, host, 443, true) as SSLSocket
            ssl.soTimeout = 8000
            ssl.startHandshake()
            val input = BufferedInputStream(ssl.inputStream)
            val output = ssl.outputStream
            if (!headRequest(output, input, host)) {
                runCatching { ssl.close() }
                return null
            }
            IdleChannel(ssl, input, output, host)
        } catch (error: Throwable) {
            null
        }
    }



    /**
     * Starts a second core on its own port while the live one keeps working, so
     * a rotation has nothing left to wait for: the proven spare is promoted at
     * once and the TUN never sees a missing SOCKS port.
     */
    suspend fun startSpare(profile: Profile, port: Int): String? = withContext(Dispatchers.IO) {
        stopSpare()
        val binary = try {
            coreBinary()
        } catch (error: Throwable) {
            return@withContext error.message ?: "ядро недоступно"
        }
        val configFile = File(context.filesDir, "spare-$port.json")
        val logFile = File(context.filesDir, "spare-$port.log")
        val target = Hwid.fill(profile, Hwid.value(context))
        configFile.writeText(
            XrayConfig.build(
                target,
                port,
                logFile.absolutePath,
                fragment = AntiDpi.shared(context).fragment(),
                blockAds = Ads.shared(context).enabled,
                route = RuDirect.shared(context).route,
                // Kept in step with the live core, so a promotion needs no
                // restart of the VPN HTTP proxy.
                httpPort = port + 1,
            ),
        )
        copyGeoFile()
        val started = try {
            ProcessBuilder(binary.absolutePath, "run", "-c", configFile.absolutePath)
                .directory(context.filesDir)
                .also { it.environment()["XRAY_LOCATION_ASSET"] = context.filesDir.absolutePath }
                .redirectErrorStream(true)
                .redirectOutput(logFile)
                .start()
        } catch (error: Throwable) {
            return@withContext error.message ?: "ядро не запустилось"
        }
        if (!waitForPort(started, port, PROBE_READY_TIMEOUT_MS)) {
            runCatching { started.destroy() }
            val tail = runCatching { logFile.readText().takeLast(400) }.getOrDefault("")
            return@withContext tail.ifEmpty { "ядро не подняло SOCKS-порт" }
        }
        spareProcess = started
        sparePort = port
        null
    }

    fun stopSpare() {
        spareProcess?.let { proc ->
            proc.destroy()
            if (!proc.waitFor(2, TimeUnit.SECONDS)) proc.destroyForcibly()
        }
        spareProcess = null
        sparePort = 0
    }

    /**
     * Makes the spare core the live one and returns its SOCKS port, or null when
     * it is not running. The old core is stopped at the last moment.
     */
    fun promoteSpare(): Int? {
        val proc = spareProcess ?: return null
        if (!proc.isAlive) {
            stopSpare()
            return null
        }
        stopInternal()
        // The promoted core still writes to the spare log; give that file the
        // live name, so a drop reads the running core and the next spare
        // starts with a fresh file.
        runCatching {
            File(context.filesDir, "spare-$sparePort.log")
                .renameTo(File(context.filesDir, "xray.log"))
        }
        process = proc
        socksPort = sparePort
        onPortChanged?.invoke(socksPort)
        spareProcess = null
        sparePort = 0
        running = true
        status = "Ядро работает · SOCKS 127.0.0.1:$socksPort"
        return socksPort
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

    /**
     * True only if a fresh connection through [port] carried [capBytes] in
     * [budgetMs]. A Cloudflare path that the network freezes after about 25
     * packets fails here even though a tiny trace request still passes.
     */
    fun canCarryData(
        port: Int,
        capBytes: Int = CARRY_PROBE_BYTES,
        budgetMs: Long = CARRY_PROBE_BUDGET_MS,
    ): Boolean = transfer(port, budgetMs, capBytes, minBytes = capBytes)?.full == true

    /** One speed read. [full] means the whole [capBytes] arrived before the clock. */
    private class Transfer(val kbps: Long, val full: Boolean)

    /**
     * The clock starts at the first byte of the body, not at the TCP and TLS
     * handshake: a 400 ms handshake on a 300 Mbit/s link would otherwise turn a
     * 600 KB read into a "9 Mbit/s" figure.
     */
    private fun transfer(
        port: Int,
        budgetMs: Long,
        capBytes: Int,
        minBytes: Int = SPEED_MIN_BYTES,
    ): Transfer? {
        val started = System.nanoTime()
        var firstAt = 0L
        var bytes = 0L
        var lastAt = 0L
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
                    val nowAt = System.nanoTime()
                    if (lastAt != 0L && (nowAt - lastAt) / 1_000_000 >= STALL_GAP_MS) return null
                    lastAt = nowAt
                    if (firstAt == 0L) firstAt = nowAt
                    bytes += read
                    if (bytes >= capBytes) {
                        full = true
                        break
                    }
                    if ((System.nanoTime() - started) / 1_000_000 >= budgetMs && bytes >= minBytes) break
                }
            }
            val span = if (firstAt > 0L) (System.nanoTime() - firstAt) / 1_000_000 else 0L
            if (bytes < minBytes || span <= 0L) null else Transfer(bytes * 8L / span, full)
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
        /** The wap chain adds the operator hop, so its probe waits longer. */
        private const val WAP_PROBE_REQUEST_TIMEOUT_MS = 10_000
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
        /**
         * Smallest read that still counts, in bytes. A network that freezes a
         * Cloudflare path passes only about 16-24 KB on one connection, so a
         * lower bar let a frozen address look like a slow but working one.
         */
        private const val SPEED_MIN_BYTES = 200_000

        /** A pause between two reads longer than this means the path froze. */
        private const val STALL_GAP_MS = 2_000L

        /** Size and time of the short "can this path carry data" probe. */
        private const val CARRY_PROBE_BYTES = 80_000
        private const val CARRY_PROBE_BUDGET_MS = 4_000L
        private const val SPEED_BUDGET_MS = 5_000L
        private const val SPEED_TIMEOUT_MS = 5_000
    }
}

/** One HEAD request over an already open keep-alive TLS stream. */
private fun headRequest(output: OutputStream, input: BufferedInputStream, host: String): Boolean {
    return try {
        val request = "HEAD /cdn-cgi/trace HTTP/1.1\r\n" +
            "Host: $host\r\n" +
            "User-Agent: Mozilla/5.0\r\n" +
            "Connection: keep-alive\r\n\r\n"
        output.write(request.toByteArray(Charsets.US_ASCII))
        output.flush()
        val status = readLine(input) ?: return false
        if (!status.startsWith("HTTP/")) return false
        var headers = 0
        while (true) {
            val line = readLine(input) ?: return false
            if (line.isEmpty()) break
            headers += 1
            if (headers > 80) return false
            if (line.startsWith("connection:", ignoreCase = true) &&
                line.substringAfter(':').trim().equals("close", ignoreCase = true)
            ) return false
        }
        true
    } catch (error: Throwable) {
        false
    }
}

private fun readLine(input: InputStream): String? {
    val bytes = java.io.ByteArrayOutputStream()
    while (true) {
        val next = input.read()
        if (next < 0) return null
        if (next == '\n'.code) break
        if (next != '\r'.code) bytes.write(next)
        if (bytes.size() > 8192) return null
    }
    return bytes.toString("US-ASCII")
}
