package com.dontpanicma.wap

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * The Xray process.
 *
 * The core ships in the APK as a native library, which is the only place
 * Android lets the app keep an executable. It is started from the library
 * directory with a generated config.
 *
 * The tunnel and the profile check run as two separate cores, so the port and
 * the file names are given per instance.
 */
class Core(
    private val context: Context,
    private val socksPort: Int = Wap.SOCKS_PORT,
    private val name: String = "xray",
) {

    private var process: Process? = null

    private val configFile: File get() = File(context.filesDir, "$name.json")
    private val logFile: File get() = File(context.filesDir, "$name.log")

    /** Starts the core with [plan] and waits for its SOCKS port; null on success. */
    suspend fun start(plan: Plan): String? =
        startConfig(Wap.config(logFile.absolutePath, plan))

    /** Starts the core with a ready JSON text; null on success, else the reason. */
    suspend fun startConfig(json: String): String? = withContext(Dispatchers.IO) {
        stop()
        val binary = File(context.applicationInfo.nativeLibraryDir, "libxray.so")
        if (!binary.exists()) return@withContext "ядро Xray не найдено в APK"

        // The country data ships in assets; the core reads it from a writable folder.
        copyGeoFile()

        configFile.writeText(json)
        val started = runCatching {
            ProcessBuilder(binary.absolutePath, "run", "-c", configFile.absolutePath)
                .directory(context.filesDir)
                .redirectErrorStream(true)
                .redirectOutput(logFile)
                .also { it.environment()["XRAY_LOCATION_ASSET"] = context.filesDir.absolutePath }
                .start()
        }.getOrElse { return@withContext "ядро не запустилось: ${it.message}" }
        process = started

        if (!waitForPort(socksPort, READY_TIMEOUT_MS)) {
            val tail = runCatching { logFile.readText().takeLast(600) }.getOrDefault("")
            stop()
            return@withContext "ядро не подняло SOCKS-порт. $tail"
        }
        null
    }

    fun stop() {
        process?.let { proc ->
            proc.destroy()
            if (!proc.waitFor(2, TimeUnit.SECONDS)) proc.destroyForcibly()
        }
        process = null
    }

    /** Text of the last core log line, for the screen. */
    fun logTail(lines: Int = 3): String = runCatching {
        logFile.readLines()
            .filter { it.isNotBlank() }
            .takeLast(lines)
            .joinToString("\n")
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

    private fun waitForPort(port: Int, timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val open = runCatching { Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 200) } }
            if (open.isSuccess) return true
            // Short naps: the port is usually up well before a quarter second.
            Thread.sleep(40)
        }
        return false
    }

    private companion object {
        const val READY_TIMEOUT_MS = 10_000L
    }
}
