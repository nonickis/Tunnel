package com.dontpanicma.wap

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.telephony.TelephonyManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL

/** What the screen shows about the network around the app. */
object Checks {

    /** Operator name as the phone reads it, plus whether mobile data is the live link. */
    fun operator(context: Context): String {
        val telephony = context.getSystemService(TelephonyManager::class.java)
        val net = runCatching { telephony?.networkOperatorName.orEmpty() }.getOrDefault("")
        val sim = runCatching { telephony?.simOperatorName.orEmpty() }.getOrDefault("")
        val name = listOf(net, sim).firstOrNull { it.isNotBlank() } ?: "—"
        val cellular = isCellular(context)
        return if (cellular) "$name · моб. сеть" else "$name · не моб. сеть"
    }

    fun isCellular(context: Context): Boolean {
        val manager = context.getSystemService(ConnectivityManager::class.java) ?: return false
        val caps = manager.activeNetwork?.let { manager.getNetworkCapabilities(it) } ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
    }

    /**
     * True when the operator's wap proxy answers a TCP connection.
     *
     * The proxy lives in a private range that only the wap APN reaches, so this
     * is also the test that the right APN is active.
     */
    suspend fun proxyReachable(): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(Wap.PROXY_HOST, Wap.PROXY_PORT), 1_500)
                true
            }
        }.getOrDefault(false)
    }

    /** Exit address of a local core, read from its own trace request. */
    suspend fun exitIp(port: Int = Wap.SOCKS_PORT, timeoutMs: Int = 5_000): String? =
        withContext(Dispatchers.IO) {
            runCatching {
                val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
                val connection = (URL(TRACE_URL).openConnection(proxy) as HttpURLConnection).apply {
                    connectTimeout = timeoutMs
                    readTimeout = timeoutMs
                }
                val body = connection.inputStream.bufferedReader().use { it.readText() }
                connection.disconnect()
                body.lineSequence()
                    .firstOrNull { it.startsWith("ip=") }
                    ?.removePrefix("ip=")
                    ?.trim()
                    ?.ifEmpty { null }
            }.getOrNull()
        }

    private const val TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
}
