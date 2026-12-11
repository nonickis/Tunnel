package com.dontpanicma.cfpicker.data

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import java.io.Closeable
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.coroutines.resume

/**
 * A cellular-only path next to the ordinary Wi-Fi connection.
 *
 * Android does not let a normal app turn Wi-Fi off. Instead the app asks the
 * system for a network that is cellular and binds its own sockets to it, so the
 * scan leaves over mobile data while Wi-Fi stays on for the owner.
 */
class CellularLink internal constructor(
    val network: Network,
    private val manager: ConnectivityManager,
    private val callback: ConnectivityManager.NetworkCallback,
) : Closeable {

    /** A TCP socket that is guaranteed to leave over cellular. */
    fun socket(host: String, port: Int, timeoutMs: Int = 5_000): Socket {
        val socket = Socket()
        socket.soTimeout = timeoutMs
        network.bindSocket(socket)
        socket.connect(InetSocketAddress(host, port), timeoutMs)
        return socket
    }

    override fun close() {
        runCatching { manager.unregisterNetworkCallback(callback) }
    }
}

object Cellular {

    /** Which transport the phone uses right now: "Wi-Fi", "LTE" or "нет сети". */
    fun activeLabel(context: Context): String {
        val manager = context.getSystemService(ConnectivityManager::class.java) ?: return "нет сети"
        val caps = manager.activeNetwork?.let { manager.getNetworkCapabilities(it) } ?: return "нет сети"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "LTE"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            else -> "нет сети"
        }
    }

    /** Asks for a cellular network and keeps it up until the link is closed. */
    suspend fun link(context: Context, timeoutMs: Long = 20_000): CellularLink? {
        val manager = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()

        return withTimeoutOrNull(timeoutMs) {
            suspendCancellableCoroutine { continuation ->
                val callback = object : ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(network: Network) {
                        if (continuation.isActive) {
                            continuation.resume(CellularLink(network, manager, this))
                        }
                    }
                }
                manager.requestNetwork(request, callback)
                continuation.invokeOnCancellation {
                    runCatching { manager.unregisterNetworkCallback(callback) }
                }
            }
        }
    }
}
