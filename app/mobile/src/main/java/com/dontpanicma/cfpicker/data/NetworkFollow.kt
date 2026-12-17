package com.dontpanicma.cfpicker.data

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * Follows the network the phone uses and switches the pool with it.
 *
 * A pool can be bound to one network (Wi-Fi, LTE, Ethernet) on the pool screen.
 * When the phone moves to that network, its pool becomes active, so the scan,
 * the rotation and the subscription all work with the addresses of the network
 * in use.
 *
 * The VPN network is skipped on purpose: while the tunnel is up it is the
 * default network, and it says nothing about Wi-Fi or LTE. The callback asks
 * only for networks that are not VPN, so the real link stays visible.
 *
 * A scan in progress is left alone: the night run fills the LTE pool while the
 * phone is still on Wi-Fi, and a switch there would put those addresses into the
 * wrong pool. [refresh] re-reads the network once the scan is over.
 */
class NetworkFollow private constructor(context: Context) {

    private val app = context.applicationContext
    private val manager = app.getSystemService(ConnectivityManager::class.java)
    private val main = Handler(Looper.getMainLooper())

    /** Non-VPN networks seen so far and their keys, newest last. */
    private val live = LinkedHashMap<Network, String>()
    private var callback: ConnectivityManager.NetworkCallback? = null

    /** Key acted on last. A manual pick stays until the network really changes. */
    private var seenKey = ""

    /** Real network seen last: a reconnect of the same type is a change too. */
    private var lastNetwork: Network? = null

    /** Key of the network in use: wifi, lte, eth or net. Empty before the first report. */
    var currentNetwork by mutableStateOf("")
        private set

    /** Name of the pool the last switch moved to, for a one-line notice. */
    var lastSwitchedTo by mutableStateOf("")
        private set

    /**
     * Grows each time a network switch changed the active pool. The tunnel
     * watches it and moves to an address of the new pool, so Wi-Fi and LTE do
     * not share one address.
     */
    var poolSwitchSeq by mutableIntStateOf(0)
        private set

    /**
     * Grows on every real link change, even when no pool is bound to it. The
     * tunnel rebuilds on this so a silent move to mobile data cannot leave its
     * sockets on the dead Wi-Fi link.
     */
    var networkChangeSeq by mutableIntStateOf(0)
        private set

    fun start() {
        val manager = manager ?: return
        if (callback != null) return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val watcher = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val key = keyOf(manager.getNetworkCapabilities(network))
                main.post {
                    if (key != null) live[network] = key
                    follow()
                }
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val key = keyOf(caps)
                if (key == null) return
                // A Wi-Fi that lost its internet is not a live link: the phone
                // may keep it connected while traffic already goes over LTE.
                val online = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                main.post {
                    if (online) live[network] = key else live.remove(network)
                    follow()
                }
            }

            override fun onLost(network: Network) {
                main.post {
                    live.remove(network)
                    follow()
                }
            }
        }
        val registered = runCatching {
            manager.registerNetworkCallback(request, watcher, main)
        }.isSuccess
        if (!registered) return
        callback = watcher
        main.post { follow() }
    }

    /** Re-reads the network now, after a scan that held the switch. */
    fun refresh() {
        main.post {
            seenKey = ""
            follow()
        }
    }

    /** Applies the binding for the current network at once, after a new binding. */
    fun force() {
        main.post {
            seenKey = ""
            follow()
        }
    }

    private fun follow() {
        val manager = manager ?: return
        val active = manager.activeNetwork
        // Never trust the active network itself: right after onLost it still names
        // the dead link, and the VPN is not a real transport. Only the tracked
        // non-VPN networks count.
        val activeCaps = active?.let { manager.getNetworkCapabilities(it) }
        val net = when {
            active != null && live.containsKey(active) -> active
            activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true ->
                live.entries.lastOrNull()?.key
            else -> null
        }
        val key = net?.let { live[it] }.orEmpty()
        currentNetwork = key
        if (net != lastNetwork) {
            lastNetwork = net
            networkChangeSeq += 1
        }
        // No network at all clears the memory: coming back to the same Wi-Fi is
        // a change too, and its pool must take over again.
        if (key.isEmpty()) {
            seenKey = ""
            return
        }
        if (key == seenKey) return
        // Scanning must not be split between two pools. seenKey stays behind, so
        // the next report or refresh() retries the switch.
        if (Picker.shared(app).running) return
        seenKey = key
        AddressPool.shared(app).followNetwork(key)?.let { name ->
            lastSwitchedTo = name
            poolSwitchSeq += 1
        }
    }

    /** Transport of [caps], or null for a VPN (or unknown) link. */
    private fun keyOf(caps: NetworkCapabilities?): String? {
        if (caps == null) return null
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return null
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> PoolNetwork.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> PoolNetwork.LTE
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> PoolNetwork.ETH
            else -> "net"
        }
    }

    companion object {
        private var shared: NetworkFollow? = null

        fun shared(context: Context): NetworkFollow =
            shared ?: NetworkFollow(context.applicationContext).also { shared = it }
    }
}
