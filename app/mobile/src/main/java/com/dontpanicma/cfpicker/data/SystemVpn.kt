package com.dontpanicma.cfpicker.data

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import com.dontpanicma.cfpicker.vpn.VpnState

/**
 * Looks for a VPN tunnel of another app.
 *
 * Android keeps one VPN at a time. While another client holds it, every request
 * of this app leaves through that tunnel, so a probe cannot answer and the whole
 * pool goes to rest for nothing. The system does not let one app take the tunnel
 * from another, so the app stops before the search and names the blocker.
 */
object SystemVpn {

    /**
     * Label of the other VPN that holds the tunnel, or null when the way is
     * free. Our own tunnel is not "other", even if it shows up as a VPN network.
     */
    fun other(context: Context): String? {
        if (VpnState.running) return null
        val manager = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val vpn = runCatching {
            manager.allNetworks.firstOrNull { network ->
                manager.getNetworkCapabilities(network)
                    ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }
        }.getOrNull() ?: return null

        // The owner of the network is the app behind the tunnel; its label is a
        // better hint than the word "VPN".
        val label = runCatching {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return@runCatching null
            val uid = manager.getNetworkCapabilities(vpn)?.ownerUid ?: return@runCatching null
            val pkg = context.packageManager.getPackagesForUid(uid)?.firstOrNull()
                ?: return@runCatching null
            if (pkg == context.packageName) return@runCatching null
            context.packageManager
                .getApplicationLabel(context.packageManager.getApplicationInfo(pkg, 0))
                .toString()
        }.getOrNull()

        return label ?: "другой VPN"
    }

    /** Text for the button area: what blocks the tunnel and what to do. */
    fun blockedText(name: String): String =
        "Включён другой VPN — $name. Выключите его и нажмите «Подключить» ещё раз."
}
