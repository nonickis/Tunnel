package com.dontpanicma.cfpicker.data

import com.dontpanicma.cfpicker.vpn.CfVpnService
import com.dontpanicma.cfpicker.vpn.VpnState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Chooses a profile, and moves a running tunnel to it by itself.
 *
 * The new core starts on the same SOCKS port, so the TUN and every open flow
 * keep their route: the user does not have to disconnect and connect again.
 * When no tunnel is up, this is a plain selection.
 */
object ProfileSwitcher {

    fun choose(
        repository: ProfileRepository,
        runner: XrayRunner,
        scope: CoroutineScope,
        id: String,
    ) {
        repository.select(id)
        if (!VpnState.running) return
        // A wap chain is two profiles and an operator hop: a single profile cannot
        // take its place, so the choice is stored and applied on the next connect.
        if (repository.activeKind == ClientKind.WAP) return
        val profile = repository.profiles.firstOrNull { it.id == id } ?: return
        val app = repository.appContext()
        scope.launch(Dispatchers.IO) {
            val error = runner.start(profile, runner.socksPort)
            if (error == null) {
                // The core moved, the TUN did not: apps keep dead sockets and
                // wait for their own timeouts. A fresh TUN makes Android tell
                // them the network came back, so they reconnect by themselves.
                CfVpnService.requestTunnelRefresh(app)
                VpnState.currentAddress = profile.server
                VpnState.currentProfileName = profile.name
                VpnState.lastError = null
            } else {
                VpnState.lastError = error
            }
        }
    }
}
