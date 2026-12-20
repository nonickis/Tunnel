package com.dontpanicma.cfpicker.data

import android.content.Context
import com.dontpanicma.cfpicker.vpn.CfVpnService
import com.dontpanicma.cfpicker.vpn.VpnState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Applies a changed setting to a tunnel that is already up.
 *
 * Ads, the route rule, the DPI rule and the XHTTP mode live in the core's
 * config, so the core is started again on the same SOCKS port with the new
 * config and the TUN is rebuilt, exactly as on a profile switch: the user does
 * not have to disconnect by hand. The WAP chain is rebuilt as a whole because
 * its two profiles and the route lists are part of one config.
 *
 * Calls run one after another on a single lane: changing two switches in a row
 * restarts the core twice, never twice at the same time.
 */
object LiveApply {

    private val lane = CoroutineScope(SupervisorJob() + Dispatchers.IO.limitedParallelism(1))

    /** Restarts the core with the new ads, route, DPI or XHTTP settings. */
    fun apply(context: Context, repository: ProfileRepository, runner: XrayRunner) {
        if (!VpnState.running) return
        val app = context.applicationContext
        val kind = ModeStore(app).client
        lane.launch {
            if (!VpnState.running) return@launch
            if (kind == ClientKind.WAP) {
                val plan = WapRouting(app).plan(repository, Ads.shared(app)) ?: return@launch
                runCatching { WapDns.start() }
                val error = runner.startWap(plan)
                if (error != null) {
                    VpnState.lastError = error
                    return@launch
                }
                VpnState.currentProfileName = "wap → ${plan.abroad.name}"
            } else {
                val profile = repository.selectedFor(kind) ?: return@launch
                val error = runner.start(profile, runner.socksPort)
                if (error != null) {
                    VpnState.lastError = error
                    return@launch
                }
                VpnState.currentAddress = profile.server
                VpnState.currentProfileName = profile.name
            }
            VpnState.lastError = null
            CfVpnService.requestTunnelRefresh(app)
            TunnelLog.shared(app).note("настройки применены", "туннель переподключён")
        }
    }

    /** Rebuilds the TUN and hev on the live core: the per-app split rule is read there. */
    fun rebuildTunnel(context: Context) {
        if (!VpnState.running) return
        val app = context.applicationContext
        CfVpnService.requestTunnelRefresh(app)
        TunnelLog.shared(app).note("правило применено", "туннель переподключён")
    }
}
