package com.dontpanicma.cfpicker.vpn

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import android.widget.Toast
import androidx.core.content.ContextCompat
import com.dontpanicma.cfpicker.MainActivity
import com.dontpanicma.cfpicker.R
import com.dontpanicma.cfpicker.data.AddressPool
import com.dontpanicma.cfpicker.data.ClientKind
import com.dontpanicma.cfpicker.data.ModeStore
import com.dontpanicma.cfpicker.data.ProfileRepository
import com.dontpanicma.cfpicker.data.SystemVpn
import com.dontpanicma.cfpicker.data.XrayRunner
import com.dontpanicma.cfpicker.data.connectVerified
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Quick Settings tile: one tap brings the tunnel up or down from the shade.
 *
 * Stopping is immediate. Starting needs two things the shade cannot always give:
 * the VPN consent dialog (only an activity can show it, so the first tap opens
 * the app) and the Xray core (started on a background dispatcher here, then the
 * VpnService is asked to build the TUN on top of its SOCKS port).
 */
class VpnTileService : TileService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    private val tag = "CfTile"

    override fun onStartListening() {
        Log.i(tag, "listening, running=${VpnState.running}")
        render()
    }

    override fun onClick() {
        Log.i(tag, "click, running=${VpnState.running}")
        if (VpnState.running) {
            stopTunnel(this)
            // The service flips VpnState on its own thread: show the new state now
            // and confirm it once the service has actually gone down.
            showInactive()
            scope.launch {
                delay(900)
                onMain { render() }
            }
            return
        }

        if (VpnService.prepare(this) != null) {
            toast("Разрешите VPN в приложении — после этого плитка работает сама")
            openApp()
            return
        }

        SystemVpn.other(this)?.let { name ->
            toast(SystemVpn.blockedText(name))
            render()
            return
        }

        // The wap chain is two profiles and an operator hop: it is built on the
        // connect screen, not from one stored profile here.
        if (ModeStore(this).client == ClientKind.WAP) {
            toast("WAP-режим включается в приложении")
            openApp()
            return
        }

        markBusy()
        scope.launch {
            val repository = ProfileRepository.shared(applicationContext)
            val profile = repository.selected
            if (profile == null) {
                onMain { toast("Нет профиля — добавьте его на вкладке «Профиль»"); render() }
                return@launch
            }
            val runner = XrayRunner.shared(applicationContext)
            // The normal VPN client uses the profile as it is; the picker
            // proves a pooled address first, like the main button.
            val pickerMode = ModeStore(this@VpnTileService).client == ClientKind.PICKER
            val proven = if (pickerMode) {
                connectVerified(
                    repository,
                    AddressPool.shared(applicationContext),
                    runner,
                    profile,
                ).profile
            } else {
                profile
            }
            if (proven == null) {
                onMain { toast("Нет рабочего адреса — запустите подбор IP"); render() }
                return@launch
            }
            val error = if (runner.running) null else runner.start(proven)
            if (error != null) {
                onMain { toast("Ядро не поднялось: $error"); render() }
                return@launch
            }
            onMain {
                ContextCompat.startForegroundService(
                    this@VpnTileService,
                    Intent(this@VpnTileService, CfVpnService::class.java)
                        .setAction(CfVpnService.ACTION_START)
                        .putExtra(CfVpnService.EXTRA_SOCKS_PORT, runner.socksPort),
                )
                render()
            }
            // The service flips VpnState on its own thread, so refresh once more.
            delay(1_500)
            onMain { render() }
        }
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun render() {
        val tile = qsTile ?: return
        tile.state = if (VpnState.running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "CF Picker VPN"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when {
                VpnState.running -> "Туннель активен"
                VpnState.lastError != null -> "Ошибка туннеля"
                else -> "Выключен"
            }
        }
        tile.icon = Icon.createWithResource(this, R.drawable.ic_tile_vpn)
        tile.updateTile()
    }

    private fun showInactive() {
        val tile = qsTile ?: return
        tile.state = Tile.STATE_INACTIVE
        tile.label = "CF Picker VPN"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) tile.subtitle = "Выключен"
        tile.updateTile()
    }

    /** Shows the spinner state while the core is starting. */
    private fun markBusy() {
        val tile = qsTile ?: return
        tile.state = Tile.STATE_UNAVAILABLE
        tile.label = "CF Picker VPN"
        tile.updateTile()
    }

    private fun stopTunnel(context: Context) {
        Log.i(tag, "stopping tunnel")
        try {
            context.startService(
                Intent(context, CfVpnService::class.java).setAction(CfVpnService.ACTION_STOP),
            )
        } catch (error: Throwable) {
            Log.w(tag, "startService failed, falling back to stopService", error)
            context.stopService(Intent(context, CfVpnService::class.java))
        }
        XrayRunner.shared(context).stop()
    }

    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(
                PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE),
            )
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    private fun toast(text: String) {
        Toast.makeText(this, text, Toast.LENGTH_SHORT).show()
    }

    private suspend fun onMain(block: () -> Unit) = withContext(Dispatchers.Main) { block() }
}
