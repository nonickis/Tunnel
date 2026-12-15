package com.dontpanicma.wap

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast
import androidx.core.content.ContextCompat

/**
 * Shade button of the separate app: one tap brings the wap tunnel up or down.
 *
 * Stopping is immediate. Starting needs the VPN consent of the system, which
 * only an activity can show: without it the tile opens the app once, and every
 * later tap works by itself.
 */
class WapTileService : TileService() {

    override fun onStartListening() {
        render()
    }

    override fun onClick() {
        if (Tunnel.running) {
            runCatching {
                startService(
                    Intent(this, WapVpnService::class.java).setAction(WapVpnService.ACTION_STOP),
                )
            }.onFailure {
                stopService(Intent(this, WapVpnService::class.java))
            }
            show(Tile.STATE_INACTIVE, "Выключен")
            return
        }
        if (VpnService.prepare(this) != null) {
            toast("Разрешите VPN в приложении — после этого плитка работает сама")
            openApp()
            return
        }
        show(Tile.STATE_UNAVAILABLE, "Подключаю…")
        ContextCompat.startForegroundService(
            this,
            Intent(this, WapVpnService::class.java).setAction(WapVpnService.ACTION_START),
        )
    }

    private fun render() {
        val tile = qsTile ?: return
        if (Tunnel.running) {
            show(Tile.STATE_ACTIVE, "Туннель включён")
        } else {
            show(Tile.STATE_INACTIVE, if (Tunnel.lastError != null) "Ошибка туннеля" else "Выключен")
        }
        tile.updateTile()
    }

    private fun show(state: Int, subtitle: String) {
        val tile = qsTile ?: return
        tile.state = state
        tile.label = "WAP Tunnel"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) tile.subtitle = subtitle
        tile.icon = Icon.createWithResource(this, R.drawable.ic_tile)
        tile.updateTile()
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
}
