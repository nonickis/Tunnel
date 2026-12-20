package com.dontpanicma.wap

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import hev.htproxy.TProxyService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.io.File

/** Shared with the screen so both surfaces agree on the tunnel state. */
object Tunnel {
    var running by mutableStateOf(false)
    var lastError by mutableStateOf<String?>(null)
    var exitIp by mutableStateOf("")
    var starting by mutableStateOf(false)
}

/**
 * Path of every packet: apps → TUN (this service) → hev-socks5-tunnel →
 * Xray SOCKS → wap HTTP proxy → REALITY server → Internet.
 *
 * The app itself stays outside the TUN: the core dials the wap proxy on the
 * real link, and the trace request reaches the local SOCKS port directly.
 */
class WapVpnService : VpnService() {

    private var tunnel: ParcelFileDescriptor? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /** Made on first use: at construction time the service has no context yet. */
    private val core by lazy { Core(applicationContext) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            down()
            return START_NOT_STICKY
        }
        startAsForeground()
        scope.launch { up() }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        down()
        super.onRevoke()
    }

    override fun onDestroy() {
        down()
        super.onDestroy()
    }

    private fun up() {
        if (tunnel != null) return
        Tunnel.starting = true
        Tunnel.lastError = null
        Tunnel.exitIp = ""

        val plan = Routing(applicationContext).plan(ServerStore(applicationContext))
        if (plan == null) {
            Tunnel.starting = false
            Tunnel.lastError = "нет серверов: импортируйте ссылку или подписку"
            down()
            return
        }

        // The core asks this server for every name, so it must be up first.
        DnsRelay.start()

        val error = kotlinx.coroutines.runBlocking { core.start(plan) }
        if (error != null) {
            Tunnel.starting = false
            Tunnel.lastError = error
            down()
            return
        }

        val device = try {
            buildTun()
        } catch (error: Throwable) {
            Tunnel.starting = false
            Tunnel.lastError = error.message ?: "система не выдала TUN"
            core.stop()
            down()
            return
        }
        if (device == null) {
            Tunnel.starting = false
            Tunnel.lastError = "система не выдала TUN — выключите другой VPN"
            core.stop()
            down()
            return
        }
        tunnel = device

        val configFile = File(filesDir, "hev.yaml")
        val logFile = File(filesDir, "hev.log")
        configFile.writeText(hevConfig(logFile))
        val started = TProxyService.TProxyStartService(configFile.absolutePath, device.fd)
        Tunnel.starting = false
        if (!started) {
            Tunnel.lastError = "hev-socks5-tunnel не запустился, см. hev.log"
            down()
            return
        }
        Tunnel.running = true
        updateNotification("иду через wap-прокси")
        scope.launch {
            val ip = Checks.exitIp()
            Tunnel.exitIp = ip ?: ""
            updateNotification(if (ip != null) "выход $ip" else "туннель поднят, но ответа нет")
        }
    }

    private fun buildTun(): ParcelFileDescriptor? {
        // IPv6 is taken into the tunnel too: the chain carries IPv4 only, and
        // without the IPv6 route apps reach Google over the mobile IPv6 link
        // directly, so Google sees a Russian address. The core refuses IPv6
        // at once and the app retries over IPv4.
        val builder = Builder()
            .setSession("WAP Tunnel")
            .setMtu(MTU)
            .addAddress(TUN_IPV4, IPV4_PREFIX)
            .addRoute("0.0.0.0", 0)
            .addAddress(TUN_IPV6, IPV6_PREFIX)
            .addRoute("::", 0)
            .addDnsServer("1.1.1.1")
            .addDnsServer("8.8.8.8")
        // The wap APN carries the operator's HTTP proxy, and Android keeps it as
        // the app proxy while the VPN names none. Chrome would then dial the wap
        // gate directly and skip the chain. The VPN points apps at the local
        // HTTP inbound of the core instead; only API 29+ allows this.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            runCatching {
                builder.setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", Wap.HTTP_PORT))
            }
        }
        // Our own sockets must not enter the tunnel: the core dials the proxy.
        runCatching { builder.addDisallowedApplication(packageName) }
        // MAX blocks its keyboard and chats when the system reports a VPN.
        // Excluding it removes the VPN flag for MAX, at the cost of sending
        // MAX outside the chain (the operator APN proxy still sees its traffic).
        if (Routing(applicationContext).maxBypass) {
            runCatching { builder.addDisallowedApplication(MAX_PACKAGE) }
        }
        return builder.establish()
    }

    private fun hevConfig(logFile: File): String = buildString {
        appendLine("tunnel:")
        appendLine("  mtu: $MTU")
        appendLine("  ipv4: $TUN_IPV4")
        appendLine("  ipv6: '$TUN_IPV6'")
        appendLine("socks5:")
        appendLine("  port: ${Wap.SOCKS_PORT}")
        appendLine("  address: 127.0.0.1")
        appendLine("  udp: 'udp'")
        appendLine("misc:")
        appendLine("  log-level: warn")
        appendLine("  log-file: ${logFile.absolutePath}")
    }

    private fun down() {
        Tunnel.running = false
        Tunnel.starting = false
        runCatching { if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService() }
        runCatching { tunnel?.close() }
        tunnel = null
        core.stop()
        DnsRelay.stop()
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    private fun startAsForeground() {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Туннель", NotificationManager.IMPORTANCE_LOW),
            )
        }
        val notification = buildNotification("поднимаю туннель…")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val stop = PendingIntent.getService(
            this,
            1,
            Intent(this, WapVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("WAP Tunnel")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.ic_stat),
                    "Отключить",
                    stop,
                ).build(),
            )
            .build()
    }

    private fun updateNotification(text: String) {
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, buildNotification(text))
        }
    }

    companion object {
        const val ACTION_START = "com.dontpanicma.wap.START"
        const val ACTION_STOP = "com.dontpanicma.wap.STOP"

        /** Package of the MAX messenger: it refuses to work while a VPN is on. */
        private const val MAX_PACKAGE = "ru.oneme.app"
        private const val MTU = 8500
        private const val TUN_IPV4 = "198.18.0.1"
        private const val TUN_IPV6 = "fc00::1"
        private const val IPV4_PREFIX = 30
        private const val IPV6_PREFIX = 126
        private const val CHANNEL_ID = "wap_tunnel"
        private const val NOTIFICATION_ID = 1201
    }
}
