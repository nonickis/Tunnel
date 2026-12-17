package com.dontpanicma.cfpicker.vpn

import android.app.Notification
import android.content.Context
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.ProxyInfo
import android.net.TrafficStats
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.dontpanicma.cfpicker.MainActivity
import com.dontpanicma.cfpicker.R
import com.dontpanicma.cfpicker.data.AddressPool
import com.dontpanicma.cfpicker.data.Ads
import com.dontpanicma.cfpicker.data.AntiDpi
import com.dontpanicma.cfpicker.data.ClientKind
import com.dontpanicma.cfpicker.data.ModeStore
import com.dontpanicma.cfpicker.data.NetworkFollow
import com.dontpanicma.cfpicker.data.Picker
import com.dontpanicma.cfpicker.data.PoolEntry
import com.dontpanicma.cfpicker.data.Profile
import com.dontpanicma.cfpicker.data.ProfileRepository
import com.dontpanicma.cfpicker.data.Rotation
import com.dontpanicma.cfpicker.data.SplitTunnel
import com.dontpanicma.cfpicker.data.SystemVpn
import com.dontpanicma.cfpicker.data.TunnelLog
import com.dontpanicma.cfpicker.data.WapDns
import com.dontpanicma.cfpicker.data.WapPlan
import com.dontpanicma.cfpicker.data.WapRouting
import com.dontpanicma.cfpicker.data.XrayRunner
import hev.htproxy.TProxyService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.File
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/** Shared with the UI so both surfaces agree on whether the tunnel is up. */
object VpnState {
    var running by mutableStateOf(false)
    var lastError by mutableStateOf<String?>(null)

    /** Address the tunnel is currently using, kept live by the watchdog. */
    var currentAddress by mutableStateOf("")

    /** Profile behind that address; differs from the stored one after a switch. */
    var currentProfileName by mutableStateOf("")

    var lastSwitchAt by mutableLongStateOf(0L)
    var lastCheckAt by mutableLongStateOf(0L)

    /** Last download speed of the live tunnel in kbit/s; 0 means not measured. */
    var currentSpeedKbps by mutableLongStateOf(0L)
}

/**
 * System-wide tunnel.
 *
 * The packet path is: app traffic → TUN (this service) → hev-socks5-tunnel →
 * Xray's local SOCKS inbound → VLESS outbound → server. hev is the upstream
 * forwarder; this class only creates the TUN device and writes its config.
 *
 * The app itself is excluded from the TUN: its Xray process opens the outbound
 * connection, and routing that back into the tunnel would loop.
 */
class CfVpnService : VpnService() {

    private var tunnel: ParcelFileDescriptor? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /** True while the tunnel is torn down; a late restart must not revive it. */
    @Volatile
    private var closing = false

    /** True while the TUN is rebuilt after an address change. */
    @Volatile
    private var refreshing = false
    private var watchdog: Job? = null
    private var refill: Job? = null

    /** "Сменить IP" from the notification shade; one at a time. */
    private var switchJob: Job? = null

    /** Port the TUN aims at: the relay when it is up, the core itself otherwise. */
    private var tunnelPort = DEFAULT_SOCKS_PORT

    /** SOCKS port of the live core; the relay follows it. */
    private var corePort = DEFAULT_SOCKS_PORT
    private var relay: SocksRelay? = null

    /**
     * HTTP proxy the VPN network hands to apps. It forwards raw bytes to the
     * core's HTTP inbound, whose port follows the live core.
     */
    private var httpRelay: SocksRelay? = null
    private val switches = ArrayDeque<Long>()
    private var lastRefillAt = 0L

    /** When the live tunnel speed was measured last, and how many bad readings it had. */
    private var lastSpeedAt = 0L
    private var slowStrikes = 0

    /**
     * Probes to ignore after the screen comes back. The first requests on a
     * woken phone are slow on any link, so they say nothing about the address.
     */
    private var settleChecks = 0

    /** This address's own yardsticks, taken right after it came up. */
    private var baseKbps = 0L
    private var baseLatency = 0L
    private var baseStrikes = 0
    private var addressStartedAt = 0L
    private val latencies = ArrayDeque<Long>()
    private var lastLatency = 0L

    /** Real traffic of the device, used to notice an address that still answers but carries nothing. */
    private var lastRxBytes = -1L
    private var lastBusyAt = 0L
    private var stallStrikes = 0

    /** The address that worked before the last switch; a fresh address that dies goes back to it. */
    private var backOwner: Profile? = null
    private var backAddress = ""
    private var backAt = 0L

    /** A core proven in the background, so a switch is a promotion and not a wait. */
    private var spareEntry: PoolEntry? = null
    private var spareOwner: Profile? = null
    private var spareAt = 0L
    private var spareJob: Job? = null

    /** Set when the screen comes back: one health check runs at once. */
    @Volatile
    private var wakeAt = 0L
    private var wakeReceiver: BroadcastReceiver? = null


    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            shutdown()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_REBUILD) {
            startAsForeground()
            refreshTunnel()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_SWITCH) {
            // The system keeps the service bound while the tunnel is up, so this
            // is how the notification button reaches the running tunnel.
            startAsForeground()
            switchAddress()
            return START_NOT_STICKY
        }
        startAsForeground()
        closing = false
        val socksPort = intent?.getIntExtra(EXTRA_SOCKS_PORT, DEFAULT_SOCKS_PORT) ?: DEFAULT_SOCKS_PORT
        startTunnel(socksPort)
        // Sticky would resurrect the tunnel right after the user stops it.
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        shutdown()
        super.onRevoke()
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }

    private fun startTunnel(socksPort: Int) {
        if (tunnel != null || closing) return
        try {
            corePort = socksPort
            // The wap chain is one fixed config on one port, exactly as in the
            // standalone wap app: the TUN aims straight at the core, so no extra
            // hop sits in the packet path of the chain.
            val wap = ModeStore(applicationContext).client == ClientKind.WAP
            // The TUN aims at the relay, so a later core change needs no rebuild.
            val hevPort = if (wap) socksPort else startRelay(socksPort)
            // An app-side restart lands on the relay without waiting for a tick.
            XrayRunner.shared(applicationContext).onPortChanged = { port ->
                relay?.targetPort = port
                httpRelay?.targetPort = port + 1
                corePort = port
            }
            val builder = Builder()
                .setSession("CF Picker")
                .setMtu(MTU)
                .addAddress(TUN_IPV4, IPV4_PREFIX)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")
                // IPv6 is always taken into the tunnel: the wap chain carries
                // IPv4 only, and without this route apps reach Google over the
                // mobile IPv6 link directly, so Google sees a Russian address.
                // The core refuses IPv6 at once and the app retries over IPv4.
                .addAddress(TUN_IPV6, IPV6_PREFIX)
                .addRoute("::", 0)
            // The mobile APN carries the operator's HTTP proxy (the MTS wap
            // gate), and Android keeps it as the app proxy while the VPN names
            // none. Chrome then dials the wap gate directly and skips the
            // tunnel. The VPN is given a local HTTP proxy instead: it leads to
            // the core's HTTP inbound and takes the same routing rules as the
            // TUN traffic. Only API 29+ lets a VPN declare an HTTP proxy.
            val httpPort = startHttpRelay(socksPort + 1)
            if (httpPort > 0 && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                runCatching {
                    builder.setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", httpPort))
                }
            }
            if (wap) {
                // The chain is its own path, exactly as in the standalone wap
                // app: every app goes into it. A split list left from the picker
                // would send the excluded apps out through the operator proxy
                // itself, so those requests would show the MTS address.
                runCatching { builder.addDisallowedApplication(packageName) }
            } else {
                // Per-app routing plus our own traffic kept out of the tunnel.
                SplitTunnel(this).apply(builder, packageName)
            }

            val device = builder.establish() ?: throw IllegalStateException(
                // Android keeps one VPN: a null TUN almost always means another
                // client holds it, and naming it saves a long search.
                SystemVpn.other(this)?.let { "Другой VPN держит туннель — $it. Выключите его" }
                    ?: "система не выдала TUN",
            )
            tunnel = device

            val configFile = File(filesDir, "hev.yaml")
            val logFile = File(filesDir, "hev.log")
            configFile.writeText(hevConfig(hevPort, logFile, ipv6 = true))

            val started = TProxyService.TProxyStartService(configFile.absolutePath, device.fd)
            if (!started) throw IllegalStateException("hev-socks5-tunnel не запустился, см. hev.log")

            // The wap chain resolves names through the phone itself, so the
            // server must be up before the core needs it.
            if (ModeStore(applicationContext).client == ClientKind.WAP) runCatching { WapDns.start() }
            VpnState.lastError = null
            VpnState.running = true
            tunnelPort = hevPort
            logTunnelStart()
            startWakeWatch()
            startSpareWatch()
            startWatchdog()
        } catch (error: Throwable) {
            VpnState.lastError = error.message ?: error.javaClass.simpleName
            TunnelLog.shared(applicationContext)
                .note("туннель не поднялся", error.message ?: error.javaClass.simpleName)
            shutdown()
        }
    }

    /**
     * Recreates hev and the TUN on the live core after the address changed.
     *
     * The core restart alone is invisible to Android: existing sockets die and
     * the apps keep waiting on them until their own timeouts. A new TUN is a
     * network change, so the system tells every app to reconnect.
     */
    private fun refreshTunnel() {
        if (closing || !VpnState.running || tunnel == null || refreshing) return
        refreshing = true
        scope.launch {
            try {
                updateNotification("Туннель активен · адрес сменён")
                runCatching { if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService() }
                runCatching { tunnel?.close() }
                tunnel = null
                // Let hev release the TUN descriptor before it is created again.
                delay(300)
                if (closing || !VpnState.running) return@launch
                startTunnel(corePort)
            } finally {
                refreshing = false
            }
        }
    }

    /**
     * Puts the relay in front of [coreSocks] and returns the port for the TUN.
     * When the relay port is taken, the TUN aims straight at the core, exactly
     * as the build worked before the relay existed.
     */
    private fun startRelay(coreSocks: Int): Int {
        relay?.let { current ->
            if (current.isRunning()) {
                current.targetPort = coreSocks
                return SocksRelay.RELAY_PORT
            }
        }
        val fresh = SocksRelay(SocksRelay.RELAY_PORT)
        return if (fresh.start(coreSocks)) {
            relay = fresh
            SocksRelay.RELAY_PORT
        } else {
            coreSocks
        }
    }

    /**
     * Keeps the VPN HTTP proxy on one fixed port while the core may move.
     * The relay copies bytes both ways, so the HTTP protocol is handled by the
     * Xray HTTP inbound. Returns the listen port, or 0 when it is not free.
     */
    private fun startHttpRelay(coreHttpPort: Int): Int {
        httpRelay?.let { current ->
            if (current.isRunning()) {
                current.targetPort = coreHttpPort
                return HTTP_PROXY_PORT
            }
        }
        val fresh = SocksRelay(HTTP_PROXY_PORT)
        return if (fresh.start(coreHttpPort)) {
            httpRelay = fresh
            HTTP_PROXY_PORT
        } else {
            0
        }
    }

    private fun hevConfig(socksPort: Int, logFile: File, ipv6: Boolean = true): String = buildString {
        appendLine("tunnel:")
        appendLine("  mtu: $MTU")
        appendLine("  ipv4: $TUN_IPV4")
        if (ipv6) appendLine("  ipv6: '$TUN_IPV6'")
        appendLine("socks5:")
        appendLine("  port: $socksPort")
        appendLine("  address: 127.0.0.1")
        appendLine("  udp: 'udp'")
        appendLine("misc:")
        appendLine("  log-level: warn")
        appendLine("  log-file: ${logFile.absolutePath}")
    }

    private fun shutdown() {
        if (VpnState.running) TunnelLog.shared(applicationContext).note("туннель остановлен")
        closing = true
        watchdog?.cancel()
        watchdog = null
        spareJob?.cancel()
        spareJob = null
        wakeReceiver?.let { runCatching { unregisterReceiver(it) } }
        wakeReceiver = null
        wakeAt = 0L
        runCatching { WapDns.stop() }
        relay?.stop()
        relay = null
        httpRelay?.stop()
        httpRelay = null
        runCatching { XrayRunner.shared(applicationContext).onPortChanged = null }
        runCatching { XrayRunner.shared(applicationContext).stopSpare() }
        spareEntry = null
        spareOwner = null
        VpnState.running = false
        VpnState.currentAddress = ""
        VpnState.currentProfileName = ""
        VpnState.currentSpeedKbps = 0
        runCatching { if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService() }
        runCatching { tunnel?.close() }
        tunnel = null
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
        val notification = buildNotification("Туннель активен")

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(text: String): Notification {
        val pending = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        // The shade button changes the address without opening the app.
        val switch = PendingIntent.getService(
            this,
            1,
            Intent(this, CfVpnService::class.java).setAction(ACTION_SWITCH),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("CF Picker")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_vpn)
            .setContentIntent(pending)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.ic_tune),
                    "Сменить IP",
                    switch,
                ).build(),
            )
            .build()
    }

    /** Moves the live tunnel to the next proven address, same as the app button. */
    private fun switchAddress() {
        if (!VpnState.running) return
        if (switchJob?.isActive == true) return
        switchJob = scope.launch {
            val repository = ProfileRepository.shared(applicationContext)
            val current = repository.selectedFor(ClientKind.PICKER) ?: return@launch
            updateNotification("Туннель активен · меняю адрес…")
            // The button must act at once: when no spare is proven yet, walk
            // the candidates inline instead of saying the change is postponed.
            rotate(
                repository,
                AddressPool.shared(applicationContext),
                XrayRunner.shared(applicationContext),
                current,
                timed = true,
                reason = "кнопка в шторке",
                provenOnly = false,
            )
        }
    }

    private fun updateNotification(text: String) {
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, buildNotification(text))
        }
    }

    /**
     * Watches the live tunnel and moves to the next pooled address by itself.
     *
     * Every check is a real HTTPS request through the tunnel's SOCKS port, so a
     * dead server shows up even though TUN and the service still look healthy.
     * Two failures in a row rotate: the address is rested in the pool, the next
     * one is started on the same port (TUN is untouched) and the profile is
     * updated so sharing and the UI agree. Five switches per ten minutes, then
     * it stops instead of ping-ponging.
     */
    private fun startWatchdog() {
        watchdog?.cancel()
        watchdog = scope.launch {
            // Keep following the network while the tunnel runs and the app is closed.
            val follow = NetworkFollow.shared(applicationContext)
            follow.start()
            val repository = ProfileRepository.shared(applicationContext)
            val pool = AddressPool.shared(applicationContext)
            val runner = XrayRunner.shared(applicationContext)
            val rotation = Rotation.shared(applicationContext)
            // Pool, scans and moves belong to the picker only. The wap chain has
            // two profiles and its own rules, so it never rotates an address.
            val kind = ModeStore(applicationContext).client
            val pickerMode = kind == ClientKind.PICKER
            val wapMode = kind == ClientKind.WAP
            // The chain adds a proxy hop and a server handshake to every request,
            // so it needs a wider budget than a direct tunnel.
            val checkTimeout = if (wapMode) WAP_CHECK_TIMEOUT_MS else CHECK_TIMEOUT_MS
            val recheckTimeout = if (wapMode) WAP_RECHECK_TIMEOUT_MS else RECHECK_TIMEOUT_MS
            repository.activeKind = kind
            if (wapMode) {
                VpnState.currentAddress = ""
                VpnState.currentProfileName = wapPlan()?.let { "wap → ${it.abroad.name}" }.orEmpty()
                updateNotification("Туннель активен · wap-прокси МТС")
            } else {
                repository.selected?.let {
                    VpnState.currentAddress = it.server
                    VpnState.currentProfileName = it.name
                    updateNotification("Туннель активен · ${it.server}")
                }
            }
            var failures = 0
            // Last time the chain was rebuilt by the watchdog: a fresh chain needs
            // a moment to prove itself, and a rebuild loop drops every connection.
            var lastWapRestartAt = 0L
            // "Сменить IP" restarts the core inside the app, so the service learns
            // the new address only from the shared state.
            var noticed = VpnState.currentAddress
            val connectedAt = System.currentTimeMillis()
            var lastTimedAt = connectedAt
            lastSpeedAt = 0L
            slowStrikes = 0
            settleChecks = 0
            latencies.clear()
            baseKbps = 0L
            baseLatency = 0L
            baseStrikes = 0
            stallStrikes = 0
            lastRxBytes = -1L
            lastBusyAt = 0L
            backAddress = ""
            backOwner = null
            addressStartedAt = connectedAt
            repository.selected?.let { pool.noteUsed(it, it.server) }
            // A network switch picks another pool. The address must come from
            // that pool too, so the tunnel moves once the new link settles.
            var poolSeq = follow.poolSwitchSeq
            var netSeq = follow.networkChangeSeq
            var seenNetwork = follow.currentNetwork
            var pooledAt = 0L
            var networkMoved = false

            while (isActive && VpnState.running) {
                val steady = failures == 0 && System.currentTimeMillis() - connectedAt > QUICK_WINDOW_MS
                val span = when {
                    !isScreenOn() -> if (steady) SCREEN_OFF_INTERVAL_MS else SCREEN_OFF_RETRY_MS
                    wapMode && steady -> WAP_INTERVAL_MS
                    wapMode -> WAP_FAST_INTERVAL_MS
                    steady -> SLOW_INTERVAL_MS
                    else -> FAST_INTERVAL_MS
                }
                // Sleep in short steps: a forced rotation can be due earlier than
                // the next health check.
                var slept = 0L
                var rotated = false
                while (isActive && VpnState.running && slept < span) {
                    delay(TICK_MS)
                    slept += TICK_MS
                    // The app can restart the core on its own port; the relay has to
                    // follow it, or the TUN would aim at a closed port.
                    relay?.let { it.targetPort = runner.socksPort }
                    // Which link the phone moved to: a drop reads differently on
                    // Wi-Fi and on a weak cell.
                    val netNow = follow.currentNetwork
                    if (netNow.isNotEmpty() && netNow != seenNetwork) {
                        TunnelLog.shared(applicationContext)
                            .note("сеть сменилась", "было ${seenNetwork.ifEmpty { "?" }} · стало $netNow")
                        seenNetwork = netNow
                    }
                    // The screen came back: ask the tunnel at once instead of
                    // waiting for the next tick, so a path that died in sleep is
                    // rebuilt before the opened app gives up on it.
                    if (wakeAt > 0L && System.currentTimeMillis() >= wakeAt) {
                        wakeAt = 0L
                        TunnelLog.shared(applicationContext).note("экран включился", "проверяю туннель")
                        // The wap chain is rebuilt as a whole: the operator drops
                        // tunnels while the phone sleeps, and the core keeps its
                        // mux connections on them.
                        if (wapMode) {
                            if (restartWap(runner)) failures = 0 else failures += 1
                            continue
                        }
                        // A woken phone answers the first requests slowly on any
                        // link. Those probes must not rotate a good address.
                        settleChecks = WAKE_SETTLE_CHECKS
                        latencies.clear()
                        baseLatency = 0L
                        baseStrikes = 0
                        slowStrikes = 0
                        lastBusyAt = 0L
                        if (failures < 1) failures = 1
                        break
                    }
                    val live = VpnState.currentAddress
                    if (live.isNotEmpty() && live != noticed) {
                        noticed = live
                        updateNotification("Туннель активен · $live")
                    }
                    // Any real link change rebuilds the tunnel, even without a
                    // pool bound to the new network: a silent move to mobile data
                    // kills the opened sockets and must be followed at once.
                    if (poolSeq != follow.poolSwitchSeq || netSeq != follow.networkChangeSeq) {
                        poolSeq = follow.poolSwitchSeq
                        netSeq = follow.networkChangeSeq
                        pooledAt = System.currentTimeMillis()
                    }
                    if (pooledAt > 0 && System.currentTimeMillis() - pooledAt >= NETWORK_SETTLE_MS) {
                        pooledAt = 0
                        // The whole tunnel is raised again, not only the core: flows
                        // that lived on the old link hang on the new one.
                        TunnelLog.shared(applicationContext)
                            .note("пересборка туннеля", "новая сеть ${netNow.ifEmpty { "нет" }}")
                        networkMoved = true
                        break
                    }
                    // An address can keep answering while it carries nothing. Real
                    // device traffic falling to zero right after it was busy is
                    // the miss a health request cannot see.
                    if (pickerMode) {
                        val rx = TrafficStats.getTotalRxBytes()
                        if (lastRxBytes >= 0 && rx > lastRxBytes) {
                            val delta = rx - lastRxBytes
                            val tickNow = System.currentTimeMillis()
                            when {
                                delta > BUSY_BYTES -> {
                                    lastBusyAt = tickNow
                                    stallStrikes = 0
                                }
                                delta > STALL_BYTES -> stallStrikes = 0
                                lastBusyAt > 0 && tickNow - lastBusyAt < STALL_WINDOW_MS ->
                                    stallStrikes += 1
                            }
                            if (stallStrikes >= STALL_STRIKES && settleChecks == 0) {
                                stallStrikes = 0
                                val stalled = repository.selectedFor(ClientKind.PICKER)
                                if (stalled != null) {
                                    // A pause in the user's own traffic looks exactly
                                    // like a dead path. Ask the tunnel first: only a
                                    // path that does not answer is worth a switch.
                                    val stallExit = if (wapMode) "" else stalled.expectedExitIp
                                    // A quiet cell radio wakes up slowly: one slow
                                    // answer after a pause is not a dead path.
                                    val answers = healthCheck(
                                        tunnelPort,
                                        stallExit,
                                        STALL_CHECK_TIMEOUT_MS,
                                    ) || recheck(tunnelPort, stallExit, STALL_RECHECK_TIMEOUT_MS)
                                    if (answers) {
                                        lastBusyAt = 0L
                                    } else if (rotate(
                                            repository, pool, runner, stalled, timed = false,
                                            reason = "трафик встал",
                                        )
                                    ) {
                                        failures = 0
                                        rotated = true
                                        break
                                    }
                                }
                            }
                        }
                        lastRxBytes = rx
                    }
                    if (!rotation.enabled || !pickerMode) continue
                    if (System.currentTimeMillis() - lastTimedAt < rotation.intervalMs) continue
                    val current = repository.selectedFor(ClientKind.PICKER) ?: break
                    val moved = rotate(
                        repository, pool, runner, current, timed = true,
                        reason = "ротация по таймеру · ${rotation.intervalMinutes} мин",
                    )
                    lastTimedAt = System.currentTimeMillis()
                    if (moved) rotated = true
                }
                if (!VpnState.running) break
                if (networkMoved) break
                if (rotated) {
                    failures = 0
                    continue
                }

                // Keep a cushion: a refill starts while the pool is still usable,
                // not only after the last address has already failed.
                val owner = repository.selectedFor(ClientKind.PICKER)
                val now = System.currentTimeMillis()
                if (pickerMode &&
                    owner != null &&
                    refill?.isActive != true &&
                    now - lastRefillAt > REFILL_COOLDOWN_MS &&
                    activeCount(pool, owner) < MIN_ACTIVE
                ) {
                    lastRefillAt = now
                    autoRefill(repository, pool, owner)
                }

                // The chain runs two servers: the exit address belongs to the one
                // the destination matched, so only a real answer is checked there.
                val chain = if (wapMode) wapPlan() else null
                val profile = if (wapMode) {
                    chain?.abroad ?: chain?.ru
                } else {
                    repository.selected ?: repository.selectedFor(ClientKind.PICKER)
                } ?: break
                val expected = if (wapMode) "" else profile.expectedExitIp
                // A short stall on mobile data is common. One cheap retry keeps
                // the tunnel up; only a second real miss earns a rebuild.
                val latency = healthCheckMs(tunnelPort, expected, checkTimeout)
                val ok = latency >= 0 || recheck(tunnelPort, expected, recheckTimeout)
                VpnState.lastCheckAt = System.currentTimeMillis()
                val dropLog = TunnelLog.shared(applicationContext)
                if (!ok) {
                    dropLog.note(
                        "проверка не прошла",
                        "адрес ${profile.server} · ждали выход ${expected.ifEmpty { "любой" }} · " +
                            "таймаут ${checkTimeout} мс · сбоев подряд ${failures + 1}" +
                            "${coreState()}${coreTail()}",
                    )
                } else if (failures > 0) {
                    dropLog.note(
                        "связь вернулась",
                        "адрес ${profile.server} · ${if (latency >= 0) "$latency мс" else "со второго раза"}",
                    )
                }
                if (ok) {
                    failures = 0
                    val nowOk = System.currentTimeMillis()
                    // Neither speed nor latency is judged while the phone settles.
                    if (settleChecks > 0) {
                        settleChecks -= 1
                        continue
                    }
                    if (lastLatency > 0) {
                        latencies.addLast(lastLatency)
                        while (latencies.size > LATENCY_WINDOW) latencies.removeFirst()
                    }
                    // The first seconds of a fresh address are its own yardstick:
                    // what it shows then is what it is held to later.
                    if (!wapMode && baseLatency == 0L && latencies.size >= 2) {
                        baseLatency = latencies.minOrNull() ?: 0L
                        pool.noteBaseline(profile, profile.server, baseKbps, baseLatency)
                    }
                    if (!wapMode && isScreenOn() && baseKbps == 0L &&
                        nowOk - addressStartedAt >= BASELINE_DELAY_MS
                    ) {
                        val kbps = measureSpeed(runner, tunnelPort)
                        if (kbps > 0) {
                            baseKbps = kbps
                            VpnState.currentSpeedKbps = kbps
                            pool.noteBaseline(profile, profile.server, kbps, baseLatency)
                        }
                    }
                    if (!wapMode && isScreenOn() && nowOk - lastSpeedAt >= SPEED_INTERVAL_MS) {
                        lastSpeedAt = nowOk
                        val kbps = measureSpeed(runner, tunnelPort)
                        if (kbps > 0) {
                            VpnState.currentSpeedKbps = kbps
                            pool.markSpeed(profile, profile.server, kbps)
                            if (baseKbps == 0L) baseKbps = kbps
                            // Compared with this address's own base, not with the
                            // fastest address the pool ever held: the link and the
                            // edge differ, the address does not.
                            val floor = maxOf(SPEED_FLOOR_KBPS, (baseKbps * SPEED_BASE_RATIO).toLong())
                            slowStrikes = if (kbps < floor) slowStrikes + 1 else 0
                            if (slowStrikes >= SPEED_STRIKES) {
                                slowStrikes = 0
                                if (!pickerMode) continue
                                val moved = rotate(
                                    repository, pool, runner, profile, timed = false,
                                    reason = "просадка скорости: $kbps кбит/с",
                                )
                                if (moved) failures = 0 else break
                                continue
                            }
                        }
                    }
                    // Latency left its base twice: the edge is getting worse while
                    // every request still answers. A sleeping radio wakes slowly,
                    // so this is judged only while the screen is on.
                    if (pickerMode && isScreenOn() && baseLatency > 0 && latencies.size >= 3) {
                        val median = latencies.sorted()[latencies.size / 2]
                        baseStrikes = if (
                            median > baseLatency * LATENCY_SHARE && median > LATENCY_FLOOR_MS
                        ) baseStrikes + 1 else 0
                        if (baseStrikes >= LATENCY_STRIKES) {
                            baseStrikes = 0
                            val moved = rotate(
                                repository, pool, runner, profile, timed = false,
                                reason = "задержка выросла: $median мс",
                            )
                            if (moved) failures = 0 else break
                            continue
                        }
                    }
                    // An address with a learned life is left shortly before it is
                    // expected to get worse, not after it does. This is a planned
                    // change: it must respect the rotation switch and must not
                    // feed its own early departure back into the life estimate.
                    if (pickerMode && rotation.enabled) {
                        val life = pool.lifeOf(profile, profile.server)
                        val samples = pool.lifeSamplesOf(profile, profile.server)
                        val since = pool.usedFrom(profile, profile.server)
                        if (samples >= MIN_LIFE_SAMPLES && life >= MIN_PROACTIVE_LIFE_MS &&
                            since > 0 && nowOk - since > (life * PROACTIVE_SHARE).toLong()
                        ) {
                            if (rotate(
                                    repository, pool, runner, profile, timed = true,
                                    reason = "адрес обычно живёт ${life / 1000} с",
                                )
                            ) {
                                failures = 0
                                continue
                            }
                        }
                    }
                    continue
                }
                failures += 1
                // A sleeping phone can miss a request while the path is fine.
                // While the screen is off, wait for more misses before moving;
                // the wake check catches a really dead path at once.
                val needFailures = if (pickerMode && !isScreenOn()) SCREEN_OFF_FAILURES else 2
                if (failures < needFailures) continue
                if (!pickerMode) {
                    // Same server again: a normal client has nowhere else to go.
                    // The wap chain is raised as a whole, with its two profiles
                    // and the operator hop, or traffic would go out directly.
                    if (wapMode) {
                        val now = System.currentTimeMillis()
                        if (now - lastWapRestartAt < WAP_RESTART_COOLDOWN_MS) {
                            // A fresh chain was just built: one slow request must
                            // not tear it down again and start a rebuild loop.
                            failures = 1
                            continue
                        }
                        lastWapRestartAt = now
                        if (!restartWap(runner)) {
                            updateNotification(
                                "Цепочка не поднялась · ${VpnState.lastError.orEmpty().take(80)}",
                            )
                            break
                        }
                    } else if (runner.start(profile) != null) {
                        break
                    }
                    failures = 0
                    continue
                }
                // The address that just took over died right away: return to the
                // one that worked, instead of walking the whole pool.
                if (backAddress.isNotEmpty() && System.currentTimeMillis() - backAt < BACK_WINDOW_MS) {
                    if (switchBack(repository, pool, runner, profile)) {
                        failures = 0
                        continue
                    }
                }
                if (!rotate(repository, pool, runner, profile, timed = false)) break
                failures = 0
            }
            if (networkMoved) restartOnNewNetwork(repository, pool, runner)
        }
    }

    /** The wap chain as it is stored now; null when the mode has no profile. */
    private fun wapPlan(): WapPlan? = WapRouting(applicationContext)
        .plan(ProfileRepository.shared(applicationContext), Ads.shared(applicationContext))

    /**
     * One check right after the screen comes back.
     *
     * While the screen is off the phone may freeze the core and the forwarder,
     * and a path that is already closed looks fine until something is sent over
     * it. The first request of the user would then wait for a long timeout. A
     * request of our own, sent as soon as the screen is on, finds the dead path
     * first and the tunnel is rebuilt before the user notices.
     */
    private fun startWakeWatch() {
        if (wakeReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: android.content.Context?, intent: Intent?) {
                if (!VpnState.running) return
                if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                    TunnelLog.shared(applicationContext).note("экран выключился", "перехожу на редкие проверки")
                    return
                }
                wakeAt = System.currentTimeMillis() + WAKE_PAUSE_MS
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_USER_PRESENT)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
        }
        val registered = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, RECEIVER_NOT_EXPORTED)
            } else {
                registerReceiver(receiver, filter)
            }
        }.isSuccess
        if (registered) wakeReceiver = receiver
    }

    /**
     * Rebuilds the whole tunnel after the phone moved to another network.
     *
     * An address proven on the old link means nothing on the new one, and the
     * forwarder keeps flows that died with it. So the address is proven from the
     * new pool first, then hev and the TUN are recreated on the same SOCKS port,
     * and the proof request runs on a fresh tunnel.
     */
    private fun restartOnNewNetwork(
        repository: ProfileRepository,
        pool: AddressPool,
        runner: XrayRunner,
    ) {
        scope.launch {
            val pickerMode = ModeStore(applicationContext).client == ClientKind.PICKER
            val current = repository.selectedFor(ClientKind.PICKER)
            var moved = false
            if (current != null && pickerMode) {
                moved = moveToNewPool(repository, pool, runner, current)
            }
            if (!VpnState.running || closing) return@launch
            // The old core sockets were opened on the dead link: a fresh core
            // opens them on the new one even when the address stays the same.
            if (pickerMode && !moved) {
                val owner = repository.selectedFor(ClientKind.PICKER)
                if (owner != null) {
                    val error = runner.start(owner, corePort)
                    if (error != null) VpnState.lastError = error
                    relay?.targetPort = runner.socksPort
                }
            }
            // The wap chain holds tunnels opened on the old link; only a fresh
            // core opens new ones through the operator proxy.
            if (ModeStore(applicationContext).client == ClientKind.WAP) {
                runCatching { WapDns.start() }
                wapPlan()?.let { runner.startWap(it, corePort) }
                corePort = runner.socksPort
            }
            updateNotification("Туннель активен · сеть сменилась, перезапуск")
            runCatching { if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService() }
            runCatching { tunnel?.close() }
            tunnel = null
            // Let hev release the TUN descriptor before it is created again.
            delay(400)
            if (!VpnState.running || closing) return@launch
            startTunnel(corePort)
        }
    }

    /**
     * Moves the tunnel to an address of the pool that the network switch made
     * active. An address proven on the old network says nothing about the new
     * one, so the same address is not kept. Returns false when the address the
     * tunnel already uses is proven on the new network too.
     */
    private suspend fun moveToNewPool(
        repository: ProfileRepository,
        pool: AddressPool,
        runner: XrayRunner,
        current: Profile,
    ): Boolean {
        val known = pool.active().any {
            it.ip == current.server &&
                (it.profileId == current.id || (it.port == current.port && it.transport == current.transport))
        }
        if (known) return false
        return rotate(
            repository, pool, runner, current, timed = true,
            reason = "сеть сменилась", quiet = true, provenOnly = false,
        )
    }

    /**
     * Moves the tunnel to the next pooled address.
     *
     * The next address is proven first: its own core is started on a spare port
     * and it must answer the trace with the expected exit IP. Only a proven
     * address takes over the tunnel; the others go to rest and the next one is
     * tried. [timed] marks a scheduled rotation, which does not count as a
     * failure and ignores the failure-switch limit.
     */
    private suspend fun rotate(
        repository: ProfileRepository,
        pool: AddressPool,
        runner: XrayRunner,
        current: Profile,
        timed: Boolean,
        reason: String = "watchdog: туннель не отвечает",
        quiet: Boolean = false,
        provenOnly: Boolean = timed,
    ): Boolean {
        TunnelLog.shared(applicationContext).note(
            if (timed) "смена адреса по плану" else "смена адреса",
            "причина: $reason · текущий ${current.server}",
        )
        // How long the move took and how many addresses it walked through: a
        // planned change that costs two minutes is a drop in all but the log.
        val rotateStartedAt = System.currentTimeMillis()
        var tried = 0
        if (!timed) pool.markFailure(current, current.server, reason)
        // How long this address lived before it got worse: the next address with
        // the same pattern is left on time, not after it fails.
        val livedFrom = pool.usedFrom(current, current.server)
        if (!timed && livedFrom > 0) {
            pool.noteLife(current, current.server, System.currentTimeMillis() - livedFrom)
        }
        // Remember the address that worked, so a bad newcomer can be undone.
        backOwner = current
        backAddress = current.server
        backAt = System.currentTimeMillis()

        val now = System.currentTimeMillis()
        while (switches.isNotEmpty() && now - switches.first() > SWITCH_WINDOW_MS) {
            switches.removeFirst()
        }
        if (!timed && switches.size >= MAX_SWITCHES) {
            VpnState.lastError = "Автопереключение остановлено: $MAX_SWITCHES смен за 10 минут"
            TunnelLog.shared(applicationContext)
                .note("переключения остановлены", "$MAX_SWITCHES смен за 10 минут")
            updateNotification("Туннель не отвечает · лимит переключений")
            return false
        }
        if (quiet) VpnState.lastError = null

        // A proven spare is promoted in place: no probe, no wait, the relay moves
        // the TUN to the new core at once.
        val ready = spareEntry
        val readyOwner = spareOwner
        if (ready != null && readyOwner != null &&
            System.currentTimeMillis() - spareAt < SPARE_MAX_AGE_MS &&
            ready.ip != current.server
        ) {
            val port = runner.promoteSpare()
            if (port != null) {
                relay?.targetPort = port
                corePort = port
                spareEntry = null
                spareOwner = null
                noteSwitch(repository, pool, ready, readyOwner, System.currentTimeMillis(), timed)
                if (timed) {
                    TunnelLog.shared(applicationContext).note(
                        "плановая смена",
                        "запасной адрес · ${(System.currentTimeMillis() - rotateStartedAt) / 1000} с",
                    )
                }
                if (activeCount(pool, readyOwner) < MIN_ACTIVE) {
                    lastRefillAt = System.currentTimeMillis()
                    autoRefill(repository, pool, readyOwner)
                }
                return true
            }
            spareEntry = null
            spareOwner = null
        }

        // A planned change aims at an address already proven in the background.
        // Without one the old address stays: walking candidates inline keeps the
        // tunnel in a long wait, as the log showed (137 s for one change).
        if (provenOnly) {
            TunnelLog.shared(applicationContext).note(
                "плановая смена отложена",
                "нет проверенного запасного адреса · остаюсь на ${current.server}",
            )
            // Mark the spare stale, so the background watch proves the next one now.
            spareAt = 0L
            return false
        }

        // Recently used addresses go last, so a second switch is not a return.
        // The list is dealt over /24 blocks, so each switch tries another subnet.
        val candidates = pool.subnetOrder(now).filter { it.ip != current.server }
        val sameProfile = candidates.filter {
            it.profileId == current.id || (it.port == current.port && it.transport == current.transport)
        }
        val ordered = (sameProfile + candidates)
            .distinctBy { it.key }
            .take(MAX_ROTATE_TRIES)
        if (ordered.isEmpty()) {
            if (!quiet) {
                VpnState.lastError = "Нет рабочих адресов для переключения"
                updateNotification("Нет рабочих адресов · нужен подбор")
            }
            autoRefill(repository, pool, current)
            return false
        }

        for (entry in ordered) {
            tried += 1
            val pickerList = repository.profilesOf(ClientKind.PICKER)
            val owner = pickerList.firstOrNull { it.id == entry.profileId }
                ?: pickerList.firstOrNull { it.port == entry.port && it.transport == entry.transport }
                ?: continue
            val target = owner.copy(server = entry.ip, raw = "")

            val trace = runner.probe(target, XrayRunner.PROBE_PORT)
            val exitOk = owner.expectedExitIp.isEmpty() || trace.exitIp == owner.expectedExitIp
            if (!trace.ok || !exitOk) {
                // A failed pre-check is a real proof this address is not usable now.
                pool.markFailure(owner, entry.ip, "автопроверка: ${trace.message.take(120)}")
                continue
            }

            val error = runner.start(target, corePort)
            if (error != null) {
                pool.markFailure(owner, entry.ip, "ядро не поднялось: ${error.take(120)}")
                continue
            }
            relay?.targetPort = runner.socksPort

            noteSwitch(repository, pool, entry, owner, now, timed)
            if (timed) {
                TunnelLog.shared(applicationContext).note(
                    "плановая смена",
                    "перебрано $tried из ${ordered.size} · ${(System.currentTimeMillis() - rotateStartedAt) / 1000} с",
                )
            }
            // A thin pool cannot survive the next drop: look for a replacement now.
            if (activeCount(pool, owner, now) < MIN_ACTIVE) {
                lastRefillAt = now
                autoRefill(repository, pool, owner)
            }
            return true
        }

        if (!quiet) {
            VpnState.lastError = "Проверенных адресов не осталось — запустите подбор"
            updateNotification("Нет проверенных адресов · нужен подбор")
        }
        return false
    }

    /**
     * Refills the pool while the tunnel stays up.
     *
     * The scan runs in this service's own scope, on probe ports, so the live TUN
     * is untouched. Every address it proves is added to the active pool by the
     * picker itself; an address that fails goes to rest, which is exactly the
     * "one left, one arrived" behaviour asked for.
     */
    private fun autoRefill(repository: ProfileRepository, pool: AddressPool, profile: Profile) {
        if (refill?.isActive == true) return
        refill = scope.launch {
            updateNotification("Туннель активен · ищу замену адресам")
            runCatching {
                val picker = Picker.shared(applicationContext)
                picker.scan(repository.scanVariants(profile), REFILL_TARGET)
            }
            val shown = VpnState.currentAddress
                .ifEmpty { repository.selectedFor(ClientKind.PICKER)?.server.orEmpty() }
            updateNotification("Туннель активен · $shown")
        }
    }

    /**
     * Quick second opinion after one missed health check.
     *
     * Waits a couple of seconds and asks again on a small time budget, so a
     * two-second gap does not turn into a tunnel rebuild.
     */
    private suspend fun recheck(
        port: Int,
        expected: String,
        timeoutMs: Int = RECHECK_TIMEOUT_MS,
    ): Boolean {
        delay(RECHECK_PAUSE_MS)
        if (!VpnState.running) return true
        return healthCheck(port, expected, timeoutMs)
    }

    /**
     * Rebuilds the whole wap chain on the port the TUN already aims at.
     *
     * A single profile is never restarted: the chain is two servers and the
     * operator proxy in one config, so a fresh core is the only way to drop the
     * mux connections that the proxy closed behind the phone's back.
     */
    private suspend fun restartWap(runner: XrayRunner): Boolean {
        val plan = wapPlan() ?: return false
        // Names come from the phone itself, so the local DNS server must be up
        // before the new core asks it anything.
        runCatching { WapDns.start() }
        // Same port as the TUN already aims at, or the rebuilt chain would listen
        // on a port nothing sends to.
        val error = runner.startWap(plan, tunnelPort)
        VpnState.lastError = error
        relay?.targetPort = runner.socksPort
        return error == null
    }

    /** Pool addresses of [profile] that are still live at [at]. */
    private fun activeCount(pool: AddressPool, profile: Profile, at: Long = System.currentTimeMillis()): Int =
        pool.active(at).count {
            it.profileId == profile.id || (it.port == profile.port && it.transport == profile.transport)
        }

    /** What the tunnel was built from, so a drop can be read in context. */
    private fun logTunnelStart() {
        val profile = ProfileRepository.shared(applicationContext).selectedFor(ClientKind.PICKER)
        val rotation = Rotation.shared(applicationContext)
        val antiDpi = AntiDpi.shared(applicationContext)
        val power = runCatching { getSystemService(PowerManager::class.java) }.getOrNull()
        val battery = power?.isIgnoringBatteryOptimizations(packageName) == true
        val screen = power?.isInteractive == true
        TunnelLog.shared(applicationContext).note(
            "туннель поднят",
            "адрес ${profile?.server ?: "-"} · профиль ${profile?.name ?: "-"} · " +
                "${profile?.transport ?: "-"}/${profile?.security ?: "-"} · mtu $MTU · " +
                "xhttp ${profile?.mode?.ifEmpty { "auto" } ?: "-"} · " +
                "ротация ${if (rotation.enabled) "${rotation.intervalMinutes} мин" else "выкл"} · " +
                "обход DPI ${antiDpi.summary} · батарея ${if (battery) "без ограничений" else "оптимизируется"} · " +
                "экран ${if (screen) "вкл" else "выкл"}",
        )
    }

    /** The core as a process: alive or not, its memory, and how many flows hang on it. */
    private fun coreState(): String {
        val pid = XrayRunner.shared(applicationContext).corePid()
        if (pid <= 0) return " · ядро: процесса нет"
        val rssMb = runCatching {
            // Second field of statm is the resident size in pages of 4 KB.
            val pages = File("/proc/$pid/statm").readText().trim().split(' ')[1].toLong()
            pages * 4 / 1024
        }.getOrDefault(-1L)
        val flows = relay?.liveFlows() ?: 0
        return " · ядро pid $pid · памяти ${if (rssMb >= 0) "$rssMb МБ" else "?"} · соединений $flows"
    }

    /** Last lines the core printed: the reason often sits there, not in the tunnel. */
    private fun coreTail(): String {
        val text = runCatching { File(filesDir, "xray.log").readText().takeLast(4_000) }.getOrDefault("")
        if (text.isBlank()) return ""
        val lines = text.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList().takeLast(30)
        if (lines.isEmpty()) return ""
        return " · ядро: " + lines.joinToString(" | ")
    }

    /** True while the screen is on; speed reads pause when nobody uses the tunnel. */
    private fun isScreenOn(): Boolean =
        runCatching { getSystemService(PowerManager::class.java)?.isInteractive != false }
            .getOrDefault(true)

    /**
     * Speed of the live tunnel. The test itself is a burst of bytes that stops
     * at once: without clearing it the stall guard takes the test for user
     * traffic and asks the tunnel for a check right after every measurement.
     */
    private fun measureSpeed(runner: XrayRunner, port: Int): Long {
        val kbps = runner.downloadSpeed(port)
        lastRxBytes = TrafficStats.getTotalRxBytes()
        lastBusyAt = 0L
        stallStrikes = 0
        return kbps
    }

    /** Real request through the tunnel: the expected exit IP must come back. */
    private fun healthCheck(port: Int, expected: String, timeoutMs: Int = CHECK_TIMEOUT_MS): Boolean =
        healthCheckMs(port, expected, timeoutMs) >= 0

    /**
     * Real request through the tunnel. Returns the round trip in ms, or -1 when
     * nothing came back or the exit IP is not the expected one.
     */
    private fun healthCheckMs(port: Int, expected: String, timeoutMs: Int = CHECK_TIMEOUT_MS): Long {
        val started = System.currentTimeMillis()
        return try {
            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
            val connection = (URL(TRACE_URL).openConnection(proxy) as HttpURLConnection).apply {
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = true
            }
            val code = connection.responseCode
            val body = connection.inputStream.bufferedReader().use { it.readText() }
            connection.disconnect()
            if (code != 200) return -1L
            val ip = body.lineSequence()
                .firstOrNull { it.startsWith("ip=") }
                ?.removePrefix("ip=")
                ?.trim()
                .orEmpty()
            if (ip.isEmpty() || (expected.isNotEmpty() && ip != expected)) return -1L
            lastLatency = System.currentTimeMillis() - started
            lastLatency
        } catch (error: Throwable) {
            -1L
        }
    }

    /** Keeps every surface in step after a switch, and restarts the yardsticks. */
    private fun noteSwitch(
        repository: ProfileRepository,
        pool: AddressPool,
        entry: PoolEntry,
        owner: Profile,
        now: Long,
        timed: Boolean,
    ) {
        repository.updateServer(owner.id, entry.ip)
        repository.select(owner.id)
        pool.noteRotation(entry.key)
        pool.noteUsed(owner, entry.ip)
        if (!timed) switches.addLast(now)
        addressStartedAt = now
        baseKbps = 0L
        baseLatency = 0L
        baseStrikes = 0
        slowStrikes = 0
        stallStrikes = 0
        latencies.clear()
        lastSpeedAt = 0L
        VpnState.currentAddress = entry.ip
        VpnState.currentSpeedKbps = 0
        VpnState.currentProfileName = owner.name
        VpnState.lastSwitchAt = now
        VpnState.lastError = null
        updateNotification("Туннель активен · ${entry.ip}")
        TunnelLog.shared(applicationContext).note(
            if (timed) "новый адрес по плану" else "новый адрес",
            "${entry.ip} · профиль ${owner.name}",
        )
    }

    /**
     * Goes back to the address the tunnel used before the last switch. It is used
     * when a fresh address dies at once: the old one is proven and still pooled.
     */
    private suspend fun switchBack(
        repository: ProfileRepository,
        pool: AddressPool,
        runner: XrayRunner,
        profile: Profile,
    ): Boolean {
        val owner = backOwner ?: return false
        val ip = backAddress
        if (ip.isEmpty() || ip == profile.server) return false
        val target = owner.copy(server = ip, raw = "")
        if (runner.start(target, corePort) != null) return false
        relay?.targetPort = runner.socksPort
        pool.markFailure(profile, profile.server, "новый адрес умер сразу")
        val entry = pool.known(ip, owner.port)
        if (entry != null) {
            noteSwitch(repository, pool, entry, owner, System.currentTimeMillis(), timed = false)
        } else {
            repository.updateServer(owner.id, ip)
            repository.select(owner.id)
            addressStartedAt = System.currentTimeMillis()
            VpnState.currentAddress = ip
            VpnState.currentProfileName = owner.name
            updateNotification("Туннель активен · назад на $ip")
        }
        TunnelLog.shared(applicationContext).note("возврат на прежний адрес", ip)
        backAddress = ""
        backOwner = null
        return true
    }

    /**
     * Proves a spare core in the background, so a switch is a promotion.
     * Only the picker has a pool, so it only runs in that mode.
     */
    private fun startSpareWatch() {
        spareJob?.cancel()
        spareJob = scope.launch {
            while (isActive && VpnState.running) {
                delay(SPARE_REFRESH_MS)
                if (!VpnState.running) break
                if (ModeStore(applicationContext).client != ClientKind.PICKER) continue
                runCatching { prepareSpare() }
            }
        }
    }

    private suspend fun prepareSpare() {
        if (!VpnState.running) return
        val repository = ProfileRepository.shared(applicationContext)
        val pool = AddressPool.shared(applicationContext)
        val runner = XrayRunner.shared(applicationContext)
        val owner = repository.selectedFor(ClientKind.PICKER) ?: return
        val live = owner.server
        val current = spareEntry
        if (current != null && System.currentTimeMillis() - spareAt < SPARE_MAX_AGE_MS) return
        val entry = pool.subnetOrder().firstOrNull {
            it.ip != live && it.ip != current?.ip &&
                (it.profileId == owner.id || (it.port == owner.port && it.transport == owner.transport))
        } ?: return
        val target = owner.copy(server = entry.ip, raw = "")
        val error = runner.startSpare(target, SPARE_PORT)
        if (error != null) {
            pool.markFailure(owner, entry.ip, "запасной: ${error.take(120)}")
            runner.stopSpare()
            return
        }
        val trace = runner.traceOn(SPARE_PORT)
        val exitOk = owner.expectedExitIp.isEmpty() || trace.exitIp == owner.expectedExitIp
        if (!trace.ok || !exitOk) {
            pool.markFailure(owner, entry.ip, "запасной: ${trace.message.take(120)}")
            runner.stopSpare()
            return
        }
        spareEntry = entry
        spareOwner = owner
        spareAt = System.currentTimeMillis()
        updateNotification("Туннель активен · ${live.ifEmpty { "—" }} · запасной ${entry.ip} готов")
    }

    companion object {
        const val ACTION_START = "com.dontpanicma.cfpicker.vpn.START"
        const val ACTION_STOP = "com.dontpanicma.cfpicker.vpn.STOP"
        const val ACTION_SWITCH = "com.dontpanicma.cfpicker.vpn.SWITCH"
        const val ACTION_REBUILD = "com.dontpanicma.cfpicker.vpn.REBUILD"
        const val EXTRA_SOCKS_PORT = "socks_port"
        const val DEFAULT_SOCKS_PORT = 10808

        /** Fixed port the VPN names as its HTTP proxy; the target may move. */
        private const val HTTP_PROXY_PORT = 10804

        /** Asks the running tunnel to rebuild hev and the TUN on the live core. */
        fun requestTunnelRefresh(context: Context) {
            val intent = Intent(context, CfVpnService::class.java).setAction(ACTION_REBUILD)
            runCatching { context.startService(intent) }
        }

        private const val MTU = 8500
        private const val TUN_IPV4 = "198.18.0.1"
        private const val TUN_IPV6 = "fc00::1"
        private const val IPV4_PREFIX = 30
        private const val IPV6_PREFIX = 126
        private const val CHANNEL_ID = "cfpicker_vpn"
        private const val NOTIFICATION_ID = 1101

        private const val TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
        private const val CHECK_TIMEOUT_MS = 10_000

        /** Pause before the retry that follows a missed health check. */
        private const val RECHECK_PAUSE_MS = 2_000L

        /** Small time budget for that retry. */
        private const val RECHECK_TIMEOUT_MS = 6_000
        private const val FAST_INTERVAL_MS = 10_000L
        private const val SLOW_INTERVAL_MS = 45_000L
        /** Checks are rare while the screen is off; a wake check covers the return. */
        private const val SCREEN_OFF_INTERVAL_MS = 180_000L
        private const val SCREEN_OFF_RETRY_MS = 45_000L
        /** Missed checks before a move while the screen is off. */
        private const val SCREEN_OFF_FAILURES = 4
        private const val QUICK_WINDOW_MS = 5 * 60_000L
        private const val SWITCH_WINDOW_MS = 10 * 60_000L
        private const val MAX_SWITCHES = 5

        /** Smallest speed the tunnel may show, in kbit/s. */
        private const val SPEED_FLOOR_KBPS = 1_000L

        /** Share of this address's own baseline below which it counts as slow. */
        private const val SPEED_BASE_RATIO = 0.25

        /** Bad speed readings in a row before the address is dropped. */
        private const val SPEED_STRIKES = 2

        /** Pause between two speed measurements of the live tunnel. */
        private const val SPEED_INTERVAL_MS = 45_000L

        /** How long a fresh address may settle before its own baseline is read. */
        private const val BASELINE_DELAY_MS = 20_000L

        /** Last round trips kept for the latency trend. */
        private const val LATENCY_WINDOW = 6

        /** Latency above this share of the address's own base counts as a strike. */
        private const val LATENCY_SHARE = 3.0

        /** Below this many milliseconds a slow reading is normal jitter, not a strike. */
        private const val LATENCY_FLOOR_MS = 500L

        private const val LATENCY_STRIKES = 3

        /** Real device traffic per tick that marks the line busy, and a stalled line. */
        private const val BUSY_BYTES = 200_000L
        private const val STALL_BYTES = 20_000L

        /** How long a busy line may carry almost nothing before it counts. */
        private const val STALL_WINDOW_MS = 30_000L
        private const val STALL_STRIKES = 3

        /** Time budget of the check that confirms a stalled line before a switch. */
        private const val STALL_CHECK_TIMEOUT_MS = 5_000

        /** Extra budget for the retry that follows a failed stall check. */
        private const val STALL_RECHECK_TIMEOUT_MS = 5_000

        /** An address with a learned life is left at this share of it. */
        private const val PROACTIVE_SHARE = 0.7
        /** Short life readings are noise and must not drive a planned move. */
        private const val MIN_LIFE_SAMPLES = 3
        private const val MIN_PROACTIVE_LIFE_MS = 120_000L

        /** Pause between two spare checks. */
        private const val SPARE_REFRESH_MS = 60_000L

        /** A spare older than this is re-proven before it is promoted. */
        private const val SPARE_MAX_AGE_MS = 180_000L

        /** A fresh address that dies inside this window goes back to the old one. */
        private const val BACK_WINDOW_MS = 90_000L

        /** Port of the background core. */
        private const val SPARE_PORT = 10816

        /** Short sleep step, so a scheduled rotation is not late by minutes. */
        private const val TICK_MS = 5_000L

        /** Pause after a network switch before the address is moved to the new pool. */
        private const val NETWORK_SETTLE_MS = 8_000L

        /** Short pause after the screen comes back, then one health check. */
        private const val WAKE_PAUSE_MS = 1_500L

        /** Probes after sleep whose speed and latency are ignored. */
        private const val WAKE_SETTLE_CHECKS = 3

        /** The wap chain is slow: a look-up and a handshake sit in front of every request. */
        private const val WAP_INTERVAL_MS = 60_000L
        private const val WAP_FAST_INTERVAL_MS = 30_000L
        private const val WAP_CHECK_TIMEOUT_MS = 15_000
        private const val WAP_RECHECK_TIMEOUT_MS = 10_000

        /** Shortest pause between two watchdog rebuilds of the chain. */
        private const val WAP_RESTART_COOLDOWN_MS = 180_000L

        /** How many pooled addresses one rotation may pre-check before giving up. */
        private const val MAX_ROTATE_TRIES = 4

        /** Below this many live addresses for the profile, the pool is refilled. */
        private const val MIN_ACTIVE = 4

        /** Shortest pause between two background refills. */
        private const val REFILL_COOLDOWN_MS = 90_000L

        /** How many proven addresses a background refill aims for per transport. */
        private const val REFILL_TARGET = 4
    }
}
