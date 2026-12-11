package com.dontpanicma.cfpicker.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.dontpanicma.cfpicker.MainActivity
import com.dontpanicma.cfpicker.R
import com.dontpanicma.cfpicker.data.AddressPool
import com.dontpanicma.cfpicker.data.NetworkFollow
import com.dontpanicma.cfpicker.data.Picker
import com.dontpanicma.cfpicker.data.Profile
import com.dontpanicma.cfpicker.data.ProfileRepository
import com.dontpanicma.cfpicker.data.Rotation
import com.dontpanicma.cfpicker.data.SplitTunnel
import com.dontpanicma.cfpicker.data.SystemVpn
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
    private var watchdog: Job? = null
    private var refill: Job? = null

    /** "Сменить IP" from the notification shade; one at a time. */
    private var switchJob: Job? = null
    private var tunnelPort = DEFAULT_SOCKS_PORT
    private val switches = ArrayDeque<Long>()
    private var lastRefillAt = 0L

    /** When the live tunnel speed was measured last, and how many bad readings it had. */
    private var lastSpeedAt = 0L
    private var slowStrikes = 0


    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            shutdown()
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
            val builder = Builder()
                .setSession("CF Picker")
                .setMtu(MTU)
                .addAddress(TUN_IPV4, IPV4_PREFIX)
                .addAddress(TUN_IPV6, IPV6_PREFIX)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")
            // Per-app routing plus our own traffic kept out of the tunnel.
            SplitTunnel(this).apply(builder, packageName)

            val device = builder.establish() ?: throw IllegalStateException(
                // Android keeps one VPN: a null TUN almost always means another
                // client holds it, and naming it saves a long search.
                SystemVpn.other(this)?.let { "Другой VPN держит туннель — $it. Выключите его" }
                    ?: "система не выдала TUN",
            )
            tunnel = device

            val configFile = File(filesDir, "hev.yaml")
            val logFile = File(filesDir, "hev.log")
            configFile.writeText(hevConfig(socksPort, logFile))

            val started = TProxyService.TProxyStartService(configFile.absolutePath, device.fd)
            if (!started) throw IllegalStateException("hev-socks5-tunnel не запустился, см. hev.log")

            VpnState.lastError = null
            VpnState.running = true
            tunnelPort = socksPort
            startWatchdog()
        } catch (error: Throwable) {
            VpnState.lastError = error.message ?: error.javaClass.simpleName
            shutdown()
        }
    }

    private fun hevConfig(socksPort: Int, logFile: File): String = buildString {
        appendLine("tunnel:")
        appendLine("  mtu: $MTU")
        appendLine("  ipv4: $TUN_IPV4")
        appendLine("  ipv6: '$TUN_IPV6'")
        appendLine("socks5:")
        appendLine("  port: $socksPort")
        appendLine("  address: 127.0.0.1")
        appendLine("  udp: 'udp'")
        appendLine("misc:")
        appendLine("  log-level: warn")
        appendLine("  log-file: ${logFile.absolutePath}")
    }

    private fun shutdown() {
        closing = true
        watchdog?.cancel()
        watchdog = null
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
            val current = repository.selected ?: return@launch
            updateNotification("Туннель активен · меняю адрес…")
            rotate(
                repository,
                AddressPool.shared(applicationContext),
                XrayRunner.shared(applicationContext),
                current,
                timed = true,
                reason = "кнопка в шторке",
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
            repository.selected?.let {
                VpnState.currentAddress = it.server
                VpnState.currentProfileName = it.name
                updateNotification("Туннель активен · ${it.server}")
            }
            var failures = 0
            // "Сменить IP" restarts the core inside the app, so the service learns
            // the new address only from the shared state.
            var noticed = VpnState.currentAddress
            val connectedAt = System.currentTimeMillis()
            var lastTimedAt = connectedAt
            lastSpeedAt = 0L
            slowStrikes = 0
            // A network switch picks another pool. The address must come from
            // that pool too, so the tunnel moves once the new link settles.
            var poolSeq = follow.poolSwitchSeq
            var pooledAt = 0L
            var networkMoved = false

            while (isActive && VpnState.running) {
                val steady = failures == 0 && System.currentTimeMillis() - connectedAt > QUICK_WINDOW_MS
                val span = if (steady) SLOW_INTERVAL_MS else FAST_INTERVAL_MS
                // Sleep in short steps: a forced rotation can be due earlier than
                // the next health check.
                var slept = 0L
                var rotated = false
                while (isActive && VpnState.running && slept < span) {
                    delay(TICK_MS)
                    slept += TICK_MS
                    val live = VpnState.currentAddress
                    if (live.isNotEmpty() && live != noticed) {
                        noticed = live
                        updateNotification("Туннель активен · $live")
                    }
                    if (poolSeq != follow.poolSwitchSeq) {
                        poolSeq = follow.poolSwitchSeq
                        pooledAt = System.currentTimeMillis()
                    }
                    if (pooledAt > 0 && System.currentTimeMillis() - pooledAt >= NETWORK_SETTLE_MS) {
                        pooledAt = 0
                        // The whole tunnel is raised again, not only the core: flows
                        // that lived on the old link hang on the new one.
                        networkMoved = true
                        break
                    }
                    if (!rotation.enabled) continue
                    if (System.currentTimeMillis() - lastTimedAt < rotation.intervalMs) continue
                    val current = repository.selected ?: break
                    val moved = rotate(repository, pool, runner, current, timed = true)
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
                val owner = repository.selected
                val now = System.currentTimeMillis()
                if (owner != null &&
                    refill?.isActive != true &&
                    now - lastRefillAt > REFILL_COOLDOWN_MS &&
                    activeCount(pool, owner) < MIN_ACTIVE
                ) {
                    lastRefillAt = now
                    autoRefill(repository, pool, owner)
                }

                val profile = repository.selected ?: break
                // A short stall on mobile data is common. One cheap retry keeps
                // the tunnel up; only a second real miss earns a rebuild.
                val ok = healthCheck(tunnelPort, profile.expectedExitIp) ||
                    recheck(tunnelPort, profile.expectedExitIp)
                VpnState.lastCheckAt = System.currentTimeMillis()
                if (ok) {
                    failures = 0
                    // A live but crawling edge is as useless as a dead one: measure
                    // it now and then, and leave it when it cannot carry traffic.
                    if (System.currentTimeMillis() - lastSpeedAt >= SPEED_INTERVAL_MS) {
                        lastSpeedAt = System.currentTimeMillis()
                        val kbps = runner.downloadSpeed(tunnelPort)
                        if (kbps > 0) {
                            VpnState.currentSpeedKbps = kbps
                            pool.markSpeed(profile, profile.server, kbps)
                            // Both sides are small (600 KB) reads, so the share
                            // compares like with like.
                            val reference = maxOf(
                                SPEED_FLOOR_KBPS,
                                (pool.bestLiveKbps(profile, profile.server) * SPEED_REF_RATIO).toLong(),
                            )
                            slowStrikes = if (kbps < reference) slowStrikes + 1 else 0
                            if (slowStrikes >= SPEED_STRIKES) {
                                slowStrikes = 0
                                val moved = rotate(
                                    repository, pool, runner, profile, timed = false,
                                    reason = "медленный адрес: $kbps кбит/с",
                                )
                                if (moved) failures = 0 else break
                            }
                        }
                    }
                    continue
                }
                failures += 1
                if (failures < 2) continue
                if (!rotate(repository, pool, runner, profile, timed = false)) break
                failures = 0
            }
            if (networkMoved) restartOnNewNetwork(repository, pool, runner)
        }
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
            val current = repository.selected
            if (current != null) moveToNewPool(repository, pool, runner, current)
            if (!VpnState.running || closing) return@launch
            updateNotification("Туннель активен · сеть сменилась, перезапуск")
            runCatching { if (TProxyService.TProxyIsRunning()) TProxyService.TProxyStopService() }
            runCatching { tunnel?.close() }
            tunnel = null
            // Let hev release the TUN descriptor before it is created again.
            delay(400)
            if (!VpnState.running || closing) return@launch
            startTunnel(tunnelPort)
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
        return rotate(repository, pool, runner, current, timed = true, reason = "сеть сменилась", quiet = true)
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
    ): Boolean {
        if (!timed) pool.markFailure(current, current.server, reason)

        val now = System.currentTimeMillis()
        while (switches.isNotEmpty() && now - switches.first() > SWITCH_WINDOW_MS) {
            switches.removeFirst()
        }
        if (!timed && switches.size >= MAX_SWITCHES) {
            VpnState.lastError = "Автопереключение остановлено: $MAX_SWITCHES смен за 10 минут"
            updateNotification("Туннель не отвечает · лимит переключений")
            return false
        }
        if (quiet) VpnState.lastError = null

        // Recently used addresses go last, so a second switch is not a return.
        val candidates = pool.rotationOrder(now).filter { it.ip != current.server }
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
            val owner = repository.profiles.firstOrNull { it.id == entry.profileId }
                ?: repository.profiles.firstOrNull { it.port == entry.port && it.transport == entry.transport }
                ?: continue
            val target = owner.copy(server = entry.ip, raw = "")

            val trace = runner.probe(target, XrayRunner.PROBE_PORT)
            val exitOk = owner.expectedExitIp.isEmpty() || trace.exitIp == owner.expectedExitIp
            if (!trace.ok || !exitOk) {
                // A failed pre-check is a real proof this address is not usable now.
                pool.markFailure(owner, entry.ip, "автопроверка: ${trace.message.take(120)}")
                continue
            }

            val error = runner.start(target, tunnelPort)
            if (error != null) {
                pool.markFailure(owner, entry.ip, "ядро не поднялось: ${error.take(120)}")
                continue
            }

            repository.updateServer(owner.id, entry.ip)
            repository.select(owner.id)
            pool.noteRotation(entry.key)
            if (!timed) switches.addLast(now)
            VpnState.currentAddress = entry.ip
            VpnState.currentSpeedKbps = 0
            VpnState.currentProfileName = owner.name
            VpnState.lastSwitchAt = now
            VpnState.lastError = null
            updateNotification("Туннель активен · ${entry.ip}")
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
            val shown = VpnState.currentAddress.ifEmpty { repository.selected?.server.orEmpty() }
            updateNotification("Туннель активен · $shown")
        }
    }

    /**
     * Quick second opinion after one missed health check.
     *
     * Waits a couple of seconds and asks again on a small time budget, so a
     * two-second gap does not turn into a tunnel rebuild.
     */
    private suspend fun recheck(port: Int, expected: String): Boolean {
        delay(RECHECK_PAUSE_MS)
        if (!VpnState.running) return true
        return healthCheck(port, expected, RECHECK_TIMEOUT_MS)
    }

    /** Pool addresses of [profile] that are still live at [at]. */
    private fun activeCount(pool: AddressPool, profile: Profile, at: Long = System.currentTimeMillis()): Int =
        pool.active(at).count {
            it.profileId == profile.id || (it.port == profile.port && it.transport == profile.transport)
        }

    /** Real request through the tunnel: the expected exit IP must come back. */
    private fun healthCheck(port: Int, expected: String, timeoutMs: Int = CHECK_TIMEOUT_MS): Boolean {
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
            if (code != 200) return false
            val ip = body.lineSequence()
                .firstOrNull { it.startsWith("ip=") }
                ?.removePrefix("ip=")
                ?.trim()
                .orEmpty()
            ip.isNotEmpty() && (expected.isEmpty() || ip == expected)
        } catch (error: Throwable) {
            false
        }
    }

    companion object {
        const val ACTION_START = "com.dontpanicma.cfpicker.vpn.START"
        const val ACTION_STOP = "com.dontpanicma.cfpicker.vpn.STOP"
        const val ACTION_SWITCH = "com.dontpanicma.cfpicker.vpn.SWITCH"
        const val EXTRA_SOCKS_PORT = "socks_port"
        const val DEFAULT_SOCKS_PORT = 10808

        private const val MTU = 8500
        private const val TUN_IPV4 = "198.18.0.1"
        private const val TUN_IPV6 = "fc00::1"
        private const val IPV4_PREFIX = 30
        private const val IPV6_PREFIX = 126
        private const val CHANNEL_ID = "cfpicker_vpn"
        private const val NOTIFICATION_ID = 1101

        private const val TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
        private const val CHECK_TIMEOUT_MS = 6_000

        /** Pause before the retry that follows a missed health check. */
        private const val RECHECK_PAUSE_MS = 2_000L

        /** Small time budget for that retry. */
        private const val RECHECK_TIMEOUT_MS = 3_000
        private const val FAST_INTERVAL_MS = 30_000L
        private const val SLOW_INTERVAL_MS = 120_000L
        private const val QUICK_WINDOW_MS = 5 * 60_000L
        private const val SWITCH_WINDOW_MS = 10 * 60_000L
        private const val MAX_SWITCHES = 5

        /** Smallest speed the tunnel may show, in kbit/s. */
        private const val SPEED_FLOOR_KBPS = 1_500L

        /** Share of the fastest live reading below which an address is slow. */
        private const val SPEED_REF_RATIO = 0.15

        /** Bad speed readings in a row before the address is dropped. */
        private const val SPEED_STRIKES = 2

        /** Pause between two speed measurements of the live tunnel. */
        private const val SPEED_INTERVAL_MS = 20 * 60_000L

        /** Short sleep step, so a scheduled rotation is not late by minutes. */
        private const val TICK_MS = 5_000L

        /** Pause after a network switch before the address is moved to the new pool. */
        private const val NETWORK_SETTLE_MS = 8_000L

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
