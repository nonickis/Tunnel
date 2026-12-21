package com.dontpanicma.cfpicker.data

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.Locale
import kotlin.math.max

/**
 * Keeps one address under load for a couple of minutes and decides whether it
 * belongs in the verified list.
 *
 * A good address passes all ten requests with no miss, keeps a steady latency
 * and survives a download and a long idle. A bad one is removed from the pool
 * at once, without a cooldown. Each subnet (/24) is worked until it has
 * [TARGET_PER_SUBNET] verified addresses or runs out of candidates.
 *
 * Twelve addresses are checked at the same time on their own SOCKS ports, so a
 * good address costs about 2.5–3 minutes while a bad one is dropped in seconds
 * after the first failures.
 */
object StabilityChecker {

    var running by mutableStateOf(false)
        private set
    var tested by mutableIntStateOf(0)
        private set
    var good by mutableIntStateOf(0)
        private set
    var removed by mutableIntStateOf(0)
        private set
    var targetTotal by mutableIntStateOf(0)
        private set
    var progress by mutableStateOf("")
        private set
    var lastResult by mutableStateOf("")
        private set
    var message by mutableStateOf("")
        private set

    private const val WORKERS = 12
    private const val PORT_BASE = 10940
    private const val PROBES = 10
    private const val PROBE_PAUSE_MS = 2_000L
    private const val PROBE_TIMEOUT_MS = 5_000
    private const val MAX_FAILURES = 2
    private const val IDLE_MS = 105_000L
    private const val LATENCY_SHARE = 3L
    private const val LATENCY_FLOOR_MS = 500L

    /** Default verified addresses wanted in every /24 of the pool. */
    const val TARGET_PER_SUBNET = 4

    private const val PREFS = "cfpicker"
    private const val KEY_TARGET = "stable_per_subnet"

    /** How many verified addresses per /24 the owner wants. */
    fun targetFor(context: android.content.Context): Int =
        context.getSharedPreferences(PREFS, android.content.Context.MODE_PRIVATE)
            .getInt(KEY_TARGET, TARGET_PER_SUBNET)
            .coerceIn(1, 30)

    fun setTarget(context: android.content.Context, value: Int) {
        context.getSharedPreferences(PREFS, android.content.Context.MODE_PRIVATE)
            .edit()
            .putInt(KEY_TARGET, value.coerceIn(1, 30))
            .apply()
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null

    private data class Outcome(
        val good: Boolean,
        val ok: Int,
        val latencyMs: Long,
        val jitterMs: Long,
        val speedKbps: Long,
        val exitIp: String,
        val reason: String,
    )

    private fun matches(entry: PoolEntry, profile: Profile): Boolean =
        !entry.banned && (entry.profileId == profile.id ||
            (entry.port == profile.port && entry.transport == profile.transport))

    /** Checks the pool as it is now: a one-shot run over all known addresses. */
    fun start(
        pool: AddressPool,
        runner: XrayRunner,
        profile: Profile,
        perSubnet: Int = TARGET_PER_SUBNET,
    ) {
        if (running) return
        if (com.dontpanicma.cfpicker.vpn.VpnState.running) {
            message = "Выключите VPN перед проверкой стабильности"
            return
        }
        val candidates = pool.entries.filter { matches(it, profile) }
        if (candidates.isEmpty()) {
            message = "В пуле нет адресов для этого профиля"
            return
        }
        val ordered = candidates.sortedWith(
            compareByDescending<PoolEntry> { it.liked || pool.isSubnetLiked(it.subnet) }
                .thenByDescending { it.speedRank }
                .thenByDescending { it.score }
                .thenBy { it.latencyMs },
        )
        val queues = LinkedHashMap<String, ArrayDeque<PoolEntry>>()
        for (entry in ordered) queues.getOrPut(entry.subnet) { ArrayDeque() }.addLast(entry)
        launchSession(pool, runner, profile, queues, isScanning = null, perSubnet = perSubnet)
    }

    /**
     * Runs together with an IP scan: watches the pool for fresh working
     * addresses and checks them as they arrive. When the scan ends, the check
     * finishes the candidates it still has and stops.
     */
    fun startLive(
        pool: AddressPool,
        runner: XrayRunner,
        profile: Profile,
        perSubnet: Int = TARGET_PER_SUBNET,
        isScanning: () -> Boolean,
    ) {
        if (running) return
        if (com.dontpanicma.cfpicker.vpn.VpnState.running) {
            message = "Выключите VPN перед проверкой стабильности"
            return
        }
        launchSession(pool, runner, profile, LinkedHashMap(), isScanning = isScanning, perSubnet = perSubnet)
    }

    private fun launchSession(
        pool: AddressPool,
        runner: XrayRunner,
        profile: Profile,
        initialQueues: LinkedHashMap<String, ArrayDeque<PoolEntry>>,
        isScanning: (() -> Boolean)?,
        perSubnet: Int = TARGET_PER_SUBNET,
    ) {
        if (running) return
        running = true
        tested = 0
        good = 0
        removed = 0
        lastResult = ""
        message = ""
        progress = "Готовлю проверку…"

        val live = isScanning != null
        val lock = Any()
        val queues = initialQueues
        /** How many candidates of a subnet were seen so far, good or bad. */
        val discovered = HashMap<String, Int>()
        val seen = HashSet<String>()
        for ((subnet, queue) in queues) {
            discovered[subnet] = queue.size
            for (entry in queue) seen += entry.key
        }
        val keys = queues.keys.toMutableList()
        val targets = HashMap<String, Int>()
        for (subnet in keys) targets[subnet] = minOf(perSubnet, discovered.getValue(subnet))
        targetTotal = targets.values.sum()
        val goodBySubnet = HashMap<String, Int>()
        val flightBySubnet = HashMap<String, Int>()
        var roundRobin = 0
        var feedDone = !live

        fun targetOf(subnet: String): Int =
            minOf(perSubnet, discovered[subnet] ?: 0)

        fun feedFromPool() {
            val snapshot = runCatching { pool.entries.toList() }.getOrDefault(emptyList())
            synchronized(lock) {
                var changed = false
                for (entry in snapshot) {
                    if (!matches(entry, profile)) continue
                    if (!seen.add(entry.key)) continue
                    val subnet = entry.subnet
                    queues.getOrPut(subnet) { ArrayDeque() }.addLast(entry)
                    discovered[subnet] = (discovered[subnet] ?: 0) + 1
                    if (subnet !in keys) keys += subnet
                    targets[subnet] = targetOf(subnet)
                    changed = true
                }
                if (changed) targetTotal = targets.values.sum()
            }
        }

        fun nextTask(): Pair<String, PoolEntry>? {
            if (keys.isEmpty()) return null
            for (step in keys.indices) {
                val index = (roundRobin + step) % keys.size
                val subnet = keys[index]
                val queue = queues.getValue(subnet)
                val target = targetOf(subnet)
                val found = goodBySubnet[subnet] ?: 0
                val flight = flightBySubnet[subnet] ?: 0
                if (found + flight >= target) continue
                if (queue.isEmpty()) continue
                val entry = queue.removeFirst()
                flightBySubnet[subnet] = flight + 1
                roundRobin = (index + 1) % keys.size
                return subnet to entry
            }
            return null
        }

        job = scope.launch {
            val startedAt = System.currentTimeMillis()
            try {
                pool.clearStable()
                coroutineScope {
                    if (isScanning != null) {
                        launch {
                            while (isActive) {
                                val scanning = runCatching { isScanning() }.getOrDefault(false)
                                feedFromPool()
                                if (!scanning) {
                                    // One last read: the scan may have put its final
                                    // address into the pool right before it stopped.
                                    feedFromPool()
                                    synchronized(lock) { feedDone = true }
                                    break
                                }
                                delay(250)
                            }
                        }
                    }
                    repeat(WORKERS) { worker ->
                        launch {
                            val port = PORT_BASE + worker
                            try {
                                while (isActive) {
                                    val task = synchronized(lock) { nextTask() }
                                    if (task == null) {
                                        if (!live) break
                                        val done = synchronized(lock) { feedDone }
                                        if (done) break
                                        delay(250)
                                        continue
                                    }
                                    val (subnet, entry) = task
                                    synchronized(lock) {
                                        progress = "Проверяю ${entry.ip} · подсеть ${entry.subnet}.0/24 · " +
                                            "стабильных $good из $targetTotal"
                                    }
                                    val outcome = test(entry.ip, profile, runner, port)
                                    if (outcome.good) {
                                        pool.markStable(
                                            profile = profile,
                                            ip = entry.ip,
                                            latencyMs = outcome.latencyMs,
                                            jitterMs = outcome.jitterMs,
                                            ok = outcome.ok,
                                            speedKbps = outcome.speedKbps,
                                            exitIp = outcome.exitIp,
                                            rule = runner.dpiKey(),
                                        )
                                    } else {
                                        pool.forget(entry)
                                    }
                                    synchronized(lock) {
                                        tested += 1
                                        if (outcome.good) {
                                            good += 1
                                            goodBySubnet[subnet] = (goodBySubnet[subnet] ?: 0) + 1
                                            lastResult = "${entry.ip} стабилен · ${outcome.ok}/$PROBES · " +
                                                "разброс ${outcome.jitterMs} мс · " +
                                                String.format(Locale.US, "%.1f Мбит/с", outcome.speedKbps / 1000.0)
                                        } else {
                                            removed += 1
                                            lastResult = "${entry.ip} удалён: ${outcome.reason}"
                                        }
                                        flightBySubnet[subnet] = ((flightBySubnet[subnet] ?: 1) - 1).coerceAtLeast(0)
                                        progress = "Проверено $tested · стабильных $good из $targetTotal · " +
                                            "удалено $removed"
                                    }
                                }
                            } finally {
                                runner.stopProbeCore(port)
                            }
                        }
                    }
                }
                val incomplete = synchronized(lock) {
                    keys.count { subnet ->
                        (goodBySubnet[subnet] ?: 0) < targetOf(subnet)
                    }
                }
                val secs = (System.currentTimeMillis() - startedAt) / 1000
                message = (if (live) "Стабильность с подбором: " else "Готово: ") +
                    "стабильных $good из $targetTotal · удалено $removed · $secs с" +
                    if (incomplete > 0) " · не хватило адресов в $incomplete подсет." else ""
            } catch (error: CancellationException) {
                message = "Остановлено: проверено $tested, стабильных $good, удалено $removed"
                throw error
            } catch (error: Throwable) {
                message = "Проверка прервана: ${error.message ?: error.javaClass.simpleName}"
            } finally {
                running = false
                progress = ""
                job = null
            }
        }
    }

    fun cancel() {
        if (!running) return
        job?.cancel()
    }

    private suspend fun test(
        ip: String,
        profile: Profile,
        runner: XrayRunner,
        port: Int,
    ): Outcome {
        val target = profile.copy(server = ip, raw = "")
        val startError = runner.startProbeCore(target, port)
        if (startError != null) {
            throw IllegalStateException("ядро не подняло порт $port: ${startError.take(160)}")
        }
        try {
            val latencies = ArrayList<Long>(PROBES)
            var failures = 0
            var lastFail = ""
            var lastExit = ""
            for (index in 0 until PROBES) {
                val trace = runner.traceOn(port, PROBE_TIMEOUT_MS)
                if (trace.ok) {
                    latencies += trace.latencyMs
                    lastExit = trace.exitIp.orEmpty()
                } else {
                    failures += 1
                    lastFail = trace.message
                    if (failures >= MAX_FAILURES) break
                }
                if (index < PROBES - 1 && failures < MAX_FAILURES) delay(PROBE_PAUSE_MS)
            }
            if (failures > 0) {
                return Outcome(
                    good = false,
                    ok = latencies.size,
                    latencyMs = 0,
                    jitterMs = 0,
                    speedKbps = 0,
                    exitIp = lastExit,
                    reason = if (failures >= MAX_FAILURES) {
                        "нет ответа: ${lastFail.take(80)}"
                    } else {
                        "сбой $failures из $PROBES: ${lastFail.take(80)}"
                    },
                )
            }
            val sorted = latencies.sorted()
            val median = sorted[sorted.size / 2]
            val p90Index = ((sorted.size * 9 + 9) / 10 - 1).coerceIn(0, sorted.size - 1)
            val p90 = sorted[p90Index]
            val jitter = p90 - median
            val limit = max(LATENCY_FLOOR_MS, median * LATENCY_SHARE)
            if (p90 > limit) {
                return Outcome(
                    good = false,
                    ok = latencies.size,
                    latencyMs = median,
                    jitterMs = jitter,
                    speedKbps = 0,
                    exitIp = lastExit,
                    reason = "задержка скачет: медиана $median мс, p90 $p90 мс",
                )
            }
            val kbps = runner.measureSpeed(port)
            if (kbps <= 0) {
                return Outcome(
                    good = false,
                    ok = latencies.size,
                    latencyMs = median,
                    jitterMs = jitter,
                    speedKbps = 0,
                    exitIp = lastExit,
                    reason = "загрузка не прошла",
                )
            }
            val channel = runner.openIdleChannel(port)
                ?: return Outcome(
                    good = false,
                    ok = latencies.size,
                    latencyMs = median,
                    jitterMs = jitter,
                    speedKbps = kbps,
                    exitIp = lastExit,
                    reason = "соединение для простоя не открылось",
                )
            val alive = try {
                delay(IDLE_MS)
                channel.stillAlive()
            } finally {
                channel.close()
            }
            if (!alive) {
                return Outcome(
                    good = false,
                    ok = latencies.size,
                    latencyMs = median,
                    jitterMs = jitter,
                    speedKbps = kbps,
                    exitIp = lastExit,
                    reason = "соединение умерло после ${IDLE_MS / 1000} с простоя",
                )
            }
            return Outcome(
                good = true,
                ok = latencies.size,
                latencyMs = median,
                jitterMs = jitter,
                speedKbps = kbps,
                exitIp = lastExit,
                reason = "ок",
            )
        } finally {
            runner.stopProbeCore(port)
        }
    }
}
