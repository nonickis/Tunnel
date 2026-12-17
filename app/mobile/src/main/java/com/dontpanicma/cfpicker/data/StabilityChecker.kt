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
 * Three addresses are checked at the same time on their own SOCKS ports, so a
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

    private const val WORKERS = 3
    private const val PORT_BASE = 10870
    private const val PROBES = 10
    private const val PROBE_PAUSE_MS = 3_000L
    private const val PROBE_TIMEOUT_MS = 5_000
    private const val MAX_FAILURES = 2
    private const val IDLE_MS = 105_000L
    private const val LATENCY_SHARE = 3L
    private const val LATENCY_FLOOR_MS = 500L

    /** Verified addresses wanted in every /24 of the pool. */
    const val TARGET_PER_SUBNET = 4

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

    fun start(pool: AddressPool, runner: XrayRunner, profile: Profile) {
        if (running) return
        if (com.dontpanicma.cfpicker.vpn.VpnState.running) {
            message = "Выключите VPN перед проверкой стабильности"
            return
        }
        val candidates = pool.entries.filter {
            !it.banned && (it.profileId == profile.id ||
                (it.port == profile.port && it.transport == profile.transport))
        }
        if (candidates.isEmpty()) {
            message = "В пуле нет адресов для этого профиля"
            return
        }
        running = true
        tested = 0
        good = 0
        removed = 0
        lastResult = ""
        message = ""
        val ordered = candidates.sortedWith(
            compareByDescending<PoolEntry> { it.liked || pool.isSubnetLiked(it.subnet) }
                .thenByDescending { it.speedRank }
                .thenByDescending { it.score }
                .thenBy { it.latencyMs },
        )
        val queues = LinkedHashMap<String, ArrayDeque<PoolEntry>>()
        for (entry in ordered) queues.getOrPut(entry.subnet) { ArrayDeque() }.addLast(entry)
        val counts = queues.mapValues { it.value.size }
        val targets = counts.mapValues { minOf(TARGET_PER_SUBNET, it.value) }
        targetTotal = targets.values.sum()
        progress = "Готовлю проверку…"

        val lock = Any()
        val goodBySubnet = HashMap<String, Int>()
        val flightBySubnet = HashMap<String, Int>()
        val keys = queues.keys.toList()
        var roundRobin = 0

        fun nextTask(): Pair<String, PoolEntry>? {
            for (step in keys.indices) {
                val index = (roundRobin + step) % keys.size
                val subnet = keys[index]
                val queue = queues.getValue(subnet)
                val target = targets.getValue(subnet)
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
                    repeat(WORKERS) { worker ->
                        launch {
                            val port = PORT_BASE + worker
                            try {
                                while (isActive) {
                                    val task = synchronized(lock) { nextTask() } ?: break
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
                val incomplete = keys.count { subnet ->
                    (goodBySubnet[subnet] ?: 0) < targets.getValue(subnet)
                }
                val secs = (System.currentTimeMillis() - startedAt) / 1000
                message = "Готово: стабильных $good из $targetTotal · удалено $removed · $secs с" +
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
                val expected = profile.expectedExitIp
                val exitOk = trace.ok && (expected.isEmpty() || trace.exitIp == expected)
                if (exitOk) {
                    latencies += trace.latencyMs
                    lastExit = trace.exitIp.orEmpty()
                } else {
                    failures += 1
                    lastFail = if (trace.ok) {
                        "выход ${trace.exitIp} вместо $expected"
                    } else {
                        trace.message
                    }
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
