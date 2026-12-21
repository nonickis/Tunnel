package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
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
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.math.ceil
import kotlin.math.max

/** Result of one port + anti-DPI rule pair. */
data class PairCheck(
    val port: Int,
    val strategyId: String,
    val strategyName: String,
    val ok: Int,
    val probes: Int,
    val medianMs: Long,
    val jitterMs: Long,
    val speedKbps: Long,
    val aliveAfterPause: Boolean,
    val error: String = "",
    val good: Boolean = false,
    val best: Boolean = false,
) {
    val verdict: String
        get() = when {
            best -> "лучшая пара"
            good -> "хорошая"
            ok == 0 -> "не отвечает"
            ok * 10 >= probes * 8 -> "средняя"
            else -> "плохая"
        }
}

/**
 * Finds the best combination of a Cloudflare port and an anti-DPI rule.
 *
 * A rule that works on one edge port can fail on another, so ports and rules
 * are tested together, not one after the other. The run has two phases:
 *
 * 1. A quick check of every port + rule pair (six ports, sixteen rules and
 *    "off"): two short requests; a pair that answers at least once goes on.
 * 2. A full stability check of the best pair of every port: ten requests with
 *    a pause, a speed read, a thirty-second idle and two more requests.
 *
 * The winner is one port + one rule; both are meant to be applied together.
 */
object PairTester {

    private const val WORKERS = 10
    private const val PORT_BASE = 11000
    private const val SCREEN_PROBES = 2
    private const val SCREEN_PAUSE_MS = 400L
    private const val PROBES = 10
    private const val PROBE_PAUSE_MS = 2_000L
    private const val FAILS_BEFORE_STOP = 3
    private const val IDLE_MS = 30_000L
    private const val AFTER_PAUSE = 2
    private const val PROBE_TIMEOUT_MS = 4_000
    private const val SCREEN_DEFAULT_MS = 3_000L
    private const val STABLE_DEFAULT_MS = 55_000L

    var running by mutableStateOf(false)
        private set
    var phase by mutableStateOf("")
        private set
    var done by mutableIntStateOf(0)
        private set
    var total by mutableIntStateOf(0)
        private set
    var progress by mutableStateOf("")
        private set
    var etaSeconds by mutableIntStateOf(0)
        private set
    var message by mutableStateOf("")
        private set
    var testedAt by mutableLongStateOf(0L)
        private set
    var results by mutableStateOf<List<PairCheck>>(emptyList())
        private set
    var best by mutableStateOf<PairCheck?>(null)
        private set

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    private val lock = Any()

    private data class Candidate(
        val port: Int,
        val strategyId: String,
        val strategyName: String,
        val fragment: Fragment?,
    )

    private data class Screen(
        val candidate: Candidate,
        val ok: Int,
        val probes: Int,
        val latencyMs: Long,
        val error: String,
    )

    /** "меньше минуты", "около 2 мин" — for the simple mode. */
    fun etaLabel(seconds: Int = etaSeconds): String = when {
        seconds <= 0 -> ""
        seconds < 60 -> "меньше минуты"
        else -> "около ${(seconds + 30) / 60} мин"
    }

    fun start(
        context: Context,
        runner: XrayRunner,
        profile: Profile,
        ports: List<Int>,
        edgeIp: String = "",
    ) {
        if (running || ports.isEmpty()) return
        if (PortTester.running || StrategyTester.running) {
            message = "Дождитесь конца другого теста"
            return
        }
        if (com.dontpanicma.cfpicker.vpn.VpnState.running) {
            message = "Выключите VPN перед общим тестом"
            return
        }
        val target = edgeIp.ifEmpty { profile.server }
        val pairs = buildList {
            ports.forEach { port ->
                add(Candidate(port, "off", "Без обхода", null))
                AntiDpiStrategies.forEach { strategy ->
                    add(
                        Candidate(
                            port,
                            strategy.id,
                            strategy.name,
                            Fragment("tlshello", strategy.lengths, strategy.delays, strategy.maxSplit),
                        ),
                    )
                }
            }
        }
        running = true
        phase = "1/2 · Быстрый отбор пар"
        done = 0
        total = pairs.size
        setEta(0, total, 0L, SCREEN_DEFAULT_MS)
        progress = ""
        message = ""
        best = null
        results = emptyList()

        job = scope.launch {
            try {
                val screens = screenPhase(runner, profile, target, pairs)
                val chosen = screens
                    .filter { it.ok > 0 }
                    .groupBy { it.candidate.port }
                    .values
                    .mapNotNull { group ->
                        group.maxWithOrNull(
                            compareBy<Screen> { it.ok }
                                .thenByDescending { it.latencyMs },
                        )
                    }
                    .sortedBy { it.candidate.port }
                if (chosen.isEmpty()) {
                    message = "Ни одна пара «порт + правило» не ответила."
                    testedAt = System.currentTimeMillis()
                    progress = ""
                    phase = ""
                    return@launch
                }
                val checked = stablePhase(runner, profile, target, chosen)
                val bestSpeed = checked.maxOfOrNull { it.speedKbps } ?: 0L
                val winner = checked
                    .filter { it.ok > 0 }
                    .maxWithOrNull(
                        compareBy<PairCheck> { it.ok }
                            .thenBy { it.aliveAfterPause }
                            .thenBy { it.speedKbps }
                            .thenByDescending { it.medianMs }
                            .thenByDescending { it.jitterMs },
                    )
                val finalResults = checked.map { r ->
                    val good = r.ok == r.probes &&
                        r.probes == PROBES &&
                        r.aliveAfterPause &&
                        r.jitterMs <= max(150L, r.medianMs / 2) &&
                        r.speedKbps > 0 &&
                        (bestSpeed == 0L || r.speedKbps * 10 >= bestSpeed * 7)
                    r.copy(good = good, best = r.port == winner?.port && r.strategyId == winner.strategyId)
                }.sortedBy { it.port }
                results = finalResults
                val picked = finalResults.firstOrNull { it.best }
                best = picked
                testedAt = System.currentTimeMillis()
                message = if (picked != null) {
                    "Лучшая пара: порт ${picked.port} + ${picked.strategyName} · " +
                        "${picked.ok}/${picked.probes} запросов · ${picked.medianMs} мс · " +
                        "${picked.speedKbps} кбит/с"
                } else {
                    "Порт и правило ответили, но стабильную пару выбрать не удалось."
                }
                progress = ""
                phase = ""
            } catch (e: CancellationException) {
                message = "Тест остановлен: проверено $done из $total"
                throw e
            } catch (e: Throwable) {
                message = "Общий тест прерван: ${e.message.orEmpty()}"
            } finally {
                running = false
                progress = ""
                phase = ""
            }
        }
    }

    fun cancel() {
        job?.cancel()
    }

    private suspend fun screenPhase(
        runner: XrayRunner,
        profile: Profile,
        edgeIp: String,
        pairs: List<Candidate>,
    ): List<Screen> {
        val lockLocal = Any()
        val collected = ArrayList<Screen>()
        val queue = ConcurrentLinkedQueue(pairs)
        synchronized(lock) {
            phase = "1/2 · Быстрый отбор пар"
            done = 0
            total = pairs.size
            phaseStartedAt = System.currentTimeMillis()
            phaseDone = 0
            phaseTotal = pairs.size
            setEta(0, pairs.size, 0L, SCREEN_DEFAULT_MS)
        }
        coroutineScope {
            repeat(minOf(WORKERS, pairs.size)) { index ->
                launch {
                    val workerPort = PORT_BASE + index
                    try {
                        while (isActive) {
                            val candidate = queue.poll() ?: break
                            synchronized(lock) { progress = "порт ${candidate.port} + ${candidate.strategyName}" }
                            val result = screen(runner, profile, edgeIp, candidate, workerPort)
                            synchronized(lock) {
                                collected += result
                                markDone()
                                if (result.ok > 0) {
                                    results = collected
                                        .filter { it.ok > 0 }
                                        .map {
                                            PairCheck(
                                                port = it.candidate.port,
                                                strategyId = it.candidate.strategyId,
                                                strategyName = it.candidate.strategyName,
                                                ok = it.ok,
                                                probes = it.probes,
                                                medianMs = it.latencyMs,
                                                jitterMs = 0,
                                                speedKbps = 0,
                                                aliveAfterPause = false,
                                            )
                                        }
                                        .sortedWith(compareBy({ it.port }, { -it.ok }, { it.medianMs }))
                                }
                            }
                        }
                    } finally {
                        runner.stopProbeCore(workerPort)
                    }
                }
            }
        }
        synchronized(lockLocal) { return collected.toList() }
    }

    private suspend fun stablePhase(
        runner: XrayRunner,
        profile: Profile,
        edgeIp: String,
        chosen: List<Screen>,
    ): List<PairCheck> {
        val collected = ArrayList<PairCheck>()
        val queue = ConcurrentLinkedQueue(chosen)
        synchronized(lock) {
            phase = "2/2 · Проверка стабильности"
            done = 0
            total = chosen.size
            results = emptyList()
            phaseStartedAt = System.currentTimeMillis()
            phaseDone = 0
            phaseTotal = chosen.size
            setEta(0, chosen.size, 0L, STABLE_DEFAULT_MS)
        }
        coroutineScope {
            repeat(minOf(WORKERS, chosen.size)) { index ->
                launch {
                    val workerPort = PORT_BASE + index
                    try {
                        while (isActive) {
                            val screen = queue.poll() ?: break
                            val candidate = screen.candidate
                            synchronized(lock) { progress = "порт ${candidate.port} + ${candidate.strategyName}" }
                            val result = checkStable(runner, profile, edgeIp, candidate, workerPort)
                            synchronized(lock) {
                                collected += result
                                results = collected.sortedBy { it.port }
                                markDone()
                            }
                        }
                    } finally {
                        runner.stopProbeCore(workerPort)
                    }
                }
            }
        }
        return collected.toList()
    }

    private suspend fun screen(
        runner: XrayRunner,
        profile: Profile,
        edgeIp: String,
        candidate: Candidate,
        workerPort: Int,
    ): Screen {
        val probeProfile = profile.copy(server = edgeIp, port = candidate.port, raw = "")
        val startError = runner.startStrategyCore(probeProfile, workerPort, candidate.fragment)
        if (startError != null) {
            return Screen(candidate, 0, 1, 0, "ядро не поднялось: ${startError.take(80)}")
        }
        try {
            var ok = 0
            var probes = 0
            var totalLatency = 0L
            var lastError = ""
            for (index in 0 until SCREEN_PROBES) {
                val trace = runner.traceOn(workerPort, PROBE_TIMEOUT_MS)
                probes += 1
                if (trace.ok) {
                    ok += 1
                    totalLatency += trace.latencyMs
                } else if (lastError.isEmpty()) {
                    lastError = trace.message.take(100)
                }
                if (index < SCREEN_PROBES - 1) delay(SCREEN_PAUSE_MS)
            }
            return Screen(
                candidate = candidate,
                ok = ok,
                probes = probes,
                latencyMs = if (ok > 0) totalLatency / ok else 0L,
                error = if (ok == 0) lastError else "",
            )
        } finally {
            runner.stopProbeCore(workerPort)
        }
    }

    private suspend fun checkStable(
        runner: XrayRunner,
        profile: Profile,
        edgeIp: String,
        candidate: Candidate,
        workerPort: Int,
    ): PairCheck {
        val probeProfile = profile.copy(server = edgeIp, port = candidate.port, raw = "")
        val startError = runner.startStrategyCore(probeProfile, workerPort, candidate.fragment)
        if (startError != null) {
            return PairCheck(
                candidate.port, candidate.strategyId, candidate.strategyName,
                0, 1, 0, 0, 0, false, "ядро не поднялось: ${startError.take(80)}",
            )
        }
        try {
            val latencies = ArrayList<Long>(PROBES)
            var ok = 0
            var streak = 0
            var attempted = 0
            var error = ""
            for (index in 0 until PROBES) {
                attempted += 1
                val trace = runner.traceOn(workerPort, PROBE_TIMEOUT_MS)
                if (trace.ok) {
                    ok += 1
                    streak = 0
                    if (trace.latencyMs > 0) latencies += trace.latencyMs
                } else {
                    streak += 1
                    if (error.isEmpty()) error = trace.message.take(120)
                    if (streak >= FAILS_BEFORE_STOP) break
                }
                if (index < PROBES - 1) delay(PROBE_PAUSE_MS)
            }
            val median = median(latencies)
            val jitter = if (latencies.isEmpty()) 0L else max(0L, p90(latencies) - median)
            if (ok == 0) {
                return PairCheck(
                    candidate.port, candidate.strategyId, candidate.strategyName,
                    0, attempted, 0, 0, 0, false, error,
                )
            }
            val speed = runner.downloadSpeed(workerPort)
            delay(IDLE_MS)
            var afterOk = 0
            for (index in 0 until AFTER_PAUSE) {
                val trace = runner.traceOn(workerPort, PROBE_TIMEOUT_MS)
                if (trace.ok) afterOk += 1
            }
            return PairCheck(
                port = candidate.port,
                strategyId = candidate.strategyId,
                strategyName = candidate.strategyName,
                ok = ok,
                probes = attempted,
                medianMs = median,
                jitterMs = jitter,
                speedKbps = speed,
                aliveAfterPause = afterOk == AFTER_PAUSE,
                error = if (afterOk < AFTER_PAUSE) "Не ответил после паузы" else "",
            )
        } finally {
            runner.stopProbeCore(workerPort)
        }
    }

    private var phaseStartedAt = 0L
    private var phaseDone = 0
    private var phaseTotal = 0

    private fun markDone() {
        done += 1
        phaseDone += 1
        setEta(phaseDone, phaseTotal, System.currentTimeMillis() - phaseStartedAt, STABLE_DEFAULT_MS)
    }

    private fun setEta(completed: Int, all: Int, elapsedMs: Long, defaultMs: Long) {
        val remaining = (all - completed).coerceAtLeast(0)
        if (remaining == 0) {
            etaSeconds = 0
            return
        }
        val workers = minOf(WORKERS, all).coerceAtLeast(1)
        val average = if (completed > 0) elapsedMs / completed else defaultMs
        val waves = ceil(remaining.toDouble() / workers).toInt().coerceAtLeast(1)
        etaSeconds = (waves * average / 1000L).toInt().coerceAtLeast(1)
    }

    private fun median(values: List<Long>): Long {
        if (values.isEmpty()) return 0L
        val sorted = values.sorted()
        return sorted[sorted.size / 2]
    }

    private fun p90(values: List<Long>): Long {
        if (values.isEmpty()) return 0L
        val sorted = values.sorted()
        val index = ((sorted.size * 9 - 1) / 10).coerceIn(0, sorted.size - 1)
        return sorted[index]
    }
}
