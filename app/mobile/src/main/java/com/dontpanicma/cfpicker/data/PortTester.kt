package com.dontpanicma.cfpicker.data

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
import kotlin.math.max

/** Result of checking one Cloudflare port with the same profile and edge IP. */
data class PortCheck(
    val port: Int,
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
            best -> "лучший"
            good -> "хороший"
            ok == 0 -> "не отвечает"
            ok * 10 >= probes * 8 -> "средний"
            else -> "плохой"
        }
}

/**
 * Checks the Cloudflare edge ports one profile can use.
 *
 * Every port is tested with the same profile and the same edge IP, so only the
 * port changes: ten requests with a pause, a speed download, a thirty-second
 * idle and two more requests. Three ports run at a time, each on its own core.
 * The result shows whether the port answers, its latency spread, speed and
 * whether it survives the idle.
 */
object PortTester {

    private const val WORKERS = 3
    private const val PORT_BASE = 10960
    private const val PROBES = 10
    private const val PROBE_PAUSE_MS = 2_000L
    private const val FAILS_BEFORE_STOP = 3
    private const val IDLE_MS = 30_000L
    private const val AFTER_PAUSE = 2

    var running by mutableStateOf(false)
        private set
    var done by mutableIntStateOf(0)
        private set
    var total by mutableIntStateOf(0)
        private set
    var progress by mutableStateOf("")
        private set
    var message by mutableStateOf("")
        private set
    var testedAt by mutableLongStateOf(0L)
        private set
    var results by mutableStateOf<List<PortCheck>>(emptyList())
        private set

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    private val lock = Any()

    fun start(
        runner: XrayRunner,
        profile: Profile,
        ports: List<Int>,
        edgeIp: String = "",
    ) {
        if (running || ports.isEmpty()) return
        if (com.dontpanicma.cfpicker.vpn.VpnState.running) {
            message = "Выключите VPN перед проверкой портов"
            return
        }
        val target = edgeIp.ifEmpty { profile.server }
        running = true
        done = 0
        total = ports.size
        progress = ""
        message = ""
        results = emptyList()

        job = scope.launch {
            val collected = mutableListOf<PortCheck>()
            try {
                val queue = ConcurrentLinkedQueue(ports)
                coroutineScope {
                    repeat(minOf(WORKERS, ports.size)) { index ->
                        launch {
                            val workerPort = PORT_BASE + index
                            while (isActive) {
                                val port = queue.poll() ?: break
                                progress = "порт $port"
                                val result = check(runner, profile, target, port, workerPort)
                                synchronized(lock) {
                                    collected += result
                                    done += 1
                                    results = collected.sortedBy { it.port }
                                }
                            }
                        }
                    }
                }
                val bestSpeed = collected.maxOfOrNull { it.speedKbps } ?: 0L
                val best = collected
                    .filter { it.ok > 0 }
                    .maxWithOrNull(
                        compareBy<PortCheck> { it.ok }
                            .thenBy { it.speedKbps }
                            .thenByDescending { it.medianMs },
                    )
                results = collected.map { r ->
                    val good = r.ok == r.probes &&
                        r.probes == PROBES &&
                        r.aliveAfterPause &&
                        r.jitterMs <= max(150L, r.medianMs / 2) &&
                        r.speedKbps > 0 &&
                        (bestSpeed == 0L || r.speedKbps * 10 >= bestSpeed * 7)
                    r.copy(good = good, best = r.port == best?.port)
                }.sortedBy { it.port }
                testedAt = System.currentTimeMillis()
                progress = ""
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                message = "Тест портов прерван: ${e.message.orEmpty()}"
            } finally {
                running = false
            }
        }
    }

    fun cancel() {
        job?.cancel()
    }

    private suspend fun check(
        runner: XrayRunner,
        profile: Profile,
        edgeIp: String,
        port: Int,
        workerPort: Int,
    ): PortCheck {
        val probeProfile = profile.copy(server = edgeIp, port = port, raw = "")
        val latencies = ArrayList<Long>(PROBES)
        var ok = 0
        var streak = 0
        var attempted = 0
        var error = ""
        for (index in 0 until PROBES) {
            attempted += 1
            val trace = runner.probe(probeProfile, port = workerPort, speedProbe = false)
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

        // A port that never answered has no reason to spend time on speed or idle.
        if (ok == 0) {
            return PortCheck(
                port = port,
                ok = 0,
                probes = attempted,
                medianMs = 0,
                jitterMs = 0,
                speedKbps = 0,
                aliveAfterPause = false,
                error = error,
            )
        }

        val speedTrace = runner.probe(probeProfile, port = workerPort, speedProbe = true)
        val speed = if (speedTrace.ok) speedTrace.speedKbps else 0L

        delay(IDLE_MS)
        var afterOk = 0
        for (index in 0 until AFTER_PAUSE) {
            val trace = runner.probe(probeProfile, port = workerPort, speedProbe = false)
            if (trace.ok) afterOk += 1
        }
        return PortCheck(
            port = port,
            ok = ok,
            probes = attempted,
            medianMs = median,
            jitterMs = jitter,
            speedKbps = speed,
            aliveAfterPause = afterOk == AFTER_PAUSE,
            error = if (afterOk < AFTER_PAUSE) "Не ответил после паузы" else "",
        )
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
