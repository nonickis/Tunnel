package com.dontpanicma.cfpicker.data

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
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

/** Result of one strategy on the current network. */
data class StrategyResult(
    val id: String,
    val name: String,
    val probesOk: Int,
    val probes: Int,
    val latencyMs: Long,
    val speedKbps: Long,
    val note: String,
) {
    /** At least 90% of the probes answered: occasional misses are allowed. */
    val passed: Boolean get() = probes > 0 && probesOk * 10 >= probes * 9
}

/**
 * Runs every anti-DPI preset (and "off" as a baseline) over a real profile
 * on the current network and ranks them.
 *
 * The test is a small set of trace requests through a fresh core per strategy,
 * plus one small download for a strategy that passed all requests. It shows
 * which strategy lets traffic through on this network right now.
 */
object StrategyTester {

    var running by mutableStateOf(false)
        private set
    var current by mutableStateOf("")
        private set
    var done by mutableIntStateOf(0)
        private set
    var total by mutableIntStateOf(0)
        private set
    var results by mutableStateOf<List<StrategyResult>>(emptyList())
        private set
    var message by mutableStateOf("")
        private set
    var best by mutableStateOf<String?>(null)
        private set

    /** All strategies run at once, one core each, so the time window is the same. */
    private const val WORKERS = 9
    private const val PORT_BASE = 10960
    /** Probes per round and rounds spaced over time: a few minutes in total. */
    private const val PROBES_PER_ROUND = 5
    private const val ROUNDS = 3
    private const val PROBE_PAUSE_MS = 1_000L
    private const val ROUND_PAUSE_MS = 20_000L
    private const val PROBE_TIMEOUT_MS = 4_000
    private const val PREFS = "cfpicker"

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null

    /** Network class: Wi-Fi and mobile data react to DPI in different ways. */
    fun networkKey(context: Context): String {
        return runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val caps = cm.getNetworkCapabilities(cm.activeNetwork)
            when {
                caps == null -> "other"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                else -> "other"
            }
        }.getOrDefault("other")
    }

    fun networkTitle(key: String): String = when (key) {
        "wifi" -> "Wi-Fi"
        "mobile" -> "мобильная сеть"
        "ethernet" -> "Ethernet"
        else -> "сеть"
    }

    private fun keyBest(network: String) = "antidpi_best_$network"

    /** Saved best strategy id for this network, if a test was run before. */
    fun savedBest(context: Context, network: String = networkKey(context)): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(keyBest(network), null)

    private fun saveBest(context: Context, network: String, id: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString(keyBest(network), id).apply()
    }

    private data class Candidate(val id: String, val name: String, val fragment: Fragment?)

    private fun candidates(): List<Candidate> =
        listOf(Candidate("off", "Без обхода", null)) +
            AntiDpiStrategies.map { s ->
                Candidate(s.id, s.name, Fragment("tlshello", s.lengths, s.delays, s.maxSplit))
            }

    fun start(context: Context, profile: Profile, runner: XrayRunner) {
        if (running) return
        if (com.dontpanicma.cfpicker.vpn.VpnState.running) {
            message = "Выключите VPN перед тестом стратегий"
            return
        }
        val app = context.applicationContext
        val list = candidates()
        running = true
        current = ""
        done = 0
        total = list.size
        results = emptyList()
        message = ""
        best = null
        val network = networkKey(app)
        val lock = Any()
        val collected = ArrayList<StrategyResult>()

        job = scope.launch {
            try {
                coroutineScope {
                    var next = 0
                    repeat(WORKERS) { worker ->
                        launch {
                            val port = PORT_BASE + worker
                            try {
                                while (isActive) {
                                    val candidate = synchronized(lock) {
                                        if (next >= list.size) null else list[next++]
                                    } ?: break
                                    synchronized(lock) { current = candidate.name }
                                    val result = test(profile, runner, candidate, port)
                                    synchronized(lock) {
                                        collected += result
                                        results = collected.sortedWith(
                                            compareByDescending<StrategyResult> { it.passed }
                                                .thenByDescending { if (it.probes > 0) it.probesOk.toDouble() / it.probes else 0.0 }
                                                .thenBy { it.latencyMs }
                                                .thenByDescending { it.speedKbps },
                                        )
                                        done += 1
                                    }
                                }
                            } finally {
                                runner.stopProbeCore(port)
                            }
                        }
                    }
                }
                val sorted = synchronized(lock) { results }
                val winner = sorted.firstOrNull { it.passed }
                if (winner != null) {
                    best = winner.id
                    saveBest(app, network, winner.id)
                    message = "Лучшая в этой сети (${networkTitle(network)}): ${winner.name} · " +
                        "${winner.probesOk}/${winner.probes} запросов · ${winner.latencyMs} мс"
                } else {
                    message = "Ни одна стратегия не прошла тест. " +
                        "Проверьте адрес профиля и сеть."
                }
            } catch (error: CancellationException) {
                message = "Остановлено: проверено $done из $total"
                throw error
            } catch (error: Throwable) {
                message = "Тест прерван: ${error.message ?: error.javaClass.simpleName}"
            } finally {
                running = false
                current = ""
                job = null
            }
        }
    }

    fun cancel() {
        if (!running) return
        job?.cancel()
    }

    private suspend fun test(
        profile: Profile,
        runner: XrayRunner,
        candidate: Candidate,
        port: Int,
    ): StrategyResult {
        val total = PROBES_PER_ROUND * ROUNDS
        val startError = runner.startStrategyCore(profile, port, candidate.fragment)
        if (startError != null) {
            return StrategyResult(
                candidate.id, candidate.name, 0, total, 0, 0,
                "ядро не поднялось: ${startError.take(80)}",
            )
        }
        try {
            var ok = 0
            var failures = 0
            var totalLatency = 0L
            var lastError = ""
            for (round in 0 until ROUNDS) {
                for (index in 0 until PROBES_PER_ROUND) {
                    val trace = runner.traceOn(port, PROBE_TIMEOUT_MS)
                    if (trace.ok) {
                        ok += 1
                        totalLatency += trace.latencyMs
                    } else {
                        failures += 1
                        lastError = trace.message
                    }
                    if (index < PROBES_PER_ROUND - 1 || round < ROUNDS - 1) {
                        delay(PROBE_PAUSE_MS)
                    }
                }
                if (round < ROUNDS - 1) delay(ROUND_PAUSE_MS)
            }
            val latency = if (ok > 0) totalLatency / ok else 0L
            val result = StrategyResult(
                candidate.id, candidate.name, ok, total, latency, 0, "",
            )
            if (!result.passed) {
                return StrategyResult(
                    candidate.id, candidate.name, ok, total, latency, 0,
                    if (lastError.isNotEmpty()) "сбой $failures из $total: ${lastError.take(60)}"
                    else "сбой $failures из $total",
                )
            }
            val speed = runner.downloadSpeed(port)
            return StrategyResult(
                candidate.id, candidate.name, ok, total, latency, speed, "",
            )
        } finally {
            runner.stopProbeCore(port)
        }
    }
}
