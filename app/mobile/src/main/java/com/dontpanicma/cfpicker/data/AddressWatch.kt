package com.dontpanicma.cfpicker.data

import android.content.Context
import com.dontpanicma.cfpicker.vpn.VpnState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Background watch of the pool while the tunnel runs.
 *
 * It works slowly, one address at a time, on its own SOCKS port, so the live
 * tunnel keeps its path and its speed. Two lists share the turns:
 *
 *  - a stable address is proven again from time to time; one miss rests it and
 *    a second miss drops its stable mark, so the verified list stays alive;
 *  - a rejected address (not stable, resting or dropped) is checked again now
 *    and then; when it answers, it goes to the tail of [SwitchQueue].
 *
 * The queue is what a switch takes first, so the tunnel moves to an address
 * proven moments ago instead of walking through dead candidates.
 */
object AddressWatch {

    /** Own SOCKS port; the live core and the rotation probes use other ports. */
    const val PORT = 10817

    /** Pause between two checks: one address about every twenty seconds. */
    private const val PAUSE_MS = 20_000L
    private const val FIRST_PAUSE_MS = 12_000L

    /** How long a stable address stays trusted before it is checked again. */
    private const val STABLE_RECHECK_MS = 3 * 60_000L

    /**
     * A fresh core needs a few seconds on a mobile network: the short scan
     * timeout called healthy addresses dead and cleared their stable marks.
     */
    private const val TRACE_TIMEOUT_MS = 8_000

    /** Pause before the second attempt of one check. */
    private const val RETRY_PAUSE_MS = 1_000L

    /** Smallest gap between two checks of the same rejected address. */
    private const val REJECTED_RECHECK_MS = 5 * 60_000L

    /** Background log lines are rare: a check every twenty seconds is noise. */
    private const val LOG_PAUSE_MS = 60_000L

    /** Misses in a row across all addresses that mean the link itself is bad. */
    private const val MASS_FAILURE_LIMIT = 3

    /** Quiet time after such a run: the pool stays as it is. */
    private const val MASS_PAUSE_MS = 10 * 60_000L

    /** Bound of the in-memory "last checked" map. */
    private const val MAX_REMEMBERED = 400

    /**
     * A stable address must prove that it carries a download this often. A
     * network can start freezing a path after 16-24 KB while a tiny request
     * still passes, so this check keeps the verified list free of frozen
     * addresses. It reuses one core and reads only [DATA_BYTES], so the cost in
     * battery and data is small.
     */
    private const val DATA_RECHECK_MS = 2 * 60 * 60_000L
    private const val DATA_BYTES = 60_000

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    private val lastChecked = HashMap<String, Long>()
    private val lastDataChecked = HashMap<String, Long>()
    private var turn = 0
    private var lastLogAt = 0L
    private var missRun = 0
    private var pauseUntil = 0L

    fun start(context: Context) {
        if (job?.isActive == true) return
        missRun = 0
        pauseUntil = 0L
        val app = context.applicationContext
        job = scope.launch {
            delay(FIRST_PAUSE_MS)
            while (isActive) {
                try {
                    step(app)
                } catch (error: CancellationException) {
                    throw error
                } catch (_: Throwable) {
                    // One bad probe must not stop the watch.
                }
                delay(PAUSE_MS)
            }
        }
    }

    fun stop() {
        job?.cancel()
        job = null
    }

    private suspend fun step(context: Context) {
        if (!VpnState.running) return
        if (ModeStore(context).client != ClientKind.PICKER) return
        val repository = ProfileRepository.shared(context)
        val owner = repository.selectedFor(ClientKind.PICKER) ?: return
        val pool = AddressPool.shared(context)
        val queue = SwitchQueue.shared(context)
        val runner = XrayRunner.shared(context)
        val live = VpnState.currentAddress.ifEmpty { owner.server }
        val now = System.currentTimeMillis()
        if (now < pauseUntil) return
        val entries = pool.snapshot().filter {
            !it.banned && it.ip != live &&
                (it.profileId == owner.id || (it.port == owner.port && it.transport == owner.transport))
        }
        if (entries.isEmpty()) return

        fun due(list: List<PoolEntry>, gap: Long): List<PoolEntry> =
            list.filter { now - (lastChecked[it.key] ?: 0L) >= gap }
                .sortedBy { lastChecked[it.key] ?: 0L }

        val stableDue = due(entries.filter { it.stable }, STABLE_RECHECK_MS)
        val rejectedDue = due(entries.filter { !it.stable }, REJECTED_RECHECK_MS)
        val takeStable = turn % 2 == 0
        turn += 1
        val entry = if (takeStable) {
            stableDue.firstOrNull() ?: rejectedDue.firstOrNull() ?: return
        } else {
            rejectedDue.firstOrNull() ?: stableDue.firstOrNull() ?: return
        }
        if (lastChecked.size >= MAX_REMEMBERED) lastChecked.clear()
        lastChecked[entry.key] = now

        // Each address keeps its own port and anti-DPI rule: a change of the
        // app settings must not send addresses proven with the old rule to rest.
        val antiDpi = AntiDpi.shared(context)
        val currentRule = antiDpi.key()
        val rule = entry.dpi.ifEmpty { currentRule }
        val fragment = if (entry.dpi.isEmpty()) antiDpi.fragment() else antiDpi.fragmentFor(rule)
        val target = owner.copy(
            server = entry.ip,
            port = entry.port,
            transport = entry.transport,
            raw = "",
        )
        val checkedAt = System.currentTimeMillis()
        val dataDue = entry.stable && now - (lastDataChecked[entry.key] ?: 0L) >= DATA_RECHECK_MS
        if (dataDue) {
            if (lastDataChecked.size >= MAX_REMEMBERED) lastDataChecked.clear()
            lastDataChecked[entry.key] = checkedAt
        }

        suspend fun attempt(checkData: Boolean): Pair<TraceResult, Boolean> {
            if (!checkData) {
                val trace = runner.probe(
                    target,
                    PORT,
                    timeoutMs = TRACE_TIMEOUT_MS,
                    fragment = fragment,
                )
                return trace to trace.ok
            }
            val startError = runner.startProbeCore(target, PORT, tag = "watch", fragment = fragment)
            if (startError != null) {
                return TraceResult(false, null, null, 0, startError.take(160)) to false
            }
            return try {
                val trace = runner.traceOn(PORT, TRACE_TIMEOUT_MS)
                trace to (trace.ok && runner.canCarryData(PORT, DATA_BYTES))
            } finally {
                runner.stopProbeCore(PORT)
            }
        }

        var result = attempt(dataDue)
        if (!(result.first.ok && !result.first.exitIp.isNullOrEmpty() && result.second)) {
            // One more try: a busy cell or a cold core can miss once.
            delay(RETRY_PAUSE_MS)
            result = attempt(dataDue)
        }
        val trace = result.first
        val flows = result.second
        val kind = if (entry.stable) "стабильный" else "из отсеянных"
        val ruleName = antiDpi.labelFor(rule)
        if (trace.ok && !trace.exitIp.isNullOrEmpty() && flows) {
            missRun = 0
            pool.markWatchOk(entry, trace.latencyMs, trace.exitIp, rule = rule)
            val fresh = pool.entryByKey(entry.key) ?: entry
            queue.enqueue(pool.activePoolId, fresh, checkedAt)
            note(
                context,
                "проверен",
                "${entry.ip} отвечает · $kind · правило $ruleName · порт ${entry.port} · " +
                    "в очереди ${queue.size(pool.activePoolId, checkedAt)}",
            )
        } else {
            val why = if (trace.ok) "данные не проходят (заморозка)" else trace.message.take(120)
            queue.remove(pool.activePoolId, entry.key)
            missRun += 1
            if (missRun >= MASS_FAILURE_LIMIT) {
                // Several addresses did not answer one after another: the link is
                // bad right now, not the pool. Stay quiet and keep the pool intact.
                missRun = 0
                pauseUntil = System.currentTimeMillis() + MASS_PAUSE_MS
                note(
                    context,
                    "сеть не отвечает",
                    "подряд $MASS_FAILURE_LIMIT проверки без ответа · пауза " +
                        "${MASS_PAUSE_MS / 60_000} мин · пул не меняю",
                    force = true,
                )
                return
            }
            pool.markWatchFailure(entry, "фоновая проверка: $why")
            note(context, "не ответил", "${entry.ip} · $kind · правило $ruleName · порт ${entry.port} · ${why.take(80)}")
        }
    }

    private fun note(context: Context, title: String, body: String, force: Boolean = false) {
        val now = System.currentTimeMillis()
        if (!force && now - lastLogAt < LOG_PAUSE_MS) return
        lastLogAt = now
        TunnelLog.shared(context).note("фоновая проверка: $title", body)
    }
}
