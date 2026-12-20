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

    /** Smallest gap between two checks of the same rejected address. */
    private const val REJECTED_RECHECK_MS = 5 * 60_000L

    /** Background log lines are rare: a check every twenty seconds is noise. */
    private const val LOG_PAUSE_MS = 60_000L

    /** Bound of the in-memory "last checked" map. */
    private const val MAX_REMEMBERED = 400

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    private val lastChecked = HashMap<String, Long>()
    private var turn = 0
    private var lastLogAt = 0L

    fun start(context: Context) {
        if (job?.isActive == true) return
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

        val target = owner.copy(server = entry.ip, raw = "")
        val trace = runner.probe(target, PORT)
        val checkedAt = System.currentTimeMillis()
        if (trace.ok && !trace.exitIp.isNullOrEmpty()) {
            pool.markWatchOk(owner, entry.ip, trace.latencyMs, trace.exitIp)
            val fresh = pool.entryByKey(entry.key) ?: entry
            queue.enqueue(pool.activePoolId, fresh, checkedAt)
            note(
                context,
                "проверен",
                "${entry.ip} отвечает · ${if (entry.stable) "стабильный" else "из отсеянных"} · " +
                    "в очереди ${queue.size(pool.activePoolId, checkedAt)}",
            )
        } else {
            pool.markWatchFailure(owner, entry.ip, "фоновая проверка: ${trace.message.take(120)}")
            queue.remove(pool.activePoolId, entry.key)
            note(context, "не ответил", "${entry.ip} · ${trace.message.take(80)}")
        }
    }

    private fun note(context: Context, title: String, body: String) {
        val now = System.currentTimeMillis()
        if (now - lastLogAt < LOG_PAUSE_MS) return
        lastLogAt = now
        TunnelLog.shared(context).note("фоновая проверка: $title", body)
    }
}
