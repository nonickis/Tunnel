package com.dontpanicma.cfpicker.data

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.ConcurrentLinkedQueue

/** One profile after a real check through the core. */
data class ProfileCheck(
    val profileId: String,
    val name: String,
    val endpoint: String,
    val ok: Boolean,
    val exitIp: String = "",
    val latencyMs: Long = 0,
    val kbps: Long = 0,
    val message: String = "",
)

/**
 * Checks a whole group in the background.
 *
 * The run lives in this object, not in a screen, so moving to another tab does
 * not cancel it. Four profiles are checked at once, each on its own core port,
 * so a group of twenty takes about as long as a group of five. Every check
 * starts the real config, which means the current DPI rule applies exactly as
 * it does when connecting, and it measures the download speed of the profile.
 */
object GroupChecker {

    /** How many profiles are checked at the same time. */
    private const val WORKERS = 4

    /** Base SOCKS port of a check worker; the tunnel and scans use other ports. */
    private const val PORT_BASE = 10840

    var running by mutableStateOf(false)
        private set
    var done by mutableIntStateOf(0)
        private set
    var total by mutableIntStateOf(0)
        private set
    var progress by mutableStateOf("")
        private set
    var results by mutableStateOf<List<ProfileCheck>>(emptyList())
        private set

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null
    private val lock = Any()

    fun start(
        repository: ProfileRepository,
        runner: XrayRunner,
        profiles: List<Profile>,
    ) {
        if (running || profiles.isEmpty()) return
        running = true
        done = 0
        total = profiles.size
        progress = ""
        results = emptyList()

        val viaWap = repository.activeKind == ClientKind.WAP
        job = scope.launch {
            // The wap chain resolves names through the local DNS server, so it
            // must be up for the whole check and stopped after it if it was off.
            val dnsWasRunning = WapDns.isRunning()
            if (viaWap) WapDns.start()
            try {
                val queue = ConcurrentLinkedQueue(profiles)
                val collected = mutableListOf<ProfileCheck>()
                coroutineScope {
                    repeat(WORKERS) { index ->
                        launch {
                            val port = PORT_BASE + index
                            while (isActive) {
                                val profile = queue.poll() ?: break
                                progress = "${profile.name} · ${profile.endpoint}"
                                val trace = if (viaWap) {
                                    runner.probeWap(profile, port = port, speedProbe = true)
                                } else {
                                    runner.probe(profile, port = port, speedProbe = true)
                                }
                                synchronized(lock) {
                                    if (trace.ok && !trace.exitIp.isNullOrEmpty()) {
                                        repository.rememberExitIp(profile.id, trace.exitIp)
                                    }
                                    repository.recordCheck(
                                        id = profile.id,
                                        ok = trace.ok,
                                        latencyMs = trace.latencyMs,
                                        kbps = trace.speedKbps,
                                    )
                                    collected += ProfileCheck(
                                        profileId = profile.id,
                                        name = profile.name,
                                        endpoint = profile.endpoint,
                                        ok = trace.ok,
                                        exitIp = trace.exitIp.orEmpty(),
                                        latencyMs = trace.latencyMs,
                                        kbps = trace.speedKbps,
                                        message = trace.message,
                                    )
                                    done += 1
                                }
                            }
                        }
                    }
                }
                results = collected.sortedWith(
                    compareByDescending<ProfileCheck> { it.ok }.thenBy { it.latencyMs },
                )
                progress = ""
            } finally {
                if (viaWap && !dnsWasRunning) WapDns.stop()
                running = false
            }
        }
    }

    fun cancel() {
        job?.cancel()
    }
}
