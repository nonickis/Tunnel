package com.dontpanicma.cfpicker.data

import com.dontpanicma.cfpicker.vpn.VpnState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

/** Result of picking an address for the main connect button. */
data class VerifiedAddress(
    val profile: Profile?,
    val message: String,
)

/**
 * Picks an address that is proven right now, not the one saved last time.
 *
 * Candidates come from the active pool in the same order the autoswitch uses
 * (faster address first, then the better score). The list is dealt over /24
 * blocks, so one dead block cannot eat the whole budget: the best address of
 * every block is tried before the second one of any block.
 * The address the profile already has is the last fallback. Each candidate is
 * checked the same strict way as the autoswitch: its own core starts on a spare
 * port and a real HTTPS request must come back with the expected exit IP. The
 * first address that answers is written back into the profile, so sharing and
 * the UI agree.
 *
 * Every proven address of the active pool is tried, not a short head of it: a
 * pool of 180 addresses should be checked whole before anything else is done.
 *
 * [exclude] holds addresses that must not be tried, such as the one the tunnel
 * uses right now when the user asks for another one.
 *
 * An address that fails this check is rested in the pool, so the next connect
 * skips it. Returns [VerifiedAddress.profile] null when nothing answered.
 */
suspend fun connectVerified(
    repository: ProfileRepository,
    pool: AddressPool,
    runner: XrayRunner,
    profile: Profile,
    tries: Int = CONNECT_TRIES,
    exclude: Set<String> = emptySet(),
    onStatus: (String) -> Unit = {},
): VerifiedAddress {
    // The address the tunnel had when it was last up comes first: a reconnect
    // returns to it when it still answers. The rest of the pool follows, dealt
    // over /24 blocks, so one dead block cannot eat the whole budget.
    val now = System.currentTimeMillis()
    val snapshot = pool.snapshot().filter { !it.banned }
    fun mine(entry: PoolEntry): Boolean =
        entry.profileId == profile.id ||
            (entry.port == profile.port && entry.transport == profile.transport)
    // Rows of this profile first (live ones ahead of resting ones), then the
    // same Cloudflare edges proven for another profile: the probe below runs
    // the current profile anyway, so a shared edge needs no new scan.
    val matching = pool.subnetOrder(now).filter(::mine) + snapshot.filter { mine(it) && it.isCooling(now) }
    val others = snapshot.filter { !it.isCooling(now) }
    val fromPool = (matching + others).map { it.ip }.distinct()
    val addresses = (listOf(profile.server) + fromPool)
        .filter { it.isNotEmpty() && it !in exclude }
        .distinct()
        .let { all -> if (tries > 0) all.take(tries) else all }
    if (addresses.isEmpty()) return VerifiedAddress(null, "пул пуст")

    var lastError = "нет ответа"
    var checked = 0
    // Three cores at a time: the whole check costs one probe, not eight. Each
    // probe gets its own SOCKS port so the cores do not fight over one.
    for (group in addresses.chunked(PROBE_BATCH)) {
        onStatus("Проверяю адреса · ${checked + 1}–${checked + group.size} из ${addresses.size}")
        val results = coroutineScope {
            group.mapIndexed { slot, ip ->
                async(Dispatchers.IO) {
                    val target = profile.copy(server = ip, raw = "")
                    ip to runner.probe(target, CONNECT_PROBE_PORT + slot, timeoutMs = CONNECT_PROBE_TIMEOUT_MS)
                }
            }.awaitAll()
        }
        checked += group.size
        for ((ip, trace) in results) {
            if (trace.ok) {
                pool.noteRotation("$ip|${profile.transport}|${profile.port}")
                // An edge proven for another profile or on another port gets a
                // row of this profile, so the next connect and the watch see it.
                pool.markSuccess(profile, ip, trace.latencyMs, trace.exitIp, speedKbps = trace.speedKbps)
                if (ip != profile.server) repository.updateServer(profile.id, ip)
                return VerifiedAddress(
                    profile.copy(server = ip, raw = ""),
                    "Проверен: $ip · выход ${trace.exitIp}",
                )
            }
            lastError = trace.message
            pool.markFailure(profile, ip, "проверка при подключении: ${lastError.take(120)}")
        }
    }

    return VerifiedAddress(null, lastError)
}

/** Result of the short check that runs right after the tunnel is up. */
data class TunnelCheck(
    val ok: Boolean,
    val exitIp: String,
    val message: String,
)

/** Real exit IP of a direct request, outside the tunnel; empty when it is not known. */
suspend fun directExitIp(): String = withContext(Dispatchers.IO) {
    try {
        val connection = (URL(TRACE_URL).openConnection() as HttpURLConnection).apply {
            connectTimeout = DIRECT_TIMEOUT_MS
            readTimeout = DIRECT_TIMEOUT_MS
        }
        val body = connection.inputStream.bufferedReader().use { it.readText() }
        connection.disconnect()
        body.lineSequence()
            .firstOrNull { it.startsWith("ip=") }
            ?.removePrefix("ip=")
            ?.trim()
            .orEmpty()
    } catch (_: Throwable) {
        ""
    }
}

/**
 * Runs two to three seconds after the tunnel goes up and asks for the exit IP
 * through the core: the same SOCKS port the TUN sends packets to. Fails when the
 * tunnel is down, the request gets no answer, the exit is not the expected one,
 * or the direct IP did not change at all.
 */
suspend fun checkTunnelIp(
    runner: XrayRunner,
    directIp: String = "",
    waitUpMs: Long = TUNNEL_UP_TIMEOUT_MS,
    settleMs: Long = IP_CHECK_SETTLE_MS,
    timeoutMs: Int = IP_CHECK_TIMEOUT_MS,
): TunnelCheck {
    val deadline = System.currentTimeMillis() + waitUpMs
    while (!VpnState.running && System.currentTimeMillis() < deadline) delay(150)
    if (!VpnState.running) {
        return TunnelCheck(false, "", VpnState.lastError ?: "Туннель не поднялся")
    }
    delay(settleMs)
    // The first TLS request right after the TUN comes up can be cut off while
    // the path is still settling. Give it a few tries before calling it a fail.
    var trace = runner.traceOn(runner.socksPort, timeoutMs)
    var attempt = 0
    while (!trace.ok && attempt < IP_CHECK_RETRIES) {
        attempt += 1
        delay(IP_CHECK_RETRY_DELAY_MS)
        trace = runner.traceOn(runner.socksPort, timeoutMs)
    }
    val exit = trace.exitIp.orEmpty()
    if (!trace.ok) {
        return TunnelCheck(false, exit, "Туннель поднялся, но IP не отвечает: ${trace.message.take(160)}")
    }
    if (directIp.isNotEmpty() && exit == directIp) {
        return TunnelCheck(false, exit, "IP не сменился ($exit): трафик идёт мимо VPN")
    }
    return TunnelCheck(true, exit, "Выход $exit")
}

/**
 * How many addresses the connect button proves before it gives up.
 * 0 means the whole pool: the button must not stop at a short head of it.
 */
const val CONNECT_TRIES = 0

/** Probes that run at the same time; each one holds its own SOCKS port. */
const val PROBE_BATCH = 3

/** Base SOCKS port for those probes; the scan uses 10830 and above. */
const val CONNECT_PROBE_PORT = 10860

private const val TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
private const val DIRECT_TIMEOUT_MS = 4_000
private const val CONNECT_PROBE_TIMEOUT_MS = 8_000
private const val TUNNEL_UP_TIMEOUT_MS = 8_000L
private const val IP_CHECK_SETTLE_MS = 2_500L
private const val IP_CHECK_TIMEOUT_MS = 8_000
private const val IP_CHECK_RETRIES = 2
private const val IP_CHECK_RETRY_DELAY_MS = 1_500L
