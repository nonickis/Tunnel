package com.dontpanicma.cfpicker.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope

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
    val fromPool = pool.subnetOrder()
        .filter { it.profileId == profile.id || (it.port == profile.port && it.transport == profile.transport) }
        .map { it.ip }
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
                    ip to runner.probe(target, CONNECT_PROBE_PORT + slot)
                }
            }.awaitAll()
        }
        checked += group.size
        for ((ip, trace) in results) {
            val expected = profile.expectedExitIp
            val exitOk = expected.isEmpty() || trace.exitIp == expected
            if (trace.ok && exitOk) {
                pool.noteRotation("$ip|${profile.transport}|${profile.port}")
                if (ip != profile.server) repository.updateServer(profile.id, ip)
                return VerifiedAddress(
                    profile.copy(server = ip, raw = ""),
                    "Проверен: $ip · выход ${trace.exitIp}",
                )
            }
            lastError = if (!trace.ok) {
                trace.message
            } else {
                "выход ${trace.exitIp} вместо $expected"
            }
            pool.markFailure(profile, ip, "проверка при подключении: ${lastError.take(120)}")
        }
    }

    return VerifiedAddress(null, lastError)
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
