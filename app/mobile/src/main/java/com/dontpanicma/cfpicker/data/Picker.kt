package com.dontpanicma.cfpicker.data

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.pow
import kotlin.random.Random

data class ScanResult(
    val profileId: String,
    val ip: String,
    val transport: String,
    val port: Int,
    val tlsLatencyMs: Long,
    val latencyMs: Long,
    /** Download speed measured on a pass, in kbit/s; 0 when not measured. */
    val speedKbps: Long = 0,
    val exitIp: String?,
    val httpCode: Int,
    val e2eOk: Boolean,
    val error: String?,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("ip", ip)
        put("transport", transport)
        put("port", port)
        put("tls_latency_ms", tlsLatencyMs)
        put("latency_ms", latencyMs)
        put("speed_kbps", speedKbps)
        put("exit_ip", exitIp ?: JSONObject.NULL)
        put("http_code", httpCode)
        put("e2e_ok", e2eOk)
        put("error", error ?: JSONObject.NULL)
    }
}

data class ScanSummary(
    val target: Int,
    val confirmed: Int,
    val stage1Tested: Int,
    val tlsPassByPort: Map<Int, Int>,
    val admitted: Int,
    val sni: String,
    val port: Int,
    val tlsTimeoutSeconds: Double,
    val startedAt: Long,
    val blocksScanned: Int = 0,
    val blocksWithTls: Int = 0,
)

/**
 * Fixed grid of the new scan mode: scan exactly [subnets] /24 blocks and
 * [hosts] addresses in each one, with no early stop on the target.
 */
data class GridScan(val subnets: Int, val hosts: Int)

/** One /24 of the source list, as a network address plus its key `a.b.c`. */
private data class NetBlock(val base: Int, val key: String)

/** Per-subnet counters, shown in the UI and kept between runs. */
data class BlockStat(val prefix: String, val tested: Int, val tlsOk: Int, val e2eOk: Int)

/**
 * What one /24 did before, as remembered for the current network type.
 *
 * [tls] and [e2e] fade with age: a subnet that worked a day ago matters less
 * than one that worked an hour ago. [tested] does not fade, so a block with many
 * misses keeps its low rate. [lastE2e] is the previous run's result: 0 means the
 * block answered nothing, and that is a strong hint it is down today.
 */
private class PrefixStat(
    val tested: Double,
    val tls: Double,
    val e2e: Double,
    val at: Long,
    val lastE2e: Int,
)

/**
 * Device-side port of `132/cf-auto-picker-update/picker.py`.
 *
 * The source list is a set of /24 blocks. A block is the unit of the scan: it is
 * sampled a few hosts at a time, and only a block that answers on TLS earns a
 * deeper look. Blocks are ordered by what they did before, so dead subnets fall
 * to the end instead of eating the whole run.
 *
 * Stage 1 does real TLS handshakes with the service domain as SNI and verifies
 * the certificate covers it. Stage 2 is the strict proof: the bundled Xray core
 * connects through a candidate and the trace must return the expected exit IP.
 */
class Picker(
    private val context: Context,
    private val runner: XrayRunner,
    private val addressPool: AddressPool,
) {

    var running by mutableStateOf(false)
        private set

    var status by mutableStateOf("Готов к подбору")
        private set

    var tested by mutableIntStateOf(0)
        private set

    var tlsPassed by mutableIntStateOf(0)
        private set

    var admitted by mutableIntStateOf(0)
        private set

    /** /24 blocks touched by this run. */
    var blocksScanned by mutableIntStateOf(0)
        private set

    /** /24 blocks that answered TLS in this run. */
    var blocksWithTls by mutableIntStateOf(0)
        private set

    /** Addresses left out of this run because the pool is resting them. */
    var restingCount by mutableIntStateOf(0)
        private set

    /** Addresses left out of this run because a recent scan already touched them. */
    var recentSkipped by mutableIntStateOf(0)
        private set

    /** Network type whose subnet experience this run uses: Wi-Fi, LTE and so on. */
    var experience by mutableStateOf("")
        private set

    val tlsByPort = mutableStateListOf<Pair<Int, Int>>()

    /** Best subnets of this run, best first. */
    val blocks = mutableStateListOf<BlockStat>()

    val results = mutableStateListOf<ScanResult>()

    var lastSummary by mutableStateOf<ScanSummary?>(null)
        private set

    var lastError by mutableStateOf<String?>(null)
        private set

    @Volatile
    private var stopRequested = false

    /** True from the moment a scan is asked to start until it finishes. */
    @Volatile
    private var startRequested = false

    /** A scan is starting or running; used by the live stability check. */
    val busy: Boolean get() = running || startRequested

    /**
     * A scan outlives the screen that started it: switching tabs disposes the
     * composition (and its rememberCoroutineScope), which used to cancel the run
     * mid-flight. This scope belongs to the picker, not to a composable.
     */
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    fun startScan(variants: List<Profile>, target: Int, grid: GridScan? = null) {
        if (running || startRequested) return
        startRequested = true
        scope.launch {
            try {
                scan(variants, target, grid = grid)
            } finally {
                startRequested = false
            }
        }
    }

    fun startVerify(profile: Profile, ip: String) {
        if (running) return
        scope.launch { verifyAddress(profile, ip) }
    }

    /** Asks the running scan to stop after the current batch. */
    fun cancel() {
        stopRequested = true
        status = "Останавливаюсь…"
    }

    fun confirmedFor(profileId: String): Int = results.count { it.e2eOk && it.profileId == profileId }

    /**
     * Big speed reads left in this run. One is 10 MB, so only a few addresses
     * get it; the rest keep the cheap 600 KB figure.
     */
    private val deepSpeedBudget = AtomicInteger(0)

    /**
     * [variants] are the transport variants to prove, normally the XHTTP and the
     * WS profile of the same server. [target] is the number of confirmed
     * addresses wanted per variant. [link] sends the whole run over cellular
     * instead of the default network. [deadlineAt] stops the run at that moment,
     * keeping what was already proven.
     */
    suspend fun scan(
        variants: List<Profile>,
        target: Int,
        link: CellularLink? = null,
        deadlineAt: Long = 0L,
        grid: GridScan? = null,
    ): Boolean = withContext(Dispatchers.IO) {
        if (running || variants.isEmpty()) return@withContext false

        running = true
        stopRequested = false
        lastError = null
        deepSpeedBudget.set(DEEP_SPEED_PASSES)
        results.clear()
        tested = 0
        tlsPassed = 0
        admitted = 0
        blocksScanned = 0
        blocksWithTls = 0
        tlsByPort.clear()
        blocks.clear()
        val startedAt = System.currentTimeMillis()

        try {
            val sni = variants.first().sni.ifEmpty { variants.first().host }
            if (sni.isEmpty()) {
                lastError = "У профиля нет SNI — сверять сертификат не с чем"
                status = "Подбор невозможен"
                return@withContext false
            }

            status = "Загружаю пул адресов…"
            val ports = variants.map { it.port }.toSet()
            val scannedAt = System.currentTimeMillis()
            // /24 blocks the owner removed stay out of the scan: they test well but
            // carry no traffic, and their neighbours usually behave the same way.
            val bannedBlocks = addressPool.bannedSubnets.toSet()
            val networks = buildNetworks().filter { it.key !in bannedBlocks }
            if (networks.isEmpty()) {
                lastError = "Список подсетей пуст"
                return@withContext false
            }
            val history = loadHistory()
            // Every network type keeps its own experience: a subnet that is dead
            // over LTE may be fine over Wi-Fi, and the other way round.
            val experienceKey = experienceKey(link)
            experience = when (experienceKey) {
                "wifi" -> "Wi-Fi"
                "lte" -> "LTE"
                "eth" -> "Ethernet"
                else -> "сеть"
            }
            val stats = loadPrefixStats(experienceKey)
            val used = HashSet<String>()
            var resting = 0
            var recent = 0

            // Blocks that already hold a working address come first: the edge is
            // local to the /24, so that is where a new pass is most likely.
            val warm = addressPool.entries.map { prefix24(it.ip) }.toSet()
            // What a block did before decides the rest: a block that answered E2E
            // comes before one that only answered TLS, and never-used goes last.
            val ordered = networks
                .map { block ->
                    val heat = if (block.key in warm) WARM_BONUS else 0.0
                    block to (blockScore(stats[block.key]) + heat + Random.nextDouble() * SCORE_JITTER)
                }
                .sortedByDescending { it.second }
                .map { it.first }

            val tlsLatency = HashMap<String, Long>()
            val passedPorts = LinkedHashMap<String, MutableSet<Int>>()
            val probedIps = ArrayList<String>()
            val fails16 = HashMap<String, Int>()
            val blockMap = HashMap<String, IntArray>()

            fun deadlinePassed() = deadlineAt != 0L && System.currentTimeMillis() >= deadlineAt

            fun isCooling(ip: String) = addressPool.coolingAll(ip, ports, scannedAt)

            fun isRecent(ip: String) = history.containsKey(ip)

            fun hostIp(base: Int, host: Int): String =
                "${(base ushr 24) and 0xFF}.${(base ushr 16) and 0xFF}.${(base ushr 8) and 0xFF}.$host"

            // Two or three hosts first: a dead /24 costs that much, not thirty.
            fun sampleHosts(block: NetBlock, count: Int): List<String> {
                val out = ArrayList<String>(count)
                var guard = 0
                while (out.size < count && guard < count * 8) {
                    guard += 1
                    val ip = hostIp(block.base, 1 + Random.nextInt(254))
                    if (!used.add(ip)) continue
                    if (isCooling(ip)) { resting += 1; continue }
                    if (isRecent(ip)) { recent += 1; continue }
                    out += ip
                }
                return out
            }

            // Exact number of hosts of one /24 for grid mode: fresh addresses
            // first, resting ones never, recently touched ones as a fallback.
            fun gridHosts(block: NetBlock, count: Int): List<String> {
                val want = count.coerceIn(1, 254)
                val fresh = ArrayList<String>(want)
                val recentFallback = ArrayList<String>()
                for (host in (1..254).shuffled()) {
                    if (fresh.size >= want) break
                    val ip = hostIp(block.base, host)
                    if (!used.add(ip)) continue
                    if (isCooling(ip)) { resting += 1; continue }
                    if (isRecent(ip)) { recent += 1; recentFallback += ip; continue }
                    fresh += ip
                }
                var index = 0
                while (fresh.size < want && index < recentFallback.size) {
                    fresh += recentFallback[index++]
                }
                return fresh
            }

            // Neighbours of a proven address: the edge is local to the /24, so
            // these are the cheapest attempts of the whole run.
            fun neighbours(block: NetBlock, ip: String): List<String> {
                val last = ip.substringAfterLast('.').toIntOrNull() ?: return emptyList()
                val out = ArrayList<String>()
                for (delta in 1..NEIGHBOUR_SPAN) {
                    for (host in intArrayOf(last - delta, last + delta)) {
                        if (host !in 1..254) continue
                        val candidate = hostIp(block.base, host)
                        if (!used.add(candidate)) continue
                        if (isCooling(candidate) || isRecent(candidate)) continue
                        out += candidate
                    }
                }
                return out
            }

            suspend fun tlsHosts(hosts: List<String>, blockKey: String): List<Pair<String, Profile>> {
                if (hosts.isEmpty()) return emptyList()
                val outcomes = coroutineScope {
                    hosts.flatMap { ip ->
                        variants.map { variant ->
                            async(Dispatchers.IO) { Triple(ip, variant, tlsPass(ip, variant.port, sni, link)) }
                        }
                    }.awaitAll()
                }
                tested += hosts.size
                probedIps.addAll(hosts)
                val passes = ArrayList<Pair<String, Profile>>()
                outcomes.forEach { (ip, variant, outcome) ->
                    if (outcome.first) {
                        tlsPassed += 1
                        tlsLatency["$ip|${variant.port}"] = outcome.second
                        passedPorts.getOrPut(ip) { mutableSetOf() } += variant.port
                        passes += ip to variant
                    }
                }
                bump(blockMap, blockKey, tested = hosts.size, tls = passes.map { it.first }.distinct().size)
                tlsByPort.clear()
                variants.forEach { variant ->
                    tlsByPort += variant.port to passedPorts.count { variant.port in it.value }
                }
                status = "TLS: проверено $tested · прошло $tlsPassed · подсеть $blockKey"
                return passes
            }

            suspend fun proveAll(
                tasks: List<Pair<String, Profile>>,
                blockKey: String,
                retries: Int = E2E_RETRIES,
                capped: Boolean = true,
                minNeeded: Int = 0,
            ): List<String> {
                var pending = tasks
                var round = 0
                var impossible = false
                val passed = ArrayList<String>()
                while (
                    pending.isNotEmpty() &&
                    round <= retries &&
                    !stopRequested &&
                    !impossible &&
                    (!capped || !enough(variants, target)) &&
                    !deadlinePassed()
                ) {
                    if (round > 0) {
                        val ok = results.filter { it.e2eOk }.map { it.ip to it.transport }.toSet()
                        pending = pending.filter { (ip, variant) -> (ip to variant.transport) !in ok }
                        if (pending.isEmpty()) break
                    }
                    var index = 0
                    while (
                        index < pending.size &&
                        !stopRequested &&
                        (!capped || !enough(variants, target)) &&
                        !deadlinePassed()
                    ) {
                        val chunk = pending.subList(index, minOf(index + E2E_WORKERS, pending.size))
                        index += chunk.size
                        // A /16 that kept failing is not worth more cores; a /16
                        // that produced a pass keeps its place. In grid mode every
                        // addressed subnet is proven out in full.
                        val allowed = if (capped) {
                            chunk.filter { (ip, _) -> (fails16[prefix16(ip)] ?: 0) < MAX_PREFIX16_FAILS }
                        } else {
                            chunk
                        }
                        if (allowed.isEmpty()) continue

                        val proven = coroutineScope {
                            allowed.mapIndexed { slot, task ->
                                async(Dispatchers.IO) {
                                    prove(
                                        ip = task.first,
                                        variant = task.second,
                                        sni = sni,
                                        port = PROBE_PORT_BASE + slot,
                                        tlsLatencyMs = tlsLatency["${task.first}|${task.second.port}"] ?: 0L,
                                        link = link,
                                    )
                                }
                            }.awaitAll()
                        }

                        admitted += allowed.size
                        proven.forEach { results += it }
                        proven.forEach { result ->
                            val block = prefix24(result.ip)
                            if (result.e2eOk) {
                                passed += result.ip
                            } else {
                                val key = prefix16(result.ip)
                                fails16[key] = (fails16[key] ?: 0) + 1
                            }
                            val variant = variants.firstOrNull { it.id == result.profileId }
                            if (variant != null) {
                                if (result.e2eOk) {
                                    addressPool.markSuccess(
                                        variant,
                                        result.ip,
                                        result.latencyMs,
                                        result.exitIp,
                                        speedKbps = result.speedKbps,
                                        rule = AntiDpi.shared(context).key(),
                                    )
                                } else {
                                    addressPool.markFailure(variant, result.ip, result.error.orEmpty())
                                }
                            }
                            if (block == blockKey && result.e2eOk) bump(blockMap, blockKey, e2e = 1)
                        }
                        status = "E2E: $admitted попыток · рабочих ${results.count { it.e2eOk }}" +
                            if (capped) " из $target" else ""
                        // A threshold check for grid blocks: once even the fresh
                        // candidates left cannot reach the needed count, stop the
                        // block and go to the next one.
                        if (minNeeded > 0) {
                            val left = pending.subList(index, pending.size)
                                .map { it.first }.distinct().size
                            if (passed.distinct().size + left < minNeeded) {
                                impossible = true
                                break
                            }
                        }
                    }
                    if (minNeeded > 0 && round < retries) {
                        val okIps = passed.toSet()
                        val left = pending.map { it.first }.filter { it !in okIps }.distinct().size
                        if (passed.distinct().size + left < minNeeded) impossible = true
                    }
                    round += 1
                }
                return passed.distinct()
            }

            var cursor = 0
            if (grid != null) {
                // Fixed grid: walk /24 blocks until enough of them yield at
                // least one working address. Each tried block gets exactly the
                // chosen number of addresses. A dead block does not eat a slot,
                // so the scan keeps going while blocks are left. The target
                // does not cut it short; the point is to feed the stability
                // check from many subnets at once.
                val need = grid.subnets.coerceAtLeast(1)
                val hostsWanted = grid.hosts.coerceAtLeast(1)
                // A block counts only when at least half of its addresses work.
                val minGood = (hostsWanted + 1) / 2
                var found = 0
                var tried = 0
                for (block in ordered) {
                    if (stopRequested || deadlinePassed() || found >= need) break
                    val hosts = gridHosts(block, hostsWanted)
                    val passes = ArrayList<Pair<String, Profile>>()
                    for (part in hosts.chunked(GRID_TLS_BATCH)) {
                        if (stopRequested || deadlinePassed()) break
                        passes += tlsHosts(part, block.key)
                    }
                    var provenHere = emptyList<String>()
                    // A block with fewer TLS passes than the threshold can never
                    // count in grid mode: skip its E2E step entirely.
                    if (passes.distinct().size >= minGood && !stopRequested && !deadlinePassed()) {
                        provenHere = proveAll(passes, block.key, capped = false, minNeeded = minGood)
                    }
                    tried += 1
                    val counted = provenHere.distinct().size >= minGood
                    if (counted) found += 1
                    cursor = tried
                    blocksScanned = tried
                    blocksWithTls = blockMap.count { it.value[1] > 0 }
                    publishBlocks(blockMap)
                    status = "Сетка: подсетей $found из $need (нужно $minGood рабочих из $hostsWanted) · " +
                        "проверено $tried · рабочих ${results.count { it.e2eOk }}"
                    // A subnet that reached the threshold is alive: take the same
                    // number of fresh addresses from it again, so a good /24
                    // feeds more candidates to the stability check.
                    if (counted && !stopRequested && !deadlinePassed()) {
                        val extraHosts = gridHosts(block, hostsWanted)
                        val extraPasses = ArrayList<Pair<String, Profile>>()
                        for (part in extraHosts.chunked(GRID_TLS_BATCH)) {
                            if (stopRequested || deadlinePassed()) break
                            extraPasses += tlsHosts(part, block.key)
                        }
                        if (extraPasses.isNotEmpty() && !stopRequested && !deadlinePassed()) {
                            val extraProven = proveAll(extraPasses, block.key, capped = false)
                            blocksWithTls = blockMap.count { it.value[1] > 0 }
                            publishBlocks(blockMap)
                            status = "Сетка: подсетей $found из $need (нужно $minGood рабочих из $hostsWanted) · " +
                                "+${extraProven.distinct().size} добор · проверено $tried · " +
                                "рабочих ${results.count { it.e2eOk }}"
                        }
                    }
                }
            } else {
            // Blocks, not a flat list of addresses: each one is sampled, and only
            // an answering block is opened up.
            while (
                cursor < ordered.size &&
                !stopRequested &&
                !enough(variants, target) &&
                !deadlinePassed()
            ) {
                val block = ordered[cursor]
                cursor += 1

                val probe = sampleHosts(block, PROBE_PER_BLOCK)
                if (probe.isEmpty()) continue
                val passes = ArrayList(tlsHosts(probe, block.key))
                // The block answered on TLS: it earns a wider sample before E2E.
                if (passes.isNotEmpty()) {
                    passes += tlsHosts(sampleHosts(block, EXPAND_PER_BLOCK), block.key)
                }
                // A live CF edge answers TLS for almost every address, so TLS says
                // little. E2E is what costs time: start with a few addresses and
                // open the rest of the block only after one of them proves out.
                var proven = emptyList<String>()
                if (passes.isNotEmpty()) {
                    val head = passes.take(E2E_PER_BLOCK)
                    proven = proveAll(head, block.key)
                    if (proven.isNotEmpty() && passes.size > head.size) {
                        proven += proveAll(passes.drop(head.size), block.key)
                    }
                }

                // A proven address pulls its neighbours in: same /24, same edge.
                var frontier = proven
                for (round in 0 until NEIGHBOUR_ROUNDS) {
                    if (frontier.isEmpty() || stopRequested || enough(variants, target) || deadlinePassed()) break
                    val around = frontier.flatMap { ip -> neighbours(block, ip) }
                    if (around.isEmpty()) break
                    val near = tlsHosts(around, block.key)
                    if (near.isEmpty()) break
                    frontier = proveAll(near, block.key)
                }

                blocksScanned = cursor
                blocksWithTls = blockMap.count { it.value[1] > 0 }
                publishBlocks(blockMap)
                status = "Подсети: ${cursor} из ${ordered.size} · с TLS $blocksWithTls · " +
                    "рабочих ${results.count { it.e2eOk }} из $target"
            }
            }

            restingCount = resting
            recentSkipped = recent

            val summary = ScanSummary(
                target = target,
                confirmed = results.count { it.e2eOk },
                stage1Tested = tested,
                tlsPassByPort = tlsByPort.toMap(),
                admitted = admitted,
                sni = sni,
                port = variants.first().port,
                tlsTimeoutSeconds = TLS_TIMEOUT_MS / 1000.0,
                startedAt = startedAt,
                blocksScanned = blocksScanned,
                blocksWithTls = blocksWithTls,
            )
            lastSummary = summary
            saveBlockStats(stats, blockMap, experienceKey)
            saveReport(summary, blockMap)
            rememberProbes(history, probedIps, System.currentTimeMillis())
            status = when {
                summary.confirmed > 0 -> "Готово: ${summary.confirmed} рабочих из $tested проверенных"
                cursor >= ordered.size && !stopRequested ->
                    "Готово: подсети кончились, рабочих нет (проверено $tested)"
                else -> "Готово: рабочих адресов не нашлось (проверено $tested)"
            }
            summary.confirmed > 0
        } catch (error: CancellationException) {
            // The app or the owner stopped the run: not a failure.
            status = "Остановлено"
            throw error
        } catch (error: Throwable) {
            lastError = "${error.javaClass.simpleName}: ${error.message.orEmpty()}"
            status = "Подбор прерван"
            false
        } finally {
            running = false
        }
    }

    /**
     * Checks one address the owner typed in (for example one found with the
     * Termux script): TLS first, then the same strict E2E, then the result is
     * stored like a scan row.
     */
    suspend fun verifyAddress(profile: Profile, ip: String): Boolean = withContext(Dispatchers.IO) {
        if (running) return@withContext false
        running = true
        lastError = null
        // One deliberate check: its address earns the real figure.
        deepSpeedBudget.set(1)
        val startedAt = System.currentTimeMillis()
        try {
            val sni = profile.sni.ifEmpty { profile.host }
            if (sni.isEmpty()) {
                lastError = "У профиля нет SNI"
                return@withContext false
            }

            status = "TLS $ip"
            val history = loadHistory()
            rememberProbes(history, listOf(ip), System.currentTimeMillis())
            val (tlsOk, tlsMs) = tlsPass(ip, profile.port, sni)
            tested += 1
            if (tlsOk) {
                tlsPassed += 1
                tlsByPort.clear()
                tlsByPort += profile.port to passedCount(profile.port) + 1
            }
            if (!tlsOk) {
                results += ScanResult(
                    profileId = profile.id,
                    ip = ip,
                    transport = profile.transport,
                    port = profile.port,
                    tlsLatencyMs = tlsMs,
                    latencyMs = 0,
                    exitIp = null,
                    httpCode = 0,
                    e2eOk = false,
                    error = "TLS не прошёл",
                )
                // A manual check is one deliberate probe, so a TLS failure here is
                // strong enough to put a known address to rest.
                addressPool.markFailure(profile, ip, "TLS не прошёл")
                status = "TLS не прошёл: $ip"
                return@withContext false
            }

            status = "E2E $ip"
            admitted += 1
            val result = prove(ip, profile, sni, XrayRunner.PROBE_PORT, tlsMs)
            results += result
            if (result.e2eOk) {
                addressPool.markSuccess(
                    profile,
                    ip,
                    result.latencyMs,
                    result.exitIp,
                    speedKbps = result.speedKbps,
                    rule = AntiDpi.shared(context).key(),
                )
            } else {
                addressPool.markFailure(profile, ip, result.error.orEmpty())
            }
            val summary = ScanSummary(
                target = 1,
                confirmed = results.count { it.e2eOk },
                stage1Tested = tested,
                tlsPassByPort = tlsByPort.toMap(),
                admitted = admitted,
                sni = sni,
                port = profile.port,
                tlsTimeoutSeconds = TLS_TIMEOUT_MS / 1000.0,
                startedAt = startedAt,
            )
            lastSummary = summary
            saveReport(summary, emptyMap())
            status = if (result.e2eOk) "Адрес рабочий: $ip" else "Адрес не прошёл: $ip"
            result.e2eOk
        } finally {
            running = false
        }
    }

    private fun passedCount(port: Int): Int = tlsByPort.firstOrNull { it.first == port }?.second ?: 0

    /** Addresses touched by recent runs, so the next scan starts somewhere else. */
    private fun historyFile(): File = File(context.filesDir, HISTORY_FILE)

    private fun loadHistory(): HashMap<String, Long> {
        val map = HashMap<String, Long>()
        runCatching {
            val array = JSONArray(historyFile().readText())
            for (index in 0 until array.length()) {
                val item = array.optJSONObject(index) ?: continue
                val ip = item.optString("ip")
                val ts = item.optLong("ts")
                if (ip.isNotEmpty() && ts > 0) map[ip] = ts
            }
        }
        return map
    }

    private fun rememberProbes(history: HashMap<String, Long>, ips: Collection<String>, now: Long) {
        if (ips.isEmpty() && history.isEmpty()) return
        ips.forEach { ip -> history[ip] = now }
        // Memory is kept forever: addresses already tested are not tested again.
        val array = JSONArray()
        history.entries.sortedByDescending { it.value }.forEach { entry ->
            array.put(JSONObject().put("ip", entry.key).put("ts", entry.value))
        }
        runCatching { historyFile().writeText(array.toString()) }
    }

    // -------------------------------------------------------- subnet history

/** Which transport the run goes over: the name of its own experience file. */
    private fun experienceKey(link: CellularLink?): String {
        if (link != null) return "lte"
        val manager = context.getSystemService(ConnectivityManager::class.java) ?: return "net"
        val caps = manager.activeNetwork?.let { manager.getNetworkCapabilities(it) } ?: return "net"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "lte"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "eth"
            else -> "net"
        }
    }

    private fun blockStatsFile(key: String): File =
        File(context.filesDir, "$PREFIX_STATS_PREFIX$key.json")

    /** Per-/24 experience of [key]: tested, TLS passes, E2E passes and the last touch. */
    private fun loadPrefixStats(key: String): HashMap<String, PrefixStat> {
        val map = HashMap<String, PrefixStat>()
        runCatching {
            val array = JSONArray(blockStatsFile(key).readText())
            val now = System.currentTimeMillis()
            for (index in 0 until array.length()) {
                val item = array.optJSONObject(index) ?: continue
                val prefix = item.optString("p")
                if (prefix.isEmpty()) continue
                val at = item.optLong("at") * 1000L
                val fade = if (at > 0) decayFactor(now - at) else 1.0
                val tested = item.optDouble("t", 0.0)
                val tls = item.optDouble("s", 0.0) * fade
                val e2e = item.optDouble("e", 0.0) * fade
                // A block whose passes all faded is the same as a new block.
                if (tested < 0.5 && tls < DECAY_FLOOR && e2e < DECAY_FLOOR) continue
                map[prefix] = PrefixStat(tested, tls, e2e, at, item.optInt("le", -1))
            }
        }
        return map
    }

    private fun saveBlockStats(all: HashMap<String, PrefixStat>, run: Map<String, IntArray>, key: String) {
        val now = System.currentTimeMillis()
        run.forEach { (prefix, counters) ->
            val old = all[prefix]
            val fade = if (old != null && old.at > 0) decayFactor(now - old.at) else 1.0
            all[prefix] = PrefixStat(
                tested = (old?.tested ?: 0.0) + counters[0],
                tls = (old?.tls ?: 0.0) * fade + counters[1],
                e2e = (old?.e2e ?: 0.0) * fade + counters[2],
                at = now,
                lastE2e = counters[2],
            )
        }
        val array = JSONArray()
        all.entries
            .sortedByDescending { it.value.e2e * 100_000.0 + it.value.at / 1000.0 }
            .forEach { (prefix, stat) ->
                array.put(
                    JSONObject().apply {
                        put("p", prefix)
                        put("t", stat.tested)
                        put("s", stat.tls)
                        put("e", stat.e2e)
                        put("at", stat.at / 1000L)
                        put("le", stat.lastE2e)
                    },
                )
            }
        runCatching { blockStatsFile(key).writeText(array.toString()) }
    }

    /** How fast old passes lose weight: half of them are gone every 12 hours. */
    private fun decayFactor(ageMs: Long): Double {
        if (ageMs <= 0L) return 1.0
        val hours = ageMs / 3_600_000.0
        return maxOf(DECAY_FLOOR, 0.5.pow(hours / DECAY_HALF_LIFE_HOURS))
    }

    /**
     * Ordering score of a block. An E2E pass counts for far more than a TLS pass:
     * on this list nearly every edge completes a handshake, so only E2E tells a
     * useful subnet from a dead one. Two passes out of three trials beats one pass
     * out of thirty, and an untested block sits between them, so the scan both
     * uses what it learned and still explores.
     *
     * The score is not the whole history: passes fade with age, so today's result
     * wins over last week's, and a block that just failed many times drops below a
     * block nobody has looked at yet.
     */
    private fun blockScore(stat: PrefixStat?): Double {
        if (stat == null) return (1.0) / 4.0
        val ratio = (stat.e2e * E2E_WEIGHT + stat.tls * TLS_WEIGHT + 1.0) / (stat.tested + 4.0)
        val age = if (stat.at > 0) System.currentTimeMillis() - stat.at else Long.MAX_VALUE / 2
        val fresh = if (stat.at > 0) decayFactor(age) else 1.0
        // The previous run of this block found nothing: try it again only after
        // the fresh candidates and the untouched ones.
        val penalty = if (stat.lastE2e == 0 && age < FAIL_WINDOW_MS) FAIL_PENALTY else 1.0
        return ratio * fresh * penalty
    }

    private fun publishBlocks(run: Map<String, IntArray>) {
        val rows = run.entries
            .filter { it.value[1] > 0 || it.value[2] > 0 }
            .sortedWith(compareByDescending<Map.Entry<String, IntArray>> { it.value[2] }
                .thenByDescending { it.value[1] })
            .take(BLOCK_ROWS)
            .map { BlockStat(it.key, it.value[0], it.value[1], it.value[2]) }
        blocks.clear()
        blocks.addAll(rows)
    }

    private fun bump(
        run: HashMap<String, IntArray>,
        prefix: String,
        tested: Int = 0,
        tls: Int = 0,
        e2e: Int = 0,
    ) {
        val current = run[prefix] ?: IntArray(3)
        run[prefix] = intArrayOf(current[0] + tested, current[1] + tls, current[2] + e2e)
    }

    /**
     * A port that passed zero TLS checks after this many addresses is blocked
     * here. The scan stops waiting for it, so a dead port on the server no
     * longer turns a refill into an endless run.
     */
    private fun variantDead(variant: Profile): Boolean {
        if (tested < DEAD_VARIANT_AFTER) return false
        val passed = tlsByPort.firstOrNull { it.first == variant.port }?.second ?: 0
        return passed == 0
    }

    private fun enough(variants: List<Profile>, target: Int): Boolean =
        variants.all { confirmedFor(it.id) >= target || variantDead(it) }

    private suspend fun prove(
        ip: String,
        variant: Profile,
        sni: String,
        port: Int,
        tlsLatencyMs: Long,
        link: CellularLink? = null,
    ): ScanResult {
        // Over cellular the core cannot choose the network, so a loopback relay
        // carries the bytes out through it and the core dials 127.0.0.1.
        var relay: Relay? = null
        val dialed = if (link == null) {
            variant.copy(server = ip, raw = "")
        } else {
            relay = runCatching { Relay(link, ip, variant.port) }.getOrNull()
            val started = relay
            if (started == null) {
                return ScanResult(
                    profileId = variant.id,
                    ip = ip,
                    transport = variant.transport,
                    port = variant.port,
                    tlsLatencyMs = tlsLatencyMs,
                    latencyMs = 0,
                    exitIp = null,
                    httpCode = 0,
                    e2eOk = false,
                    error = "LTE: ретранслятор не поднялся",
                )
            }
            variant.copy(server = "127.0.0.1", port = started.localPort, raw = "")
        }
        // A big read is worth its traffic only on a fast address, and only for a
        // few addresses per run; a failed dial hands the budget back.
        val deep = deepSpeedBudget.getAndUpdate { left -> if (left > 0) left - 1 else 0 } > 0
        val trace = try {
            // A pass also gets its speed measured, so the pool can rank by it.
            runner.probe(dialed, port, speedProbe = true, deepSpeed = deep)
        } finally {
            relay?.close()
        }
        if (!trace.ok) deepSpeedBudget.updateAndGet { left -> minOf(left + 1, DEEP_SPEED_PASSES) }
        val ok = trace.ok
        return ScanResult(
            profileId = variant.id,
            ip = ip,
            transport = variant.transport,
            port = variant.port,
            tlsLatencyMs = tlsLatencyMs,
            latencyMs = trace.latencyMs,
            speedKbps = trace.speedKbps,
            exitIp = trace.exitIp,
            httpCode = if (trace.ok) 200 else 0,
            e2eOk = ok,
            error = if (ok) null else trace.message.take(200),
        )
    }

    /** Same JSON shape the script writes to `data/picker_results.json`. */
    private fun saveReport(summary: ScanSummary, blockCounters: Map<String, IntArray>) {
        val detail = JSONObject().apply {
            put(
                "summary",
                JSONObject().apply {
                    put("target", summary.target)
                    put("confirmed", summary.confirmed)
                    put("stage1_tested", summary.stage1Tested)
                    put("stage1_completed", summary.stage1Tested)
                    put("tls_443_pass", summary.tlsPassByPort[443] ?: 0)
                    put("tls_2053_pass", summary.tlsPassByPort[2053] ?: 0)
                    put("admitted_to_e2e", summary.admitted)
                    put("skipped_prefix16", 0)
                    put("blocks_scanned", summary.blocksScanned)
                    put("blocks_with_tls", summary.blocksWithTls)
                    put("tls_sni", summary.sni)
                    put("tls_timeout_seconds", summary.tlsTimeoutSeconds)
                    put("port", summary.port)
                    put("e2e_workers", E2E_WORKERS)
                    put("started_at", summary.startedAt)
                },
            )
            put("results", JSONArray().apply { results.forEach { put(it.toJson()) } })
            put(
                "prefixes",
                JSONArray().apply {
                    blockCounters.entries
                        .filter { it.value[1] > 0 || it.value[2] > 0 }
                        .sortedByDescending { it.value[2] }
                        .forEach { (prefix, counters) ->
                            put(
                                JSONObject().apply {
                                    put("prefix", "$prefix.0/24")
                                    put("tested", counters[0])
                                    put("tls_ok", counters[1])
                                    put("e2e_ok", counters[2])
                                },
                            )
                        }
                },
            )
        }
        runCatching { File(context.filesDir, "picker_results.json").writeText(detail.toString(2)) }

        val payload = JSONObject().apply {
            put(
                "results",
                JSONArray().apply {
                    results.filter { it.e2eOk }.forEach { result ->
                        put(
                            JSONObject().apply {
                                put("ip", result.ip)
                                put("transport", result.transport)
                                put("latency_ms", result.latencyMs)
                                put("e2e_ok", true)
                            },
                        )
                    }
                },
            )
        }
        runCatching { File(context.filesDir, "stage3_payload.json").writeText(payload.toString(2)) }
    }

    private fun tlsPass(
        ip: String,
        port: Int,
        sni: String,
        link: CellularLink? = null,
    ): Pair<Boolean, Long> {
        val started = System.currentTimeMillis()
        var socket: Socket? = null
        var ssl: SSLSocket? = null
        return try {
            socket = if (link != null) {
                link.socket(ip, port, TLS_TIMEOUT_MS)
            } else {
                Socket().apply { connect(InetSocketAddress(ip, port), TLS_TIMEOUT_MS) }
            }
            socket.soTimeout = TLS_TIMEOUT_MS

            // Peer host is the SNI name, so the default verifier checks that the
            // certificate really covers the service domain.
            ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(socket, sni, port, true) as SSLSocket
            ssl.soTimeout = TLS_TIMEOUT_MS
            ssl.startHandshake()
            val verified = HttpsURLConnection.getDefaultHostnameVerifier().verify(sni, ssl.session)
            verified to (System.currentTimeMillis() - started)
        } catch (error: Throwable) {
            false to (System.currentTimeMillis() - started)
        } finally {
            runCatching { ssl?.close() }
            runCatching { socket?.close() }
        }
    }

    /**
     * The source list as /24 blocks. Every CIDR is reduced to whole /24s, and a
     * /16 with several /24s gives several independent blocks.
     */
    private fun buildNetworks(): List<NetBlock> {
        val text = context.assets.open(ASSET).bufferedReader().use { it.readText() }
        val networks = text.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("//") && !it.startsWith("#") && !it.startsWith(";") }
            .flatMap { line -> line.split(Regex("[\\s,]+")) }
            .mapNotNull { token -> parseCidr(token) }
            .filter { (_, prefix) -> prefix in 16..24 }
            .distinct()

        val seen = HashSet<Int>()
        val blocks = ArrayList<NetBlock>()
        for ((address, prefix) in networks) {
            val blockCount = 1 shl (24 - prefix)
            for (block in 0 until blockCount) {
                val base = (address and mask(prefix)) or (block shl 8)
                if (!seen.add(base)) continue
                blocks += NetBlock(base, keyOf(base))
            }
        }
        return blocks
    }

    private fun keyOf(base: Int): String =
        "${(base ushr 24) and 0xFF}.${(base ushr 16) and 0xFF}.${(base ushr 8) and 0xFF}"

    private fun prefix16(ip: String): String = ip.split('.').take(2).joinToString(".")

    private fun prefix24(ip: String): String = ip.split('.').take(3).joinToString(".")

    private fun parseCidr(token: String): Pair<Int, Int>? {
        val parts = token.split('/')
        if (parts.size != 2) return null
        val address = ipToInt(parts[0]) ?: return null
        val prefix = parts[1].toIntOrNull() ?: return null
        if (prefix !in 0..32) return null
        return address to prefix
    }

    private fun ipToInt(value: String): Int? {
        val octets = value.split('.')
        if (octets.size != 4) return null
        var result = 0
        for (octet in octets) {
            val number = octet.toIntOrNull() ?: return null
            if (number !in 0..255) return null
            result = (result shl 8) or number
        }
        return result
    }

    private fun mask(prefix: Int): Int =
        if (prefix == 0) 0 else (-1 shl (32 - prefix))

    companion object {
        const val ASSET = "drunkleen_ipv4.txt"

        /** Hosts of a /24 checked per TLS wave in grid mode. */
        const val GRID_TLS_BATCH = 60

        /** Hosts of a /24 that decide whether the block is worth opening. */
        const val PROBE_PER_BLOCK = 3

        /** Extra hosts of a block that already answered on TLS. */
        const val EXPAND_PER_BLOCK = 24

        /** E2E attempts a fresh block gets before one of them has to prove out. */
        const val E2E_PER_BLOCK = 4

        /** Neighbours on each side of a proven address. */
        const val NEIGHBOUR_SPAN = 8

        /** How many neighbour waves one block gets. */
        const val NEIGHBOUR_ROUNDS = 2

        /** Failed E2E attempts a /16 may spend in one run. */
        const val MAX_PREFIX16_FAILS = 3

        /** One extra try for a wave: a throttled edge often answers the next time. */
        const val E2E_RETRIES = 1

        /** Addresses tried before a port with zero TLS passes counts as blocked. */
        const val DEAD_VARIANT_AFTER = 30

        /** Big (10 MB) speed reads one run may spend, so a scan stays cheap. */
        const val DEEP_SPEED_PASSES = 3

        const val TLS_TIMEOUT_MS = 2_500

        /** Cores probing at once: each one is its own process and SOCKS port. */
        const val E2E_WORKERS = 16
        const val PROBE_PORT_BASE = 10920

        /** Spread between blocks with the same history. */
        const val SCORE_JITTER = 0.03

        /** Half of a subnet's passes are forgotten every this many hours. */
        const val DECAY_HALF_LIFE_HOURS = 12.0

        /** Passes never count for less than this, so nothing is fully erased. */
        const val DECAY_FLOOR = 0.03

        /** A block that just failed everywhere drops this much for a while. */
        const val FAIL_PENALTY = 0.35

        /** How long a failed run keeps a block in the back of the queue. */
        const val FAIL_WINDOW_MS = 12 * 60 * 60_000L

        /** A block that holds a working address in the pool is looked at first. */
        const val WARM_BONUS = 0.5
        const val E2E_WEIGHT = 4.0
        const val TLS_WEIGHT = 0.5
        const val BLOCK_ROWS = 12

        /** A run prefers addresses no scan touched in this window (12 hours). */
        const val HISTORY_TTL_MS = 12 * 60 * 60_000L
        const val HISTORY_LIMIT = 12_000
        const val HISTORY_FILE = "scan_history.json"

        /** Subnet counters kept between runs, one file per network type. */
        const val PREFIX_STATS_PREFIX = "prefix_stats_"

        /** How many addresses and subnets the scan remembers so far. */
        fun memorySummary(context: Context): Pair<Int, Int> {
            var ips = 0
            var subnets = 0
            runCatching {
                val history = File(context.filesDir, HISTORY_FILE)
                if (history.exists()) ips = JSONArray(history.readText()).length()
            }
            runCatching {
                context.filesDir.listFiles()
                    ?.filter { it.name.startsWith(PREFIX_STATS_PREFIX) && it.name.endsWith(".json") }
                    ?.forEach { file -> subnets += JSONArray(file.readText()).length() }
            }
            return ips to subnets
        }

        /** Forgets every tested address and every subnet score. */
        fun clearMemory(context: Context) {
            runCatching { File(context.filesDir, HISTORY_FILE).delete() }
            runCatching {
                context.filesDir.listFiles()
                    ?.filter { it.name.startsWith(PREFIX_STATS_PREFIX) && it.name.endsWith(".json") }
                    ?.forEach { it.delete() }
            }
        }

        private var shared: Picker? = null

        /** One picker for the whole app: the scheduled run and the screen share it. */
        fun shared(context: Context): Picker = shared ?: Picker(
            context.applicationContext,
            XrayRunner.shared(context.applicationContext),
            AddressPool.shared(context.applicationContext),
        ).also { shared = it }
    }
}
