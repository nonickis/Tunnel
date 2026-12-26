package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.max

/**
 * One address that answered end-to-end, with the history needed to rank it.
 *
 * [cooldownUntil] is the local blacklist: while it is in the future the address is
 * skipped by scans and by everything that builds a config out of the pool, so a
 * repeat scan cannot hand back an address that just fell over.
 */
data class PoolEntry(
    val ip: String,
    val transport: String,
    val port: Int,
    val profileId: String,
    val latencyMs: Long = 0,
    /** Speed of the last scan pass, from a 10 MB read, in kbit/s; 0 = never. */
    val speedKbps: Long = 0,
    val speedAt: Long = 0,
    /**
     * Speed of the last check inside the live tunnel, from a 600 KB read. It is
     * kept apart: the two reads are not comparable, the small one tops out far
     * below a fast link.
     */
    val liveKbps: Long = 0,
    val exitIp: String = "",
    val successes: Int = 0,
    val failures: Int = 0,
    val consecutiveFailures: Int = 0,
    val lastOkAt: Long = 0,
    val lastFailAt: Long = 0,
    val cooldownUntil: Long = 0,
    val lastError: String = "",
    val banned: Boolean = false,
    /** The owner marked this address as good: it leads the rotation. */
    val liked: Boolean = false,
    val addedAt: Long = 0,
    /**
     * Speed and latency the address showed right after it came up. It is this
     * address's own yardstick: a slower link, a busy edge and a busy pool all
     * look different, so a single figure for the whole pool proves nothing.
     */
    val baseKbps: Long = 0,
    val baseLatencyMs: Long = 0,
    /** When the tunnel started using it, and how long it lived before it degraded. */
    val usedFromAt: Long = 0,
    val lifeMs: Long = 0,
    val lifeSamples: Int = 0,
    /** The stability run passed this address: repeated requests, download and idle. */
    val stable: Boolean = false,
    val stableAt: Long = 0,
    /** Successful requests of the last stability run, out of 10. */
    val stableOk: Int = 0,
    /** Spread of the latency in that run: p90 minus median, in ms. */
    val stableJitterMs: Long = 0,
    /**
     * Anti-DPI rule the address was proven with, see [AntiDpi.key]. The address
     * is tied to this rule and its own port: a rule change must not send it to
     * rest. Empty for old rows: they fall back to the current rule once.
     */
    val dpi: String = "",
    /**
     * Misses in a row from the background watch. Kept apart from
     * [consecutiveFailures]: one missed probe is weak proof, so it gives a short
     * rest and only drops the stable mark after a few misses.
     */
    val watchMisses: Int = 0,
) {
    val key: String get() = "$ip|$transport|$port"

    /** The /24 block of the address; the pool rotates over blocks, not single IPs. */
    val subnet: String get() = ip.substringBeforeLast('.', ip)

    val transportLabel: String
        get() = when (transport.lowercase()) {
            "tcp", "raw", "" -> "TCP"
            "ws", "websocket" -> "WS"
            "grpc", "gun" -> "gRPC"
            "http", "h2" -> "H2"
            "httpupgrade" -> "HTTPUpgrade"
            "xhttp", "splithttp" -> "XHTTP"
            "kcp", "mkcp" -> "mKCP"
            "quic" -> "QUIC"
            else -> transport.uppercase()
        }

    /** Share of answered checks, so a 9/10 address sorts above a lucky 1/2. */
    val score: Double get() = successes.toDouble() / (successes + failures + 1)

    /** Best speed known for the address, from either kind of read. */
    val knownKbps: Long get() = max(speedKbps, liveKbps)

    /**
     * Speed used for ordering. An address nobody measured counts as a middle
     * value, so it is tried before a proven slow one and after a proven fast one.
     */
    val speedRank: Long get() = if (knownKbps > 0) knownKbps else UNKNOWN_SPEED_KBPS

    fun isCooling(now: Long): Boolean = banned || cooldownUntil > now

    fun toJson(): JSONObject = JSONObject().apply {
        put("ip", ip)
        put("transport", transport)
        put("port", port)
        put("profileId", profileId)
        put("latencyMs", latencyMs)
        put("speedKbps", speedKbps)
        put("speedAt", speedAt)
        put("liveKbps", liveKbps)
        put("exitIp", exitIp)
        put("successes", successes)
        put("failures", failures)
        put("consecutiveFailures", consecutiveFailures)
        put("lastOkAt", lastOkAt)
        put("lastFailAt", lastFailAt)
        put("cooldownUntil", cooldownUntil)
        put("lastError", lastError)
        put("banned", banned)
        put("liked", liked)
        put("addedAt", addedAt)
        put("baseKbps", baseKbps)
        put("baseLatencyMs", baseLatencyMs)
        put("usedFromAt", usedFromAt)
        put("lifeMs", lifeMs)
        put("lifeSamples", lifeSamples)
        put("stable", stable)
        put("stableAt", stableAt)
        put("stableOk", stableOk)
        put("stableJitterMs", stableJitterMs)
        put("dpi", dpi)
        put("watchMisses", watchMisses)
    }

    companion object {
        /** Speed of an address that was never measured, in kbit/s. */
        const val UNKNOWN_SPEED_KBPS = 3_000L

        fun fromJson(json: JSONObject): PoolEntry = PoolEntry(
            ip = json.optString("ip"),
            transport = canonicalTransport(json.optString("transport")),
            port = json.optInt("port"),
            profileId = json.optString("profileId"),
            latencyMs = json.optLong("latencyMs"),
            speedKbps = json.optLong("speedKbps"),
            speedAt = json.optLong("speedAt"),
            liveKbps = json.optLong("liveKbps"),
            exitIp = json.optString("exitIp"),
            successes = json.optInt("successes"),
            failures = json.optInt("failures"),
            consecutiveFailures = json.optInt("consecutiveFailures"),
            lastOkAt = json.optLong("lastOkAt"),
            lastFailAt = json.optLong("lastFailAt"),
            cooldownUntil = json.optLong("cooldownUntil"),
            lastError = json.optString("lastError"),
            banned = json.optBoolean("banned"),
            liked = json.optBoolean("liked"),
            addedAt = json.optLong("addedAt"),
            baseKbps = json.optLong("baseKbps"),
            baseLatencyMs = json.optLong("baseLatencyMs"),
            usedFromAt = json.optLong("usedFromAt"),
            lifeMs = json.optLong("lifeMs"),
            lifeSamples = json.optInt("lifeSamples"),
            stable = json.optBoolean("stable"),
            stableAt = json.optLong("stableAt"),
            stableOk = json.optInt("stableOk"),
            stableJitterMs = json.optLong("stableJitterMs"),
            dpi = json.optString("dpi"),
            watchMisses = json.optInt("watchMisses"),
        )
    }
}

/** Networks a pool can be bound to. [ANY] means the owner switches by hand. */
object PoolNetwork {
    const val ANY = "any"
    const val WIFI = "wifi"
    const val LTE = "lte"
    const val ETH = "eth"

    val keys = listOf(ANY, WIFI, LTE, ETH)

    fun label(key: String): String = when (key) {
        WIFI -> "Wi-Fi"
        LTE -> "LTE"
        ETH -> "Ethernet"
        ANY -> "Любая"
        else -> "не известна"
    }

    /** A pool the scheduled run named after its network binds to it on its own. */
    fun fromName(name: String): String {
        val text = name.lowercase()
        return when {
            "wi-fi" in text || "wifi" in text || "вай" in text -> WIFI
            "lte" in text || "4g" in text || "моб" in text -> LTE
            "ethernet" in text || "eth" in text -> ETH
            else -> ANY
        }
    }
}

/** A named pool: one per network the owner uses (mobile, home, Yota, ...). */
data class PoolInfo(val id: String, val name: String, val network: String = PoolNetwork.ANY)

/**
 * The local pools and their resting lists.
 *
 * Each named pool keeps its own addresses, so a mobile scan never mixes with a
 * home scan. One pool is active at a time: it is what the tunnel rotates through,
 * what the UI shows and what gets published to the subscription. Everything
 * lives on this device only, in the keystore-backed store.
 */
class AddressPool(context: Context) {

    private val store = SecureStore(context)

    /**
     * Guards every multi-step change of the pool lists. The scan, the stability
     * run and the UI touch the same snapshot list from different threads; an
     * index found by one thread is stale by the time another thread uses it,
     * and the list throws "index: N, size: N".
     */
    private val lock = Any()

    val pools = mutableStateListOf<PoolInfo>()

    var activePoolId by mutableStateOf("")
        private set

    /** Entries of the active pool. Swapped in place when the tab changes. */
    val entries = mutableStateListOf<PoolEntry>()

    /** Bumped on every change, so tabs of other pools re-read their counters. */
    var revision by mutableIntStateOf(0)
        private set

    private val contents = HashMap<String, List<PoolEntry>>()

    /** /24 blocks the owner marked good in this pool: they lead the rotation. */
    val likedSubnets = mutableStateListOf<String>()

    /** /24 blocks the owner removed: later scans skip them. */
    val bannedSubnets = mutableStateListOf<String>()

    private val likedByPool = HashMap<String, List<String>>()
    private val bannedByPool = HashMap<String, List<String>>()

    init {
        restore()
    }

    val activePool: PoolInfo?
        get() = synchronized(lock) { pools.firstOrNull { it.id == activePoolId } ?: pools.firstOrNull() }

    val activeName: String get() = activePool?.name.orEmpty()

    fun countIn(id: String): Int {
        revision // Compose reads the counter to subscribe to changes.
        return synchronized(lock) { if (id == activePoolId) entries.size else contents[id]?.size ?: 0 }
    }

    fun workingIn(id: String, now: Long = System.currentTimeMillis()): Int {
        revision
        val list = synchronized(lock) { if (id == activePoolId) entries.toList() else contents[id].orEmpty() }
        return list.count { !it.isCooling(now) }
    }

    /** True while the address is resting on this port. */
    fun cooling(ip: String, port: Int, now: Long = System.currentTimeMillis()): Boolean =
        synchronized(lock) { entries.any { it.ip == ip && it.port == port && it.isCooling(now) } }

    /** True when every port this scan would use is resting, so the address is skipped. */
    fun coolingAll(ip: String, ports: Collection<Int>, now: Long = System.currentTimeMillis()): Boolean =
        ports.isNotEmpty() && ports.all { cooling(ip, it, now) }

    fun known(ip: String, port: Int): PoolEntry? =
        synchronized(lock) { entries.firstOrNull { it.ip == ip && it.port == port } }

    /** A copy of the active rows, safe to read from a worker thread. */
        fun snapshot(): List<PoolEntry> = synchronized(lock) { entries.toList() }

    /**
     * Moves the rows of [profile] from [oldPort] to [newPort] when the owner
     * picks another Cloudflare edge port. A row that already exists on the new
     * port stays: it holds the fresher counters.
     */
    fun retargetPort(profile: Profile, oldPort: Int, newPort: Int) {
        if (oldPort == newPort) return
        synchronized(lock) {
            val taken = entries.asSequence()
                .filter { it.port == newPort && it.transport == profile.transport }
                .map { it.ip }
                .toHashSet()
            val rebuilt = ArrayList<PoolEntry>(entries.size)
            var changed = false
            entries.forEach { entry ->
                val mine = entry.port == oldPort && entry.transport == profile.transport &&
                    (entry.profileId == profile.id || entry.profileId.isEmpty())
                if (!mine) {
                    rebuilt += entry
                } else {
                    changed = true
                    if (taken.add(entry.ip)) {
                        rebuilt += entry.copy(port = newPort, profileId = profile.id)
                    }
                }
            }
            if (!changed) return
            entries.clear()
            entries.addAll(rebuilt)
            trim()
            persist()
        }
    }

    /** The pool row with this key, or null when the pool does not hold it. */
    fun entryByKey(key: String): PoolEntry? = synchronized(lock) { entries.firstOrNull { it.key == key } }

    private fun entryOf(profile: Profile, ip: String): PoolEntry? =
        synchronized(lock) {
            entries.firstOrNull { it.ip == ip && it.port == profile.port && it.transport == profile.transport }
        }

    private fun indexOf(profile: Profile, ip: String): Int =
        synchronized(lock) {
            entries.indexOfFirst { it.ip == ip && it.port == profile.port && it.transport == profile.transport }
        }

    // ------------------------------------------------------------ named pools

    /** Adds an empty pool, makes it active and returns its name. */
    fun addPool(name: String): String = synchronized(lock) {
        val clean = name.trim().ifEmpty { "Пул ${pools.size + 1}" }.take(40)
        val id = "pool-${System.currentTimeMillis()}-${pools.size}"
        pools += PoolInfo(id, clean)
        contents[id] = emptyList()
        selectPool(id)
        // selectPool only stores the active id; the new pool needs its own write.
        persist()
        clean
    }

    /**
     * Id of the pool with this name, created empty when it does not exist yet.
     * The scheduled run names its pools after the network it scanned, and such a
     * pool binds to that network, so the app follows Wi-Fi and LTE by itself.
     */
    fun ensurePool(name: String): String = synchronized(lock) {
        val clean = name.trim().ifEmpty { "Пул" }.take(40)
        pools.firstOrNull { it.name == clean }?.let { return@synchronized it.id }
        val id = "pool-${System.currentTimeMillis()}-${pools.size}"
        pools += PoolInfo(id, clean, PoolNetwork.fromName(clean))
        contents[id] = emptyList()
        revision++
        persist()
        id
    }

    /**
     * Binds a pool to one network. A network has at most one pool: binding a
     * second one unbinds the first, so the switch is always unambiguous.
     */
    fun setPoolNetwork(id: String, key: String) = synchronized(lock) {
        val clean = if (key in PoolNetwork.keys) key else PoolNetwork.ANY
        for (index in pools.indices) {
            val info = pools[index]
            when {
                info.id == id -> pools[index] = info.copy(network = clean)
                clean != PoolNetwork.ANY && info.network == clean ->
                    pools[index] = info.copy(network = PoolNetwork.ANY)
            }
        }
        persist()
    }

    /**
     * Makes the pool bound to [key] active. Returns its name when the active
     * pool changed, null when this network has no bound pool or it is already on.
     */
    fun followNetwork(key: String): String? = synchronized(lock) {
        if (key.isEmpty()) return@synchronized null
        val bound = pools.firstOrNull { it.network == key } ?: return@synchronized null
        if (bound.id == activePoolId) return@synchronized null
        selectPool(bound.id)
        bound.name
    }

    fun selectPool(id: String) = synchronized(lock) {
        revision
        if (id == activePoolId) return@synchronized
        if (pools.none { it.id == id }) return@synchronized
        contents[activePoolId] = entries.toList()
        likedByPool[activePoolId] = likedSubnets.toList()
        bannedByPool[activePoolId] = bannedSubnets.toList()
        activePoolId = id
        entries.clear()
        contents[id]?.let { entries.addAll(it) }
        likedSubnets.clear()
        likedByPool[id]?.let { likedSubnets.addAll(it) }
        bannedSubnets.clear()
        bannedByPool[id]?.let { bannedSubnets.addAll(it) }
        store.put(KEY_ACTIVE, id)
        revision++
    }

    fun renamePool(id: String, name: String) = synchronized(lock) {
        val clean = name.trim().take(40)
        if (clean.isEmpty()) return@synchronized
        val index = pools.indexOfFirst { it.id == id }
        if (index < 0) return@synchronized
        pools[index] = pools[index].copy(name = clean)
        persist()
    }

    fun removePool(id: String) = synchronized(lock) {
        if (pools.size <= 1) return@synchronized
        pools.removeAll { it.id == id }
        contents.remove(id)
        if (id == activePoolId) {
            val next = pools.first()
            activePoolId = next.id
            entries.clear()
            contents[next.id]?.let { entries.addAll(it) }
            store.put(KEY_ACTIVE, next.id)
        }
        persist()
    }

    /**
     * Imports a pool from a QR bundle. Addresses merge into the pool with this
     * name (created when missing), and that pool becomes active and bound to
     * [network]. Returns how many addresses were new.
     */
    fun importPool(
        name: String,
        network: String,
        incoming: List<PoolEntry>,
        liked: List<String> = emptyList(),
        banned: List<String> = emptyList(),
    ): Int {
        synchronized(lock) {
        if (incoming.isEmpty()) return 0
        val clean = name.trim().take(40).ifEmpty { "Импорт" }
        val id = pools.firstOrNull { it.name == clean }?.id ?: run {
            val newId = "pool-${System.currentTimeMillis()}-${pools.size}"
            pools += PoolInfo(newId, clean, PoolNetwork.ANY)
            contents[newId] = emptyList()
            newId
        }
        selectPool(id)
        var added = 0
        incoming.forEach { entry ->
            val index = entries.indexOfFirst { it.key == entry.key }
            if (index >= 0) {
                val old = entries[index]
                entries[index] = entry.copy(addedAt = old.addedAt.takeIf { it > 0 } ?: entry.addedAt)
            } else {
                entries += entry
                added++
            }
        }
        liked.forEach { subnet -> if (subnet !in likedSubnets) likedSubnets += subnet }
        banned.forEach { subnet -> if (subnet !in bannedSubnets) bannedSubnets += subnet }
        likedSubnets.sort()
        bannedSubnets.sort()
        trim()
        setPoolNetwork(id, network.ifEmpty { PoolNetwork.ANY })
        persist()
        return added

        }
    }

    /** Drops every address of the active pool, resting ones included. */
    fun clearActive() {
        synchronized(lock) {
        entries.clear()
        persist()

        }
    }

    // ------------------------------------------------------------------ rows

    /** A strict E2E pass: the address is promoted and its cooldown is dropped. */
    fun markSuccess(
        profile: Profile,
        ip: String,
        latencyMs: Long,
        exitIp: String?,
        speedKbps: Long = 0,
        rule: String = "",
    ) {
        synchronized(lock) {
        if (ip.isEmpty()) return
        val now = System.currentTimeMillis()
        val index = entries.indexOfFirst { it.ip == ip && it.port == profile.port && it.transport == profile.transport }
        val updated = if (index >= 0) {
            val current = entries[index]
            current.copy(
                profileId = profile.id,
                latencyMs = latencyMs,
                speedKbps = if (speedKbps > 0) speedKbps else current.speedKbps,
                speedAt = if (speedKbps > 0) now else current.speedAt,
                exitIp = exitIp?.takeIf { it.isNotEmpty() } ?: current.exitIp,
                successes = current.successes + 1,
                consecutiveFailures = 0,
                lastOkAt = now,
                cooldownUntil = 0,
                lastError = "",
                banned = false,
                dpi = rule.ifEmpty { current.dpi },
                watchMisses = 0,
            )
        } else {
            PoolEntry(
                ip = ip,
                transport = profile.transport,
                port = profile.port,
                profileId = profile.id,
                latencyMs = latencyMs,
                speedKbps = speedKbps,
                speedAt = if (speedKbps > 0) now else 0,
                exitIp = exitIp.orEmpty(),
                successes = 1,
                lastOkAt = now,
                addedAt = now,
                dpi = rule,
            )
        }
        if (index >= 0) entries[index] = updated else entries += updated
        trim()
        persist()

        }
    }

    /**
     * The stability run passed this address: it joins the working list and is
     * tried before every address that was not checked this way.
     */
    fun markStable(
        profile: Profile,
        ip: String,
        latencyMs: Long,
        jitterMs: Long,
        ok: Int,
        speedKbps: Long,
        exitIp: String?,
        rule: String = "",
    ) {
        synchronized(lock) {
        if (ip.isEmpty()) return
        val now = System.currentTimeMillis()
        val index = entries.indexOfFirst {
            it.ip == ip && it.port == profile.port && it.transport == profile.transport
        }
        val updated = if (index >= 0) {
            val current = entries[index]
            current.copy(
                profileId = profile.id,
                latencyMs = latencyMs,
                speedKbps = if (speedKbps > 0) speedKbps else current.speedKbps,
                speedAt = if (speedKbps > 0) now else current.speedAt,
                exitIp = exitIp?.takeIf { it.isNotEmpty() } ?: current.exitIp,
                successes = current.successes + 1,
                consecutiveFailures = 0,
                lastOkAt = now,
                cooldownUntil = 0,
                lastError = "",
                banned = false,
                stable = true,
                stableAt = now,
                stableOk = ok,
                stableJitterMs = jitterMs,
                dpi = rule.ifEmpty { current.dpi },
                watchMisses = 0,
            )
        } else {
            PoolEntry(
                ip = ip,
                transport = profile.transport,
                port = profile.port,
                profileId = profile.id,
                latencyMs = latencyMs,
                speedKbps = speedKbps,
                speedAt = if (speedKbps > 0) now else 0,
                exitIp = exitIp.orEmpty(),
                successes = 1,
                lastOkAt = now,
                addedAt = now,
                stable = true,
                stableAt = now,
                stableOk = ok,
                stableJitterMs = jitterMs,
                dpi = rule,
            )
        }
        if (index >= 0) entries[index] = updated else entries += updated
        persist()

        }
    }

    /** Drops the stability mark from every address of the active pool before a new run. */
    fun clearStable() {
        synchronized(lock) {
        var changed = false
        for (index in entries.indices) {
            val entry = entries[index]
            if (entry.stable || entry.stableAt != 0L || entry.stableOk != 0 || entry.stableJitterMs != 0L) {
                entries[index] = entry.copy(
                    stable = false,
                    stableAt = 0,
                    stableOk = 0,
                    stableJitterMs = 0,
                )
                changed = true
            }
        }
        if (changed) persist()

        }
    }

    /**
     * A failure on an address the pool already knows: increment the streak and rest
     * the address for 15 min, then 1 h, 6 h and a day. Unknown addresses are ignored
     * on purpose — a scan across thousands of random IPs would otherwise grow the
     * pool with junk that was never proven.
     */
    fun markFailure(profile: Profile, ip: String, reason: String) {
        synchronized(lock) {
        val index = entries.indexOfFirst { it.ip == ip && it.port == profile.port && it.transport == profile.transport }
        if (index < 0) return
        val now = System.currentTimeMillis()
        val current = entries[index]
        val streak = current.consecutiveFailures + 1
        entries[index] = current.copy(
            failures = current.failures + 1,
            consecutiveFailures = streak,
            lastFailAt = now,
            cooldownUntil = now + backoffMs(streak),
            lastError = reason.take(300),
        )
        persist()

        }
    }

    /**
     * A background watch check passed: the address is alive right now. The
     * cooldown is dropped and the success counter grows; a stable address keeps
     * its mark and gets a fresh check clock, a rejected one stays rejected and
     * is picked by the switch queue instead.
     */
    fun markWatchOk(entry: PoolEntry, latencyMs: Long, exitIp: String?, rule: String = "") {
        synchronized(lock) {
            // Look up by the full key: the address keeps its own port and transport.
            val index = entries.indexOfFirst { it.key == entry.key }
            if (index < 0) return
            val now = System.currentTimeMillis()
            val current = entries[index]
            entries[index] = current.copy(
                latencyMs = if (latencyMs > 0) latencyMs else current.latencyMs,
                dpi = rule.ifEmpty { current.dpi },
                exitIp = exitIp?.takeIf { it.isNotEmpty() } ?: current.exitIp,
                successes = current.successes + 1,
                consecutiveFailures = 0,
                lastOkAt = now,
                cooldownUntil = 0,
                lastError = "",
                // A mark lost to a short run of misses comes back on a real answer:
                // the address already passed the full stability run.
                stable = current.stable || current.stableAt > 0,
                stableAt = if (current.stable || current.stableAt > 0) now else current.stableAt,
                watchMisses = 0,
            )
            persist()
        }
    }

    /**
     * A background watch check failed. One missed probe is weak proof: the link,
     * the operator or a cold core can miss. So the address only rests for
     * [SHORT_REST_MS] and its failure streak for real use is left alone. The
     * stable mark stays until [STABLE_MISS_LIMIT] misses in a row. Only a long
     * run of misses grows the rest, and never above an hour.
     */
    fun markWatchFailure(entry: PoolEntry, reason: String) {
        synchronized(lock) {
            val index = entries.indexOfFirst { it.key == entry.key }
            if (index < 0) return
            val now = System.currentTimeMillis()
            val current = entries[index]
            val misses = (current.watchMisses + 1).coerceAtMost(1_000)
            val keep = current.stable && misses < STABLE_MISS_LIMIT
            val rest = when {
                misses <= STABLE_MISS_LIMIT + 2 -> SHORT_REST_MS
                misses <= STABLE_MISS_LIMIT + 8 -> WATCH_REST_MS
                else -> WATCH_REST_LONG_MS
            }
            entries[index] = current.copy(
                failures = current.failures + 1,
                lastFailAt = now,
                cooldownUntil = now + rest,
                lastError = reason.take(300),
                stable = keep,
                watchMisses = misses,
            )
            persist()
        }
    }

    /** Starts this address's clock: the tunnel uses it from now on. */
    fun noteUsed(profile: Profile, ip: String) {
        synchronized(lock) {
        val index = indexOf(profile, ip)
        if (index < 0) return
        entries[index] = entries[index].copy(usedFromAt = System.currentTimeMillis())
        persist()

        }
    }

    /**
     * Saves what the address showed right after it came up. Two readings are
     * enough: the first one right away, the second once TCP has woken up.
     */
    fun noteBaseline(profile: Profile, ip: String, kbps: Long, latencyMs: Long) {
        synchronized(lock) {
        val index = indexOf(profile, ip)
        if (index < 0) return
        val current = entries[index]
        entries[index] = current.copy(
            baseKbps = if (kbps > 0) kbps else current.baseKbps,
            baseLatencyMs = if (latencyMs > 0) latencyMs else current.baseLatencyMs,
        )
        persist()

        }
    }

    /** Records how long an address lasted before it got worse, as a running average. */
    fun noteLife(profile: Profile, ip: String, ms: Long) {
        synchronized(lock) {
        if (ms <= 0) return
        val index = indexOf(profile, ip)
        if (index < 0) return
        val current = entries[index]
        val samples = current.lifeSamples + 1
        val average = if (current.lifeSamples <= 0) {
            ms
        } else {
            (current.lifeMs * current.lifeSamples + ms) / samples
        }
        entries[index] = current.copy(lifeMs = average, lifeSamples = samples, usedFromAt = 0)
        persist()

        }
    }

    /** This address's baseline speed, 0 when it was never measured. */
    fun baseKbpsOf(profile: Profile, ip: String): Long = entryOf(profile, ip)?.baseKbps ?: 0L

    /** This address's baseline latency, 0 when it was never measured. */
    fun baseLatencyOf(profile: Profile, ip: String): Long = entryOf(profile, ip)?.baseLatencyMs ?: 0L

    /** When the tunnel started using this address, 0 when it does not use it. */
    fun usedFrom(profile: Profile, ip: String): Long = entryOf(profile, ip)?.usedFromAt ?: 0L

    /** Average life of this address before it degraded, 0 when unknown. */
    fun lifeOf(profile: Profile, ip: String): Long = entryOf(profile, ip)?.lifeMs ?: 0L

    /** How many lives were seen, so one bad evening does not set the rule. */
    fun lifeSamplesOf(profile: Profile, ip: String): Int = entryOf(profile, ip)?.lifeSamples ?: 0

    /** Saves the speed measured through the live tunnel, without touching counters. */
    fun markSpeed(profile: Profile, ip: String, kbps: Long) {
        synchronized(lock) {
        if (kbps <= 0 || ip.isEmpty()) return
        val index = entries.indexOfFirst { it.ip == ip && it.port == profile.port && it.transport == profile.transport }
        if (index < 0) return
        entries[index] = entries[index].copy(liveKbps = kbps)
        persist()

        }
    }

    /** Fastest live-tunnel reading of [profile], not counting [except]. */
    fun bestLiveKbps(profile: Profile, except: String = ""): Long = synchronized(lock) {
        entries
            .filter {
                it.ip != except && it.liveKbps > 0 &&
                    (it.profileId == profile.id || (it.port == profile.port && it.transport == profile.transport))
            }
            .maxOfOrNull { it.liveKbps } ?: 0L
    }

    /** Fastest measured address of [profile], not counting [except]. */
    fun bestSpeedKbps(profile: Profile, except: String = ""): Long = synchronized(lock) {
        entries
            .filter {
                it.ip != except && it.speedKbps > 0 &&
                    (it.profileId == profile.id || (it.port == profile.port && it.transport == profile.transport))
            }
            .maxOfOrNull { it.speedKbps } ?: 0L
    }

    /** Puts a proven address into a short rest without counting a full failure. */
    fun rest(entry: PoolEntry, reason: String) {
        synchronized(lock) {
        val index = entries.indexOfFirst { it.key == entry.key }
        if (index < 0) return
        val now = System.currentTimeMillis()
        entries[index] = entries[index].copy(
            cooldownUntil = now + SHORT_REST_MS,
            lastFailAt = now,
            lastError = reason.take(300),
        )
        persist()

        }
    }

    /** Brings a resting address back into the rotation by hand. */
    fun release(entry: PoolEntry) {
        synchronized(lock) {
        val index = entries.indexOfFirst { it.key == entry.key }
        if (index < 0) return
        entries[index] = entries[index].copy(cooldownUntil = 0, consecutiveFailures = 0, banned = false)
        persist()

        }
    }

    /** Excludes an address until the owner lifts it. */
    fun toggleBan(entry: PoolEntry) {
        synchronized(lock) {
        val index = entries.indexOfFirst { it.key == entry.key }
        if (index < 0) return
        entries[index] = entries[index].copy(banned = !entries[index].banned, cooldownUntil = 0)
        persist()

        }
    }

    fun forget(entry: PoolEntry) {
        synchronized(lock) {
        entries.removeAll { it.key == entry.key }
        persist()

        }
    }

    /** The pool row of a bare address, or null when the pool does not hold it. */
    fun entryForIp(ip: String): PoolEntry? = synchronized(lock) { entries.firstOrNull { it.ip == ip } }

    fun isSubnetLiked(subnet: String): Boolean = synchronized(lock) { subnet in likedSubnets }

    /** The addresses marked ♥ in the active pool. */
    fun likedEntries(): List<PoolEntry> = synchronized(lock) { entries.filter { it.liked } }

    /** Puts a ♥ on a whole /24 or takes it off, by the block number. */
    fun setSubnetLike(subnet: String, liked: Boolean) {
        synchronized(lock) {
        if (liked) {
            if (subnet !in likedSubnets) likedSubnets += subnet
        } else {
            likedSubnets.remove(subnet)
        }
        likedSubnets.sort()
        persist()

        }
    }

    /** Marks one address as good or drops the mark: a liked address leads the rotation. */
    fun toggleLike(entry: PoolEntry) {
        synchronized(lock) {
        val index = entries.indexOfFirst { it.key == entry.key }
        if (index < 0) return
        entries[index] = entries[index].copy(liked = !entries[index].liked)
        persist()

        }
    }

    /** Marks the whole /24 as good: its addresses lead the rotation, now and later. */
    fun toggleSubnetLike(entry: PoolEntry) {
        synchronized(lock) {
        val subnet = entry.subnet
        setSubnetLike(subnet, subnet !in likedSubnets)

        }
    }

    /**
     * Drops every address of this /24 and keeps the block out of later scans.
     * An address that tests well but does not carry traffic is no use, and its
     * neighbours usually behave the same way, so the whole block goes.
     */
    fun removeSubnet(entry: PoolEntry) {
        synchronized(lock) {
        val subnet = entry.subnet
        entries.removeAll { it.subnet == subnet }
        likedSubnets.remove(subnet)
        if (subnet !in bannedSubnets) bannedSubnets += subnet
        bannedSubnets.sort()
        persist()

        }
    }

    /** Lets a removed /24 come back into scans and the pool. */
    fun restoreSubnet(subnet: String) {
        synchronized(lock) {
        bannedSubnets.remove(subnet)
        persist()

        }
    }

    /**
     * Rotation order: fastest first, then the better score, then the quicker one.
     * Speed leads because a fast address that passes the strict check gives a
     * better tunnel; a flaky one drops out of the list by itself once it fails.
     */
    fun active(now: Long = System.currentTimeMillis()): List<PoolEntry> = synchronized(lock) {
        ranked(entries.filter { !it.isCooling(now) })
    }

    /** Addresses that passed the full stability run. */
    fun verified(now: Long = System.currentTimeMillis()): List<PoolEntry> = synchronized(lock) {
        ranked(entries.filter { it.stable && !it.isCooling(now) })
    }

    /**
     * The addresses the tunnel works with: the verified list once the pool has
     * one, otherwise the old active list. A fresh scan after a stability run
     * therefore waits in the pool until the owner checks it again.
     */
    fun working(now: Long = System.currentTimeMillis()): List<PoolEntry> = synchronized(lock) {
        if (entries.any { it.stable }) verified(now) else active(now)
    }

    private fun ranked(list: List<PoolEntry>): List<PoolEntry> =
        list.sortedWith(
            // A liked address, or one of a liked /24, goes first: the owner
            // knows it carries traffic, so it wins over a faster unknown one.
            compareByDescending<PoolEntry> { it.liked || it.subnet in likedSubnets }
                .thenByDescending { it.stable }
                .thenByDescending { it.speedRank }
                .thenByDescending { it.score }
                .thenBy { it.latencyMs },
        )

    fun resting(now: Long = System.currentTimeMillis()): List<PoolEntry> = synchronized(lock) {
        entries.filter { it.isCooling(now) }.sortedBy { if (it.banned) Long.MAX_VALUE else it.cooldownUntil }
    }

    /**
     * Addresses the tunnel used lately, most recent last. It lives in memory on
     * purpose: after a restart the saved address is already skipped by the
     * switch, and the history starts clean.
     */
    private val recentKeys = ArrayDeque<String>()

    /** True when the tunnel used this address recently and should not go back yet. */
    fun isRecent(key: String): Boolean = synchronized(recentKeys) { key in recentKeys }

    /** Marks an address as just taken by the tunnel. */
    fun noteRotation(key: String) {
        if (key.isEmpty()) return
        synchronized(recentKeys) {
            recentKeys.remove(key)
            recentKeys.addLast(key)
            while (recentKeys.size > RECENT_LIMIT) recentKeys.removeFirst()
        }
    }

    /**
     * Candidates for the next switch: the same order as [active], but the
     * addresses used lately go to the back. With two fast addresses the old
     * order went A, B, A, B; this one walks through the whole pool first, so a
     * press on «Сменить IP» really gives a new address.
     */
    fun rotationOrder(now: Long = System.currentTimeMillis()): List<PoolEntry> {
        synchronized(lock) {
        val list = working(now)
        if (list.size <= 1) return list
        val used = synchronized(recentKeys) { recentKeys.toList() }
        if (used.isEmpty()) return list
        return list.filter { it.key !in used } +
            list.filter { it.key in used }.sortedBy { used.indexOf(it.key) }

        }
    }

    /**
     * Same preference as [rotationOrder], but dealt over /24 blocks: the best
     * address of every block comes first, then the second of every block, and
     * so on. A switch therefore walks through the subnets the pool knows
     * instead of staying inside the fastest one.
     */
    fun subnetOrder(now: Long = System.currentTimeMillis()): List<PoolEntry> {
        synchronized(lock) {
        val ordered = rotationOrder(now)
        if (ordered.size <= 1) return ordered
        val blocks = LinkedHashMap<String, MutableList<PoolEntry>>()
        for (entry in ordered) {
            blocks.getOrPut(entry.subnet) { ArrayList() }.add(entry)
        }
        val rows = blocks.values.maxOfOrNull { it.size } ?: 0
        val out = ArrayList<PoolEntry>(ordered.size)
        for (row in 0 until rows) {
            for (list in blocks.values) if (row < list.size) out += list[row]
        }
        return out

        }
    }

    // ---------------------------------------------------------------- storage

    fun persist() {
        synchronized(lock) {
        contents[activePoolId] = entries.toList()
        likedByPool[activePoolId] = likedSubnets.toList()
        bannedByPool[activePoolId] = bannedSubnets.toList()
        val root = JSONObject().apply {
            put("active", activePoolId)
            put(
                "pools",
                JSONArray().apply {
                    pools.forEach { info ->
                        put(
                            JSONObject().apply {
                                put("id", info.id)
                                put("name", info.name)
                                put("network", info.network)
                                put(
                                    "entries",
                                    JSONArray().apply {
                                        contents[info.id].orEmpty().forEach { put(it.toJson()) }
                                    },
                                )
                                put("liked", JSONArray(likedByPool[info.id].orEmpty()))
                                put("banned", JSONArray(bannedByPool[info.id].orEmpty()))
                            },
                        )
                    }
                },
            )
        }
        runCatching { store.put(KEY_POOLS, root.toString()) }
        revision++

        }
    }

    private fun restore() {
        synchronized(lock) {
        val restored = runCatching { store.get(KEY_POOLS)?.let(::readV2) }.getOrNull()
        if (restored != null && pools.isNotEmpty()) {
            val wanted = store.get(KEY_ACTIVE).orEmpty()
            val id = pools.firstOrNull { it.id == wanted }?.id ?: pools.first().id
            activePoolId = id
            entries.clear()
            contents[id]?.let { entries.addAll(it) }
            likedSubnets.clear()
            likedByPool[id]?.let { likedSubnets.addAll(it) }
            bannedSubnets.clear()
            bannedByPool[id]?.let { bannedSubnets.addAll(it) }
            return
        }
        // One-time move from the single-pool format.
        val legacy = runCatching { store.get(KEY_LEGACY)?.let(::readLegacy) }.getOrNull().orEmpty()
        val id = "pool-main"
        pools += PoolInfo(id, "Основной")
        contents[id] = legacy
        activePoolId = id
        entries.clear()
        entries.addAll(legacy)

        }
    }

    private fun readV2(text: String): Unit {
        val root = JSONObject(text)
        val array = root.optJSONArray("pools") ?: return
        for (index in 0 until array.length()) {
            val item = array.optJSONObject(index) ?: continue
            val id = item.optString("id").ifEmpty { "pool-$index" }
            val name = item.optString("name").ifEmpty { "Пул ${index + 1}" }
            val network = item.optString("network").ifEmpty { PoolNetwork.fromName(name) }
            pools += PoolInfo(id, name, network)
            contents[id] = readEntries(item.optJSONArray("entries"))
            likedByPool[id] = readStrings(item.optJSONArray("liked"))
            bannedByPool[id] = readStrings(item.optJSONArray("banned"))
        }
    }

    private fun readLegacy(text: String): List<PoolEntry> =
        readEntries(runCatching { JSONArray(text) }.getOrNull())

    private fun readStrings(array: JSONArray?): List<String> {
        if (array == null) return emptyList()
        val list = ArrayList<String>(array.length())
        for (index in 0 until array.length()) {
            val value = array.optString(index)
            if (value.isNotEmpty()) list += value
        }
        return list
    }

    private fun readEntries(array: JSONArray?): List<PoolEntry> {
        if (array == null) return emptyList()
        val list = ArrayList<PoolEntry>(array.length())
        for (index in 0 until array.length()) {
            val entry = runCatching { PoolEntry.fromJson(array.getJSONObject(index)) }.getOrNull()
            if (entry != null && entry.ip.isNotEmpty()) list += entry
        }
        return list
    }

    /** Keeps a pool bounded: worst-scoring, longest-resting rows go first. */
    private fun trim() {
        synchronized(lock) {
        if (entries.size <= MAX_ENTRIES) return
        val now = System.currentTimeMillis()
        val keep = entries.sortedWith(
            compareByDescending<PoolEntry> { it.stable }
                .thenByDescending { !it.isCooling(now) }
                .thenByDescending { it.score }
                .thenBy { it.latencyMs },
        ).take(MAX_ENTRIES)
        val keys = keep.map { it.key }.toSet()
        entries.removeAll { it.key !in keys }

        }
    }

    companion object {
        private const val KEY_POOLS = "address_pools_v2"
        private const val KEY_ACTIVE = "address_pool_active"
        private const val KEY_LEGACY = "address_pool"
        private const val MAX_ENTRIES = 400
        private const val SHORT_REST_MS = 10 * 60_000L

        /** Misses in a row that a stable address may have before the mark drops. */
        private const val STABLE_MISS_LIMIT = 3

        /** Watch rest after a long run of misses: half an hour, then an hour. */
        private const val WATCH_REST_MS = 30 * 60_000L
        private const val WATCH_REST_LONG_MS = 60 * 60_000L

        /** How many addresses the switch keeps away from, newest last. */
        private const val RECENT_LIMIT = 6

        /** Resting grows with the failure streak: 15 min, 1 h, 6 h, then a day. */
        fun backoffMs(streak: Int): Long = when {
            streak <= 1 -> 15 * 60_000L
            streak == 2 -> 60 * 60_000L
            streak == 3 -> 6 * 60 * 60_000L
            else -> 24 * 60 * 60_000L
        }

        fun remainingMs(entry: PoolEntry, now: Long = System.currentTimeMillis()): Long =
            max(0L, entry.cooldownUntil - now)

        /**
         * One pool for the whole process: the VPN service and the screens must see
         * the same rows, otherwise an address added by a background refill would
         * not show up until the app restarts.
         */
        private var sharedInstance: AddressPool? = null

        fun shared(context: Context): AddressPool =
            sharedInstance ?: AddressPool(context.applicationContext).also { sharedInstance = it }
    }
}
