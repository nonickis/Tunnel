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
    val addedAt: Long = 0,
) {
    val key: String get() = "$ip|$transport|$port"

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
        put("addedAt", addedAt)
    }

    companion object {
        /** Speed of an address that was never measured, in kbit/s. */
        const val UNKNOWN_SPEED_KBPS = 3_000L

        fun fromJson(json: JSONObject): PoolEntry = PoolEntry(
            ip = json.optString("ip"),
            transport = json.optString("transport"),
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
            addedAt = json.optLong("addedAt"),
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

    val pools = mutableStateListOf<PoolInfo>()

    var activePoolId by mutableStateOf("")
        private set

    /** Entries of the active pool. Swapped in place when the tab changes. */
    val entries = mutableStateListOf<PoolEntry>()

    /** Bumped on every change, so tabs of other pools re-read their counters. */
    var revision by mutableIntStateOf(0)
        private set

    private val contents = HashMap<String, List<PoolEntry>>()

    init {
        restore()
    }

    val activePool: PoolInfo?
        get() = pools.firstOrNull { it.id == activePoolId } ?: pools.firstOrNull()

    val activeName: String get() = activePool?.name.orEmpty()

    fun countIn(id: String): Int {
        revision // Compose reads the counter to subscribe to changes.
        return if (id == activePoolId) entries.size else contents[id]?.size ?: 0
    }

    fun workingIn(id: String, now: Long = System.currentTimeMillis()): Int {
        revision
        val list = if (id == activePoolId) entries.toList() else contents[id].orEmpty()
        return list.count { !it.isCooling(now) }
    }

    /** True while the address is resting on this port. */
    fun cooling(ip: String, port: Int, now: Long = System.currentTimeMillis()): Boolean =
        entries.any { it.ip == ip && it.port == port && it.isCooling(now) }

    /** True when every port this scan would use is resting, so the address is skipped. */
    fun coolingAll(ip: String, ports: Collection<Int>, now: Long = System.currentTimeMillis()): Boolean =
        ports.isNotEmpty() && ports.all { cooling(ip, it, now) }

    fun known(ip: String, port: Int): PoolEntry? =
        entries.firstOrNull { it.ip == ip && it.port == port }

    // ------------------------------------------------------------ named pools

    /** Adds an empty pool, makes it active and returns its name. */
    fun addPool(name: String): String {
        val clean = name.trim().ifEmpty { "Пул ${pools.size + 1}" }.take(40)
        val id = "pool-${System.currentTimeMillis()}-${pools.size}"
        pools += PoolInfo(id, clean)
        contents[id] = emptyList()
        selectPool(id)
        // selectPool only stores the active id; the new pool needs its own write.
        persist()
        return clean
    }

    /**
     * Id of the pool with this name, created empty when it does not exist yet.
     * The scheduled run names its pools after the network it scanned, and such a
     * pool binds to that network, so the app follows Wi-Fi and LTE by itself.
     */
    fun ensurePool(name: String): String {
        val clean = name.trim().ifEmpty { "Пул" }.take(40)
        pools.firstOrNull { it.name == clean }?.let { return it.id }
        val id = "pool-${System.currentTimeMillis()}-${pools.size}"
        pools += PoolInfo(id, clean, PoolNetwork.fromName(clean))
        contents[id] = emptyList()
        revision++
        persist()
        return id
    }

    /**
     * Binds a pool to one network. A network has at most one pool: binding a
     * second one unbinds the first, so the switch is always unambiguous.
     */
    fun setPoolNetwork(id: String, key: String) {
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
    fun followNetwork(key: String): String? {
        if (key.isEmpty()) return null
        val bound = pools.firstOrNull { it.network == key } ?: return null
        if (bound.id == activePoolId) return null
        selectPool(bound.id)
        return bound.name
    }

    fun selectPool(id: String) {
        revision
        if (id == activePoolId) return
        if (pools.none { it.id == id }) return
        contents[activePoolId] = entries.toList()
        activePoolId = id
        entries.clear()
        contents[id]?.let { entries.addAll(it) }
        store.put(KEY_ACTIVE, id)
        revision++
    }

    fun renamePool(id: String, name: String) {
        val clean = name.trim().take(40)
        if (clean.isEmpty()) return
        val index = pools.indexOfFirst { it.id == id }
        if (index < 0) return
        pools[index] = pools[index].copy(name = clean)
        persist()
    }

    fun removePool(id: String) {
        if (pools.size <= 1) return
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

    /** Drops every address of the active pool, resting ones included. */
    fun clearActive() {
        entries.clear()
        persist()
    }

    // ------------------------------------------------------------------ rows

    /** A strict E2E pass: the address is promoted and its cooldown is dropped. */
    fun markSuccess(
        profile: Profile,
        ip: String,
        latencyMs: Long,
        exitIp: String?,
        speedKbps: Long = 0,
    ) {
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
            )
        }
        if (index >= 0) entries[index] = updated else entries += updated
        trim()
        persist()
    }

    /**
     * A failure on an address the pool already knows: increment the streak and rest
     * the address for 15 min, then 1 h, 6 h and a day. Unknown addresses are ignored
     * on purpose — a scan across thousands of random IPs would otherwise grow the
     * pool with junk that was never proven.
     */
    fun markFailure(profile: Profile, ip: String, reason: String) {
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

    /** Saves the speed measured through the live tunnel, without touching counters. */
    fun markSpeed(profile: Profile, ip: String, kbps: Long) {
        if (kbps <= 0 || ip.isEmpty()) return
        val index = entries.indexOfFirst { it.ip == ip && it.port == profile.port && it.transport == profile.transport }
        if (index < 0) return
        entries[index] = entries[index].copy(liveKbps = kbps)
        persist()
    }

    /** Fastest live-tunnel reading of [profile], not counting [except]. */
    fun bestLiveKbps(profile: Profile, except: String = ""): Long =
        entries
            .filter {
                it.ip != except && it.liveKbps > 0 &&
                    (it.profileId == profile.id || (it.port == profile.port && it.transport == profile.transport))
            }
            .maxOfOrNull { it.liveKbps } ?: 0L

    /** Fastest measured address of [profile], not counting [except]. */
    fun bestSpeedKbps(profile: Profile, except: String = ""): Long =
        entries
            .filter {
                it.ip != except && it.speedKbps > 0 &&
                    (it.profileId == profile.id || (it.port == profile.port && it.transport == profile.transport))
            }
            .maxOfOrNull { it.speedKbps } ?: 0L

    /** Puts a proven address into a short rest without counting a full failure. */
    fun rest(entry: PoolEntry, reason: String) {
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

    /** Brings a resting address back into the rotation by hand. */
    fun release(entry: PoolEntry) {
        val index = entries.indexOfFirst { it.key == entry.key }
        if (index < 0) return
        entries[index] = entries[index].copy(cooldownUntil = 0, consecutiveFailures = 0, banned = false)
        persist()
    }

    /** Excludes an address until the owner lifts it. */
    fun toggleBan(entry: PoolEntry) {
        val index = entries.indexOfFirst { it.key == entry.key }
        if (index < 0) return
        entries[index] = entries[index].copy(banned = !entries[index].banned, cooldownUntil = 0)
        persist()
    }

    fun forget(entry: PoolEntry) {
        entries.removeAll { it.key == entry.key }
        persist()
    }

    /**
     * Rotation order: fastest first, then the better score, then the quicker one.
     * Speed leads because a fast address that passes the strict check gives a
     * better tunnel; a flaky one drops out of the list by itself once it fails.
     */
    fun active(now: Long = System.currentTimeMillis()): List<PoolEntry> =
        entries.filter { !it.isCooling(now) }
            .sortedWith(
                compareByDescending<PoolEntry> { it.speedRank }
                    .thenByDescending { it.score }
                    .thenBy { it.latencyMs },
            )

    fun resting(now: Long = System.currentTimeMillis()): List<PoolEntry> =
        entries.filter { it.isCooling(now) }.sortedBy { if (it.banned) Long.MAX_VALUE else it.cooldownUntil }

    /**
     * Addresses the tunnel used lately, most recent last. It lives in memory on
     * purpose: after a restart the saved address is already skipped by the
     * switch, and the history starts clean.
     */
    private val recentKeys = ArrayDeque<String>()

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
        val list = active(now)
        if (list.size <= 1) return list
        val used = synchronized(recentKeys) { recentKeys.toList() }
        if (used.isEmpty()) return list
        return list.filter { it.key !in used } +
            list.filter { it.key in used }.sortedBy { used.indexOf(it.key) }
    }

    // ---------------------------------------------------------------- storage

    fun persist() {
        contents[activePoolId] = entries.toList()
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
                            },
                        )
                    }
                },
            )
        }
        runCatching { store.put(KEY_POOLS, root.toString()) }
        revision++
    }

    private fun restore() {
        val restored = runCatching { store.get(KEY_POOLS)?.let(::readV2) }.getOrNull()
        if (restored != null && pools.isNotEmpty()) {
            val wanted = store.get(KEY_ACTIVE).orEmpty()
            val id = pools.firstOrNull { it.id == wanted }?.id ?: pools.first().id
            activePoolId = id
            entries.clear()
            contents[id]?.let { entries.addAll(it) }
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
        }
    }

    private fun readLegacy(text: String): List<PoolEntry> =
        readEntries(runCatching { JSONArray(text) }.getOrNull())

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
        if (entries.size <= MAX_ENTRIES) return
        val now = System.currentTimeMillis()
        val keep = entries.sortedWith(
            compareByDescending<PoolEntry> { !it.isCooling(now) }
                .thenByDescending { it.score }
                .thenBy { it.latencyMs },
        ).take(MAX_ENTRIES)
        val keys = keep.map { it.key }.toSet()
        entries.removeAll { it.key !in keys }
    }

    companion object {
        private const val KEY_POOLS = "address_pools_v2"
        private const val KEY_ACTIVE = "address_pool_active"
        private const val KEY_LEGACY = "address_pool"
        private const val MAX_ENTRIES = 400
        private const val SHORT_REST_MS = 10 * 60_000L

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
