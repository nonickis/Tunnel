package com.dontpanicma.cfpicker.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/** One address proven in the background and waiting for its turn to be used. */
data class QueuedAddress(
    val ip: String,
    val transport: String,
    val port: Int,
    val profileId: String,
    val verifiedAt: Long,
) {
    val key: String get() = "$ip|$transport|$port"
}

/**
 * The switch queue: addresses the background watch proved right now, in the
 * order they were checked. A switch takes the head of the queue, so the tunnel
 * moves to an address that answered moments ago instead of walking candidates.
 *
 * Every pool keeps its own queue. An entry older than [TTL_MS] is stale and is
 * dropped: an address that answered five minutes ago says nothing now.
 */
class SwitchQueue private constructor(context: Context) {

    private val store = SecureStore(context)
    private val lock = Any()

    /** pool id → queued addresses, oldest verified first. */
    private val byPool = HashMap<String, MutableList<QueuedAddress>>()

    init {
        restore()
    }

    /** Puts a proven address at the tail; a repeat check moves it to the tail again. */
    fun enqueue(poolId: String, entry: PoolEntry, now: Long = System.currentTimeMillis()) {
        if (poolId.isEmpty() || entry.ip.isEmpty()) return
        synchronized(lock) {
            val list = byPool.getOrPut(poolId) { ArrayList() }
            list.removeAll { it.key == entry.key }
            list += QueuedAddress(
                ip = entry.ip,
                transport = entry.transport,
                port = entry.port,
                profileId = entry.profileId,
                verifiedAt = now,
            )
            while (list.size > MAX_SIZE) list.removeAt(0)
            persist()
        }
    }

    /** Drops an address from the queue, e.g. after it was used or failed. */
    fun remove(poolId: String, key: String) {
        if (poolId.isEmpty() || key.isEmpty()) return
        synchronized(lock) {
            val list = byPool[poolId] ?: return
            if (list.removeAll { it.key == key }) persist()
        }
    }

    /** How many fresh addresses are waiting in this pool's queue. */
    fun size(poolId: String, now: Long = System.currentTimeMillis()): Int =
        synchronized(lock) {
            byPool[poolId].orEmpty().count { now - it.verifiedAt <= TTL_MS }
        }

    /**
     * Fresh queue entries as pool rows, head first. Stale, missing, banned,
     * resting and recently used addresses are left out, so a switch never goes
     * back to an address the tunnel just left.
     */
    fun candidates(
        pool: AddressPool,
        now: Long = System.currentTimeMillis(),
        except: String = "",
    ): List<PoolEntry> {
        val poolId = pool.activePoolId
        if (poolId.isEmpty()) return emptyList()
        val out = ArrayList<PoolEntry>()
        synchronized(lock) {
            val list = byPool[poolId] ?: return emptyList()
            val fresh = ArrayList<QueuedAddress>()
            for (item in list) {
                if (now - item.verifiedAt > TTL_MS) continue
                val entry = pool.entryByKey(item.key) ?: continue
                if (entry.banned) continue
                fresh += item
                if (entry.ip == except) continue
                if (entry.isCooling(now)) continue
                if (pool.isRecent(entry.key)) continue
                out += entry
            }
            if (fresh.size != list.size) {
                byPool[poolId] = fresh
                persist()
            }
        }
        return out
    }

    private fun persist() {
        val root = JSONObject()
        for ((poolId, list) in byPool) {
            root.put(
                poolId,
                JSONArray().apply {
                    list.forEach { item ->
                        put(
                            JSONObject().apply {
                                put("ip", item.ip)
                                put("transport", item.transport)
                                put("port", item.port)
                                put("profileId", item.profileId)
                                put("at", item.verifiedAt)
                            },
                        )
                    }
                },
            )
        }
        runCatching { store.put(KEY, root.toString()) }
    }

    private fun restore() {
        val text = runCatching { store.get(KEY) }.getOrNull() ?: return
        runCatching {
            val root = JSONObject(text)
            for (poolId in root.keys()) {
                val array = root.optJSONArray(poolId) ?: continue
                val list = ArrayList<QueuedAddress>()
                for (index in 0 until array.length()) {
                    val item = array.optJSONObject(index) ?: continue
                    val ip = item.optString("ip")
                    if (ip.isEmpty()) continue
                    list += QueuedAddress(
                        ip = ip,
                        transport = canonicalTransport(item.optString("transport")),
                        port = item.optInt("port"),
                        profileId = item.optString("profileId"),
                        verifiedAt = item.optLong("at"),
                    )
                }
                byPool[poolId] = list
            }
        }
    }

    companion object {
        private const val KEY = "address_switch_queue"
        private const val TTL_MS = 5 * 60_000L
        private const val MAX_SIZE = 12

        private var sharedInstance: SwitchQueue? = null

        fun shared(context: Context): SwitchQueue =
            sharedInstance ?: SwitchQueue(context.applicationContext).also { sharedInstance = it }
    }
}
