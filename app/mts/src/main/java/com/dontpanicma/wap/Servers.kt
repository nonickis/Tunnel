package com.dontpanicma.wap

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.json.JSONArray
import org.json.JSONObject

/** Last probe result of one server, kept so the picker list shows it after a restart. */
data class ServerCheck(val ok: Boolean, val text: String, val at: Long)

/** Probe results by server id. */
class ServerCheckStore(context: Context) {

    private val prefs = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)

    var results by mutableStateOf(load())
        private set

    fun record(outcome: Probe.Outcome) {
        results = results + (outcome.serverId to ServerCheck(outcome.ok, outcome.text, System.currentTimeMillis()))
        persist()
    }

    private fun load(): Map<String, ServerCheck> {
        val stored = prefs.getString(KEY_CHECKS, null) ?: return emptyMap()
        return runCatching {
            val obj = JSONObject(stored)
            obj.keys().asSequence().mapNotNull { id ->
                val item = obj.optJSONObject(id) ?: return@mapNotNull null
                id to ServerCheck(
                    ok = item.optBoolean("ok"),
                    text = item.optString("text"),
                    at = item.optLong("at"),
                )
            }.toMap()
        }.getOrDefault(emptyMap())
    }

    private fun persist() {
        val obj = JSONObject()
        results.forEach { (id, check) ->
            obj.put(
                id,
                JSONObject()
                    .put("ok", check.ok)
                    .put("text", check.text)
                    .put("at", check.at),
            )
        }
        prefs.edit().putString(KEY_CHECKS, obj.toString()).apply()
    }

    private companion object {
        const val NAME = "wap_checks"
        const val KEY_CHECKS = "checks"
    }
}

/**
 * The server list: only what the user imported from a link or a subscription.
 *
 * A server is stored as its link, so the same text can be shown and edited
 * again. The list lives on the device and the core reads it on the next
 * connect, so a change never touches a running tunnel.
 */
class ServerStore(context: Context) {

    private val prefs = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)

    var items by mutableStateOf(load())
        private set

    /** Adds a server unless the very same server is already there. */
    fun add(server: Server) {
        // Two configs may share an address and differ in transport, so the whole
        // record is compared, not just the endpoint. Id and group are left out:
        // the same link imported twice must not double.
        val key = server.copy(id = "", group = "")
        val existing = items.firstOrNull { it.copy(id = "", group = "") == key }
        if (existing != null) {
            // A hand-added link joins the subscription it was later found in.
            if (existing.group.isEmpty() && server.group.isNotEmpty()) {
                update(existing.copy(group = server.group))
            }
            return
        }
        items = items + server
        persist()
    }

    /**
     * Replaces all servers of [group] with the fresh subscription list.
     * Old links that are no longer in the subscription disappear; links that are
     * still there keep their id and check results. An empty answer changes nothing.
     */
    fun replaceGroup(group: String, incoming: List<Server>): Int {
        val cleanGroup = group.trim()
        if (cleanGroup.isEmpty() || incoming.isEmpty()) return 0
        val existing = items.filter { it.group == cleanGroup }
            .associateBy { it.copy(id = "", group = "") }
        val kept = items.filter { it.group != cleanGroup }
        val keptKeys = kept.map { it.copy(id = "", group = "") }.toSet()
        val seen = mutableSetOf<Server>()
        var added = 0
        val fresh = incoming.mapNotNull { server ->
            val raw = server.copy(id = "", group = "")
            if (raw in keptKeys || !seen.add(raw)) return@mapNotNull null
            val old = existing[raw]
            if (old != null) {
                old.copy(group = cleanGroup)
            } else {
                added++
                server.copy(group = cleanGroup)
            }
        }
        items = kept + fresh
        persist()
        return added
    }

    fun update(server: Server) {
        items = items.map { if (it.id == server.id) server else it }
        persist()
    }

    fun remove(id: String) {
        items = items.filterNot { it.id == id }
        persist()
    }

    private fun load(): List<Server> {
        val stored = prefs.getString(KEY_SERVERS, null) ?: return emptyList()
        return runCatching {
            val array = JSONArray(stored)
            (0 until array.length()).mapNotNull { index ->
                val obj = array.optJSONObject(index) ?: return@mapNotNull null
                fromJson(obj)
            }
            // The old builds had two built-in servers with these ids.
            // They are dropped on upgrade: the list holds only user servers.
            .filterNot { it.id == LEGACY_RU_ID || it.id == LEGACY_ABROAD_ID }
        }.getOrDefault(emptyList())
    }

    /** A stored server is read back from its link; old records are read field by field. */
    private fun fromJson(obj: JSONObject): Server? {
        val id = obj.optString("id").ifEmpty { java.util.UUID.randomUUID().toString() }
        val link = obj.optString("link")
        if (link.isNotBlank()) {
            return runCatching { Links.parse(link) }.getOrNull()?.copy(id = id)
        }
        val address = obj.optString("address")
        if (address.isBlank()) return null
        val stored = Server(
            id = id,
            label = obj.optString("label").ifEmpty { address },
            group = obj.optString("group"),
            address = address,
            port = obj.optInt("port", 443),
            protocol = obj.optString("protocol").ifEmpty { "vless" },
            uuid = obj.optString("uuid"),
            encryption = obj.optString("encryption"),
            flow = obj.optString("flow"),
            security = obj.optString("security").ifEmpty { "reality" },
            sni = obj.optString("sni"),
            publicKey = obj.optString("publicKey"),
            shortId = obj.optString("shortId"),
            fingerprint = obj.optString("fingerprint").ifEmpty { "chrome" },
            network = obj.optString("network").ifEmpty { "tcp" },
            path = obj.optString("path"),
            host = obj.optString("host"),
            serviceName = obj.optString("serviceName"),
            headerType = obj.optString("headerType"),
            mode = obj.optString("mode"),
            link = "",
        )
        return stored
    }

    /** Fields are kept next to the link, so a record stays readable if the link is empty. */
    private fun persist() {
        val array = JSONArray()
        items.forEach { server ->
            array.put(
                JSONObject()
                    .put("id", server.id)
                    .put("label", server.label)
                    .put("group", server.group)
                    .put("address", server.address)
                    .put("port", server.port)
                    .put("protocol", server.protocol)
                    .put("uuid", server.uuid)
                    .put("encryption", server.encryption)
                    .put("flow", server.flow)
                    .put("security", server.security)
                    .put("sni", server.sni)
                    .put("alpn", server.alpn)
                    .put("fingerprint", server.fingerprint)
                    .put("publicKey", server.publicKey)
                    .put("shortId", server.shortId)
                    .put("spiderX", server.spiderX)
                    .put("network", server.network)
                    .put("path", server.path)
                    .put("host", server.host)
                    .put("serviceName", server.serviceName)
                    .put("headerType", server.headerType)
                    .put("mode", server.mode)
                    .put("link", server.link),
            )
        }
        prefs.edit().putString(KEY_SERVERS, array.toString()).apply()
    }

    companion object {
        private const val NAME = "wap_servers"
        private const val KEY_SERVERS = "servers"
        private const val LEGACY_RU_ID = "ru"
        private const val LEGACY_ABROAD_ID = "abroad"
    }
}
