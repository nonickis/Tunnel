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
 * The server list: the two built-in servers plus anything imported from a link.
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

    fun update(server: Server) {
        items = items.map { if (it.id == server.id) server else it }
        persist()
    }

    fun remove(id: String) {
        items = items.filterNot { it.id == id }
        persist()
    }

    /** Server by id, or the default of that role when the id is gone. */
    fun resolve(id: String?, role: Server): Server =
        items.firstOrNull { it.id == id } ?: items.firstOrNull { it.id == role.id } ?: items.firstOrNull() ?: role

    private fun load(): List<Server> {
        val stored = prefs.getString(KEY_SERVERS, null) ?: return defaults()
        val list = runCatching {
            val array = JSONArray(stored)
            (0 until array.length()).mapNotNull { index ->
                val obj = array.optJSONObject(index) ?: return@mapNotNull null
                fromJson(obj)
            }
        }.getOrDefault(emptyList())
        return if (list.isEmpty()) defaults() else list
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
        // An old record with no key cannot work; a built-in role falls back to its default.
        val builtIn = when (id) {
            RU.id -> RU
            ABROAD.id -> ABROAD
            else -> null
        }
        return if (builtIn != null && stored.publicKey.isBlank()) {
            builtIn.copy(label = stored.label.ifBlank { builtIn.label })
        } else {
            stored
        }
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

        private const val RU_LINK =
            "vless://11111111-1111-4111-8111-111111111111@203.0.113.18:443" +
                "?encryption=none&security=reality&sni=memescollection.com&fp=chrome" +
                "&pbk=HqgLp0aYVGYPIzu0skGNva8BMhQ9CMKSjRq77VVWHQ0&flow=xtls-rprx-vision&type=tcp#Россия"

        private const val ABROAD_LINK =
            "vless://11111111-1111-4111-8111-111111111111@203.0.113.19:443" +
                "?encryption=none&security=reality&sni=memescollection.com&fp=chrome" +
                "&pbk=jE11W4uKY2ehRFcGtj-dj9ivonit71A9_2agJzp_SnI&sid=67a8a821061d5938" +
                "&flow=xtls-rprx-vision&type=tcp#Швеция"

        val RU: Server = (Links.parse(RU_LINK) ?: error("bad built-in link")).copy(id = "ru", label = "Россия")

        val ABROAD: Server =
            (Links.parse(ABROAD_LINK) ?: error("bad built-in link")).copy(id = "abroad", label = "Швеция")

        fun defaults(): List<Server> = listOf(RU, ABROAD)
    }
}
