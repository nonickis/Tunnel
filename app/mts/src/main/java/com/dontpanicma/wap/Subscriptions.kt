package com.dontpanicma.wap

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.json.JSONArray
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URI
import java.net.URL

/** Outcome of fetching a subscription directly or checking it through the wap proxy. */
data class SubscriptionOutcome(
    val ok: Boolean,
    val httpCode: Int,
    val servers: List<Server>,
    val message: String,
)

/** Fetches a subscription body. Blocking: call from IO. */
object WapSubscriptions {

    /** Checks access through the operator's wap proxy without importing anything. */
    fun check(url: String): SubscriptionOutcome {
        val clean = url.trim()
        if (clean.isEmpty()) return SubscriptionOutcome(false, 0, emptyList(), "вставьте ссылку подписки")
        val response = WapHttp.get(clean)
        if (response.error.isNotEmpty()) {
            return SubscriptionOutcome(
                false,
                response.code,
                emptyList(),
                "нет доступа через wap-шлюз: ${response.error}",
            )
        }
        if (response.code !in 200..299) {
            return SubscriptionOutcome(
                false,
                response.code,
                emptyList(),
                "нет доступа через wap-шлюз: сервер ответил HTTP ${response.code}",
            )
        }
        val servers = Links.parseSubscription(response.body)
        if (servers.isEmpty()) {
            return SubscriptionOutcome(
                true,
                response.code,
                emptyList(),
                "доступна через wap-шлюз (HTTP ${response.code}), но профилей не найдено",
            )
        }
        return SubscriptionOutcome(
            true,
            response.code,
            servers,
            "доступна через wap-шлюз: профилей ${servers.size}",
        )
    }

    /**
     * Fetches a subscription through the operator's wap gateway. On the wap APN
     * this is the only path out when the tunnel is off.
     */
    fun fetchThroughGateway(url: String): SubscriptionOutcome {
        val clean = url.trim()
        if (clean.isEmpty()) return SubscriptionOutcome(false, 0, emptyList(), "вставьте ссылку подписки")
        val response = WapHttp.get(clean)
        if (response.error.isNotEmpty()) {
            return SubscriptionOutcome(false, response.code, emptyList(), "нет доступа через wap-шлюз: ${response.error}")
        }
        if (response.code !in 200..299) {
            return SubscriptionOutcome(false, response.code, emptyList(), "сервер ответил HTTP ${response.code}")
        }
        val servers = Links.parseSubscription(response.body)
        if (servers.isEmpty()) {
            return SubscriptionOutcome(true, response.code, emptyList(), "доступна, но профилей не найдено")
        }
        return SubscriptionOutcome(true, response.code, servers, "доступна: профилей ${servers.size}")
    }

    /**
     * Imports a subscription: through the running WAP tunnel when it is up (the
     * app itself is kept out of the TUN), otherwise over the normal network.
     */
    fun fetch(url: String): SubscriptionOutcome {
        val clean = url.trim()
        if (clean.isEmpty()) return SubscriptionOutcome(false, 0, emptyList(), "вставьте ссылку подписки")
        val proxy = if (Tunnel.running) {
            Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", Wap.SOCKS_PORT))
        } else {
            null
        }
        val connection = runCatching {
            val opened = if (proxy != null) URL(clean).openConnection(proxy) else URL(clean).openConnection()
            (opened as HttpURLConnection).apply {
                connectTimeout = 15_000
                readTimeout = 20_000
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "CFPicker/0.2")
            }
        }.getOrNull() ?: return SubscriptionOutcome(false, 0, emptyList(), "неверная ссылка")
        return try {
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val body = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            if (code !in 200..299) {
                return SubscriptionOutcome(
                    false,
                    code,
                    emptyList(),
                    "сервер ответил HTTP $code",
                )
            }
            val servers = Links.parseSubscription(body)
            if (servers.isEmpty()) {
                return SubscriptionOutcome(
                    true,
                    code,
                    emptyList(),
                    "доступна (HTTP $code), но профилей не найдено",
                )
            }
            SubscriptionOutcome(true, code, servers, "доступна: профилей ${servers.size}")
        } catch (error: Throwable) {
            SubscriptionOutcome(
                false,
                0,
                emptyList(),
                "${error.javaClass.simpleName} ${error.message.orEmpty()}".trim(),
            )
        } finally {
            connection.disconnect()
        }
    }
}

/** Subscription links kept on the device, so the owner can check and refresh them later. */
class SubscriptionStore(context: Context) {

    private val prefs = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)

    var items by mutableStateOf(load())
        private set

    fun add(url: String) {
        val clean = url.trim()
        if (clean.isEmpty() || items.contains(clean)) return
        items = items + clean
        persist()
    }

    fun remove(url: String) {
        items = items.filterNot { it == url }
        persist()
    }

    fun name(url: String): String =
        runCatching { URI(url).host }.getOrNull()?.removePrefix("www.").orEmpty()
            .ifEmpty { url.take(32) }

    private fun load(): List<String> {
        val stored = prefs.getString(KEY_ITEMS, null) ?: return emptyList()
        return runCatching {
            val array = JSONArray(stored)
            (0 until array.length()).mapNotNull { index ->
                array.optString(index).takeIf { it.isNotBlank() }
            }
        }.getOrDefault(emptyList())
    }

    private fun persist() {
        prefs.edit().putString(KEY_ITEMS, JSONArray(items).toString()).apply()
    }

    private companion object {
        const val NAME = "wap_subscriptions"
        const val KEY_ITEMS = "items"
    }
}
