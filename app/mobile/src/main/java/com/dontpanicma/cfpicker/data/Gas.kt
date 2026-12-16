package com.dontpanicma.cfpicker.data

import android.content.Context
import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID

/** Outcome of one relay call, ready to show in the UI. */
data class GasResult(val ok: Boolean, val message: String)

/**
 * Per-device subscription served by the user's own GAS web app.
 *
 * The app has no built-in relay address: the user deploys `gas/Code.gs` in
 * their own Google Apps Script and enters the web app URL in the app. The
 * relay keeps each device's pool itself: registering returns this device's own
 * API key and a private subscription URL, publishing replaces only this
 * device's links, and the URL serves them as base64 for any client. Keys live
 * in [SecureStore] and are never written to logs.
 */
class GasClient(context: Context) {

    private val store = SecureStore(context)
    private val deviceId: String
        get() {
            val stored = store.get(KEY_DEVICE).orEmpty()
            if (stored.isNotEmpty()) return stored
            return newId().also { store.put(KEY_DEVICE, it) }
        }
    private var apiToken: String = store.get(KEY_API).orEmpty()

    /** Web app URL the user deployed (ends with `/exec`); empty until set. */
    var baseUrl by mutableStateOf(store.get(KEY_BASE).orEmpty())
        private set

    /** This device's subscription URL, empty until [pair] succeeds. */
    var subscriptionUrl by mutableStateOf(store.get(KEY_SUB).orEmpty())
        private set

    var publishedLinks by mutableIntStateOf(store.get(KEY_COUNT)?.toIntOrNull() ?: 0)
        private set

    var updatedAt by mutableLongStateOf(store.get(KEY_UPDATED)?.toLongOrNull() ?: 0L)
        private set

    val paired: Boolean get() = subscriptionUrl.isNotEmpty()

    /**
     * Saves the user's GAS URL. A different URL drops the old binding, so the
     * device registers in that script on the next [pair].
     */
    fun setBase(url: String): GasResult {
        val clean = normalizeBase(url) ?: return GasResult(
            false,
            "Нужна ссылка вида https://script.google.com/macros/s/…/exec",
        )
        if (clean == baseUrl) return GasResult(true, "Адрес GAS уже сохранён")
        store.put(KEY_BASE, clean)
        baseUrl = clean
        reset()
        return GasResult(true, "Адрес GAS сохранён")
    }

    /** Registers the device once; later calls return the same keys from GAS. */
    suspend fun pair(): GasResult = withContext(Dispatchers.IO) {
        if (baseUrl.isEmpty()) return@withContext GasResult(false, "Сначала укажите адрес своего GAS")
        val response = post(
            route = "register",
            payload = JSONObject().apply {
                put("device_id", deviceId)
                put("label", Build.MODEL.orEmpty().take(64))
            },
            token = null,
        )
        val body = response.body ?: return@withContext response.failure()
        if (body.optString("status") != "ok") {
            return@withContext GasResult(false, body.optString("message").ifEmpty { "GAS отклонил регистрацию" })
        }
        val token = body.optString("api_token")
        val url = body.optString("subscription_url")
        if (token.isEmpty() || url.isEmpty()) {
            return@withContext GasResult(false, "GAS вернул неполный ответ")
        }
        apiToken = token
        subscriptionUrl = url
        store.put(KEY_API, token)
        store.put(KEY_SUB, url)
        adopt(body)
        GasResult(true, "Устройство подключено к GAS")
    }

    /** Replaces this device's pool on the relay with [links]. */
    suspend fun publish(links: List<String>): GasResult = withContext(Dispatchers.IO) {
        if (apiToken.isEmpty()) return@withContext GasResult(false, "Сначала получите подписку")
        if (links.isEmpty()) return@withContext GasResult(false, "В пуле нет рабочих адресов")
        val response = post(
            route = "publish",
            // The token travels in the body too: Apps Script drops Authorization
            // when it redirects the POST to script.googleusercontent.com.
            payload = JSONObject().apply {
                put("api_token", apiToken)
                put("links", JSONArray(links))
            },
            token = apiToken,
        )
        val body = response.body ?: return@withContext response.failure()
        if (body.optString("status") != "ok") {
            val message = body.optString("message")
            if (message == "Unauthorized") {
                reset()
                return@withContext GasResult(false, "GAS не принял ключ устройства — подключите заново")
            }
            return@withContext GasResult(false, message.ifEmpty { "GAS отклонил публикацию" })
        }
        adopt(body)
        val count = body.optInt("links", links.size)
        val text = if (body.optBoolean("truncated")) {
            "Опубликовано $count ссылок (остальное не влезло в лимит GAS)"
        } else {
            "Опубликовано $count ссылок"
        }
        GasResult(true, text)
    }

    /** Forgets the local binding; the next [pair] creates a fresh identity. */
    fun reset() {
        apiToken = ""
        subscriptionUrl = ""
        publishedLinks = 0
        updatedAt = 0L
        store.put(KEY_API, "")
        store.put(KEY_SUB, "")
        store.put(KEY_COUNT, "0")
        store.put(KEY_UPDATED, "0")
        store.put(KEY_DEVICE, "")
    }

    private fun adopt(body: JSONObject) {
        publishedLinks = body.optInt("links", publishedLinks)
        updatedAt = body.optLong("updated_ms", updatedAt)
        store.put(KEY_COUNT, publishedLinks.toString())
        store.put(KEY_UPDATED, updatedAt.toString())
    }

    private data class Response(val code: Int, val body: JSONObject?, val error: String) {
        fun failure(): GasResult = GasResult(
            false,
            when {
                error.isNotEmpty() -> "Нет связи с GAS: $error"
                code == 0 -> "Нет связи с GAS"
                else -> "GAS ответил $code"
            },
        )
    }

    private fun post(route: String, payload: JSONObject, token: String?): Response {
        var connection: HttpURLConnection? = null
        return try {
            connection = (URL("$baseUrl?route=$route").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = 15_000
                readTimeout = 45_000
                instanceFollowRedirects = true
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("User-Agent", USER_AGENT)
                if (!token.isNullOrEmpty()) setRequestProperty("Authorization", "Bearer $token")
            }
            connection.outputStream.use { it.write(payload.toString().toByteArray(Charsets.UTF_8)) }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val raw = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            Response(code, runCatching { JSONObject(raw) }.getOrNull(), "")
        } catch (error: Throwable) {
            Response(0, null, error.javaClass.simpleName)
        } finally {
            connection?.disconnect()
        }
    }

    private fun normalizeBase(raw: String): String? {
        val url = raw.trim()
        if (!url.startsWith("https://")) return null
        if (url.any { it.isWhitespace() }) return null
        if (!url.endsWith("/exec")) return null
        return url
    }

    private companion object {
        const val USER_AGENT = "CFPicker/0.2 (Android)"

        const val KEY_BASE = "gas_base_url"
        const val KEY_DEVICE = "gas_device_id"
        const val KEY_API = "gas_api_token"
        const val KEY_SUB = "gas_subscription_url"
        const val KEY_COUNT = "gas_links"
        const val KEY_UPDATED = "gas_updated_at"

        fun newId(): String = UUID.randomUUID().toString().replace("-", "")
    }
}
