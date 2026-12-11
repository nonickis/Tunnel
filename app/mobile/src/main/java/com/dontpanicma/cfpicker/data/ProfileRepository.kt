package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import java.net.HttpURLConnection
import java.net.URL

/** Profiles and subscription links, kept encrypted and mirrored into Compose state. */
class ProfileRepository(context: Context) {

    private val store = SecureStore(context)

    val profiles = mutableStateListOf<Profile>()
    val subscriptions = mutableStateListOf<String>()

    var selectedId by mutableStateOf<String?>(null)
        private set

    init {
        restore()
    }

    val selected: Profile? get() = profiles.firstOrNull { it.id == selectedId }

    /** Adds new profiles, skipping exact duplicates of an already stored link. */
    fun addAll(incoming: List<Profile>): Int {
        val known = profiles.map { it.raw.ifEmpty { "${it.protocol}://${it.server}:${it.port}" } }.toMutableSet()
        var added = 0
        incoming.forEach { profile ->
            val key = profile.raw.ifEmpty { "${profile.protocol}://${profile.server}:${profile.port}" }
            if (known.add(key)) {
                profiles += profile
                added++
            }
        }
        if (selectedId == null) profiles.firstOrNull()?.let { selectedId = it.id }
        if (added > 0) persist()
        return added
    }

    /**
     * Transport variants of one server that a single scan should prove: the
     * selected profile plus a sibling with the same SNI on another port, which is
     * how the XHTTP/443 and WS/2053 pair is described in saved profiles.
     */
    fun scanVariants(selected: Profile): List<Profile> {
        val variants = mutableListOf(selected)
        profiles.forEach { candidate ->
            if (variants.size >= 2) return@forEach
            val sameServer = candidate.id != selected.id && candidate.sni.isNotEmpty() && candidate.sni == selected.sni
            val already = variants.any { it.port == candidate.port && it.transport == candidate.transport }
            if (sameServer && candidate.port != selected.port && !already) variants += candidate
        }
        return variants
    }

    fun remove(id: String) {
        profiles.removeAll { it.id == id }
        if (selectedId == id) selectedId = profiles.firstOrNull()?.id
        persist()
    }

    fun select(id: String) {
        selectedId = id
        persist()
    }

    /** Points the profile at another CF address, keeping every other setting. */
    fun updateServer(id: String, server: String) {
        val index = profiles.indexOfFirst { it.id == id }
        if (index < 0) return
        val current = profiles[index]
        profiles[index] = current.copy(server = server, raw = "", expectedExitIp = current.expectedExitIp)
        persist()
    }

    /**
     * Changes the XHTTP mode of one profile: `auto`, `packet-up`, `stream-up` or
     * `stream-one`. Some networks behave much better with one of them.
     */
    fun updateMode(id: String, mode: String) {
        val index = profiles.indexOfFirst { it.id == id }
        if (index < 0) return
        val current = profiles[index]
        if (current.mode == mode) return
        profiles[index] = current.copy(mode = mode)
        persist()
    }

    /** Remembers the exit IP a working profile produced, so the picker can be strict. */
    fun rememberExitIp(id: String, exitIp: String) {
        val index = profiles.indexOfFirst { it.id == id }
        if (index < 0) return
        val current = profiles[index]
        if (current.expectedExitIp == exitIp) return
        profiles[index] = current.copy(expectedExitIp = exitIp)
        persist()
    }

    fun clearAll() {
        profiles.clear()
        subscriptions.clear()
        selectedId = null
        persist()
    }

    /** Fetches a subscription body and parses it. Network work stays off the UI thread. */
    suspend fun fetchSubscription(url: String): ShareLinks.Batch = withContext(Dispatchers.IO) {
        val connection = (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 20_000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "CFPicker/0.2")
        }
        try {
            val body = connection.inputStream.bufferedReader().use { it.readText() }
            val batch = ShareLinks.parse(body)
            if (batch.profiles.isNotEmpty() && !subscriptions.contains(url)) {
                subscriptions += url
                persist()
            }
            batch
        } finally {
            connection.disconnect()
        }
    }

    fun removeSubscription(url: String) {
        subscriptions.remove(url)
        persist()
    }

    fun persist() {
        val payload = JSONArray()
        profiles.forEach { payload.put(it.toJson()) }
        store.put(KEY_PROFILES, payload.toString())

        val subs = JSONArray()
        subscriptions.forEach { subs.put(it) }
        store.put(KEY_SUBSCRIPTIONS, subs.toString())

        store.put(KEY_SELECTED, selectedId.orEmpty())
    }

    private fun restore() {
        runCatching {
            val stored = store.get(KEY_PROFILES) ?: return@runCatching
            val array = JSONArray(stored)
            for (index in 0 until array.length()) {
                val profile = runCatching { Profile.fromJson(array.getJSONObject(index)) }.getOrNull()
                if (profile != null && profile.server.isNotEmpty()) profiles += profile
            }
        }
        runCatching {
            val stored = store.get(KEY_SUBSCRIPTIONS) ?: return@runCatching
            val array = JSONArray(stored)
            for (index in 0 until array.length()) {
                array.optString(index).takeIf { it.isNotEmpty() }?.let { subscriptions += it }
            }
        }
        val remembered = store.get(KEY_SELECTED).orEmpty()
        selectedId = profiles.firstOrNull { it.id == remembered }?.id ?: profiles.firstOrNull()?.id
    }

    companion object {
        private const val KEY_PROFILES = "profiles"
        private const val KEY_SUBSCRIPTIONS = "subscriptions"
        private const val KEY_SELECTED = "selected_profile"

        /** One repository for the whole process: the service rotates the same profile list. */
        private var sharedInstance: ProfileRepository? = null

        fun shared(context: Context): ProfileRepository =
            sharedInstance ?: ProfileRepository(context.applicationContext).also { sharedInstance = it }
    }
}
