package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.dontpanicma.cfpicker.vpn.VpnState
import org.json.JSONArray
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/** Result of checking one subscription link without importing it. */
data class SubscriptionCheck(val ok: Boolean, val message: String)

/** Profiles and subscription links, kept encrypted and mirrored into Compose state. */
class ProfileRepository(context: Context) {

    private val store = SecureStore(context)
    private val appContext = context.applicationContext

    /** For callers that must reach the service, such as the tunnel rebuild. */
    fun appContext(): Context = appContext

    /**
     * Three separate lists: a pool source, a tunnel server and a wap chain server
     * are not interchangeable, so what was added in one mode stays there.
     */
    private val pickerProfiles = mutableStateListOf<Profile>()
    private val vpnProfiles = mutableStateListOf<Profile>()
    private val wapProfiles = mutableStateListOf<Profile>()

    /** The list the screens read; it follows the mode in the header. */
    var activeKind by mutableStateOf(ModeStore(appContext).client)

    /** Profiles of the mode the app is in right now. */
    val profiles: List<Profile> get() = profilesOf(activeKind)

    fun profilesOf(kind: ClientKind): List<Profile> = editableProfilesOf(kind)

    private fun editableProfilesOf(kind: ClientKind): MutableList<Profile> = when (kind) {
        ClientKind.VPN -> vpnProfiles
        ClientKind.WAP -> wapProfiles
        ClientKind.PICKER -> pickerProfiles
    }

    /** Every profile of all modes, for saves and duplicate checks. */
    private fun allProfiles(): List<Profile> = pickerProfiles + vpnProfiles + wapProfiles

    private fun addTo(kind: ClientKind, profile: Profile) {
        when (kind) {
            ClientKind.VPN -> vpnProfiles += profile
            ClientKind.WAP -> wapProfiles += profile
            ClientKind.PICKER -> pickerProfiles += profile
        }
    }

    val subscriptions = mutableStateListOf<String>()

    /** Display name the owner gave each subscription; the URL stays the key. */
    private val names = mutableStateMapOf<String, String>()

    /** Subscriptions whose server refused a request without a device ID. */
    private val hwidUrls = mutableSetOf<String>()

    /** The pick of each mode, kept apart, so a mode switch does not overwrite it. */
    private val picks = mutableStateMapOf<String, String>()

    val selectedId: String?
        get() = picks[activeKind.name]?.takeIf { id -> profiles.any { it.id == id } }

    /**
     * Group shown on the servers screen and on the connect screen: empty means
     * the hand-added profiles, [ALL_GROUPS] means no filter. Kept across tabs
     * and restarts, so a switch back does not drop the owner into «Ручные».
     */
    var activeGroup by mutableStateOf("")
        private set

    fun selectGroup(key: String) {
        activeGroup = key
        store.put(KEY_GROUP, key)
    }

    init {
        restore()
    }

    val selected: Profile? get() = profiles.firstOrNull { it.id == selectedId }

    /** Selection of a given mode, for services that work for the other mode. */
    fun selectedFor(kind: ClientKind): Profile? {
        val id = picks[kind.name] ?: return null
        return profilesOf(kind).firstOrNull { it.id == id }
    }

    /**
     * Adds new profiles, skipping exact duplicates of an already stored link.
     * [group] is the subscription URL the profiles came from; empty means the
     * owner added the links by hand.
     */
    fun addAll(incoming: List<Profile>, group: String = "", kind: ClientKind = activeKind): Int {
        // Each mode keeps its own list, so the same link may live in both Tunnel and WAP.
        val known = profilesOf(kind).map { dedupKey(it) }.toMutableSet()
        var added = 0
        incoming.forEach { profile ->
            if (known.add(dedupKey(profile))) {
                // A pool profile has no groups: they belong to Tunnel and WAP subscriptions.
                val target = if (kind == ClientKind.PICKER) "" else group
                addTo(kind, profile.copy(group = target, kind = kind))
                added++
            }
        }
        if (picks[kind.name] == null) profilesOf(kind).firstOrNull()?.let { picks[kind.name] = it.id }
        if (added > 0) persist()
        return added
    }

    /**
     * Replaces every profile of [group] with the fresh subscription list.
     * Old links that are no longer in the subscription disappear; links that are
     * still there keep their id and check results. An empty answer changes nothing.
     */
    fun replaceAll(incoming: List<Profile>, group: String, kind: ClientKind = activeKind): Int {
        if (group.isEmpty() || kind == ClientKind.PICKER) return addAll(incoming, group, kind)
        if (incoming.isEmpty()) return 0
        val target = editableProfilesOf(kind)
        val existingByKey = target.filter { it.group == group }.associateBy { dedupKey(it) }
        val kept = target.filter { it.group != group }
        val keptKeys = kept.map { dedupKey(it) }.toSet()
        val seen = mutableSetOf<String>()
        var added = 0
        val rebuilt = mutableListOf<Profile>()
        incoming.forEach { profile ->
            val key = dedupKey(profile)
            if (key in keptKeys || !seen.add(key)) return@forEach
            val old = existingByKey[key]
            if (old != null) {
                rebuilt += old.copy(group = group, kind = kind)
            } else {
                rebuilt += profile.copy(group = group, kind = kind)
                added++
            }
        }
        target.clear()
        target.addAll(kept + rebuilt)
        val selected = picks[kind.name]
        if (selected == null || target.none { it.id == selected }) {
            picks[kind.name] = (target.firstOrNull { it.group == group } ?: target.firstOrNull())?.id.orEmpty()
        }
        persist()
        return added
    }

    private fun dedupKey(profile: Profile): String =
        profile.raw.ifEmpty { "${profile.protocol}://${profile.server}:${profile.port}" }

    /** Name of a subscription: the owner's own, or the host of its URL. */
    fun subscriptionName(url: String): String =
        names[url]?.takeIf { it.isNotBlank() } ?: runCatching { java.net.URI(url).host }.getOrNull()
            ?.removePrefix("www.")
            .orEmpty()
            .ifEmpty { url.take(32) }

    fun renameSubscription(url: String, name: String) {
        val clean = name.trim().take(40)
        if (clean.isEmpty()) {
            names.remove(url)
        } else {
            names[url] = clean
        }
        persist()
    }

    /** Profiles of one group: empty key means the hand-added ones. */
    fun inGroup(group: String): List<Profile> =
        if (group == ALL_GROUPS) profiles.toList() else profiles.filter { it.group == group }

    /**
     * A whole group in check order: working profiles first (fastest on top),
     * then the ones never checked, then the ones that did not answer.
     */
    fun sortedInGroup(group: String): List<Profile> = sorted(inGroup(group))

    /** Every profile in check order; used by the flat list of the picker. */
    val sortedProfiles: List<Profile> get() = sorted(profiles)

    fun sortedProfilesOf(kind: ClientKind): List<Profile> = sorted(profilesOf(kind))

    fun sorted(list: List<Profile>): List<Profile> = list.sortedWith(
        compareBy<Profile> { rank(it) }
            .thenBy { if (it.checkOk == true) it.checkLatencyMs else 0L }
            .thenBy { it.name.lowercase() },
    )

    private fun rank(profile: Profile): Int = when {
        profile.checkOk == true -> 0
        profile.checkAt == 0L -> 1
        else -> 2
    }

    /**
     * Records the result of a real check; the list re-sorts by itself. Called
     * from parallel check workers, so the write is serialised.
     */
    fun recordCheck(id: String, ok: Boolean, latencyMs: Long, kbps: Long = 0) {
        update(id) { current ->
            current.copy(
                checkOk = ok,
                checkLatencyMs = if (ok) latencyMs else 0L,
                checkKbps = if (ok) kbps else 0L,
                checkAt = System.currentTimeMillis(),
            )
        }
    }

    /**
     * Changes one profile wherever it lives: the two modes keep separate lists,
     * and a service may work on the other one.
     */
    private fun update(id: String, change: (Profile) -> Profile) {
        synchronized(writeLock) {
            for (list in listOf(pickerProfiles, vpnProfiles, wapProfiles)) {
                val index = list.indexOfFirst { it.id == id }
                if (index < 0) continue
                list[index] = change(list[index])
                persist()
                return
            }
        }
    }

    /** Guards writes made from more than one background thread. */
    private val writeLock = Any()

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
        pickerProfiles.removeAll { it.id == id }
        vpnProfiles.removeAll { it.id == id }
        wapProfiles.removeAll { it.id == id }
        ClientKind.entries.forEach { kind ->
            if (picks[kind.name] == id) {
                picks[kind.name] = profilesOf(kind).firstOrNull()?.id.orEmpty()
            }
        }
        persist()
    }

    fun select(id: String) = selectFor(activeKind, id)

    /**
     * Remembers the pick of each mode. The two clients show different work —
     * a pool source and a tunnel server — so a mode switch must not overwrite
     * the choice of the other one.
     */
    fun selectFor(kind: ClientKind, id: String) {
        picks[kind.name] = id
        persist()
    }

    /** The last profile chosen in a mode, if it still exists. */
    fun selectionFor(kind: ClientKind): String? {
        val remembered = picks[kind.name] ?: return null
        return profilesOf(kind).firstOrNull { it.id == remembered }?.id
    }

    /** Points the profile at another CF address, keeping every other setting. */
    fun updateServer(id: String, server: String) {
        update(id) { current ->
            current.copy(server = server, raw = "", expectedExitIp = current.expectedExitIp)
        }
    }

    /**
     * Moves the profile to another Cloudflare edge port: 443, 2053, 2083, 2087,
     * 2096 or 8443. The raw link is dropped, so the old port does not come back
     * on the next share.
     */
    fun updatePort(id: String, port: Int) {
        if (port !in 1..65535) return
        update(id) { current ->
            if (current.port == port) current else current.copy(port = port, raw = "")
        }
    }

    /**
     * Changes the XHTTP mode of one profile: `auto`, `packet-up`, `stream-up` or
     * `stream-one`. Some networks behave much better with one of them.
     */
    fun updateMode(id: String, mode: String) {
        update(id) { current -> if (current.mode == mode) current else current.copy(mode = mode) }
    }

    /**
     * Changes the TLS fingerprint (uTLS) of one profile: `firefox`, `edge`,
     * `android`, `chrome`, `safari`, `ios` or `random`. Russian networks cut
     * Chrome and Safari more often, so the owner can pick another one.
     */
    fun updateFingerprint(id: String, fingerprint: String) {
        update(id) { current ->
            if (current.fingerprint == fingerprint) current else current.copy(fingerprint = fingerprint)
        }
    }

    /** Remembers the exit IP a working profile produced, so the picker can be strict. */
    fun rememberExitIp(id: String, exitIp: String) {
        update(id) { current ->
            if (current.expectedExitIp == exitIp) current else current.copy(expectedExitIp = exitIp)
        }
    }

    fun clearAll() {
        pickerProfiles.clear()
        vpnProfiles.clear()
        wapProfiles.clear()
        subscriptions.clear()
        picks.clear()
        persist()
    }

    /**
     * Fetches a subscription body and parses it. Network work stays off the UI
     * thread. The device ID is sent only when the server shows that it wants it:
     * the plain request goes first, and a refusal that mentions a device or a
     * 4xx answer is repeated once with the ID in the query and the headers.
     */
    suspend fun fetchSubscription(url: String, viaWap: Boolean = false): ShareLinks.Batch =
        withContext(Dispatchers.IO) {
            val device = Hwid.value(appContext)
            val prepared = Hwid.fill(url, device)
            val known = hwidUrls.contains(url)
            val first = download(prepared, device, withHwid = known, viaWap = viaWap)
            if (first.batch != null) {
                rememberSubscription(url, first.batch)
                return@withContext first.batch
            }
            // The wap gateway is not reachable on Wi-Fi: fall back to the
            // normal path once, so a refresh works on any network.
            if (viaWap) {
                val plain = download(prepared, device, withHwid = known, viaWap = false)
                if (plain.batch != null) {
                    rememberSubscription(url, plain.batch)
                    return@withContext plain.batch
                }
            }
            if (!known && first.needsHwid) {
                val second = download(prepared, device, withHwid = true, viaWap = viaWap)
                if (second.batch != null) {
                    hwidUrls += url
                    rememberSubscription(url, second.batch)
                    return@withContext second.batch
                }
                throw java.io.IOException(second.message.ifEmpty { first.message })
            }
            throw java.io.IOException(first.message)
        }

    /**
     * Checks that a subscription answers and yields profiles, without storing it
     * or its profiles. In WAP mode the request goes through the operator's proxy.
     */
    suspend fun probeSubscription(url: String, viaWap: Boolean = false): SubscriptionCheck =
        withContext(Dispatchers.IO) {
            val device = Hwid.value(appContext)
            val prepared = Hwid.fill(url, device)
            val known = hwidUrls.contains(url)
            val first = download(prepared, device, withHwid = known, viaWap = viaWap)
            val result = if (first.batch == null && !known && first.needsHwid) {
                download(prepared, device, withHwid = true, viaWap = viaWap)
            } else {
                first
            }
            val via = if (viaWap) " через wap-шлюз" else ""
            val batch = result.batch
            when {
                batch == null -> SubscriptionCheck(false, "нет доступа$via: ${result.message}")
                batch.profiles.isEmpty() -> SubscriptionCheck(true, "доступна$via, но профилей нет")
                else -> SubscriptionCheck(true, "доступна$via, профилей ${batch.profiles.size}")
            }
        }

    private fun rememberSubscription(url: String, batch: ShareLinks.Batch) {
        if (batch.profiles.isNotEmpty() && !subscriptions.contains(url)) {
            subscriptions += url
        }
        persist()
    }

    private data class Download(
        val batch: ShareLinks.Batch?,
        val needsHwid: Boolean,
        val message: String,
    )

    private fun download(url: String, device: String, withHwid: Boolean, viaWap: Boolean): Download {
        val target = if (withHwid) withHwidParam(url, device) else url
        if (viaWap) {
            val headers = if (withHwid) {
                mapOf(
                    "x-hwid" to device,
                    "x-device-id" to device,
                    "x-device-os" to "android",
                    "x-device-model" to android.os.Build.MODEL.orEmpty(),
                    "x-ver-os" to android.os.Build.VERSION.RELEASE.orEmpty(),
                )
            } else {
                emptyMap()
            }
            val response = WapHttp.get(target, headers)
            if (response.error.isNotEmpty()) {
                return Download(null, needsHwid = false, message = response.error)
            }
            if (response.code !in 200..299) {
                val lower = response.body.lowercase()
                val mentionsDevice = "hwid" in lower || "device" in lower ||
                    "устройств" in lower || "устройство" in lower
                return Download(
                    batch = null,
                    needsHwid = !withHwid && (mentionsDevice || response.code in 400..499),
                    message = "wap-шлюз: сервер ответил HTTP ${response.code}",
                )
            }
            return Download(ShareLinks.parse(response.body), needsHwid = false, message = "")
        }
        val proxy = tunnelProxy()
        val opened = if (proxy != null) URL(target).openConnection(proxy) else URL(target).openConnection()
        val connection = (opened as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 20_000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "CFPicker/0.2")
            if (withHwid) {
                setRequestProperty("x-hwid", device)
                setRequestProperty("x-device-id", device)
                setRequestProperty("x-device-os", "android")
                setRequestProperty("x-device-model", android.os.Build.MODEL.orEmpty())
                setRequestProperty("x-ver-os", android.os.Build.VERSION.RELEASE.orEmpty())
            }
        }
        return try {
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val body = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
            if (code !in 200..299) {
                val lower = body.lowercase()
                val mentionsDevice = "hwid" in lower || "device" in lower ||
                    "устройств" in lower || "устройство" in lower
                Download(
                    batch = null,
                    needsHwid = !withHwid && (mentionsDevice || code in 400..499),
                    message = "сервер ответил HTTP $code",
                )
            } else {
                Download(ShareLinks.parse(body), needsHwid = false, message = "")
            }
        } catch (error: Throwable) {
            Download(null, needsHwid = false, message = "${error.javaClass.simpleName} ${error.message.orEmpty()}")
        } finally {
            connection.disconnect()
        }
    }

    /**
     * Local SOCKS of the running WAP tunnel. In WAP mode the app itself is kept
     * out of the TUN, so its direct socket goes over the wap APN and gets no
     * answer. Through the tunnel's SOCKS port the request leaves like any other
     * app traffic. Other modes need no proxy: the normal network is direct.
     */
    private fun tunnelProxy(): Proxy? {
        val mode = runCatching { ModeStore(appContext).client }.getOrNull()
        if (mode != ClientKind.WAP || !VpnState.running) return null
        val runner = XrayRunner.shared(appContext)
        if (!runner.running) return null
        return Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", runner.socksPort))
    }

    private fun withHwidParam(url: String, device: String): String {
        if ("hwid=" in url) return url
        val separator = if ('?' in url) '&' else '?'
        return "$url$separator" + "hwid=" + device
    }

    /** Drops a subscription together with the profiles it imported. */
    fun removeSubscription(url: String) {
        subscriptions.remove(url)
        names.remove(url)
        if (activeGroup == url) activeGroup = ""
        val keptVpn = vpnProfiles.filter { it.group != url }
        if (keptVpn.size != vpnProfiles.size) {
            vpnProfiles.clear()
            vpnProfiles.addAll(keptVpn)
        }
        val keptWap = wapProfiles.filter { it.group != url }
        if (keptWap.size != wapProfiles.size) {
            wapProfiles.clear()
            wapProfiles.addAll(keptWap)
        }
        ClientKind.entries.forEach { kind ->
            val id = picks[kind.name] ?: return@forEach
            if (profilesOf(kind).none { it.id == id }) {
                picks[kind.name] = profilesOf(kind).firstOrNull()?.id.orEmpty()
            }
        }
        persist()
    }

    fun persist() {
        val payload = JSONArray()
        allProfiles().forEach { payload.put(it.toJson()) }
        store.put(KEY_PROFILES, payload.toString())

        val subs = JSONArray()
        subscriptions.forEach { url ->
            subs.put(
                org.json.JSONObject()
                    .put("url", url)
                    .put("name", names[url].orEmpty()),
            )
        }
        store.put(KEY_SUBSCRIPTIONS, subs.toString())

        ClientKind.entries.forEach { kind ->
            store.put(keyFor(kind), picks[kind.name].orEmpty())
        }

        val hwid = JSONArray()
        hwidUrls.forEach { hwid.put(it) }
        store.put(KEY_HWID_SUBS, hwid.toString())
    }

    private fun restore() {
        runCatching {
            val stored = store.get(KEY_PROFILES) ?: return@runCatching
            val array = JSONArray(stored)
            for (index in 0 until array.length()) {
                val profile = runCatching { Profile.fromJson(array.getJSONObject(index)) }.getOrNull()
                // Older builds had one shared list: those stay with Tunnel.
                if (profile != null && profile.server.isNotEmpty()) addTo(profile.kind, profile)
            }
        }
        runCatching {
            val stored = store.get(KEY_SUBSCRIPTIONS) ?: return@runCatching
            val array = JSONArray(stored)
            for (index in 0 until array.length()) {
                // Older builds stored plain URLs; newer ones keep a name next to it.
                val item = array.optJSONObject(index)
                val url = item?.optString("url") ?: array.optString(index)
                if (url.isNullOrEmpty()) continue
                subscriptions += url
                item?.optString("name")?.takeIf { it.isNotEmpty() }?.let { names[url] = it }
            }
        }
        ClientKind.entries.forEach { kind ->
            val remembered = store.get(keyFor(kind)).orEmpty()
                .ifEmpty { if (kind == ClientKind.VPN) store.get(KEY_SELECTED).orEmpty() else "" }
            val list = profilesOf(kind)
            val id = list.firstOrNull { it.id == remembered }?.id ?: list.firstOrNull()?.id
            if (id != null) picks[kind.name] = id
        }

        runCatching {
            val stored = store.get(KEY_HWID_SUBS).orEmpty()
            val array = JSONArray(stored)
            for (index in 0 until array.length()) {
                array.optString(index).takeIf { it.isNotEmpty() }?.let(hwidUrls::add)
            }
        }

        val group = store.get(KEY_GROUP).orEmpty()
        activeGroup = when {
            group == ALL_GROUPS -> group
            group.isEmpty() -> ""
            subscriptions.contains(group) -> group
            else -> ""
        }
    }

    companion object {
        /** Group key that means "no filter". */
        const val ALL_GROUPS = "*"

        private const val KEY_PROFILES = "profiles"
        private const val KEY_GROUP = "active_group"
        private const val KEY_HWID_SUBS = "hwid_subscriptions"
        private const val KEY_SUBSCRIPTIONS = "subscriptions"
        private const val KEY_SELECTED = "selected_profile"
        private const val KEY_SELECTED_PICKER = "selected_picker"
        private const val KEY_SELECTED_VPN = "selected_vpn"
        private const val KEY_SELECTED_WAP = "selected_wap"

        private fun keyFor(kind: ClientKind): String = when (kind) {
            ClientKind.VPN -> KEY_SELECTED_VPN
            ClientKind.WAP -> KEY_SELECTED_WAP
            ClientKind.PICKER -> KEY_SELECTED_PICKER
        }

        /** One repository for the whole process: the service rotates the same profile list. */
        private var sharedInstance: ProfileRepository? = null

        fun shared(context: Context): ProfileRepository =
            sharedInstance ?: ProfileRepository(context.applicationContext).also { sharedInstance = it }
    }
}
