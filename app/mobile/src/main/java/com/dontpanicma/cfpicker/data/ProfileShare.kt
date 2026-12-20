package com.dontpanicma.cfpicker.data

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URLEncoder

/**
 * Turns stored profiles back into the links other clients understand.
 *
 * The picker keeps profiles as structured data, so sharing needs the opposite
 * direction of [ShareLinks]: build the `vless://`/`vmess://`/`trojan://`/`ss://`
 * link again, pointing at whatever address the pool says is alive. A whole pool
 * becomes one base64 subscription body, exactly what a subscription URL returns.
 */
/** A whole pool read from a QR code: its settings, profile and addresses. */
data class PoolBundle(
    val poolName: String,
    val network: String,
    val profile: Profile,
    val entries: List<PoolEntry>,
    val liked: List<String>,
    val banned: List<String>,
)

object ProfileShare {

    /**
     * A share link for [profile], optionally aimed at another [server] address.
     * [poolName] is appended to the link name, so a client shows which pool an
     * imported address belongs to.
     */
    fun link(profile: Profile, server: String = profile.server, poolName: String = ""): String {
        val named = if (poolName.isBlank()) profile else profile.copy(name = "${profile.name} · $poolName")
        return when (named.protocol.lowercase()) {
            "vless" -> vless(named, server)
            "vmess" -> vmess(named, server)
            "trojan" -> trojan(named, server)
            "shadowsocks" -> shadowsocks(named, server)
            "socks", "http" -> proxy(named, server)
            else -> ""
        }
    }

    /** Base64 body of one-link-per-line, the shape a subscription URL serves. */
    fun subscription(links: List<String>): String {
        val body = links.filter { it.isNotBlank() }.distinct().joinToString("\n")
        return Base64.encodeToString(body.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
    }

    /**
     * Short form of a subscription for a QR code: gzip in plain base64. Repeated
     * settings of one pool shrink many times over, so a whole pool fits in a code.
     */
    fun compact(text: String): String {
        // A subscription arrives base64-encoded; gzip the raw links, not the base64.
        val decoded = runCatching { Base64.decode(text.trim(), Base64.NO_WRAP) }
            .getOrNull()
            ?.toString(Charsets.UTF_8)
            ?.takeIf { it.contains("://") }
        val body = decoded ?: text
        val out = java.io.ByteArrayOutputStream()
        java.util.zip.GZIPOutputStream(out).use { it.write(body.toByteArray(Charsets.UTF_8)) }
        return COMPACT_PREFIX + Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
    }

    /** Restores the text of a [compact] payload; null for any other input. */
    fun expand(value: String): String? {
        val trimmed = value.trim()
        if (!trimmed.startsWith(COMPACT_PREFIX)) return null
        val bytes = runCatching {
            Base64.decode(trimmed.removePrefix(COMPACT_PREFIX), Base64.NO_WRAP)
        }.getOrNull() ?: return null
        return runCatching {
            java.util.zip.GZIPInputStream(bytes.inputStream()).use {
                it.readBytes().toString(Charsets.UTF_8)
            }
        }.getOrNull()
    }

    const val COMPACT_PREFIX = "TUNNELZ:"

    /**
     * A whole pool for a QR code: the source profile, its addresses with speed,
     * latency and stability marks, and the pool's name, network and subnets.
     * Gzip keeps a pool of dozens of addresses small enough for one code.
     */
    fun poolBundle(
        poolName: String,
        network: String,
        profile: Profile,
        entries: List<PoolEntry>,
        liked: List<String> = emptyList(),
        banned: List<String> = emptyList(),
        now: Long = System.currentTimeMillis(),
    ): String {
        val root = JSONObject().apply {
            put("v", 1)
            put("name", poolName)
            put("net", network)
            put("profile", profile.toJson())
            put("liked", JSONArray(liked))
            put("banned", JSONArray(banned))
            put(
                "entries",
                JSONArray().apply {
                    entries.forEach { e ->
                        put(
                            JSONArray().apply {
                                put(e.ip)
                                put(e.transport)
                                put(e.port)
                                put(e.latencyMs)
                                put(e.speedKbps)
                                put(e.liveKbps)
                                put(if (e.stable) 1 else 0)
                                put(e.stableOk)
                                put(e.stableJitterMs)
                                put(if (e.liked) 1 else 0)
                                put(e.successes)
                                put(e.failures)
                                put(e.consecutiveFailures)
                                put(maxOf(0L, e.cooldownUntil - now) / 1000)
                                put(if (e.banned) 1 else 0)
                                put(e.exitIp)
                            },
                        )
                    }
                },
            )
        }
        val out = java.io.ByteArrayOutputStream()
        java.util.zip.GZIPOutputStream(out).use { it.write(root.toString().toByteArray(Charsets.UTF_8)) }
        return POOL_PREFIX + Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
    }

    /** Reads a [poolBundle] payload; null for any other QR text. */
    fun readPoolBundle(value: String): PoolBundle? {
        val trimmed = value.trim()
        if (!trimmed.startsWith(POOL_PREFIX)) return null
        val json = runCatching {
            val bytes = Base64.decode(trimmed.removePrefix(POOL_PREFIX), Base64.NO_WRAP)
            java.util.zip.GZIPInputStream(bytes.inputStream()).use {
                it.readBytes().toString(Charsets.UTF_8)
            }
        }.getOrNull() ?: return null
        return runCatching {
            val root = JSONObject(json)
            val profile = Profile.fromJson(root.getJSONObject("profile"))
            val array = root.optJSONArray("entries") ?: JSONArray()
            val now = System.currentTimeMillis()
            val entries = ArrayList<PoolEntry>(array.length())
            for (index in 0 until array.length()) {
                val a = array.optJSONArray(index) ?: continue
                val ip = a.optString(0)
                if (ip.isEmpty()) continue
                val stable = a.optInt(6) != 0
                val cooldown = a.optLong(13) * 1000L
                entries += PoolEntry(
                    ip = ip,
                    transport = a.optString(1),
                    port = a.optInt(2),
                    profileId = profile.id,
                    latencyMs = a.optLong(3),
                    speedKbps = a.optLong(4),
                    speedAt = if (a.optLong(4) > 0) now else 0,
                    liveKbps = a.optLong(5),
                    stable = stable,
                    stableAt = if (stable) now else 0,
                    stableOk = a.optInt(7),
                    stableJitterMs = a.optLong(8),
                    liked = a.optInt(9) != 0,
                    successes = a.optInt(10),
                    failures = a.optInt(11),
                    consecutiveFailures = a.optInt(12),
                    cooldownUntil = if (cooldown > 0) now + cooldown else 0,
                    banned = a.optInt(14) != 0,
                    exitIp = a.optString(15),
                    addedAt = now,
                )
            }
            PoolBundle(
                poolName = root.optString("name"),
                network = root.optString("net"),
                profile = profile,
                entries = entries,
                liked = readStrings(root.optJSONArray("liked")),
                banned = readStrings(root.optJSONArray("banned")),
            )
        }.getOrNull()
    }

    private fun readStrings(array: JSONArray?): List<String> {
        if (array == null) return emptyList()
        val list = ArrayList<String>(array.length())
        for (index in 0 until array.length()) {
            val value = array.optString(index)
            if (value.isNotEmpty()) list += value
        }
        return list
    }

    const val POOL_PREFIX = "TUNNELPOOL:"

    /** One link per address in [entries], all aimed at the same profile settings. */
    fun poolLinks(profile: Profile, entries: List<PoolEntry>, poolName: String = ""): List<String> =
        entries.map { link(profile, it.ip, poolName) }.filter { it.isNotEmpty() }

    private fun vless(profile: Profile, server: String): String {
        val params = mutableListOf<String>()
        params += "encryption=" + enc(profile.encryption.ifEmpty { "none" })
        if (profile.security.isNotEmpty()) params += "security=" + enc(profile.security)
        if (profile.sni.isNotEmpty()) params += "sni=" + enc(profile.sni)
        if (profile.alpn.isNotEmpty()) params += "alpn=" + enc(profile.alpn.joinToString(","))
        if (profile.fingerprint.isNotEmpty()) params += "fp=" + enc(profile.fingerprint)
        if (profile.publicKey.isNotEmpty()) params += "pbk=" + enc(profile.publicKey)
        if (profile.shortId.isNotEmpty()) params += "sid=" + enc(profile.shortId)
        if (profile.spiderX.isNotEmpty()) params += "spx=" + enc(profile.spiderX)
        if (profile.flow.isNotEmpty()) params += "flow=" + enc(profile.flow)
        params += "type=" + enc(profile.transport.ifEmpty { "tcp" })
        if (profile.host.isNotEmpty()) params += "host=" + enc(profile.host)
        if (profile.path.isNotEmpty()) params += "path=" + enc(profile.path)
        if (profile.serviceName.isNotEmpty()) params += "serviceName=" + enc(profile.serviceName)
        if (profile.mode.isNotEmpty()) params += "mode=" + enc(profile.mode)
        if (profile.extra.isNotEmpty()) params += "extra=" + enc(profile.extra)
        if (profile.headerType.isNotEmpty()) params += "headerType=" + enc(profile.headerType)
        if (profile.seed.isNotEmpty()) params += "seed=" + enc(profile.seed)
        if (profile.quicSecurity.isNotEmpty()) params += "quicSecurity=" + enc(profile.quicSecurity)
        if (profile.quicKey.isNotEmpty()) params += "key=" + enc(profile.quicKey)
        if (profile.allowInsecure) params += "allowInsecure=1"
        return "vless://${profile.uuid}@$server:${profile.port}?${params.joinToString("&")}#${enc(profile.name)}"
    }

    private fun vmess(profile: Profile, server: String): String {
        val json = JSONObject().apply {
            put("v", "2")
            put("ps", profile.name)
            put("add", server)
            put("port", profile.port.toString())
            put("id", profile.uuid)
            put("aid", profile.alterId.toString())
            put("scy", profile.vmessSecurity.ifEmpty { "auto" })
            put("net", profile.transport.ifEmpty { "tcp" })
            put("type", profile.headerType.ifEmpty { "none" })
            put("host", profile.host)
            put("path", profile.path)
            put("tls", if (profile.security.equals("tls", true)) "tls" else "")
            put("sni", profile.sni)
            put("alpn", profile.alpn.joinToString(","))
            put("fp", profile.fingerprint)
        }
        return "vmess://" + Base64.encodeToString(json.toString().toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
    }

    private fun trojan(profile: Profile, server: String): String {
        val params = mutableListOf<String>()
        params += "security=" + enc(profile.security.ifEmpty { "tls" })
        if (profile.sni.isNotEmpty()) params += "sni=" + enc(profile.sni)
        if (profile.alpn.isNotEmpty()) params += "alpn=" + enc(profile.alpn.joinToString(","))
        if (profile.fingerprint.isNotEmpty()) params += "fp=" + enc(profile.fingerprint)
        if (profile.flow.isNotEmpty()) params += "flow=" + enc(profile.flow)
        params += "type=" + enc(profile.transport.ifEmpty { "tcp" })
        if (profile.host.isNotEmpty()) params += "host=" + enc(profile.host)
        if (profile.path.isNotEmpty()) params += "path=" + enc(profile.path)
        if (profile.serviceName.isNotEmpty()) params += "serviceName=" + enc(profile.serviceName)
        if (profile.mode.isNotEmpty()) params += "mode=" + enc(profile.mode)
        return "trojan://${enc(profile.password)}@$server:${profile.port}?${params.joinToString("&")}#${enc(profile.name)}"
    }

    private fun shadowsocks(profile: Profile, server: String): String {
        val credentials = Base64.encodeToString(
            "${profile.method}:${profile.password}".toByteArray(Charsets.UTF_8),
            Base64.NO_WRAP or Base64.URL_SAFE or Base64.NO_PADDING,
        )
        return "ss://$credentials@$server:${profile.port}#${enc(profile.name)}"
    }

    private fun proxy(profile: Profile, server: String): String {
        val scheme = when {
            profile.protocol.equals("socks", true) -> "socks"
            profile.security.equals("tls", true) -> "https"
            else -> "http"
        }
        val credentials = if (profile.username.isNotEmpty() || profile.password.isNotEmpty()) {
            val raw = "${profile.username}:${profile.password}"
            Base64.encodeToString(raw.toByteArray(Charsets.UTF_8), Base64.NO_WRAP) + "@"
        } else {
            ""
        }
        return "$scheme://$credentials$server:${profile.port}#${enc(profile.name)}"
    }

    private fun enc(value: String): String =
        URLEncoder.encode(value, "UTF-8").replace("+", "%20")
}
