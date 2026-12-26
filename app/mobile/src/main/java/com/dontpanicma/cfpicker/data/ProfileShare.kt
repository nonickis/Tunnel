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
        // Packed binary then gzip then base32: an uppercase base32 text goes into
        // the alphanumeric QR mode, which holds about a fifth more than base64,
        // and the binary fields are much smaller than JSON.
        val raw = java.io.ByteArrayOutputStream()
        val data = java.io.DataOutputStream(raw)
        data.writeByte(3)
        writeStr(data, poolName)
        writeStr(data, network)
        writeStr(data, profile.toJson().toString())
        writeStrings(data, liked)
        writeStrings(data, banned)
        writeVar(data, entries.size.toLong())
        entries.forEach { e ->
            writeIp(data, e.ip)
            writeStr(data, e.transport)
            writeVar(data, e.port.toLong())
            writeVar(data, e.latencyMs)
            writeVar(data, e.speedKbps)
            writeVar(data, e.liveKbps)
            data.writeByte(
                (if (e.stable) 1 else 0) or (if (e.liked) 2 else 0) or (if (e.banned) 4 else 0),
            )
            writeVar(data, e.stableOk.toLong())
            writeVar(data, e.stableJitterMs)
            writeVar(data, e.successes.toLong())
            writeVar(data, e.failures.toLong())
            writeVar(data, e.consecutiveFailures.toLong())
            writeVar(data, maxOf(0L, e.cooldownUntil - now) / 1000)
            writeStr(data, e.exitIp)
            writeStr(data, e.dpi)
        }
        data.flush()
        val out = java.io.ByteArrayOutputStream()
        java.util.zip.GZIPOutputStream(out).use { it.write(raw.toByteArray()) }
        return POOL2_PREFIX + base32(out.toByteArray())
    }

    /** Reads a [poolBundle] payload; null for any other QR text. */
    fun readPoolBundle(value: String): PoolBundle? {
        val trimmed = value.trim()
        if (trimmed.startsWith(POOL2_PREFIX)) {
            return readPool2(trimmed.removePrefix(POOL2_PREFIX))
        }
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
                    transport = canonicalTransport(a.optString(1)),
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

    private fun readPool2(text: String): PoolBundle? = runCatching {
        val gz = base32Decode(text) ?: return null
        val bytes = java.util.zip.GZIPInputStream(gz.inputStream()).use { it.readBytes() }
        val data = java.io.DataInputStream(bytes.inputStream())
        val version = data.readUnsignedByte()
        if (version != 2 && version != 3) return null
        val poolName = readStr(data)
        val network = readStr(data)
        val profile = Profile.fromJson(JSONObject(readStr(data)))
        val liked = readStringList(data)
        val banned = readStringList(data)
        val count = readVar(data)
        if (count < 0 || count > 100_000) return null
        val now = System.currentTimeMillis()
        val entries = ArrayList<PoolEntry>(count.toInt())
        repeat(count.toInt()) {
            val ip = readIp(data)
            val transport = canonicalTransport(readStr(data))
            val port = readVar(data).toInt()
            val latencyMs = readVar(data)
            val speedKbps = readVar(data)
            val liveKbps = readVar(data)
            val flags = data.readUnsignedByte()
            val stable = flags and 1 != 0
            val likedAddr = flags and 2 != 0
            val bannedAddr = flags and 4 != 0
            val stableOk = readVar(data).toInt()
            val stableJitterMs = readVar(data)
            val successes = readVar(data).toInt()
            val failures = readVar(data).toInt()
            val consecutiveFailures = readVar(data).toInt()
            val cooldown = readVar(data) * 1000L
            val exitIp = readStr(data)
            val dpi = if (version >= 3) readStr(data) else ""
            if (ip.isEmpty()) return@repeat
            entries += PoolEntry(
                ip = ip,
                transport = transport,
                port = port,
                profileId = profile.id,
                latencyMs = latencyMs,
                speedKbps = speedKbps,
                speedAt = if (speedKbps > 0) now else 0,
                liveKbps = liveKbps,
                stable = stable,
                stableAt = if (stable) now else 0,
                stableOk = stableOk,
                stableJitterMs = stableJitterMs,
                liked = likedAddr,
                successes = successes,
                failures = failures,
                consecutiveFailures = consecutiveFailures,
                cooldownUntil = if (cooldown > 0) now + cooldown else 0,
                banned = bannedAddr,
                exitIp = exitIp,
                addedAt = now,
                dpi = dpi,
            )
        }
        PoolBundle(poolName, network, profile, entries, liked, banned)
    }.getOrNull()

    private fun writeVar(out: java.io.DataOutputStream, value: Long) {
        var v = maxOf(0L, value)
        while (true) {
            if (v < 0x80) {
                out.write(v.toInt())
                break
            }
            out.write(((v and 0x7F) or 0x80).toInt())
            v = v ushr 7
        }
    }

    private fun readVar(data: java.io.DataInputStream): Long {
        var value = 0L
        var shift = 0
        while (shift < 63) {
            val b = data.readUnsignedByte()
            value = value or ((b and 0x7F).toLong() shl shift)
            if (b and 0x80 == 0) return value
            shift += 7
        }
        return value
    }

    private fun writeStr(out: java.io.DataOutputStream, text: String) {
        val bytes = text.toByteArray(Charsets.UTF_8)
        writeVar(out, bytes.size.toLong())
        out.write(bytes)
    }

    private fun readStr(data: java.io.DataInputStream): String {
        val length = readVar(data)
        if (length < 0 || length > 1_000_000) error("bad string length")
        val bytes = ByteArray(length.toInt())
        data.readFully(bytes)
        return bytes.toString(Charsets.UTF_8)
    }

    private fun writeStrings(out: java.io.DataOutputStream, items: List<String>) {
        writeVar(out, items.size.toLong())
        items.forEach { writeStr(out, it) }
    }

    private fun readStringList(data: java.io.DataInputStream): List<String> {
        val count = readVar(data)
        if (count < 0 || count > 100_000) error("bad list length")
        val list = ArrayList<String>(count.toInt())
        repeat(count.toInt()) {
            val value = readStr(data)
            if (value.isNotEmpty()) list += value
        }
        return list
    }

    private fun writeIp(out: java.io.DataOutputStream, ip: String) {
        val bytes = ipv4Bytes(ip)
        if (bytes != null) {
            out.writeByte(0)
            out.write(bytes)
        } else {
            out.writeByte(1)
            writeStr(out, ip)
        }
    }

    private fun ipv4Bytes(ip: String): ByteArray? {
        val parts = ip.split('.')
        if (parts.size != 4) return null
        val out = ByteArray(4)
        for (i in 0..3) {
            val part = parts[i]
            if (part.isEmpty() || part.length > 3 || part.any { !it.isDigit() }) return null
            val n = part.toIntOrNull() ?: return null
            if (n !in 0..255) return null
            out[i] = n.toByte()
        }
        return out
    }

    private fun readIp(data: java.io.DataInputStream): String {
        val type = data.readUnsignedByte()
        if (type == 0) {
            val bytes = ByteArray(4)
            data.readFully(bytes)
            return bytes.joinToString(".") { (it.toInt() and 0xFF).toString() }
        }
        return readStr(data)
    }

    private fun base32(bytes: ByteArray): String {
        val out = StringBuilder((bytes.size * 8 + 4) / 5)
        var buffer = 0
        var bits = 0
        for (byte in bytes) {
            buffer = (buffer shl 8) or (byte.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                out.append(BASE32[(buffer shr bits) and 0x1F])
            }
        }
        if (bits > 0) out.append(BASE32[(buffer shl (5 - bits)) and 0x1F])
        return out.toString()
    }

    private fun base32Decode(text: String): ByteArray? {
        val out = java.io.ByteArrayOutputStream()
        var buffer = 0
        var bits = 0
        for (c in text) {
            if (c == '=' || c.isWhitespace()) continue
            val value = BASE32.indexOf(c.uppercaseChar())
            if (value < 0) return null
            buffer = (buffer shl 5) or value
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out.write((buffer shr bits) and 0xFF)
            }
        }
        return out.toByteArray()
    }

    private const val BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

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

    /** Packed pool in base32 text: smaller than [POOL_PREFIX] and fits a denser QR. */
    const val POOL2_PREFIX = "TUNNELPOOL2:"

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
