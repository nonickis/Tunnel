package com.dontpanicma.cfpicker.data

import android.util.Base64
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
