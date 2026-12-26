package com.dontpanicma.cfpicker.data

import org.json.JSONObject

/**
 * One spelling for a transport name. Links and old saves use several aliases
 * for the same transport (xhttp/splithttp, ws/websocket, raw/tcp, grpc/gun,
 * http/h2, kcp/mkcp), and the pool matches rows by this name, so two identical
 * profiles must produce the same string.
 */
fun canonicalTransport(value: String): String = when (value.trim().lowercase()) {
    "", "raw", "tcp" -> "tcp"
    "websocket", "ws" -> "ws"
    "gun", "grpc" -> "grpc"
    "h2", "http" -> "http"
    "splithttp", "xhttp" -> "xhttp"
    "mkcp", "kcp" -> "kcp"
    else -> value.trim().lowercase()
}

/**
 * One server entry parsed from a share link or a subscription.
 *
 * The fields mirror the Xray outbound schema: [protocol] and [transport] are the
 * two axes the core understands, everything else is a per-protocol or per-layer
 * setting. Nothing here is guessed at connection time — an empty value means the
 * link did not carry it and the core default applies.
 */
data class Profile(
    val id: String,
    val name: String,
    /**
     * Where the profile came from: the subscription URL it was imported with,
     * or empty for a link the owner added by hand.
     */
    val group: String = "",
    /** The client this profile belongs to: a pool source or a tunnel server. */
    val kind: ClientKind = ClientKind.VPN,
    val protocol: String,
    val server: String,
    val port: Int,
    // credentials
    val uuid: String = "",
    val password: String = "",
    val method: String = "",
    val username: String = "",
    val flow: String = "",
    val encryption: String = "none",
    val alterId: Int = 0,
    val vmessSecurity: String = "auto",
    // security layer
    val security: String = "none",
    val sni: String = "",
    val alpn: List<String> = emptyList(),
    val fingerprint: String = "",
    val publicKey: String = "",
    val shortId: String = "",
    val spiderX: String = "",
    val allowInsecure: Boolean = false,
    /** Exit IP the picker must see; filled from the first successful check. */
    val expectedExitIp: String = "",
    /** Result of the last check: null = never checked, false = did not answer. */
    val checkOk: Boolean? = null,
    val checkLatencyMs: Long = 0,
    val checkKbps: Long = 0,
    val checkAt: Long = 0,
    // transport
    val transport: String = "tcp",
    val path: String = "",
    val host: String = "",
    val serviceName: String = "",
    val mode: String = "",
    val extra: String = "",
    val headerType: String = "",
    val seed: String = "",
    val quicSecurity: String = "",
    val quicKey: String = "",
    val raw: String = "",
) {
    val endpoint: String get() = "$server:$port"

    val transportLabel: String
        get() = when (transport.lowercase()) {
            "tcp", "raw", "" -> "TCP"
            "ws", "websocket" -> "WebSocket"
            "grpc", "gun" -> "gRPC"
            "http", "h2" -> "HTTP/2"
            "httpupgrade" -> "HTTPUpgrade"
            "xhttp", "splithttp" -> "XHTTP"
            "kcp", "mkcp" -> "mKCP"
            "quic" -> "QUIC"
            else -> transport.uppercase()
        }

    val securityLabel: String
        get() = when (security.lowercase()) {
            "tls" -> "TLS"
            "reality" -> "REALITY"
            else -> "без шифрования"
        }

    val protocolLabel: String
        get() = when (protocol) {
            "vless" -> "VLESS"
            "vmess" -> "VMess"
            "trojan" -> "Trojan"
            "shadowsocks" -> "Shadowsocks"
            "socks" -> "SOCKS"
            "http" -> "HTTP"
            else -> protocol.uppercase()
        }

    val summary: String get() = "$protocolLabel · $transportLabel · $securityLabel"

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("group", group)
        put("kind", kind.name)
        put("protocol", protocol)
        put("server", server)
        put("port", port)
        put("uuid", uuid)
        put("password", password)
        put("method", method)
        put("username", username)
        put("flow", flow)
        put("encryption", encryption)
        put("alterId", alterId)
        put("vmessSecurity", vmessSecurity)
        put("security", security)
        put("sni", sni)
        put("alpn", alpn.joinToString(","))
        put("fingerprint", fingerprint)
        put("publicKey", publicKey)
        put("shortId", shortId)
        put("spiderX", spiderX)
        put("allowInsecure", allowInsecure)
        put("expectedExitIp", expectedExitIp)
        put(
            "checkOk",
            when (checkOk) {
                true -> 1
                false -> 0
                null -> -1
            },
        )
        put("checkLatencyMs", checkLatencyMs)
        put("checkKbps", checkKbps)
        put("checkAt", checkAt)
        put("transport", transport)
        put("path", path)
        put("host", host)
        put("serviceName", serviceName)
        put("mode", mode)
        put("extra", extra)
        put("headerType", headerType)
        put("seed", seed)
        put("quicSecurity", quicSecurity)
        put("quicKey", quicKey)
        put("raw", raw)
    }

    companion object {
        fun fromJson(json: JSONObject): Profile = Profile(
            id = json.optString("id"),
            name = json.optString("name"),
            group = json.optString("group"),
            kind = runCatching { ClientKind.valueOf(json.optString("kind", "VPN")) }
                .getOrDefault(ClientKind.VPN),
            protocol = json.optString("protocol"),
            server = json.optString("server"),
            port = json.optInt("port"),
            uuid = json.optString("uuid"),
            password = json.optString("password"),
            method = json.optString("method"),
            username = json.optString("username"),
            flow = json.optString("flow"),
            encryption = json.optString("encryption", "none"),
            alterId = json.optInt("alterId"),
            vmessSecurity = json.optString("vmessSecurity", "auto"),
            security = json.optString("security", "none"),
            sni = json.optString("sni"),
            alpn = json.optString("alpn").split(',').map { it.trim() }.filter { it.isNotEmpty() },
            fingerprint = json.optString("fingerprint"),
            publicKey = json.optString("publicKey"),
            shortId = json.optString("shortId"),
            spiderX = json.optString("spiderX"),
            allowInsecure = json.optBoolean("allowInsecure"),
            expectedExitIp = json.optString("expectedExitIp"),
            checkOk = when (json.optInt("checkOk", -1)) {
                1 -> true
                0 -> false
                else -> null
            },
            checkLatencyMs = json.optLong("checkLatencyMs"),
            checkKbps = json.optLong("checkKbps"),
            checkAt = json.optLong("checkAt"),
            transport = canonicalTransport(json.optString("transport", "tcp")),
            path = json.optString("path"),
            host = json.optString("host"),
            serviceName = json.optString("serviceName"),
            mode = json.optString("mode"),
            extra = json.optString("extra"),
            headerType = json.optString("headerType"),
            seed = json.optString("seed"),
            quicSecurity = json.optString("quicSecurity"),
            quicKey = json.optString("quicKey"),
            raw = json.optString("raw"),
        )
    }
}
