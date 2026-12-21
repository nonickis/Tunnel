package com.dontpanicma.cfpicker.data

import org.json.JSONArray
import org.json.JSONObject

/**
 * Builds the JSON the Xray core runs with.
 *
 * One local SOCKS inbound is enough for the app: TUN hands every packet to it
 * later, and the probe check goes through it directly. All protocol and
 * transport differences live in the single outbound, so adding a scheme to
 * [ShareLinks] never touches this file except for its outbound block.
 */
object XrayConfig {

    /** Private ranges go direct, so the tunnel never swallows the LAN. */
    private val PRIVATE_ROUTES = listOf(
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
        "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
    )

    /**
     * Hosts the system asks to decide between "интернет" and "ограничено".
     *
     * Android and most vendor ROMs send a tiny request and mark the whole
     * Wi-Fi as limited when it fails. The request goes into the tunnel, so a
     * dead Cloudflare address looked like a dead Wi-Fi and the phone moved to
     * mobile data. These hosts go out directly on the real link instead, so a
     * bad tunnel no longer spoils the network check.
     */
    private val CHECK_DOMAINS = listOf(
        "connectivitycheck.gstatic.com",
        "connectivitycheck.gstatic.cn",
        "connectivitycheck.android.com",
        "connect.rom.miui.com",
        "www.msftconnecttest.com",
        "dns.msftncsi.com",
        "connectivity-check.ubuntu.com",
    )

    /** Transports that put their own headers on UDP; a TCP split cannot reach them. */
    private val UDP_TRANSPORTS = setOf("kcp", "quic")

    /** Default TLS fingerprint: Chrome and Safari are cut by Russian networks more often. */
    private const val DEFAULT_FINGERPRINT = "firefox"

    /** XMUX limits: see [xmux]. At least one field set drops the core defaults. */
    private const val XHTTP_CONCURRENCY = "2"
    private const val XHTTP_REUSE_TIMES = "20-40"
    private const val XHTTP_REQUEST_TIMES = "40-80"
    private const val XHTTP_REUSABLE_SECS = "60-120"

    fun build(
        profile: Profile,
        socksPort: Int,
        logPath: String,
        logLevel: String = "warning",
        fragment: Fragment? = null,
        /** Ads and their counters go to the blackhole before every other rule. */
        blockAds: Boolean = false,
        /** How Russian and whitelisted traffic is routed inside the tunnel. */
        route: TunnelRoute = TunnelRoute.VPN,
        /** Local HTTP proxy port for the VPN network; 0 keeps the inbound off. */
        httpPort: Int = 0,
    ): String {
        val root = JSONObject()
        root.put(
            "log",
            JSONObject().put("loglevel", logLevel).put("error", logPath),
        )
        val inbounds = JSONArray().put(
            JSONObject()
                .put("tag", "socks-in")
                .put("listen", "127.0.0.1")
                .put("port", socksPort)
                .put("protocol", "socks")
                .put(
                    "settings",
                    // UDP is needed for DNS once the TUN sends everything here.
                    JSONObject().put("auth", "noauth").put("udp", true),
                )
                .put(
                    "sniffing",
                    JSONObject()
                        .put("enabled", true)
                        .put("destOverride", JSONArray().put("http").put("tls").put("quic")),
                ),
        )
        if (httpPort > 0) inbounds.put(httpInbound(httpPort))
        root.put("inbounds", inbounds)
        root.put(
            "outbounds",
            JSONArray()
                .put(outbound(profile, fragment))
                .put(JSONObject().put("tag", "direct").put("protocol", "freedom"))
                .put(JSONObject().put("tag", "block").put("protocol", "blackhole")),
        )
        root.put(
            "routing",
            JSONObject()
                .put("domainStrategy", "AsIs")
                .put(
                    "rules",
                    JSONArray()
                        .apply {
                            if (blockAds) put(
                                JSONObject()
                                    .put("type", "field")
                                    // Ads go nowhere: the request fails at once and
                                    // the page or the app shows itself without it.
                                    .put("outboundTag", "block")
                                    .put(
                                        "domain",
                                        JSONArray().apply { Ads.DOMAINS.forEach { put("domain:$it") } },
                                    ),
                            )
                        }
                        .put(
                            JSONObject()
                                .put("type", "field")
                                .put("outboundTag", "direct")
                                .put("domain", JSONArray().apply { CHECK_DOMAINS.forEach { put(it) } }),
                        )
                        .put(
                            JSONObject()
                                .put("type", "field")
                                // Foreign services go through the server even when
                                // the phone's resolver gives their Russian edge
                                // address or the name is under .ru.
                                .put("outboundTag", "proxy")
                                .put(
                                    "domain",
                                    JSONArray().apply { ForeignDomains.matchers.forEach { put(it) } },
                                ),
                        )
                        .apply {
                            if (route == TunnelRoute.RU_DIRECT) {
                                put(
                                    JSONObject()
                                        .put("type", "field")
                                        // A Russian name leaves on the real link: the
                                        // phone reaches it itself, and an app there
                                        // sees an ordinary mobile connection.
                                        .put("outboundTag", "direct")
                                        .put(
                                            "domain",
                                            JSONArray().apply { RuDirect.DOMAINS.forEach { put(it) } },
                                        ),
                                )
                                put(
                                    JSONObject()
                                        .put("type", "field")
                                        .put("outboundTag", "direct")
                                        .put("ip", JSONArray().put("geoip:ru")),
                                )
                            }
                            if (route == TunnelRoute.WHITELIST) {
                                // Inverted split: only the explicit white list
                                // leaves direct. Everything else, including the
                                // rest of the Russian zone, goes through VPN.
                                // No geoip:ru direct rule here on purpose.
                                put(
                                    JSONObject()
                                        .put("type", "field")
                                        .put("outboundTag", "direct")
                                        .put(
                                            "domain",
                                            JSONArray().apply {
                                                RuDirect.WHITELIST_DOMAINS.forEach { put(it) }
                                            },
                                        ),
                                )
                            }
                        }
                        .put(
                            JSONObject()
                                .put("type", "field")
                                .put("outboundTag", "direct")
                                .put("ip", JSONArray().apply { PRIVATE_ROUTES.forEach { put(it) } }),
                        ),
                ),
        )
        return root.toString(2)
    }

    /**
     * Local HTTP proxy inbound for the VPN network.
     *
     * The mobile APN carries the operator's HTTP proxy, and Android keeps it as
     * the app proxy while the VPN names none, so Chrome dials the wap gate
     * directly and skips the tunnel. The VPN points apps at this inbound
     * instead, and its requests take the same rules as the TUN traffic.
     */
    private fun httpInbound(port: Int): JSONObject = JSONObject()
        .put("tag", "http-in")
        .put("listen", "127.0.0.1")
        .put("port", port)
        .put("protocol", "http")
        .put("settings", JSONObject())
        .put(
            "sniffing",
            JSONObject()
                .put("enabled", true)
                .put("destOverride", JSONArray().put("http").put("tls"))
                .put("routeOnly", true),
        )

    private fun outbound(profile: Profile, fragment: Fragment?): JSONObject {
        val out = JSONObject().put("tag", "proxy").put("protocol", profile.protocol)

        when (profile.protocol) {
            "vless" -> {
                val user = JSONObject()
                    .put("id", profile.uuid)
                    .put("encryption", profile.encryption.ifEmpty { "none" })
                if (profile.flow.isNotEmpty()) user.put("flow", profile.flow)
                out.put(
                    "settings",
                    JSONObject().put(
                        "vnext",
                        JSONArray().put(
                            JSONObject()
                                .put("address", profile.server)
                                .put("port", profile.port)
                                .put("users", JSONArray().put(user)),
                        ),
                    ),
                )
            }

            "vmess" -> out.put(
                "settings",
                JSONObject().put(
                    "vnext",
                    JSONArray().put(
                        JSONObject()
                            .put("address", profile.server)
                            .put("port", profile.port)
                            .put(
                                "users",
                                JSONArray().put(
                                    JSONObject()
                                        .put("id", profile.uuid)
                                        .put("alterId", profile.alterId)
                                        .put("security", profile.vmessSecurity.ifEmpty { "auto" }),
                                ),
                            ),
                    ),
                ),
            )

            "trojan" -> {
                val server = JSONObject()
                    .put("address", profile.server)
                    .put("port", profile.port)
                    .put("password", profile.password)
                if (profile.flow.isNotEmpty()) server.put("flow", profile.flow)
                out.put("settings", JSONObject().put("servers", JSONArray().put(server)))
            }

            "shadowsocks" -> out.put(
                "settings",
                JSONObject().put(
                    "servers",
                    JSONArray().put(
                        JSONObject()
                            .put("address", profile.server)
                            .put("port", profile.port)
                            .put("method", profile.method)
                            .put("password", profile.password),
                    ),
                ),
            )

            "socks", "http" -> {
                val server = JSONObject()
                    .put("address", profile.server)
                    .put("port", profile.port)
                if (profile.username.isNotEmpty() || profile.password.isNotEmpty()) {
                    server.put(
                        "users",
                        JSONArray().put(
                            JSONObject()
                                .put("user", profile.username)
                                .put("pass", profile.password),
                        ),
                    )
                }
                out.put("settings", JSONObject().put("servers", JSONArray().put(server)))
            }

            else -> throw IllegalArgumentException("протокол ${profile.protocol} не поддержан ядром")
        }

        out.put("streamSettings", stream(profile, fragment))
        return out
    }

    private fun stream(profile: Profile, fragment: Fragment?): JSONObject {
        val stream = JSONObject()
        val transport = when (val raw = profile.transport.lowercase()) {
            "", "raw" -> "tcp"
            "websocket" -> "ws"
            "gun" -> "grpc"
            "h2" -> "http"
            "splithttp" -> "xhttp"
            "mkcp" -> "kcp"
            else -> raw
        }
        stream.put("network", transport)

        when (profile.security.lowercase()) {
            "tls" -> stream.put("security", "tls").put("tlsSettings", tlsSettings(profile))
            "reality" -> stream.put("security", "reality").put("realitySettings", realitySettings(profile))
            else -> stream.put("security", "none")
        }

        val host = profile.host.ifEmpty { profile.sni }
        when (transport) {
            "ws" -> {
                // Current cores take "host" directly; headers.Host is deprecated.
                val ws = JSONObject().put("path", profile.path.ifEmpty { "/" })
                if (host.isNotEmpty()) ws.put("host", host)
                stream.put("wsSettings", ws)
            }

            "grpc" -> stream.put(
                "grpcSettings",
                JSONObject()
                    .put("serviceName", profile.serviceName.ifEmpty { profile.path })
                    .put("multiMode", false),
            )

            "http" -> {
                val http = JSONObject().put("path", profile.path.ifEmpty { "/" })
                if (host.isNotEmpty()) http.put("host", JSONArray().put(host))
                stream.put("httpSettings", http)
            }

            "httpupgrade" -> {
                val upgrade = JSONObject().put("path", profile.path.ifEmpty { "/" })
                if (host.isNotEmpty()) upgrade.put("host", host)
                stream.put("httpupgradeSettings", upgrade)
            }

            "xhttp" -> {
                val xhttp = JSONObject().put("path", profile.path.ifEmpty { "/" })
                if (host.isNotEmpty()) xhttp.put("host", host)
                if (profile.mode.isNotEmpty()) xhttp.put("mode", profile.mode)
                val extra = runCatching { JSONObject(profile.extra) }.getOrNull()
                if (extra != null) xhttp.put("extra", extra)
                // Short-lived connections: a Russian carrier can freeze one TCP
                // connection after about 25 packets (16-24 KB). Fresh H2
                // connections restart that count. A profile may set its own xmux.
                if (extra?.has("xmux") != true) xhttp.put("xmux", xmux())
                stream.put("xhttpSettings", xhttp)
            }

            "kcp" -> stream.put(
                "kcpSettings",
                JSONObject()
                    .put("mtu", 1350)
                    .put("tti", 50)
                    .put("uplinkCapacity", 12)
                    .put("downlinkCapacity", 100)
                    .put("congestion", false)
                    .put("readBufferSize", 1)
                    .put("writeBufferSize", 1)
                    .put(
                        "header",
                        JSONObject().put("type", profile.headerType.ifEmpty { "none" }),
                    )
                    .put("seed", profile.seed),
            )

            "quic" -> stream.put(
                "quicSettings",
                JSONObject()
                    .put("security", profile.quicSecurity.ifEmpty { "none" })
                    .put("key", profile.quicKey)
                    .put("header", JSONObject().put("type", profile.headerType.ifEmpty { "none" })),
            )

            else -> if (profile.headerType.equals("http", true)) {
                stream.put(
                    "tcpSettings",
                    JSONObject().put(
                        "header",
                        JSONObject()
                            .put("type", "http")
                            .put(
                                "request",
                                JSONObject()
                                    .put("path", JSONArray().put(profile.path.ifEmpty { "/" }))
                                    .put(
                                        "headers",
                                        JSONObject().put(
                                            "Host",
                                            JSONArray().put(host.ifEmpty { profile.server }),
                                        ),
                                    ),
                            ),
                    ),
                )
            }
        }
        // A dead path must be given up in seconds, not retransmitted for minutes:
        // that retransmission is what a page or a tunnel "hang" looks like after
        // the screen was off. The same limits are used by the wap chain.
        stream.put(
            "sockopt",
            JSONObject()
                .put("tcpNoDelay", true)
                .put("tcpUserTimeout", 8_000)
                .put("tcpKeepAliveIdle", 20)
                .put("tcpKeepAliveInterval", 5),
        )
        // Anti-DPI: the core splits its own first writes to the edge, which is
        // where a middle box reads the server name. Only the edge connection is
        // touched, so the tunnel and the picker keep working as before.
        if (fragment != null && transport !in UDP_TRANSPORTS) {
            stream.put(
                "finalmask",
                JSONObject().put("tcp", JSONArray().put(fragment.toJson())),
            )
        }
        return stream
    }

    /**
     * XMUX limits for XHTTP: short-lived HTTP/2 connections.
     *
     * A Russian carrier can stop passing data on one TCP connection after about
     * 25 packets (16-24 KB). A long-lived H2 connection then freezes the tunnel
     * while a tiny request still passes. These limits make the core open fresh
     * connections often. A new connection starts a new packet count, and no
     * more than [XHTTP_CONCURRENCY] streams share one connection, so the rule
     * that freezes after 3 parallel TLS handshakes to one name is not hit
     * either. maxConnections is left out: it conflicts with maxConcurrency.
     */
    private fun xmux(): JSONObject = JSONObject()
        .put("maxConcurrency", XHTTP_CONCURRENCY)
        .put("cMaxReuseTimes", XHTTP_REUSE_TIMES)
        .put("hMaxRequestTimes", XHTTP_REQUEST_TIMES)
        .put("hMaxReusableSecs", XHTTP_REUSABLE_SECS)
        .put("hKeepAlivePeriod", 0)

    private fun tlsSettings(profile: Profile): JSONObject {
        val tls = JSONObject().put("serverName", profile.sni.ifEmpty { profile.server })
        if (profile.alpn.isNotEmpty()) tls.put("alpn", JSONArray(profile.alpn))
        tls.put("fingerprint", profile.fingerprint.ifEmpty { DEFAULT_FINGERPRINT })
        tls.put("allowInsecure", profile.allowInsecure)
        return tls
    }

    private fun realitySettings(profile: Profile): JSONObject {
        val reality = JSONObject()
            .put("serverName", profile.sni.ifEmpty { profile.server })
            .put("fingerprint", profile.fingerprint.ifEmpty { DEFAULT_FINGERPRINT })
            .put("publicKey", profile.publicKey)
            .put("shortId", profile.shortId)
            .put("spiderX", profile.spiderX.ifEmpty { "/" })
        return reality
    }
}
