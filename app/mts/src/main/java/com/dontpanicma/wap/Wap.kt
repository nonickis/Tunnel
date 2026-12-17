package com.dontpanicma.wap

import org.json.JSONArray
import org.json.JSONObject

/** One server from the owner's set, read from a share link. */
data class Server(
    val id: String,
    val label: String,
    /** Subscription URL this server came from; empty for a link added by hand. */
    val group: String = "",
    val address: String,
    val port: Int = 443,
    val protocol: String = "vless",
    /** UUID for vless and vmess, password for trojan and shadowsocks. */
    val uuid: String = "",
    /** Cipher for shadowsocks and vmess, `none` for vless. */
    val encryption: String = "",
    val flow: String = "",
    /** `none`, `tls` or `reality`. */
    val security: String = "reality",
    val sni: String = "",
    val alpn: String = "",
    val fingerprint: String = "chrome",
    val publicKey: String = "",
    val shortId: String = "",
    val spiderX: String = "/",
    /** Transport: `tcp`, `ws`, `grpc`, `http`, `xhttp`, `httpupgrade`, `kcp`. */
    val network: String = "tcp",
    val path: String = "",
    val host: String = "",
    val serviceName: String = "",
    val headerType: String = "",
    val mode: String = "",
    /** The link this server came from, kept so it can be edited again. */
    val link: String = "",
) {
    val endpoint: String get() = "$address:$port"

    /** One line for the list: protocol, security and transport. */
    val kind: String
        get() = listOf(protocol.uppercase(), security.uppercase(), network)
            .filter { it.isNotBlank() }
            .joinToString(" · ")
}

/**
 * The MTS wap gate and the core config.
 *
 * The phone only reaches the Internet through the operator's own wap proxy: the
 * address of that proxy is private to the wap APN, so the APN must be active.
 * Every server connection is dialled through that proxy, and the core then
 * chooses between the Russian and the foreign profile per destination.
 */
object Wap {

    const val APN = "wap.mts.ru"
    const val PROXY_HOST = "192.168.193.192"
    const val PROXY_PORT = 9201
    const val PROXY_USER = "mts"
    const val PROXY_PASS = "mts"

    /** Local SOCKS port the TUN forwarder aims at. */
    const val SOCKS_PORT = 10808

    /** Local HTTP proxy port the VPN gives to apps. */
    const val HTTP_PORT = 10809

    /** Port of the short-lived core that checks one profile. */
    const val PROBE_PORT = 10820

    /** Local ranges stay on the device, so the LAN and the wap gate keep working. */
    private val PRIVATE_ROUTES = listOf(
        "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.168.0.0/16",
        "172.16.0.0/12", "::1/128", "fc00::/7", "fe80::/10",
    )

    /**
     * The whole core config.
     *
     * Outbound order matters: the first entry is the default, so the plan's
     * default profile takes everything the name lists do not claim. Both
     * servers are dialled through `wap`, the plain HTTP proxy of the operator.
     */
    fun config(logPath: String, plan: Plan): String {
        val root = JSONObject()
        // The access lines are what the screen shows as "куда ушёл трафик".
        root.put(
            "log",
            JSONObject().put("loglevel", "info").put("error", logPath).put("access", logPath),
        )
        // Names come from the phone itself first: [DnsRelay] answers in
        // milliseconds, while DoH here would cross the chain for every look-up.
        // DoH stays behind it, so a name the operator blocks still resolves.
        val foreign = JSONArray().apply { ForeignDomains.matchers.forEach { put(it) } }
        root.put(
            "dns",
            JSONObject()
                .put(
                    "servers",
                    JSONArray()
                        // Foreign services are looked up over DoH through the
                        // chain: the phone's own resolver returns their Russian
                        // edge addresses, and with those the service sees Russia.
                        .put(
                            JSONObject()
                                .put("address", DNS_1)
                                .put("domains", foreign)
                                // Foreign names never fall back to the phone's
                                // resolver: it answers with Russian edge addresses.
                                .put("skipFallback", true)
                                .put("timeoutMs", 5_000),
                        )
                        .put(
                            JSONObject()
                                .put("address", DNS_2)
                                .put("domains", foreign)
                                .put("skipFallback", true)
                                .put("timeoutMs", 5_000),
                        )
                        .put(
                            JSONObject()
                                .put("address", "127.0.0.1")
                                .put("port", DnsRelay.PORT)
                                .put("timeoutMs", 1_500),
                        )
                        // A name the relay cannot answer costs these two waits in
                        // turn, so each one is kept short.
                        .put(JSONObject().put("address", DNS_1).put("timeoutMs", 2_500))
                        .put(JSONObject().put("address", DNS_2).put("timeoutMs", 2_500)),
                )
                // IPv4 only: the chain carries no IPv6, and a AAAA answer would
                // send an app into a connection that can never come up.
                .put("queryStrategy", "UseIPv4")
                // A name with its own DoH servers is answered by them alone:
                // the local relay below is only for the names of the ru list.
                .put("disableFallbackIfMatch", true)
                // A known name is answered from the cache at once, even when old.
                .put("serveStale", true)
                .put("serveExpiredTTL", 86_400)
                .put("useSystemHosts", true),
        )
        root.put(
            "inbounds",
            JSONArray()
                .put(
                    JSONObject()
                        .put("tag", "socks-in")
                        .put("listen", "127.0.0.1")
                        .put("port", SOCKS_PORT)
                        .put("protocol", "socks")
                        .put("settings", JSONObject().put("auth", "noauth").put("udp", true))
                        .put(
                            "sniffing",
                            // routeOnly keeps the real address as the target, so the
                            // name from the handshake only feeds the rules: no look-up
                            // is needed to match either the lists or the country.
                            JSONObject()
                                .put("enabled", true)
                                .put("destOverride", JSONArray().put("http").put("tls"))
                                .put("routeOnly", true),
                        ),
                )
                // The wap APN carries the operator's own HTTP proxy, and Android
                // keeps it as the app proxy while the VPN names none. Chrome would
                // then dial the wap gate directly and skip the chain. The VPN
                // points apps at this inbound instead.
                .put(
                    JSONObject()
                        .put("tag", "http-in")
                        .put("listen", "127.0.0.1")
                        .put("port", HTTP_PORT)
                        .put("protocol", "http")
                        .put("settings", JSONObject())
                        .put(
                            "sniffing",
                            JSONObject()
                                .put("enabled", true)
                                .put("destOverride", JSONArray().put("http").put("tls"))
                                .put("routeOnly", true),
                        ),
                ),
        )

        // The first outbound is the default: the plan says which profile that is.
        val outbounds = JSONArray()
        if (plan.defaultTag == TAG_RU) {
            outbounds.put(outbound(TAG_RU, plan.ruServer)).put(outbound(TAG_ABROAD, plan.abroadServer))
        } else {
            outbounds.put(outbound(TAG_ABROAD, plan.abroadServer)).put(outbound(TAG_RU, plan.ruServer))
        }
        outbounds.put(wapProxy())
        outbounds.put(JSONObject().put("tag", "direct").put("protocol", "freedom"))
        // Answers DNS queries from its own cache instead of pushing UDP into the chain.
        outbounds.put(JSONObject().put("tag", "dns-out").put("protocol", "dns"))
        outbounds.put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
        root.put("outbounds", outbounds)

        val rules = JSONArray()
        if (plan.blockAds) {
            rules.put(
                JSONObject()
                    .put("type", "field")
                    // Ads go nowhere, before any name list: the ad request fails
                    // at once and the page or the app shows itself without it.
                    .put("outboundTag", "block")
                    .put("domain", JSONArray().apply { AD_DOMAINS.forEach { put("domain:$it") } }),
            )
        }
        rules
            .put(
                JSONObject()
                    .put("type", "field")
                    .put("inboundTag", JSONArray().put("socks-in"))
                    .put("network", "udp")
                    .put("port", "53")
                    .put("outboundTag", "dns-out"),
            )
            .put(
                JSONObject()
                    .put("type", "field")
                    // QUIC cannot cross the operator's HTTP proxy at all: a drop is
                    // faster than the long stall of a dead UDP session.
                    .put("network", "udp")
                    .put("port", "443")
                    .put("outboundTag", "block"),
            )
            .put(
                JSONObject()
                    .put("type", "field")
                    .put("outboundTag", "direct")
                    .put("ip", JSONArray().apply { PRIVATE_ROUTES.forEach { put(it) } }),
            )
            .put(
                JSONObject()
                    .put("type", "field")
                    // The wap chain carries IPv4 only. A destination in IPv6 gets
                    // an immediate failure instead of a long wait on a dead path,
                    // so the app retries over IPv4 at once.
                    .put("outboundTag", "block")
                    .put("ip", JSONArray().put("::/0")),
            )
        rules.put(
            JSONObject()
                .put("type", "field")
                // Foreign services never go to the Russian profile: their names
                // and Russian edge addresses used to fall through to geoip:ru,
                // and the service then saw a Russian exit address.
                .put("outboundTag", TAG_ABROAD)
                .put("domain", JSONArray().apply { ForeignDomains.matchers.forEach { put(it) } }),
        )
        if (plan.ruDomains.isNotEmpty()) {
            rules.put(
                JSONObject()
                    .put("type", "field")
                    .put("outboundTag", TAG_RU)
                    .put("domain", JSONArray().apply { plan.ruDomains.forEach { put(it) } }),
            )
        }
        if (plan.abroadDomains.isNotEmpty()) {
            rules.put(
                JSONObject()
                    .put("type", "field")
                    .put("outboundTag", TAG_ABROAD)
                    .put("domain", JSONArray().apply { plan.abroadDomains.forEach { put(it) } }),
            )
        }
        // Country by the address itself: every host the lists do not name still
        // goes to the right profile. The name is looked up only when needed.
        rules.put(
            JSONObject()
                .put("type", "field")
                .put("outboundTag", TAG_RU)
                .put("ip", JSONArray().put("geoip:ru")),
        )
        rules.put(
            JSONObject()
                .put("type", "field")
                .put("outboundTag", TAG_ABROAD)
                .put("ip", JSONArray().put("geoip:!ru")),
        )
        root.put(
            "routing",
            // AsIs: no look-up while choosing a route. The name comes from the
            // handshake and the address comes from the app, and both are matched
            // as they are, so a page never waits for a resolution.
            JSONObject().put("domainStrategy", "AsIs").put("rules", rules),
        )
        return root.toString(2)
    }

    const val TAG_RU = "ru"
    const val TAG_ABROAD = "abroad"

    /**
     * Advertising and the counting that comes with it.
     *
     * Every name here serves ads only, so a refusal cannot take away a page or
     * a function of an app: the ad slot stays empty and the rest works. Names
     * that apps need for themselves (gstatic, yastatic, unity3d, branch.io,
     * graph.facebook.com and the like) are kept out on purpose.
     */
    private val AD_DOMAINS = listOf(
        // Google: ads, the ad exchange and the counters
        "doubleclick.net", "googleadservices.com", "googlesyndication.com",
        "googletagservices.com", "2mdn.net", "adservice.google.com",
        "google-analytics.com", "admob.com", "app-measurement.com",
        // Yandex, VK and Mail.ru
        "an.yandex.ru", "yabs.yandex.ru", "adsdk.yandex.ru", "awaps.yandex.net",
        "adfox.ru", "adfox.yandex.ru", "mc.yandex.ru", "ads.yandex.com",
        "ad.mail.ru", "r.mail.ru", "mytarget.com", "target.my.com",
        "ads.yandex.net", "yandexadexchange.net", "digitaltarget.ru",
        "ads.vk.com", "ads.vk.ru", "vkads.com", "adtilt.com",
        "appmetrica.yandex.ru",
        // Russian exchanges and teaser networks
        "adriver.ru", "smi2.ru", "smi2.net", "counter.yadro.ru",
        "directadvert.ru", "luxup.ru", "buzzoola.com", "targetix.net",
        "hybrid.ai", "hybrid.ru", "kadam.net", "soloway.ru",
        "rtb.com.ru", "adx.com.ru", "adlook.com",
        // Ad networks inside apps
        "applovin.com", "applvn.com", "unityads.unity3d.com", "ironsrc.com",
        "chartboost.com", "vungle.com", "inmobi.com", "tapjoy.com",
        "mintegral.com", "pangleglobal.com", "pangle.io", "smaato.net",
        "moloco.com", "adcolony.com", "mopub.com", "startappservice.com",
        "start.io", "fyber.com", "supersonicads.com", "smartadserver.com",
        // Exchanges
        "adnxs.com", "rubiconproject.com", "pubmatic.com", "openx.net",
        "criteo.com", "criteo.net", "taboola.com", "outbrain.com",
        "amazon-adsystem.com", "ads-twitter.com", "ads.linkedin.com",
        "adform.net", "adsrvr.org", "bidswitch.net", "casalemedia.com",
        "33across.com", "magnite.com", "yieldmo.com", "triplelift.com",
        "sharethrough.com", "teads.tv", "spotxchange.com", "springserve.com",
        "sovrn.com", "lijit.com", "gumgum.com", "innovid.com", "zemanta.com",
        // Trackers, session recorders and view counters
        "scorecardresearch.com", "quantserve.com", "histats.com",
        "statcounter.com", "gemius.pl", "gemius.ru", "stat.radar.imgsmail.ru",
        "hotjar.com", "fullstory.com", "smartlook.com", "clarity.ms",
        "mouseflow.com", "luckyorange.com", "amplitude.com", "mixpanel.com",
        "segment.io", "segment.com", "heap.io", "kissmetrics.com",
        "connect.facebook.net", "analytics.twitter.com",
        // Install tracking and crash reports
        "appsflyer.com", "adjust.com", "kochava.com", "sentry.io",
        "bugsnag.com", "crashlytics.com",
    )

    private const val DNS_1 = "https://1.1.1.1/dns-query"
    private const val DNS_2 = "https://8.8.8.8/dns-query"

    /**
     * Config for the profile check: one SOCKS inbound, the checked server as
     * the only route. It has no name lists, so everything goes through it.
     */
    fun probeConfig(logPath: String, server: Server, port: Int = PROBE_PORT): String {
        val root = JSONObject()
        root.put("log", JSONObject().put("loglevel", "info").put("error", logPath).put("access", "none"))
        // Same resolver order as the tunnel: the local relay first, then DoH
        // through the chain, so a server named by a host still resolves.
        root.put(
            "dns",
            JSONObject()
                .put(
                    "servers",
                    JSONArray()
                        .put(
                            JSONObject()
                                .put("address", "127.0.0.1")
                                .put("port", DnsRelay.PORT)
                                .put("timeoutMs", 1_500),
                        )
                        .put(JSONObject().put("address", DNS_1).put("timeoutMs", 2_500))
                        .put(JSONObject().put("address", DNS_2).put("timeoutMs", 2_500)),
                )
                .put("queryStrategy", "UseIPv4")
                .put("serveStale", true)
                .put("serveExpiredTTL", 86_400)
                .put("useSystemHosts", true),
        )
        root.put(
            "inbounds",
            JSONArray().put(
                JSONObject()
                    .put("tag", "probe-in")
                    .put("listen", "127.0.0.1")
                    .put("port", port)
                    .put("protocol", "socks")
                    .put("settings", JSONObject().put("auth", "noauth").put("udp", true)),
            ),
        )
        root.put(
            "outbounds",
            JSONArray().put(outbound(TAG_PROBE, server)).put(wapProxy()),
        )
        return root.toString(2)
    }

    private const val TAG_PROBE = "probe"

    /** The operator's own HTTP proxy: the first hop of the chain, dialled directly. */
    private fun wapProxy(): JSONObject = JSONObject()
        .put("tag", "wap")
        .put("protocol", "http")
        .put(
            "settings",
            JSONObject().put(
                "servers",
                JSONArray().put(
                    JSONObject()
                        .put("address", PROXY_HOST)
                        .put("port", PROXY_PORT)
                        .put(
                            "users",
                            JSONArray().put(
                                JSONObject().put("user", PROXY_USER).put("pass", PROXY_PASS),
                            ),
                        ),
                ),
            ),
        )
        // First hop on the real link. No fast open here: with a CONNECT proxy
        // the early data can be dropped and the connection then stalls.
        .put("streamSettings", JSONObject().put("sockopt", JSONObject().put("tcpNoDelay", true)))

    /** An outbound of any protocol, whose server connection is dialled through `wap`. */
    private fun outbound(tag: String, server: Server): JSONObject {
        val out = JSONObject()
            .put("tag", tag)
            .put("protocol", server.protocol)
            .put("settings", settings(server))
            .put(
                "streamSettings",
                // The chain: this server is reached through the wap proxy.
                stream(server).put("sockopt", sockopt()),
            )
        // One connection carries many streams, so a new site skips the wap
        // CONNECT and the TLS handshake. Vision flow carries mux itself.
        if (server.flow.isEmpty()) {
            out.put(
                "mux",
                JSONObject()
                    .put("enabled", true)
                    .put("concurrency", 8)
                    // UDP cannot cross the wap proxy; a fake mux stream would only hang.
                    .put("xudpConcurrency", 0),
            )
        }
        return out
    }

    /**
     * Socket options of the chain hop.
     *
     * The wap gate sometimes stops answering on a tunnel it has already closed.
     * Without these limits the core keeps retransmitting on such a tunnel for
     * minutes, and the application waits with it, which is what a hang looks
     * like. Now the socket is given up in about ten seconds and the next
     * request opens a new tunnel.
     */
    private fun sockopt(): JSONObject = JSONObject()
        .put("dialerProxy", "wap")
        .put("tcpNoDelay", true)
        .put("tcpUserTimeout", 8_000)
        .put("tcpKeepAliveIdle", 20)
        .put("tcpKeepAliveInterval", 5)

    private fun settings(server: Server): JSONObject = when (server.protocol) {
        "trojan" -> JSONObject().put(
            "servers",
            JSONArray().put(
                JSONObject()
                    .put("address", server.address)
                    .put("port", server.port)
                    .put("password", server.uuid)
                    .put("flow", server.flow),
            ),
        )

        "shadowsocks" -> JSONObject().put(
            "servers",
            JSONArray().put(
                JSONObject()
                    .put("address", server.address)
                    .put("port", server.port)
                    .put("method", server.encryption.ifEmpty { "aes-128-gcm" })
                    .put("password", server.uuid),
            ),
        )

        "vmess" -> vnext(
            server,
            JSONObject()
                .put("id", server.uuid)
                .put("alterId", 0)
                .put("security", server.encryption.ifEmpty { "auto" }),
        )

        else -> vnext(
            server,
            JSONObject()
                .put("id", server.uuid)
                .put("encryption", "none")
                // An empty flow means the server does not ask for XTLS.
                .also { if (server.flow.isNotEmpty()) it.put("flow", server.flow) },
        )
    }

    private fun vnext(server: Server, user: JSONObject): JSONObject = JSONObject().put(
        "vnext",
        JSONArray().put(
            JSONObject()
                .put("address", server.address)
                .put("port", server.port)
                .put("users", JSONArray().put(user)),
        ),
    )

    /** Transport and security settings, built from the link's fields. */
    private fun stream(server: Server): JSONObject {
        val network = when (server.network.lowercase()) {
            "", "tcp", "raw" -> "tcp"
            "h2" -> "http"
            // The core knows this transport as xhttp; older links call it splithttp.
            "splithttp" -> "xhttp"
            else -> server.network.lowercase()
        }
        val stream = JSONObject()
            .put("network", network)
            .put("security", server.security.ifEmpty { "none" })

        when (server.security) {
            "reality" -> stream.put(
                "realitySettings",
                JSONObject()
                    .put("serverName", server.sni.ifEmpty { server.address })
                    .put("fingerprint", server.fingerprint.ifEmpty { "chrome" })
                    .put("publicKey", server.publicKey)
                    .put("shortId", server.shortId)
                    .put("spiderX", server.spiderX.ifEmpty { "/" }),
            )

            "tls" -> stream.put(
                "tlsSettings",
                JSONObject()
                    .put("serverName", server.sni.ifEmpty { server.address })
                    .put("fingerprint", server.fingerprint.ifEmpty { "chrome" })
                    .also { tls ->
                        if (server.alpn.isNotEmpty()) {
                            tls.put("alpn", JSONArray().put(server.alpn))
                        }
                    },
            )
        }

        when (network) {
            "ws" -> stream.put(
                "wsSettings",
                JSONObject()
                    .put("path", server.path.ifEmpty { "/" })
                    // The core now wants a plain host field; the Host header is deprecated.
                    .put("host", server.host),
            )

            "grpc" -> stream.put(
                "grpcSettings",
                JSONObject()
                    .put("serviceName", server.serviceName.ifEmpty { server.path })
                    .put("multiMode", server.mode.equals("multi", ignoreCase = true)),
            )

            "httpupgrade" -> stream.put(
                "httpupgradeSettings",
                JSONObject()
                    .put("path", server.path.ifEmpty { "/" })
                    .put("host", server.host),
            )

            "http" -> stream.put(
                "httpSettings",
                JSONObject()
                    .put("path", server.path.ifEmpty { "/" })
                    .also { http ->
                        if (server.host.isNotEmpty()) http.put("host", JSONArray().put(server.host))
                    },
            )

            "xhttp" -> stream.put(
                "xhttpSettings",
                JSONObject()
                    .put("path", server.path.ifEmpty { "/" })
                    .put("host", server.host)
                    .also { xhttp ->
                        if (server.mode.isNotEmpty()) xhttp.put("mode", server.mode)
                    },
            )

            "kcp" -> stream.put(
                "kcpSettings",
                JSONObject().put(
                    "header",
                    JSONObject().put("type", server.headerType.ifEmpty { "none" }),
                ),
            )

            "tcp" -> if (server.headerType.equals("http", ignoreCase = true)) {
                // HTTP camouflage over tcp: the core needs the request path and Host.
                stream.put(
                    "tcpSettings",
                    JSONObject().put(
                        "header",
                        JSONObject()
                            .put("type", "http")
                            .put(
                                "request",
                                JSONObject()
                                    .put("path", JSONArray().put(server.path.ifEmpty { "/" }))
                                    .put(
                                        "headers",
                                        JSONObject().put(
                                            "Host",
                                            JSONArray().put(server.host.ifEmpty { server.address }),
                                        ),
                                    ),
                            ),
                    ),
                )
            }
        }
        return stream
    }
}
