package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.json.JSONArray
import org.json.JSONObject

/**
 * The wap chain of the Tunnel client: one server for Russian destinations, one
 * for everything else, and the operator's own proxy in front of both.
 *
 * The phone only reaches the Internet through the wap proxy of the operator:
 * its address is private to the wap APN, so the APN must be active. Every
 * server connection is dialled through that proxy, and the core then chooses
 * between the two profiles per destination.
 */
data class WapPlan(
    val ru: Profile,
    val abroad: Profile,
    val ruDomains: List<String>,
    val abroadDomains: List<String>,
    /** Ads and their counters are refused when this is on. */
    val blockAds: Boolean,
) {
    /** One line for the status card. */
    val summary: String get() = "РФ — ${ru.name}, остальное — ${abroad.name}"
}

/** Builds the core config of the chain, and the list lines of the screen. */
object WapChain {

    const val APN = "wap.mts.ru"
    const val PROXY_HOST = "192.168.193.192"
    const val PROXY_PORT = 9201
    const val PROXY_USER = "mts"
    const val PROXY_PASS = "mts"

    const val TAG_RU = "ru"
    const val TAG_ABROAD = "abroad"

    private const val DNS_1 = "https://1.1.1.1/dns-query"
    private const val DNS_2 = "https://8.8.8.8/dns-query"

    /** Local ranges stay on the device, so the LAN and the wap gate keep working. */
    private val PRIVATE_ROUTES = listOf(
        "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.168.0.0/16",
        "172.16.0.0/12", "::1/128", "fc00::/7", "fe80::/10",
    )

    /**
     * The whole core config.
     *
     * Outbound order matters: the first entry is the default, so everything the
     * name lists do not claim goes abroad. Both servers are dialled through
     * `wap`, the plain HTTP proxy of the operator.
     */
    fun config(plan: WapPlan, logPath: String, socksPort: Int, httpPort: Int = 0): String {
        val root = JSONObject()
        root.put(
            "log",
            JSONObject().put("loglevel", "info").put("error", logPath).put("access", logPath),
        )
        // Names come from the phone itself first: [WapDns] answers in
        // milliseconds, while DoH here would cross the chain for every look-up.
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
                                .put("port", WapDns.PORT)
                                .put("timeoutMs", 1_500),
                        )
                        .put(JSONObject().put("address", DNS_1).put("timeoutMs", 2_500))
                        .put(JSONObject().put("address", DNS_2).put("timeoutMs", 2_500)),
                )
                // IPv4 only: the chain carries no IPv6, and a AAAA answer would
                // send an app into a connection that can never come up.
                .put("queryStrategy", "UseIPv4")
                // A name with its own DoH servers is answered by them alone:
                // the local relay below is only for the names of the ru list.
                .put("disableFallbackIfMatch", true)
                .put("serveStale", true)
                .put("serveExpiredTTL", 86_400)
                .put("useSystemHosts", true),
        )
        val inbounds = JSONArray().put(
            JSONObject()
                .put("tag", "socks-in")
                .put("listen", "127.0.0.1")
                .put("port", socksPort)
                .put("protocol", "socks")
                .put("settings", JSONObject().put("auth", "noauth").put("udp", true))
                .put(
                    "sniffing",
                    // routeOnly keeps the real address as the target, so the
                    // name from the handshake only feeds the rules.
                    JSONObject()
                        .put("enabled", true)
                        .put("destOverride", JSONArray().put("http").put("tls"))
                        .put("routeOnly", true),
                ),
        )
        if (httpPort > 0) inbounds.put(httpInbound(httpPort))
        root.put("inbounds", inbounds)

        val outbounds = JSONArray()
            .put(outbound(TAG_ABROAD, plan.abroad))
            .put(outbound(TAG_RU, plan.ru))
            .put(wapProxy())
            .put(JSONObject().put("tag", "direct").put("protocol", "freedom"))
            .put(JSONObject().put("tag", "dns-out").put("protocol", "dns"))
            .put(JSONObject().put("tag", "block").put("protocol", "blackhole"))
        root.put("outbounds", outbounds)

        val rules = JSONArray()
        if (plan.blockAds) {
            rules.put(
                JSONObject()
                    .put("type", "field")
                    // Ads go nowhere, before any name list: the request fails at
                    // once and the page or the app shows itself without it.
                    .put("outboundTag", "block")
                    .put("domain", JSONArray().apply { Ads.DOMAINS.forEach { put("domain:$it") } }),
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
                    // The chain carries IPv4 only: an IPv6 destination fails at
                    // once and the app retries over IPv4.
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
        // goes to the right profile.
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
            JSONObject().put("domainStrategy", "AsIs").put("rules", rules),
        )
        return root.toString(2)
    }

    /**
     * Local HTTP proxy inbound for the VPN network.
     *
     * The wap APN carries the operator's own HTTP proxy, and Android keeps it as
     * the app proxy while the VPN names none. Chrome would then dial the wap
     * gate directly and skip the chain. The VPN points apps at this inbound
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
        .put("streamSettings", JSONObject().put("sockopt", JSONObject().put("tcpNoDelay", true)))

    /** An outbound of any protocol, whose server connection is dialled through `wap`. */
    private fun outbound(tag: String, profile: Profile): JSONObject {
        val out = JSONObject()
            .put("tag", tag)
            .put("protocol", profile.protocol)
            .put("settings", settings(profile))
            .put(
                "streamSettings",
                // The chain: this server is reached through the wap proxy.
                stream(profile).put("sockopt", sockopt()),
            )
        // One connection carries many streams, so a new site skips the wap
        // CONNECT and the TLS handshake. Vision flow carries mux itself.
        if (profile.flow.isEmpty()) {
            out.put(
                "mux",
                JSONObject()
                    .put("enabled", true)
                    .put("concurrency", 8)
                    // UDP cannot cross the wap proxy; a fake mux stream would hang.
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

    private fun settings(profile: Profile): JSONObject = when (profile.protocol) {
        "trojan" -> JSONObject().put(
            "servers",
            JSONArray().put(
                JSONObject()
                    .put("address", profile.server)
                    .put("port", profile.port)
                    .put("password", profile.password.ifEmpty { profile.uuid })
                    .also { if (profile.flow.isNotEmpty()) it.put("flow", profile.flow) },
            ),
        )

        "shadowsocks" -> JSONObject().put(
            "servers",
            JSONArray().put(
                JSONObject()
                    .put("address", profile.server)
                    .put("port", profile.port)
                    .put("method", profile.method.ifEmpty { "aes-128-gcm" })
                    .put("password", profile.password.ifEmpty { profile.uuid }),
            ),
        )

        "vmess" -> vnext(
            profile,
            JSONObject()
                .put("id", profile.uuid)
                .put("alterId", profile.alterId)
                .put("security", profile.vmessSecurity.ifEmpty { "auto" }),
        )

        else -> vnext(
            profile,
            JSONObject()
                .put("id", profile.uuid)
                .put("encryption", "none")
                // An empty flow means the server does not ask for XTLS.
                .also { if (profile.flow.isNotEmpty()) it.put("flow", profile.flow) },
        )
    }

    private fun vnext(profile: Profile, user: JSONObject): JSONObject = JSONObject().put(
        "vnext",
        JSONArray().put(
            JSONObject()
                .put("address", profile.server)
                .put("port", profile.port)
                .put("users", JSONArray().put(user)),
        ),
    )

    /** Transport and security settings, built from the profile. */
    private fun stream(profile: Profile): JSONObject {
        val network = when (val raw = profile.transport.lowercase()) {
            "", "tcp", "raw" -> "tcp"
            "websocket" -> "ws"
            "gun" -> "grpc"
            "h2" -> "http"
            "splithttp" -> "xhttp"
            "mkcp" -> "kcp"
            else -> raw
        }
        val stream = JSONObject()
            .put("network", network)
            .put("security", profile.security.ifEmpty { "none" })

        val host = profile.host.ifEmpty { profile.sni }
        when (profile.security.lowercase()) {
            "reality" -> stream.put(
                "realitySettings",
                JSONObject()
                    .put("serverName", profile.sni.ifEmpty { profile.server })
                    .put("fingerprint", profile.fingerprint.ifEmpty { "chrome" })
                    .put("publicKey", profile.publicKey)
                    .put("shortId", profile.shortId)
                    .put("spiderX", profile.spiderX.ifEmpty { "/" }),
            )

            "tls" -> stream.put(
                "tlsSettings",
                JSONObject()
                    .put("serverName", profile.sni.ifEmpty { profile.server })
                    .put("fingerprint", profile.fingerprint.ifEmpty { "chrome" })
                    .also { tls ->
                        if (profile.alpn.isNotEmpty()) tls.put("alpn", JSONArray(profile.alpn))
                    },
            )
        }

        when (network) {
            "ws" -> stream.put(
                "wsSettings",
                JSONObject()
                    .put("path", profile.path.ifEmpty { "/" })
                    // The core wants a plain host field; the Host header is deprecated.
                    .put("host", host),
            )

            "grpc" -> stream.put(
                "grpcSettings",
                JSONObject()
                    .put("serviceName", profile.serviceName.ifEmpty { profile.path })
                    .put("multiMode", profile.mode.equals("multi", ignoreCase = true)),
            )

            "httpupgrade" -> stream.put(
                "httpupgradeSettings",
                JSONObject()
                    .put("path", profile.path.ifEmpty { "/" })
                    .put("host", host),
            )

            "http" -> stream.put(
                "httpSettings",
                JSONObject()
                    .put("path", profile.path.ifEmpty { "/" })
                    .also { http ->
                        if (host.isNotEmpty()) http.put("host", JSONArray().put(host))
                    },
            )

            "xhttp" -> stream.put(
                "xhttpSettings",
                JSONObject()
                    .put("path", profile.path.ifEmpty { "/" })
                    .put("host", host)
                    .also { xhttp ->
                        if (profile.mode.isNotEmpty()) xhttp.put("mode", profile.mode)
                    },
            )

            "kcp" -> stream.put(
                "kcpSettings",
                JSONObject().put(
                    "header",
                    JSONObject().put("type", profile.headerType.ifEmpty { "none" }),
                ),
            )

            "tcp" -> if (profile.headerType.equals("http", ignoreCase = true)) {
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
        return stream
    }
}

/**
 * The two servers of the chain and the two name lists, stored on the device.
 *
 * A change applies on the next connect, the same as a server change. A list
 * line is either a bare name (`example.com`, which also covers its subdomains)
 * or a core matcher the user typed in full (`regexp:`, `full:`, `domain:`).
 */
class WapRouting(context: Context) {

    private val prefs = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)

    var ruId by mutableStateOf(prefs.getString(KEY_RU, null).orEmpty())
        private set

    var abroadId by mutableStateOf(prefs.getString(KEY_ABROAD, null).orEmpty())
        private set

    var ruText by mutableStateOf(prefs.getString(KEY_RU_DOMAINS, null) ?: DEFAULT_RU)
        private set

    var abroadText by mutableStateOf(prefs.getString(KEY_ABROAD_DOMAINS, null) ?: DEFAULT_ABROAD)
        private set

    fun chooseRu(id: String) {
        ruId = id
        prefs.edit().putString(KEY_RU, id).apply()
    }

    fun chooseAbroad(id: String) {
        abroadId = id
        prefs.edit().putString(KEY_ABROAD, id).apply()
    }

    fun saveRu(text: String) {
        ruText = text
        prefs.edit().putString(KEY_RU_DOMAINS, text).apply()
    }

    fun saveAbroad(text: String) {
        abroadText = text
        prefs.edit().putString(KEY_ABROAD_DOMAINS, text).apply()
    }

    /**
     * The plan of the chain, or null when no server of this mode is stored.
     * The first profile is the Russian one, so a fresh install can connect
     * after one import; the second profile goes abroad when it exists.
     */
    fun plan(repository: ProfileRepository, ads: Ads): WapPlan? {
        val list = servers(repository)
        if (list.isEmpty()) return null
        val ru = list.firstOrNull { it.id == ruId } ?: list.first()
        val abroad = list.firstOrNull { it.id == abroadId }
            ?: list.firstOrNull { it.id != ru.id }
            ?: ru
        return WapPlan(
            ru = ru,
            abroad = abroad,
            ruDomains = matchers(ruText),
            abroadDomains = matchers(abroadText),
            blockAds = ads.enabled,
        )
    }

    /**
     * The servers of the chain.
     *
     * A chain server is an ordinary tunnel server, so while the wap list is
     * empty the servers of the Tunnel mode are used: the owner does not have to
     * import the same links a second time.
     */
    fun servers(repository: ProfileRepository): List<Profile> =
        repository.profilesOf(ClientKind.WAP).ifEmpty { repository.profilesOf(ClientKind.VPN) }

    /** True when the chain runs on the servers of the Tunnel mode. */
    fun borrowed(repository: ProfileRepository): Boolean =
        repository.profilesOf(ClientKind.WAP).isEmpty() &&
            repository.profilesOf(ClientKind.VPN).isNotEmpty()

    /**
     * Text lines to core matchers.
     *
     * A dot inside a pattern is written as `[.]`: the core's config parser
     * refuses a backslash inside a string.
     */
    fun matchers(text: String): List<String> = text.lineSequence()
        .map { it.trim() }
        .filter { it.isNotEmpty() && !it.startsWith("#") }
        .map { line ->
            when {
                line.startsWith("domain:") || line.startsWith("full:") || line.startsWith("regexp:") -> line
                else -> "domain:$line"
            }
        }
        .toList()

    private companion object {
        const val NAME = "wap_routing"
        const val KEY_RU = "ru_server"
        const val KEY_ABROAD = "abroad_server"
        const val KEY_RU_DOMAINS = "ru_domains"
        const val KEY_ABROAD_DOMAINS = "abroad_domains"

        val DEFAULT_RU = """
            regexp:^.+[.]ru$
            regexp:^.+[.]su$
            regexp:^.+[.]xn--p1ai$
            mail.ru
            vk.com
            vk-cdn.me
            userapi.com
            yandex.net
            yastatic.net
            avito.ru
            ozon.ru
            wildberries.ru
        """.trimIndent()

        val DEFAULT_ABROAD = """
            google.com
            googleapis.com
            googleusercontent.com
            youtube.com
            youtu.be
            googlevideo.com
            gstatic.com
            ytimg.com
            ggpht.com
            telegram.org
            t.me
            instagram.com
            facebook.com
            fbcdn.net
            whatsapp.com
            whatsapp.net
            x.com
            discord.com
            openai.com
            chatgpt.com
            github.com
            netflix.com
            spotify.com
        """.trimIndent()
    }
}
