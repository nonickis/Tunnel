package com.dontpanicma.cfpicker.data

import android.net.Uri
import android.util.Base64
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.UUID

/**
 * Turns share links and subscription bodies into [Profile]s.
 *
 * Covers the schemes the Xray core can actually run: VLESS, VMess, Trojan,
 * Shadowsocks, SOCKS and HTTP proxies, each with TCP/WS/gRPC/HTTP/HTTPUpgrade/
 * XHTTP/mKCP/QUIC transports and none/TLS/REALITY security. Schemes that need a
 * different core (hysteria2, tuic, wireguard) are reported as skipped instead of
 * being silently dropped.
 */
object ShareLinks {

    data class Batch(val profiles: List<Profile>, val skipped: List<String>) {
        val isEmpty: Boolean get() = profiles.isEmpty() && skipped.isEmpty()
    }

    private sealed interface Line {
        class Ok(val profile: Profile) : Line
        class Skip(val reason: String) : Line
    }

    /** Parses a pasted block: one link per line, or a base64 subscription body. */
    fun parse(text: String): Batch {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return Batch(emptyList(), emptyList())

        val body = if (trimmed.contains("://")) trimmed else (decodeBase64(trimmed) ?: trimmed)
        val profiles = mutableListOf<Profile>()
        val skipped = mutableListOf<String>()

        body.split('\n', '\r')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .forEach { line ->
                when (val parsed = parseLine(line)) {
                    is Line.Ok -> profiles += parsed.profile
                    is Line.Skip -> skipped += parsed.reason
                }
            }
        return Batch(profiles, skipped)
    }

    private fun parseLine(line: String): Line {
        val lower = line.lowercase()
        return when {
            lower.startsWith("vless://") -> parseVless(line)
            lower.startsWith("vmess://") -> parseVmess(line)
            lower.startsWith("trojan://") -> parseTrojan(line)
            lower.startsWith("ss://") -> parseShadowsocks(line)
            lower.startsWith("socks://") || lower.startsWith("socks5://") -> parseSocks(line)
            lower.startsWith("http://") || lower.startsWith("https://") -> parseHttpProxy(line)
            lower.startsWith("hysteria2://") || lower.startsWith("hy2://") ||
                lower.startsWith("tuic://") || lower.startsWith("wireguard://") ||
                lower.startsWith("wg://") ->
                Line.Skip("${line.substringBefore("://")}: нужен другой движок, Xray такое не запускает")
            else -> Line.Skip("неизвестная ссылка: ${line.take(24)}")
        }
    }

    // ---------------------------------------------------------------- vless

    private fun parseVless(line: String): Line {
        val uri = runCatching { Uri.parse(line) }.getOrNull()
            ?: return Line.Skip("vless: ссылка не разобрана")
        val uuid = uri.userInfo?.takeIf { it.isNotEmpty() }
            ?: return Line.Skip("vless: нет UUID")
        val server = uri.host?.takeIf { it.isNotEmpty() }
            ?: return Line.Skip("vless: нет адреса сервера")
        val port = uri.port.takeIf { it > 0 } ?: 443
        val q = Query(uri)

        return Line.Ok(
            Profile(
                id = UUID.randomUUID().toString(),
                name = fallbackName(uri, "VLESS $server:$port"),
                protocol = "vless",
                server = server,
                port = port,
                uuid = uuid,
                flow = q.str("flow"),
                encryption = q.str("encryption", "none").ifEmpty { "none" },
                security = q.str("security", "none").lowercase(),
                sni = q.str("sni").ifEmpty { q.str("peer") },
                alpn = q.list("alpn"),
                fingerprint = q.str("fp"),
                publicKey = q.str("pbk"),
                shortId = q.str("sid"),
                spiderX = q.str("spx"),
                allowInsecure = q.bool("allowInsecure"),
                transport = q.str("type", "tcp").lowercase().ifEmpty { "tcp" },
                path = q.str("path"),
                host = q.str("host"),
                serviceName = q.str("serviceName"),
                mode = q.str("mode"),
                extra = q.str("extra"),
                headerType = q.str("headerType"),
                seed = q.str("seed"),
                quicSecurity = q.str("quicSecurity"),
                quicKey = q.str("key"),
                raw = line,
            ),
        )
    }

    // ---------------------------------------------------------------- vmess

    private fun parseVmess(line: String): Line {
        val payload = line.substringAfter("vmess://").substringBefore('#')
        val json = decodeBase64(payload) ?: return Line.Skip("vmess: base64 не разобран")
        val obj = runCatching { JSONObject(json) }.getOrNull()
            ?: return Line.Skip("vmess: некорректный JSON внутри ссылки")

        val server = obj.optString("add").ifEmpty { return Line.Skip("vmess: нет адреса сервера") }
        val port = obj.optString("port").toIntOrNull() ?: obj.optInt("port", 443)
        val id = obj.optString("id").ifEmpty { return Line.Skip("vmess: нет id") }
        val tls = obj.optString("tls").lowercase()
        val transport = obj.optString("net", "tcp").lowercase().ifEmpty { "tcp" }

        return Line.Ok(
            Profile(
                id = UUID.randomUUID().toString(),
                name = obj.optString("ps").ifEmpty { "VMess $server:$port" },
                protocol = "vmess",
                server = server,
                port = if (port > 0) port else 443,
                uuid = id,
                alterId = obj.optString("aid").toIntOrNull() ?: 0,
                vmessSecurity = obj.optString("scy", "auto").ifEmpty { "auto" },
                security = if (tls == "tls" || tls == "reality") tls else "none",
                sni = obj.optString("sni").ifEmpty { obj.optString("host") },
                alpn = obj.optString("alpn").split(',').map { it.trim() }.filter { it.isNotEmpty() },
                fingerprint = obj.optString("fp"),
                transport = transport,
                path = obj.optString("path"),
                host = obj.optString("host"),
                serviceName = if (transport == "grpc" || transport == "gun") obj.optString("path") else "",
                headerType = obj.optString("type"),
                mode = obj.optString("type"),
                raw = line,
            ),
        )
    }

    // --------------------------------------------------------------- trojan

    private fun parseTrojan(line: String): Line {
        val uri = runCatching { Uri.parse(line) }.getOrNull()
            ?: return Line.Skip("trojan: ссылка не разобрана")
        val password = uri.userInfo?.takeIf { it.isNotEmpty() }
            ?: return Line.Skip("trojan: нет пароля")
        val server = uri.host?.takeIf { it.isNotEmpty() }
            ?: return Line.Skip("trojan: нет адреса сервера")
        val q = Query(uri)

        return Line.Ok(
            Profile(
                id = UUID.randomUUID().toString(),
                name = fallbackName(uri, "Trojan $server:${uri.port}"),
                protocol = "trojan",
                server = server,
                port = uri.port.takeIf { it > 0 } ?: 443,
                password = password,
                flow = q.str("flow"),
                security = q.str("security", "tls").lowercase().ifEmpty { "tls" },
                sni = q.str("sni").ifEmpty { q.str("peer") },
                alpn = q.list("alpn"),
                fingerprint = q.str("fp"),
                publicKey = q.str("pbk"),
                shortId = q.str("sid"),
                spiderX = q.str("spx"),
                allowInsecure = q.bool("allowInsecure"),
                transport = q.str("type", "tcp").lowercase().ifEmpty { "tcp" },
                path = q.str("path"),
                host = q.str("host"),
                serviceName = q.str("serviceName"),
                mode = q.str("mode"),
                extra = q.str("extra"),
                headerType = q.str("headerType"),
                seed = q.str("seed"),
                raw = line,
            ),
        )
    }

    // ---------------------------------------------------------- shadowsocks

    private fun parseShadowsocks(line: String): Line {
        var body = line.substringAfter("ss://")
        val fragment = if (body.contains('#')) body.substringAfter('#') else ""
        body = body.substringBefore('#')
        val query = if (body.contains('?')) body.substringAfter('?') else ""
        body = body.substringBefore('?')

        val pluginValue = query.split('&')
            .map { it.substringBefore('=') to it.substringAfter('=', "") }
            .firstOrNull { it.first == "plugin" }?.second
            ?.let { runCatching { java.net.URLDecoder.decode(it, "UTF-8") }.getOrDefault(it) }
            .orEmpty()
        if (pluginValue.isNotEmpty() && pluginValue != "none") {
            return Line.Skip("ss: плагин «$pluginValue» требует внешнего бинарника")
        }

        val credentials: String
        val hostPort: String
        if (body.contains('@')) {
            val userInfo = body.substringBeforeLast('@')
            hostPort = body.substringAfterLast('@')
            // SIP002 puts base64(method:password) in the userinfo, older links put it raw.
            credentials = decodeBase64(userInfo)?.takeIf { it.contains(':') } ?: userInfo
        } else {
            val decoded = decodeBase64(body) ?: return Line.Skip("ss: base64 не разобран")
            val at = decoded.lastIndexOf('@')
            if (at <= 0) return Line.Skip("ss: нет разделителя между паролем и сервером")
            credentials = decoded.substring(0, at)
            hostPort = decoded.substring(at + 1)
        }

        val (server, port) = splitHostPort(hostPort) ?: return Line.Skip("ss: нет адреса сервера")
        val method = credentials.substringBefore(':', "")
        val password = credentials.substringAfter(':', "")
        if (method.isEmpty() || password.isEmpty()) return Line.Skip("ss: нет метода или пароля")

        val name = runCatching { java.net.URLDecoder.decode(fragment, "UTF-8") }
            .getOrDefault(fragment)
            .ifEmpty { "Shadowsocks $server:$port" }

        return Line.Ok(
            Profile(
                id = UUID.randomUUID().toString(),
                name = name,
                protocol = "shadowsocks",
                server = server,
                port = port,
                method = method,
                password = password,
                raw = line,
            ),
        )
    }

    // --------------------------------------------------------------- socks

    private fun parseSocks(line: String): Line {
        val uri = runCatching { Uri.parse(line) }.getOrNull()
            ?: return Line.Skip("socks: ссылка не разобрана")
        val server = uri.host?.takeIf { it.isNotEmpty() }
            ?: return Line.Skip("socks: нет адреса сервера")
        val port = uri.port.takeIf { it > 0 } ?: 1080
        val userInfo = uri.userInfo.orEmpty()
        val credentials = decodeBase64(userInfo)?.takeIf { it.contains(':') } ?: userInfo

        return Line.Ok(
            Profile(
                id = UUID.randomUUID().toString(),
                name = fallbackName(uri, "SOCKS $server:$port"),
                protocol = "socks",
                server = server,
                port = port,
                username = credentials.substringBefore(':', ""),
                password = credentials.substringAfter(':', ""),
                raw = line,
            ),
        )
    }

    // ---------------------------------------------------------------- http

    private fun parseHttpProxy(line: String): Line {
        val uri = runCatching { Uri.parse(line) }.getOrNull()
            ?: return Line.Skip("http: ссылка не разобрана")
        val server = uri.host?.takeIf { it.isNotEmpty() } ?: return Line.Skip("http: нет адреса")
        // A plain web URL is not a proxy entry.
        if (!line.contains('@') && uri.port <= 0) return Line.Skip("http: это обычный URL, не прокси")
        val port = uri.port.takeIf { it > 0 } ?: 8080
        val credentials = decodeBase64(uri.userInfo.orEmpty())?.takeIf { it.contains(':') }
            ?: uri.userInfo.orEmpty()

        return Line.Ok(
            Profile(
                id = UUID.randomUUID().toString(),
                name = fallbackName(uri, "HTTP $server:$port"),
                protocol = "http",
                server = server,
                port = port,
                username = credentials.substringBefore(':', ""),
                password = credentials.substringAfter(':', ""),
                security = if (uri.scheme.equals("https", true)) "tls" else "none",
                sni = uri.host.orEmpty(),
                raw = line,
            ),
        )
    }

    // -------------------------------------------------------------- helpers

    private fun fallbackName(uri: Uri, fallback: String): String =
        (uri.fragment ?: "").ifEmpty { fallback }

    private fun splitHostPort(value: String): Pair<String, Int>? {
        val trimmed = value.trim().trimEnd('/')
        if (trimmed.isEmpty()) return null
        if (trimmed.startsWith("[")) {
            val end = trimmed.indexOf(']')
            if (end < 0) return null
            val host = trimmed.substring(1, end)
            val port = trimmed.substring(end + 1).removePrefix(":").toIntOrNull() ?: return null
            return host to port
        }
        val idx = trimmed.lastIndexOf(':')
        if (idx <= 0) return null
        val host = trimmed.substring(0, idx)
        val port = trimmed.substring(idx + 1).toIntOrNull() ?: return null
        return host to port
    }

    /** Base64 in any of the shapes subscriptions use, including URL-safe and unpadded. */
    fun decodeBase64(value: String): String? {
        val cleaned = value.trim().replace("\n", "").replace("\r", "").replace(" ", "")
        if (cleaned.isEmpty()) return null
        val variants = intArrayOf(
            Base64.NO_WRAP,
            Base64.URL_SAFE or Base64.NO_WRAP,
            Base64.NO_WRAP or Base64.NO_PADDING,
            Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING,
        )
        for (flags in variants) {
            val bytes = runCatching { Base64.decode(cleaned, flags) }.getOrNull() ?: continue
            if (bytes.isEmpty()) continue
            val text = String(bytes, StandardCharsets.UTF_8)
            if (text.all { it.code in 32..126 || it == '\n' || it == '\r' || it == '\t' }) return text
        }
        return null
    }

    private class Query(private val uri: Uri) {
        fun str(key: String, default: String = ""): String =
            uri.getQueryParameter(key)?.takeIf { it.isNotEmpty() } ?: default

        fun list(key: String): List<String> =
            str(key).split(',').map { it.trim() }.filter { it.isNotEmpty() }

        fun bool(key: String): Boolean = when (str(key).lowercase()) {
            "1", "true", "yes" -> true
            else -> false
        }
    }
}
