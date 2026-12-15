package com.dontpanicma.wap

import android.net.Uri
import org.json.JSONObject
import java.util.Base64
import java.util.UUID

/**
 * Reads share links into [Server] values.
 *
 * A link is the only way a server gets into the list, so this parses every
 * field the core needs: protocol, security, transport and the transport's own
 * options. Unknown fields are ignored, and a link that cannot be read is
 * skipped instead of failing the whole paste.
 */
object Links {

    /** A subscription body is either plain links or base64 of them. */
    fun parseSubscription(body: String): List<Server> {
        val trimmed = body.trim()
        if (trimmed.isEmpty()) return emptyList()
        val text = if (trimmed.contains("://")) {
            trimmed
        } else {
            runCatching { String(base64(trimmed), Charsets.UTF_8) }.getOrNull() ?: trimmed
        }
        return parseAll(text)
    }

    /** Every link in a pasted text: one link per line. */
    fun parseAll(text: String): List<Server> = text
        .lineSequence()
        .map { it.trim() }
        .filter { it.isNotEmpty() }
        .mapNotNull { line -> runCatching { parse(line) }.getOrNull() }
        .filter { it.address.isNotBlank() }
        .toList()

    fun parse(text: String): Server? {
        val line = text.trim()
        return when {
            line.startsWith("vless://", ignoreCase = true) -> vless(line)
            line.startsWith("trojan://", ignoreCase = true) -> trojan(line)
            line.startsWith("vmess://", ignoreCase = true) -> vmess(line)
            line.startsWith("ss://", ignoreCase = true) -> shadowsocks(line)
            else -> null
        }
    }

    private fun vless(line: String): Server? {
        val uri = Uri.parse(line) ?: return null
        val uuid = uri.userInfo?.substringBefore(':')?.takeIf { it.isNotBlank() } ?: return null
        val host = uri.host?.takeIf { it.isNotBlank() } ?: return null
        val port = uri.port.takeIf { it > 0 } ?: 443
        val query = params(uri)
        return Server(
            id = UUID.randomUUID().toString(),
            label = name(uri).ifBlank { "VLESS $host:$port" },
            address = host,
            port = port,
            protocol = "vless",
            uuid = uuid,
            encryption = query["encryption"].orEmpty().ifEmpty { "none" },
            flow = query["flow"].orEmpty(),
            security = query["security"].orEmpty().ifEmpty { "none" },
            sni = query["sni"].orEmpty().ifEmpty { query["peer"].orEmpty() },
            alpn = query["alpn"].orEmpty(),
            fingerprint = query["fp"].orEmpty().ifEmpty { "chrome" },
            publicKey = query["pbk"].orEmpty(),
            shortId = query["sid"].orEmpty(),
            spiderX = query["spx"].orEmpty().ifEmpty { "/" },
            network = query["type"].orEmpty().ifEmpty { "tcp" },
            path = query["path"].orEmpty(),
            host = query["host"].orEmpty(),
            serviceName = query["serviceName"].orEmpty(),
            mode = query["mode"].orEmpty(),
            headerType = query["headerType"].orEmpty(),
            link = line,
        )
    }

    private fun trojan(line: String): Server? {
        val uri = Uri.parse(line) ?: return null
        val password = runCatching { Uri.decode(uri.userInfo.orEmpty()) }.getOrNull()
            ?.takeIf { it.isNotBlank() } ?: return null
        val host = uri.host?.takeIf { it.isNotBlank() } ?: return null
        val port = uri.port.takeIf { it > 0 } ?: 443
        val query = params(uri)
        return Server(
            id = UUID.randomUUID().toString(),
            label = name(uri).ifBlank { "Trojan $host:$port" },
            address = host,
            port = port,
            protocol = "trojan",
            uuid = password,
            flow = query["flow"].orEmpty(),
            security = query["security"].orEmpty().ifEmpty { "tls" },
            sni = query["sni"].orEmpty().ifEmpty { query["peer"].orEmpty() },
            alpn = query["alpn"].orEmpty(),
            fingerprint = query["fp"].orEmpty().ifEmpty { "chrome" },
            publicKey = query["pbk"].orEmpty(),
            shortId = query["sid"].orEmpty(),
            spiderX = query["spx"].orEmpty().ifEmpty { "/" },
            network = query["type"].orEmpty().ifEmpty { "tcp" },
            path = query["path"].orEmpty(),
            host = query["host"].orEmpty(),
            serviceName = query["serviceName"].orEmpty(),
            mode = query["mode"].orEmpty(),
            headerType = query["headerType"].orEmpty(),
            link = line,
        )
    }

    /** A vmess link is `vmess://` plus base64 of a small JSON object. */
    private fun vmess(line: String): Server? {
        val raw = line.removePrefix("vmess://").substringBefore('#').trim()
        val obj = JSONObject(String(base64(raw), Charsets.UTF_8))
        val host = obj.optString("add").ifBlank { return null }
        val net = obj.optString("net").ifEmpty { "tcp" }
        return Server(
            id = UUID.randomUUID().toString(),
            label = obj.optString("ps").ifBlank { "VMess $host" },
            address = host,
            port = obj.optInt("port", 443),
            protocol = "vmess",
            uuid = obj.optString("id"),
            encryption = obj.optString("scy").ifEmpty { "auto" },
            security = when (obj.optString("tls").lowercase()) {
                "tls" -> "tls"
                "reality" -> "reality"
                else -> "none"
            },
            sni = obj.optString("sni").ifEmpty { obj.optString("host") },
            alpn = obj.optString("alpn"),
            fingerprint = obj.optString("fp").ifEmpty { "chrome" },
            publicKey = obj.optString("pbk"),
            shortId = obj.optString("sid"),
            network = net,
            path = obj.optString("path"),
            host = obj.optString("host"),
            // grpc takes the path field as its service name.
            serviceName = if (net == "grpc") obj.optString("path") else "",
            headerType = obj.optString("type"),
            link = line,
        )
    }

    /** Shadowsocks keeps method and password in base64, with or without the host inside it. */
    private fun shadowsocks(line: String): Server? {
        val body = line.removePrefix("ss://").substringBefore('#').substringBefore('?')
        val decoded: String
        val rest: String
        if (body.contains('@')) {
            val user = body.substringBefore('@')
            rest = body.substringAfter('@')
            decoded = if (user.contains(':')) user else String(base64(user), Charsets.UTF_8)
        } else {
            val text = String(base64(body), Charsets.UTF_8)
            decoded = text.substringBefore('@')
            rest = text.substringAfter('@', "")
        }
        val method = decoded.substringBefore(':').takeIf { it.isNotBlank() } ?: return null
        val password = decoded.substringAfter(':', "")
        val host = rest.substringBeforeLast(':').takeIf { it.isNotBlank() } ?: return null
        val port = rest.substringAfterLast(':').toIntOrNull() ?: 443
        val query = params(Uri.parse(line))
        return Server(
            id = UUID.randomUUID().toString(),
            label = runCatching { Uri.decode(line.substringAfter('#', "")) }.getOrDefault("")
                .ifBlank { "SS $host:$port" },
            address = host.trim('[', ']'),
            port = port,
            protocol = "shadowsocks",
            uuid = password,
            encryption = method,
            security = "none",
            network = query["type"].orEmpty().ifEmpty { "tcp" },
            path = query["path"].orEmpty(),
            host = query["host"].orEmpty(),
            serviceName = query["serviceName"].orEmpty(),
            link = line,
        )
    }

    private fun name(uri: Uri): String =
        runCatching { Uri.decode(uri.fragment.orEmpty()) }.getOrDefault("").trim()

    private fun params(uri: Uri): Map<String, String> {
        val map = mutableMapOf<String, String>()
        runCatching {
            uri.queryParameterNames?.forEach { key ->
                map[key] = runCatching { uri.getQueryParameter(key) }.getOrNull().orEmpty()
            }
        }
        return map
    }

    /** base64url without padding is common in links, so both forms are tried. */
    private fun base64(text: String): ByteArray {
        val clean = text.trim().replace('-', '+').replace('_', '/').filterNot { it.isWhitespace() }
        val padded = clean + "=".repeat((4 - clean.length % 4) % 4)
        return runCatching { Base64.getDecoder().decode(padded) }
            .getOrElse { Base64.getUrlDecoder().decode(padded) }
    }
}
