package com.dontpanicma.cfpicker.data

import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.util.Base64
import java.util.zip.GZIPInputStream
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Plain HTTP(S) GET through the operator's wap proxy.
 *
 * The wap APN has no direct route to the Internet: the only way out is the
 * operator's HTTP proxy, which asks for a login. So a subscription link in
 * WAP mode is fetched here and not by the platform HTTP client.
 */
object WapHttp {

    data class Response(val code: Int, val body: String, val error: String) {
        val ok: Boolean get() = error.isEmpty() && code in 200..299
    }

    fun get(
        url: String,
        headers: Map<String, String> = emptyMap(),
        connectTimeoutMs: Int = 15_000,
        readTimeoutMs: Int = 20_000,
        redirects: Int = 3,
    ): Response {
        val clean = url.trim()
        val uri = runCatching { URI(clean) }.getOrNull()
            ?: return Response(0, "", "неверная ссылка")
        val scheme = uri.scheme?.lowercase().orEmpty()
        if (scheme != "http" && scheme != "https") {
            return Response(0, "", "нужна ссылка http:// или https://")
        }
        val host = uri.host?.takeIf { it.isNotBlank() }
            ?: return Response(0, "", "в ссылке нет хоста")
        val port = if (uri.port > 0) uri.port else if (scheme == "https") 443 else 80
        val path = buildString {
            append(uri.rawPath?.ifEmpty { "/" } ?: "/")
            uri.rawQuery?.let { append('?').append(it) }
        }
        return try {
            val raw = exchange(scheme, host, port, path, headers, connectTimeoutMs, readTimeoutMs)
            if (raw.error.isNotEmpty()) return Response(raw.code, raw.body, raw.error)
            val location = raw.location
            if (raw.code in 300..399 && !location.isNullOrEmpty() && redirects > 0) {
                val next = runCatching { URI(clean).resolve(location).toString() }.getOrNull()
                if (next != null) {
                    return get(next, headers, connectTimeoutMs, readTimeoutMs, redirects - 1)
                }
            }
            Response(raw.code, raw.body, raw.error)
        } catch (error: Throwable) {
            Response(0, "", "${error.javaClass.simpleName} ${error.message.orEmpty()}".trim())
        }
    }

    private data class Raw(
        val code: Int,
        val body: String,
        val error: String,
        val location: String? = null,
    )

    private fun exchange(
        scheme: String,
        host: String,
        port: Int,
        path: String,
        headers: Map<String, String>,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
    ): Raw {
        Socket().use { proxySocket ->
            proxySocket.soTimeout = readTimeoutMs
            proxySocket.connect(InetSocketAddress(WapChain.PROXY_HOST, WapChain.PROXY_PORT), connectTimeoutMs)
            val auth = Base64.getEncoder().encodeToString(
                "${WapChain.PROXY_USER}:${WapChain.PROXY_PASS}".toByteArray(Charsets.UTF_8),
            )
            val hostHeader = if ((scheme == "https" && port == 443) || (scheme == "http" && port == 80)) {
                host
            } else {
                "$host:$port"
            }
            if (scheme == "https") {
                val connect = buildString {
                    append("CONNECT $host:$port HTTP/1.1\r\n")
                    append("Host: $host:$port\r\n")
                    append("Proxy-Authorization: Basic $auth\r\n")
                    append("Proxy-Connection: Keep-Alive\r\n\r\n")
                }
                proxySocket.getOutputStream().apply {
                    write(connect.toByteArray(Charsets.ISO_8859_1))
                    flush()
                }
                val head = readHead(proxySocket.getInputStream())
                    ?: return Raw(0, "", "прокси закрыл соединение")
                val code = statusCode(head)
                if (code !in 200..299) return Raw(code, "", "прокси ответил $code")
                val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(proxySocket, host, port, true) as SSLSocket
                ssl.use { socket ->
                    socket.soTimeout = readTimeoutMs
                    if (!isIpLiteral(host)) {
                        runCatching {
                            socket.sslParameters = socket.sslParameters.apply {
                                serverNames = listOf(SNIHostName(host))
                            }
                        }
                    }
                    socket.startHandshake()
                    val request = buildString {
                        append("GET $path HTTP/1.1\r\n")
                        append("Host: $hostHeader\r\n")
                        append(commonHeaders(headers))
                        append("\r\n")
                    }
                    socket.getOutputStream().apply {
                        write(request.toByteArray(Charsets.ISO_8859_1))
                        flush()
                    }
                    return readResponse(BufferedInputStream(socket.getInputStream()))
                }
            } else {
                val target = "http://$hostHeader$path"
                val request = buildString {
                    append("GET $target HTTP/1.1\r\n")
                    append("Host: $hostHeader\r\n")
                    append("Proxy-Authorization: Basic $auth\r\n")
                    append("Proxy-Connection: close\r\n")
                    append(commonHeaders(headers))
                    append("\r\n")
                }
                proxySocket.getOutputStream().apply {
                    write(request.toByteArray(Charsets.ISO_8859_1))
                    flush()
                }
                return readResponse(BufferedInputStream(proxySocket.getInputStream()))
            }
        }
    }

    private fun commonHeaders(headers: Map<String, String>): String = buildString {
        append("User-Agent: CFPicker/0.2 (Android)\r\n")
        append("Accept: */*\r\n")
        append("Accept-Encoding: identity\r\n")
        append("Connection: close\r\n")
        headers.forEach { (name, value) ->
            if (name.isNotBlank()) append(name).append(": ").append(value).append("\r\n")
        }
    }

    private fun readResponse(input: InputStream): Raw {
        val head = readHead(input) ?: return Raw(0, "", "сервер закрыл соединение")
        val code = statusCode(head)
        if (code == 0) return Raw(0, "", "непонятный ответ сервера")
        val headers = headerMap(head)
        val location = headers["location"]
        if (code in 300..399 && !location.isNullOrEmpty()) {
            return Raw(code, "", "", location)
        }
        val transfer = headers["transfer-encoding"].orEmpty().lowercase()
        val length = headers["content-length"]?.trim()?.toLongOrNull()
        val bytes = when {
            "chunked" in transfer -> readChunked(input)
            length != null && length >= 0 -> readFixed(input, length.toInt())
            else -> input.readBytes()
        }
        val body = if ("gzip" in headers["content-encoding"].orEmpty().lowercase()) {
            runCatching {
                GZIPInputStream(ByteArrayInputStream(bytes)).use { String(it.readBytes(), Charsets.UTF_8) }
            }.getOrElse { String(bytes, Charsets.UTF_8) }
        } else {
            String(bytes, Charsets.UTF_8)
        }
        return Raw(code, body, "")
    }

    private fun readHead(input: InputStream): String? {
        val buffer = ByteArrayOutputStream()
        var matched = 0
        while (true) {
            val b = input.read()
            if (b < 0) break
            buffer.write(b)
            matched = when {
                b == 13 && (matched == 0 || matched == 2) -> matched + 1
                b == 10 && (matched == 1 || matched == 3) -> matched + 1
                b == 13 -> 1
                else -> 0
            }
            if (matched == 4) break
        }
        val bytes = buffer.toByteArray()
        if (bytes.isEmpty()) return null
        return String(bytes, Charsets.ISO_8859_1)
    }

    private fun statusCode(head: String): Int =
        head.lineSequence().firstOrNull()
            ?.trim()
            ?.split(Regex("\\s+"))
            ?.getOrNull(1)
            ?.toIntOrNull()
            ?: 0

    private fun headerMap(head: String): Map<String, String> {
        val map = mutableMapOf<String, String>()
        head.lineSequence().drop(1).forEach { line ->
            val idx = line.indexOf(':')
            if (idx > 0) {
                val key = line.substring(0, idx).trim().lowercase()
                val value = line.substring(idx + 1).trim()
                map[key] = map[key]?.let { "$it, $value" } ?: value
            }
        }
        return map
    }

    private fun readFixed(input: InputStream, count: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var left = count
        while (left > 0) {
            val read = input.read(buffer, 0, minOf(buffer.size, left))
            if (read < 0) break
            out.write(buffer, 0, read)
            left -= read
        }
        return out.toByteArray()
    }

    private fun readChunked(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        while (true) {
            val line = readLine(input) ?: break
            val size = line.substringBefore(';').trim().toIntOrNull(16) ?: break
            if (size <= 0) {
                while (true) {
                    val trailer = readLine(input) ?: break
                    if (trailer.isEmpty()) break
                }
                break
            }
            out.write(readFixed(input, size))
            readLine(input)
        }
        return out.toByteArray()
    }

    private fun readLine(input: InputStream): String? {
        val out = ByteArrayOutputStream()
        var sawAny = false
        while (true) {
            val b = input.read()
            if (b < 0) return if (sawAny) String(out.toByteArray(), Charsets.ISO_8859_1) else null
            sawAny = true
            if (b == 10) break
            if (b != 13) out.write(b)
        }
        return String(out.toByteArray(), Charsets.ISO_8859_1)
    }

    private fun isIpLiteral(host: String): Boolean =
        host.contains(':') || host.matches(Regex("\\d{1,3}(\\.\\d{1,3}){3}"))
}
