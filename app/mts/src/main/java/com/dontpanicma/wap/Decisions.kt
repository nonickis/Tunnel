package com.dontpanicma.wap

import java.io.File
import java.io.RandomAccessFile

/** One destination the core has sent out, and the profile it chose. */
data class Decision(val host: String, val tag: String)

/**
 * Reads the core's own decision lines from its log.
 *
 * The core writes one line per accepted connection
 * (`accepted tcp:example.com:443 [socks-in >> abroad]`), so the screen can show
 * what really happened instead of what the lists say should happen. Only the
 * tail of the file is read: the log grows without a limit while the tunnel runs.
 */
object Decisions {

    // The core writes `accepted tcp:example.com:443 [socks-in >> abroad]`; the
    // arrow has changed between versions, so only the bracket text is fixed.
    private val line = Regex("""accepted (?:tcp|udp):(\S+) \[([^\]]+)]""")
    private val IPV6 = Regex("""^\[?([0-9a-fA-F:]+?)]?(?::\d+)?$""")

    /** Latest destination per name, newest first. */
    fun recent(logFile: File, limit: Int = 10): List<Decision> {
        val text = tail(logFile) ?: return emptyList()
        val latest = LinkedHashMap<String, String>()
        line.findAll(text).forEach { match ->
            val host = host(match.groupValues[1])
            val tag = match.groupValues[2].substringAfterLast('>').trim()
            latest.remove(host)
            latest[host] = tag
        }
        return latest.entries.toList().asReversed()
            .take(limit)
            .map { Decision(it.key, it.value) }
    }

    /** `example.com:443` to `example.com`; a bare address keeps its colons. */
    private fun host(raw: String): String {
        val value = raw.trim()
        if (value.count { it == ':' } <= 1) return value.substringBeforeLast(':')
        return IPV6.find(value)?.groupValues?.get(1) ?: value
    }

    private fun tail(file: File, bytes: Int = 96 * 1024): String? = runCatching {
        if (!file.exists()) return@runCatching null
        RandomAccessFile(file, "r").use { handle ->
            val start = (handle.length() - bytes).coerceAtLeast(0)
            handle.seek(start)
            val buffer = ByteArray((handle.length() - start).toInt())
            handle.readFully(buffer)
            String(buffer, Charsets.UTF_8)
        }
    }.getOrNull()
}
