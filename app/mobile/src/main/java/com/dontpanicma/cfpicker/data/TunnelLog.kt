package com.dontpanicma.cfpicker.data

import android.content.Context
import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Why the picker tunnel died, written down as plain text.
 *
 * Only the picker writes here: the normal client and the wap chain keep their
 * own behaviour and create no extra file. Every line starts with a time, so a
 * drop at minute five can be matched with the watchdog, the rotation and the
 * lines the core printed at that moment.
 *
 * The file is capped: when it passes [MAX_BYTES] the older half is dropped, so
 * the newest drop always fits.
 */
class TunnelLog private constructor(context: Context) {

    /** One parsed log line for the UI: time of day, event and its detail. */
    data class Entry(val time: String, val event: String, val detail: String)

    private val app = context.applicationContext
    private val file = File(app.filesDir, FILE_NAME)
    private val lock = Any()
    private val clock = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)

    /** Newest line, shown in the UI. Kept as state so the card refreshes itself. */
    var lastLine by mutableStateOf("")
        private set

    /** Newest events first, kept as state so the main-screen log refreshes itself. */
    var recent by mutableStateOf<List<Entry>>(emptyList())
        private set

    init {
        recent = readRecent()
    }

    /** False for the normal client and the wap chain: they do not log. */
    private val picker: Boolean
        get() = runCatching { ModeStore(app).client == ClientKind.PICKER }.getOrDefault(false)

    /** One event. Ignored outside the picker mode. */
    fun note(event: String, detail: String = "") {
        if (!picker) return
        val line = if (detail.isEmpty()) event else "$event · $detail"
        val stamp = Date()
        val time = SimpleDateFormat("HH:mm:ss", Locale.US).format(stamp)
        synchronized(lock) {
            runCatching {
                if (file.length() > MAX_BYTES) trim()
                file.appendText("${clock.format(stamp)}  $line\n")
            }
        }
        lastLine = line
        recent = (listOf(Entry(time, event, detail)) + recent).take(RECENT_MAX)
    }

    /** Last lines of the file parsed back for the UI, newest first. */
    private fun readRecent(): List<Entry> = synchronized(lock) {
        val text = runCatching { file.readText() }.getOrDefault("")
        text.lineSequence()
            .mapNotNull { parseLine(it) }
            .toList()
            .takeLast(RECENT_MAX)
            .reversed()
    }

    private fun parseLine(raw: String): Entry? {
        val line = raw.trimEnd()
        if (line.length < 22) return null
        // "yyyy-MM-dd HH:mm:ss  event · detail"
        val time = line.substring(11, 19)
        val rest = line.substring(21)
        val event = rest.substringBefore(" · ")
        val detail = rest.substringAfter(" · ", "")
        if (event.isBlank()) return null
        return Entry(time, event, detail)
    }

    /** Drops the older half so the file never grows without a limit. */
    private fun trim() {
        val text = file.readText()
        val keep = text.takeLast(KEEP_CHARS)
        file.writeText(keep.substringAfter('\n', keep))
    }

    /** Human size of the file, for the UI. */
    fun sizeText(): String {
        val bytes = file.length()
        return when {
            bytes >= 1024 * 1024 -> "${bytes / (1024 * 1024)} МБ"
            bytes >= 1024 -> "${bytes / 1024} КБ"
            else -> "$bytes Б"
        }
    }

    /** The whole log with a header: what the exported file holds. */
    fun snapshot(): String {
        val body = synchronized(lock) {
            runCatching { file.readText() }.getOrDefault("")
        }
        return buildString {
            appendLine("CF Picker — лог соединения, режим Picker")
            appendLine("снят: ${clock.format(Date())}")
            appendLine("устройство: ${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})")
            appendLine("приложение: ${versionName()}")
            appendLine("часы устройства: ${android.os.SystemClock.elapsedRealtime() / 1000} с с загрузки")
            appendLine()
            if (body.isBlank()) appendLine("(пусто)") else append(body)
        }
    }

    /** Writes the log as a txt file in the cache and returns it for sharing. */
    fun export(): File {
        val dir = File(app.cacheDir, "export").apply { mkdirs() }
        val name = "cfpicker-log-${SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(Date())}.txt"
        return File(dir, name).apply { writeText(snapshot()) }
    }

    fun clear() {
        synchronized(lock) { runCatching { file.writeText("") } }
        lastLine = ""
        recent = emptyList()
    }

    private fun versionName(): String = runCatching {
        app.packageManager.getPackageInfo(app.packageName, 0).versionName.orEmpty()
    }.getOrDefault("")

    companion object {
        private const val FILE_NAME = "picker-log.txt"
        private const val MAX_BYTES = 300_000L
        private const val KEEP_CHARS = 150_000

        /** How many newest events the main-screen log keeps in memory. */
        const val RECENT_MAX = 12

        private var shared: TunnelLog? = null

        fun shared(context: Context): TunnelLog =
            shared ?: synchronized(this) {
                shared ?: TunnelLog(context).also { shared = it }
            }
    }
}
