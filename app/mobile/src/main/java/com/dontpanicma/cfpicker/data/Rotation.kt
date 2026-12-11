package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * Forced rotation on a timer.
 *
 * Operators drop a Cloudflare edge after a few minutes, so the tunnel is moved to
 * the next address before it falls over instead of after it fails. The timer only
 * runs while the tunnel is up, and every new address is proven end-to-end before
 * the switch.
 */
class Rotation private constructor(context: Context) {

    private val store = SecureStore(context)

    var enabled by mutableStateOf(false)
        private set

    var intervalMs by mutableLongStateOf(DEFAULT_INTERVAL_MS)
        private set

    init {
        restore()
    }

    fun update(enabled: Boolean, intervalMs: Long) {
        this.enabled = enabled
        this.intervalMs = intervalMs.coerceIn(MIN_INTERVAL_MS, MAX_INTERVAL_MS)
        persist()
    }

    val intervalMinutes: Int get() = (intervalMs / 60_000L).toInt()

    private fun persist() {
        runCatching {
            store.put(KEY_ENABLED, if (enabled) "1" else "0")
            store.put(KEY_INTERVAL, intervalMs.toString())
        }
    }

    private fun restore() {
        val saved = runCatching {
            val on = store.get(KEY_ENABLED) == "1"
            val minutes = store.get(KEY_INTERVAL)?.toLongOrNull() ?: 0L
            on to minutes
        }.getOrNull() ?: return
        enabled = saved.first
        if (saved.second > 0) intervalMs = (saved.second * 60_000L).coerceIn(MIN_INTERVAL_MS, MAX_INTERVAL_MS)
    }

    companion object {
        private const val KEY_ENABLED = "rotation_enabled"
        private const val KEY_INTERVAL = "rotation_interval_min"

        val DEFAULT_INTERVAL_MS = 10 * 60_000L
        val MIN_INTERVAL_MS = 60_000L
        val MAX_INTERVAL_MS = 180 * 60_000L
        val PRESETS = listOf(3, 5, 10, 20, 30, 60)

        private var shared: Rotation? = null

        fun shared(context: Context): Rotation =
            shared ?: Rotation(context.applicationContext).also { shared = it }
    }
}
