package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * Overnight scan: the owner picks the time the pools must be ready by, and the app
 * starts early enough to finish both phases (current network, then cellular).
 *
 * The target is separate from the one on the "Подбор IP" screen: a nightly run
 * must not spend the whole morning proving twenty addresses.
 */
class Schedule private constructor(context: Context) {

    private val store = SecureStore(context)

    var enabled by mutableStateOf(false)
        private set

    /** Minutes after midnight by which both pools must be ready. */
    var deadlineMinutes by mutableIntStateOf(DEFAULT_DEADLINE)
        private set

    var targetPerNetwork by mutableIntStateOf(DEFAULT_TARGET)
        private set

    var lastRunAt by mutableLongStateOf(0L)
        private set

    var lastResult by mutableStateOf("")
        private set

    /** Live text of the run in progress; empty when nothing runs. */
    var progress by mutableStateOf("")
        private set

    init {
        restore()
    }

    fun update(
        enabled: Boolean = this.enabled,
        deadlineMinutes: Int = this.deadlineMinutes,
        target: Int = this.targetPerNetwork,
    ) {
        this.enabled = enabled
        this.deadlineMinutes = deadlineMinutes.coerceIn(0, DAY_MINUTES - 1)
        this.targetPerNetwork = target.coerceIn(MIN_TARGET, MAX_TARGET)
        persist()
    }

    fun recordRun(result: String) {
        lastRunAt = System.currentTimeMillis()
        lastResult = result
        progress = ""
        persist()
    }

    fun reportProgress(text: String) {
        progress = text
    }

    val deadlineHour: Int get() = deadlineMinutes / 60
    val deadlineMinute: Int get() = deadlineMinutes % 60
    val deadlineLabel: String get() = two(deadlineHour) + ":" + two(deadlineMinute)

    /** When the run must begin so both phases finish at the deadline. */
    val startMinutes: Int get() = Math.floorMod(deadlineMinutes - LEAD_MINUTES, DAY_MINUTES)
    val startLabel: String get() = two(startMinutes / 60) + ":" + two(startMinutes % 60)

    /** True when the start lands on the previous day (deadline right after midnight). */
    val startsYesterday: Boolean get() = startMinutes > deadlineMinutes

    private fun two(value: Int): String = if (value < 10) "0$value" else value.toString()

    private fun persist() {
        runCatching {
            store.put(KEY_ENABLED, if (enabled) "1" else "0")
            store.put(KEY_DEADLINE, deadlineMinutes.toString())
            store.put(KEY_TARGET, targetPerNetwork.toString())
            store.put(KEY_LAST_AT, lastRunAt.toString())
            store.put(KEY_LAST_RESULT, lastResult)
        }
    }

    private fun restore() {
        val saved = runCatching {
            Triple(
                store.get(KEY_ENABLED) == "1",
                store.get(KEY_DEADLINE)?.toIntOrNull(),
                store.get(KEY_TARGET)?.toIntOrNull(),
            )
        }.getOrNull() ?: return
        enabled = saved.first
        saved.second?.let { deadlineMinutes = it.coerceIn(0, DAY_MINUTES - 1) }
        saved.third?.let { targetPerNetwork = it.coerceIn(MIN_TARGET, MAX_TARGET) }
        runCatching {
            lastRunAt = store.get(KEY_LAST_AT)?.toLongOrNull() ?: 0L
            lastResult = store.get(KEY_LAST_RESULT).orEmpty()
        }
    }

    companion object {
        private const val KEY_ENABLED = "schedule_enabled"
        private const val KEY_DEADLINE = "schedule_deadline_min"
        private const val KEY_TARGET = "schedule_target"
        private const val KEY_LAST_AT = "schedule_last_at"
        private const val KEY_LAST_RESULT = "schedule_last_result"

        private const val DAY_MINUTES = 24 * 60
        private const val LEAD_MINUTES = 90

        const val DEFAULT_DEADLINE = 7 * 60
        const val DEFAULT_TARGET = 5
        const val MIN_TARGET = 1
        const val MAX_TARGET = 50
        val TARGET_PRESETS = listOf(3, 5, 10, 20)

        private var shared: Schedule? = null

        fun shared(context: Context): Schedule =
            shared ?: Schedule(context.applicationContext).also { shared = it }
    }
}
