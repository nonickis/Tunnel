package com.dontpanicma.cfpicker.vpn

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import com.dontpanicma.cfpicker.data.Schedule
import java.util.Calendar

/** Daily wake-up for the scheduled scan. */
object ScheduleAlarm {

    const val ACTION_SCAN = "com.dontpanicma.cfpicker.SCHEDULED_SCAN"

    /** Next moment the run must start: today, or tomorrow when that time has gone. */
    fun nextTrigger(startMinutes: Int, now: Long = System.currentTimeMillis()): Long {
        val calendar = Calendar.getInstance().apply {
            timeInMillis = now
            set(Calendar.HOUR_OF_DAY, startMinutes / 60)
            set(Calendar.MINUTE, startMinutes % 60)
            set(Calendar.SECOND, 0)
            set(Calendar.MILLISECOND, 0)
        }
        if (calendar.timeInMillis <= now) calendar.add(Calendar.DAY_OF_YEAR, 1)
        return calendar.timeInMillis
    }

    /** Reads the setting and (re)places the alarm. Call after every change. */
    fun apply(context: Context) {
        val schedule = Schedule.shared(context)
        val manager = context.getSystemService(AlarmManager::class.java) ?: return
        val pending = pending(context)
        manager.cancel(pending)
        if (!schedule.enabled) return

        val at = nextTrigger(schedule.startMinutes)
        // Exact alarms need the owner's permission on Android 12+. Without it the
        // system may delay the run by a few minutes instead of refusing it.
        val exact = Build.VERSION.SDK_INT < Build.VERSION_CODES.S || manager.canScheduleExactAlarms()
        if (exact) {
            manager.setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, at, pending)
        } else {
            manager.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, at, pending)
        }
    }

    private fun pending(context: Context): PendingIntent = PendingIntent.getBroadcast(
        context,
        REQUEST_CODE,
        Intent(context, ScheduleReceiver::class.java).setAction(ACTION_SCAN),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )

    private const val REQUEST_CODE = 4311
}
