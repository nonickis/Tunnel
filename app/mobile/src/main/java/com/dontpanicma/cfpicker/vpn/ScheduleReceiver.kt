package com.dontpanicma.cfpicker.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import com.dontpanicma.cfpicker.data.Schedule

/**
 * Starts the scheduled scan and puts the next alarm back. Also restores the alarm
 * after a reboot or an app update, when Android has forgotten it.
 */
class ScheduleReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        when (intent?.action) {
            ScheduleAlarm.ACTION_SCAN -> {
                if (!Schedule.shared(context).enabled) return
                val service = Intent(context, ScheduleScanService::class.java)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(service)
                } else {
                    context.startService(service)
                }
                ScheduleAlarm.apply(context)
            }

            Intent.ACTION_BOOT_COMPLETED,
            Intent.ACTION_MY_PACKAGE_REPLACED,
            -> ScheduleAlarm.apply(context)
        }
    }
}
