package com.dontpanicma.cfpicker.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import com.dontpanicma.cfpicker.MainActivity
import com.dontpanicma.cfpicker.R
import com.dontpanicma.cfpicker.data.AddressPool
import com.dontpanicma.cfpicker.data.Cellular
import com.dontpanicma.cfpicker.data.CellularLink
import com.dontpanicma.cfpicker.data.NetworkFollow
import com.dontpanicma.cfpicker.data.Picker
import com.dontpanicma.cfpicker.data.Profile
import com.dontpanicma.cfpicker.data.ProfileRepository
import com.dontpanicma.cfpicker.data.Schedule
import com.dontpanicma.cfpicker.data.SystemVpn
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The overnight run: fill a pool on the current network, then the same on
 * cellular, and stop at the deadline the owner set.
 *
 * Each phase writes into a pool named after its network, so the morning shows
 * "Wi-Fi" and "LTE" tabs with their own addresses.
 */
class ScheduleScanService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var job: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startAsForeground("Начинаю подбор по расписанию")
        // Through another VPN every probe dies at the edge of that tunnel and the
        // whole pool goes to rest; better to skip this run than to spoil it.
        SystemVpn.other(this)?.let { name ->
            notify("Подбор пропущен: включён другой VPN — $name")
            stopSelf()
            return START_NOT_STICKY
        }
        if (job == null) job = scope.launch { run() }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        job?.cancel()
        scope.cancel()
        super.onDestroy()
    }

    private suspend fun run() = withContext(Dispatchers.IO) {
        val schedule = Schedule.shared(this@ScheduleScanService)
        val repository = ProfileRepository.shared(this@ScheduleScanService)
        val pool = AddressPool.shared(this@ScheduleScanService)
        val picker = Picker.shared(this@ScheduleScanService)
        val parts = ArrayList<String>()

        try {
            // The night scan builds a pool, so it works on the picker list.
            repository.activeKind = com.dontpanicma.cfpicker.data.ClientKind.PICKER
            val selected = repository.selected
            if (selected == null) {
                finish(schedule, "нет профиля для подбора")
                return@withContext
            }
            if (picker.running) {
                finish(schedule, "другой подбор уже идёт")
                return@withContext
            }

            val variants = repository.scanVariants(selected)
            val target = schedule.targetPerNetwork
            val deadlineAt = System.currentTimeMillis() + minutesLeft(schedule)

            // Phase 1: whatever network the phone is on now.
            val first = Cellular.activeLabel(this@ScheduleScanService)
            schedule.reportProgress("Фаза 1: $first")
            notify("Фаза 1: подбираю на $first")
            parts += "$first ${scanInto(pool, picker, variants, target, null, first, deadlineAt)}"

            // Phase 2: cellular next to Wi-Fi, without touching the Wi-Fi setting.
            if (first == "Wi-Fi" && System.currentTimeMillis() < deadlineAt) {
                schedule.reportProgress("Фаза 2: LTE")
                notify("Фаза 2: подбираю через LTE")
                val link = Cellular.link(this@ScheduleScanService)
                if (link == null) {
                    parts += "LTE недоступна"
                } else {
                    try {
                        parts += "LTE " + scanInto(pool, picker, variants, target, link, "LTE", deadlineAt)
                    } finally {
                        link.close()
                    }
                }
            } else if (first == "Wi-Fi") {
                parts += "на LTE не осталось времени"
            }

            finish(schedule, parts.joinToString(" · "))
        } catch (error: Throwable) {
            finish(schedule, "сбой: ${error.message ?: error.javaClass.simpleName}")
        } finally {
            // The run ends on the pool it scanned last; go back to the pool of
            // the network the phone is on now.
            NetworkFollow.shared(this@ScheduleScanService).refresh()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    /** Scans into the pool called [name] and returns how many addresses work there. */
    private suspend fun scanInto(
        pool: AddressPool,
        picker: Picker,
        variants: List<Profile>,
        target: Int,
        link: CellularLink?,
        name: String,
        deadlineAt: Long,
    ): Int {
        pool.selectPool(pool.ensurePool(name))
        picker.scan(variants, target, link, deadlineAt)
        return pool.active().size
    }

    private fun minutesLeft(schedule: Schedule): Long {
        val now = java.util.Calendar.getInstance()
        val minutesNow = now.get(java.util.Calendar.HOUR_OF_DAY) * 60 + now.get(java.util.Calendar.MINUTE)
        var left = schedule.deadlineMinutes - minutesNow
        if (left <= 0) left += 24 * 60
        return left * 60_000L
    }

    private fun finish(schedule: Schedule, text: String) {
        schedule.recordRun(text)
        notify("Готово: $text")
    }

    private fun startAsForeground(text: String) {
        val manager = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Подбор по расписанию", NotificationManager.IMPORTANCE_LOW),
            )
        }
        val notification = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(text: String): Notification {
        val pending = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("CF Picker · подбор")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_picker)
            .setContentIntent(pending)
            .setOngoing(true)
            .build()
    }

    private fun notify(text: String) {
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, buildNotification(text))
        }
    }

    private companion object {
        const val CHANNEL_ID = "schedule_scan"
        const val NOTIFICATION_ID = 4311
    }
}
