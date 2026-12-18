@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package com.dontpanicma.cfpicker.ui.user

import android.Manifest
import android.app.Activity
import android.app.AlarmManager
import android.app.TimePickerDialog
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import com.dontpanicma.cfpicker.ui.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.graphics.drawable.toBitmap
import androidx.lifecycle.compose.LifecycleResumeEffect
import com.dontpanicma.cfpicker.R
import com.dontpanicma.cfpicker.data.AddressPool
import com.dontpanicma.cfpicker.data.AntiDpi
import com.dontpanicma.cfpicker.data.AntiDpiMode
import com.dontpanicma.cfpicker.data.AntiDpiStrategies
import com.dontpanicma.cfpicker.data.Ads
import com.dontpanicma.cfpicker.data.ClientKind
import com.dontpanicma.cfpicker.data.connectVerified
import com.dontpanicma.cfpicker.data.GasClient
import com.dontpanicma.cfpicker.data.NetworkFollow
import com.dontpanicma.cfpicker.data.RuDirect
import com.dontpanicma.cfpicker.data.Picker
import com.dontpanicma.cfpicker.data.PoolEntry
import com.dontpanicma.cfpicker.data.PoolNetwork
import com.dontpanicma.cfpicker.data.Profile
import com.dontpanicma.cfpicker.data.ProfileRepository
import com.dontpanicma.cfpicker.data.ProfileShare
import com.dontpanicma.cfpicker.data.ProfileSwitcher
import com.dontpanicma.cfpicker.data.Rotation
import com.dontpanicma.cfpicker.data.ScanExport
import com.dontpanicma.cfpicker.data.Schedule
import com.dontpanicma.cfpicker.data.ShareLinks
import com.dontpanicma.cfpicker.data.SplitMode
import com.dontpanicma.cfpicker.data.SplitTunnel
import com.dontpanicma.cfpicker.data.StabilityChecker
import com.dontpanicma.cfpicker.data.SystemVpn
import com.dontpanicma.cfpicker.data.TunnelLog
import com.dontpanicma.cfpicker.data.TunnelRoute
import com.dontpanicma.cfpicker.data.XrayRunner
import com.dontpanicma.cfpicker.ui.AdaptiveHeaderRow
import com.dontpanicma.cfpicker.ui.AppTextField
import com.dontpanicma.cfpicker.ui.ButtonGroup
import com.dontpanicma.cfpicker.ui.IconBadge
import com.dontpanicma.cfpicker.ui.KeyValueRow
import com.dontpanicma.cfpicker.ui.PendingNote
import com.dontpanicma.cfpicker.ui.QrCode
import com.dontpanicma.cfpicker.ui.QrScanner
import com.dontpanicma.cfpicker.ui.ScreenColumn
import com.dontpanicma.cfpicker.ui.SeasonDecorCard
import com.dontpanicma.cfpicker.ui.SeasonalBurst
import com.dontpanicma.cfpicker.ui.SectionCard
import com.dontpanicma.cfpicker.ui.dialogListMaxHeight
import com.dontpanicma.cfpicker.ui.isCompactScreen
import com.dontpanicma.cfpicker.ui.isCompactUi
import com.dontpanicma.cfpicker.ui.tv.tvFocusRing
import com.dontpanicma.cfpicker.vpn.CfVpnService
import com.dontpanicma.cfpicker.vpn.ScheduleAlarm
import com.dontpanicma.cfpicker.vpn.ScheduleScanService
import com.dontpanicma.cfpicker.vpn.VpnState
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

enum class UserTab(val label: String, val compactLabel: String, val icon: Int) {
    CONNECT("Подключение", "Связь", R.drawable.ic_connect),
    POOL("Пул", "Пул", R.drawable.ic_pool),
    PICKER("Подбор IP", "Подбор", R.drawable.ic_picker),
    PROFILE("Профиль", "Проф.", R.drawable.ic_subscriptions),
    SETTINGS("Настройки", "Настр.", R.drawable.ic_tune),
}

/** The normal VPN client: a server list and a connection, no pool and no scan. */
enum class VpnTab(val label: String, val compactLabel: String, val icon: Int) {
    CONNECT("Подключение", "Связь", R.drawable.ic_connect),
    SERVERS("Серверы", "Серверы", R.drawable.ic_subscriptions),
    SETTINGS("Настройки", "Настр.", R.drawable.ic_tune),
}

@Composable
fun UserContent(
    tab: Int,
    modifier: Modifier,
    repository: ProfileRepository,
    runner: XrayRunner,
    picker: Picker,
    pool: AddressPool,
    gas: GasClient,
    split: SplitTunnel,
) {
    ConnectScreen(tab, modifier, repository, runner, pool, split, ClientKind.PICKER)
}

/**
 * The normal VPN client. It shares the profile list, the DPI bypass and the
 * tunnel with the picker, but never shows pools, scans or address rotation.
 */
@Composable
fun VpnContent(
    tab: Int,
    modifier: Modifier,
    repository: ProfileRepository,
    runner: XrayRunner,
    pool: AddressPool,
    split: SplitTunnel,
) {
    ConnectScreen(tab, modifier, repository, runner, pool, split, ClientKind.VPN)
}

/** Transports that carry an XHTTP mode. */
private val XHTTP_TRANSPORTS = setOf("xhttp", "splithttp")

/** XHTTP modes the core understands, with a short label for the UI. */
private val XHTTP_MODES = listOf(
    "auto" to "Авто",
    "packet-up" to "packet-up",
    "stream-up" to "stream-up",
    "stream-one" to "stream-one",
)

/** How many scans the connect button runs by itself when nothing answers. */
private const val CONNECT_SCAN_ROUNDS = 2

/** How many proven addresses one of those scans aims for per transport. */
private const val CONNECT_SCAN_TARGET = 4

/** Runs the same two-phase scan at once, so the setup can be tested before the night. */
private fun startScheduledScan(context: Context) {
    val service = Intent(context, ScheduleScanService::class.java)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        context.startForegroundService(service)
    } else {
        context.startService(service)
    }
}

/** Opens the system switch for exact alarms when Android 12+ blocks them. */
private fun askAlarmPermission(context: Context) {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return
    val manager = context.getSystemService(AlarmManager::class.java) ?: return
    if (manager.canScheduleExactAlarms()) return
    runCatching {
        context.startActivity(
            Intent(Settings.ACTION_REQUEST_SCHEDULE_EXACT_ALARM, Uri.parse("package:${context.packageName}"))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
    }
}

/** Time of day the pools must be ready by; the app starts earlier by itself. */
private fun pickDeadline(context: Context, schedule: Schedule) {
    TimePickerDialog(
        context,
        { _, hour, minute ->
            schedule.update(deadlineMinutes = hour * 60 + minute)
            ScheduleAlarm.apply(context)
        },
        schedule.deadlineHour,
        schedule.deadlineMinute,
        true,
    ).show()
}

// ------------------------------------------------------------------ connect

@Composable
private fun ConnectScreen(
    tab: Int,
    modifier: Modifier,
    repository: ProfileRepository,
    runner: XrayRunner,
    pool: AddressPool,
    split: SplitTunnel,
    client: ClientKind,
) {
    // Pool, scans and rotation belong to the picker only.
    val pickerMode = client == ClientKind.PICKER
    val compact = isCompactUi()
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val profile = repository.selected
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<String?>(null) }
    var connectStatus by remember { mutableStateOf("") }
    /** Runs the connect search; a press on the running search stops it. */
    var connectJob by remember { mutableStateOf<Job?>(null) }
    var dialog by remember { mutableStateOf<Pair<String, String>?>(null) }
    var picker by remember { mutableStateOf(false) }
    var serverPicker by remember { mutableStateOf(false) }
    /** Counts key button presses; each press plays the seasonal burst. */
    var burst by remember { mutableIntStateOf(0) }
    val rotation = remember { Rotation.shared(context) }
    val antiDpi = remember { AntiDpi.shared(context) }
    val ads = remember { Ads.shared(context) }
    val ruDirect = remember { RuDirect.shared(context) }
    var customLengths by remember { mutableStateOf(antiDpi.lengths) }
    var customDelays by remember { mutableStateOf(antiDpi.delays) }
    // Collapsed on entry: the list is long and the chosen rule is shown below.
    var strategiesOpen by rememberSaveable { mutableStateOf(false) }
    // Each pool keeps its own rule, so the fields follow the active pool.
    LaunchedEffect(pool.activePoolId) {
        customLengths = antiDpi.lengths
        customDelays = antiDpi.delays
    }
    val scanPicker = remember { Picker.shared(context) }
    val apps = remember { installedApps(context) }
    val vpnOn = VpnState.running
    val activeCount = pool.working().size

    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startTunnel(context, runner.socksPort)
        } else {
            failure = "Система не дала разрешение на VPN"
        }
    }

    val powerManager = remember { context.getSystemService(PowerManager::class.java) }
    var backgroundFree by remember {
        mutableStateOf(powerManager?.isIgnoringBatteryOptimizations(context.packageName) ?: true)
    }
    LifecycleResumeEffect(Unit) {
        backgroundFree = powerManager?.isIgnoringBatteryOptimizations(context.packageName) ?: true
        onPauseOrDispose { }
    }

    /**
     * Connect, or move the live tunnel to another proven address from the pool.
     *
     * When every pooled address fails, the search does not stop: it runs a scan
     * and checks the fresh addresses itself, so a second press is not needed.
     * A press on the running search stops it.
     */
    fun launchConnect(switchAddress: Boolean) {
        val chosen = repository.selected
        if (chosen == null) {
            failure = "Сначала добавьте профиль на вкладке " +
                if (pickerMode) "«Профиль»" else "«Серверы»"
            return
        }
        // Another VPN sends every probe into its own tunnel, where an address of
        // our edge cannot answer: the whole pool would go to rest for nothing.
        // The normal client takes the tunnel from another VPN itself, exactly
        // like the wap app. Only the picker needs a clean link for its probes.
        if (pickerMode && !VpnState.running) {
            SystemVpn.other(context)?.let { name ->
                failure = SystemVpn.blockedText(name)
                return
            }
        }
        // This profile becomes the pick of this mode, so a mode switch returns here.
        repository.selectFor(client, chosen.id)
        connectJob?.cancel()
        connectJob = scope.launch {
            busy = true
            failure = null
            connectStatus = ""
            try {
                if (!pickerMode) {
                    // The normal client trusts the chosen profile: no pool, no
                    // scan. A failed start reports the core error as it is.
                    val error = runner.start(chosen)
                    if (error != null) {
                        failure = error
                        return@launch
                    }
                    val prepare = VpnService.prepare(context)
                    if (prepare != null) consent.launch(prepare) else startTunnel(context, runner.socksPort)
                    return@launch
                }
                var scans = 0
                while (true) {
                    // The saved address is not trusted: a pool address is proven
                    // first with the same E2E check the autoswitch uses.
                    val skip = if (switchAddress) {
                        setOf(VpnState.currentAddress.ifEmpty { chosen.server })
                    } else {
                        emptySet()
                    }
                    val verified = connectVerified(repository, pool, runner, chosen, exclude = skip) {
                        connectStatus = it
                    }
                    val proven = verified.profile
                    if (proven == null) {
                        if (scans >= CONNECT_SCAN_ROUNDS) {
                            failure = "Ни один адрес не ответил (${verified.message}). " +
                                "Подбор не помог — проверьте профиль и сеть."
                            return@launch
                        }
                        scans += 1
                        connectStatus = "Ответа нет · подбираю новые адреса"
                        if (scanPicker.running) {
                            // A scan is already on its way: wait for its addresses.
                            while (scanPicker.running) delay(1_000)
                        } else {
                            // A scan puts fresh proven addresses into the active
                            // pool; the next round checks them with the same probe.
                            scanPicker.scan(repository.scanVariants(chosen), CONNECT_SCAN_TARGET)
                        }
                        delay(1_000)
                        continue
                    }
                    if (switchAddress) {
                        connectStatus = "Адрес ${proven.server} проверен · меняю на лету…"
                        // Same SOCKS port, so the live TUN keeps its route.
                        val moved = runner.start(proven, runner.socksPort)
                        if (moved != null) {
                            failure = moved
                            return@launch
                        }
                        VpnState.currentAddress = proven.server
                        VpnState.currentProfileName = proven.name
                        VpnState.lastError = null
                        return@launch
                    }
                    connectStatus = "Адрес ${proven.server} проверен · поднимаю туннель…"
                    val error = runner.start(proven)
                    if (error != null) {
                        failure = error
                        return@launch
                    }
                    val prepare = VpnService.prepare(context)
                    if (prepare != null) consent.launch(prepare) else startTunnel(context, runner.socksPort)
                    return@launch
                }
            } finally {
                busy = false
                connectStatus = ""
            }
        }
    }

    /**
     * Tunnel mode: moves to the next server of the same subscription in rating
     * order. Working servers come first and the fastest of them on top, so one
     * press walks the subscription from the best server down.
     */
    fun switchServer() {
        val current = repository.selected
        if (current == null) {
            failure = "Сначала выберите сервер"
            return
        }
        val list = repository.sorted(repository.inGroup(current.group))
        if (list.size < 2) {
            failure = "В этой подписке один сервер — менять не из чего"
            return
        }
        val index = list.indexOfFirst { it.id == current.id }
        val next = if (index < 0) list.first() else list[(index + 1) % list.size]
        connectJob?.cancel()
        connectJob = scope.launch {
            busy = true
            failure = null
            try {
                connectStatus = "Меняю сервер на ${next.name}…"
                repository.select(next.id)
                val error = runner.start(next, runner.socksPort)
                if (error != null) {
                    failure = error
                    return@launch
                }
                VpnState.currentAddress = next.server
                VpnState.currentProfileName = next.name
                VpnState.lastError = null
                // A new TUN makes every app drop its dead sockets and reconnect.
                if (VpnState.running) CfVpnService.requestTunnelRefresh(context)
            } finally {
                busy = false
                connectStatus = ""
            }
        }
    }

    val gasClient = remember { GasClient(context) }

    // The connect card belongs to the connect tab only.
    Box(modifier) {
    ScreenColumn(Modifier.fillMaxSize()) {
    if (tab == 0) {
    SectionCard("Состояние") {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconBadge(
                painter = painterResource(R.drawable.ic_connect),
                modifier = Modifier.size(if (compact) 48.dp else 56.dp),
                container = if (vpnOn) {
                    MaterialTheme.colorScheme.primaryContainer
                } else {
                    MaterialTheme.colorScheme.surfaceContainerHigh
                },
                tint = if (vpnOn) {
                    MaterialTheme.colorScheme.onPrimaryContainer
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
            Spacer(Modifier.width(if (compact) 12.dp else 16.dp))
            Column(Modifier.weight(1f)) {
                AnimatedContent(
                    targetState = when {
                        vpnOn -> "VPN включён"
                        runner.running -> "Ядро работает"
                        else -> "VPN выключен"
                    },
                    transitionSpec = { fadeIn(tween(180)) togetherWith fadeOut(tween(120)) },
                    label = "state",
                ) { text ->
                    Text(text, style = MaterialTheme.typography.headlineSmall)
                }
                Text(
                    text = when {
                        !vpnOn -> "Нажмите кнопку, чтобы включить VPN"
                        ruDirect.route == TunnelRoute.RU_DIRECT ->
                            "РФ напрямую, остальное через профиль"
                        ruDirect.route == TunnelRoute.WHITELIST ->
                            "Белые сервисы напрямую, остальное через профиль"
                        else -> "Весь трафик идёт через профиль"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.height(14.dp))
        KeyValueRow(
            "Профиль",
            if (vpnOn && VpnState.currentProfileName.isNotEmpty()) VpnState.currentProfileName
            else profile?.name ?: "не выбран",
        )
        KeyValueRow(
            "Адрес",
            if (vpnOn && VpnState.currentAddress.isNotEmpty()) VpnState.currentAddress
            else profile?.endpoint ?: "—",
        )
        KeyValueRow(
            "Скорость",
            if (vpnOn && VpnState.currentSpeedKbps > 0) speedText(VpnState.currentSpeedKbps) else "—",
        )
        KeyValueRow("Транспорт", profile?.transportLabel ?: "—")
        KeyValueRow("Защита", profile?.securityLabel ?: "—")
        if (pickerMode) {
            KeyValueRow("Пул", if (activeCount > 0) "$activeCount рабочих" else "пуст")
            KeyValueRow(
                "Автопереключение",
                when {
                    !vpnOn -> "при подключении"
                    VpnState.lastSwitchAt > 0 -> "сменил ${ago(VpnState.lastSwitchAt, System.currentTimeMillis())}"
                    else -> "следит за туннелем"
                },
            )
            // The address on screen is judged right here: a bad IP and a bad /24
            // must take one tap, without a trip to the pool tab.
            val shownIp = if (vpnOn && VpnState.currentAddress.isNotEmpty()) {
                VpnState.currentAddress
            } else {
                profile?.server.orEmpty()
            }
            val shownEntry = if (shownIp.isNotEmpty()) pool.entryForIp(shownIp) else null
            if (shownEntry != null) {
                Spacer(Modifier.height(10.dp))
                HorizontalDivider()
                Spacer(Modifier.height(8.dp))
                Text(
                    text = "Адрес ${shownEntry.ip} · подсеть ${shownEntry.subnet}.0/24",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                ButtonGroup(spacing = 10.dp) { item ->
                    OutlinedButton(
                        onClick = { pool.toggleLike(shownEntry) },
                        modifier = item
                            .heightIn(min = 52.dp)
                            .tvFocusRing(radius = 26.dp),
                    ) {
                        Text(
                            text = if (shownEntry.liked) "♥ В избранном" else "♥ Нравится",
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    OutlinedButton(
                        onClick = { pool.toggleSubnetLike(shownEntry) },
                        modifier = item
                            .heightIn(min = 52.dp)
                            .tvFocusRing(radius = 26.dp),
                    ) {
                        Text(
                            text = if (pool.isSubnetLiked(shownEntry.subnet)) "♥ Подсеть есть"
                            else "♥ Подсеть",
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                ButtonGroup(spacing = 10.dp) { item ->
                    OutlinedButton(
                        onClick = {
                            pool.forget(shownEntry)
                            failure = "Адрес ${shownEntry.ip} удалён из пула"
                        },
                        modifier = item
                            .heightIn(min = 52.dp)
                            .tvFocusRing(radius = 26.dp),
                    ) {
                        Text(
                            text = "Удалить IP",
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            val block = shownEntry.subnet
                            pool.removeSubnet(shownEntry)
                            failure = "Подсеть $block.0/24 удалена из пула, подбор её пропускает"
                        },
                        modifier = item
                            .heightIn(min = 52.dp)
                            .tvFocusRing(radius = 26.dp),
                    ) {
                        Text(
                            text = "Удалить подсеть",
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
        }
        KeyValueRow("Экономия батареи", if (backgroundFree) "не ограничивает" else "может тормозить в фоне")
        Spacer(Modifier.height(16.dp))
        ButtonGroup(spacing = 10.dp) { item ->
            Button(
                onClick = {
                    burst += 1
                    when {
                        // The search can take minutes when it has to scan: a
                        // second press stops it instead of starting another one.
                        busy -> connectJob?.cancel()
                        vpnOn -> {
                            // The system keeps the VpnService bound while the tunnel is up,
                            // so stopService() alone would leave it running: ask it directly.
                            context.startService(
                                Intent(context, CfVpnService::class.java).setAction(CfVpnService.ACTION_STOP),
                            )
                            runner.stop()
                        }
                        else -> launchConnect(switchAddress = false)
                    }
                },
                modifier = item
                    .heightIn(min = 52.dp)
                    .tvFocusRing(radius = 26.dp),
            ) {
                Text(
                    when {
                        busy -> "Остановить"
                        vpnOn -> "Выключить VPN"
                        else -> "Включить VPN"
                    },
                    textAlign = TextAlign.Center,
                )
            }
            if (vpnOn && pickerMode) {
                OutlinedButton(
                    onClick = {
                        burst += 1
                        launchConnect(switchAddress = true)
                    },
                    enabled = !busy,
                    modifier = item
                        .heightIn(min = 52.dp)
                        .tvFocusRing(radius = 26.dp),
                ) {
                    Text(if (busy) "Меняю…" else "Сменить IP", textAlign = TextAlign.Center)
                }
            }
            if (vpnOn && !pickerMode) {
                OutlinedButton(
                    onClick = {
                        burst += 1
                        switchServer()
                    },
                    enabled = !busy,
                    modifier = item
                        .heightIn(min = 52.dp)
                        .tvFocusRing(radius = 26.dp),
                ) {
                    Text(
                        text = if (busy) "Меняю…" else "Сменить сервер",
                        textAlign = TextAlign.Center,
                    )
                }
            }
        }
        if (!backgroundFree) {
            Spacer(Modifier.height(10.dp))
            Text(
                "Экономия батареи может останавливать туннель, пока экран выключен. Разрешите работе в фоне, чтобы соединение не ждало после разблокировки.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            FilledTonalButton(
                onClick = {
                    runCatching {
                        context.startActivity(
                            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
                                .setData(Uri.parse("package:${context.packageName}")),
                        )
                    }
                },
                modifier = Modifier.tvFocusRing(radius = 18.dp),
            ) {
                Text("Разрешить работу в фоне")
            }
        }
        if (busy) {
            val progress = if (scanPicker.running) {
                "Подбираю адреса · ${scanPicker.status} · проверено ${scanPicker.tested}"
            } else {
                connectStatus
            }
            if (progress.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                PendingNote(progress)
            }
        }
        if (failure != null) {
            Spacer(Modifier.height(8.dp))
            PendingNote(failure.orEmpty())
        } else if (!busy && !vpnOn && profile != null) {
            Spacer(Modifier.height(8.dp))
            PendingNote(
                if (pickerMode) {
                    "Кнопка проверяет лучший адрес из пула настоящим запросом через ядро и только потом " +
                        "поднимает туннель. На проверку уходит несколько секунд."
                } else {
                    "Кнопка поднимает туннель через выбранный профиль. Если сервер не отвечает, " +
                        "проверьте его на вкладке «Профиль»."
                },
            )
        }
    }
    if (!pickerMode) {
        SectionCard("Сервер") {
            KeyValueRow(
                "Выбран",
                if (vpnOn && VpnState.currentProfileName.isNotEmpty()) VpnState.currentProfileName
                else profile?.name ?: "не выбран",
            )
            if (profile != null) {
                KeyValueRow("Адрес", profile.endpoint)
            }
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = { serverPicker = true },
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .tvFocusRing(radius = 26.dp),
            ) {
                Text("Выбрать сервер", textAlign = TextAlign.Center)
            }
            Spacer(Modifier.height(8.dp))
            PendingNote(
                "Сервер можно взять из подписки или из ссылок, добавленных вручную. " +
                    "Смена сервера при включённом VPN подключает его сразу.",
            )
        }
    }

    }
    val settingsTab = if (pickerMode) UserTab.SETTINGS.ordinal else VpnTab.SETTINGS.ordinal
    if (tab == settingsTab) {

        SeasonDecorCard()

        SectionCard("Блокировка рекламы") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    PendingNote(
                        "Баннеры, вставки и счётчики не открываются. Действует после переподключения.",
                    )
                }
                Switch(checked = ads.enabled, onCheckedChange = { ads.save(it) })
            }
        }

        SectionCard("Маршрутизация") {
            PendingNote(
                "«Всё через VPN» — весь трафик идёт через сервер. «РФ напрямую» — российские " +
                    "сайты и адреса идут с мобильной сети. «Белый список» — напрямую идёт только " +
                    "список сервисов, которые работают в белом списке оператора, а остальное, " +
                    "включая остальные российские сайты, — через VPN. Действует после переподключения.",
            )
            Spacer(Modifier.height(12.dp))
            if (compact) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    TunnelRoute.entries.forEach { option ->
                        FilterChip(
                            selected = ruDirect.route == option,
                            onClick = { ruDirect.save(option) },
                            label = { Text(option.label) },
                            modifier = Modifier.fillMaxWidth().tvFocusRing(radius = 12.dp),
                        )
                    }
                }
            } else {
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    TunnelRoute.entries.forEachIndexed { index, option ->
                        SegmentedButton(
                            selected = ruDirect.route == option,
                            onClick = { ruDirect.save(option) },
                            shape = SegmentedButtonDefaults.itemShape(index, TunnelRoute.entries.size),
                            modifier = Modifier.tvFocusRing(radius = 12.dp),
                        ) {
                            Text(
                                text = option.label,
                                style = MaterialTheme.typography.labelSmall,
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            KeyValueRow("Маршрут", ruDirect.route.summary)
            PendingNote(
                "Раздельное туннелирование по приложениям работает первым: приложение, " +
                    "исключённое из VPN, всегда идёт напрямую, и эти правила на него не действуют.",
            )
        }

        SectionCard("Раздельное туннелирование") {
            PendingNote(
                "«Всё» — как раньше, весь трафик через туннель. «Кроме выбранных» — эти приложения " +
                    "пойдут мимо VPN. «Только выбранные» — наоборот, через VPN пойдут только они. " +
                    "Новое правило применяется при следующем подключении.",
            )
            Spacer(Modifier.height(12.dp))
            if (compact) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SplitMode.entries.forEach { option ->
                        FilterChip(
                            selected = split.mode == option,
                            onClick = { split.choose(option) },
                            label = { Text(option.label) },
                            modifier = Modifier.fillMaxWidth().tvFocusRing(radius = 12.dp),
                        )
                    }
                }
            } else {
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    SplitMode.entries.forEachIndexed { index, option ->
                        SegmentedButton(
                            selected = split.mode == option,
                            onClick = { split.choose(option) },
                            shape = SegmentedButtonDefaults.itemShape(index, SplitMode.entries.size),
                            modifier = Modifier.tvFocusRing(radius = 12.dp),
                        ) {
                            Text(
                                text = option.label,
                                style = MaterialTheme.typography.labelSmall,
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
            KeyValueRow("Правило", split.summary())
            Spacer(Modifier.height(8.dp))
            ButtonGroup(spacing = 10.dp) { item ->
                FilledTonalButton(
                    onClick = { picker = true },
                    enabled = split.mode != SplitMode.OFF,
                    modifier = item.tvFocusRing(radius = 18.dp),
                ) {
                    Text("Выбрать приложения", textAlign = TextAlign.Center)
                }
                if (split.packages.isNotEmpty()) {
                    OutlinedButton(
                        onClick = { split.clear() },
                        modifier = item.tvFocusRing(radius = 18.dp),
                    ) {
                        Text("Сбросить", textAlign = TextAlign.Center)
                    }
                }
            }
        }

        if (pickerMode) SectionCard("Авторотация адреса") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Менять адрес по таймеру", style = MaterialTheme.typography.bodyLarge)
                    Text(
                        text = "Работает только при включённом VPN, внутри активного пула.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = rotation.enabled,
                    onCheckedChange = { rotation.update(it, rotation.intervalMs) },
                    modifier = Modifier.tvFocusRing(radius = 20.dp),
                )
            }
            if (rotation.enabled) {
                Spacer(Modifier.height(10.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Rotation.PRESETS.forEach { minutes ->
                        FilterChip(
                            selected = rotation.intervalMinutes == minutes,
                            onClick = { rotation.update(true, minutes * 60_000L) },
                            label = { Text("$minutes мин") },
                            modifier = Modifier.tvFocusRing(radius = 12.dp),
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                PendingNote(
                    "Сейчас: каждые ${rotation.intervalMinutes} мин. Новый адрес сначала проверяется " +
                        "через ядро с ожидаемым выходом — и только потом подменяет туннель.",
                )
            } else {
                Spacer(Modifier.height(8.dp))
                PendingNote(
                    "Если сеть режет адрес через пару минут, включите ротацию на 3–5 минут: " +
                        "новый адрес встанет до того, как текущий откажет.",
                )
            }
        }

        if (pickerMode) {
            val tunnelLog = TunnelLog.shared(context)
            SectionCard("Лог соединения") {
                Text(
                    text = "Пишется только в режиме CF Picker: старт туннеля, неудачные проверки, " +
                        "смены адреса и последние строки ядра. Так видно, почему связь оборвалась.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(10.dp))
                KeyValueRow("Последнее", tunnelLog.lastLine.ifEmpty { "пока пусто" })
                KeyValueRow("Размер", tunnelLog.sizeText())
                Spacer(Modifier.height(10.dp))
                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    FilledTonalButton(
                        onClick = { shareTunnelLog(context) },
                        modifier = Modifier.weight(1f).tvFocusRing(radius = 18.dp),
                    ) {
                        Text("Экспорт в txt")
                    }
                    OutlinedButton(
                        onClick = { tunnelLog.clear() },
                        modifier = Modifier.weight(1f).tvFocusRing(radius = 18.dp),
                    ) {
                        Text("Очистить")
                    }
                }
            }
        }

        SectionCard("Обход DPI") {
            PendingNote(
                "Ядро режет первые байты рукопожатия до адреса Cloudflare, чтобы фильтр провайдера не " +
                    "прочитал имя сервера. Помогает, когда сеть рубит по имени (SNI). Если сеть блокирует " +
                    "сам адрес — не поможет.",
            )
            Spacer(Modifier.height(12.dp))
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                AntiDpiMode.entries.forEach { option ->
                    FilterChip(
                        selected = antiDpi.mode == option,
                        onClick = { antiDpi.choose(option) },
                        label = { Text(option.label) },
                        modifier = Modifier.tvFocusRing(radius = 12.dp),
                    )
                }
            }
            if (antiDpi.mode == AntiDpiMode.STRATEGY) {
                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "Стратегии списком",
                        style = MaterialTheme.typography.labelLarge,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(
                        onClick = { strategiesOpen = !strategiesOpen },
                        modifier = Modifier.tvFocusRing(radius = 14.dp),
                    ) {
                        Text(if (strategiesOpen) "Скрыть" else "Показать")
                    }
                }
                if (strategiesOpen) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        AntiDpiStrategies.forEach { option ->
                            FilterChip(
                                selected = antiDpi.strategy.id == option.id,
                                onClick = { antiDpi.chooseStrategy(option.id) },
                                label = {
                                    Column {
                                        Text(option.name, style = MaterialTheme.typography.labelLarge)
                                        Text(
                                            text = option.detail,
                                            style = MaterialTheme.typography.bodySmall,
                                        )
                                    }
                                },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .tvFocusRing(radius = 12.dp),
                            )
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    PendingNote(
                        "Пресеты сняты с набора zapret: размеры кусков и число разрезов как у его " +
                            "стратегий. Поддельные пакеты и перекрытие последовательности Xray не умеет — " +
                            "это осталось только на Windows.",
                    )
                }
            }
            if (antiDpi.mode == AntiDpiMode.CUSTOM) {
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    AppTextField(
                        value = customLengths,
                        onValueChange = { value ->
                            customLengths = value.take(24)
                            antiDpi.updateCustom(customLengths, customDelays)
                        },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        label = "Длина, байт",
                        placeholder = "100-200",
                    )
                    AppTextField(
                        value = customDelays,
                        onValueChange = { value ->
                            customDelays = value.take(24)
                            antiDpi.updateCustom(customLengths, customDelays)
                        },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        label = "Пауза, мс",
                        placeholder = "0",
                    )
                }
                if (!antiDpi.lengthsValid) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Длина: число или диапазон, например 100-200 или 40-80.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                if (!antiDpi.delaysValid) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Пауза: 0 или диапазон в миллисекундах, например 0 или 10-20.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
            Spacer(Modifier.height(10.dp))
            KeyValueRow("Сейчас", if (antiDpi.mode == AntiDpiMode.OFF) "выключен" else antiDpi.summary)
            if (pickerMode) KeyValueRow("Пул правила", pool.activeName.ifEmpty { "—" })
            Spacer(Modifier.height(8.dp))
            PendingNote(
                if (pickerMode) {
                    "Правило своё у каждого пула: при смене сети включается правило её пула. Новое правило " +
                        "берётся при следующем подключении, при «Сменить IP» и в следующем подборе. " +
                        "Если после включения туннель не встаёт — верните «Выкл»."
                } else {
                    "Правило одно на VPN-клиент. Новое правило берётся при следующем подключении. " +
                        "Если после включения туннель не встаёт — верните «Выкл»."
                },
            )
        }

        val xhttpProfile = profile?.takeIf { it.transport.lowercase() in XHTTP_TRANSPORTS }
        if (xhttpProfile != null) {
            SectionCard("Режим XHTTP") {
                Text(
                    text = "Как профиль отправляет поток. Если сеть любит packet-up, включите его.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(10.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    XHTTP_MODES.forEach { (value, label) ->
                        FilterChip(
                            selected = xhttpProfile.mode.ifEmpty { "auto" } == value,
                            onClick = { repository.updateMode(xhttpProfile.id, value) },
                            label = { Text(label) },
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                KeyValueRow("Сейчас", xhttpProfile.mode.ifEmpty { "auto" })
                PendingNote(
                    "Новый режим берётся при следующем включении VPN и в следующем подборе IP. " +
                        "Уже поднятый туннель его не подхватит — переподключитесь.",
                )
            }
        }

        if (picker) {
            AppPickerDialog(
                apps = apps,
                selected = split.packages,
                onToggle = { split.toggle(it) },
                onDismiss = { picker = false },
            )
        }

        SectionCard("Поделиться") {
            PendingNote(
                "Ссылка содержит ключ профиля. Подписка собирается из пула: один QR или текст — " +
                    "и второй телефон получает все рабочие адреса сразу.",
            )
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = {
                        val chosen = repository.selected ?: return@Button
                        dialog = "Ссылка профиля" to ProfileShare.link(chosen)
                    },
                    enabled = profile != null,
                    modifier = Modifier.weight(1f).tvFocusRing(radius = 18.dp),
                ) {
                    Icon(painterResource(R.drawable.ic_share), contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Ссылка")
                }
                if (pickerMode) {
                    FilledTonalButton(
                        onClick = {
                            dialog = "Подписка пула" to subscriptionText(repository, pool)
                        },
                        enabled = repository.profiles.isNotEmpty(),
                        modifier = Modifier.weight(1f).tvFocusRing(radius = 18.dp),
                    ) {
                        Text("Подписка")
                    }
                }
            }
        }

        dialog?.let { (title, content) ->
            ShareDialog(title = title, content = content, onDismiss = { dialog = null })
        }
    }
    if (serverPicker) {
        ServerPickerDialog(repository, runner, client) { serverPicker = false }
    }
    if (tab != 0 && tab != settingsTab) {
        if (pickerMode) {
            when (UserTab.entries[tab]) {
                UserTab.POOL -> PoolScreen(pool, repository, scanPicker, gasClient, runner)
                UserTab.PROFILE -> ProfileScreen(repository, runner)
                UserTab.PICKER -> PickerScreen(repository, scanPicker, pool)
                else -> Unit
            }
        } else if (tab == VpnTab.SERVERS.ordinal) {
            ServersScreen(repository, runner)
        }
    }
    }
    SeasonalBurst(trigger = burst, modifier = Modifier.matchParentSize())
    }
}

// ------------------------------------------------------------------ sharing

@Composable
private fun ShareDialog(title: String, content: String, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val compact = isCompactUi()
    val compactScreen = isCompactScreen()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(if (compact) 10.dp else 14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .then(if (compactScreen) Modifier else Modifier.heightIn(max = dialogListMaxHeight()))
                    .verticalScroll(rememberScrollState()),
            ) {
                QrCode(content)
                Text(
                    text = content,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    shareText(context, title, content)
                    onDismiss()
                },
                modifier = Modifier.tvFocusRing(radius = 22.dp),
            ) {
                Text("Отправить")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.tvFocusRing(radius = 18.dp)) {
                Text("Закрыть")
            }
        },
    )
}

/** Exports the picker tunnel log as a txt file and hands it to any app. */
private fun shareTunnelLog(context: Context) {
    val file = runCatching { TunnelLog.shared(context).export() }.getOrNull()
    if (file == null) {
        shareText(context, "Лог CF Picker", TunnelLog.shared(context).snapshot())
        return
    }
    val uri = runCatching {
        FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
    }.getOrNull()
    if (uri == null) {
        shareText(context, file.name, TunnelLog.shared(context).snapshot())
        return
    }
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_STREAM, uri)
        putExtra(Intent.EXTRA_SUBJECT, file.name)
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    context.startActivity(Intent.createChooser(intent, file.name))
}

private fun shareText(context: Context, subject: String, text: String) {
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, subject)
        putExtra(Intent.EXTRA_TEXT, text)
    }
    context.startActivity(Intent.createChooser(intent, subject))
}

/** Every profile with its live addresses, one share link per address. */
private fun poolShareLinks(repository: ProfileRepository, pool: AddressPool): List<String> {
    val active = pool.working()
    val links = mutableListOf<String>()
    repository.profiles.forEach { profile ->
        val entries = active.filter {
            it.profileId == profile.id || (it.port == profile.port && it.transport == profile.transport)
        }
        if (entries.isEmpty()) {
            ProfileShare.link(profile).takeIf { it.isNotEmpty() }?.let { links += it }
        } else {
            links += ProfileShare.poolLinks(profile, entries, pool.activeName)
        }
    }
    return links
}

/** The same links base64-encoded, the shape a subscription URL returns. */
private fun subscriptionText(repository: ProfileRepository, pool: AddressPool): String =
    ProfileShare.subscription(poolShareLinks(repository, pool))

// ---------------------------------------------------------------- profile

/**
 * The source profile of the picker: every scan, pool and address change is
 * built from this one profile. Subscriptions and their groups live in the
 * Tunnel mode, so this tab only picks, adds and shares a profile.
 */
@Composable
private fun ProfileScreen(repository: ProfileRepository, runner: XrayRunner) {
    val scope = rememberCoroutineScope()
    var addOpen by rememberSaveable { mutableStateOf(false) }
    var profilesOpen by rememberSaveable { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var dialog by remember { mutableStateOf<Pair<String, String>?>(null) }
    val source = repository.selected

    SectionCard("Исходный профиль") {
        Text(
            text = source?.name ?: "не выбран",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
        )
        Spacer(Modifier.height(4.dp))
        Text(
            text = source?.endpoint ?: "—",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(10.dp))
        KeyValueRow("Транспорт", source?.transportLabel ?: "—")
        KeyValueRow("SNI", source?.let { it.sni.ifEmpty { it.host } }.orEmpty().ifEmpty { "—" })
        KeyValueRow("Ожидаемый выход", source?.expectedExitIp.orEmpty().ifEmpty { "любой" })
        KeyValueRow(
            "Проверка",
            when {
                source == null -> "—"
                source.checkAt == 0L -> "не проверялся"
                source.checkOk == true ->
                    "${source.checkLatencyMs} мс · ${ago(source.checkAt, System.currentTimeMillis())}"
                else -> "не отвечает · ${ago(source.checkAt, System.currentTimeMillis())}"
            },
        )
        Spacer(Modifier.height(10.dp))
        PendingNote(
            "От этого профиля работают подбор адресов, пул и смена IP: берётся его транспорт, " +
                "TLS и SNI, а адрес подставляется из проверенных. Это свой список: профили " +
                "Tunnel здесь не видны и наоборот. Подписки и группы живут в режиме Tunnel.",
        )
        Spacer(Modifier.height(12.dp))
        ButtonGroup(spacing = 10.dp) { item ->
            Button(
                onClick = { profilesOpen = true },
                enabled = repository.profiles.isNotEmpty(),
                modifier = item.tvFocusRing(radius = 18.dp),
            ) {
                Text("Сменить профиль", textAlign = TextAlign.Center)
            }
            if (source != null) {
                OutlinedButton(
                    onClick = { dialog = "Профиль «${source.name}»" to ProfileShare.link(source) },
                    modifier = item.tvFocusRing(radius = 18.dp),
                ) {
                    Text("Ссылка", textAlign = TextAlign.Center)
                }
            }
        }
    }

    SectionCard("Профили") {
        AdaptiveHeaderRow(
            start = { modifier ->
                Column(modifier) {
                    Text(
                        text = "Список профилей",
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.SemiBold,
                    )
                    PendingNote(
                        if (repository.profiles.isEmpty()) "профилей нет"
                        else "${repository.profiles.size} всего",
                    )
                }
            },
            action = {
                TextButton(
                    onClick = { profilesOpen = !profilesOpen },
                    modifier = Modifier.tvFocusRing(radius = 14.dp),
                ) {
                    Text(if (profilesOpen) "Скрыть" else "Показать")
                }
            },
        )
        if (!profilesOpen) {
            Spacer(Modifier.height(6.dp))
            PendingNote("Список скрыт, чтобы вкладка не росла. Нажмите «Показать».")
        } else if (repository.profiles.isEmpty()) {
            Spacer(Modifier.height(6.dp))
            Text("Профилей нет", style = MaterialTheme.typography.bodyLarge)
            Spacer(Modifier.height(4.dp))
            PendingNote(
                "Поддерживаются VLESS, VMess, Trojan, Shadowsocks, SOCKS и HTTP — " +
                    "с TCP, WebSocket, gRPC, HTTP/2, HTTPUpgrade, XHTTP, mKCP и QUIC, " +
                    "включая TLS и REALITY.",
            )
        } else {
            Spacer(Modifier.height(8.dp))
            repository.sortedProfiles.forEachIndexed { index, profile ->
                if (index > 0) HorizontalDivider(Modifier.padding(vertical = 10.dp))
                ProfileRow(
                    profile = profile,
                    active = profile.id == repository.selectedId,
                    onSelect = {
                        repository.selectFor(ClientKind.PICKER, profile.id)
                        profilesOpen = false
                    },
                    onShare = {
                        dialog = "Профиль «${profile.name}»" to ProfileShare.link(profile)
                    },
                    onRemove = {
                        repository.remove(profile.id)
                        message = "Удалён профиль «${profile.name}»"
                    },
                )
            }
        }
    }

    SectionCard("Добавить") {
        Text(
            text = "Ссылка профиля или список ссылок: vless, vmess, trojan, shadowsocks, socks, http. " +
                "Подписка добавляется в режиме Tunnel — там же её группы.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(12.dp))
        Button(
            onClick = { addOpen = true },
            modifier = Modifier.fillMaxWidth().tvFocusRing(radius = 18.dp),
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_subscriptions),
                contentDescription = null,
                modifier = Modifier.size(18.dp),
            )
            Spacer(Modifier.width(8.dp))
            Text("Добавить ссылку профиля")
        }
    }

    ProfileCheckCard(repository, runner)

    message?.let { text ->
        SectionCard("Результат") { Text(text, style = MaterialTheme.typography.bodyMedium) }
    }

    if (addOpen) {
        AddSourceDialog(
            busy = busy,
            onDismiss = { if (!busy) addOpen = false },
            onSubmit = { raw ->
                scope.launch {
                    busy = true
                    message = try {
                        if (looksLikeSubscription(raw)) {
                            "Это подписка — добавьте её в режиме Tunnel"
                        } else {
                            val batch = ShareLinks.parse(raw)
                            if (batch.isEmpty) {
                                "Не понял формат: нужна ссылка профиля или список ссылок"
                            } else {
                                describe(batch, repository.addAll(batch.profiles))
                            }
                        }
                    } catch (error: Throwable) {
                        "Не удалось добавить: ${error.javaClass.simpleName} ${error.message.orEmpty()}"
                    }
                    busy = false
                    addOpen = false
                }
            },
        )
    }

    dialog?.let { (title, content) ->
        ShareDialog(title = title, content = content, onDismiss = { dialog = null })
    }
}

/**
 * One dialog for both kinds of input. A plain https link is a subscription;
 * anything else is parsed as a profile link or a list of them. A code from the
 * camera goes into the same field, so the user can check it before adding.
 */
@Composable
internal fun AddSourceDialog(
    busy: Boolean,
    onDismiss: () -> Unit,
    onSubmit: (String) -> Unit,
) {
    var text by rememberSaveable { mutableStateOf("") }
    var scan by remember { mutableStateOf(false) }
    val compact = isCompactUi()

    if (scan) {
        QrScanner(
            onClose = { scan = false },
            onResult = { value ->
                text = value
                scan = false
            },
        )
        return
    }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("Добавить") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                AppTextField(
                    value = text,
                    onValueChange = { text = it },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = if (compact) 2 else 4,
                    label = "Ссылка или список",
                    placeholder = "https://…/sub · vless://… · vmess://… · ss://…",
                )
                Spacer(Modifier.height(10.dp))
                OutlinedButton(
                    onClick = { scan = true },
                    enabled = !busy,
                    modifier = Modifier.fillMaxWidth().tvFocusRing(radius = 18.dp),
                ) {
                    Text("Сканировать QR")
                }
                Spacer(Modifier.height(8.dp))
                PendingNote(
                    "Подписка скачивается сама. Ссылку профиля можно вставить текстом или " +
                        "прочитать камерой.",
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onSubmit(text) },
                enabled = text.isNotBlank() && !busy,
                modifier = Modifier.tvFocusRing(radius = 22.dp),
            ) {
                Text(if (busy) "Добавляю…" else "Добавить")
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                enabled = !busy,
                modifier = Modifier.tvFocusRing(radius = 18.dp),
            ) {
                Text("Отмена")
            }
        },
    )
}

/** A subscription URL is a plain link; an HTTP proxy link carries a login and a port. */
internal fun looksLikeSubscription(raw: String): Boolean {
    val value = raw.trim()
    if (!value.startsWith("http://", true) && !value.startsWith("https://", true)) return false
    if (value.any { it == '\n' || it == '\r' }) return false
    val uri = runCatching { Uri.parse(value) }.getOrNull() ?: return false
    return !(uri.userInfo != null && uri.port > 0)
}

/**
 * Chooses the server of the Tunnel mode right from the connect screen.
 * One group chip per subscription and one for links added by hand.
 */
@Composable
private fun ServerPickerDialog(
    repository: ProfileRepository,
    runner: XrayRunner,
    client: ClientKind,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var pickGroup by remember { mutableStateOf(ProfileRepository.ALL_GROUPS) }
    val groups = buildList {
        add("" to "Ручные")
        repository.subscriptions.forEach { url -> add(url to repository.subscriptionName(url)) }
    }
    val shown = repository.sorted(
        if (pickGroup == ProfileRepository.ALL_GROUPS) repository.profiles
        else repository.inGroup(pickGroup),
    )
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Выбор сервера") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    FilterChip(
                        selected = pickGroup == ProfileRepository.ALL_GROUPS,
                        onClick = { pickGroup = ProfileRepository.ALL_GROUPS },
                        label = { Text("Все · ${repository.profiles.size}") },
                        modifier = Modifier.tvFocusRing(radius = 12.dp),
                    )
                    groups.forEach { (key, label) ->
                        val count = repository.inGroup(key).size
                        FilterChip(
                            selected = pickGroup == key,
                            onClick = { pickGroup = key },
                            label = { Text("$label · $count") },
                            modifier = Modifier.tvFocusRing(radius = 12.dp),
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                if (repository.profiles.isEmpty()) {
                    PendingNote("Серверов нет. Добавьте подписку или ссылку на вкладке «Серверы».")
                } else if (shown.isEmpty()) {
                    PendingNote("В этой группе нет серверов")
                } else {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        shown.forEach { profile ->
                            val active = profile.id == repository.selectedId
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable {
                                        repository.selectFor(client, profile.id)
                                        ProfileSwitcher.choose(repository, runner, scope, profile.id)
                                        onDismiss()
                                    }
                                    .tvFocusRing(radius = 12.dp)
                                    .padding(horizontal = 8.dp, vertical = 8.dp),
                            ) {
                                Text(
                                    text = profile.name + if (active) " · выбран" else "",
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                                    color = if (active) {
                                        MaterialTheme.colorScheme.primary
                                    } else {
                                        MaterialTheme.colorScheme.onSurface
                                    },
                                )
                                Text(
                                    text = profile.endpoint,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = profileCheckLine(profile),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = when (profile.checkOk) {
                                        true -> MaterialTheme.colorScheme.primary
                                        false -> MaterialTheme.colorScheme.error
                                        null -> MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.tvFocusRing(radius = 18.dp)) {
                Text("Закрыть")
            }
        },
    )
}

@Composable
internal fun ProfileRow(
    profile: Profile,
    active: Boolean,
    onSelect: () -> Unit,
    onShare: () -> Unit,
    onRemove: () -> Unit,
) {
    // A tap anywhere on the card selects the profile; the chosen one keeps a
    // coloured outline, so it stands out in a long list.
    val compact = isCompactUi()
    val shape = RoundedCornerShape(18.dp)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .border(
                width = if (active) 2.dp else 1.dp,
                color = if (active) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.outlineVariant
                },
                shape = shape,
            )
            .clickable(onClick = onSelect)
            .tvFocusRing(radius = 18.dp)
            .padding(horizontal = 14.dp, vertical = 10.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = profile.name,
                    style = MaterialTheme.typography.bodyLarge,
                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                    color = if (active) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.onSurface
                    },
                )
                Text(
                    text = profile.summary,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = profile.endpoint +
                        (if (profile.sni.isNotEmpty()) " · SNI ${profile.sni}" else ""),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                // The last real check, so the list itself tells which server to take.
                Text(
                    text = when {
                        profile.checkAt == 0L -> "не проверялся"
                        profile.checkOk == true ->
                            "${profile.checkLatencyMs} мс" +
                                (if (profile.checkKbps > 0) " · ${speedText(profile.checkKbps)}" else "") +
                                " · ${ago(profile.checkAt, System.currentTimeMillis())}"
                        else -> "не отвечает · ${ago(profile.checkAt, System.currentTimeMillis())}"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = when (profile.checkOk) {
                        true -> MaterialTheme.colorScheme.primary
                        false -> MaterialTheme.colorScheme.error
                        null -> MaterialTheme.colorScheme.onSurfaceVariant
                    },
                )
                if (active && compact) {
                    Text(
                        text = "Выбран",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }
            if (active && !compact) {
                Text(
                    text = "Выбран",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
        }
        ButtonGroup(spacing = 4.dp, compact = compact) { item ->
            TextButton(
                onClick = onShare,
                modifier = item.tvFocusRing(radius = 18.dp),
            ) { Text("Поделиться") }
            TextButton(
                onClick = onRemove,
                modifier = item.tvFocusRing(radius = 18.dp),
            ) { Text("Удалить") }
        }
    }
}

internal fun describe(batch: ShareLinks.Batch, added: Int): String {
    val parts = mutableListOf<String>()
    parts += "Добавлено профилей: $added"
    if (batch.skipped.isNotEmpty()) {
        parts += "пропущено: ${batch.skipped.size} (${batch.skipped.first()})"
    }
    return parts.joinToString(", ")
}

private data class InstalledApp(val pkg: String, val label: String, val icon: ImageBitmap?)

/** Launchable apps the owner can route through or around the tunnel. */
private fun installedApps(context: Context): List<InstalledApp> {
    val manager = context.packageManager
    val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    @Suppress("DEPRECATION")
    val resolved = manager.queryIntentActivities(intent, 0)
    return resolved.mapNotNull { info ->
        val pkg = info.activityInfo.packageName
        if (pkg == context.packageName) return@mapNotNull null
        val icon = runCatching {
            info.loadIcon(manager).toBitmap(96, 96).asImageBitmap()
        }.getOrNull()
        val label = runCatching { info.loadLabel(manager).toString() }.getOrDefault(pkg)
        InstalledApp(pkg, label, icon)
    }.distinctBy { it.pkg }.sortedBy { it.label.lowercase() }
}

@Composable
private fun AppPickerDialog(
    apps: List<InstalledApp>,
    selected: Set<String>,
    onToggle: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Приложения") },
        text = {
            if (apps.isEmpty()) {
                Text("Список приложений пуст", style = MaterialTheme.typography.bodyMedium)
            } else {
                LazyColumn(modifier = Modifier.heightIn(max = dialogListMaxHeight())) {
                    items(apps, key = { it.pkg }) { app ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .clickable { onToggle(app.pkg) }
                                .padding(vertical = 8.dp, horizontal = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            if (app.icon != null) {
                                Image(
                                    bitmap = app.icon,
                                    contentDescription = null,
                                    modifier = Modifier.size(32.dp),
                                )
                                Spacer(Modifier.width(12.dp))
                            }
                            Text(
                                text = app.label,
                                modifier = Modifier.weight(1f),
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Checkbox(
                                checked = app.pkg in selected,
                                onCheckedChange = { onToggle(app.pkg) },
                            )
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.tvFocusRing(radius = 18.dp)) {
                Text("Готово")
            }
        },
    )
}

internal fun startTunnel(context: Context, socksPort: Int) {
    val intent = Intent(context, CfVpnService::class.java)
        .setAction(CfVpnService.ACTION_START)
        .putExtra(CfVpnService.EXTRA_SOCKS_PORT, socksPort)
    ContextCompat.startForegroundService(context, intent)
}

/** Stops our tunnel and waits until the system has released the TUN. */
internal suspend fun stopTunnelAndWait(context: Context, runner: XrayRunner? = null) {
    if (VpnState.running) {
        runCatching {
            context.startService(
                Intent(context, CfVpnService::class.java).setAction(CfVpnService.ACTION_STOP),
            )
        }
        runner?.stop()
        val deadline = System.currentTimeMillis() + 5_000L
        while (VpnState.running && System.currentTimeMillis() < deadline) delay(100)
    } else {
        runner?.stop()
    }
}

// ------------------------------------------------------------------- picker

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PickerScreen(repository: ProfileRepository, picker: Picker, pool: AddressPool) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val profile = repository.selected
    var target by rememberSaveable { mutableIntStateOf(3) }
    var targetDialog by remember { mutableStateOf(false) }
    var manualIp by rememberSaveable { mutableStateOf("") }
    var resultsOpen by rememberSaveable { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    val vpnOn = VpnState.running
    val summary = picker.lastSummary
    val passed = picker.results.count { it.e2eOk }
    val variants = profile?.let { repository.scanVariants(it) } ?: emptyList()
    val tlsLine = variants.joinToString(" · ") { variant ->
        "${variant.port}: ${picker.tlsByPort.firstOrNull { it.first == variant.port }?.second ?: 0}"
    }

    SectionCard("Подбор CF IP") {
        KeyValueRow("Профиль", profile?.name ?: "не выбран")
        KeyValueRow("Транспорты", variants.joinToString(" + ") { "${it.transportLabel} ${it.port}" }.ifEmpty { "—" })
        KeyValueRow("SNI", profile?.let { it.sni.ifEmpty { it.host } }.orEmpty().ifEmpty { "—" })
        KeyValueRow("Ожидаемый выход", profile?.expectedExitIp.orEmpty().ifEmpty { "любой" })
        KeyValueRow("В остывании", picker.restingCount.toString())
        Spacer(Modifier.height(6.dp))
        KeyValueRow("TLS", "проверено ${picker.tested} · прошло ${picker.tlsPassed}")
        KeyValueRow("TLS по портам", tlsLine.ifEmpty { "—" })
        KeyValueRow("E2E", "попыток ${picker.admitted} · рабочих $passed")
        KeyValueRow("Подсети", "проверено ${picker.blocksScanned} · с TLS ${picker.blocksWithTls}")
        Spacer(Modifier.height(14.dp))
        OutlinedButton(
            onClick = { targetDialog = true },
            enabled = !picker.running,
            modifier = Modifier.fillMaxWidth().tvFocusRing(radius = 18.dp),
        ) {
            Text("Цель: $target рабочих на транспорт · изменить")
        }
        Spacer(Modifier.height(12.dp))
        Button(
            onClick = {
                val chosen = repository.selected
                if (chosen == null) {
                    message = "Сначала выберите профиль на вкладке «Профиль»"
                } else {
                    message = null
                    scope.launch {
                        stopTunnelAndWait(context, XrayRunner.shared(context))
                        // Stability runs in parallel with the scan and watches the
                        // pool: every fresh subnet is checked as soon as it appears.
                        StabilityChecker.startLive(pool, XrayRunner.shared(context), chosen) { picker.busy }
                        // Runs in the picker's own scope, so a tab switch does not kill it.
                        picker.startScan(repository.scanVariants(chosen), target)
                    }
                }
            },
            enabled = profile != null && !picker.running,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 52.dp)
                .tvFocusRing(radius = 26.dp),
        ) {
            Text(if (picker.running) "Ищу…" else "Подобрать IP · цель $target")
        }
        if (picker.running) {
            TextButton(
                onClick = { picker.cancel() },
                modifier = Modifier.fillMaxWidth().tvFocusRing(radius = 18.dp),
            ) {
                Text("Остановить подбор")
            }
        }
        Spacer(Modifier.height(6.dp))
        AnimatedContent(
            targetState = picker.status,
            transitionSpec = { fadeIn(tween(180)) togetherWith fadeOut(tween(120)) },
            label = "status",
        ) { text -> PendingNote(text) }
        if (StabilityChecker.running) {
            Spacer(Modifier.height(6.dp))
            KeyValueRow(
                "Стабильность",
                "${StabilityChecker.good} из ${StabilityChecker.targetTotal} · проверено ${StabilityChecker.tested}",
            )
            if (StabilityChecker.progress.isNotEmpty()) PendingNote(StabilityChecker.progress)
        }
        if (vpnOn) {
            PendingNote("VPN выключится сам перед подбором: сканер запускает своё ядро на отдельном порту.")
        }
        picker.lastError?.let { PendingNote(it) }
    }

    if (picker.blocks.isNotEmpty()) {
        SectionCard("Подсети · срез") {
            PendingNote(
                "TLS и E2E по каждой /24, где что-то прошло. Худшие подсети уходят в конец " +
                    "следующего подбора, лучшие — в начало. Удачи гаснут за сутки, опыт у каждой " +
                    "сети свой" + if (picker.experience.isNotEmpty()) ": сейчас ${picker.experience}." else ".",
            )
            Spacer(Modifier.height(10.dp))
            picker.blocks.take(8).forEach { row ->
                KeyValueRow(
                    "${row.prefix}.0/24",
                    "TLS ${row.tlsOk} из ${row.tested} · E2E ${row.e2eOk}",
                )
            }
        }
    }

    NightScheduleCard()

    SectionCard("Проверить свой адрес") {
        AppTextField(
            value = manualIp,
            onValueChange = { manualIp = it },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            label = "IP из пула",
            placeholder = "например 203.0.113.17",
        )
        Spacer(Modifier.height(10.dp))
        FilledTonalButton(
            onClick = {
                val chosen = repository.selected
                if (chosen != null) {
                    message = null
                    scope.launch {
                        stopTunnelAndWait(context, XrayRunner.shared(context))
                        picker.startVerify(chosen, manualIp.trim())
                    }
                }
            },
            enabled = manualIp.isNotBlank() && profile != null && !picker.running,
            modifier = Modifier.fillMaxWidth().tvFocusRing(radius = 18.dp),
        ) {
            Text("Проверить адрес")
        }
        Spacer(Modifier.height(8.dp))
        PendingNote(
            "Тот же строгий путь, что у скана: TLS с SNI и проверкой сертификата, потом E2E через ядро " +
                "с ожидаемым exit IP. Провал отправляет адрес в остывание.",
        )
    }

    SectionCard("Результаты · ${picker.results.size}") {
        AdaptiveHeaderRow(
            start = { modifier ->
                Text(
                    text = "Рабочих: ${picker.results.count { it.e2eOk }}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = modifier,
                )
            },
            action = {
                if (picker.results.isNotEmpty()) {
                    TextButton(
                        onClick = { resultsOpen = !resultsOpen },
                        modifier = Modifier.tvFocusRing(radius = 18.dp),
                    ) {
                        Text(if (resultsOpen) "Скрыть" else "Показать")
                    }
                }
            },
        )
        if (!resultsOpen && picker.results.isNotEmpty()) {
            PendingNote("Список скрыт, чтобы вкладка не росла бесконечно. Нажмите «Показать».")
        }
        if (picker.results.isEmpty()) {
            Text("Пока пусто", style = MaterialTheme.typography.bodyLarge)
            Spacer(Modifier.height(4.dp))
            PendingNote(
                "Сначала TLS-префильтр: реальный handshake к адресу с SNI сервера и проверкой, " +
                    "что сертификат действительно выписан на этот домен. Потом строгий E2E через ядро " +
                    "с обязательным ожидаемым exit IP.",
            )
        } else if (resultsOpen) {
            picker.results.forEachIndexed { index, result ->
                if (index > 0) HorizontalDivider(Modifier.padding(vertical = 10.dp))
                Column(Modifier.fillMaxWidth()) {
                    Text(
                        text = result.ip,
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = if (result.e2eOk) FontWeight.SemiBold else FontWeight.Normal,
                    )
                    Text(
                        text = "${result.transport} · ${if (result.e2eOk) "E2E PASS" else "E2E FAIL"} · " +
                            "${result.latencyMs} мс · выход ${result.exitIp ?: "—"} · TLS ${result.tlsLatencyMs} мс",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    result.error?.let { PendingNote(it) }
                    if (result.e2eOk) {
                        val owner = repository.profiles.firstOrNull { it.id == result.profileId }
                        if (owner != null) {
                            Row(horizontalArrangement = Arrangement.End, modifier = Modifier.fillMaxWidth()) {
                                TextButton(
                                    onClick = {
                                        repository.updateServer(owner.id, result.ip)
                                        message = "Профиль «${owner.name}» переключён на ${result.ip}"
                                    },
                                ) {
                                    Text("Применить")
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    SectionCard("Экспорт") {
        PendingNote(
            "Формат как у скрипта: picker_results.json (summary + каждый результат) и " +
                "stage3_payload.json (только E2E PASS). Сохраняется в Download/CFPicker.",
        )
        Spacer(Modifier.height(10.dp))
        Button(
            onClick = {
                val report = summary
                if (report != null) {
                    message = "Сохранено: " + ScanExport.save(context, report, picker.results.toList())
                }
            },
            enabled = summary != null && picker.results.isNotEmpty() && !picker.running,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Сохранить отчёт")
        }
    }

    message?.let { text ->
        SectionCard("Сообщение") { Text(text, style = MaterialTheme.typography.bodyMedium) }
    }

    if (targetDialog) {
        TargetDialog(
            current = target,
            onPick = { target = it },
            onDismiss = { targetDialog = false },
        )
    }
}

/** Target per transport: quick presets plus an arbitrary number of addresses. */
@Composable
private fun TargetDialog(current: Int, onPick: (Int) -> Unit, onDismiss: () -> Unit) {
    var custom by remember { mutableStateOf("") }
    val typed = custom.toIntOrNull()?.takeIf { it in TARGET_RANGE }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Сколько рабочих адресов") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(
                    "Цель считается на каждый транспорт. Чем больше цель, тем дольше подбор: " +
                        "адреса доказываются по одному через ядро.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(10.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    TARGET_PRESETS.forEach { count ->
                        FilterChip(
                            selected = current == count,
                            onClick = { onPick(count); onDismiss() },
                            label = { Text("$count") },
                            modifier = Modifier.tvFocusRing(radius = 12.dp),
                        )
                    }
                }
                Spacer(Modifier.height(12.dp))
                AppTextField(
                    value = custom,
                    onValueChange = { value -> custom = value.filter(Char::isDigit).take(3) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    label = "Своё число",
                    placeholder = "например 25",
                    supportingText = "${TARGET_RANGE.first}–${TARGET_RANGE.last}",
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    typed?.let(onPick)
                    onDismiss()
                },
                enabled = typed != null,
                modifier = Modifier.tvFocusRing(radius = 18.dp),
            ) { Text("Применить") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.tvFocusRing(radius = 18.dp)) {
                Text("Отмена")
            }
        },
    )
}

private val TARGET_RANGE = 1..200
private val TARGET_PRESETS = listOf(3, 5, 10, 20, 30)
private val POOL_PRESETS = listOf("Мобильный", "Дом", "Yota", "МТС", "Ростелеком")

/** Name for a new pool, with the networks most people use as quick picks. */
@Composable
private fun PoolNameDialog(
    title: String,
    initial: String,
    onDone: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var name by remember { mutableStateOf(initial) }
    val clean = name.trim()

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                AppTextField(
                    value = name,
                    onValueChange = { name = it.take(40) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    label = "Название",
                    placeholder = "например, Yota",
                )
                Spacer(Modifier.height(10.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    POOL_PRESETS.forEach { preset ->
                        FilterChip(
                            selected = clean == preset,
                            onClick = { name = preset },
                            label = { Text(preset) },
                            modifier = Modifier.tvFocusRing(radius = 12.dp),
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onDone(clean) }, enabled = clean.isNotEmpty()) {
                Text("Сохранить")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Отмена") } },
    )
}

// --------------------------------------------------------------------- pool

@Composable
private fun PoolScreen(
    pool: AddressPool,
    repository: ProfileRepository,
    picker: Picker,
    gas: GasClient,
    runner: XrayRunner,
) {
    val scope = rememberCoroutineScope()
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var message by remember { mutableStateOf<String?>(null) }
    var dialog by remember { mutableStateOf<Pair<String, String>?>(null) }
    var gasBusy by remember { mutableStateOf(false) }
    var gasUrlDraft by remember { mutableStateOf(gas.baseUrl) }
    var poolDialog by remember { mutableStateOf(false) }
    var renameDialog by remember { mutableStateOf(false) }
    var clearDialog by remember { mutableStateOf(false) }
    // 150 rows make the tab unreadable, so the list starts folded.
    var workingOpen by rememberSaveable { mutableStateOf(false) }
    val vpnOn = VpnState.running
    val context = LocalContext.current
    val follow = remember { NetworkFollow.shared(context) }
    val binding = pool.activePool?.network ?: PoolNetwork.ANY

    // Cooldowns are wall-clock, so the screen re-reads the clock while it is open.
    LaunchedEffect(Unit) {
        while (true) {
            delay(15_000)
            now = System.currentTimeMillis()
        }
    }

    val active = pool.active(now)
    val verified = pool.verified(now)
    val working = pool.working(now)
    val resting = pool.resting(now)
    val profile = repository.selected

    /** Address of a favourite row that is starting right now. */
    var starting by remember { mutableStateOf<String?>(null) }
    var connectJob by remember { mutableStateOf<Job?>(null) }
    val connectConsent = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startTunnel(context, runner.socksPort)
        } else {
            message = "Система не дала разрешение на VPN"
        }
    }

    /** One tap on a favourite: the tunnel goes up on exactly that address. */
    fun connectFromFavourite(entry: PoolEntry) {
        if (connectJob?.isActive == true) return
        val owner = repository.profiles.firstOrNull { it.id == entry.profileId }
        if (owner == null) {
            message = "Профиль для этого адреса удалён — добавьте его заново"
            return
        }
        connectJob = scope.launch {
            starting = entry.ip
            message = null
            try {
                repository.select(owner.id)
                repository.updateServer(owner.id, entry.ip)
                val error = runner.start(owner.copy(server = entry.ip, raw = ""))
                if (error != null) {
                    message = "Ядро не поднялось: $error"
                    return@launch
                }
                VpnState.currentAddress = entry.ip
                VpnState.currentProfileName = owner.name
                VpnState.lastError = null
                val prepare = VpnService.prepare(context)
                if (prepare != null) {
                    connectConsent.launch(prepare)
                } else {
                    startTunnel(context, runner.socksPort)
                    // Already up: a new TUN makes the apps reconnect at once.
                    if (VpnState.running) CfVpnService.requestTunnelRefresh(context)
                }
                message = "Туннель поднимается на ${entry.ip}"
            } finally {
                starting = null
            }
        }
    }

    SectionCard("Пулы") {
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            pool.pools.forEach { info ->
                FilterChip(
                    selected = info.id == pool.activePoolId,
                    onClick = { pool.selectPool(info.id) },
                    label = { Text("${info.name} · ${pool.workingIn(info.id, now)}") },
                )
            }
            FilterChip(
                selected = false,
                onClick = { poolDialog = true },
                label = { Text("+ Пул") },
            )
        }
        Spacer(Modifier.height(8.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            TextButton(onClick = { renameDialog = true }) { Text("Переименовать") }
            if (pool.pools.size > 1) {
                TextButton(onClick = { pool.removePool(pool.activePoolId) }) {
                    Text("Удалить вкладку")
                }
            }
        }
        PendingNote(
            "Один пул на одну сеть: мобильный, дом, Yota — как удобно. Активная вкладка — это " +
                "адреса для VPN, подписки и списков ниже.",
        )
        Spacer(Modifier.height(12.dp))
        Text("Сеть этого пула", style = MaterialTheme.typography.labelLarge)
        Spacer(Modifier.height(6.dp))
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            PoolNetwork.keys.forEach { key ->
                FilterChip(
                    selected = binding == key,
                    onClick = {
                        pool.setPoolNetwork(pool.activePoolId, key)
                        // Bound to the network in use: take it over right away.
                        if (key == follow.currentNetwork) follow.force()
                    },
                    label = { Text(PoolNetwork.label(key)) },
                )
            }
        }
        Spacer(Modifier.height(6.dp))
        PendingNote(
            "Пул \"${pool.activeName}\" включается сам, когда телефон переходит в эту сеть. " +
                "Сейчас сеть: ${PoolNetwork.label(follow.currentNetwork)}." +
                if (follow.lastSwitchedTo.isNotEmpty()) {
                    " Последняя автосмена: пул \"${follow.lastSwitchedTo}\"."
                } else {
                    ""
                },
        )
    }

    SectionCard("Пул адресов · ${pool.activeName}") {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
            StatTile("В работе", working.size.toString(), Modifier.weight(1f))
            StatTile("Остывают", resting.count { !it.banned }.toString(), Modifier.weight(1f))
            StatTile("Всего", pool.entries.size.toString(), Modifier.weight(1f))
        }
        Spacer(Modifier.height(12.dp))
        PendingNote(
            "Провал по адресу отправляет его в остывание: 15 минут, час, 6 часов, сутки. " +
                "Пока адрес отдыхает, сканы и подписка его не берут.",
        )
        Spacer(Modifier.height(6.dp))
        PendingNote(
            "Порядок — по скорости: сначала быстрые адреса. При подборе читается 10 МБ, " +
                "в туннеле — 600 КБ раз в 20 минут. Адрес меняется сам, если скорость в туннеле " +
                "ниже 1,5 Мбит/с или меньше 15% от лучшего живого замера, два раза подряд.",
        )
        Spacer(Modifier.height(6.dp))
        PendingNote(
            "♥ Нравится поднимает адрес и его подсеть выше при автоподключении. " +
                "«Удалить подсеть» убирает все её адреса и закрывает эту /24 для подбора.",
        )
        Spacer(Modifier.height(6.dp))
        PendingNote(
            "После проверки стабильности туннель берёт адреса только из списка «Проверенные». " +
                "Новые адреса из подбора ждут в пуле до следующей проверки.",
        )
        Spacer(Modifier.height(12.dp))
        ButtonGroup(spacing = 10.dp) { item ->
            Button(
                onClick = {
                    val chosen = repository.selected
                    if (chosen != null) {
                        val entries = working.filter {
                            it.profileId == chosen.id ||
                                (it.port == chosen.port && it.transport == chosen.transport)
                        }
                        val links = if (entries.isEmpty()) {
                            listOf(ProfileShare.link(chosen, poolName = pool.activeName))
                        } else {
                            ProfileShare.poolLinks(chosen, entries, pool.activeName)
                        }
                        dialog = "Подписка пула" to ProfileShare.subscription(links)
                    }
                },
                enabled = profile != null && working.isNotEmpty(),
                modifier = item,
            ) {
                Icon(painterResource(R.drawable.ic_share), contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Поделиться", textAlign = TextAlign.Center)
            }
            FilledTonalButton(
                onClick = {
                    val chosen = repository.selected ?: return@FilledTonalButton
                    val best = working.firstOrNull {
                        it.profileId == chosen.id ||
                            (it.port == chosen.port && it.transport == chosen.transport)
                    }
                    if (best == null) {
                        message = "Нет рабочих адресов под этот профиль"
                    } else {
                        dialog = "Ссылка профиля" to ProfileShare.link(chosen, best.ip)
                    }
                },
                enabled = profile != null && working.isNotEmpty(),
                modifier = item,
            ) {
                Text("QR профиля", textAlign = TextAlign.Center)
            }
        }
        if (message != null) {
            Spacer(Modifier.height(8.dp))
            PendingNote(message.orEmpty())
        }
    }

    SectionCard("Проверка стабильности") {
        PendingNote(
            "Для каждой подсети /24 берёт адреса по очереди, пока не найдёт " +
                "${StabilityChecker.TARGET_PER_SUBNET} стабильных. Хороший адрес проходит " +
                "10 запросов с паузой 2 с, загрузку 10 МБ и простой 105 с. Плохой сразу удаляется из пула.",
        )
        Spacer(Modifier.height(6.dp))
        PendingNote(
            "При подборе IP проверка идёт параллельно: каждая новая подсеть сразу берётся в работу, " +
                "а к концу подбора стабильные адреса уже готовы. Если запустить проверку без подбора, " +
                "она идёт по текущему пулу. Один хороший адрес проверяется около 2,5–3 минут. " +
                "Плохой отсеивается за 10–40 секунд. Шесть адресов проверяются одновременно. " +
                "VPN на время проверки должен быть выключен.",
        )
        Spacer(Modifier.height(10.dp))
        if (StabilityChecker.running) {
            KeyValueRow("Проверено", StabilityChecker.tested.toString())
            KeyValueRow("Стабильных", "${StabilityChecker.good} из ${StabilityChecker.targetTotal}")
            KeyValueRow("Удалено", StabilityChecker.removed.toString())
            if (StabilityChecker.progress.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                PendingNote(StabilityChecker.progress)
            }
            if (StabilityChecker.lastResult.isNotEmpty()) {
                Spacer(Modifier.height(4.dp))
                PendingNote(StabilityChecker.lastResult)
            }
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = { StabilityChecker.cancel() },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Остановить проверку")
            }
        } else {
            if (StabilityChecker.message.isNotEmpty()) {
                PendingNote(StabilityChecker.message)
                Spacer(Modifier.height(8.dp))
            }
            Button(
                onClick = {
                    val chosen = repository.selected
                    if (chosen == null) {
                        message = "Сначала добавьте профиль на вкладке «Профиль»"
                    } else {
                        message = null
                        scope.launch {
                            stopTunnelAndWait(context, XrayRunner.shared(context))
                            StabilityChecker.start(pool, runner, chosen)
                        }
                    }
                },
                enabled = profile != null && pool.entries.isNotEmpty() && !picker.running,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Проверить стабильность · цель ${StabilityChecker.TARGET_PER_SUBNET} на /24")
            }
            if (vpnOn) {
                Spacer(Modifier.height(6.dp))
                PendingNote("VPN выключится сам перед запуском проверки.")
            } else if (picker.running) {
                Spacer(Modifier.height(6.dp))
                PendingNote("Дождитесь конца подбора IP.")
            }
        }
    }

    SectionCard("Личная подписка") {
        PendingNote(
            "Свой GAS: разверните скрипт из gas/Code.gs в Google Apps Script и вставьте сюда " +
                "ссылку веб-приложения (она заканчивается на /exec). Сервер хранит только ваш пул " +
                "и отдаёт его устройству по отдельному ключу.",
        )
        Spacer(Modifier.height(8.dp))
        OutlinedTextField(
            value = gasUrlDraft,
            onValueChange = { gasUrlDraft = it },
            label = { Text("Адрес GAS (…/exec)") },
            modifier = Modifier.fillMaxWidth(),
            minLines = 2,
        )
        val gasUrlChanged = gasUrlDraft.trim() != gas.baseUrl
        if (gasUrlChanged || !gas.paired) {
            Spacer(Modifier.height(8.dp))
            Button(
                onClick = {
                    scope.launch {
                        gasBusy = true
                        val saved = gas.setBase(gasUrlDraft)
                        message = if (!saved.ok) saved.message else gas.pair().message
                        if (saved.ok) gasUrlDraft = gas.baseUrl
                        gasBusy = false
                    }
                },
                enabled = !gasBusy && gasUrlDraft.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    when {
                        gasBusy -> "Подключаюсь…"
                        gas.paired -> "Сменить GAS"
                        else -> "Получить подписку"
                    },
                )
            }
        }
        if (gas.paired) {
            Spacer(Modifier.height(8.dp))
            KeyValueRow("Адресов", gas.publishedLinks.toString())
            KeyValueRow(
                "Обновлено",
                if (gas.updatedAt > 0) ago(gas.updatedAt, now) else "ещё не публиковали",
            )
            Spacer(Modifier.height(12.dp))
            ButtonGroup(spacing = 10.dp) { item ->
                Button(
                    onClick = {
                        val links = poolShareLinks(repository, pool).take(120)
                        scope.launch {
                            gasBusy = true
                            message = gas.publish(links).message
                            gasBusy = false
                        }
                    },
                    enabled = !gasBusy && active.isNotEmpty(),
                    modifier = item,
                ) {
                    Text(if (gasBusy) "Публикую…" else "Опубликовать пул", textAlign = TextAlign.Center)
                }
                FilledTonalButton(
                    onClick = { dialog = "Подписка устройства" to gas.subscriptionUrl },
                    modifier = item,
                ) {
                    Text("QR / ссылка", textAlign = TextAlign.Center)
                }
            }
            Spacer(Modifier.height(4.dp))
            PendingNote("Подписка обновляется вручную — после подбора нажмите «Опубликовать пул».")
            TextButton(onClick = {
                gas.reset()
                message = "Привязка сброшена, можно получить новую подписку"
            }) {
                Text("Сбросить привязку")
            }
        }
    }

    val likedIps = pool.likedEntries()
    val likedSubnetsOfPool = pool.likedSubnets.toList()
    if (likedIps.isNotEmpty() || likedSubnetsOfPool.isNotEmpty()) {
        SectionCard("Избранное · ${likedIps.size + likedSubnetsOfPool.size}") {
            PendingNote(
                "Эти адреса и подсети идут первыми при автоподключении. «Снять» убирает метку.",
            )
            Spacer(Modifier.height(4.dp))
            likedSubnetsOfPool.forEach { block ->
                val count = pool.entries.count { it.subnet == block }
                AdaptiveHeaderRow(
                    start = { modifier ->
                        Column(modifier) {
                            Text("♥ $block.0/24", style = MaterialTheme.typography.titleMedium)
                            Text(
                                if (count > 0) "адресов в пуле: $count" else "адресов в пуле пока нет",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    },
                    action = {
                        TextButton(
                            onClick = { pool.setSubnetLike(block, false) },
                            modifier = Modifier.tvFocusRing(radius = 18.dp),
                        ) { Text("Снять") }
                    },
                )
            }
            likedIps.forEach { entry ->
                Column(modifier = Modifier.fillMaxWidth()) {
                    Text("♥ ${entry.ip}", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "${entry.transportLabel} ${entry.port} · подсеть ${entry.subnet}.0/24",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        TextButton(
                            onClick = { connectFromFavourite(entry) },
                            enabled = starting == null,
                            modifier = Modifier.tvFocusRing(radius = 18.dp),
                        ) {
                            Text(if (starting == entry.ip) "Подключаю…" else "Подключить")
                        }
                        TextButton(
                            onClick = { pool.toggleLike(entry) },
                            modifier = Modifier.tvFocusRing(radius = 18.dp),
                        ) { Text("Снять") }
                    }
                }
            }
        }
    }

    SectionCard("Проверенные · ${verified.size}") {
        if (verified.isEmpty()) {
            PendingNote(
                "Пока пусто. Запустите проверку стабильности: сюда попадут адреса, которые прошли все пункты. " +
                    "Пока список пуст, туннель работает со старым пулом.",
            )
        } else {
            PendingNote(
                "Туннель, автопереключение и подписка берут адреса только из этого списка. " +
                    "Цель — ${StabilityChecker.TARGET_PER_SUBNET} стабильных адреса на каждую /24.",
            )
            verified.forEachIndexed { index, entry ->
                if (index > 0) HorizontalDivider(Modifier.padding(vertical = 10.dp))
                Column(Modifier.fillMaxWidth()) {
                    Text(entry.ip, style = MaterialTheme.typography.titleMedium)
                    Text(
                        "${entry.subnet}.0/24 · ${entry.stableOk}/10 · разброс ${entry.stableJitterMs} мс · " +
                            "${speedText(entry.knownKbps)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.fillMaxWidth()) {
                        TextButton(
                            onClick = {
                                val owner = repository.profiles.firstOrNull { it.id == entry.profileId }
                                if (owner == null) {
                                    message = "Профиль для этого адреса удалён — добавьте его заново"
                                } else {
                                    repository.updateServer(owner.id, entry.ip)
                                    message = "Профиль «${owner.name}» переключён на ${entry.ip}"
                                }
                            },
                            modifier = Modifier.tvFocusRing(radius = 18.dp),
                        ) { Text("Применить") }
                        TextButton(
                            onClick = { pool.forget(entry) },
                            modifier = Modifier.tvFocusRing(radius = 18.dp),
                        ) { Text("Удалить") }
                    }
                }
            }
        }
    }

    SectionCard("Адреса пула · ${active.size}") {
        if (active.isEmpty()) {
            Text("Пока пусто", style = MaterialTheme.typography.bodyLarge)
            Spacer(Modifier.height(4.dp))
            PendingNote("Запустите подбор IP — каждый строгий E2E PASS попадёт сюда и останется в пуле.")
        } else {
            AdaptiveHeaderRow(
                start = { modifier ->
                    Text(
                        text = "Адреса списком",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = modifier,
                    )
                },
                action = {
                    TextButton(
                        onClick = { workingOpen = !workingOpen },
                        modifier = Modifier.tvFocusRing(radius = 18.dp),
                    ) {
                        Text(if (workingOpen) "Скрыть" else "Показать")
                    }
                },
            )
            if (!workingOpen) {
                PendingNote("Список скрыт, чтобы вкладка не росла бесконечно. Нажмите «Показать».")
            } else {
            active.forEachIndexed { index, entry ->
                if (index > 0) HorizontalDivider(Modifier.padding(vertical = 12.dp))
                PoolRow(
                    entry = entry,
                    now = now,
                    canCheck = !picker.running,
                    onApply = {
                        val owner = repository.profiles.firstOrNull { it.id == entry.profileId }
                        if (owner == null) {
                            message = "Профиль для этого адреса удалён — добавьте его заново"
                        } else {
                            repository.updateServer(owner.id, entry.ip)
                            message = "Профиль «${owner.name}» переключён на ${entry.ip}"
                        }
                    },
                    onCheck = {
                        val owner = repository.profiles.firstOrNull { it.id == entry.profileId }
                        if (owner != null) {
                            message = null
                            scope.launch {
                                stopTunnelAndWait(context, XrayRunner.shared(context))
                                picker.startVerify(owner, entry.ip)
                            }
                        } else {
                            message = "Профиль для этого адреса удалён"
                        }
                    },
                    onForget = { pool.forget(entry) },
                    onLike = { pool.toggleLike(entry) },
                    onLikeSubnet = { pool.toggleSubnetLike(entry) },
                    onRemoveSubnet = {
                        val block = entry.subnet
                        pool.removeSubnet(entry)
                        message = "Подсеть $block.0/24 убрана из пула, подбор её пропускает"
                    },
                    likedSubnet = pool.isSubnetLiked(entry.subnet),
                )
            }
            }
        }
    }

    SectionCard("Очистка пула") {
        PendingNote(
            "Удаляет все адреса активного пула «${pool.activeName}» — и рабочие, и остывающие. " +
                "Другие вкладки не меняются.",
        )
        Spacer(Modifier.height(10.dp))
        OutlinedButton(
            onClick = { clearDialog = true },
            enabled = pool.entries.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Очистить пул «${pool.activeName}» · ${pool.entries.size}")
        }
    }

    if (clearDialog) {
        AlertDialog(
            onDismissRequest = { clearDialog = false },
            title = { Text("Очистить пул?") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Text(
                        "Из пула «${pool.activeName}» будут удалены все адреса (${pool.entries.size}). " +
                            "Это нельзя отменить. Профили и другие пулы останутся.",
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        pool.clearActive()
                        message = "Пул «${pool.activeName}» очищен"
                        clearDialog = false
                    },
                ) { Text("Очистить") }
            },
            dismissButton = { TextButton(onClick = { clearDialog = false }) { Text("Отмена") } },
        )
    }

    if (poolDialog) {
        PoolNameDialog(
            title = "Новый пул",
            initial = "",
            onDone = { name ->
                pool.addPool(name)
                message = "Добавлен пул «$name»"
                poolDialog = false
            },
            onDismiss = { poolDialog = false },
        )
    }

    if (renameDialog) {
        PoolNameDialog(
            title = "Имя пула",
            initial = pool.activeName,
            onDone = { name ->
                pool.renamePool(pool.activePoolId, name)
                renameDialog = false
            },
            onDismiss = { renameDialog = false },
        )
    }

    if (pool.bannedSubnets.isNotEmpty()) {
        SectionCard("Удалённые подсети · ${pool.bannedSubnets.size}") {
            PendingNote(
                "Подбор пропускает эти /24, их адреса удалены из пула. «Вернуть» открывает " +
                    "подсеть снова.",
            )
            pool.bannedSubnets.toList().forEach { block ->
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "$block.0/24",
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = { pool.restoreSubnet(block) }) { Text("Вернуть") }
                }
            }
        }
    }

    if (resting.isNotEmpty()) {
        SectionCard("На остывании · ${resting.size}") {
            resting.forEachIndexed { index, entry ->
                if (index > 0) HorizontalDivider(Modifier.padding(vertical = 12.dp))
                RestingRow(
                    entry = entry,
                    now = now,
                    onRelease = { pool.release(entry) },
                    onBan = { pool.toggleBan(entry) },
                    onForget = { pool.forget(entry) },
                )
            }
        }
    }

    dialog?.let { (title, content) ->
        ShareDialog(title = title, content = content, onDismiss = { dialog = null })
    }
}

@Composable
private fun PoolRow(
    entry: PoolEntry,
    now: Long,
    canCheck: Boolean,
    likedSubnet: Boolean,
    onApply: () -> Unit,
    onCheck: () -> Unit,
    onForget: () -> Unit,
    onLike: () -> Unit,
    onLikeSubnet: () -> Unit,
    onRemoveSubnet: () -> Unit,
) {
    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = if (entry.liked) "♥ ${entry.ip}" else entry.ip,
                    style = MaterialTheme.typography.titleMedium,
                )
                Text(
                    text = "${entry.transportLabel} ${entry.port} · ${(entry.score * 100).roundToInt()}% · " +
                        "${entry.successes}/${entry.successes + entry.failures} · " +
                        speedText(entry.knownKbps),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Surface(
                color = MaterialTheme.colorScheme.tertiaryContainer,
                shape = CircleShape,
            ) {
                Text(
                    text = "${entry.latencyMs} мс",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onTertiaryContainer,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        ScoreBar(entry.score)
        Spacer(Modifier.height(6.dp))
        Text(
            text = "Проверен ${ago(entry.lastOkAt, now)} · выход ${entry.exitIp.ifEmpty { "—" }}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (entry.stable) {
            Spacer(Modifier.height(4.dp))
            Text(
                text = "✓ Стабилен · ${entry.stableOk}/10 · разброс ${entry.stableJitterMs} мс",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.primary,
            )
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.fillMaxWidth()) {
            TextButton(onClick = onApply) { Text("Применить") }
            TextButton(onClick = onCheck, enabled = canCheck) { Text("Проверить") }
            TextButton(onClick = onForget) { Text("Забыть") }
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.fillMaxWidth()) {
            TextButton(onClick = onLike) { Text(if (entry.liked) "♥ Снять" else "♥ Нравится") }
            TextButton(onClick = onLikeSubnet) {
                Text(if (likedSubnet) "♥ Подсеть · есть" else "♥ Подсеть")
            }
            TextButton(onClick = onRemoveSubnet) { Text("Удалить подсеть") }
        }
    }
}

@Composable
private fun RestingRow(
    entry: PoolEntry,
    now: Long,
    onRelease: () -> Unit,
    onBan: () -> Unit,
    onForget: () -> Unit,
) {
    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = entry.ip,
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = "${entry.transportLabel} ${entry.port} · срывов подряд ${entry.consecutiveFailures}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Surface(
                color = if (entry.banned) {
                    MaterialTheme.colorScheme.errorContainer
                } else {
                    MaterialTheme.colorScheme.surfaceContainerHigh
                },
                shape = CircleShape,
            ) {
                Text(
                    text = if (entry.banned) "исключён" else "ещё ${remaining(entry, now)}",
                    style = MaterialTheme.typography.labelMedium,
                    color = if (entry.banned) {
                        MaterialTheme.colorScheme.onErrorContainer
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                )
            }
        }
        entry.lastError.takeIf { it.isNotEmpty() }?.let {
            Spacer(Modifier.height(4.dp))
            PendingNote(it)
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.fillMaxWidth()) {
            TextButton(onClick = onRelease) { Text(if (entry.banned) "Вернуть" else "Не ждать") }
            TextButton(onClick = onBan) { Text(if (entry.banned) "Разрешить" else "Исключить") }
            TextButton(onClick = onForget) { Text("Забыть") }
        }
    }
}

@Composable
private fun ScoreBar(score: Double) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(6.dp)
            .clip(CircleShape)
            .background(MaterialTheme.colorScheme.surfaceContainerHigh),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth(score.toFloat().coerceIn(0.02f, 1f))
                .fillMaxHeight()
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.primary),
        )
    }
}

/** Speed for the UI: Mbit/s, or a dash when it was never measured. */
internal fun speedText(kbps: Long): String =
    if (kbps > 0) String.format(java.util.Locale.US, "%.1f Мбит/с", kbps / 1000.0) else "—"

@Composable
private fun StatTile(label: String, value: String, modifier: Modifier = Modifier) {
    val compact = isCompactUi()
    Surface(
        modifier = modifier,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        shape = RoundedCornerShape(18.dp),
    ) {
        Column(
            Modifier.padding(
                horizontal = if (compact) 8.dp else 14.dp,
                vertical = if (compact) 8.dp else 12.dp,
            ),
        ) {
            Text(value, style = MaterialTheme.typography.headlineSmall)
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

private fun ago(ms: Long, now: Long): String {
    if (ms <= 0) return "—"
    val diff = (now - ms).coerceAtLeast(0)
    return when {
        diff < 60_000 -> "только что"
        diff < 3_600_000 -> "${diff / 60_000} мин назад"
        diff < 86_400_000 -> "${diff / 3_600_000} ч назад"
        else -> "${diff / 86_400_000} дн назад"
    }
}

private fun remaining(entry: PoolEntry, now: Long): String {
    val ms = AddressPool.remainingMs(entry, now)
    return when {
        ms <= 0 -> "0 мин"
        ms < 3_600_000 -> "${ms / 60_000} мин"
        ms < 86_400_000 -> "${ms / 3_600_000} ч"
        else -> "${ms / 86_400_000} дн"
    }
}


/** One real check of the selected profile through the core, outside the tunnel. */
@Composable
internal fun ProfileCheckCard(repository: ProfileRepository, runner: XrayRunner) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<String?>(null) }
    val vpnOn = VpnState.running

    SectionCard("Проверка профиля") {
        PendingNote(
            "Проверка идёт через ядро, мимо VPN: так видно, рабочий ли сам профиль, " +
                "даже когда VPN выключен.",
        )
        Spacer(Modifier.height(12.dp))
        FilledTonalButton(
            onClick = {
                scope.launch {
                    busy = true
                    failure = null
                    stopTunnelAndWait(context, runner)
                    val chosen = repository.selected
                    if (chosen == null) {
                        failure = "Сначала добавьте профиль"
                    } else {
                        val error = runner.start(chosen)
                        if (error != null) {
                            failure = error
                            repository.recordCheck(chosen.id, ok = false, latencyMs = 0)
                        } else {
                            val trace = runner.trace()
                            if (trace.ok && !trace.exitIp.isNullOrEmpty()) {
                                repository.rememberExitIp(chosen.id, trace.exitIp)
                            }
                            repository.recordCheck(chosen.id, ok = trace.ok, latencyMs = trace.latencyMs)
                            runner.stop()
                        }
                    }
                    busy = false
                }
            },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth().tvFocusRing(radius = 18.dp),
        ) {
            Text(if (busy) "Проверяю…" else "Проверить профиль")
        }

        val trace = runner.lastTrace
        val error = failure ?: VpnState.lastError
        Spacer(Modifier.height(10.dp))
        when {
            error != null -> {
                Text("Не получилось", fontWeight = FontWeight.Medium)
                Spacer(Modifier.height(4.dp))
                PendingNote(error)
            }

            trace == null -> PendingNote("Результата пока нет.")

            else -> {
                KeyValueRow("Итог", if (trace.ok) "работает" else "не прошла")
                KeyValueRow("Адрес выхода", trace.exitIp ?: "—")
                KeyValueRow("Задержка", "${trace.latencyMs} мс")
                Spacer(Modifier.height(4.dp))
                PendingNote(trace.message)
            }
        }
    }
}

/** Night scan on a timer: fills the pools of the current network and LTE. */
@Composable
internal fun NightScheduleCard() {
    val context = LocalContext.current
    val schedule = remember { Schedule.shared(context) }
    val scanPicker = remember { Picker.shared(context) }
    val notificationPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { }

    SectionCard("Подбор к утру") {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Ночной подбор по расписанию", style = MaterialTheme.typography.bodyLarge)
                Text(
                    text = "Сначала текущая сеть, потом LTE — двумя пулами. К выбранному времени всё готово.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Switch(
                checked = schedule.enabled,
                modifier = Modifier.tvFocusRing(radius = 20.dp),
                onCheckedChange = { on ->
                    if (on) {
                        askAlarmPermission(context)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                            PackageManager.PERMISSION_GRANTED
                        ) {
                            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                        }
                    }
                    schedule.update(enabled = on)
                    ScheduleAlarm.apply(context)
                },
            )
        }
        if (schedule.enabled) {
            Spacer(Modifier.height(10.dp))
            OutlinedButton(
                onClick = { pickDeadline(context, schedule) },
                modifier = Modifier.fillMaxWidth().tvFocusRing(radius = 18.dp),
            ) {
                Text("Готово к ${schedule.deadlineLabel} · изменить")
            }
            Spacer(Modifier.height(10.dp))
            Text("Сколько рабочих на каждую сеть", style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(6.dp))
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Schedule.TARGET_PRESETS.forEach { value ->
                    FilterChip(
                        selected = schedule.targetPerNetwork == value,
                        onClick = { schedule.update(target = value) },
                        label = { Text("$value") },
                        modifier = Modifier.tvFocusRing(radius = 12.dp),
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            KeyValueRow(
                "Старт",
                "в ${schedule.startLabel}" + if (schedule.startsYesterday) " (накануне)" else "",
            )
            KeyValueRow("Цель", "${schedule.targetPerNetwork} на сеть")
            Spacer(Modifier.height(4.dp))
            PendingNote(
                "Нужны разрешение на точный будильник и свободная от оптимизации батарея, иначе " +
                    "Android сдвинет запуск. Телефон должен лежать с SIM и сигналом.",
            )
            if (schedule.progress.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                PendingNote("Идёт: ${schedule.progress}")
            }
            if (schedule.lastResult.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                PendingNote("Прошлый раз: ${schedule.lastResult}")
            }
        } else {
            Spacer(Modifier.height(8.dp))
            PendingNote(
                "Включите, выберите время — приложение само начнёт заранее и разложит адреса " +
                    "в пулы «Wi-Fi» и «LTE».",
            )
        }
        Spacer(Modifier.height(10.dp))
        FilledTonalButton(
            onClick = { startScheduledScan(context) },
            enabled = schedule.progress.isEmpty() && !scanPicker.running,
            modifier = Modifier.fillMaxWidth().tvFocusRing(radius = 18.dp),
        ) {
            Text(if (schedule.progress.isEmpty()) "Проверить сейчас" else "Идёт подбор…")
        }
    }
}
