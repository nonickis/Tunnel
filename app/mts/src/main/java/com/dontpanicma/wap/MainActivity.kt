@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package com.dontpanicma.wap

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.provider.Settings
import android.telephony.SubscriptionManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme()) {
                Surface(modifier = Modifier.fillMaxSize()) {
                    if (BuildConfig.F22_UI) {
                        F22WapTheme { Screen() }
                    } else {
                        Screen()
                    }
                }
            }
        }
    }
}

/** True on a small screen or with a large system font. */
@Composable
private fun isCompactUi(): Boolean {
    val configuration = LocalConfiguration.current
    val fontScale = LocalDensity.current.fontScale
    return configuration.screenWidthDp < 340 ||
        configuration.screenHeightDp < 520 ||
        fontScale >= 1.3f
}

/** Maximum height of a scrollable list inside a dialog. */
@Composable
private fun dialogListMaxHeight(): Dp {
    val screenHeight = LocalConfiguration.current.screenHeightDp.toFloat()
    return (screenHeight * 0.42f).coerceIn(120f, 420f).dp
}

/** Which server the picker dialog is choosing for. */
private enum class Pick { RU, ABROAD }

/** Editor state: a server to change, or null for a new one. */
private data class Editor(val server: Server?)

@Composable
private fun Screen() {
    val context = LocalContext.current
    val compact = isCompactUi()
    val routing = remember { Routing(context) }
    val servers = remember { ServerStore(context) }
    val checks = remember { ServerCheckStore(context) }
    val subscriptions = remember { SubscriptionStore(context) }
    var operator by remember { mutableStateOf("…") }
    var proxyOk by remember { mutableStateOf<Boolean?>(null) }
    var exit by remember { mutableStateOf("") }
    var decisions by remember { mutableStateOf<List<Decision>>(emptyList()) }
    var showLists by remember { mutableStateOf(false) }
    var showServers by remember { mutableStateOf(false) }
    var serverGroup by remember { mutableStateOf(ALL_GROUPS) }
    var ruDraft by remember { mutableStateOf(routing.ruText) }
    var abroadDraft by remember { mutableStateOf(routing.abroadText) }
    var picking by remember { mutableStateOf<Pick?>(null) }
    var editor by remember { mutableStateOf<Editor?>(null) }
    var subDialog by remember { mutableStateOf(false) }
    var subBusy by remember { mutableStateOf<String?>(null) }
    var subNotes by remember { mutableStateOf<Map<String, Pair<Boolean, String>>>(emptyMap()) }
    var subNote by remember { mutableStateOf<Pair<Boolean, String>?>(null) }
    var checking by remember { mutableStateOf<Pick?>(null) }
    var batchChecking by remember { mutableStateOf(false) }
    var batchDone by remember { mutableIntStateOf(0) }
    var batchTotal by remember { mutableIntStateOf(0) }
    val scope = rememberCoroutineScope()

    val plan = routing.plan(servers)
    // One group per subscription, plus «Ручные» for links added by hand.
    val subLabel: (String) -> String = { key -> if (key.isEmpty()) "Ручные" else subscriptions.name(key) }
    val allGroups = buildList {
        add("")
        subscriptions.items.forEach { if (it !in this) add(it) }
        servers.items.forEach { if (it.group !in this) add(it.group) }
    }
    val shownServers = if (serverGroup == ALL_GROUPS) servers.items else servers.items.filter { it.group == serverGroup }
    val running = Tunnel.running
    val starting = Tunnel.starting
    val error = Tunnel.lastError

    val permission = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { startTunnel(context) }

    LaunchedEffect(running) {
        var tick = 0
        while (true) {
            operator = Checks.operator(context)
            proxyOk = Checks.proxyReachable()
            // Old lines from the previous session would look like live traffic.
            decisions = if (Tunnel.running) Decisions.recent(File(context.filesDir, "xray.log")) else emptyList()
            if (Tunnel.running) {
                // The exit request costs a round trip through the chain, so it runs about once a minute.
                if (tick % 30 == 0) Tunnel.exitIp = Checks.exitIp() ?: ""
                exit = Tunnel.exitIp.ifEmpty { "нет ответа" }
            } else {
                Tunnel.exitIp = ""
                exit = ""
            }
            tick++
            delay(2_000L)
        }
    }

    // Lists are stored half a second after the last key, not on every key.
    LaunchedEffect(ruDraft) {
        delay(500)
        if (ruDraft != routing.ruText) routing.saveRu(ruDraft)
    }
    LaunchedEffect(abroadDraft) {
        delay(500)
        if (abroadDraft != routing.abroadText) routing.saveAbroad(abroadDraft)
    }

    val f22 = LocalF22Mode.current
    var f22Page by remember { mutableStateOf(-1) }
    val f22Pages = listOf("Связь", "Серверы", "Настройки")
    val body: @Composable () -> Unit = {
    Column(
        modifier = if (f22) {
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 10.dp, vertical = 6.dp)
        } else {
            Modifier
                .fillMaxSize()
                // Android 15+ draws under the system bars: keep the title below the
                // status bar and the last card above the navigation bar.
                .windowInsetsPadding(WindowInsets.safeDrawing)
                .verticalScroll(rememberScrollState())
                .padding(if (compact) 12.dp else 20.dp)
        },
        verticalArrangement = Arrangement.spacedBy(if (compact) 10.dp else 14.dp),
    ) {
        if (!f22 || f22Page == 0) {
        if (!f22) Text("WAP Tunnel", style = MaterialTheme.typography.headlineMedium)
        Text(
            "Цепочка: wap-прокси МТС → сервер. Деление всегда авто: ${routing.summary(plan)}.",
            style = MaterialTheme.typography.bodyMedium,
        )

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(if (compact) 12.dp else 16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Line("Оператор", operator)
                Line("Точка доступа", Wap.APN)
                Line(
                    "Прокси МТС",
                    when (proxyOk) {
                        null -> "проверяю…"
                        true -> "отвечает"
                        false -> "не отвечает"
                    },
                )
                Line("Туннель", if (running) "включён" else "выключен")
                Line("РФ", plan?.ruServer?.label ?: "не выбран")
                Line("Зарубеж", plan?.abroadServer?.label ?: "не выбран")
                Line("Списки", "РФ ${plan?.ruDomains?.size ?: 0} · зарубеж ${plan?.abroadDomains?.size ?: 0}")
                Line("Реклама", if (plan?.blockAds == true) "блокируется" else "пропускается")
                if (exit.isNotEmpty()) Line("Выход", exit)
                if (error != null) Text(error, color = MaterialTheme.colorScheme.error)
            }
        }

        Text(
            "Российский адрес или сайт идёт в профиль РФ, всё остальное — в зарубеж. " +
                "Списки ниже решают раньше страны адреса.",
            style = MaterialTheme.typography.bodySmall,
        )
        }

        if (!f22 || f22Page == 1) {
        if (!f22) Text("Серверы", style = MaterialTheme.typography.titleSmall)
        Text(
            "«Проверить» поднимает короткое ядро через wap-прокси и смотрит выходной " +
                "адрес. Так видно, работает ли сервер именно в этой цепочке.",
            style = MaterialTheme.typography.bodySmall,
        )
        ServerChoice(
            "Профиль РФ",
            plan?.ruServer,
            outcome = plan?.ruServer?.let { server ->
                checks.results[server.id]?.let { Probe.Outcome(server.id, it.ok, it.text) }
            },
            busy = checking == Pick.RU,
            onPick = { picking = Pick.RU },
            onCheck = {
                if (checking != null) return@ServerChoice
                val server = plan?.ruServer ?: return@ServerChoice
                checking = Pick.RU
                scope.launch {
                    checks.record(Probe.run(context, server))
                    checking = null
                }
            },
        )
        ServerChoice(
            "Профиль зарубежа",
            plan?.abroadServer,
            outcome = plan?.abroadServer?.let { server ->
                checks.results[server.id]?.let { Probe.Outcome(server.id, it.ok, it.text) }
            },
            busy = checking == Pick.ABROAD,
            onPick = { picking = Pick.ABROAD },
            onCheck = {
                if (checking != null) return@ServerChoice
                val server = plan?.abroadServer ?: return@ServerChoice
                checking = Pick.ABROAD
                scope.launch {
                    checks.record(Probe.run(context, server))
                    checking = null
                }
            },
        )
        OutlinedButton(
            onClick = { showServers = !showServers },
            modifier = Modifier.fillMaxWidth().focusRing(),
        ) {
            Text(if (showServers) "Скрыть все серверы" else "Все серверы (${servers.items.size})")
        }
        if (showServers) {
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilterChip(
                    selected = serverGroup == ALL_GROUPS,
                    onClick = { serverGroup = ALL_GROUPS },
                    modifier = Modifier.focusRing(radius = 12.dp),
                    label = { Text("Все · ${servers.items.size}") },
                )
                allGroups.forEach { key ->
                    val count = servers.items.count { it.group == key }
                    FilterChip(
                        selected = serverGroup == key,
                        onClick = { serverGroup = key },
                        modifier = Modifier.focusRing(radius = 12.dp),
                        label = { Text("${subLabel(key)} · $count") },
                    )
                }
            }
            OutlinedButton(
                onClick = {
                    if (batchChecking || shownServers.isEmpty()) return@OutlinedButton
                    val list = shownServers.toList()
                    batchChecking = true
                    batchTotal = list.size
                    batchDone = 0
                    scope.launch {
                        // The probe is the same wap chain as the tunnel, only
                        // without the TUN: the operator proxy and the server.
                        val dnsWasRunning = DnsRelay.isRunning()
                        DnsRelay.start()
                        try {
                            val queue = java.util.concurrent.ConcurrentLinkedQueue(list)
                            coroutineScope {
                                repeat(minOf(4, list.size)) { index ->
                                    launch {
                                        while (true) {
                                            val server = queue.poll() ?: break
                                            val outcome = Probe.run(
                                                context,
                                                server,
                                                port = Wap.PROBE_PORT + index,
                                                tag = "probe-$index",
                                            )
                                            checks.record(outcome)
                                            batchDone += 1
                                        }
                                    }
                                }
                            }
                        } finally {
                            if (!dnsWasRunning) DnsRelay.stop()
                            batchChecking = false
                        }
                    }
                },
                enabled = shownServers.isNotEmpty() && !batchChecking,
                modifier = Modifier.fillMaxWidth().focusRing(),
            ) {
                Text(
                    when {
                        batchChecking -> "Проверяю $batchDone из $batchTotal…"
                        serverGroup == ALL_GROUPS -> "Проверить все серверы"
                        else -> "Проверить группу · ${subLabel(serverGroup)}"
                    },
                )
            }
            Text(
                "Проверка идёт через wap-шлюз ${Wap.PROXY_HOST}:${Wap.PROXY_PORT}: короткое ядро на каждый сервер, по четыре сразу. Результат виден у сервера и в списке выбора.",
                style = MaterialTheme.typography.bodySmall,
            )
            if (shownServers.isEmpty()) {
                Text("В этой группе серверов нет", style = MaterialTheme.typography.bodySmall)
            }
            shownServers.forEach { server ->
                Column(modifier = Modifier.fillMaxWidth()) {
                    Text(server.label, style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "${subLabel(server.group)} · ${server.kind}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Text(
                        server.endpoint,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    checks.results[server.id]?.let { check ->
                        Text(
                            text = check.text + " · " + checkAgo(check.at),
                            style = MaterialTheme.typography.bodySmall,
                            color = if (check.ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                        )
                    }
                    Row {
                        TextButton(
                            onClick = { editor = Editor(server) },
                            modifier = Modifier.focusRing(radius = 12.dp),
                        ) { Text("Изменить") }
                        TextButton(
                            onClick = { servers.remove(server.id) },
                            modifier = Modifier.focusRing(radius = 12.dp),
                        ) { Text("Удалить") }
                    }
                }
            }
            OutlinedButton(
                onClick = { editor = Editor(null) },
                modifier = Modifier.fillMaxWidth().focusRing(),
            ) {
                Text("Импорт по ссылке")
            }
            Text(
                "Сервер добавляется только ссылкой: vless://, trojan://, vmess:// или ss://. " +
                    "Можно вставить несколько ссылок, каждая с новой строки. " +
                    "Транспорт берётся из ссылки: tcp, ws, grpc, xhttp, httpupgrade, http. " +
                    "REALITY ядро принимает только с tcp, xhttp и gRPC; для ws нужен TLS. " +
                    "Новый сервер действует после переподключения.",
                style = MaterialTheme.typography.bodySmall,
            )
            OutlinedButton(
                onClick = { subDialog = true },
                modifier = Modifier.fillMaxWidth().focusRing(),
            ) {
                Text("Импорт подписки по ссылке")
            }
            Text(
                "Подписка импортируется как обычный трафик: при включённом туннеле — через туннель, без него — через обычный интернет. " +
                    "Проверка доступа идёт через wap-шлюз ${Wap.PROXY_HOST}:${Wap.PROXY_PORT}, нужна активная точка wap. " +
                    "Серверы из подписки попадают в свою группу, ссылки, добавленные вручную, — в «Ручные».",
                style = MaterialTheme.typography.bodySmall,
            )
            subNote?.let { (ok, note) ->
                Text(
                    note,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                )
            }
            if (subscriptions.items.isNotEmpty()) {
                Text("Подписки", style = MaterialTheme.typography.titleSmall)
                subscriptions.items.forEach { url ->
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Text(subscriptions.name(url), style = MaterialTheme.typography.bodyMedium)
                        Text(
                            url,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            TextButton(
                                modifier = Modifier.focusRing(radius = 12.dp),
                                onClick = {
                                    if (subBusy != null) return@TextButton
                                    subBusy = url
                                    scope.launch {
                                        val outcome = withContext(Dispatchers.IO) { WapSubscriptions.check(url) }
                                        subNotes = subNotes + (url to (outcome.ok to outcome.message))
                                        subBusy = null
                                    }
                                },
                                enabled = subBusy == null,
                            ) { Text(if (subBusy == url) "Проверяю…" else "Проверить доступ") }
                            TextButton(
                                modifier = Modifier.focusRing(radius = 12.dp),
                                onClick = {
                                    if (subBusy != null) return@TextButton
                                    subBusy = url
                                    scope.launch {
                                        val outcome = withContext(Dispatchers.IO) { WapSubscriptions.fetch(url) }
                                        val note = if (outcome.servers.isNotEmpty()) {
                                            val added = servers.replaceGroup(url, outcome.servers)
                                            true to "обновлено: серверов ${outcome.servers.size}, новых $added, всего ${servers.items.size}"
                                        } else {
                                            outcome.ok to outcome.message
                                        }
                                        subNotes = subNotes + (url to note)
                                        subBusy = null
                                    }
                                },
                                enabled = subBusy == null,
                            ) { Text("Обновить") }
                            TextButton(
                                onClick = { subscriptions.remove(url) },
                                modifier = Modifier.focusRing(radius = 12.dp),
                                enabled = subBusy == null,
                            ) { Text("Убрать") }
                        }
                        subNotes[url]?.let { (ok, note) ->
                            Text(
                                note,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                }
            }
        }
        }

        if (!f22 || f22Page == 0) {
        Button(
            onClick = {
                if (running) {
                    context.startService(
                        Intent(context, WapVpnService::class.java).setAction(WapVpnService.ACTION_STOP),
                    )
                } else if (starting) {
                    // A start is already under way.
                } else {
                    val prepare = VpnService.prepare(context)
                    if (prepare != null) permission.launch(prepare) else startTunnel(context)
                }
            },
            enabled = running || starting || plan != null,
            modifier = Modifier.fillMaxWidth().focusRing(),
        ) {
            Text(if (running) "Отключить" else "Подключить")
        }
        if (plan == null) {
            Text(
                "Серверов нет. Импортируйте ссылку или подписку в разделе «Все серверы».",
                style = MaterialTheme.typography.bodySmall,
            )
        }
        }

        if (!f22 || f22Page == 2) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text("Блокировка рекламы", style = MaterialTheme.typography.bodyMedium)
                Text(
                    "Баннеры, межстраничные вставки и счётчики не открываются. " +
                        "Действует после переподключения.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Switch(
                checked = routing.blockAds,
                onCheckedChange = { routing.saveBlockAds(it) },
                modifier = Modifier.focusRing(radius = 16.dp),
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text("MAX мимо VPN", style = MaterialTheme.typography.bodyMedium)
                Text(
                    "MAX не видит включённый VPN и не прячет клавиатуру. " +
                        "Его трафик идёт мимо цепочки — напрямую через сеть оператора. " +
                        "Действует после переподключения.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Switch(
                checked = routing.maxBypass,
                onCheckedChange = { routing.saveMaxBypass(it) },
                modifier = Modifier.focusRing(radius = 16.dp),
            )
        }

        OutlinedButton(
            onClick = { openApnSettings(context) },
            modifier = Modifier.fillMaxWidth().focusRing(),
        ) {
            Text("Настройки точки доступа")
        }

        OutlinedButton(
            onClick = { showLists = !showLists },
            modifier = Modifier.fillMaxWidth().focusRing(),
        ) {
            Text(if (showLists) "Скрыть списки" else "Списки маршрутов")
        }

        if (showLists) {
            Text(
                "Одна строка — один сайт. Имя покрывает и поддомены. Для правил ядра " +
                    "можно писать целиком: domain:, full:, regexp: (точка — как `[.]`).",
                style = MaterialTheme.typography.bodySmall,
            )
            KeyTextField(
                value = ruDraft,
                onValueChange = { ruDraft = it },
                label = {
                    val server = plan?.ruServer
                    Text(
                        when {
                            server == null -> "Россия"
                            f22 -> "Россия · ${server.label}"
                            else -> "Россия (${server.label}, ${server.endpoint})"
                        },
                    )
                },
                modifier = Modifier.fillMaxWidth(),
                minLines = if (compact) 2 else 4,
            )
            KeyTextField(
                value = abroadDraft,
                onValueChange = { abroadDraft = it },
                label = {
                    val server = plan?.abroadServer
                    Text(
                        when {
                            server == null -> "Зарубеж"
                            f22 -> "Зарубеж · ${server.label}"
                            else -> "Зарубеж (${server.label}, ${server.endpoint})"
                        },
                    )
                },
                modifier = Modifier.fillMaxWidth(),
                minLines = if (compact) 2 else 4,
            )
        }
        }

        if (!f22 || f22Page == 0) {
        Text("Куда уже ушёл трафик", style = MaterialTheme.typography.titleSmall)
        if (decisions.isEmpty()) {
            Text(
                if (running) "пока нет соединений" else "включите туннель",
                style = MaterialTheme.typography.bodySmall,
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                decisions.forEach { decision -> Line(decision.host, profileLabel(decision.tag, plan)) }
            }
        }
        }

        if (!f22 || f22Page == 0 || f22Page == 2) {
        Text(
            "Точку доступа переключает человек: Android не даёт приложению менять APN. " +
                "Создайте точку один раз: имя wap, APN ${Wap.APN}, прокси ${Wap.PROXY_HOST}, " +
                "порт ${Wap.PROXY_PORT}, логин ${Wap.PROXY_USER}, пароль ${Wap.PROXY_PASS}. " +
                "Прокси «не отвечает» — значит активна другая точка.",
            style = MaterialTheme.typography.bodySmall,
        )
        }
    }
    }
    if (f22) {
        F22WapScaffold(page = f22Page, pages = f22Pages, onPage = { f22Page = it }) { body() }
    } else {
        body()
    }

    picking?.let { target ->
        PickerDialog(
            title = if (target == Pick.RU) "Сервер профиля РФ" else "Сервер профиля зарубежа",
            servers = servers.items,
            groups = allGroups,
            currentId = (if (target == Pick.RU) routing.ruServerId else routing.abroadServerId)
                ?: if (target == Pick.RU) plan?.ruServer?.id else plan?.abroadServer?.id,
            checks = checks.results,
            groupLabel = subLabel,
            onPick = { server ->
                if (target == Pick.RU) routing.chooseRuServer(server) else routing.chooseAbroadServer(server)
                picking = null
            },
            onDismiss = { picking = null },
        )
    }

    editor?.let { state ->
        ImportDialog(
            initial = state.server,
            onDismiss = { editor = null },
            onSave = { list ->
                val first = list.firstOrNull()
                if (state.server == null) {
                    list.forEach { servers.add(it) }
                } else if (first != null) {
                    // Editing a link keeps the group the server belongs to.
                    servers.update(first.copy(id = state.server.id, group = state.server.group))
                }
                editor = null
            },
        )
    }

    if (subDialog) {
        SubscriptionDialog(
            onDismiss = { subDialog = false },
            onImport = { url, list ->
                val clean = url.trim()
                servers.replaceGroup(clean, list)
                subscriptions.add(clean)
                serverGroup = clean
                subNote = true to "импортировано серверов: ${list.size}, всего серверов ${servers.items.size}"
                subNotes = subNotes + (clean to (true to "импортировано серверов: ${list.size}"))
                subDialog = false
            },
        )
    }
}

/** Imports a subscription through the wap proxy; the check button only tests access. */
@Composable
private fun SubscriptionDialog(
    onDismiss: () -> Unit,
    onImport: (String, List<Server>) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var url by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf<String?>(null) }
    var noteOk by remember { mutableStateOf(true) }

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("Импорт подписки") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                KeyTextField(
                    value = url,
                    onValueChange = { url = it },
                    label = { Text("Ссылка подписки") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = if (isCompactUi()) 2 else 3,
                )
                OutlinedButton(
                    onClick = {
                        if (busy) return@OutlinedButton
                        busy = true
                        note = null
                        scope.launch {
                            val outcome = withContext(Dispatchers.IO) { WapSubscriptions.check(url) }
                            note = outcome.message
                            noteOk = outcome.ok
                            busy = false
                        }
                    },
                    enabled = url.isNotBlank() && !busy,
                    modifier = Modifier.fillMaxWidth().focusRing(),
                ) {
                    Text(if (busy) "Проверяю…" else "Проверить доступ")
                }
                note?.let {
                    Text(
                        it,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (noteOk) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                    )
                }
                Text(
                    "Проверка идёт через wap-шлюз ${Wap.PROXY_HOST}:${Wap.PROXY_PORT} и только смотрит ответ. " +
                        "Импорт скачивает подписку через туннель, если он включён, иначе через обычный интернет, и добавляет её серверы.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    if (busy) return@Button
                    busy = true
                    note = null
                    scope.launch {
                        val outcome = withContext(Dispatchers.IO) { WapSubscriptions.fetch(url) }
                        if (outcome.servers.isNotEmpty()) {
                            onImport(url.trim(), outcome.servers)
                        } else {
                            note = outcome.message
                            noteOk = outcome.ok
                            busy = false
                        }
                    }
                },
                enabled = url.isNotBlank() && !busy,
                modifier = Modifier.focusRing(),
            ) {
                Text(if (busy) "Загружаю…" else "Импортировать")
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                enabled = !busy,
                modifier = Modifier.focusRing(radius = 12.dp),
            ) { Text("Отмена") }
        },
    )
}

/** The profile name a decision line stands for. */
private fun profileLabel(tag: String, plan: Plan?): String = when (tag) {
    Wap.TAG_RU -> plan?.ruServer?.label ?: "РФ"
    Wap.TAG_ABROAD -> plan?.abroadServer?.label ?: "зарубеж"
    "direct" -> "напрямую"
    else -> tag
}

@Composable
private fun ServerChoice(
    title: String,
    server: Server?,
    outcome: Probe.Outcome?,
    busy: Boolean,
    onPick: () -> Unit,
    onCheck: () -> Unit,
) {
    val compact = isCompactUi()
    Column(modifier = Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.bodyMedium)
                Text(
                    if (server == null) "не выбран" else "${server.label} · ${server.endpoint}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (!compact) {
                TextButton(
                    onClick = onCheck,
                    enabled = !busy && server != null,
                    modifier = Modifier.focusRing(radius = 12.dp),
                ) {
                    Text(if (busy) "Проверяю…" else "Проверить")
                }
                TextButton(
                    onClick = onPick,
                    modifier = Modifier.focusRing(radius = 12.dp),
                ) { Text("Выбрать") }
            }
        }
        if (compact) {
            Row {
                TextButton(
                    onClick = onCheck,
                    enabled = !busy && server != null,
                    modifier = Modifier.focusRing(radius = 12.dp),
                ) {
                    Text(if (busy) "Проверяю…" else "Проверить")
                }
                TextButton(
                    onClick = onPick,
                    modifier = Modifier.focusRing(radius = 12.dp),
                ) { Text("Выбрать") }
            }
        }
        if (outcome != null) {
            Text(
                outcome.text,
                style = MaterialTheme.typography.bodySmall,
                color = if (outcome.ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
            )
        }
    }
}

@Composable
private fun PickerDialog(
    title: String,
    servers: List<Server>,
    groups: List<String>,
    currentId: String?,
    checks: Map<String, ServerCheck>,
    groupLabel: (String) -> String,
    onPick: (Server) -> Unit,
    onDismiss: () -> Unit,
) {
    var pickGroup by remember { mutableStateOf(ALL_GROUPS) }
    val shown = servers
        .filter { pickGroup == ALL_GROUPS || it.group == pickGroup }
        .sortedWith(
            compareBy<Server> { server ->
                val check = checks[server.id]
                when {
                    check == null -> 1
                    check.ok -> 0
                    else -> 2
                }
            }.thenBy { it.label.lowercase() },
        )
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (servers.isEmpty()) {
                    Text("Список пуст. Добавьте сервер.", style = MaterialTheme.typography.bodyMedium)
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        FilterChip(
                            selected = pickGroup == ALL_GROUPS,
                            onClick = { pickGroup = ALL_GROUPS },
                            modifier = Modifier.focusRing(radius = 12.dp),
                            label = { Text("Все · ${servers.size}") },
                        )
                        groups.forEach { key ->
                            val count = servers.count { it.group == key }
                            FilterChip(
                                selected = pickGroup == key,
                                onClick = { pickGroup = key },
                                modifier = Modifier.focusRing(radius = 12.dp),
                                label = { Text("${groupLabel(key)} · $count") },
                            )
                        }
                    }
                    if (shown.isEmpty()) {
                        Text("В этой группе нет серверов", style = MaterialTheme.typography.bodySmall)
                    } else {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(max = dialogListMaxHeight())
                                .verticalScroll(rememberScrollState()),
                        ) {
                            if (pickGroup == ALL_GROUPS) {
                                groups.forEach { key ->
                                    val rows = shown.filter { it.group == key }
                                    if (rows.isNotEmpty()) {
                                        Text(
                                            groupLabel(key),
                                            style = MaterialTheme.typography.titleSmall,
                                            color = MaterialTheme.colorScheme.primary,
                                        )
                                        rows.forEach { server ->
                                            ServerPickRow(server, currentId, checks[server.id], onPick)
                                        }
                                    }
                                }
                            } else {
                                shown.forEach { server ->
                                    ServerPickRow(server, currentId, checks[server.id], onPick)
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.focusRing(radius = 12.dp),
            ) { Text("Закрыть") }
        },
    )
}

private const val ALL_GROUPS = "*"

/** One row in the server picker: the whole row picks, the circle is a small target. */
@Composable
private fun ServerPickRow(
    server: Server,
    currentId: String?,
    check: ServerCheck?,
    onPick: (Server) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onPick(server) }
            .padding(vertical = 4.dp),
        verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
    ) {
        RadioButton(selected = server.id == currentId, onClick = null)
        Column(Modifier.weight(1f)) {
            Text(server.label, style = MaterialTheme.typography.bodyMedium)
            Text(
                server.endpoint,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = when {
                    check == null -> "не проверялся"
                    else -> check.text + " · " + checkAgo(check.at)
                },
                style = MaterialTheme.typography.bodySmall,
                color = when {
                    check == null -> MaterialTheme.colorScheme.onSurfaceVariant
                    check.ok -> MaterialTheme.colorScheme.primary
                    else -> MaterialTheme.colorScheme.error
                },
            )
        }
    }
}

private fun checkAgo(ms: Long): String {
    val diff = (System.currentTimeMillis() - ms).coerceAtLeast(0)
    return when {
        diff < 60_000 -> "только что"
        diff < 3_600_000 -> "${diff / 60_000} мин назад"
        diff < 86_400_000 -> "${diff / 3_600_000} ч назад"
        else -> "${diff / 86_400_000} дн назад"
    }
}

/**
 * Import by link only: the text is parsed as it is typed, and the button stays
 * off until at least one link reads as a server.
 */
@Composable
private fun ImportDialog(
    initial: Server?,
    onDismiss: () -> Unit,
    onSave: (List<Server>) -> Unit,
) {
    val context = LocalContext.current
    var text by remember { mutableStateOf(initial?.link.orEmpty()) }
    val parsed = remember(text) { runCatching { Links.parseAll(text) }.getOrDefault(emptyList()) }
    val nothing = text.isNotBlank() && parsed.isEmpty()

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (initial == null) "Импорт по ссылке" else "Заменить ссылку") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                KeyTextField(
                    value = text,
                    onValueChange = { text = it },
                    label = { Text("Ссылки vless / trojan / vmess / ss") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = if (isCompactUi()) 2 else 4,
                )
                OutlinedButton(
                    onClick = {
                        val pasted = clipboardText(context)
                        if (pasted.isNotBlank()) {
                            text = if (text.isBlank()) pasted else text.trimEnd() + "\n" + pasted
                        }
                    },
                    modifier = Modifier.fillMaxWidth().focusRing(),
                ) {
                    Text("Вставить из буфера")
                }
                if (nothing) {
                    Text(
                        "Не понял ссылку. Нужна строка, которая начинается с vless://, " +
                            "trojan://, vmess:// или ss://",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                parsed.forEach { server ->
                    Text(server.label, style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "${server.kind} · ${server.endpoint}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (initial != null) {
                    Text(
                        "Сохранится только первая ссылка: она заменит этот сервер.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(parsed) },
                enabled = parsed.isNotEmpty(),
                modifier = Modifier.focusRing(),
            ) {
                Text("Импортировать")
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.focusRing(radius = 12.dp),
            ) { Text("Отмена") }
        },
    )
}

/** The clipboard holds the link the user copied from their server or bot. */
private fun clipboardText(context: Context): String {
    val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
    val clip = manager?.primaryClip ?: return ""
    if (clip.itemCount == 0) return ""
    return clip.getItemAt(0)?.coerceToText(context)?.toString().orEmpty().trim()
}

@Composable
private fun Line(title: String, value: String) {
    if (isCompactUi()) {
        Column(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
            Text(title, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(value, style = MaterialTheme.typography.bodyMedium)
        }
        return
    }
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            title,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
        Text(
            value,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1.5f),
        )
    }
}

private fun startTunnel(context: Context) {
    Tunnel.starting = true
    ContextCompat.startForegroundService(
        context,
        Intent(context, WapVpnService::class.java).setAction(WapVpnService.ACTION_START),
    )
}

/**
 * Opens the APN screen. The screen needs the SIM it works on: without the
 * subscription id it opens and closes at once. Vendors also move it, so other
 * names follow the first one.
 */
private fun openApnSettings(context: Context) {
    val subId = runCatching {
        SubscriptionManager.getDefaultDataSubscriptionId().takeIf { it > 0 }
            ?: SubscriptionManager.getDefaultSubscriptionId()
    }.getOrDefault(1).let { if (it > 0) it else 1 }

    val apn = Intent(Settings.ACTION_APN_SETTINGS)
        .putExtra("sub_id", subId)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    if (runCatching { context.startActivity(apn) }.isSuccess) return

    val candidates = listOf(
        "android.settings.NETWORK_OPERATOR_SETTINGS",
        Settings.ACTION_WIRELESS_SETTINGS,
    )
    for (action in candidates) {
        val opened = runCatching {
            context.startActivity(Intent(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }.isSuccess
        if (opened) return
    }
    Toast.makeText(
        context,
        "Откройте Настройки → Сеть и интернет → SIM-карты → Точки доступа (APN)",
        Toast.LENGTH_LONG,
    ).show()
}
