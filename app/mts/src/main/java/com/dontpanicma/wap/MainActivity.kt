@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package com.dontpanicma.wap

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val f22 = BuildConfig.F22_UI
        setContent {
            WapTheme {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    if (f22) F22WapTheme { WapApp() } else WapApp()
                }
            }
        }
    }
}

private const val PREFS = "cfpicker"
private const val KEY_NOVICE = "novice_wap"

@Composable
private fun WapApp() {
    val context = LocalContext.current
    val routing = remember { Routing(context) }
    val servers = remember { ServerStore(context) }
    val checks = remember { ServerCheckStore(context) }
    val subscriptions = remember { SubscriptionStore(context) }
    val prefs = remember { context.getSharedPreferences(PREFS, Context.MODE_PRIVATE) }
    val f22 = LocalF22Mode.current
    var novice by remember { mutableStateOf(prefs.getBoolean(KEY_NOVICE, true)) }
    fun setNovice(value: Boolean) {
        novice = value
        prefs.edit().putBoolean(KEY_NOVICE, value).apply()
    }
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var f22Page by remember { mutableStateOf(-1) }
    var updateBanner by remember { mutableStateOf<UpdateInfo?>(null) }
    var updateHidden by remember { mutableStateOf(false) }

    // One silent update check a day at start; a newer release shows a banner.
    LaunchedEffect(Unit) {
        val now = System.currentTimeMillis()
        if (now - WapUpdater.lastAutoCheckAt(context) < 24L * 60 * 60 * 1000) return@LaunchedEffect
        WapUpdater.markAutoChecked(context)
        val answer = WapUpdater.check()
        if (answer is UpdateState.Available) updateBanner = answer.info
    }

    Box(Modifier.fillMaxSize()) {
        if (f22) {
            F22WapScaffold(
                page = f22Page,
                pages = listOf("Мастер настройки", "Подключение", "Серверы", "Настройки"),
                onPage = { f22Page = it },
            ) {
                when {
                    f22Page == 0 -> NoviceWizard(
                        routing = routing,
                        servers = servers,
                        checks = checks,
                        subscriptions = subscriptions,
                        onExitExpert = { f22Page = 1 },
                    )
                    f22Page >= 1 -> ExpertScreen(
                        page = f22Page - 1,
                        routing = routing,
                        servers = servers,
                        checks = checks,
                        subscriptions = subscriptions,
                        onOpenWizard = { f22Page = 0 },
                        onTab = null,
                    )
                }
            }
        } else if (novice) {
            NoviceWizard(
                routing = routing,
                servers = servers,
                checks = checks,
                subscriptions = subscriptions,
                onExitExpert = { setNovice(false) },
            )
        } else {
            ExpertScreen(
                page = tab,
                routing = routing,
                servers = servers,
                checks = checks,
                subscriptions = subscriptions,
                onOpenWizard = { setNovice(true) },
                onTab = { tab = it },
            )
        }
        val pending = updateBanner.takeIf { !updateHidden }
        if (pending != null && !f22) {
            UpdateBanner(
                info = pending,
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .statusBarsPadding()
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                onLater = { updateHidden = true },
            )
        }
    }
}

@Composable
private fun ExpertScreen(
    page: Int,
    routing: Routing,
    servers: ServerStore,
    checks: ServerCheckStore,
    subscriptions: SubscriptionStore,
    onOpenWizard: () -> Unit,
    onTab: ((Int) -> Unit)?,
) {
    val subLabel: (String) -> String = { key -> if (key.isEmpty()) "Ручные" else subscriptions.name(key) }
    val allGroups = buildList {
        add("")
        subscriptions.items.forEach { if (it !in this) add(it) }
        servers.items.forEach { if (it.group !in this) add(it.group) }
    }
    val content: @Composable () -> Unit = {
        when (page) {
            0 -> ScreenColumn(Modifier.fillMaxSize()) {
                ConnectPanel(routing, servers, checks, subscriptions)
            }
            1 -> ServersPage(routing, servers, checks, subscriptions, subLabel, allGroups)
            else -> SettingsPage(routing, onOpenWizard)
        }
    }
    if (onTab == null) {
        content()
        return
    }
    Column(Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.background)
                .statusBarsPadding()
                .padding(horizontal = 16.dp, vertical = 6.dp),
        ) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = "WAP Tunnel",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "Туннель через wap-прокси МТС",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                TextButton(onClick = onOpenWizard, modifier = Modifier.focusRing(radius = 18.dp)) {
                    Text("Мастер", maxLines = 1)
                }
            }
        }
        Box(Modifier.weight(1f).fillMaxWidth()) { content() }
        BottomTabs(page, onTab)
    }
}

@Composable
private fun BottomTabs(selected: Int, onSelect: (Int) -> Unit) {
    val labels = listOf("Подключение", "Серверы", "Настройки")
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .navigationBarsPadding()
            .padding(horizontal = 4.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        labels.forEachIndexed { index, label ->
            val active = index == selected
            val shape = RoundedCornerShape(16.dp)
            Column(
                modifier = Modifier
                    .weight(1f)
                    .clip(shape)
                    .background(
                        if (active) MaterialTheme.colorScheme.secondaryContainer else Color.Transparent,
                    )
                    .clickable { onSelect(index) }
                    .focusRing(radius = 16.dp)
                    .padding(horizontal = 4.dp, vertical = 10.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                    color = if (active) MaterialTheme.colorScheme.onSecondaryContainer
                    else MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
}

/** Status, two chain profiles, the connect button and live traffic lines. */
@Composable
internal fun ConnectPanel(
    routing: Routing,
    servers: ServerStore,
    checks: ServerCheckStore,
    subscriptions: SubscriptionStore,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val plan = routing.plan(servers)
    val subLabel: (String) -> String = { key -> if (key.isEmpty()) "Ручные" else subscriptions.name(key) }
    val allGroups = buildList {
        add("")
        subscriptions.items.forEach { if (it !in this) add(it) }
        servers.items.forEach { if (it.group !in this) add(it.group) }
    }
    var picking by remember { mutableStateOf<Pick?>(null) }
    var checking by remember { mutableStateOf<Pick?>(null) }
    var operator by remember { mutableStateOf("…") }
    var proxyOk by remember { mutableStateOf<Boolean?>(null) }
    var exit by remember { mutableStateOf("") }
    var decisions by remember { mutableStateOf<List<Decision>>(emptyList()) }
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
            decisions = if (Tunnel.running) Decisions.recent(File(context.filesDir, "xray.log")) else emptyList()
            if (Tunnel.running) {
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

    SectionCard("Состояние") {
        Text(
            text = when {
                running -> "Цепочка включена"
                starting -> "Поднимаю цепочку"
                else -> "Отключено"
            },
            style = MaterialTheme.typography.headlineSmall,
        )
        PendingNote("wap-прокси МТС → сервер")
        Spacer(Modifier.height(10.dp))
        KeyValueRow("Оператор", operator)
        KeyValueRow("Точка доступа", Wap.APN)
        KeyValueRow(
            "Прокси МТС",
            when (proxyOk) {
                null -> "проверяю…"
                true -> "отвечает"
                false -> "не отвечает"
            },
        )
        KeyValueRow("Профиль РФ", plan?.ruServer?.let { "${it.label} · ${it.endpoint}" } ?: "не выбран")
        KeyValueRow("Профиль зарубежья", plan?.abroadServer?.let { "${it.label} · ${it.endpoint}" } ?: "не выбран")
        KeyValueRow("Реклама", if (plan?.blockAds == true) "блокируется" else "пропускается")
        KeyValueRow("Списки", "РФ ${plan?.ruDomains?.size ?: 0} · зарубеж ${plan?.abroadDomains?.size ?: 0}")
        if (exit.isNotEmpty()) KeyValueRow("Выход", exit)
        if (error != null) {
            Spacer(Modifier.height(4.dp))
            Text(error, color = MaterialTheme.colorScheme.error)
        }
        Spacer(Modifier.height(12.dp))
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
            modifier = Modifier.fillMaxWidth().heightIn(min = 54.dp).focusRing(radius = 27.dp),
        ) {
            Text(
                text = when {
                    running -> "Отключить"
                    starting -> "Подключаю…"
                    else -> "Подключить"
                },
                textAlign = TextAlign.Center,
            )
        }
        if (plan == null) {
            Spacer(Modifier.height(6.dp))
            PendingNote("Серверов нет. Откройте «Серверы» и добавьте ссылку или подписку.")
        }
        Spacer(Modifier.height(8.dp))
        OutlinedButton(
            onClick = { openApnSettings(context) },
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).focusRing(radius = 24.dp),
        ) {
            Text("Настройки точек доступа (APN)", textAlign = TextAlign.Center)
        }
        Spacer(Modifier.height(6.dp))
        PendingNote(
            "Российский адрес или сайт идёт в профиль РФ, всё остальное — в зарубеж. " +
                "Списки в настройках решают раньше страны адреса.",
        )
    }

    SectionCard("Серверы цепочки") {
        ServerChoice(
            title = "Профиль РФ",
            server = plan?.ruServer,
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
            title = "Профиль зарубежья",
            server = plan?.abroadServer,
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
        PendingNote(
            "«Проверить» поднимает короткое ядро через wap-прокси и смотрит выходной адрес. " +
                "Так видно, работает ли сервер именно в этой цепочке.",
        )
    }

    SectionCard("Куда уже ушёл трафик") {
        if (decisions.isEmpty()) {
            PendingNote(if (running) "пока нет соединений" else "включите туннель")
        } else {
            decisions.forEach { decision ->
                KeyValueRow(decision.host, profileLabel(decision.tag, plan))
            }
        }
    }

    picking?.let { target ->
        PickerDialog(
            title = if (target == Pick.RU) "Сервер профиля РФ" else "Сервер профиля зарубежья",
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
}

@Composable
private fun ServersPage(
    routing: Routing,
    servers: ServerStore,
    checks: ServerCheckStore,
    subscriptions: SubscriptionStore,
    subLabel: (String) -> String,
    allGroups: List<String>,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var showServers by rememberSaveable { mutableStateOf(false) }
    var serverGroup by rememberSaveable { mutableStateOf(ALL_GROUPS) }
    var editor by remember { mutableStateOf<Editor?>(null) }
    var subDialog by remember { mutableStateOf(false) }
    var subBusy by remember { mutableStateOf<String?>(null) }
    var subNotes by remember { mutableStateOf<Map<String, Pair<Boolean, String>>>(emptyMap()) }
    var subNote by remember { mutableStateOf<Pair<Boolean, String>?>(null) }

    val group = if (serverGroup == ALL_GROUPS || serverGroup in allGroups) serverGroup else ALL_GROUPS
    val shownServers = if (group == ALL_GROUPS) servers.items else servers.items.filter { it.group == group }
    val ordered = shownServers.sortedWith(
        compareBy<Server> { server ->
            val check = checks.results[server.id]
            when {
                check == null -> 1
                check.ok -> 0
                else -> 2
            }
        }.thenBy { it.label.lowercase() },
    )

    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Серверы") {
            AdaptiveHeaderRow(
                start = { modifier ->
                    Column(modifier) {
                        Text(
                            text = "Список серверов",
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.SemiBold,
                        )
                        PendingNote(
                            if (servers.items.isEmpty()) "серверов нет"
                            else "всего ${servers.items.size} · в группе ${shownServers.size}",
                        )
                    }
                },
                action = {
                    CardActionButton(
                        text = if (showServers) "Скрыть" else "Показать",
                        onClick = { showServers = !showServers },
                    )
                },
            )
            if (!showServers) {
                Spacer(Modifier.height(6.dp))
                PendingNote("Список скрыт, чтобы экран не рос. Нажмите «Показать».")
            } else {
                Spacer(Modifier.height(8.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    FilterChip(
                        selected = group == ALL_GROUPS,
                        onClick = { serverGroup = ALL_GROUPS },
                        label = { Text("Все · ${servers.items.size}") },
                        modifier = Modifier.focusRing(radius = 12.dp),
                    )
                    allGroups.forEach { key ->
                        val count = servers.items.count { it.group == key }
                        FilterChip(
                            selected = group == key,
                            onClick = { serverGroup = key },
                            label = { Text("${subLabel(key)} · $count") },
                            modifier = Modifier.focusRing(radius = 12.dp),
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                Button(
                    onClick = {
                        if (ServerBatch.running) {
                            ServerBatch.cancel()
                        } else if (!Tunnel.running && ordered.isNotEmpty()) {
                            ServerBatch.start(context, checks, ordered.toList())
                        }
                    },
                    enabled = ServerBatch.running || (!Tunnel.running && ordered.isNotEmpty()),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).focusRing(radius = 25.dp),
                ) {
                    Text(
                        when {
                            ServerBatch.running -> "Остановить проверку"
                            group == ALL_GROUPS -> "Проверить все серверы"
                            else -> "Проверить группу · ${subLabel(group)}"
                        },
                        textAlign = TextAlign.Center,
                    )
                }
                if (Tunnel.running) {
                    Spacer(Modifier.height(6.dp))
                    PendingNote("Проверка недоступна, пока поднят туннель. Отключите VPN и повторите.")
                }
                if (ServerBatch.running) {
                    Spacer(Modifier.height(8.dp))
                    val total = ServerBatch.total.coerceAtLeast(1)
                    LinearProgressIndicator(
                        progress = { ServerBatch.done.toFloat() / total },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Проверено серверов: ${ServerBatch.done} из ${ServerBatch.total}",
                        style = MaterialTheme.typography.bodyLarge,
                    )
                    if (ServerBatch.progress.isNotEmpty()) PendingNote("Сейчас: ${ServerBatch.progress}")
                }
                Spacer(Modifier.height(8.dp))
                if (ordered.isEmpty()) {
                    PendingNote("В этой группе серверов нет")
                } else {
                    ordered.forEach { server ->
                        ServerRow(
                            server = server,
                            groupLabel = subLabel(server.group),
                            check = checks.results[server.id],
                            onEdit = { editor = Editor(server) },
                            onDelete = { servers.remove(server.id) },
                        )
                        Spacer(Modifier.height(6.dp))
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            ButtonGroup(spacing = 8.dp) { item ->
                OutlinedButton(
                    onClick = { editor = Editor(null) },
                    modifier = item.heightIn(min = 50.dp).focusRing(radius = 25.dp),
                ) {
                    Text("Импорт по ссылке", textAlign = TextAlign.Center)
                }
                OutlinedButton(
                    onClick = { subDialog = true },
                    modifier = item.heightIn(min = 50.dp).focusRing(radius = 25.dp),
                ) {
                    Text("Импорт подписки", textAlign = TextAlign.Center)
                }
            }
            Spacer(Modifier.height(6.dp))
            PendingNote(
                "Проверка идёт через wap-шлюз ${Wap.PROXY_HOST}:${Wap.PROXY_PORT}: короткое ядро на каждый сервер, " +
                    "по четыре сразу. Подписка импортируется как обычный трафик, её серверы попадают в свою группу.",
            )
            subNote?.let { (ok, message) ->
                Spacer(Modifier.height(6.dp))
                Text(
                    message,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                )
            }
        }

        SectionCard("Подписки") {
            if (subscriptions.items.isEmpty()) {
                PendingNote("Подписок нет. Ссылка подписки добавляется кнопкой «Импорт подписки».")
            } else {
                subscriptions.items.forEach { url ->
                    Column(Modifier.fillMaxWidth()) {
                        Text(subscriptions.name(url), style = MaterialTheme.typography.bodyLarge)
                        PendingNote(url)
                        PendingNote("серверов: ${servers.items.count { it.group == url }}")
                        Spacer(Modifier.height(6.dp))
                        ButtonGroup(spacing = 6.dp) { item ->
                            CardActionButton(
                                text = if (subBusy == url) "…" else "Проверить",
                                onClick = {
                                    if (subBusy != null) return@CardActionButton
                                    subBusy = url
                                    scope.launch {
                                        val outcome = withContext(Dispatchers.IO) { WapSubscriptions.check(url) }
                                        subNotes = subNotes + (url to (outcome.ok to outcome.message))
                                        subBusy = null
                                    }
                                },
                                enabled = subBusy == null,
                                modifier = item,
                            )
                            CardActionButton(
                                text = "Обновить",
                                onClick = {
                                    if (subBusy != null) return@CardActionButton
                                    subBusy = url
                                    scope.launch {
                                        var outcome = withContext(Dispatchers.IO) { WapSubscriptions.fetch(url) }
                                        if (outcome.servers.isEmpty()) {
                                            outcome = withContext(Dispatchers.IO) { WapSubscriptions.fetchThroughGateway(url) }
                                        }
                                        val note = if (outcome.servers.isNotEmpty()) {
                                            val added = servers.replaceGroup(url, outcome.servers)
                                            true to "обновлено: серверов ${outcome.servers.size}, новых $added"
                                        } else {
                                            outcome.ok to outcome.message
                                        }
                                        subNotes = subNotes + (url to note)
                                        subBusy = null
                                    }
                                },
                                enabled = subBusy == null,
                                modifier = item,
                            )
                            CardActionButton(
                                text = "Убрать",
                                onClick = {
                                    subscriptions.remove(url)
                                    servers.items.filter { it.group == url }.forEach { servers.remove(it.id) }
                                    subNote = true to "Подписка удалена вместе со своими серверами"
                                },
                                enabled = subBusy == null,
                                modifier = item,
                            )
                        }
                        subNotes[url]?.let { (ok, message) ->
                            Spacer(Modifier.height(4.dp))
                            Text(
                                message,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                            )
                        }
                        Spacer(Modifier.height(8.dp))
                    }
                }
            }
        }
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

@Composable
private fun ServerRow(
    server: Server,
    groupLabel: String,
    check: ServerCheck?,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    Column(Modifier.fillMaxWidth()) {
        Text(server.label, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
        Text(
            "$groupLabel · ${server.kind}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.primary,
        )
        PendingNote(server.endpoint)
        check?.let {
            Text(
                text = it.text + " · " + checkAgo(it.at),
                style = MaterialTheme.typography.bodySmall,
                color = if (it.ok) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
            )
        }
        Row {
            TextButton(onClick = onEdit, modifier = Modifier.focusRing(radius = 12.dp)) { Text("Изменить") }
            TextButton(onClick = onDelete, modifier = Modifier.focusRing(radius = 12.dp)) { Text("Удалить") }
        }
    }
}

@Composable
private fun SettingsPage(
    routing: Routing,
    onOpenWizard: () -> Unit,
) {
    val context = LocalContext.current
    var showLists by rememberSaveable { mutableStateOf(false) }
    var ruDraft by remember { mutableStateOf(routing.ruText) }
    var abroadDraft by remember { mutableStateOf(routing.abroadText) }

    // Lists are stored half a second after the last key, not on every key.
    LaunchedEffect(ruDraft) {
        delay(500)
        if (ruDraft != routing.ruText) routing.saveRu(ruDraft)
    }
    LaunchedEffect(abroadDraft) {
        delay(500)
        if (abroadDraft != routing.abroadText) routing.saveAbroad(abroadDraft)
    }

    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Блокировка рекламы") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    PendingNote(
                        "Баннеры, вставки и счётчики не открываются. Применяется при следующем подключении.",
                    )
                }
                Switch(
                    checked = routing.blockAds,
                    onCheckedChange = { routing.saveBlockAds(it) },
                    modifier = Modifier.focusRing(radius = 16.dp),
                )
            }
        }
        SectionCard("MAX мимо VPN") {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    PendingNote(
                        "MAX не видит включённый VPN и не прячет клавиатуру. Его трафик идёт мимо " +
                            "цепочки — напрямую через сеть оператора. Применяется при следующем подключении.",
                    )
                }
                Switch(
                    checked = routing.maxBypass,
                    onCheckedChange = { routing.saveMaxBypass(it) },
                    modifier = Modifier.focusRing(radius = 16.dp),
                )
            }
        }
        SectionCard("Точка доступа") {
            KeyValueRow("Имя", "wap")
            KeyValueRow("APN", Wap.APN)
            KeyValueRow("Прокси", "${Wap.PROXY_HOST}:${Wap.PROXY_PORT}")
            KeyValueRow("Логин", Wap.PROXY_USER)
            KeyValueRow("Пароль", Wap.PROXY_PASS)
            Spacer(Modifier.height(6.dp))
            PendingNote("Точку доступа переключает человек: Android не даёт приложению менять APN.")
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = { openApnSettings(context) },
                modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).focusRing(radius = 25.dp),
            ) {
                Text("Настройки точек доступа (APN)", textAlign = TextAlign.Center)
            }
        }
        SectionCard("Списки маршрутов") {
            AdaptiveHeaderRow(
                start = { modifier ->
                    Column(modifier) {
                        Text(
                            text = "Куда что идёт",
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.SemiBold,
                        )
                        PendingNote("Одна строка — один сайт. Имя покрывает и поддомены.")
                    }
                },
                action = {
                    CardActionButton(
                        text = if (showLists) "Скрыть" else "Показать",
                        onClick = { showLists = !showLists },
                    )
                },
            )
            if (showLists) {
                Spacer(Modifier.height(10.dp))
                KeyTextField(
                    value = ruDraft,
                    onValueChange = { ruDraft = it },
                    label = { Text("Россия") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = if (isCompactUi()) 2 else 4,
                )
                Spacer(Modifier.height(8.dp))
                KeyTextField(
                    value = abroadDraft,
                    onValueChange = { abroadDraft = it },
                    label = { Text("Зарубеж") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = if (isCompactUi()) 2 else 4,
                )
                Spacer(Modifier.height(6.dp))
                PendingNote(
                    "Для правил ядра можно писать целиком: domain:, full:, regexp: (точка — как [.]).",
                )
            }
        }
        UpdateCard(context)
        SectionCard("Мастер настройки") {
            PendingNote(
                "Пошаговый режим для новичка: точка доступа, серверы для РФ и зарубежья, подключение.",
            )
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = onOpenWizard,
                modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).focusRing(radius = 25.dp),
            ) {
                Text("Открыть пошаговый мастер", textAlign = TextAlign.Center)
            }
        }
    }
}

@Composable
private fun UpdateCard(context: Context) {
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var state by remember { mutableStateOf<UpdateState?>(null) }
    var note by remember { mutableStateOf("") }

    SectionCard("Обновление") {
        KeyValueRow("Версия", WapUpdater.currentVersion())
        PendingNote(
            "Проверка идёт на GitHub (nonickis/WAP-APK). APK скачивается в браузере и ставится " +
                "поверх приложения — серверы и настройки остаются.",
        )
        Spacer(Modifier.height(10.dp))
        FilledTonalButton(
            onClick = {
                busy = true
                note = ""
                scope.launch {
                    state = WapUpdater.check()
                    busy = false
                }
            },
            enabled = !busy,
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).focusRing(radius = 24.dp),
        ) {
            Text(if (busy) "Проверяю…" else "Проверить обновление", textAlign = TextAlign.Center)
        }
        when (val answer = state) {
            null -> Unit
            is UpdateState.Latest -> {
                Spacer(Modifier.height(8.dp))
                KeyValueRow("Обновление", "уже последняя (${answer.version})")
            }
            is UpdateState.Failed -> {
                Spacer(Modifier.height(8.dp))
                PendingNote("Не удалось проверить: ${answer.message}")
            }
            is UpdateState.Available -> {
                Spacer(Modifier.height(8.dp))
                KeyValueRow(
                    "Доступна",
                    "${answer.info.version} · ${answer.info.apkName} · " +
                        "${String.format("%.1f", answer.info.sizeBytes / 1048576.0)} МБ",
                )
                if (answer.info.notes.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    PendingNote(answer.info.notes.take(400))
                }
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = { note = WapUpdater.openDownload(context, answer.info).orEmpty() },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).focusRing(radius = 25.dp),
                ) {
                    Text("Скачать в браузере", textAlign = TextAlign.Center)
                }
            }
        }
        if (note.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            PendingNote(note)
        }
    }
}

@Composable
private fun UpdateBanner(
    info: UpdateInfo,
    modifier: Modifier = Modifier,
    onLater: () -> Unit,
) {
    val context = LocalContext.current
    var note by remember { mutableStateOf("") }
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
        elevation = CardDefaults.cardElevation(defaultElevation = 3.dp),
    ) {
        Column(Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
            Text(
                text = "Доступно обновление ${info.version}",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )
            if (note.isNotEmpty()) {
                Spacer(Modifier.height(4.dp))
                PendingNote(note)
            }
            Spacer(Modifier.height(8.dp))
            ButtonGroup(spacing = 8.dp) { item ->
                Button(
                    onClick = { note = WapUpdater.openDownload(context, info).orEmpty() },
                    modifier = item.focusRing(radius = 18.dp),
                ) {
                    Text("Скачать", textAlign = TextAlign.Center)
                }
                OutlinedButton(
                    onClick = onLater,
                    modifier = item.focusRing(radius = 18.dp),
                ) {
                    Text("Позже", textAlign = TextAlign.Center)
                }
            }
        }
    }
}
