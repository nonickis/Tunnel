@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package com.dontpanicma.wap

import android.content.Context
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class WapStep { APN, SERVERS, CONNECT }

private const val KEY_WIZARD_STEP = "wap_wizard_step"
private const val KEY_SUB_REFRESH = "last_wap_sub_refresh"
private const val AUTO_PREFS = "tunnel_auto"

/**
 * Step-by-step setup for a beginner: check the wap APN, add servers or
 * subscriptions, pick the Russian and the foreign profile, connect.
 */
@Composable
fun NoviceWizard(
    routing: Routing,
    servers: ServerStore,
    checks: ServerCheckStore,
    subscriptions: SubscriptionStore,
    onExitExpert: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val prefs = remember { context.getSharedPreferences("cfpicker", Context.MODE_PRIVATE) }
    val steps = WapStep.entries
    var step by rememberSaveable { mutableIntStateOf(prefs.getInt(KEY_WIZARD_STEP, 0).coerceIn(0, steps.lastIndex)) }
    var listOpen by rememberSaveable { mutableStateOf(false) }
    var pickGroup by rememberSaveable { mutableStateOf(ALL_GROUPS) }
    var note by remember { mutableStateOf("") }
    var subDialog by remember { mutableStateOf(false) }
    var linkDialog by remember { mutableStateOf(false) }
    var refreshing by remember { mutableStateOf(false) }
    var picking by remember { mutableStateOf<Pick?>(null) }
    val f22 = LocalF22Mode.current

    fun go(next: Int) {
        val safe = next.coerceIn(0, steps.lastIndex)
        step = safe
        prefs.edit().putInt(KEY_WIZARD_STEP, safe).apply()
    }

    // In the novice wizard the WAP subscriptions refresh once a day: the fresh
    // list replaces the old one, so removed servers disappear.
    LaunchedEffect(Unit) {
        val urls = subscriptions.items.toList()
        if (urls.isEmpty()) return@LaunchedEffect
        val auto = context.getSharedPreferences(AUTO_PREFS, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        if (now - auto.getLong(KEY_SUB_REFRESH, 0L) < 24L * 60 * 60 * 1000) return@LaunchedEffect
        var ok = 0
        for (url in urls) {
            runCatching {
                var outcome = withContext(Dispatchers.IO) { WapSubscriptions.fetch(url) }
                if (outcome.servers.isEmpty()) {
                    outcome = withContext(Dispatchers.IO) { WapSubscriptions.fetchThroughGateway(url) }
                }
                if (outcome.servers.isNotEmpty()) {
                    servers.replaceGroup(url, outcome.servers)
                    ok++
                }
            }
        }
        if (ok > 0) auto.edit().putLong(KEY_SUB_REFRESH, System.currentTimeMillis()).apply()
    }

    val plan = routing.plan(servers)
    val subLabel: (String) -> String = { key -> if (key.isEmpty()) "Ручные" else subscriptions.name(key) }
    val allGroups = buildList {
        add("")
        subscriptions.items.forEach { if (it !in this) add(it) }
        servers.items.forEach { if (it.group !in this) add(it.group) }
    }
    val group = if (pickGroup == ALL_GROUPS || pickGroup in allGroups) pickGroup else ALL_GROUPS
    val shownServers = if (group == ALL_GROUPS) servers.items else servers.items.filter { it.group == group }

    fun startCheck(list: List<Server>) {
        if (list.isNotEmpty()) ServerBatch.start(context, checks, list)
    }

    fun refreshAll() {
        if (refreshing) return
        val urls = subscriptions.items.toList()
        if (urls.isEmpty()) {
            note = "Подписок нет: добавьте подписку или ссылку."
            return
        }
        refreshing = true
        scope.launch {
            var ok = 0
            var fresh: List<Server> = emptyList()
            for (url in urls) {
                runCatching {
                    var outcome = withContext(Dispatchers.IO) { WapSubscriptions.fetch(url) }
                    if (outcome.servers.isEmpty()) {
                        outcome = withContext(Dispatchers.IO) { WapSubscriptions.fetchThroughGateway(url) }
                    }
                    if (outcome.servers.isNotEmpty()) {
                        servers.replaceGroup(url, outcome.servers)
                        fresh = fresh + servers.items.filter { it.group == url }
                        ok++
                    }
                }
            }
            note = if (ok > 0) {
                "Подписки обновлены: ${fresh.size} серверов. Идёт проверка…"
            } else {
                "Не удалось обновить подписки. Проверьте точку wap и связь."
            }
            if (fresh.isNotEmpty()) {
                context.getSharedPreferences(AUTO_PREFS, Context.MODE_PRIVATE)
                    .edit().putLong(KEY_SUB_REFRESH, System.currentTimeMillis()).apply()
                startCheck(fresh)
            }
            refreshing = false
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .then(
                if (f22) Modifier
                else Modifier.statusBarsPadding().navigationBarsPadding(),
            ),
    ) {
        // Wizard header: mode name, step counter, progress and the way out.
        Column(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
        ) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = "WAP Tunnel",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "Шаг ${step + 1} из ${steps.size}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (step > 0) {
                    TextButton(onClick = { go(0) }, modifier = Modifier.focusRing(radius = 18.dp)) {
                        Text("В начало", maxLines = 1)
                    }
                }
                TextButton(onClick = onExitExpert, modifier = Modifier.focusRing(radius = 18.dp)) {
                    Text("Опытный", maxLines = 1)
                }
            }
            Spacer(Modifier.height(4.dp))
            LinearProgressIndicator(
                progress = { (step + 1).toFloat() / steps.size.coerceAtLeast(1) },
                modifier = Modifier.fillMaxWidth(),
            )
        }
        Column(
            modifier = Modifier.weight(1f).fillMaxWidth(),
        ) {
            when (steps[step]) {
                WapStep.APN -> WapApnStep(
                    context = context,
                    onNext = { go(step + 1) },
                )
                WapStep.SERVERS -> WapServersStep(
                    context = context,
                    routing = routing,
                    plan = plan,
                    servers = servers,
                    checks = checks,
                    subscriptions = subscriptions,
                    subLabel = subLabel,
                    allGroups = allGroups,
                    shownServers = shownServers,
                    pickGroup = group,
                    onGroup = { pickGroup = it },
                    listOpen = listOpen,
                    onToggleList = { listOpen = !listOpen },
                    note = note,
                    refreshing = refreshing,
                    onRefresh = { refreshAll() },
                    onAddLink = { linkDialog = true },
                    onAddSubscription = { subDialog = true },
                    onPickRu = { picking = Pick.RU },
                    onPickAbroad = { picking = Pick.ABROAD },
                    onNext = { go(step + 1) },
                )
                WapStep.CONNECT -> ScreenColumn(Modifier.fillMaxSize()) {
                    ConnectPanel(
                        routing = routing,
                        servers = servers,
                        checks = checks,
                        subscriptions = subscriptions,
                    )
                }
            }
        }
    }

    if (linkDialog) {
        ImportDialog(
            initial = null,
            onDismiss = { linkDialog = false },
            onSave = { list ->
                list.forEach { servers.add(it) }
                ensureWapPicks(routing, servers.items)
                linkDialog = false
                note = "Добавлено серверов: ${list.size}. Идёт проверка…"
                startCheck(list)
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
                ensureWapPicks(routing, servers.items)
                pickGroup = clean
                subDialog = false
                note = "Профилей в подписке: ${list.size}. Идёт проверка…"
                startCheck(servers.items.filter { it.group == clean })
            },
        )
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

/** Picks the first servers for the two WAP profiles when nothing is chosen yet. */
private fun ensureWapPicks(routing: Routing, items: List<Server>) {
    if (items.isEmpty()) return
    if (items.none { it.id == routing.ruServerId }) routing.chooseRuServer(items.first())
    if (items.none { it.id == routing.abroadServerId }) {
        val abroad = items.firstOrNull { it.id != routing.ruServerId } ?: items.first()
        routing.chooseAbroadServer(abroad)
    }
}

@Composable
private fun WapApnStep(
    context: Context,
    onNext: () -> Unit,
) {
    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Что делает это приложение") {
            PendingNote(
                "Оно нужно, если обычный мобильный интернет не пускает вас к вашему серверу. Обычно так бывает на SIM МТС.",
            )
            Spacer(Modifier.height(4.dp))
            PendingNote(
                "Приложение пускает интернет через специальную точку доступа wap оператора МТС, а потом через ваш сервер. " +
                    "Сайты России идут через один сервер, остальные — через другой.",
            )
            Spacer(Modifier.height(4.dp))
            PendingNote(
                "Что нужно: SIM МТС, точка доступа wap (создаётся один раз) и ссылка на сервер или подписка.",
            )
        }
        SectionCard("Шаг 1. Точка доступа wap") {
            PendingNote(
                "Включите мобильный интернет. Потом создайте точку доступа (APN) с данными ниже — " +
                    "Android не даёт приложению сделать это самому. Если такая точка уже есть, просто выберите её.",
            )
            Spacer(Modifier.height(8.dp))
            KeyValueRow("Имя", "wap")
            KeyValueRow("APN", Wap.APN)
            KeyValueRow("Прокси", Wap.PROXY_HOST)
            KeyValueRow("Порт", Wap.PROXY_PORT.toString())
            KeyValueRow("Логин", Wap.PROXY_USER)
            KeyValueRow("Пароль", Wap.PROXY_PASS)
            Spacer(Modifier.height(6.dp))
            PendingNote("Цепочка не работает на другой точке доступа.")
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = { openApnSettings(context) },
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 56.dp)
                    .focusRing(radius = 28.dp),
            ) {
                Text("Открыть настройки APN", textAlign = TextAlign.Center)
            }
        }
        WizardNext(text = "Я включил точку wap — далее", onClick = onNext)
    }
}

@Composable
private fun WapServersStep(
    context: Context,
    routing: Routing,
    plan: Plan?,
    servers: ServerStore,
    checks: ServerCheckStore,
    subscriptions: SubscriptionStore,
    subLabel: (String) -> String,
    allGroups: List<String>,
    shownServers: List<Server>,
    pickGroup: String,
    onGroup: (String) -> Unit,
    listOpen: Boolean,
    onToggleList: () -> Unit,
    note: String,
    refreshing: Boolean,
    onRefresh: () -> Unit,
    onAddLink: () -> Unit,
    onAddSubscription: () -> Unit,
    onPickRu: () -> Unit,
    onPickAbroad: () -> Unit,
    onNext: () -> Unit,
) {
    val poolChecks = servers.items.mapNotNull { checks.results[it.id] }
    val poolOk = poolChecks.count { it.ok }
    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Серверы для WAP") {
            PendingNote(
                "Нужны два сервера цепочки: для сайтов РФ и для зарубежных. Подписка или ссылка " +
                    "добавляет серверы сразу, после чего они проверяются через wap-шлюз. " +
                    "Если не выбирать вручную, мастер сам возьмёт первые серверы из списка.",
            )
            Spacer(Modifier.height(8.dp))
            WapPickRow(
                title = "Профиль РФ — сайты России",
                server = plan?.ruServer,
                check = plan?.ruServer?.let { checks.results[it.id] },
                onPick = onPickRu,
            )
            WapPickRow(
                title = "Профиль зарубежья — остальные сайты",
                server = plan?.abroadServer,
                check = plan?.abroadServer?.let { checks.results[it.id] },
                onPick = onPickAbroad,
            )
            Spacer(Modifier.height(8.dp))
            Button(
                onClick = onAddSubscription,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .focusRing(radius = 22.dp),
            ) {
                Text("Добавить подписку", textAlign = TextAlign.Center)
            }
            Spacer(Modifier.height(6.dp))
            OutlinedButton(
                onClick = onAddLink,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .focusRing(radius = 22.dp),
            ) {
                Text("Добавить ссылку на сервер", textAlign = TextAlign.Center)
            }
            Spacer(Modifier.height(8.dp))
            PendingNote(
                "Проверка пула по очереди проверит все добавленные серверы через wap-шлюз и покажет, " +
                    "какие из них работают. На это время туннель должен быть выключен.",
            )
            Spacer(Modifier.height(8.dp))
            Button(
                onClick = {
                    if (ServerBatch.running) {
                        ServerBatch.cancel()
                    } else {
                        ServerBatch.start(context, checks, servers.items.toList())
                    }
                },
                enabled = ServerBatch.running || (servers.items.isNotEmpty() && !Tunnel.running),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .focusRing(radius = 22.dp),
            ) {
                Text(
                    if (ServerBatch.running) "Остановить проверку" else "Проверить пул серверов",
                    textAlign = TextAlign.Center,
                )
            }
            if (Tunnel.running) {
                Spacer(Modifier.height(6.dp))
                PendingNote("Проверка недоступна, пока поднят туннель. Отключите VPN и повторите.")
            }
            if (note.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                PendingNote(note)
            }
            if (ServerBatch.running) {
                Spacer(Modifier.height(10.dp))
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
            } else if (poolChecks.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                PendingNote("Проверка пула: работают $poolOk из ${poolChecks.size}.")
            }
        }
        if (servers.items.isNotEmpty()) {
            SectionCard("Серверы") {
                AdaptiveHeaderRow(
                    start = { modifier ->
                        Column(modifier) {
                            Text(
                                text = "Добавлено серверов: ${servers.items.size}",
                                style = MaterialTheme.typography.bodyLarge,
                                fontWeight = FontWeight.SemiBold,
                            )
                            PendingNote("Список разбит по подпискам и скрыт, чтобы не листать его целиком.")
                        }
                    },
                    action = {
                        CardActionButton(
                            text = if (listOpen) "Скрыть" else "Показать",
                            onClick = onToggleList,
                        )
                    },
                )
                if (!listOpen) {
                    Spacer(Modifier.height(6.dp))
                    PendingNote("Нажмите «Показать», чтобы выбрать серверы для РФ и зарубежья.")
                } else {
                    Spacer(Modifier.height(8.dp))
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        FilterChip(
                            selected = pickGroup == ALL_GROUPS,
                            onClick = { onGroup(ALL_GROUPS) },
                            label = { Text("Все · ${servers.items.size}") },
                            modifier = Modifier.focusRing(radius = 12.dp),
                        )
                        allGroups.forEach { key ->
                            val count = servers.items.count { it.group == key }
                            FilterChip(
                                selected = pickGroup == key,
                                onClick = { onGroup(key) },
                                label = { Text("${subLabel(key)} · $count") },
                                modifier = Modifier.focusRing(radius = 12.dp),
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    if (shownServers.isEmpty()) {
                        PendingNote("В этой группе серверов нет")
                    } else {
                        shownServers.forEach { server ->
                            WapProfileRow(
                                server = server,
                                group = subLabel(server.group),
                                check = checks.results[server.id],
                                isRu = plan?.ruServer?.id == server.id,
                                isAbroad = plan?.abroadServer?.id == server.id,
                                onRu = { routing.chooseRuServer(server) },
                                onAbroad = { routing.chooseAbroadServer(server) },
                            )
                            Spacer(Modifier.height(4.dp))
                        }
                    }
                    if (subscriptions.items.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = onRefresh,
                            enabled = !refreshing && !ServerBatch.running,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).focusRing(radius = 24.dp),
                        ) {
                            Text(if (refreshing) "Обновляю подписки…" else "Обновить подписки сейчас", textAlign = TextAlign.Center)
                        }
                    }
                }
            }
        }
        WizardNext(text = "Далее", enabled = servers.items.isNotEmpty(), onClick = onNext)
    }
}

@Composable
private fun WapPickRow(
    title: String,
    server: Server?,
    check: ServerCheck?,
    onPick: () -> Unit,
) {
    AdaptiveHeaderRow(
        start = { modifier ->
            Column(modifier) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = server?.let { "${it.label} · ${it.endpoint}" } ?: "не выбран",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                )
                PendingNote(
                    when {
                        server == null -> "нажмите «Выбрать»"
                        check == null -> "не проверялся"
                        else -> check.text + " · " + checkAgo(check.at)
                    },
                )
            }
        },
        action = { CardActionButton(text = "Выбрать", onClick = onPick) },
    )
    Spacer(Modifier.height(4.dp))
}

@Composable
private fun WapProfileRow(
    server: Server,
    group: String,
    check: ServerCheck?,
    isRu: Boolean,
    isAbroad: Boolean,
    onRu: () -> Unit,
    onAbroad: () -> Unit,
) {
    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text(
            text = server.label +
                when {
                    isRu && isAbroad -> " · РФ и зарубеж"
                    isRu -> " · РФ"
                    isAbroad -> " · зарубеж"
                    else -> ""
                },
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = if (isRu || isAbroad) FontWeight.SemiBold else FontWeight.Normal,
        )
        PendingNote("$group · ${server.endpoint}")
        PendingNote(
            when {
                check == null -> "не проверялся"
                else -> check.text + " · " + checkAgo(check.at)
            },
        )
        Spacer(Modifier.height(4.dp))
        ButtonGroup(spacing = 8.dp) { item ->
            CardActionButton(
                text = if (isRu) "РФ · выбран" else "В РФ",
                onClick = onRu,
                modifier = item,
            )
            CardActionButton(
                text = if (isAbroad) "Зарубеж · выбран" else "В зарубеж",
                onClick = onAbroad,
                modifier = item,
            )
        }
    }
}
