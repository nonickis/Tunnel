@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package com.dontpanicma.wap

import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.telephony.SubscriptionManager
import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentLinkedQueue

/** Which server the picker dialog is choosing for. */
internal enum class Pick { RU, ABROAD }

/** Editor state: a server to change, or null for a new one. */
internal data class Editor(val server: Server?)

internal const val ALL_GROUPS = "*"

/**
 * Checks a whole list of servers through the wap chain, four at a time. The
 * run lives here, not in a screen, so leaving a tab does not cancel it.
 */
object ServerBatch {
    private const val WORKERS = 4

    var running by mutableStateOf(false)
        private set
    var done by mutableIntStateOf(0)
        private set
    var total by mutableIntStateOf(0)
        private set
    var progress by mutableStateOf("")
        private set

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null

    fun start(context: Context, checks: ServerCheckStore, list: List<Server>) {
        if (running || list.isEmpty()) return
        running = true
        done = 0
        total = list.size
        progress = ""
        val app = context.applicationContext
        job = scope.launch {
            val dnsWasRunning = DnsRelay.isRunning()
            DnsRelay.start()
            try {
                val queue = ConcurrentLinkedQueue(list)
                coroutineScope {
                    repeat(minOf(WORKERS, list.size)) { index ->
                        launch {
                            while (isActive) {
                                val server = queue.poll() ?: break
                                progress = "${server.label} · ${server.endpoint}"
                                val outcome = Probe.run(
                                    app,
                                    server,
                                    port = Wap.PROBE_PORT + index,
                                    tag = "probe-$index",
                                )
                                checks.record(outcome)
                                done += 1
                            }
                        }
                    }
                }
                progress = ""
            } finally {
                if (!dnsWasRunning) DnsRelay.stop()
                running = false
            }
        }
    }

    fun cancel() {
        job?.cancel()
    }
}

@Composable
internal fun SubscriptionDialog(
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
                    modifier = Modifier.fillMaxWidth().focusRing(radius = 16.dp),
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
                PendingNote(
                    "Проверка идёт через wap-шлюз ${Wap.PROXY_HOST}:${Wap.PROXY_PORT} и только смотрит ответ. " +
                        "Импорт скачивает подписку через туннель, если он включён, иначе через обычный интернет, и добавляет её серверы.",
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
                modifier = Modifier.focusRing(radius = 18.dp),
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

@Composable
internal fun ImportDialog(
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
                    modifier = Modifier.fillMaxWidth().focusRing(radius = 16.dp),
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
                    PendingNote("Сохранится только первая ссылка: она заменит этот сервер.")
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(parsed) },
                enabled = parsed.isNotEmpty(),
                modifier = Modifier.focusRing(radius = 18.dp),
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

@Composable
internal fun PickerDialog(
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
                        PendingNote("В этой группе нет серверов")
                    } else {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(max = dialogListMaxHeight())
                                .verticalScroll(rememberScrollState()),
                        ) {
                            val list = if (pickGroup == ALL_GROUPS) {
                                groups.flatMap { key -> shown.filter { it.group == key } }
                            } else {
                                shown
                            }
                            list.forEach { server ->
                                ServerPickRow(server, currentId, checks[server.id], onPick)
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
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = server.id == currentId, onClick = null)
        Column(Modifier.weight(1f)) {
            Text(server.label, style = MaterialTheme.typography.bodyMedium)
            PendingNote(server.endpoint)
            PendingNote(
                when {
                    check == null -> "не проверялся"
                    else -> check.text + " · " + checkAgo(check.at)
                },
            )
        }
    }
}

@Composable
internal fun ServerChoice(
    title: String,
    server: Server?,
    outcome: Probe.Outcome?,
    busy: Boolean,
    onPick: () -> Unit,
    onCheck: () -> Unit,
) {
    val compact = isCompactUi()
    Column(modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.bodyMedium)
                PendingNote(
                    if (server == null) "не выбран" else "${server.label} · ${server.endpoint}",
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

internal fun checkAgo(ms: Long): String {
    val diff = (System.currentTimeMillis() - ms).coerceAtLeast(0)
    return when {
        diff < 60_000 -> "только что"
        diff < 3_600_000 -> "${diff / 60_000} мин назад"
        diff < 86_400_000 -> "${diff / 3_600_000} ч назад"
        else -> "${diff / 86_400_000} дн назад"
    }
}

internal fun clipboardText(context: Context): String {
    val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as? android.content.ClipboardManager
    val clip = manager?.primaryClip ?: return ""
    if (clip.itemCount == 0) return ""
    return clip.getItemAt(0)?.coerceToText(context)?.toString().orEmpty().trim()
}

internal fun startTunnel(context: Context) {
    Tunnel.starting = true
    ContextCompat.startForegroundService(
        context,
        Intent(context, WapVpnService::class.java).setAction(WapVpnService.ACTION_START),
    )
}

/**
 * Opens the APN screen. The screen needs the SIM it works on: without the
 * subscription id it opens and closes at once. Vendors also move the screen,
 * so other names follow the first one.
 */
internal fun openApnSettings(context: Context) {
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

internal fun profileLabel(tag: String, plan: Plan?): String = when (tag) {
    Wap.TAG_RU -> plan?.ruServer?.label ?: "РФ"
    Wap.TAG_ABROAD -> plan?.abroadServer?.label ?: "зарубеж"
    "direct" -> "напрямую"
    else -> tag
}
