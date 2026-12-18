@file:OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)

package com.dontpanicma.cfpicker.ui.user

import android.net.Uri
import android.os.Process
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import com.dontpanicma.cfpicker.ui.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.dontpanicma.cfpicker.R
import com.dontpanicma.cfpicker.data.AntiDpi
import com.dontpanicma.cfpicker.data.AppBackup
import com.dontpanicma.cfpicker.data.ClientKind
import com.dontpanicma.cfpicker.data.GroupChecker
import com.dontpanicma.cfpicker.data.Hwid
import com.dontpanicma.cfpicker.data.ProfileRepository
import com.dontpanicma.cfpicker.data.ProfileSwitcher
import com.dontpanicma.cfpicker.data.ProfileShare
import com.dontpanicma.cfpicker.data.ShareLinks
import com.dontpanicma.cfpicker.data.WapChain
import com.dontpanicma.cfpicker.data.XrayRunner
import com.dontpanicma.cfpicker.ui.AdaptiveHeaderRow
import com.dontpanicma.cfpicker.ui.ButtonGroup
import com.dontpanicma.cfpicker.ui.KeyValueRow
import com.dontpanicma.cfpicker.ui.PendingNote
import com.dontpanicma.cfpicker.ui.QrCode
import com.dontpanicma.cfpicker.ui.ScreenColumn
import com.dontpanicma.cfpicker.ui.SectionCard
import com.dontpanicma.cfpicker.ui.tv.tvFocusRing
import com.dontpanicma.cfpicker.vpn.VpnState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The server list of the Tunnel client.
 *
 * Profiles are split by where they came from: one group per subscription and a
 * «Ручные» group for links added by hand. A group can be checked as a whole:
 * every profile is started through the core with the current DPI rule, and the
 * answer is recorded next to it.
 */
@Composable
fun ServersScreen(repository: ProfileRepository, runner: XrayRunner) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var addOpen by rememberSaveable { mutableStateOf(false) }
    val activeGroup = repository.activeGroup
    val antiDpi = remember { AntiDpi.shared(context) }
    var message by remember { mutableStateOf<String?>(null) }
    var dialog by remember { mutableStateOf<Pair<String, String>?>(null) }
    var busy by remember { mutableStateOf(false) }
    var renaming by remember { mutableStateOf<String?>(null) }
    // The list is long: it stays behind a spoiler unless the owner opens it.
    var serversOpen by rememberSaveable { mutableStateOf(false) }
    var refreshing by remember { mutableStateOf<String?>(null) }
    var probing by remember { mutableStateOf<String?>(null) }
    // In the WAP mode the phone reaches the Internet only through the operator's proxy.
    val viaWap = repository.activeKind == ClientKind.WAP

    val groups = buildList {
        add("" to "Ручные")
        repository.subscriptions.forEach { url -> add(url to repository.subscriptionName(url)) }
    }
    val visible = if (activeGroup == ProfileRepository.ALL_GROUPS) {
        repository.sortedProfiles
    } else {
        repository.sortedInGroup(activeGroup)
    }

    SectionCard("Группы") {
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            FilterChip(
                selected = activeGroup == ProfileRepository.ALL_GROUPS,
                onClick = { repository.selectGroup(ProfileRepository.ALL_GROUPS) },
                label = { Text("Все · ${repository.profiles.size}") },
                modifier = Modifier.tvFocusRing(radius = 12.dp),
            )
            groups.forEach { (key, label) ->
                val count = repository.inGroup(key).size
                FilterChip(
                    selected = activeGroup == key,
                    onClick = { repository.selectGroup(key) },
                    label = { Text("$label · $count") },
                    modifier = Modifier.tvFocusRing(radius = 12.dp),
                )
            }
        }
        Spacer(Modifier.height(10.dp))
        PendingNote(
            "Подписка даёт свою группу, ссылки, добавленные вручную, лежат в «Ручные». " +
                "Группу можно проверить целиком.",
        )
    }

    SectionCard("Параметры проверки") {
        KeyValueText(
            "Группа",
            when (activeGroup) {
                ProfileRepository.ALL_GROUPS -> "все профили"
                "" -> "Ручные"
                else -> repository.subscriptionName(activeGroup)
            },
        )
        KeyValueText("Профилей", visible.size.toString())
        if (!viaWap) {
            KeyValueText(
                "Обход DPI",
                if (antiDpi.mode == com.dontpanicma.cfpicker.data.AntiDpiMode.OFF) "выключен" else antiDpi.summary,
            )
        }
        Spacer(Modifier.height(6.dp))
        PendingNote(
            if (viaWap) {
                "Каждый профиль поднимается через wap-шлюз оператора и проверяется " +
                    "настоящим запросом через ядро. Время на один профиль — до старта ядра и ответа; " +
                    "ожидаемый exit IP не задаётся, годится любой ответ."
            } else {
                "Каждый профиль поднимается по очереди на своей конфигурации и проверяется " +
                    "настоящим запросом через ядро. Время на один профиль — до старта ядра и ответа; " +
                    "ожидаемый exit IP не задаётся, годится любой ответ."
            },
        )
    }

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
                        when {
                            repository.profiles.isEmpty() -> "серверов нет"
                            else -> "${visible.size} в группе" +
                                (repository.selected?.let { " · выбран «${it.name}»" } ?: "")
                        },
                    )
                }
            },
            action = {
                TextButton(
                    onClick = { serversOpen = !serversOpen },
                    modifier = Modifier.tvFocusRing(radius = 14.dp),
                ) {
                    Text(if (serversOpen) "Скрыть" else "Показать")
                }
            },
        )
        if (!serversOpen) {
            Spacer(Modifier.height(6.dp))
            PendingNote("Список скрыт, чтобы вкладка не росла. Нажмите «Показать».")
        } else if (visible.isEmpty()) {
            Spacer(Modifier.height(6.dp))
            Text(
                text = if (repository.profiles.isEmpty()) "Серверов нет" else "В этой группе пусто",
                style = MaterialTheme.typography.bodyLarge,
            )
            Spacer(Modifier.height(4.dp))
            PendingNote("Добавьте подписку или ссылку на профиль — они появятся здесь.")
        } else {
            Spacer(Modifier.height(8.dp))
            visible.forEachIndexed { index, profile ->
                if (index > 0) HorizontalDivider(Modifier.fillMaxWidth().height(10.dp))
                ProfileRow(
                    profile = profile,
                    active = profile.id == repository.selectedId,
                    onSelect = {
                        repository.selectFor(repository.activeKind, profile.id)
                        ProfileSwitcher.choose(repository, runner, scope, profile.id)
                    },
                    onShare = { dialog = "Профиль «${profile.name}»" to ProfileShare.link(profile) },
                    onRemove = {
                        repository.remove(profile.id)
                        message = "Удалён профиль «${profile.name}»"
                    },
                )
            }
        }
        Spacer(Modifier.height(12.dp))
        ButtonGroup(spacing = 10.dp) { item ->
            Button(
                onClick = {
                    if (GroupChecker.running) {
                        GroupChecker.cancel()
                    } else {
                        message = null
                        GroupChecker.start(repository, runner, visible)
                    }
                },
                enabled = GroupChecker.running || (!VpnState.running && visible.isNotEmpty()),
                modifier = item.tvFocusRing(radius = 18.dp),
            ) {
                Text(
                    if (GroupChecker.running) "Остановить проверку" else "Проверить группу",
                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                )
            }
            OutlinedButton(
                onClick = { addOpen = true },
                modifier = item.tvFocusRing(radius = 18.dp),
            ) {
                Text(
                    "Добавить",
                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                )
            }
        }
        if (VpnState.running) {
            Spacer(Modifier.height(8.dp))
            PendingNote("Проверка недоступна, пока поднят туннель. Отключите VPN и повторите.")
        }
        if (GroupChecker.running) {
            Spacer(Modifier.height(8.dp))
            PendingNote(
                "${GroupChecker.done}/${GroupChecker.total} · в работе ${GroupChecker.progress}",
            )
        } else if (GroupChecker.results.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            PendingNote(
                "Проверено ${GroupChecker.results.size}: " +
                    "работают ${GroupChecker.results.count { it.ok }}, " +
                    "не ответили ${GroupChecker.results.count { !it.ok }}. " +
                    "Результаты видны у каждого профиля.",
            )
        }
    }

    if (GroupChecker.results.isNotEmpty()) {
        SectionCard("Результат проверки") {
            val checks = GroupChecker.results
            KeyValueText("Работают", "${checks.count { it.ok }} из ${checks.size}")
            checks.filter { it.ok }.take(3).forEach { item ->
                Spacer(Modifier.height(6.dp))
                Text(item.name, style = MaterialTheme.typography.bodyMedium)
                PendingNote(
                    "${item.latencyMs} мс" +
                        (if (item.kbps > 0) " · ${speedText(item.kbps)}" else ""),
                )
            }
            checks.filter { !it.ok }.take(6).forEach { item ->
                Spacer(Modifier.height(6.dp))
                Text(item.name, style = MaterialTheme.typography.bodyMedium)
                PendingNote("${item.endpoint} · ${item.message.ifEmpty { "нет ответа" }}")
            }
            Spacer(Modifier.height(6.dp))
            PendingNote(
                if (viaWap) {
                    "Проверка идёт через wap-шлюз оператора, по четыре профиля сразу. " +
                        "Exit IP и скорость записаны в профиль."
                } else {
                    "Проверка идёт через ядро с текущим правилом обхода DPI, по четыре профиля сразу. " +
                        "Exit IP и скорость записаны в профиль."
                },
            )
        }
    }

    SectionCard("Подписки") {
        if (viaWap) {
            PendingNote(
                "В режиме WAP проверка доступа к подписке идёт через wap-шлюз " +
                    "${WapChain.PROXY_HOST}:${WapChain.PROXY_PORT}. Нужна активная точка wap. " +
                    "Сама подписка скачивается как обычный трафик: при включённом WAP-туннеле — через туннель, без него — напрямую через интернет.",
            )
            Spacer(Modifier.height(8.dp))
        }
        if (repository.subscriptions.isEmpty()) {
            PendingNote("Подписок нет. Ссылка подписки добавляется кнопкой «Добавить».")
        } else {
            repository.subscriptions.forEach { url ->
                Column(modifier = Modifier.fillMaxWidth()) {
                    Text(repository.subscriptionName(url), style = MaterialTheme.typography.bodyLarge)
                    Text(
                        text = url,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = "${repository.inGroup(url).size} профилей",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        TextButton(
                            onClick = {
                                scope.launch {
                                    probing = url
                                    val check = repository.probeSubscription(url, viaWap = viaWap)
                                    message = "«${repository.subscriptionName(url)}»: ${check.message}"
                                    probing = null
                                }
                            },
                            enabled = probing == null && refreshing == null,
                            modifier = Modifier.tvFocusRing(radius = 18.dp),
                        ) { Text(if (probing == url) "…" else "Проверить") }
                        TextButton(
                            onClick = {
                                scope.launch {
                                    refreshing = url
                                    message = try {
                                        val batch = repository.fetchSubscription(url)
                                        val added = repository.replaceAll(batch.profiles, group = url)
                                        "«${repository.subscriptionName(url)}»: ${repository.inGroup(url).size} профилей, " +
                                            "новых $added"
                                    } catch (error: Throwable) {
                                        "Не удалось обновить: ${error.javaClass.simpleName} " +
                                            error.message.orEmpty()
                                    }
                                    refreshing = null
                                }
                            },
                            enabled = refreshing == null,
                            modifier = Modifier.tvFocusRing(radius = 18.dp),
                        ) { Text(if (refreshing == url) "…" else "Обновить") }
                        TextButton(
                            onClick = { renaming = url },
                            modifier = Modifier.tvFocusRing(radius = 18.dp),
                        ) { Text("Имя") }
                        TextButton(
                            onClick = {
                                repository.removeSubscription(url)
                                message = "Подписка удалена вместе со своими профилями"
                            },
                            modifier = Modifier.tvFocusRing(radius = 18.dp),
                        ) { Text("Убрать") }
                    }
                }
            }
        }
    }

    SectionCard("Идентификатор устройства") {
        Text(
            text = Hwid.value(context),
            style = MaterialTheme.typography.bodyLarge,
            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
        )
        Spacer(Modifier.height(6.dp))
        PendingNote(
            "Нужен сервисам, которые привязывают подписку к устройству. Сам по себе не " +
                "отправляется: приложение сначала пробует без него и повторяет запрос только " +
                "после отказа сервера. В ссылке профиля {hwid} заменяется на этот номер.",
        )
        Spacer(Modifier.height(10.dp))
        OutlinedButton(
            onClick = {
                val clipboard = context.getSystemService(android.content.ClipboardManager::class.java)
                clipboard?.setPrimaryClip(
                    android.content.ClipData.newPlainText("HWID", Hwid.value(context)),
                )
                message = "Идентификатор скопирован"
            },
            modifier = Modifier.fillMaxWidth().tvFocusRing(radius = 18.dp),
        ) {
            Text("Скопировать")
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
                            val url = raw.trim()
                            val batch = repository.fetchSubscription(url)
                            val added = repository.replaceAll(batch.profiles, group = url)
                            repository.selectGroup(url)
                            when {
                                batch.profiles.isEmpty() -> "Подписка не дала профилей. ${describe(batch, 0)}"
                                added == 0 -> "Подписка прочитана, новых профилей нет"
                                else -> describe(batch, added)
                            }
                        } else {
                            val batch = ShareLinks.parse(raw)
                            if (batch.isEmpty) {
                                "Не понял формат: нужна ссылка профиля или подписки"
                            } else {
                                val added = repository.addAll(batch.profiles, group = "")
                                repository.selectGroup("")
                                describe(batch, added)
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

    renaming?.let { url ->
        RenameSubscriptionDialog(
            current = repository.subscriptionName(url),
            onDismiss = { renaming = null },
            onSave = { name ->
                repository.renameSubscription(url, name)
                renaming = null
            },
        )
    }

    dialog?.let { (title, content) ->
        ShareDialogBox(title = title, content = content, onDismiss = { dialog = null })
    }
}

@Composable
private fun RenameSubscriptionDialog(current: String, onDismiss: () -> Unit, onSave: (String) -> Unit) {
    var name by rememberSaveable { mutableStateOf(current) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Название группы") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                com.dontpanicma.cfpicker.ui.AppTextField(
                    value = name,
                    onValueChange = { name = it.take(40) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    label = "Название",
                    placeholder = current,
                )
                Spacer(Modifier.height(8.dp))
                PendingNote("Пустое поле вернёт имя по хосту подписки.")
            }
        },
        confirmButton = {
            Button(onClick = { onSave(name) }, modifier = Modifier.tvFocusRing(radius = 22.dp)) {
                Text("Сохранить")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.tvFocusRing(radius = 18.dp)) {
                Text("Отмена")
            }
        },
    )
}

/** Export and import of the whole app state, for a move to another phone. */
@Composable
internal fun BackupCard() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var message by remember { mutableStateOf<String?>(null) }
    var pending by remember { mutableStateOf<String?>(null) }

    val create = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json"),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val ok = withContext(Dispatchers.IO) {
                runCatching {
                    val text = AppBackup.export(context)
                    context.contentResolver.openOutputStream(uri)?.bufferedWriter()?.use { it.write(text) }
                        ?: error("нет доступа к файлу")
                }.isSuccess
            }
            message = if (ok) "Файл сохранён" else "Не удалось сохранить файл"
        }
    }

    val open = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val text = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                }.getOrNull()
            }
            if (text == null) message = "Не удалось прочитать файл" else pending = text
        }
    }

    SectionCard("Перенос настроек") {
        PendingNote(
            "Один файл со всем: профили, подписки, группы, пулы адресов, правила DPI, " +
                "раздельный туннель, расписание и ротация. В нём есть ключи серверов в " +
                "открытом виде — храните его как пароль.",
        )
        Spacer(Modifier.height(12.dp))
        ButtonGroup(spacing = 10.dp) { item ->
            Button(
                onClick = { create.launch("cfpicker-backup.json") },
                modifier = item.tvFocusRing(radius = 18.dp),
            ) {
                Icon(painterResource(R.drawable.ic_share), contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("Экспорт")
            }
            OutlinedButton(
                onClick = { open.launch(arrayOf("application/json", "text/plain", "*/*")) },
                modifier = item.tvFocusRing(radius = 18.dp),
            ) {
                Text("Импорт", textAlign = androidx.compose.ui.text.style.TextAlign.Center)
            }
        }
        message?.let {
            Spacer(Modifier.height(8.dp))
            PendingNote(it)
        }
    }

    pending?.let { text ->
        AlertDialog(
            onDismissRequest = { pending = null },
            title = { Text("Импорт настроек") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Text(
                        "Текущие настройки будут заменены. После импорта приложение закроется — " +
                            "откройте его снова.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val error = runCatching {
                            AppBackup.import(context, text)
                        }.exceptionOrNull()
                        pending = null
                        if (error == null) {
                            scope.launch {
                                withContext(Dispatchers.IO) {
                                    kotlinx.coroutines.delay(400)
                                    Process.killProcess(Process.myPid())
                                }
                            }
                        } else {
                            message = "Импорт не удался: ${error.message.orEmpty()}"
                        }
                    },
                    modifier = Modifier.tvFocusRing(radius = 22.dp),
                ) {
                    Text("Заменить и перезапустить")
                }
            },
            dismissButton = {
                TextButton(onClick = { pending = null }, modifier = Modifier.tvFocusRing(radius = 18.dp)) {
                    Text("Отмена")
                }
            },
        )
    }
}

@Composable
private fun KeyValueText(key: String, value: String) {
    KeyValueRow(key, value)
}

@Composable
private fun ShareDialogBox(title: String, content: String, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                QrCode(content)
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.tvFocusRing(radius = 18.dp)) {
                Text("Закрыть")
            }
        },
    )
}
