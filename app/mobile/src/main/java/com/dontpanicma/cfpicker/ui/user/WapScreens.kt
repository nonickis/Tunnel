package com.dontpanicma.cfpicker.ui.user

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.provider.Settings
import android.telephony.SubscriptionManager
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import com.dontpanicma.cfpicker.ui.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.dontpanicma.cfpicker.R
import com.dontpanicma.cfpicker.data.Ads
import com.dontpanicma.cfpicker.data.checkTunnelIp
import com.dontpanicma.cfpicker.data.ClientKind
import com.dontpanicma.cfpicker.data.LiveApply
import com.dontpanicma.cfpicker.data.Profile
import com.dontpanicma.cfpicker.data.ProfileRepository
import com.dontpanicma.cfpicker.data.WapChain
import com.dontpanicma.cfpicker.data.WapDns
import com.dontpanicma.cfpicker.data.WapPlan
import com.dontpanicma.cfpicker.data.WapRouting
import com.dontpanicma.cfpicker.data.XrayRunner
import com.dontpanicma.cfpicker.ui.AdaptiveHeaderRow
import com.dontpanicma.cfpicker.ui.AppTextField
import com.dontpanicma.cfpicker.ui.ButtonGroup
import com.dontpanicma.cfpicker.ui.CardActionButton
import com.dontpanicma.cfpicker.ui.IconBadge
import com.dontpanicma.cfpicker.ui.KeyValueRow
import com.dontpanicma.cfpicker.ui.PendingNote
import com.dontpanicma.cfpicker.ui.ScreenColumn
import com.dontpanicma.cfpicker.ui.SeasonDecorCard
import com.dontpanicma.cfpicker.ui.SectionCard
import com.dontpanicma.cfpicker.ui.dialogListMaxHeight
import com.dontpanicma.cfpicker.ui.isCompactUi
import com.dontpanicma.cfpicker.ui.tv.tvFocusRing
import com.dontpanicma.cfpicker.vpn.CfVpnService
import com.dontpanicma.cfpicker.vpn.VpnState
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** The WAP client: the same tunnel, dialled through the operator's wap proxy. */
enum class WapTab(val label: String, val icon: Int) {
    CONNECT("Подключение", R.drawable.ic_connect),
    SERVERS("Серверы", R.drawable.ic_subscriptions),
    SETTINGS("Настройки", R.drawable.ic_tune),
}

/** Which exit profile a picker dialog is choosing for. */
private enum class WapPick { RU, ABROAD }

@Composable
fun WapContent(
    tab: Int,
    modifier: Modifier,
    repository: ProfileRepository,
    runner: XrayRunner,
) {
    ScreenColumn(modifier) {
        when (WapTab.entries[tab]) {
            WapTab.CONNECT -> WapConnectScreen(repository, runner)
            WapTab.SERVERS -> ServersScreen(repository, runner)
            WapTab.SETTINGS -> WapSettingsScreen(repository, runner)
        }
    }
}

/** One real request through the chain: true when the far side answers. */
private suspend fun chainAnswers(runner: XrayRunner): Boolean =
    runner.traceOn(runner.socksPort, 10_000).ok

/**
 * The connect screen of the wap chain.
 *
 * The split is always automatic: a Russian name or address goes to the Russian
 * profile, everything else goes abroad. The lists below decide before the
 * country of the address does.
 */
@Composable
private fun WapConnectScreen(repository: ProfileRepository, runner: XrayRunner) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val compact = isCompactUi()
    val routing = remember { WapRouting(context) }
    val ads = remember { Ads.shared(context) }
    val profiles = routing.servers(repository)
    val borrowed = routing.borrowed(repository)
    var busy by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf<String?>(null) }
    var exit by remember { mutableStateOf("") }
    var checkNote by remember { mutableStateOf("") }
    // Which server carries the foreign traffic now, and why it is not the chosen one.
    var chainNote by remember { mutableStateOf("") }
    var picking by remember { mutableStateOf<WapPick?>(null) }
    val vpnOn = VpnState.running
    val plan: WapPlan? = routing.plan(repository, ads)

    /** Raises the chain and then the TUN on top of its SOCKS port. */
    suspend fun up() {
        val current = routing.plan(repository, ads)
        if (current == null) {
            failure = "Добавьте сервер на вкладке «Серверы»"
            return
        }
        val firstAbroad = current.abroad
        busy = true
        failure = null
        try {
            WapDns.start()
            val error = runner.startWap(current)
            if (error != null) {
                failure = error
                WapDns.stop()
                return
            }
            // The far side must answer before the TUN goes up: a dead server
            // there leaves every foreign request hanging, and the whole chain
            // looks broken while the Russian profile works fine.
            chainNote = ""
            if (!chainAnswers(runner)) {
                var picked: Profile? = null
                for (candidate in profiles.filter { it.id != current.abroad.id }) {
                    if (runner.startWap(current.copy(abroad = candidate)) != null) continue
                    if (chainAnswers(runner)) {
                        picked = candidate
                        break
                    }
                }
                if (picked != null) {
                    routing.chooseAbroad(picked.id)
                    chainNote = "«${current.abroad.name}» не отвечает — зарубеж через «${picked.name}»"
                } else {
                    // Nothing answered: keep the stored choice and let the screen
                    // show the reason instead of switching on a dead link.
                    runner.startWap(current)
                }
            }
            startTunnel(context, runner.socksPort)
            // Two to three seconds after the TUN is up, one real request checks
            // that traffic leaves through the chain. A dead chain goes back to
            // the server that was chosen before.
            val check = checkTunnelIp(runner, timeoutMs = 12_000)
            if (check.ok) {
                exit = check.exitIp
                checkNote = ""
            } else {
                val nowPlan = routing.plan(repository, ads)
                val nowAbroad = nowPlan?.abroad
                val back = profiles.firstOrNull { it.id == firstAbroad.id && it.id != nowAbroad?.id }
                var recovered: String? = null
                if (nowPlan != null && back != null) {
                    if (runner.startWap(nowPlan.copy(abroad = back)) == null) {
                        val again = checkTunnelIp(runner, timeoutMs = 12_000)
                        if (again.ok) {
                            routing.chooseAbroad(back.id)
                            CfVpnService.requestTunnelRefresh(context)
                            exit = again.exitIp
                            checkNote = ""
                            recovered = back.name
                        }
                    }
                }
                failure = if (recovered != null) {
                    "${check.message} · вернулся на прежний сервер «$recovered»"
                } else {
                    check.message
                }
            }
        } finally {
            busy = false
        }
    }

    /** One real request through the chain: true when the far side answers. */
    fun down() {
        chainNote = ""
        context.startService(
            Intent(context, CfVpnService::class.java).setAction(CfVpnService.ACTION_STOP),
        )
        runner.stop()
        WapDns.stop()
        exit = ""
    }

    val consent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            scope.launch { up() }
        } else {
            failure = "Система не дала разрешение на VPN"
        }
    }

    // The exit address is one request through the whole chain, so it runs about
    // once a minute, not on every tick.
    LaunchedEffect(vpnOn) {
        while (vpnOn) {
            val trace = runner.traceOn(runner.socksPort, 8_000)
            exit = trace.exitIp.orEmpty()
            // The reason a request through the chain failed, so a dead proxy or
            // a dead server shows what to fix instead of a bare silence.
            checkNote = if (trace.ok) {
                ""
            } else {
                (trace.message + " · " + runner.wapLogTail()).take(240)
            }
            delay(60_000L)
        }
    }

    SectionCard("Состояние") {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconBadge(
                painter = painterResource(R.drawable.ic_vpn),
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
                Text(
                    text = when {
                        vpnOn -> "Цепочка включена"
                        busy -> "Поднимаю цепочку"
                        else -> "Отключено"
                    },
                    style = MaterialTheme.typography.headlineSmall,
                )
                Text(
                    text = "wap-прокси МТС → сервер",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.height(14.dp))
        KeyValueRow("Профиль РФ", plan?.ru?.let { "${it.name} · ${it.endpoint}" } ?: "не выбран")
        KeyValueRow(
            "Зарубеж",
            if (vpnOn && VpnState.currentProfileName.isNotEmpty()) VpnState.currentProfileName
            else plan?.abroad?.let { "${it.name} · ${it.endpoint}" } ?: "не выбран",
        )
        KeyValueRow("Реклама", if (ads.enabled) "блокируется" else "пропускается")
        KeyValueRow("Списки", plan?.let { "РФ ${it.ruDomains.size} · зарубеж ${it.abroadDomains.size}" } ?: "—")
        if (chainNote.isNotEmpty()) KeyValueRow("Запасной", chainNote)
        if (exit.isNotEmpty()) KeyValueRow("Выход", exit)
        if (vpnOn && exit.isEmpty() && checkNote.isNotEmpty()) KeyValueRow("Нет ответа", checkNote)
        Spacer(Modifier.height(16.dp))
        Button(
            onClick = {
                when {
                    vpnOn -> down()
                    busy -> Unit
                    else -> {
                        // establish() replaces another VPN itself, like the wap app.
                        val prepare = VpnService.prepare(context)
                        if (prepare != null) consent.launch(prepare) else scope.launch { up() }
                    }
                }
            },
            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).tvFocusRing(radius = 26.dp),
        ) {
            Text(
                when {
                    vpnOn -> "Отключить"
                    busy -> "Поднимаю…"
                    else -> "Подключить"
                },
            )
        }
        if (failure != null) {
            Spacer(Modifier.height(8.dp))
            PendingNote(failure.orEmpty())
        } else if (!vpnOn && plan != null) {
            Spacer(Modifier.height(8.dp))
            PendingNote(
                "Российский адрес или сайт идёт в профиль РФ, всё остальное — в зарубеж. " +
                    "Нужна активная точка доступа wap: ${WapChain.APN}.",
            )
        }
        Spacer(Modifier.height(10.dp))
        OutlinedButton(
            onClick = { openApnSettings(context) },
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).tvFocusRing(radius = 24.dp),
        ) {
            Text("Настройки точек доступа (APN)", textAlign = TextAlign.Center)
        }
    }

    SectionCard("Серверы цепочки") {
        if (profiles.isEmpty()) {
            PendingNote("Серверов нет. Добавьте ссылку на вкладке «Серверы».")
        } else {
            if (borrowed) {
                PendingNote("Своих серверов цепочки нет — используется список Tunnel.")
                Spacer(Modifier.height(10.dp))
            }
            ProfileChoice(
                title = "Профиль РФ",
                profile = plan?.ru,
                onPick = { picking = WapPick.RU },
            )
            Spacer(Modifier.height(10.dp))
            ProfileChoice(
                title = "Профиль зарубежья",
                profile = plan?.abroad,
                onPick = { picking = WapPick.ABROAD },
            )
            Spacer(Modifier.height(8.dp))
            PendingNote("Деление всегда авто. Списки ниже решают раньше страны адреса.")
        }
    }

    picking?.let { target ->
        val all = profiles
        val groups = all.map { it.group }.distinct()
        val currentId = if (target == WapPick.RU) routing.ruId else routing.abroadId
        var pickGroup by remember(target) { mutableStateOf(ProfileRepository.ALL_GROUPS) }
        val shown = repository.sorted(
            if (pickGroup == ProfileRepository.ALL_GROUPS) all
            else all.filter { it.group == pickGroup },
        )
        AlertDialog(
            onDismissRequest = { picking = null },
            title = { Text(if (target == WapPick.RU) "Профиль РФ" else "Профиль зарубежья") },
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
                            label = { Text("Все · ${all.size}") },
                            modifier = Modifier.tvFocusRing(radius = 12.dp),
                        )
                        groups.forEach { key ->
                            val label = if (key.isEmpty()) "Ручные" else repository.subscriptionName(key)
                            val count = all.count { it.group == key }
                            FilterChip(
                                selected = pickGroup == key,
                                onClick = { pickGroup = key },
                                label = { Text("$label · $count") },
                                modifier = Modifier.tvFocusRing(radius = 12.dp),
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    if (shown.isEmpty()) {
                        PendingNote("В этой группе нет профилей")
                    } else {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            shown.forEach { profile ->
                                val active = profile.id == currentId
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(12.dp))
                                        .clickable {
                                            if (target == WapPick.RU) routing.chooseRu(profile.id)
                                            else routing.chooseAbroad(profile.id)
                                            picking = null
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
                        Spacer(Modifier.height(8.dp))
                        PendingNote("Проверки и тесты запускаются на вкладке «Серверы»; результат показан у профиля.")
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { picking = null }, modifier = Modifier.tvFocusRing(radius = 18.dp)) {
                    Text("Закрыть")
                }
            },
        )
    }
}

/**
 * Opens the APN screen. On Pixel the screen needs the SIM it works on: without
 * the subscription id it opens and closes at once. Vendors also move the
 * screen, so other names follow the first one.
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

/** Last check line of a profile, the same text as on the servers tab. */
internal fun profileCheckLine(profile: Profile): String = when {
    profile.checkAt == 0L -> "не проверялся"
    profile.checkOk == true ->
        "${profile.checkLatencyMs} мс" +
            (if (profile.checkKbps > 0) " · ${speedText(profile.checkKbps)}" else "") +
            " · ${pickAgo(profile.checkAt)}"
    else -> "не отвечает · ${pickAgo(profile.checkAt)}"
}

private fun pickAgo(ms: Long): String {
    val diff = (System.currentTimeMillis() - ms).coerceAtLeast(0)
    return when {
        diff < 60_000 -> "только что"
        diff < 3_600_000 -> "${diff / 60_000} мин назад"
        diff < 86_400_000 -> "${diff / 3_600_000} ч назад"
        else -> "${diff / 86_400_000} дн назад"
    }
}

@Composable
private fun ProfileChoice(title: String, profile: Profile?, onPick: () -> Unit) {
    ButtonGroup(spacing = 10.dp) { item ->
        Column(item) {
            Text(title, style = MaterialTheme.typography.bodyMedium)
            PendingNote(profile?.let { "${it.name} · ${it.endpoint}" } ?: "не выбран")
        }
        OutlinedButton(onClick = onPick, modifier = item.tvFocusRing(radius = 18.dp)) {
            Text("Выбрать", textAlign = TextAlign.Center)
        }
    }
}


/** Settings of the wap mode: ad block, route lists and the access point hint. */
@Composable
private fun WapSettingsScreen(repository: ProfileRepository, runner: XrayRunner) {
    val context = LocalContext.current
    val routing = remember { WapRouting(context) }
    val ads = remember { Ads.shared(context) }
    var listsOpen by rememberSaveable { mutableStateOf(false) }
    var ruDraft by remember { mutableStateOf(routing.ruText) }
    var abroadDraft by remember { mutableStateOf(routing.abroadText) }

    // A list line is stored half a second after the last key; a live chain
    // takes it at once.
    LaunchedEffect(ruDraft) {
        delay(500)
        if (ruDraft != routing.ruText) {
            routing.saveRu(ruDraft)
            LiveApply.apply(context, repository, runner)
        }
    }
    LaunchedEffect(abroadDraft) {
        delay(500)
        if (abroadDraft != routing.abroadText) {
            routing.saveAbroad(abroadDraft)
            LiveApply.apply(context, repository, runner)
        }
    }

    SeasonDecorCard()

    SectionCard("Блокировка рекламы") {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                PendingNote(
                    "Баннеры, вставки и счётчики не открываются. Применяется сразу: цепочка переподключится сама.",
                )
            }
            Switch(
                checked = ads.enabled,
                onCheckedChange = {
                    ads.save(it)
                    LiveApply.apply(context, repository, runner)
                },
            )
        }
    }

    SectionCard("Списки маршрутов") {
        AdaptiveHeaderRow(
            start = { modifier ->
                Column(modifier) {
                    Text("Куда что идёт", style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                    PendingNote("Одна строка — один сайт. Имя покрывает и поддомены.")
                }
            },
            action = {
                CardActionButton(
                    text = if (listsOpen) "Скрыть" else "Показать",
                    onClick = { listsOpen = !listsOpen },
                )
            },
        )
        if (listsOpen) {
            Spacer(Modifier.height(10.dp))
            AppTextField(
                value = ruDraft,
                onValueChange = { ruDraft = it },
                modifier = Modifier.fillMaxWidth(),
                label = "Россия",
                minLines = 4,
            )
            Spacer(Modifier.height(10.dp))
            AppTextField(
                value = abroadDraft,
                onValueChange = { abroadDraft = it },
                modifier = Modifier.fillMaxWidth(),
                label = "Зарубеж",
                minLines = 4,
            )
            Spacer(Modifier.height(8.dp))
            PendingNote(
                "Для правил ядра можно писать целиком: domain:, full:, regexp: " +
                    "(точка — как [.]).",
            )
        }
    }

    SectionCard("Точка доступа") {
        PendingNote(
            "Точку доступа переключает человек: Android не даёт приложению менять APN. " +
                "Создайте точку один раз: имя wap, APN ${WapChain.APN}, " +
                "прокси ${WapChain.PROXY_HOST}, порт ${WapChain.PROXY_PORT}, " +
                "логин ${WapChain.PROXY_USER}, пароль ${WapChain.PROXY_PASS}. " +
                "Цепочка не работает на другой точке.",
        )
    }

    UpdateCard()
    BackupCard()
}
