package com.dontpanicma.cfpicker.ui.user

import android.content.Context
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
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
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import com.dontpanicma.cfpicker.data.Ads
import com.dontpanicma.cfpicker.data.AntiDpi
import com.dontpanicma.cfpicker.data.AntiDpiMode
import com.dontpanicma.cfpicker.data.AntiDpiStrategies
import com.dontpanicma.cfpicker.data.ClientKind
import com.dontpanicma.cfpicker.data.GasClient
import com.dontpanicma.cfpicker.data.GridScan
import com.dontpanicma.cfpicker.data.GroupChecker
import com.dontpanicma.cfpicker.data.LiveApply
import com.dontpanicma.cfpicker.data.ModeStore
import com.dontpanicma.cfpicker.data.PairTester
import com.dontpanicma.cfpicker.data.Picker
import com.dontpanicma.cfpicker.data.Profile
import com.dontpanicma.cfpicker.data.ProfileRepository
import com.dontpanicma.cfpicker.data.PortTester
import com.dontpanicma.cfpicker.data.ProfileSwitcher
import com.dontpanicma.cfpicker.data.RuApps
import com.dontpanicma.cfpicker.data.RuDirect
import com.dontpanicma.cfpicker.data.SplitMode
import com.dontpanicma.cfpicker.data.SplitTunnel
import com.dontpanicma.cfpicker.data.StabilityChecker
import com.dontpanicma.cfpicker.data.StrategyTester
import com.dontpanicma.cfpicker.data.TunnelRoute
import com.dontpanicma.cfpicker.data.WapChain
import com.dontpanicma.cfpicker.data.WapRouting
import com.dontpanicma.cfpicker.data.AddressPool
import com.dontpanicma.cfpicker.data.XrayRunner
import com.dontpanicma.cfpicker.ui.AdaptiveHeaderRow
import com.dontpanicma.cfpicker.ui.ButtonGroup
import com.dontpanicma.cfpicker.ui.CardActionButton
import com.dontpanicma.cfpicker.ui.KeyValueRow
import com.dontpanicma.cfpicker.ui.PendingNote
import com.dontpanicma.cfpicker.ui.ScreenColumn
import com.dontpanicma.cfpicker.ui.SectionCard
import com.dontpanicma.cfpicker.ui.isCompactUi
import com.dontpanicma.cfpicker.ui.tv.tvFocusRing
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

private const val KEY_WAP_REFRESH = "last_wap_novice_refresh"

/** Steps of the simple wizard. Each mode uses only its own subset. */
private enum class NoviceStep {
    WAP_APN,
    PROFILE,
    POOLS,
    SCAN,
    PORTS,
    AUTO_SERVER,
    SPLIT,
    DPI,
    ADS,
    CONNECT,
}

/** The grid and the stability check of the simple mode are fixed and always on. */
private const val NOVICE_SUBNETS = 10
private const val NOVICE_HOSTS = 30
private const val NOVICE_STABLE_PER_SUBNET = 8
private const val NOVICE_SCAN_WORK = NOVICE_SUBNETS * NOVICE_HOSTS
private const val NOVICE_STABLE_WORK = NOVICE_SUBNETS * NOVICE_STABLE_PER_SUBNET

/**
 * Step-by-step setup for a beginner: choose the task, go through the steps
 * with one clear action each, and finish on the connect screen. The advanced
 * mode stays one press away.
 */
@Composable
fun NoviceWizard(
    modifier: Modifier = Modifier,
    onExitExpert: () -> Unit,
) {
    val context = LocalContext.current
    val store = remember { ModeStore(context) }
    val repository = remember { ProfileRepository.shared(context) }
    val runner = remember { XrayRunner.shared(context) }
    val picker = remember { Picker.shared(context) }
    val pool = remember { AddressPool.shared(context) }
    val gas = remember { GasClient(context) }
    val split = remember { SplitTunnel(context) }
    val antiDpi = remember { AntiDpi.shared(context) }
    val ruDirect = remember { RuDirect.shared(context) }
    val ads = remember { Ads.shared(context) }
    val scope = rememberCoroutineScope()

    var client by rememberSaveable { mutableStateOf(store.client) }
    // Tunnel asks for split tunneling only when it was never set up before.
    val splitSkipped = remember(client) { client == ClientKind.VPN && store.tunnelSplitDone }
    val steps = remember(client, splitSkipped) { stepsFor(client, splitSkipped) }
    var step by rememberSaveable {
        mutableIntStateOf(store.wizardStep(client).coerceIn(0, steps.lastIndex))
    }
    var chooser by rememberSaveable { mutableStateOf(store.wizardStep(client) < 0) }
    LaunchedEffect(client) { repository.activeKind = client }

    // In WAP mode the wizard refreshes the subscriptions once a day. The fresh
    // list replaces the old one, so removed servers disappear.
    LaunchedEffect(client) {
        if (client != ClientKind.WAP) return@LaunchedEffect
        val urls = repository.profilesOf(ClientKind.WAP)
            .map { it.group }.filter { it.isNotEmpty() }.distinct()
        if (urls.isEmpty()) return@LaunchedEffect
        val prefs = context.getSharedPreferences("tunnel_auto", Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        if (now - prefs.getLong(KEY_WAP_REFRESH, 0L) < 24L * 60 * 60 * 1000) return@LaunchedEffect
        var ok = 0
        for (url in urls) {
            runCatching {
                val batch = repository.fetchSubscription(url, viaWap = true)
                if (batch.profiles.isNotEmpty()) {
                    repository.replaceAll(batch.profiles, group = url, kind = ClientKind.WAP)
                    ok++
                }
            }
        }
        if (ok > 0) prefs.edit().putLong(KEY_WAP_REFRESH, System.currentTimeMillis()).apply()
    }

    fun go(next: Int) {
        val safe = next.coerceIn(0, steps.lastIndex)
        step = safe
        store.setWizardStep(client, safe)
    }

    fun pickMode(kind: ClientKind) {
        client = kind
        store.client = kind
        repository.activeKind = kind
        repository.selectionFor(kind)?.let { id ->
            ProfileSwitcher.choose(repository, runner, scope, id)
        }
        val saved = ModeStore(context).wizardStep(kind)
        val modeSteps = stepsFor(kind, kind == ClientKind.VPN && ModeStore(context).tunnelSplitDone)
        val next = if (saved < 0) 0 else saved.coerceIn(0, modeSteps.lastIndex)
        step = next
        store.setWizardStep(kind, next)
        chooser = false
    }

    Column(modifier.fillMaxSize().statusBarsPadding().navigationBarsPadding()) {
        if (!chooser) {
            WizardHeader(
                client = client,
                step = step,
                total = steps.size,
                onRestart = { go(0) },
                onOtherTask = { chooser = true },
                onExpert = onExitExpert,
            )
        }
        Box(
            Modifier
                .weight(1f)
                .fillMaxWidth(),
        ) {
            if (chooser) {
                ModeChooser(
                    current = client,
                    onPick = { pickMode(it) },
                    onExpert = onExitExpert,
                )
                return@Box
            }
            when (steps[step]) {
                NoviceStep.PROFILE -> ProfileStep(
                    client = client,
                    repository = repository,
                    runner = runner,
                    pool = pool,
                    context = context,
                    onOtherTask = { chooser = true },
                    onNext = { go(step + 1) },
                )
                NoviceStep.PORTS -> PortsStep(
                    repository = repository,
                    runner = runner,
                    pool = pool,
                    context = context,
                    onNext = { go(step + 1) },
                )
                NoviceStep.POOLS -> PoolsStep(
                    pool = pool,
                    onBack = { chooser = true },
                    onNext = { go(step + 1) },
                )
                NoviceStep.SCAN -> ScanStep(
                    repository = repository,
                    runner = runner,
                    picker = picker,
                    pool = pool,
                    context = context,
                    onOtherPool = { go(1) },
                    onNext = { go(step + 1) },
                )
                NoviceStep.AUTO_SERVER -> AutoServerStep(
                    repository = repository,
                    runner = runner,
                    client = client,
                    context = context,
                    onBack = { chooser = true },
                    onNext = { go(step + 1) },
                )
                NoviceStep.SPLIT -> SplitStep(
                    client = client,
                    context = context,
                    repository = repository,
                    runner = runner,
                    split = split,
                    ruDirect = ruDirect,
                    store = store,
                    onBack = { chooser = true },
                    onNext = {
                        if (client == ClientKind.VPN) store.tunnelSplitDone = true
                        go(step + 1)
                    },
                )
                NoviceStep.DPI -> DpiStep(
                    context = context,
                    repository = repository,
                    runner = runner,
                    pool = pool,
                    antiDpi = antiDpi,
                    onBack = { chooser = true },
                    onNext = { go(step + 1) },
                )
                NoviceStep.ADS -> AdsStep(
                    context = context,
                    repository = repository,
                    runner = runner,
                    ads = ads,
                    onBack = { chooser = true },
                    onNext = { go(step + 1) },
                )
                NoviceStep.WAP_APN -> WapApnStep(
                    context = context,
                    onOtherTask = { chooser = true },
                    onNext = { go(step + 1) },
                )
                NoviceStep.CONNECT -> ConnectStep(
                    client = client,
                    repository = repository,
                    runner = runner,
                    picker = picker,
                    pool = pool,
                    gas = gas,
                    split = split,
                    onOtherTask = { chooser = true },
                )
            }
        }
    }
}

private fun stepsFor(kind: ClientKind, splitDone: Boolean): List<NoviceStep> = when (kind) {
    ClientKind.PICKER -> listOf(
        NoviceStep.PROFILE,
        NoviceStep.POOLS,
        NoviceStep.SCAN,
        NoviceStep.PORTS,
        NoviceStep.DPI,
        NoviceStep.SPLIT,
        NoviceStep.ADS,
        NoviceStep.CONNECT,
    )
    ClientKind.VPN -> buildList {
        add(NoviceStep.PROFILE)
        add(NoviceStep.AUTO_SERVER)
        if (!splitDone) add(NoviceStep.SPLIT)
        add(NoviceStep.DPI)
        add(NoviceStep.CONNECT)
    }
    ClientKind.WAP -> listOf(
        NoviceStep.WAP_APN,
        NoviceStep.PROFILE,
        NoviceStep.CONNECT,
    )
}

// ------------------------------------------------------------------ chrome

@Composable
private fun WizardHeader(
    client: ClientKind,
    step: Int,
    total: Int,
    onRestart: () -> Unit,
    onOtherTask: () -> Unit,
    onExpert: () -> Unit,
) {
    val density = LocalDensity.current
    val captionDensity = Density(density.density, density.fontScale.coerceAtMost(1.25f))
    val compact = isCompactUi()
    val restartButton: @Composable (Modifier) -> Unit = { mod ->
        if (step > 0) {
            TextButton(onClick = onRestart, modifier = mod.tvFocusRing(radius = 18.dp)) {
                Text("В начало", maxLines = 1)
            }
        }
    }
    val otherButton: @Composable (Modifier) -> Unit = { mod ->
        TextButton(onClick = onOtherTask, modifier = mod.tvFocusRing(radius = 18.dp)) {
            Text("Другая задача", maxLines = 1)
        }
    }
    val expertButton: @Composable () -> Unit = {
        TextButton(onClick = onExpert, modifier = Modifier.tvFocusRing(radius = 18.dp)) {
            Text("Опытный", maxLines = 1)
        }
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp, vertical = 6.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    text = client.label,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Text(
                    text = "Шаг ${step + 1} из $total",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (!compact) {
                restartButton(Modifier)
                otherButton(Modifier)
                expertButton()
            }
        }
        if (compact) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (step > 0) restartButton(Modifier.weight(1f))
                otherButton(Modifier.weight(1f))
                expertButton()
            }
        }
        Spacer(Modifier.height(4.dp))
        androidx.compose.runtime.CompositionLocalProvider(LocalDensity provides captionDensity) {
            LinearProgressIndicator(
                progress = { (step + 1).toFloat() / total.coerceAtLeast(1) },
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun ModeChooser(
    current: ClientKind,
    onPick: (ClientKind) -> Unit,
    onExpert: () -> Unit,
) {
    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Что вам нужно?") {
            PendingNote(
                "Прочитайте три варианта и выберите тот, который подходит вам. " +
                    "Если не уверены — начните с первого. Мастер всё сделает по шагам и объяснит каждое действие.",
            )
            Spacer(Modifier.height(8.dp))
            WizardModeCard(
                title = ClientKind.PICKER.label + " — подобрать рабочие адреса",
                lines = listOf(
                    "Когда нужно: сайты и приложения открываются медленно или не открываются, а своего сервера у вас нет.",
                    "Что делает: само ищет рабочие адреса Cloudflare и пускает через них интернет. Ничего настраивать вручную не надо.",
                    "Что подготовить: только ссылку на профиль Cloudflare. Её даёт тот, у кого вы берёте доступ.",
                ),
                selected = current == ClientKind.PICKER,
                onClick = { onPick(ClientKind.PICKER) },
            )
            WizardModeCard(
                title = ClientKind.VPN.label + " — свой VPN-сервер",
                lines = listOf(
                    "Когда нужно: у вас есть свой VPN-сервер или подписка на него, и вы хотите, чтобы весь интернет шёл через этот сервер.",
                    "Что делает: подключает телефон к вашему серверу. Работает через обычный Wi-Fi и обычный мобильный интернет.",
                    "Что подготовить: ссылку на сервер или ссылку на подписку. Обычно её присылает продавец доступа.",
                ),
                selected = current == ClientKind.VPN,
                onClick = { onPick(ClientKind.VPN) },
            )
            WizardModeCard(
                title = ClientKind.WAP.label + " — через точку доступа МТС",
                lines = listOf(
                    "Когда нужно: обычный мобильный интернет не пускает к вашему серверу. Обычно так бывает на SIM МТС, когда другие способы не работают.",
                    "Что делает: пускает интернет через специальную точку доступа wap оператора МТС, а потом через ваш сервер.",
                    "Что подготовить: SIM МТС, точку доступа wap (создаётся один раз в настройках телефона) и ссылку на сервер или подписку.",
                    "Важно: без точки доступа wap этот режим не заработает. Мастер покажет, где её создать.",
                ),
                selected = current == ClientKind.WAP,
                onClick = { onPick(ClientKind.WAP) },
            )
            Spacer(Modifier.height(4.dp))
            OutlinedButton(
                onClick = onExpert,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .tvFocusRing(radius = 22.dp),
            ) {
                Text("Опытный режим — все настройки", textAlign = TextAlign.Center)
            }
        }
    }
}

/** One mode choice with a plain explanation: when to use it, what it does, what to prepare. */
@Composable
private fun WizardModeCard(
    title: String,
    lines: List<String>,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val shape = RoundedCornerShape(20.dp)
    val modifier = Modifier
        .fillMaxWidth()
        .heightIn(min = 64.dp)
        .tvFocusRing(radius = 20.dp)
    val padding = PaddingValues(horizontal = 16.dp, vertical = 12.dp)
    val content: @Composable () -> Unit = {
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.Start) {
            Text(
                text = title + if (selected) " · выбрано" else "",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
                textAlign = TextAlign.Start,
            )
            Spacer(Modifier.height(6.dp))
            lines.forEachIndexed { index, line ->
                if (index > 0) Spacer(Modifier.height(4.dp))
                Text(
                    text = line,
                    style = MaterialTheme.typography.bodyMedium,
                    textAlign = TextAlign.Start,
                )
            }
        }
    }
    if (selected) {
        Button(onClick = onClick, shape = shape, contentPadding = padding, modifier = modifier) { content() }
    } else {
        OutlinedButton(onClick = onClick, shape = shape, contentPadding = padding, modifier = modifier) { content() }
    }
    Spacer(Modifier.height(8.dp))
}

@Composable
private fun WizardChoice(
    title: String,
    note: String,
    selected: Boolean,
    onClick: () -> Unit,
    enabled: Boolean = true,
) {
    val modifier = Modifier
        .fillMaxWidth()
        .heightIn(min = 56.dp)
        .tvFocusRing(radius = 20.dp)
    val content: @Composable () -> Unit = {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = title + if (selected) " · выбрано" else "",
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                textAlign = TextAlign.Center,
            )
            if (note.isNotEmpty()) {
                Text(
                    text = note,
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center,
                )
            }
        }
    }
    if (selected) {
        Button(onClick = onClick, enabled = enabled, modifier = modifier) { content() }
    } else {
        OutlinedButton(onClick = onClick, enabled = enabled, modifier = modifier) { content() }
    }
    Spacer(Modifier.height(6.dp))
}

@Composable
private fun WizardNext(
    text: String = "Далее",
    enabled: Boolean = true,
    onClick: () -> Unit,
) {
    Button(
        onClick = onClick,
        enabled = enabled,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .tvFocusRing(radius = 28.dp),
    ) {
        Text(text, textAlign = TextAlign.Center)
    }
}

// ------------------------------------------------------------------ steps

/** Picks the first servers for the two WAP profiles when nothing is chosen yet. */
private fun defaultWapPicks(routing: WapRouting, repository: ProfileRepository) {
    val servers = routing.servers(repository)
    if (servers.isEmpty()) return
    if (servers.none { it.id == routing.ruId }) routing.chooseRu(servers.first().id)
    if (servers.none { it.id == routing.abroadId }) {
        val abroad = servers.firstOrNull { it.id != routing.ruId } ?: servers.first()
        routing.chooseAbroad(abroad.id)
    }
}

@Composable
private fun ProfileStep(
    client: ClientKind,
    repository: ProfileRepository,
    runner: XrayRunner,
    pool: AddressPool,
    context: Context,
    onOtherTask: () -> Unit,
    onNext: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var addOpen by rememberSaveable { mutableStateOf(false) }
    var addScan by rememberSaveable { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf("") }
    var listOpen by rememberSaveable { mutableStateOf(false) }
    var pickGroup by rememberSaveable { mutableStateOf(ProfileRepository.ALL_GROUPS) }
    val wap = client == ClientKind.WAP
    val routing = remember { WapRouting(context) }
    val servers = if (wap) routing.servers(repository) else repository.profiles
    val profile = repository.selected
    val ru = if (wap) servers.firstOrNull { it.id == routing.ruId } ?: servers.firstOrNull() else null
    val abroad = if (wap) {
        servers.firstOrNull { it.id == routing.abroadId }
            ?: servers.firstOrNull { it.id != ru?.id }
            ?: ru
    } else {
        null
    }
    val canNext = if (wap) servers.isNotEmpty() else profile != null
    val groups = servers.map { it.group }.distinct()
    val shown = repository.sorted(
        if (pickGroup == ProfileRepository.ALL_GROUPS) servers
        else servers.filter { it.group == pickGroup },
    )

    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard(
            when (client) {
                ClientKind.PICKER -> "Профиль Cloudflare"
                ClientKind.VPN -> "Сервер"
                ClientKind.WAP -> "Серверы для WAP"
            },
        ) {
            PendingNote(
                when (client) {
                    ClientKind.PICKER ->
                        "Нужна ссылка на профиль или подписка. Ссылку можно вставить, открыть по QR или прислать с телефона."
                    ClientKind.VPN ->
                        "Нужна ссылка на сервер или подписка. Можно вставить текстом или отсканировать QR."
                    ClientKind.WAP ->
                        "Нужны два сервера цепочки: для сайтов РФ и для зарубежных. Если своих нет, " +
                            "мастер возьмёт серверы из режима Tunnel."
                },
            )
            Spacer(Modifier.height(8.dp))
            if (wap) {
                KeyValueRow(
                    "Профиль РФ",
                    ru?.let { "${it.name} · ${it.endpoint}" } ?: "не выбран",
                )
                KeyValueRow(
                    "Профиль зарубежья",
                    abroad?.let { "${it.name} · ${it.endpoint}" } ?: "не выбран",
                )
            } else {
                KeyValueRow("Выбран", profile?.let { "${it.name} · ${it.endpoint}" } ?: "не выбран")
            }
            Spacer(Modifier.height(8.dp))
            Button(
                onClick = { addScan = false; addOpen = true },
                enabled = !busy,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .tvFocusRing(radius = 22.dp),
            ) {
                Text(if (busy) "Добавляю…" else "Добавить ссылку или подписку", textAlign = TextAlign.Center)
            }
            Spacer(Modifier.height(6.dp))
            OutlinedButton(
                onClick = { addScan = true; addOpen = true },
                enabled = !busy,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .tvFocusRing(radius = 22.dp),
            ) {
                Text("Сканировать QR", textAlign = TextAlign.Center)
            }
            if (note.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                PendingNote(note)
            }
            if (GroupChecker.running) {
                Spacer(Modifier.height(10.dp))
                val total = GroupChecker.total.coerceAtLeast(1)
                LinearProgressIndicator(
                    progress = { GroupChecker.done.toFloat() / total },
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Проверено серверов: ${GroupChecker.done} из ${GroupChecker.total}",
                    style = MaterialTheme.typography.bodyLarge,
                )
                if (GroupChecker.progress.isNotEmpty()) PendingNote("Сейчас: ${GroupChecker.progress}")
            } else if (GroupChecker.results.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                PendingNote(
                    "Проверка: работают ${GroupChecker.results.count { it.ok }} " +
                        "из ${GroupChecker.results.size}.",
                )
            }
        }
        if (servers.isNotEmpty()) {
            SectionCard("Серверы") {
                AdaptiveHeaderRow(
                    start = { modifier ->
                        Column(modifier) {
                            Text(
                                text = "Добавлено серверов: ${servers.size}",
                                style = MaterialTheme.typography.bodyLarge,
                                fontWeight = FontWeight.SemiBold,
                            )
                            PendingNote("Список разбит по подпискам и скрыт, чтобы не листать его целиком.")
                        }
                    },
                    action = {
                        CardActionButton(
                            text = if (listOpen) "Скрыть" else "Показать",
                            onClick = { listOpen = !listOpen },
                        )
                    },
                )
                if (!listOpen) {
                    Spacer(Modifier.height(6.dp))
                    PendingNote("Нажмите «Показать», чтобы выбрать сервер.")
                } else {
                    Spacer(Modifier.height(8.dp))
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        FilterChip(
                            selected = pickGroup == ProfileRepository.ALL_GROUPS,
                            onClick = { pickGroup = ProfileRepository.ALL_GROUPS },
                            label = { Text("Все · ${servers.size}") },
                            modifier = Modifier.tvFocusRing(radius = 12.dp),
                        )
                        groups.forEach { key ->
                            val label = if (key.isEmpty()) "Ручные" else repository.subscriptionName(key)
                            val count = servers.count { it.group == key }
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
                    } else if (wap) {
                        shown.forEach { item ->
                            WapProfileRow(
                                profile = item,
                                isRu = ru?.id == item.id,
                                isAbroad = abroad?.id == item.id,
                                onRu = { routing.chooseRu(item.id) },
                                onAbroad = { routing.chooseAbroad(item.id) },
                            )
                            Spacer(Modifier.height(4.dp))
                        }
                    } else {
                        shown.forEach { item ->
                            WizardChoice(
                                title = item.name,
                                note = item.endpoint + checkSuffix(item),
                                selected = item.id == profile?.id,
                                onClick = { repository.selectFor(client, item.id) },
                            )
                        }
                    }
                }
            }
        }
        WizardNext(enabled = canNext, onClick = onNext)
    }

    if (addOpen) {
        AddSourceDialog(
            busy = busy,
            startScan = addScan,
            onDismiss = {
                if (!busy) {
                    addOpen = false
                    addScan = false
                }
            },
            onSubmit = { raw ->
                addOpen = false
                addScan = false
                scope.launch {
                    busy = true
                    note = try {
                        if (looksLikeSubscription(raw)) {
                            val url = raw.trim()
                            val batch = repository.fetchSubscription(url)
                            val added = repository.replaceAll(batch.profiles, group = url, kind = client)
                            repository.selectGroup(url)
                            if (wap) {
                                defaultWapPicks(routing, repository)
                            } else if (repository.selected == null) {
                                repository.profiles.firstOrNull { it.group == url }?.let {
                                    repository.selectFor(client, it.id)
                                }
                            }
                            val targets = repository.profilesOf(client).filter { it.group == url }
                            // Check the fresh servers right away, so a dead one shows at once.
                            if (targets.isNotEmpty()) GroupChecker.start(repository, runner, targets)
                            when {
                                batch.profiles.isEmpty() -> "Подписка не дала профилей"
                                else -> "Профилей в подписке: ${batch.profiles.size}" +
                                    (if (added > 0) ", новых $added" else "") +
                                    ". Идёт проверка работоспособности…"
                            }
                        } else {
                            val answer = addScanned(raw, repository, if (client == ClientKind.PICKER) pool else null)
                            if (wap) {
                                defaultWapPicks(routing, repository)
                            } else if (repository.selected == null) {
                                repository.profiles.lastOrNull()?.let { repository.selectFor(client, it.id) }
                            }
                            repository.profiles.lastOrNull()?.let { added ->
                                GroupChecker.start(repository, runner, listOf(added))
                            }
                            "$answer Идёт проверка работоспособности…"
                        }
                    } catch (error: Throwable) {
                        "Не удалось добавить: ${error.javaClass.simpleName} ${error.message.orEmpty()}"
                    }
                    busy = false
                }
            },
        )
    }
}

private fun checkSuffix(profile: Profile): String =
    if (profile.checkAt == 0L) "" else " · " + profileCheckLine(profile)

@Composable
private fun WapProfileRow(
    profile: Profile,
    isRu: Boolean,
    isAbroad: Boolean,
    onRu: () -> Unit,
    onAbroad: () -> Unit,
) {
    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Text(
            text = profile.name +
                when {
                    isRu && isAbroad -> " · РФ и зарубеж"
                    isRu -> " · РФ"
                    isAbroad -> " · зарубеж"
                    else -> ""
                },
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = if (isRu || isAbroad) FontWeight.SemiBold else FontWeight.Normal,
        )
        PendingNote(profile.endpoint + checkSuffix(profile))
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

@Composable
private fun PoolsStep(
    pool: AddressPool,
    onBack: () -> Unit,
    onNext: () -> Unit,
) {
    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Пулы адресов") {
            PendingNote(
                "Пул — это запас рабочих адресов. Сделайте отдельный пул для каждой сети: " +
                    "например, «Дом» для Wi-Fi и «Мобильный» для SIM. Так адреса для дома не " +
                    "перемешаются с адресами для улицы. Пулов может быть два и больше.",
            )
            Spacer(Modifier.height(8.dp))
            pool.pools.forEach { info ->
                WizardChoice(
                    title = info.name,
                    note = "рабочих адресов: ${pool.workingIn(info.id)}",
                    selected = info.id == pool.activePoolId,
                    onClick = { pool.selectPool(info.id) },
                )
            }
            OutlinedButton(
                onClick = { pool.addPool("Пул ${pool.pools.size + 1}") },
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .tvFocusRing(radius = 22.dp),
            ) {
                Text("+ Добавить ещё пул", textAlign = TextAlign.Center)
            }
            Spacer(Modifier.height(8.dp))
            PendingNote("Сейчас выбран пул «${pool.activeName}». Подбор пойдёт в него.")
        }
        WizardNext(onClick = onNext)
    }
}

@Composable
private fun ScanStep(
    repository: ProfileRepository,
    runner: XrayRunner,
    picker: Picker,
    pool: AddressPool,
    context: Context,
    onOtherPool: () -> Unit,
    onNext: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val profile = repository.selected
    var startedAt by remember { mutableLongStateOf(0L) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(1_000)
            now = System.currentTimeMillis()
        }
    }
    val running = picker.busy || StabilityChecker.running
    val stableCount = pool.entries.count { it.stable && !it.isCooling(now) }
    val stableSubnets = pool.entries.filter { it.stable && !it.isCooling(now) }.map { it.subnet }.distinct().size

    val scanDone = picker.tested.coerceAtMost(NOVICE_SCAN_WORK)
    val stabTotal = maxOf(StabilityChecker.targetTotal, NOVICE_STABLE_WORK)
    val stabDone = StabilityChecker.tested.coerceIn(0, stabTotal)
    val totalWork = NOVICE_SCAN_WORK + stabTotal
    val doneWork = (scanDone + stabDone).coerceAtMost(totalWork)
    val fraction = doneWork.toFloat() / totalWork.coerceAtLeast(1)
    val elapsed = if (startedAt > 0L) (now - startedAt).coerceAtLeast(0L) else 0L
    val etaMinutes = if (running && fraction > 0.02f) {
        (elapsed * (1f - fraction) / fraction / 60_000f).roundToInt().coerceAtLeast(1)
    } else {
        -1
    }

    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Подбор адресов · пул «${pool.activeName}»") {
            PendingNote(
                "Мастер проверит ${NOVICE_SUBNETS} подсетей по ${NOVICE_HOSTS} адресов. " +
                    "В зачёт идёт подсеть, где работает не меньше половины адресов. " +
                    "Потом проверит стабильность: по ${NOVICE_STABLE_PER_SUBNET} адресов на подсеть. " +
                    "Проверка стабильности обязательна — без неё подключение может рваться.",
            )
            Spacer(Modifier.height(8.dp))
            KeyValueRow("Профиль", profile?.name ?: "не выбран")
            if (startedAt > 0L || running) {
                Spacer(Modifier.height(10.dp))
                LinearProgressIndicator(
                    progress = { fraction },
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = when {
                        picker.busy -> "Ищу адреса…"
                        StabilityChecker.running -> "Проверяю стабильность…"
                        else -> "Готово"
                    },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Осталось шагов: ${totalWork - doneWork}",
                    style = MaterialTheme.typography.bodyLarge,
                )
                Text(
                    text = if (running) {
                        if (etaMinutes >= 0) "Примерное время: ещё $etaMinutes мин" else "Примерное время: меньше минуты"
                    } else {
                        "Проверка закончена"
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(6.dp))
                PendingNote(
                    if (picker.busy) {
                        "Подобрано рабочих адресов: ${picker.results.count { it.e2eOk }}"
                    } else {
                        "Стабильных адресов: $stableCount в $stableSubnets подсетях"
                    },
                )
            }
            if (!running && stableCount == 0 && pool.entries.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                PendingNote("Готовых адресов нет. Нажмите «Начать подбор» ещё раз.")
            }
            StabilityChecker.message.takeIf { it.isNotEmpty() && !running }?.let {
                Spacer(Modifier.height(6.dp))
                PendingNote(it)
            }
            Spacer(Modifier.height(10.dp))
            if (running) {
                OutlinedButton(
                    onClick = { picker.cancel() },
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 52.dp)
                        .tvFocusRing(radius = 22.dp),
                ) {
                    Text("Остановить", textAlign = TextAlign.Center)
                }
            } else {
                Button(
                    onClick = {
                        val chosen = repository.selected ?: return@Button
                        startedAt = System.currentTimeMillis()
                        now = startedAt
                        scope.launch {
                            stopTunnelAndWait(context, runner)
                            StabilityChecker.startLive(
                                pool,
                                runner,
                                chosen,
                                perSubnet = NOVICE_STABLE_PER_SUBNET,
                            ) { picker.busy }
                            picker.startScan(
                                repository.scanVariants(chosen),
                                1,
                                grid = GridScan(NOVICE_SUBNETS, NOVICE_HOSTS),
                            )
                        }
                    },
                    enabled = profile != null,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 56.dp)
                        .tvFocusRing(radius = 28.dp),
                ) {
                    Text(
                        text = if (startedAt == 0L && stableCount == 0) "Начать подбор" else "Подобрать заново",
                        textAlign = TextAlign.Center,
                    )
                }
                if (stableCount > 0) {
                    Spacer(Modifier.height(8.dp))
                    PendingNote("Пул «${pool.activeName}» готов: стабильных адресов $stableCount.")
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = onOtherPool,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 52.dp)
                            .tvFocusRing(radius = 22.dp),
                    ) {
                        Text("Настроить ещё один пул (Wi-Fi или SIM)", textAlign = TextAlign.Center)
                    }
                }
            }
        }
        WizardNext(
            text = "Далее",
            enabled = !running && stableCount > 0,
            onClick = onNext,
        )
    }
}

@Composable
private fun AutoServerStep(
    repository: ProfileRepository,
    runner: XrayRunner,
    client: ClientKind,
    context: Context,
    onBack: () -> Unit,
    onNext: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val profile = repository.selected
    val profiles = repository.sortedProfiles
    var autoStarted by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf("") }
    val running = GroupChecker.running
    LaunchedEffect(running) {
        if (!running && autoStarted) {
            autoStarted = false
            val best = GroupChecker.results.firstOrNull { it.ok }
            if (best != null) {
                repository.selectFor(client, best.profileId)
                if (com.dontpanicma.cfpicker.vpn.VpnState.running) {
                    ProfileSwitcher.choose(repository, runner, scope, best.profileId)
                }
                note = "Выбран самый быстрый сервер: ${best.name} · ${best.latencyMs} мс"
            } else {
                note = "Ни один сервер не ответил. Оставьте выбранный или проверьте ссылку."
            }
        }
    }
    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Автовыбор сервера") {
            PendingNote(
                "Мастер проверит каждый сервер настоящим запросом через ядро и выберет самый " +
                    "быстрый из тех, что ответили. VPN на время проверки выключится сам.",
            )
            Spacer(Modifier.height(8.dp))
            KeyValueRow("Выбран", profile?.name ?: "не выбран")
            if (running) {
                Spacer(Modifier.height(10.dp))
                val total = GroupChecker.total.coerceAtLeast(1)
                LinearProgressIndicator(
                    progress = { GroupChecker.done.toFloat() / total },
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Проверено серверов: ${GroupChecker.done} из ${GroupChecker.total}",
                    style = MaterialTheme.typography.bodyLarge,
                )
                if (GroupChecker.progress.isNotEmpty()) PendingNote("Сейчас: ${GroupChecker.progress}")
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { GroupChecker.cancel() },
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 52.dp)
                        .tvFocusRing(radius = 22.dp),
                ) {
                    Text("Остановить", textAlign = TextAlign.Center)
                }
            } else {
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = {
                        note = ""
                        autoStarted = true
                        scope.launch {
                            stopTunnelAndWait(context, runner)
                            GroupChecker.start(repository, runner, profiles)
                        }
                    },
                    enabled = profiles.isNotEmpty(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 56.dp)
                        .tvFocusRing(radius = 28.dp),
                ) {
                    Text("Подобрать сервер автоматически", textAlign = TextAlign.Center)
                }
            }
            if (note.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                PendingNote(note)
            }
            if (profiles.isEmpty()) {
                Spacer(Modifier.height(8.dp))
                PendingNote("Серверов нет. Вернитесь назад и добавьте ссылку или подписку.")
            }
        }
        WizardNext(enabled = !running, onClick = onNext)
    }
}

private data class DetectedApp(val pkg: String, val label: String)

private fun detectRuApps(context: Context): List<DetectedApp> {
    val manager = context.packageManager
    val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    @Suppress("DEPRECATION")
    val resolved = runCatching { manager.queryIntentActivities(intent, 0) }.getOrDefault(emptyList())
    return resolved.mapNotNull { info ->
        val pkg = info.activityInfo.packageName
        if (pkg == context.packageName) return@mapNotNull null
        val label = runCatching { info.loadLabel(manager).toString() }.getOrDefault(pkg)
        if (!RuApps.isRu(pkg, label)) return@mapNotNull null
        DetectedApp(pkg, label)
    }.distinctBy { it.pkg }.sortedBy { it.label.lowercase() }
}

@Composable
private fun SplitStep(
    client: ClientKind,
    context: Context,
    repository: ProfileRepository,
    runner: XrayRunner,
    split: SplitTunnel,
    ruDirect: RuDirect,
    store: ModeStore,
    onBack: () -> Unit,
    onNext: () -> Unit,
) {
    val ruApps = remember { detectRuApps(context) }
    val preview = ruApps.take(8).joinToString(", ") { it.label }
    val alreadyDone = client == ClientKind.VPN && store.tunnelSplitDone
    val allApps = remember { installedApps(context) }
    var appPicker by remember { mutableStateOf(false) }
    var splitDirty by remember { mutableStateOf(false) }
    val excludedNames = allApps.filter { it.pkg in split.packages }.map { it.label }

    fun applySplitRecommended() {
        split.chooseWith(SplitMode.EXCLUDE, ruApps.map { it.pkg })
        ruDirect.save(TunnelRoute.RU_DIRECT)
        LiveApply.rebuildTunnel(context)
        LiveApply.apply(context, repository, runner)
    }

    fun applyAllVpn() {
        split.choose(SplitMode.OFF)
        ruDirect.save(TunnelRoute.VPN)
        LiveApply.rebuildTunnel(context)
        LiveApply.apply(context, repository, runner)
    }

    fun applyRuDirectOnly() {
        split.choose(SplitMode.OFF)
        ruDirect.save(TunnelRoute.RU_DIRECT)
        LiveApply.rebuildTunnel(context)
        LiveApply.apply(context, repository, runner)
    }

    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Раздельное туннелирование") {
            PendingNote(
                "Часть трафика можно пускать напрямую, мимо VPN. Российские банки, маркетплейсы " +
                    "и госуслуги часто не работают через иностранный адрес, поэтому их лучше " +
                    "пускать мимо VPN. Мастер нашёл на телефоне российских приложений: ${ruApps.size}.",
            )
            if (preview.isNotEmpty()) {
                Spacer(Modifier.height(4.dp))
                PendingNote("Это: $preview" + if (ruApps.size > 8) " и ещё ${ruApps.size - 8}." else ".")
            }
            if (alreadyDone) {
                Spacer(Modifier.height(6.dp))
                PendingNote("Раздельный доступ уже был настроен раньше. Можно выбрать заново.")
            }
            Spacer(Modifier.height(8.dp))
            WizardChoice(
                title = "Российские приложения — мимо VPN",
                note = "рекомендуется: сайты РФ тоже напрямую, остальное через VPN",
                selected = split.mode == SplitMode.EXCLUDE && ruDirect.route == TunnelRoute.RU_DIRECT,
                onClick = { applySplitRecommended() },
            )
            WizardChoice(
                title = "Российские сайты напрямую",
                note = "приложения идут через VPN, сайты РФ — напрямую",
                selected = split.mode == SplitMode.OFF && ruDirect.route == TunnelRoute.RU_DIRECT,
                onClick = { applyRuDirectOnly() },
            )
            WizardChoice(
                title = "Всё через VPN",
                note = "весь трафик идёт через VPN",
                selected = split.mode == SplitMode.OFF && ruDirect.route == TunnelRoute.VPN,
                onClick = { applyAllVpn() },
            )
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = {
                    if (split.mode != SplitMode.EXCLUDE) split.choose(SplitMode.EXCLUDE)
                    appPicker = true
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .tvFocusRing(radius = 22.dp),
            ) {
                Text("Выбрать приложения, которые пойдут мимо VPN", textAlign = TextAlign.Center)
            }
            Spacer(Modifier.height(6.dp))
            PendingNote(
                if (split.mode == SplitMode.EXCLUDE && split.packages.isNotEmpty()) {
                    val names = if (excludedNames.isNotEmpty()) {
                        " · " + excludedNames.take(5).joinToString(", ") +
                            if (excludedNames.size > 5) " и ещё ${excludedNames.size - 5}" else ""
                    } else {
                        ""
                    }
                    "Мимо VPN сейчас: ${split.packages.size} прил.$names"
                } else {
                    "Сейчас мимо VPN ничего не идёт. Нажмите кнопку выше и отметьте нужные приложения."
                },
            )
            if (ruApps.isEmpty()) {
                PendingNote("Российских приложений не нашлось. Выберите приложения сами кнопкой выше.")
            }
        }
        WizardNext(
            enabled = split.mode != SplitMode.EXCLUDE || split.packages.isNotEmpty() || ruApps.isEmpty(),
            onClick = onNext,
        )
    }
    if (appPicker) {
        AppPickerDialog(
            apps = allApps,
            selected = split.packages,
            onToggle = { pkg ->
                split.toggle(pkg)
                splitDirty = true
            },
            onDismiss = {
                appPicker = false
                if (splitDirty) {
                    splitDirty = false
                    LiveApply.rebuildTunnel(context)
                }
            },
        )
    }
}

@Composable
private fun PortsStep(
    repository: ProfileRepository,
    runner: XrayRunner,
    pool: AddressPool,
    context: Context,
    onNext: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val profile = repository.selected
    val portProfile = profile?.takeIf { it.port in CF_HTTPS_PORTS }
    var autoStarted by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf("") }
    LaunchedEffect(PortTester.running, PortTester.results) {
        if (!PortTester.running && autoStarted) {
            autoStarted = false
            val owner = repository.selected ?: return@LaunchedEffect
            val results = PortTester.results
            val best = results.firstOrNull { it.best }
                ?: results.firstOrNull { it.good }
                ?: results.filter { it.ok > 0 }.maxByOrNull { it.speedKbps }
            if (best != null) {
                if (owner.port != best.port) {
                    repository.updatePort(owner.id, best.port)
                    pool.retargetPort(owner, owner.port, best.port)
                    LiveApply.apply(context, repository, runner)
                }
                note = "Выбран порт ${best.port} (${best.verdict})"
            } else if (PortTester.message.isNotEmpty()) {
                note = PortTester.message
            } else {
                note = "Ни один порт не ответил. Оставьте текущий порт."
            }
        }
    }
    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Порт Cloudflare") {
            PendingNote(
                "Порт — это «дверь» на краю Cloudflare. Мастер проверит все шесть портов " +
                    "и сам выберет самый стабильный и быстрый. Это занимает две-три минуты, " +
                    "VPN на время проверки выключится сам.",
            )
            Spacer(Modifier.height(8.dp))
            KeyValueRow("Профиль", profile?.name ?: "не выбран")
            KeyValueRow(
                "Сейчас",
                portProfile?.let { "порт ${it.port}" } ?: "порт не из списка Cloudflare",
            )
            if (profile != null && portProfile == null) {
                Spacer(Modifier.height(6.dp))
                PendingNote("У этого профиля порт не из списка Cloudflare. Проверка портов не нужна.")
            }
            if (PortTester.running) {
                Spacer(Modifier.height(10.dp))
                val total = PortTester.total.coerceAtLeast(1)
                LinearProgressIndicator(
                    progress = { PortTester.done.toFloat() / total },
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Проверено портов: ${PortTester.done} из ${PortTester.total}",
                    style = MaterialTheme.typography.bodyLarge,
                )
                if (PortTester.progress.isNotEmpty()) PendingNote("Сейчас: ${PortTester.progress}")
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { PortTester.cancel() },
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 52.dp)
                        .tvFocusRing(radius = 22.dp),
                ) {
                    Text("Остановить", textAlign = TextAlign.Center)
                }
            } else if (portProfile != null) {
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = {
                        note = ""
                        autoStarted = true
                        scope.launch {
                            stopTunnelAndWait(context, runner)
                            val edgeIp = pool.working().firstOrNull {
                                it.profileId == portProfile.id ||
                                    (it.port == portProfile.port && it.transport == portProfile.transport)
                            }?.ip.orEmpty()
                            PortTester.start(runner, portProfile, CF_HTTPS_PORTS, edgeIp)
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 56.dp)
                        .tvFocusRing(radius = 28.dp),
                ) {
                    Text(
                        text = if (PortTester.results.isEmpty()) "Проверить порты и выбрать лучший" else "Проверить заново",
                        textAlign = TextAlign.Center,
                    )
                }
            }
            if (!PortTester.running && note.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                PendingNote(note)
            }
            if (!PortTester.running && PortTester.message.isNotEmpty()) {
                Spacer(Modifier.height(6.dp))
                PendingNote(PortTester.message)
            }
            if (!PortTester.running && PortTester.results.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                PortTester.results.forEach { result ->
                    PortResultRow(
                        result = result,
                        selected = profile?.port == result.port,
                        onSelect = {
                            val owner = repository.selected ?: return@PortResultRow
                            repository.updatePort(owner.id, result.port)
                            pool.retargetPort(owner, owner.port, result.port)
                            LiveApply.apply(context, repository, runner)
                        },
                    )
                    Spacer(Modifier.height(6.dp))
                }
            }
        }
        WizardNext(enabled = portProfile == null || !PortTester.running, onClick = onNext)
    }
}

@Composable
private fun DpiStep(
    context: Context,
    repository: ProfileRepository,
    runner: XrayRunner,
    pool: AddressPool,
    antiDpi: AntiDpi,
    onBack: () -> Unit,
    onNext: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val alt11On = antiDpi.mode == AntiDpiMode.STRATEGY && antiDpi.strategy.id == "alt11"
    var autoStarted by remember { mutableStateOf(false) }
    var note by remember { mutableStateOf("") }
    LaunchedEffect(StrategyTester.running, StrategyTester.best) {
        if (!StrategyTester.running && autoStarted) {
            autoStarted = false
            val id = StrategyTester.best
            if (id != null) {
                if (id == "off") antiDpi.choose(AntiDpiMode.OFF) else antiDpi.chooseStrategy(id)
                LiveApply.apply(context, repository, runner)
                val label = if (id == "off") "без обхода"
                else AntiDpiStrategies.firstOrNull { it.id == id }?.name ?: id
                note = "Выбрано правило: $label"
            } else {
                note = StrategyTester.message.ifEmpty { "Ни одна стратегия не прошла тест." }
            }
        }
    }
    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Обход DPI") {
            PendingNote(
                "Некоторые провайдеры обрывают соединение, если видят имя сервера в начале " +
                    "рукопожатия. Обход DPI режет эти первые байты на части, и фильтр не понимает, " +
                    "куда идёт соединение. Мастер может сам проверить все правила и выбрать лучшее " +
                    "для этой сети. Обычно лучше всего помогает правило ALT11.",
            )
            Spacer(Modifier.height(8.dp))
            KeyValueRow(
                "Сейчас",
                if (antiDpi.mode == AntiDpiMode.OFF) "выключен" else antiDpi.summary,
            )
            Spacer(Modifier.height(8.dp))
            if (StrategyTester.running) {
                val total = StrategyTester.total.coerceAtLeast(1)
                LinearProgressIndicator(
                    progress = { StrategyTester.done.toFloat() / total },
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Проверено правил: ${StrategyTester.done} из ${StrategyTester.total}",
                    style = MaterialTheme.typography.bodyLarge,
                )
                if (StrategyTester.current.isNotEmpty()) PendingNote("Сейчас: ${StrategyTester.current}")
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { StrategyTester.cancel() },
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 52.dp)
                        .tvFocusRing(radius = 22.dp),
                ) {
                    Text("Остановить", textAlign = TextAlign.Center)
                }
            } else {
                Button(
                    onClick = {
                        val chosen = repository.selected ?: return@Button
                        note = ""
                        autoStarted = true
                        scope.launch {
                            stopTunnelAndWait(context, runner)
                            StrategyTester.start(context, chosen, runner)
                        }
                    },
                    enabled = repository.selected != null,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 56.dp)
                        .tvFocusRing(radius = 28.dp),
                ) {
                    Text("Подобрать обход DPI автоматически", textAlign = TextAlign.Center)
                }
                if (StrategyTester.message.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    PendingNote(StrategyTester.message)
                }
                if (note.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    PendingNote(note)
                }
            }
            Spacer(Modifier.height(8.dp))
            WizardChoice(
                title = "Включить ALT11",
                note = "рекомендуется",
                selected = alt11On,
                onClick = {
                    antiDpi.chooseStrategy("alt11")
                    LiveApply.apply(context, repository, runner)
                },
            )
            WizardChoice(
                title = "Оставить выключенным",
                note = "если VPN и так работает",
                selected = antiDpi.mode == AntiDpiMode.OFF,
                onClick = {
                    antiDpi.choose(AntiDpiMode.OFF)
                    LiveApply.apply(context, repository, runner)
                },
            )
            PendingNote(
                "Если после включения VPN перестанет подключаться — верните «выключено» или " +
                    "выберите другое правило в опытном режиме.",
            )
        }
        SectionCard("Порт и обход DPI вместе") {
            val profile = repository.selected
            val portProfile = profile?.takeIf { it.port in CF_HTTPS_PORTS }
            if (portProfile != null) {
                PairTestPanel(
                    context = context,
                    repository = repository,
                    pool = pool,
                    runner = runner,
                    antiDpi = antiDpi,
                    profile = profile,
                    autoApplyBest = true,
                )
            } else {
                PendingNote("У этого профиля порт не из списка Cloudflare. Общий тест недоступен.")
            }
        }
        WizardNext(
            enabled = !PairTester.running && !StrategyTester.running && !PortTester.running,
            onClick = onNext,
        )
    }
}

@Composable
private fun AdsStep(
    context: Context,
    repository: ProfileRepository,
    runner: XrayRunner,
    ads: Ads,
    onBack: () -> Unit,
    onNext: () -> Unit,
) {
    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Реклама") {
            PendingNote(
                "Блокировать баннеры, вставки и счётчики? Реклама режется внутри VPN, поэтому " +
                    "работает и в приложениях, и в браузере. Настройка применяется сразу.",
            )
            Spacer(Modifier.height(8.dp))
            WizardChoice(
                title = "Да, блокировать рекламу",
                note = "рекомендуется",
                selected = ads.enabled,
                onClick = {
                    ads.save(true)
                    LiveApply.apply(context, repository, runner)
                },
            )
            WizardChoice(
                title = "Нет, пропускать рекламу",
                note = "если какое-то приложение с блокировкой работает хуже",
                selected = !ads.enabled,
                onClick = {
                    ads.save(false)
                    LiveApply.apply(context, repository, runner)
                },
            )
        }
        WizardNext(onClick = onNext)
    }
}

@Composable
private fun WapApnStep(
    context: Context,
    onOtherTask: () -> Unit,
    onNext: () -> Unit,
) {
    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Точка доступа wap") {
            PendingNote(
                "Сначала включите мобильный интернет. Потом создайте точку доступа (APN) с такими " +
                    "данными — Android не даёт приложению сделать это самому. Если такая точка уже " +
                    "есть, просто выберите её.",
            )
            Spacer(Modifier.height(8.dp))
            KeyValueRow("Имя", "wap")
            KeyValueRow("APN", WapChain.APN)
            KeyValueRow("Прокси", WapChain.PROXY_HOST)
            KeyValueRow("Порт", WapChain.PROXY_PORT.toString())
            KeyValueRow("Логин", WapChain.PROXY_USER)
            KeyValueRow("Пароль", WapChain.PROXY_PASS)
            Spacer(Modifier.height(6.dp))
            PendingNote("Цепочка не работает на другой точке доступа.")
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = { openApnSettings(context) },
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 56.dp)
                    .tvFocusRing(radius = 28.dp),
            ) {
                Text("Открыть настройки APN", textAlign = TextAlign.Center)
            }
        }
        WizardNext(text = "Я включил точку wap — далее", onClick = onNext)
    }
}

@Composable
private fun ConnectStep(
    client: ClientKind,
    repository: ProfileRepository,
    runner: XrayRunner,
    picker: Picker,
    pool: AddressPool,
    gas: GasClient,
    split: SplitTunnel,
    onOtherTask: () -> Unit,
) {
    Column(Modifier.fillMaxSize()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 4.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = "Настройка закончена",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            PendingNote("Нажмите большую кнопку ниже, чтобы включить VPN. Настройки можно менять в опытном режиме.")
        }
        Box(
            Modifier
                .weight(1f)
                .fillMaxWidth(),
        ) {
            when (client) {
                ClientKind.PICKER -> UserContent(
                    0,
                    Modifier.fillMaxSize(),
                    repository,
                    runner,
                    picker,
                    pool,
                    gas,
                    split,
                )
                ClientKind.VPN -> VpnContent(
                    0,
                    Modifier.fillMaxSize(),
                    repository,
                    runner,
                    pool,
                    split,
                )
                ClientKind.WAP -> WapContent(
                    0,
                    Modifier.fillMaxSize(),
                    repository,
                    runner,
                )
            }
        }
    }
}
