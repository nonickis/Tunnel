package com.dontpanicma.cfpicker.ui.user

import android.content.Context
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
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
import com.dontpanicma.cfpicker.data.ClientKind
import com.dontpanicma.cfpicker.data.GasClient
import com.dontpanicma.cfpicker.data.GridScan
import com.dontpanicma.cfpicker.data.GroupChecker
import com.dontpanicma.cfpicker.data.LiveApply
import com.dontpanicma.cfpicker.data.ModeStore
import com.dontpanicma.cfpicker.data.Picker
import com.dontpanicma.cfpicker.data.ProfileRepository
import com.dontpanicma.cfpicker.data.ProfileSwitcher
import com.dontpanicma.cfpicker.data.RuApps
import com.dontpanicma.cfpicker.data.RuDirect
import com.dontpanicma.cfpicker.data.SplitMode
import com.dontpanicma.cfpicker.data.SplitTunnel
import com.dontpanicma.cfpicker.data.StabilityChecker
import com.dontpanicma.cfpicker.data.TunnelRoute
import com.dontpanicma.cfpicker.data.WapChain
import com.dontpanicma.cfpicker.data.AddressPool
import com.dontpanicma.cfpicker.data.XrayRunner
import com.dontpanicma.cfpicker.ui.KeyValueRow
import com.dontpanicma.cfpicker.ui.PendingNote
import com.dontpanicma.cfpicker.ui.ScreenColumn
import com.dontpanicma.cfpicker.ui.SectionCard
import com.dontpanicma.cfpicker.ui.isCompactUi
import com.dontpanicma.cfpicker.ui.tv.tvFocusRing
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

/** Steps of the simple wizard. Each mode uses only its own subset. */
private enum class NoviceStep {
    WAP_APN,
    PROFILE,
    POOLS,
    SCAN,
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

    Column(modifier.fillMaxSize()) {
        if (!chooser) {
            WizardHeader(
                client = client,
                step = step,
                total = steps.size,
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
                    pool = pool,
                    context = context,
                    onOtherTask = { chooser = true },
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
    onOtherTask: () -> Unit,
    onExpert: () -> Unit,
) {
    val density = LocalDensity.current
    val captionDensity = Density(density.density, density.fontScale.coerceAtMost(1.25f))
    val compact = isCompactUi()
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
                otherButton(Modifier)
                expertButton()
            }
        }
        if (compact) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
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
        SectionCard("Что нужно сделать?") {
            PendingNote("Выберите задачу. Мастер проведёт по шагам и в конце откроет экран подключения.")
            Spacer(Modifier.height(6.dp))
            WizardChoice(
                title = ClientKind.PICKER.label,
                note = "Подобрать адреса Cloudflare для обхода блокировок. Подходит для телефона и роутера.",
                selected = current == ClientKind.PICKER,
                onClick = { onPick(ClientKind.PICKER) },
            )
            WizardChoice(
                title = ClientKind.VPN.label,
                note = "Подключиться к своему серверу по ссылке или подписке.",
                selected = current == ClientKind.VPN,
                onClick = { onPick(ClientKind.VPN) },
            )
            WizardChoice(
                title = ClientKind.WAP.label,
                note = "Интернет через wap-точку доступа МТС и свой сервер.",
                selected = current == ClientKind.WAP,
                onClick = { onPick(ClientKind.WAP) },
            )
            Spacer(Modifier.height(6.dp))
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

@Composable
private fun ProfileStep(
    client: ClientKind,
    repository: ProfileRepository,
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
    val profile = repository.selected
    val profiles = repository.sortedProfiles
    val canNext = if (client == ClientKind.WAP) {
        repository.profiles.isNotEmpty() || repository.profilesOf(ClientKind.VPN).isNotEmpty()
    } else {
        profile != null
    }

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
                        "Добавьте серверы для цепочки. Если своих нет, мастер возьмёт серверы из режима Tunnel."
                },
            )
            Spacer(Modifier.height(8.dp))
            KeyValueRow("Выбран", profile?.name ?: "не выбран")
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
        }
        if (profiles.isNotEmpty()) {
            SectionCard("Уже добавлены") {
                profiles.forEach { item ->
                    WizardChoice(
                        title = item.name,
                        note = item.endpoint,
                        selected = item.id == profile?.id,
                        onClick = { repository.selectFor(client, item.id) },
                    )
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
                            val added = repository.replaceAll(batch.profiles, group = url)
                            repository.selectGroup(url)
                            if (repository.selected == null) {
                                repository.profiles.firstOrNull { it.group == url }?.let {
                                    repository.selectFor(client, it.id)
                                }
                            }
                            when {
                                batch.profiles.isEmpty() -> "Подписка не дала профилей"
                                added == 0 -> "Подписка прочитана, новых профилей нет"
                                else -> "Добавлено профилей: $added"
                            }
                        } else {
                            val answer = addScanned(raw, repository, if (client == ClientKind.PICKER) pool else null)
                            if (repository.selected == null) {
                                repository.profiles.lastOrNull()?.let { repository.selectFor(client, it.id) }
                            }
                            answer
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
            if (ruApps.isEmpty()) {
                PendingNote("Российских приложений не нашлось. Свой список можно выбрать в опытном режиме.")
            }
        }
        WizardNext(
            enabled = split.mode != SplitMode.EXCLUDE || split.packages.isNotEmpty() || ruApps.isEmpty(),
            onClick = onNext,
        )
    }
}

@Composable
private fun DpiStep(
    context: Context,
    repository: ProfileRepository,
    runner: XrayRunner,
    antiDpi: AntiDpi,
    onBack: () -> Unit,
    onNext: () -> Unit,
) {
    val alt11On = antiDpi.mode == AntiDpiMode.STRATEGY && antiDpi.strategy.id == "alt11"
    ScreenColumn(Modifier.fillMaxSize()) {
        SectionCard("Обход DPI") {
            PendingNote(
                "Некоторые провайдеры обрывают соединение, если видят имя сервера в начале " +
                    "рукопожатия. Обход DPI режет эти первые байты на части, и фильтр не понимает, " +
                    "куда идёт соединение. Обычно лучше всего помогает правило ALT11.",
            )
            Spacer(Modifier.height(8.dp))
            KeyValueRow(
                "Сейчас",
                if (antiDpi.mode == AntiDpiMode.OFF) "выключен" else antiDpi.summary,
            )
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
        WizardNext(onClick = onNext)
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
                onClick = {
                    val opened = runCatching {
                        context.startActivity(
                            Intent(Settings.ACTION_APN_SETTINGS)
                                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                        )
                    }.isSuccess
                    if (!opened) {
                        runCatching {
                            context.startActivity(
                                Intent(Settings.ACTION_WIRELESS_SETTINGS)
                                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                            )
                        }
                    }
                },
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
