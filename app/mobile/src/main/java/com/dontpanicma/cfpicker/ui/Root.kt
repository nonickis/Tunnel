package com.dontpanicma.cfpicker.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.gestures.BringIntoViewSpec
import androidx.compose.foundation.gestures.LocalBringIntoViewSpec
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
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
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import com.dontpanicma.cfpicker.data.AddressPool
import com.dontpanicma.cfpicker.data.AppMode
import com.dontpanicma.cfpicker.data.ClientKind
import com.dontpanicma.cfpicker.data.GasClient
import com.dontpanicma.cfpicker.data.ModeStore
import com.dontpanicma.cfpicker.data.Picker
import com.dontpanicma.cfpicker.data.ProfileRepository
import com.dontpanicma.cfpicker.data.ProfileSwitcher
import com.dontpanicma.cfpicker.data.SplitTunnel
import com.dontpanicma.cfpicker.data.UpdateInfo
import com.dontpanicma.cfpicker.data.UpdateState
import com.dontpanicma.cfpicker.data.Updater
import com.dontpanicma.cfpicker.data.XrayRunner
import com.dontpanicma.cfpicker.ui.admin.AdminContent
import com.dontpanicma.cfpicker.ui.admin.AdminTab
import com.dontpanicma.cfpicker.ui.tv.TvRoot
import com.dontpanicma.cfpicker.ui.user.NoviceWizard
import com.dontpanicma.cfpicker.ui.user.UserContent
import com.dontpanicma.cfpicker.ui.user.UserTab
import com.dontpanicma.cfpicker.ui.user.VpnContent
import com.dontpanicma.cfpicker.ui.user.VpnTab
import com.dontpanicma.cfpicker.ui.user.WapContent
import com.dontpanicma.cfpicker.ui.tv.tvFocusRing
import com.dontpanicma.cfpicker.util.isTelevision
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Root(startTab: Int = 0, startSeq: Long = 0) {
    val context = LocalContext.current
    val store = remember { ModeStore(context) }
    val repository = remember { ProfileRepository.shared(context) }
    val runner = remember { XrayRunner.shared(context) }
    val pool = remember { AddressPool.shared(context) }
    val gas = remember { GasClient(context) }
    val split = remember { SplitTunnel(context) }
    val picker = remember { Picker.shared(context) }
    // The admin panel is out of the way for now: the client is all there is.
    var mode by rememberSaveable { mutableStateOf(AppMode.USER) }
    var client by rememberSaveable { mutableStateOf(store.client) }
    // Each mode has its own profile list, so the repository follows the switch.
    LaunchedEffect(client) { repository.activeKind = client }
    var userTab by rememberSaveable { mutableIntStateOf(startTab) }
    var vpnTab by rememberSaveable { mutableIntStateOf(0) }
    var adminTab by rememberSaveable { mutableIntStateOf(0) }
    val television = remember { context.isTelevision() }
    val scope = rememberCoroutineScope()
    var updateBanner by remember { mutableStateOf<UpdateInfo?>(null) }
    var updateHidden by remember { mutableStateOf(false) }
    var novice by rememberSaveable { mutableStateOf(store.novice) }
    // One silent check a day at start; a newer release shows a small banner.
    LaunchedEffect(Unit) {
        if (television) return@LaunchedEffect
        val now = System.currentTimeMillis()
        if (now - Updater.lastAutoCheckAt(context) < 24L * 60 * 60 * 1000) return@LaunchedEffect
        Updater.markAutoChecked(context)
        val answer = Updater.check(context)
        if (answer is UpdateState.Available) updateBanner = answer.info
    }

    // A TV tile pressed while the app is open asks for another tab live.
    LaunchedEffect(startSeq) {
        if (startSeq > 0L) {
            store.mode = AppMode.USER
            userTab = startTab.coerceIn(0, UserTab.entries.lastIndex)
        }
    }

    if (television) {
        // The TV build is a client only: no admin panel, no mode switch.
        LaunchedEffect(Unit) {
            store.mode = AppMode.USER
            // The TV has two modes: picker and tunnel. A wap mode left from a
            // phone build would leave the service and the screen disagreeing.
            if (store.client == ClientKind.WAP) {
                store.client = ClientKind.PICKER
                client = ClientKind.PICKER
                repository.activeKind = ClientKind.PICKER
            }
        }
        val tunnel = client == ClientKind.VPN
        TvRoot(
            userTab = if (tunnel) vpnTab else userTab,
            tabs = if (tunnel) {
                VpnTab.entries.map { it.label to it.icon }
            } else {
                UserTab.entries.map { it.label to it.icon }
            },
            onTabSelected = { index -> if (tunnel) vpnTab = index else userTab = index },
            nextMode = if (tunnel) ClientKind.PICKER.label else ClientKind.VPN.label,
            onModeSwitch = {
                val next = if (tunnel) ClientKind.PICKER else ClientKind.VPN
                client = next
                store.client = next
                repository.activeKind = next
                // The tunnel follows the mode, as on the phone.
                repository.selectionFor(next)?.let { id ->
                    ProfileSwitcher.choose(repository, runner, scope, id)
                }
            },
            content = { index ->
                if (tunnel) {
                    VpnContent(index, Modifier.fillMaxSize(), repository, runner, pool, split)
                } else {
                    UserContent(index, Modifier.fillMaxSize(), repository, runner, picker, pool, gas, split)
                }
            },
        )
        return
    }

    // The simple wizard takes the whole screen on the phone and on F22: one
    // step at a time, with a way back to the full interface at any moment.
    if (novice) {
        NoviceWizard(
            modifier = Modifier.fillMaxSize(),
            onExitExpert = {
                store.novice = false
                novice = false
            },
        )
        return
    }

    var modeDialog by remember { mutableStateOf(false) }
    fun chooseClient(next: ClientKind) {
        modeDialog = false
        if (next == client) return
        client = next
        store.client = next
        repository.activeKind = next
        userTab = 0
        vpnTab = 0
        // The tunnel follows the mode: it moves to the
        // last server chosen in that mode by itself.
        repository.selectionFor(next)?.let { id ->
            ProfileSwitcher.choose(repository, runner, scope, id)
        }
    }
    val onModeSwitch: (() -> Unit)? = if (mode == AppMode.USER) {
        { modeDialog = true }
    } else {
        null
    }
    val headerTitle = when {
        mode == AppMode.ADMIN -> "CF Picker · админ"
        client != ClientKind.PICKER -> client.label
        else -> ClientKind.PICKER.label
    }
    val headerSubtitle = when {
        mode == AppMode.ADMIN -> "Управление серверами"
        client != ClientKind.PICKER -> client.title
        else -> ClientKind.PICKER.title
    }
    val tabs: List<NavTab> = when {
        mode == AppMode.ADMIN -> AdminTab.entries.map { NavTab(it.label, it.compactLabel, it.icon) }
        client != ClientKind.PICKER -> VpnTab.entries.map { NavTab(it.label, it.compactLabel, it.icon) }
        else -> UserTab.entries.map { NavTab(it.label, it.compactLabel, it.icon) }
    }
    val selectedTab = when {
        mode == AppMode.ADMIN -> adminTab
        client != ClientKind.PICKER -> vpnTab
        else -> userTab
    }
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            AppHeader(
                title = headerTitle,
                subtitle = headerSubtitle,
                actionLabel = if (onModeSwitch != null) "Режим" else null,
                onAction = onModeSwitch,
            )
        },
        bottomBar = {
            AppBottomBar(
                items = tabs,
                selected = selectedTab,
                onSelect = { index ->
                    when {
                        mode == AppMode.ADMIN -> adminTab = index
                        client != ClientKind.PICKER -> vpnTab = index
                        else -> userTab = index
                    }
                },
            )
        },
    ) { padding ->
        val modifier = Modifier
            .padding(padding)
            .fillMaxWidth()
        Box(Modifier.fillMaxSize()) {
        AnimatedContent(
            // The tab is not part of the key: the connect card keeps its state
            // (a running search, a message) while the user changes tabs.
            targetState = mode to client,
            transitionSpec = {
                (fadeIn(tween(220)) + slideInVertically(tween(220)) { it / 28 })
                    .togetherWith(fadeOut(tween(120)) + slideOutVertically(tween(160)) { -it / 28 })
            },
            label = "tab",
        ) { (stateMode, stateClient) ->
            val index = selectedTab
            when {
                stateMode == AppMode.ADMIN -> AdminContent(index, modifier)
                stateClient == ClientKind.VPN -> VpnContent(index, modifier, repository, runner, pool, split)
                stateClient == ClientKind.WAP -> WapContent(index, modifier, repository, runner)
                else -> UserContent(index, modifier, repository, runner, picker, pool, gas, split)
            }
        }
        // Over the cards so the snow is seen, not hidden behind them.
        SeasonalBackdrop(Modifier.matchParentSize())
        val pendingUpdate = updateBanner.takeIf { !updateHidden }
        if (pendingUpdate != null) {
            UpdateBanner(
                info = pendingUpdate,
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                onLater = { updateHidden = true },
            )
        }
        }
    }
    if (modeDialog) {
        AlertDialog(
            onDismissRequest = { modeDialog = false },
            title = { Text("Режим работы") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    PendingNote(
                        "Выберите, что нужно сейчас. Режим переключается сразу, без промежуточных шагов.",
                    )
                    ClientKind.entries.forEach { kind ->
                        val active = kind == client
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .background(
                                    if (active) MaterialTheme.colorScheme.secondaryContainer
                                    else MaterialTheme.colorScheme.surfaceContainerHigh,
                                )
                                .clickable { chooseClient(kind) }
                                .padding(horizontal = 14.dp, vertical = 12.dp),
                        ) {
                            Text(
                                text = kind.label + if (active) " · выбран" else "",
                                style = MaterialTheme.typography.bodyLarge,
                                fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                            )
                            Text(
                                text = kind.title,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                            .clickable {
                                modeDialog = false
                                store.novice = true
                                novice = true
                            }
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                    ) {
                        Text(
                            text = "Пошаговый мастер",
                            style = MaterialTheme.typography.bodyLarge,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = "Для новичка: настройка по шагам до подключения",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { modeDialog = false }) { Text("Закрыть") }
            },
        )
    }
}

private data class NavTab(val label: String, val compactLabel: String, val icon: Int)

/** Small banner over the screen when a newer release is found at start. */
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
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.secondaryContainer,
        ),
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
                    onClick = {
                        note = Updater.openDownload(context, info).orEmpty()
                    },
                    modifier = item.tvFocusRing(radius = 18.dp),
                ) {
                    Text(
                        text = "Скачать",
                        textAlign = TextAlign.Center,
                    )
                }
                OutlinedButton(
                    onClick = onLater,
                    modifier = item.tvFocusRing(radius = 18.dp),
                ) {
                    Text("Позже", textAlign = TextAlign.Center)
                }
            }
        }
    }
}

/** Header that wraps its text instead of clipping it with a large font. */
@Composable
private fun AppHeader(
    title: String,
    subtitle: String,
    actionLabel: String?,
    onAction: (() -> Unit)?,
) {
    val compact = isCompactUi()
    val fontScale = LocalDensity.current.fontScale
    val stackedTitle = fontScale >= 1.6f
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.background)
            .statusBarsPadding(),
    ) {
        if (compact) {
            Column(Modifier.padding(horizontal = 12.dp, vertical = 4.dp)) {
                if (stackedTitle) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                    )
                    if (onAction != null && actionLabel != null) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End,
                        ) {
                            TextButton(onClick = onAction) { Text(actionLabel) }
                        }
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = title,
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f),
                        )
                        if (onAction != null && actionLabel != null) {
                            TextButton(onClick = onAction) { Text(actionLabel) }
                        }
                    }
                    if (fontScale < 1.3f) {
                        Text(
                            text = subtitle,
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 64.dp)
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (onAction != null && actionLabel != null) {
                    TextButton(onClick = onAction) { Text(actionLabel) }
                }
            }
        }
    }
}

/** Bottom tabs: look like Material 3 and keep labels readable on narrow screens. */
@Composable
private fun AppBottomBar(items: List<NavTab>, selected: Int, onSelect: (Int) -> Unit) {
    val compact = isCompactUi()
    // Tab captions stay readable at a large system font, but do not grow into
    // a wall of text that hides the screen: the content itself still scales.
    val density = LocalDensity.current
    val captionDensity = Density(density.density, density.fontScale.coerceAtMost(1.3f))
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surfaceContainer)
            .navigationBarsPadding(),
    ) {
        CompositionLocalProvider(LocalDensity provides captionDensity) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 4.dp, vertical = 4.dp),
            verticalAlignment = Alignment.Top,
        ) {
            items.forEachIndexed { index, item ->
                val active = index == selected
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(16.dp))
                        .clickable { onSelect(index) }
                        .padding(horizontal = if (compact) 0.dp else 2.dp, vertical = 6.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Box(
                        modifier = Modifier
                            .size(width = 52.dp, height = 30.dp)
                            .clip(CircleShape)
                            .background(
                                if (active) MaterialTheme.colorScheme.secondaryContainer
                                else Color.Transparent,
                            ),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            painter = painterResource(item.icon),
                            contentDescription = null,
                            tint = if (active) MaterialTheme.colorScheme.onSecondaryContainer
                            else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = if (compact) item.compactLabel else item.label,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (active) MaterialTheme.colorScheme.onSurface
                        else MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )
                }
            }
        }
        }
    }
}

/** A titled block used by every screen, with the Pixel card look. */
@Composable
fun SectionCard(
    title: String,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    val keypad = LocalF22Mode.current
    val compact = isCompactUi()
        Card(
        modifier = modifier
            .fillMaxWidth()
            .animateContentSize(),
        shape = if (keypad) RoundedCornerShape(14.dp) else MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(
            containerColor = if (keypad) MaterialTheme.colorScheme.surfaceContainerHigh
            else MaterialTheme.colorScheme.surfaceContainerLow,
        ),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp),
    ) {
        Column(Modifier.padding(if (keypad) 12.dp else if (compact) 14.dp else 20.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Spacer(Modifier.height(if (compact) 8.dp else 12.dp))
            content()
        }
    }
}

/** Honest marker for a scheduled step: nothing is faked as working. */
@Composable
fun PendingNote(text: String) {
    Text(
        text = text,
        style = if (LocalF22Mode.current) MaterialTheme.typography.bodyMedium
        else MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
fun KeyValueRow(key: String, value: String) {
    if (isCompactUi()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = if (LocalF22Mode.current) 6.dp else 4.dp),
        ) {
            Text(
                text = key,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.Medium,
            )
        }
        return
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = key,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
        Spacer(Modifier.width(12.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.weight(1.5f),
            textAlign = TextAlign.End,
        )
    }
}

/**
 * Scroll spec for the remote: the focused control is put in the middle of the
 * window, and scrolling stops at the content edges. The default minimal scroll
 * stops a control from below at the very top edge, so the rest of its card stays
 * off screen and the page cannot be moved further up.
 */
@OptIn(ExperimentalFoundationApi::class)
private val TvBringIntoViewSpec = object : BringIntoViewSpec {
    override fun calculateScrollDistance(offset: Float, size: Float, containerSize: Float): Float {
        // A control taller than the window keeps its top in view.
        if (size > containerSize) return offset
        return offset + size / 2f - containerSize / 2f
    }
}

@OptIn(ExperimentalComposeUiApi::class, ExperimentalFoundationApi::class)
@Composable
fun ScreenColumn(modifier: Modifier, content: @Composable () -> Unit) {
    val spec = if (LocalTvMode.current) TvBringIntoViewSpec else LocalBringIntoViewSpec.current
    CompositionLocalProvider(LocalBringIntoViewSpec provides spec) {
        val compact = isCompactUi()
        Column(
            modifier = modifier
                // On a TV remote the scroll container itself must not take focus:
                // otherwise the D-pad just scrolls and no control ever shows focus.
                .focusProperties { canFocus = false }
                .verticalScroll(rememberScrollState())
                .padding(
                    start = if (LocalF22Mode.current) 8.dp else if (compact) 10.dp else 16.dp,
                    end = if (LocalF22Mode.current) 8.dp else if (compact) 10.dp else 16.dp,
                    top = if (compact) 8.dp else 12.dp,
                    bottom = if (compact) 20.dp else 28.dp,
                ),
            verticalArrangement = Arrangement.spacedBy(if (compact) 10.dp else 12.dp),
        ) {
            content()
        }
    }
}

/** Small rounded icon badge used in the status cards. */
@Composable
fun IconBadge(
    painter: Painter,
    modifier: Modifier = Modifier,
    container: Color = MaterialTheme.colorScheme.primaryContainer,
    tint: Color = MaterialTheme.colorScheme.onPrimaryContainer,
) {
    Box(
        modifier = modifier
            .clip(CircleShape)
            .background(container),
        contentAlignment = Alignment.Center,
    ) {
        Icon(painter = painter, contentDescription = null, tint = tint)
    }
}
