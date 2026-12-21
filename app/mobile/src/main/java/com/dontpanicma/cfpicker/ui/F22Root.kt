@file:OptIn(androidx.compose.foundation.ExperimentalFoundationApi::class)

package com.dontpanicma.cfpicker.ui

import android.view.KeyEvent as AndroidKeyEvent
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.IndicationNodeFactory
import androidx.compose.foundation.LocalIndication
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.BringIntoViewSpec
import androidx.compose.foundation.gestures.LocalBringIntoViewSpec
import androidx.compose.foundation.interaction.FocusInteraction
import androidx.compose.foundation.interaction.InteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LocalMinimumInteractiveComponentSize
import androidx.compose.material3.LocalRippleConfiguration
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RippleConfiguration
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material.ripple.RippleAlpha
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.ContentDrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.node.DelegatableNode
import androidx.compose.ui.node.DrawModifierNode
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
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
import com.dontpanicma.cfpicker.data.XrayRunner
import com.dontpanicma.cfpicker.ui.tv.tvFocusRing
import com.dontpanicma.cfpicker.ui.user.NoviceWizard
import com.dontpanicma.cfpicker.ui.user.UserContent
import com.dontpanicma.cfpicker.ui.user.UserTab
import com.dontpanicma.cfpicker.ui.user.VpnContent
import com.dontpanicma.cfpicker.ui.user.VpnTab
import com.dontpanicma.cfpicker.ui.user.WapContent
import com.dontpanicma.cfpicker.ui.user.WapTab
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * The Qin F22 keypad shell: a menu of large rows and full-screen content
 * pages, navigated with the D-pad and the OK/Back keys. The existing screens
 * supply all the features; this frame only changes how they are reached.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun F22Root(startTab: Int = 0, startSeq: Long = 0) {
    val context = LocalContext.current
    val store = remember { ModeStore(context) }
    val repository = remember { ProfileRepository.shared(context) }
    val runner = remember { XrayRunner.shared(context) }
    val pool = remember { AddressPool.shared(context) }
    val gas = remember { GasClient(context) }
    val split = remember { SplitTunnel(context) }
    val picker = remember { Picker.shared(context) }
    val scope = rememberCoroutineScope()
    var client by rememberSaveable { mutableStateOf(store.client) }
    var userTab by rememberSaveable { mutableIntStateOf(startTab) }
    var vpnTab by rememberSaveable { mutableIntStateOf(0) }
    LaunchedEffect(client) { repository.activeKind = client }
    LaunchedEffect(Unit) { store.mode = AppMode.USER }
    LaunchedEffect(startSeq) {
        if (startSeq > 0L) {
            store.mode = AppMode.USER
            userTab = startTab.coerceIn(0, UserTab.entries.lastIndex)
        }
    }

    val tabs: List<String> = when (client) {
        ClientKind.VPN -> VpnTab.entries.map { it.label }
        ClientKind.WAP -> WapTab.entries.map { it.label }
        ClientKind.PICKER -> UserTab.entries.map { it.label }
    }
    var page by rememberSaveable { mutableStateOf(F22Page.MENU) }
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var novice by rememberSaveable { mutableStateOf(store.novice) }

    fun switchMode() {
        val next = client.other
        client = next
        store.client = next
        repository.activeKind = next
        userTab = 0
        vpnTab = 0
        tab = 0
        repository.selectionFor(next)?.let { id ->
            ProfileSwitcher.choose(repository, runner, scope, id)
        }
    }

    val showMenu = page == F22Page.MENU
    val showWizard = page == F22Page.WIZARD
    val hint = if (showMenu) "↑↓ OK · * режим" else "↑↓ OK · Назад"
    val density = LocalDensity.current
    val fontScale = maxOf(density.fontScale, 1.1f)
    val menuFocus = remember { FocusRequester() }
    val focusManager = LocalFocusManager.current
    val items: List<F22MenuItem> = if (novice) {
        listOf(
            F22MenuItem("Мастер настройки: ${client.label}") { page = F22Page.WIZARD },
            F22MenuItem("Сменить задачу: ${client.label} → ${client.other.label}") { switchMode() },
            F22MenuItem("Опытный режим: все вкладки") {
                novice = false
                store.novice = false
            },
        )
    } else {
        tabs.mapIndexed { index, label ->
            F22MenuItem(label) {
                tab = index
                if (client == ClientKind.VPN) vpnTab = index else userTab = index
                page = F22Page.CONTENT
            }
        } + F22MenuItem("Режим: ${client.label} → ${client.other.label}") { switchMode() } +
            F22MenuItem("Мастер настройки (по шагам)") {
                novice = true
                store.novice = true
                page = F22Page.WIZARD
            }
    }
    val indicator = KeypadFocusRing(MaterialTheme.colorScheme.primary, 3.dp, 16.dp)

    // Back from a page returns to the menu; in the menu Android leaves the app.
    BackHandler(enabled = !showMenu) { page = F22Page.MENU }

    LaunchedEffect(page, client, novice) {
        delay(100)
        if (page == F22Page.MENU) {
            runCatching { menuFocus.requestFocus() }
        } else {
            // Put keyboard focus on the first control of the opened page.
            runCatching { focusManager.moveFocus(FocusDirection.Next) }
        }
    }

    CompositionLocalProvider(
        LocalTvMode provides true,
        LocalF22Mode provides true,
        // Every button, chip, checkbox and switch gets a big keypad-friendly target.
        LocalMinimumInteractiveComponentSize provides 52.dp,
        LocalIndication provides indicator,
        LocalRippleConfiguration provides RippleConfiguration(
            color = Color.White,
            rippleAlpha = RippleAlpha(
                draggedAlpha = 0.16f,
                focusedAlpha = 0.35f,
                hoveredAlpha = 0.08f,
                pressedAlpha = 0.24f,
            ),
        ),
        LocalDensity provides Density(density.density, fontScale),
        LocalBringIntoViewSpec provides F22BringIntoViewSpec,
    ) {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = MaterialTheme.colorScheme.background,
        ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
                .onPreviewKeyEvent { event ->
                    if (event.type != KeyEventType.KeyDown) return@onPreviewKeyEvent false
                    val code = event.nativeKeyEvent.keyCode
                    when {
                        // The Menu key (or a soft key mapped to it) opens the menu.
                        event.key == Key.Menu && !showMenu -> {
                            page = F22Page.MENU
                            true
                        }
                        showMenu && code == AndroidKeyEvent.KEYCODE_STAR -> {
                            switchMode()
                            true
                        }
                        showMenu && code in AndroidKeyEvent.KEYCODE_1..AndroidKeyEvent.KEYCODE_9 -> {
                            val index = code - AndroidKeyEvent.KEYCODE_1
                            items.getOrNull(index)?.onClick?.invoke()
                            index < items.size
                        }
                        else -> false
                    }
                },
        ) {
            // Slim title line: the physical Back key goes to the menu, not this text.
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = when {
                        showMenu -> "Tunnel F22"
                        showWizard -> "Мастер настройки"
                        else -> tabs.getOrElse(tab) { client.label }
                    },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = client.label,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
            ) {
                if (showMenu) {
                    F22Menu(items = items, firstFocus = menuFocus)
                } else if (showWizard) {
                    NoviceWizard(
                        modifier = Modifier.fillMaxSize(),
                        onExitExpert = {
                            novice = false
                            store.novice = false
                            page = F22Page.CONTENT
                        },
                    )
                } else {
                    key(client, tab) {
                        val modifier = Modifier.fillMaxSize()
                        when (client) {
                            ClientKind.VPN -> VpnContent(tab, modifier, repository, runner, pool, split)
                            ClientKind.WAP -> WapContent(tab, modifier, repository, runner)
                            ClientKind.PICKER -> UserContent(
                                tab, modifier, repository, runner, picker, pool, gas, split,
                            )
                        }
                    }
                }
            }
            Text(
                text = hint,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surfaceContainer)
                    .padding(horizontal = 8.dp, vertical = 4.dp),
            )
        }
        }
    }
}

/** A row of the keypad menu; [firstFocus] is attached only to the first row. */
private data class F22MenuItem(
    val title: String,
    val onClick: () -> Unit,
)

private object F22Page {
    const val MENU = -1
    const val CONTENT = 0
    const val WIZARD = 1
}

@Composable
private fun F22Menu(items: List<F22MenuItem>, firstFocus: FocusRequester) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .focusProperties { canFocus = false }
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 10.dp, vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        items.forEachIndexed { index, item ->
            val shape = RoundedCornerShape(14.dp)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .then(if (index == 0) Modifier.focusRequester(firstFocus) else Modifier)
                    .clip(shape)
                    .background(MaterialTheme.colorScheme.surfaceContainerHigh)
                    .tvFocusRing(radius = 14.dp)
                    .clickable { item.onClick() }
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(24.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.primaryContainer),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = if (index == items.lastIndex) "*" else "${index + 1}",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                }
                Spacer(Modifier.width(10.dp))
                Text(
                    text = item.title,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

/** Center the focused control in the small window instead of stopping at its edge. */
private val F22BringIntoViewSpec = object : BringIntoViewSpec {
    override fun calculateScrollDistance(offset: Float, size: Float, containerSize: Float): Float {
        if (size > containerSize) return offset
        return offset + size / 2f - containerSize / 2f
    }
}

/** Focus outline for clickable rows that use the local indication. */
private class KeypadFocusRing(
    private val color: Color,
    private val stroke: Dp,
    private val radius: Dp,
) : IndicationNodeFactory {

    override fun create(interactionSource: InteractionSource): DelegatableNode =
        KeypadFocusRingNode(interactionSource, color, stroke, radius)

    override fun equals(other: Any?): Boolean =
        other is KeypadFocusRing && other.color == color && other.stroke == stroke && other.radius == radius

    override fun hashCode(): Int = 31 * (31 * color.hashCode() + stroke.hashCode()) + radius.hashCode()
}

private class KeypadFocusRingNode(
    private val interactionSource: InteractionSource,
    private val color: Color,
    private val stroke: Dp,
    private val radius: Dp,
) : Modifier.Node(), DrawModifierNode {

    private var focused by mutableStateOf(false)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    override fun onAttach() {
        scope.launch {
            interactionSource.interactions.collect { interaction ->
                when (interaction) {
                    is FocusInteraction.Focus -> focused = true
                    is FocusInteraction.Unfocus -> focused = false
                }
            }
        }
    }

    override fun onDetach() {
        scope.cancel()
    }

    override fun ContentDrawScope.draw() {
        drawContent()
        if (!focused) return
        val width = stroke.toPx()
        val inset = width / 2f
        drawRoundRect(
            color = color,
            topLeft = Offset(inset, inset),
            size = Size(size.width - width, size.height - width),
            cornerRadius = CornerRadius(radius.toPx()),
            style = Stroke(width = width),
        )
    }
}
