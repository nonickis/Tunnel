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
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.gestures.BringIntoViewSpec
import androidx.compose.foundation.gestures.LocalBringIntoViewSpec
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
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
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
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
import com.dontpanicma.cfpicker.ui.admin.AdminContent
import com.dontpanicma.cfpicker.ui.admin.AdminTab
import com.dontpanicma.cfpicker.ui.tv.TvRoot
import com.dontpanicma.cfpicker.ui.user.UserContent
import com.dontpanicma.cfpicker.ui.user.UserTab
import com.dontpanicma.cfpicker.ui.user.VpnContent
import com.dontpanicma.cfpicker.ui.user.VpnTab
import com.dontpanicma.cfpicker.ui.user.WapContent
import com.dontpanicma.cfpicker.util.isTelevision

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

    // A TV tile pressed while the app is open asks for another tab live.
    LaunchedEffect(startSeq) {
        if (startSeq > 0L) {
            store.mode = AppMode.USER
            userTab = startTab.coerceIn(0, UserTab.entries.lastIndex)
        }
    }

    val screens: @Composable (Int, Modifier) -> Unit = { index, modifier ->
        when {
            mode == AppMode.ADMIN -> AdminContent(index, modifier)
            client == ClientKind.VPN -> VpnContent(index, modifier, repository, runner, pool, split)
            client == ClientKind.WAP -> WapContent(index, modifier, repository, runner)
            else -> UserContent(index, modifier, repository, runner, picker, pool, gas, split)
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

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                ),
                title = {
                    Column {
                        Text(
                            text = when {
                                mode == AppMode.ADMIN -> "CF Picker · админ"
                                client != ClientKind.PICKER -> client.label
                                else -> ClientKind.PICKER.label
                            },
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = when {
                                mode == AppMode.ADMIN -> "Управление серверами"
                                client != ClientKind.PICKER -> client.title
                                else -> ClientKind.PICKER.title
                            },
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    if (mode == AppMode.USER) {
                        TextButton(
                            onClick = {
                                val next = client.other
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
                            },
                        ) {
                            Text(client.other.label)
                        }
                    }
                },
            )
        },
        bottomBar = {
            val items: List<Pair<String, Int>> = when {
                mode == AppMode.ADMIN -> AdminTab.entries.map { it.label to it.icon }
                client != ClientKind.PICKER -> VpnTab.entries.map { it.label to it.icon }
                else -> UserTab.entries.map { it.label to it.icon }
            }
            val selected = when {
                mode == AppMode.ADMIN -> adminTab
                client != ClientKind.PICKER -> vpnTab
                else -> userTab
            }
            NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceContainer) {
                items.forEachIndexed { index, item ->
                    NavigationBarItem(
                        selected = selected == index,
                        onClick = {
                            when {
                                mode == AppMode.ADMIN -> adminTab = index
                                client != ClientKind.PICKER -> vpnTab = index
                                else -> userTab = index
                            }
                        },
                        icon = {
                            Icon(
                                painter = painterResource(item.second),
                                contentDescription = item.first,
                            )
                        },
                        label = { Text(item.first) },
                        colors = NavigationBarItemDefaults.colors(
                            indicatorColor = MaterialTheme.colorScheme.secondaryContainer,
                        ),
                    )
                }
            }
        },
    ) { padding ->
        val modifier = Modifier
            .padding(padding)
            .fillMaxWidth()
        val current = when {
            mode == AppMode.ADMIN -> adminTab
            client != ClientKind.PICKER -> vpnTab
            else -> userTab
        }
        AnimatedContent(
            targetState = Triple(mode, client, current),
            transitionSpec = {
                (fadeIn(tween(220)) + slideInVertically(tween(220)) { it / 28 })
                    .togetherWith(fadeOut(tween(120)) + slideOutVertically(tween(160)) { -it / 28 })
            },
            label = "tab",
        ) { (_, _, index) ->
            screens(index, modifier)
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
    Card(
        modifier = modifier
            .fillMaxWidth()
            .animateContentSize(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
        ),
        elevation = CardDefaults.cardElevation(defaultElevation = 0.dp),
    ) {
        Column(Modifier.padding(20.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.SemiBold,
            )
            Spacer(Modifier.height(12.dp))
            content()
        }
    }
}

/** Honest marker for a scheduled step: nothing is faked as working. */
@Composable
fun PendingNote(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
fun KeyValueRow(key: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = key,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            fontWeight = FontWeight.Medium,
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
        Column(
            modifier = modifier
                // On a TV remote the scroll container itself must not take focus:
                // otherwise the D-pad just scrolls and no control ever shows focus.
                .focusProperties { canFocus = false }
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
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
