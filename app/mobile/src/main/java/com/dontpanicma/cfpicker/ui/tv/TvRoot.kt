package com.dontpanicma.cfpicker.ui.tv

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.IndicationNodeFactory
import androidx.compose.foundation.LocalIndication
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.FocusInteraction
import androidx.compose.foundation.interaction.InteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalRippleConfiguration
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RippleConfiguration
import androidx.compose.material3.Text
import androidx.compose.material.ripple.RippleAlpha
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.ContentDrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.node.DelegatableNode
import androidx.compose.ui.node.DrawModifierNode
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.dontpanicma.cfpicker.tv.TvChannelPublisher
import com.dontpanicma.cfpicker.ui.LocalTvMode
import com.dontpanicma.cfpicker.ui.user.UserTab
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch

/**
 * Android TV frame for the client: a focusable side rail instead of the phone
 * bottom bar, larger text, a focus ring on every control, and no admin panel.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TvRoot(
    userTab: Int,
    onTabSelected: (Int) -> Unit,
    content: @Composable (Int) -> Unit,
    tabs: List<Pair<String, Int>> = UserTab.entries.map { it.label to it.icon },
    /** Name of the mode the switch goes to; null hides the switch. */
    nextMode: String? = null,
    onModeSwitch: (() -> Unit)? = null,
) {
    val context = LocalContext.current
    val selected = userTab.coerceIn(0, tabs.lastIndex)
    val firstFocus = remember { FocusRequester() }
    var railFocused by remember { mutableStateOf(false) }
    val density = LocalDensity.current
    // The rail grows with the system font so long tab names stay readable.
    val railWidth = (280f * density.fontScale.coerceIn(1f, 1.5f)).dp
    val ringColor = MaterialTheme.colorScheme.primary
    val ring = remember(ringColor) { TvFocusRing(ringColor, 3.dp, 18.dp) }

    // Back returns to the rail first, like other TV apps.
    BackHandler(enabled = !railFocused) {
        runCatching { firstFocus.requestFocus() }
    }

    CompositionLocalProvider(
        LocalTvMode provides true,
        LocalIndication provides ring,
        // Material3 1.4 has no focus ring of its own: a bright focus layer on
        // every button and chip adds to the outline drawn by tvFocusRing.
        LocalRippleConfiguration provides RippleConfiguration(
            color = Color.White,
            rippleAlpha = RippleAlpha(
                draggedAlpha = 0.16f,
                focusedAlpha = 0.35f,
                hoveredAlpha = 0.08f,
                pressedAlpha = 0.24f,
            ),
        ),
        LocalDensity provides Density(density.density, density.fontScale * 1.1f),
    ) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .background(MaterialTheme.colorScheme.background),
        ) {
            Column(
                modifier = Modifier
                    .width(railWidth)
                    .fillMaxHeight()
                    .onFocusChanged { railFocused = it.hasFocus }
                    .padding(horizontal = 20.dp, vertical = 24.dp),
            ) {
                Text("CF Picker", style = MaterialTheme.typography.headlineMedium)
                Text(
                    text = "Android TV · клиент",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(24.dp))
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    tabs.forEachIndexed { index, tab ->
                        TvRailItem(
                            label = tab.first,
                            icon = tab.second,
                            selected = selected == index,
                            onClick = { onTabSelected(index) },
                            modifier = if (selected == index) Modifier.focusRequester(firstFocus) else Modifier,
                        )
                    }
                }
                Spacer(Modifier.weight(1f))
                Text(
                    text = "OK — выбрать\n← → — разделы\nНазад — к меню",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (nextMode != null && onModeSwitch != null) {
                    FilledTonalButton(
                        onClick = onModeSwitch,
                        modifier = Modifier
                            .fillMaxWidth()
                            .tvFocusRing(),
                    ) {
                        Text("Режим: $nextMode")
                    }
                    Spacer(Modifier.height(12.dp))
                }
                FilledTonalButton(
                    onClick = { TvChannelPublisher.requestBrowsable(context) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .tvFocusRing(),
                ) {
                    Text("Добавить в лаунчер")
                }
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight(),
            ) {
                // A tab starts at its own top: the scroll position of the tab
                // left behind must not be carried over.
                key(selected) { content(selected) }
            }
        }
    }

    // Follow the selected tab, including a tab switch from a home-screen tile.
    LaunchedEffect(selected) {
        runCatching { firstFocus.requestFocus() }
    }
}

@Composable
private fun TvRailItem(
    label: String,
    icon: Int,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val shape = RoundedCornerShape(18.dp)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(shape)
            .background(
                if (selected) MaterialTheme.colorScheme.secondaryContainer else Color.Transparent,
            )
            .clickable(onClick = onClick)
            .padding(horizontal = 18.dp, vertical = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            painter = painterResource(icon),
            contentDescription = null,
            modifier = Modifier.size(26.dp),
            tint = if (selected) {
                MaterialTheme.colorScheme.onSecondaryContainer
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            },
        )
        Spacer(Modifier.width(14.dp))
        Text(
            text = label,
            style = MaterialTheme.typography.titleMedium,
            color = if (selected) {
                MaterialTheme.colorScheme.onSecondaryContainer
            } else {
                MaterialTheme.colorScheme.onSurface
            },
        )
    }
}

/**
 * Focus ring shown around clickable items that use the local indication
 * (rail items). Buttons and chips get their outline from tvFocusRing.
 */
private class TvFocusRing(
    private val color: Color,
    private val stroke: Dp,
    private val radius: Dp,
) : IndicationNodeFactory {

    override fun create(interactionSource: InteractionSource): DelegatableNode =
        TvFocusRingNode(interactionSource, color, stroke, radius)

    override fun equals(other: Any?): Boolean =
        other is TvFocusRing && other.color == color && other.stroke == stroke && other.radius == radius

    override fun hashCode(): Int = 31 * (31 * color.hashCode() + stroke.hashCode()) + radius.hashCode()
}

private class TvFocusRingNode(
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
