package com.dontpanicma.wap


import androidx.compose.foundation.IndicationNodeFactory
import androidx.compose.foundation.LocalIndication
import androidx.compose.foundation.interaction.FocusInteraction
import androidx.compose.foundation.interaction.InteractionSource
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.ripple.RippleAlpha
import androidx.compose.material3.LocalRippleConfiguration
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RippleConfiguration
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.focus.FocusEventModifierNode
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.FocusState
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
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
import androidx.compose.ui.node.ModifierNodeElement
import androidx.compose.ui.platform.InspectorInfo
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** True in the Qin F22 keypad build (-Pf22=true). */
val LocalF22Mode = staticCompositionLocalOf { false }

/**
 * Wraps the whole WAP Tunnel screen (and its dialogs) with the keypad
 * look: a brighter focus ring, larger text and the focus highlight layer.
 */
@Composable
fun F22WapTheme(content: @Composable () -> Unit) {
    val density = LocalDensity.current
    val ring = F22FocusRing(MaterialTheme.colorScheme.primary, 3.dp, 16.dp)
    CompositionLocalProvider(
        LocalF22Mode provides true,
        LocalIndication provides ring,
        LocalRippleConfiguration provides RippleConfiguration(
            color = Color.White,
            rippleAlpha = RippleAlpha(
                draggedAlpha = 0.16f,
                focusedAlpha = 0.35f,
                hoveredAlpha = 0.08f,
                pressedAlpha = 0.24f,
            ),
        ),
        LocalDensity provides Density(density.density, maxOf(density.fontScale, 1.1f)),
        content = content,
    )
}

/** Draws a focus outline around a button or row. */
@Composable
fun Modifier.focusRing(radius: Dp = 16.dp, width: Dp = 3.dp): Modifier =
    this then F22RingElement(radius, width, MaterialTheme.colorScheme.primary)

private data class F22RingElement(
    val radius: Dp,
    val width: Dp,
    val color: Color,
) : ModifierNodeElement<F22RingNode>() {

    override fun create(): F22RingNode = F22RingNode(radius, width, color)

    override fun update(node: F22RingNode) {
        node.radius = radius
        node.width = width
        node.color = color
    }

    override fun InspectorInfo.inspectableProperties() {
        name = "focusRing"
    }
}

private class F22RingNode(
    radius: Dp,
    width: Dp,
    color: Color,
) : Modifier.Node(), DrawModifierNode, FocusEventModifierNode {

    var radius by mutableStateOf(radius)
    var width by mutableStateOf(width)
    var color by mutableStateOf(color)
    private var focused by mutableStateOf(false)

    override fun onFocusEvent(focusState: FocusState) {
        focused = focusState.isFocused
    }

    override fun ContentDrawScope.draw() {
        drawContent()
        if (!focused) return
        val stroke = width.toPx()
        val half = stroke / 2f
        drawRoundRect(
            color = color,
            topLeft = Offset(-half, -half),
            size = Size(size.width + stroke, size.height + stroke),
            cornerRadius = CornerRadius(radius.toPx() + half),
            style = Stroke(width = stroke),
        )
    }
}

/** Focus outline for custom clickable rows that use the local indication. */
private class F22FocusRing(
    private val color: Color,
    private val stroke: Dp,
    private val radius: Dp,
) : IndicationNodeFactory {

    override fun create(interactionSource: InteractionSource): DelegatableNode =
        F22FocusRingNode(interactionSource, color, stroke, radius)

    override fun equals(other: Any?): Boolean =
        other is F22FocusRing && other.color == color && other.stroke == stroke && other.radius == radius

    override fun hashCode(): Int = 31 * (31 * color.hashCode() + stroke.hashCode()) + radius.hashCode()
}

private class F22FocusRingNode(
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

/**
 * Text field for the keypad build: arrows move between fields, OK starts
 * editing, Back stops editing. The on-screen keyboard stays hidden so the
 * hardware keypad can type into the field without covering the dialog.
 */
@Composable
fun KeyTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    label: @Composable () -> Unit,
    minLines: Int = 1,
) {
    if (!LocalF22Mode.current) {
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = modifier,
            label = label,
            minLines = minLines,
        )
        return
    }
    var editing by remember { mutableStateOf(false) }
    val keyboard = LocalSoftwareKeyboardController.current
    val focusManager = LocalFocusManager.current
    val focus = remember { FocusRequester() }

    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier
            .fillMaxWidth()
            .focusRing(radius = 12.dp)
            .focusRequester(focus)
            .onFocusChanged { state -> if (!state.isFocused) editing = false }
            .onPreviewKeyEvent { event ->
                if (event.type != KeyEventType.KeyDown) return@onPreviewKeyEvent false
                val key = event.key
                val vertical = key == Key.DirectionUp || key == Key.DirectionDown
                val confirm = key == Key.DirectionCenter || key == Key.Enter || key == Key.NumPadEnter
                when {
                    !editing && vertical -> {
                        focusManager.moveFocus(
                            if (key == Key.DirectionUp) FocusDirection.Up else FocusDirection.Down,
                        )
                        true
                    }
                    !editing && confirm -> {
                        editing = true
                        true
                    }
                    editing && (key == Key.Back || key == Key.Escape || key == Key.DirectionCenter) -> {
                        editing = false
                        keyboard?.hide()
                        true
                    }
                    else -> false
                }
            },
        readOnly = !editing,
        minLines = minLines,
        maxLines = 4,
        label = label,
    )
}
