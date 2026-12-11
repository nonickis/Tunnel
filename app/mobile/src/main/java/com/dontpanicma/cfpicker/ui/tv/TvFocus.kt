package com.dontpanicma.cfpicker.ui.tv

import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusEventModifierNode
import androidx.compose.ui.focus.FocusState
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.ContentDrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.node.DrawModifierNode
import androidx.compose.ui.node.ModifierNodeElement
import androidx.compose.ui.platform.InspectorInfo
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * TV focus ring. The ring is drawn just outside the component bounds, so the
 * component's own background and clip cannot hide it. Apply it to the modifier
 * of every focusable control.
 */
@Composable
fun Modifier.tvFocusRing(
    radius: Dp = 20.dp,
    width: Dp = 3.dp,
): Modifier = this then RingElement(
    radius = radius,
    width = width,
    color = MaterialTheme.colorScheme.primary,
)

private data class RingElement(
    val radius: Dp,
    val width: Dp,
    val color: Color,
) : ModifierNodeElement<RingNode>() {

    override fun create(): RingNode = RingNode(radius, width, color)

    override fun update(node: RingNode) {
        node.radius = radius
        node.width = width
        node.color = color
    }

    override fun InspectorInfo.inspectableProperties() {
        name = "tvFocusRing"
    }
}

private class RingNode(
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
