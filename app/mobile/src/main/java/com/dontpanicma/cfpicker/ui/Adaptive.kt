package com.dontpanicma.cfpicker.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.dontpanicma.cfpicker.ui.tv.tvFocusRing

/** True on a physically small screen, where vertical room is scarce. */
@Composable
fun isCompactScreen(): Boolean {
    val configuration = LocalConfiguration.current
    return configuration.screenWidthDp < 340 || configuration.screenHeightDp < 520
}

/**
 * True on a small screen or with a large system font. Screens use it to stack
 * rows that would otherwise squeeze text into a narrow column.
 */
@Composable
fun isCompactUi(): Boolean {
    // The keypad build always uses one-column layout: every control is a full
    // width row that is easy to reach with the D-pad.
    if (LocalF22Mode.current) return true
    return isCompactScreen() || LocalDensity.current.fontScale >= 1.3f
}

/** Maximum height of a scrollable list inside a dialog: never taller than the screen. */
@Composable
fun dialogListMaxHeight(): Dp {
    val screenHeight = LocalConfiguration.current.screenHeightDp.toFloat()
    return (screenHeight * 0.42f).coerceIn(120f, 420f).dp
}

/**
 * A row of buttons that stays side by side on a normal phone and stacks into
 * full-width buttons on a small screen or with a large font.
 */
@Composable
fun ButtonGroup(
    modifier: Modifier = Modifier,
    spacing: Dp = 10.dp,
    compact: Boolean = isCompactUi(),
    content: @Composable (Modifier) -> Unit,
) {
    if (compact) {
        Column(
            modifier = modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(spacing),
        ) {
            content(Modifier.fillMaxWidth())
        }
    } else {
        Row(
            modifier = modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(spacing),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            content(Modifier.weight(1f))
        }
    }
}

/**
 * Small outlined action button for rows inside cards. Every button in a
 * [ButtonGroup] gets the same width and height, so rows line up.
 */
@Composable
fun CardActionButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    val keypad = LocalF22Mode.current
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(14.dp),
        contentPadding = PaddingValues(horizontal = 8.dp, vertical = if (keypad) 10.dp else 6.dp),
        modifier = modifier
            .heightIn(min = if (keypad) 52.dp else 42.dp)
            .tvFocusRing(radius = 14.dp),
    ) {
        Text(
            text = text,
            style = if (keypad) MaterialTheme.typography.bodyMedium else MaterialTheme.typography.labelMedium,
            textAlign = TextAlign.Center,
            maxLines = 2,
        )
    }
}

/**
 * A text block with an action button: the button sits on the right normally and
 * moves below the text when the screen is narrow or the font is large.
 */
@Composable
fun AdaptiveHeaderRow(
    modifier: Modifier = Modifier,
    compact: Boolean = isCompactUi(),
    spacing: Dp = 8.dp,
    start: @Composable (Modifier) -> Unit,
    action: @Composable () -> Unit,
) {
    if (compact) {
        Column(modifier = modifier.fillMaxWidth()) {
            start(Modifier.fillMaxWidth())
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
            ) {
                action()
            }
        }
    } else {
        Row(
            modifier = modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(spacing),
        ) {
            start(Modifier.weight(1f))
            action()
        }
    }
}
