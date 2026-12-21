package com.dontpanicma.wap

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.gestures.BringIntoViewSpec
import androidx.compose.foundation.gestures.LocalBringIntoViewSpec
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** True on a small screen or with a large system font (keypad build included). */
@Composable
fun isCompactUi(): Boolean {
    if (LocalF22Mode.current) return true
    val configuration = LocalConfiguration.current
    val fontScale = LocalDensity.current.fontScale
    return configuration.screenWidthDp < 340 ||
        configuration.screenHeightDp < 520 ||
        fontScale >= 1.3f
}

/** Maximum height of a scrollable list inside a dialog. */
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
        Column(modifier = modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(spacing)) {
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

/** Small outlined action button for rows inside cards. */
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
            .focusRing(radius = 14.dp),
    ) {
        Text(
            text = text,
            style = if (keypad) MaterialTheme.typography.bodyMedium else MaterialTheme.typography.labelMedium,
            textAlign = TextAlign.Center,
            maxLines = 2,
        )
    }
}

/** Text block with an action button: right on a phone, below on a small screen. */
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
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) { action() }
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

/** Scrollable content column with the same paddings as the main app. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun ScreenColumn(modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    val spec = if (LocalF22Mode.current) WapBringIntoViewSpec else LocalBringIntoViewSpec.current
    CompositionLocalProvider(LocalBringIntoViewSpec provides spec) {
        val compact = isCompactUi()
        val keypad = LocalF22Mode.current
        Column(
            modifier = modifier
                .focusProperties { canFocus = false }
                .verticalScroll(rememberScrollState())
                .padding(
                    start = if (keypad) 8.dp else if (compact) 10.dp else 16.dp,
                    end = if (keypad) 8.dp else if (compact) 10.dp else 16.dp,
                    top = if (compact) 8.dp else 12.dp,
                    bottom = if (compact) 20.dp else 28.dp,
                ),
            verticalArrangement = Arrangement.spacedBy(if (compact) 10.dp else 12.dp),
        ) {
            content()
        }
    }
}

@Composable
fun SectionCard(
    title: String,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    val keypad = LocalF22Mode.current
    val compact = isCompactUi()
    Card(
        modifier = modifier.fillMaxWidth(),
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

@Composable
fun WizardChoice(
    title: String,
    note: String,
    selected: Boolean,
    onClick: () -> Unit,
    enabled: Boolean = true,
) {
    val modifier = Modifier
        .fillMaxWidth()
        .heightIn(min = 56.dp)
        .focusRing(radius = 20.dp)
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
fun WizardNext(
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
            .focusRing(radius = 28.dp),
    ) {
        Text(text, textAlign = TextAlign.Center)
    }
}

private val WapBringIntoViewSpec = object : BringIntoViewSpec {
    override fun calculateScrollDistance(offset: Float, size: Float, containerSize: Float): Float {
        if (size > containerSize) return offset
        return offset + size / 2f - containerSize / 2f
    }
}
