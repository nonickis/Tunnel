package com.dontpanicma.cfpicker.ui

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.unit.dp
import com.dontpanicma.cfpicker.ui.tv.tvFocusRing

/** True while the app shows the Qin F22 keypad interface. */
val LocalF22Mode = staticCompositionLocalOf { false }

/**
 * Text field for the keypad build: the field stays read-only while it only
 * has focus, so the keyboard does not cover the screen during navigation.
 * OK starts editing, Back or OK finishes it; arrows move between fields.
 */
@Composable
fun F22KeyTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    label: String? = null,
    placeholder: String? = null,
    singleLine: Boolean = false,
    minLines: Int = 1,
    supportingText: String? = null,
) {
    var editing by remember { mutableStateOf(false) }
    val keyboard = LocalSoftwareKeyboardController.current
    val focusManager = LocalFocusManager.current
    val focus = remember { FocusRequester() }

    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier
            .fillMaxWidth()
            .tvFocusRing(radius = 12.dp)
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
        singleLine = singleLine,
        minLines = minLines,
        maxLines = if (singleLine) 1 else 4,
        shape = MaterialTheme.shapes.small,
        label = label?.let { { Text(it) } },
        placeholder = placeholder?.let { { Text(it) } },
        supportingText = supportingText?.let { { Text(it) } },
    )
}
