package com.dontpanicma.cfpicker.ui

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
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
import kotlinx.coroutines.delay

/** True while the app shows the Android TV frame. */
val LocalTvMode = staticCompositionLocalOf { false }

/**
 * Text field used by every screen. On TV it stays read-only while it only has
 * focus, so the system keyboard does not pop up over the screen; the keyboard
 * opens after OK and closes on Back.
 */
@Composable
fun AppTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    label: String? = null,
    placeholder: String? = null,
    singleLine: Boolean = false,
    minLines: Int = 1,
    supportingText: String? = null,
) {
    if (LocalF22Mode.current) {
        F22KeyTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = modifier,
            label = label,
            placeholder = placeholder,
            singleLine = singleLine,
            minLines = minLines,
            supportingText = supportingText,
        )
        return
    }
    if (!LocalTvMode.current) {
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = modifier,
            singleLine = singleLine,
            minLines = minLines,
            shape = MaterialTheme.shapes.small,
            label = label?.let { { Text(it) } },
            placeholder = placeholder?.let { { Text(it) } },
            supportingText = supportingText?.let { { Text(it) } },
        )
        return
    }

    var editing by remember { mutableStateOf(false) }
    val keyboard = LocalSoftwareKeyboardController.current
    val focusManager = LocalFocusManager.current
    val focus = remember { FocusRequester() }

    LaunchedEffect(editing) {
        if (editing) {
            delay(80)
            focus.requestFocus()
            keyboard?.show()
        } else {
            keyboard?.hide()
        }
    }

    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = modifier
            .fillMaxWidth()
            .tvFocusRing(radius = 12.dp)
            .focusRequester(focus)
            .onFocusChanged { state -> if (!state.isFocused) editing = false }
            .onPreviewKeyEvent { event ->
                val confirm = event.key == Key.DirectionCenter ||
                    event.key == Key.Enter ||
                    event.key == Key.NumPadEnter
                val vertical = event.key == Key.DirectionUp || event.key == Key.DirectionDown
                when {
                    // A read-only field still eats arrow keys for the text cursor,
                    // which traps the D-pad inside it. Move focus by hand.
                    !editing && vertical -> {
                        if (event.type == KeyEventType.KeyDown) {
                            focusManager.moveFocus(
                                if (event.key == Key.DirectionUp) FocusDirection.Up else FocusDirection.Down,
                            )
                        }
                        true
                    }

                    !editing && confirm -> {
                        if (event.type == KeyEventType.KeyDown) editing = true
                        true
                    }

                    editing && event.type == KeyEventType.KeyDown && event.key == Key.Back -> {
                        editing = false
                        true
                    }

                    else -> false
                }
            },
        readOnly = !editing,
        singleLine = singleLine,
        minLines = minLines,
        shape = MaterialTheme.shapes.small,
        label = label?.let { { Text(it) } },
        placeholder = placeholder?.let { { Text(it) } },
        supportingText = supportingText?.let { { Text(it) } },
    )
}
