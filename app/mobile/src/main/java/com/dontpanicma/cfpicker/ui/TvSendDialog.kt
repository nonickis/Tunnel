package com.dontpanicma.cfpicker.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.dontpanicma.cfpicker.data.AppBackup
import com.dontpanicma.cfpicker.data.TvInvite
import com.dontpanicma.cfpicker.data.TvPair
import com.dontpanicma.cfpicker.data.TvPushResult
import com.dontpanicma.cfpicker.ui.tv.tvFocusRing
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Shown on the phone after it scanned the TV pairing code: sends this phone's
 * settings to the TV over the local network. The TV asks before applying them.
 */
@Composable
fun TvSendDialog(invite: TvInvite, onClose: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<TvPushResult?>(null) }

    AlertDialog(
        onDismissRequest = { if (!busy) onClose() },
        title = { Text("Отправить на ТВ") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState())) {
                Text(
                    text = "Телевизор ${invite.host}. Придут все профили, подписки, пулы и правила " +
                        "этого телефона. Настройки на ТВ будут заменены: ТВ спросит подтверждение.",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Spacer(Modifier.height(10.dp))
                PendingNote("Телефон и ТВ должны быть в одной сети Wi-Fi.")
                result?.let { answer ->
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = answer.message,
                        style = MaterialTheme.typography.bodyMedium,
                        color = if (answer.ok) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.error
                        },
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    if (busy) return@Button
                    busy = true
                    result = null
                    scope.launch {
                        val payload = withContext(Dispatchers.IO) {
                            runCatching { AppBackup.export(context) }.getOrNull()
                        }
                        val answer = if (payload == null) {
                            TvPushResult(false, "Не удалось собрать настройки телефона.")
                        } else {
                            withContext(Dispatchers.IO) {
                                TvPair.send(invite.host, invite.port, invite.code, payload)
                            }
                        }
                        result = answer
                        busy = false
                    }
                },
                enabled = !busy,
                modifier = Modifier.tvFocusRing(radius = 22.dp),
            ) {
                Text(
                    if (busy) "Отправляю…" else if (result?.ok == true) "Отправить ещё" else "Отправить",
                )
            }
        },
        dismissButton = {
            TextButton(
                onClick = onClose,
                enabled = !busy,
                modifier = Modifier.tvFocusRing(radius = 18.dp),
            ) {
                Text("Закрыть")
            }
        },
    )
}
