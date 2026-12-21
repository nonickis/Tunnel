package com.dontpanicma.cfpicker.ui.tv

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Handler
import android.os.Looper
import android.os.Process
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.dontpanicma.cfpicker.MainActivity
import com.dontpanicma.cfpicker.data.AppBackup
import com.dontpanicma.cfpicker.data.TvPair
import com.dontpanicma.cfpicker.data.TvPairServer
import com.dontpanicma.cfpicker.ui.PendingNote
import com.dontpanicma.cfpicker.ui.QrCode
import com.dontpanicma.cfpicker.util.isTelevision
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

/**
 * TV-only button: the TV has no camera, so it shows a QR code and the phone
 * scans it and sends the settings over the local network.
 */
@Composable
fun TvImportButton(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val television = remember { context.isTelevision() }
    var open by remember { mutableStateOf(false) }
    if (!television) return
    OutlinedButton(
        onClick = { open = true },
        modifier = modifier.fillMaxWidth().tvFocusRing(radius = 18.dp),
    ) {
        Text("Импорт с телефона", textAlign = TextAlign.Center)
    }
    if (open) {
        TvImportDialog(onDismiss = { open = false })
    }
}

@Composable
private fun TvImportDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val main = remember { Handler(Looper.getMainLooper()) }
    var session by remember { mutableIntStateOf(0) }
    var qr by remember { mutableStateOf<String?>(null) }
    var expiresAt by remember { mutableLongStateOf(0L) }
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    var waitNote by remember { mutableStateOf("Готовлю код…") }
    var payload by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    // A plain holder: the server is not a Compose value and must survive recomposition.
    val holder = remember { arrayOfNulls<TvPairServer>(1) }

    DisposableEffect(Unit) {
        onDispose { holder[0]?.stop() }
    }

    LaunchedEffect(session) {
        holder[0]?.stop()
        holder[0] = null
        payload = null
        error = null
        busy = false
        qr = null
        expiresAt = 0L
        waitNote = "Готовлю код…"
        val server = TvPairServer(onReceived = { text -> main.post { payload = text } })
        if (!server.start()) {
            waitNote = "Не удалось открыть порт для приёма. Закройте экран и попробуйте снова."
            return@LaunchedEffect
        }
        holder[0] = server
        expiresAt = server.expiresAt
        val invite = server.inviteText()
        if (invite == null) {
            waitNote = "ТВ не в сети. Подключите ТВ к Wi-Fi и нажмите «Обновить код»."
        } else {
            qr = invite
            waitNote = "Ожидаю телефон…"
        }
    }

    // The code lives a few minutes: the screen re-reads the clock to show the rest.
    LaunchedEffect(Unit) {
        while (true) {
            delay(1000)
            now = System.currentTimeMillis()
        }
    }

    fun applyReceived(text: String) {
        if (busy) return
        busy = true
        error = null
        scope.launch {
            val failure = withContext(Dispatchers.IO) {
                runCatching { AppBackup.import(context, text) }.exceptionOrNull()
            }
            if (failure != null) {
                error = "Не удалось загрузить настройки: " +
                    failure.message.orEmpty().ifEmpty { failure.javaClass.simpleName }
                busy = false
                return@launch
            }
            // The app reopens with the new data and drops the old state from memory.
            scheduleRestart(context)
            delay(400)
            Process.killProcess(Process.myPid())
        }
    }

    val expired = expiresAt > 0 && now > expiresAt
    val received = payload
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("Импорт с телефона") },
        text = {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
            ) {
                if (received != null) {
                    Text(
                        text = "Телефон передал настройки (${sizeText(received.length)}). " +
                            "Профили, подписки, пулы и правила на ТВ будут заменены данными с телефона.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    error?.let {
                        Text(
                            text = it,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                    PendingNote(
                        "После загрузки приложение перезапустится. Если оно не откроется само, " +
                            "откройте Tunnel снова.",
                    )
                } else if (qr != null) {
                    QrCode(qr!!, size = 260)
                    if (expired) {
                        Text(
                            text = "Код устарел. Нажмите «Обновить код».",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.error,
                        )
                    } else {
                        val left = ((expiresAt - now) / 1000).coerceAtLeast(0)
                        PendingNote(
                            "Код действует ещё ${left / 60}:${String.format(Locale.US, "%02d", left % 60)}.",
                        )
                    }
                    PendingNote(
                        "На телефоне откройте Tunnel → «Сканировать QR» и наведите камеру на этот код. " +
                            "Затем подтвердите отправку. Телефон и ТВ должны быть в одной сети Wi-Fi.",
                    )
                } else {
                    PendingNote(waitNote)
                }
            }
        },
        confirmButton = {
            if (received != null) {
                Button(
                    onClick = { applyReceived(received) },
                    enabled = !busy,
                    modifier = Modifier.tvFocusRing(radius = 22.dp),
                ) {
                    Text(if (busy) "Загружаю…" else "Загрузить")
                }
            } else if (qr == null || expired) {
                OutlinedButton(
                    onClick = { session += 1 },
                    modifier = Modifier.tvFocusRing(radius = 22.dp),
                ) {
                    Text("Обновить код")
                }
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                enabled = !busy,
                modifier = Modifier.tvFocusRing(radius = 18.dp),
            ) {
                Text("Закрыть")
            }
        },
    )
}

private fun sizeText(chars: Int): String =
    if (chars < 1024) "$chars Б" else "${chars / 1024} КБ"

/** Asks the system to open the app again after this process is gone. */
private fun scheduleRestart(context: Context) {
    runCatching {
        val intent = Intent(context, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
        }
        val pending = PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        context.getSystemService(AlarmManager::class.java)
            ?.set(AlarmManager.RTC, System.currentTimeMillis() + 900, pending)
    }
}
