package com.dontpanicma.cfpicker.ui.admin

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.dontpanicma.cfpicker.ui.PendingNote
import com.dontpanicma.cfpicker.ui.ScreenColumn
import com.dontpanicma.cfpicker.ui.SectionCard

enum class AdminTab(val label: String, val compactLabel: String, val icon: Int) {
    SERVERS("Серверы", "Серверы", com.dontpanicma.cfpicker.R.drawable.ic_pool),
    CLIENTS("Доступы", "Доступы", com.dontpanicma.cfpicker.R.drawable.ic_clients),
    PROVISION("Софт", "Софт", com.dontpanicma.cfpicker.R.drawable.ic_tune),
}

@Composable
fun AdminContent(tab: Int, modifier: Modifier) {
    ScreenColumn(modifier) {
        when (AdminTab.entries[tab]) {
            AdminTab.SERVERS -> ServersScreen()
            AdminTab.CLIENTS -> ClientsScreen()
            AdminTab.PROVISION -> ProvisionScreen()
        }
    }
}

@Composable
private fun ServersScreen() {
    SectionCard("VPS") {
        Text("Серверов нет", style = MaterialTheme.typography.bodyLarge)
        Spacer(Modifier.height(4.dp))
        PendingNote(
            "Добавление по SSH: ключ или пароль, проверка host key, затем чтение состояния " +
                "3x-ui и picker-а с сервера.",
        )
        Spacer(Modifier.height(12.dp))
        OutlinedButton(onClick = {}, enabled = false, modifier = Modifier.fillMaxWidth()) {
            Text("Добавить VPS")
        }
    }
    SectionCard("Роли") {
        PendingNote(
            "Один сервер можно пометить как основной, остальные — как резерв: " +
                "выдача подписок идёт с основного, при падении переключается на резерв.",
        )
    }
}

@Composable
private fun ClientsScreen() {
    SectionCard("Клиенты") {
        Text("Никого нет", style = MaterialTheme.typography.bodyLarge)
        Spacer(Modifier.height(4.dp))
        PendingNote(
            "Клиент создаётся на 3x-ui: имя, лимит устройств, срок. Здесь же — регистрация " +
                "устройства по одноразовому приглашению и персональная ссылка подписки.",
        )
        Spacer(Modifier.height(12.dp))
        OutlinedButton(onClick = {}, enabled = false, modifier = Modifier.fillMaxWidth()) {
            Text("Создать клиента")
        }
    }
    SectionCard("Подписки") {
        PendingNote(
            "Ссылка подписки отдаётся через релей (Google Apps Script): прямой домен " +
                "недоступен там, где сканирует клиент.",
        )
    }
}

@Composable
private fun ProvisionScreen() {
    SectionCard("Установка на сервер") {
        Text("Не установлено", fontWeight = FontWeight.Medium)
        Spacer(Modifier.height(8.dp))
        PendingNote("3x-ui — панель, inbound, клиенты и лимиты.")
        Spacer(Modifier.height(4.dp))
        PendingNote("Picker — приём результатов сканирования, список рабочих CF IP.")
        Spacer(Modifier.height(4.dp))
        PendingNote("Проверки после установки: версии, systemd, firewall, доступность панели.")
        Spacer(Modifier.height(12.dp))
        OutlinedButton(onClick = {}, enabled = false, modifier = Modifier.fillMaxWidth()) {
            Text("Развернуть")
        }
    }
    SectionCard("Безопасность") {
        PendingNote(
            "Все изменения на сервере — по SSH с подтверждением пользователя; " +
                "пароли и UUID не пишутся в логи приложения.",
        )
    }
}
