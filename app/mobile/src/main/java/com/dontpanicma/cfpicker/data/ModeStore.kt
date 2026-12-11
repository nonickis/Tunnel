package com.dontpanicma.cfpicker.data

import android.content.Context

/** Two independent surfaces: the end user's VPN client and the owner's control panel. */
enum class AppMode(val label: String, val title: String) {
    USER("Клиент", "Подключение"),
    ADMIN("Админ", "Управление");

    val other: AppMode get() = if (this == USER) ADMIN else USER
}

/** Remembers the last used mode so the app opens where the owner left it. */
class ModeStore(context: Context) {
    private val prefs = context.getSharedPreferences("cfpicker", Context.MODE_PRIVATE)

    var mode: AppMode
        get() = if (prefs.getString(KEY_MODE, null) == AppMode.ADMIN.name) AppMode.ADMIN else AppMode.USER
        set(value) {
            prefs.edit().putString(KEY_MODE, value.name).apply()
        }

    private companion object {
        const val KEY_MODE = "app_mode"
    }
}
