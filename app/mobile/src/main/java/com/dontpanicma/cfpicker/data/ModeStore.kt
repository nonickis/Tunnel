package com.dontpanicma.cfpicker.data

import android.content.Context

/**
 * Two different jobs in one app: the owner's Cloudflare picker and a normal
 * VPN client. They share the engine, the DPI bypass and the profile list, but
 * show different screens: the picker works with pools of edge addresses, the
 * normal client connects straight to the server of the profile.
 */
enum class ClientKind(val label: String, val title: String) {
    PICKER("CF Picker", "Подбор адресов Cloudflare"),
    VPN("Tunnel", "Туннель к своему серверу"),
    WAP("WAP", "Туннель через wap-прокси МТС");

    /** The next mode of the three; the header button walks through them. */
    val other: ClientKind get() = when (this) {
        PICKER -> VPN
        VPN -> WAP
        WAP -> PICKER
    }
}

/** Two independent surfaces: the end user's VPN client and the owner's control panel. */
enum class AppMode(val label: String, val title: String) {
    USER("Клиент", "Подключение"),
    ADMIN("Админ", "Управление");

    val other: AppMode get() = if (this == USER) ADMIN else USER
}

/** Remembers the last used mode and client so the app opens where the owner left it. */
class ModeStore(context: Context) {
    private val prefs = context.getSharedPreferences("cfpicker", Context.MODE_PRIVATE)

    var mode: AppMode
        get() = if (prefs.getString(KEY_MODE, null) == AppMode.ADMIN.name) AppMode.ADMIN else AppMode.USER
        set(value) {
            prefs.edit().putString(KEY_MODE, value.name).apply()
        }

    /** Picker by default: that is what the app was built for. */
    var client: ClientKind
        get() = runCatching { ClientKind.valueOf(prefs.getString(KEY_CLIENT, null) ?: "") }
            .getOrDefault(ClientKind.PICKER)
        set(value) {
            prefs.edit().putString(KEY_CLIENT, value.name).apply()
        }

    /** The DPI rule of the normal client is not tied to a pool. */
    val antiDpiKey: String get() = if (client == ClientKind.VPN) VPN_ANTIDPI_KEY else ""

    private companion object {
        const val KEY_MODE = "app_mode"
        const val KEY_CLIENT = "client_kind"
        const val VPN_ANTIDPI_KEY = "vpn"
    }
}
