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

    /**
     * Simple step-by-step wizard for a beginner. On by default; the owner can
     * leave it at any time and the choice is remembered.
     */
    var novice: Boolean
        get() = prefs.getBoolean(KEY_NOVICE, true)
        set(value) {
            prefs.edit().putBoolean(KEY_NOVICE, value).apply()
        }

    /** Last wizard step of a mode; -1 means the mode was not chosen yet. */
    fun wizardStep(kind: ClientKind): Int = prefs.getInt(KEY_WIZARD_STEP + kind.name, -1)

    fun setWizardStep(kind: ClientKind, step: Int) {
        prefs.edit().putInt(KEY_WIZARD_STEP + kind.name, step).apply()
    }

    /** Tunnel wizard asks about split tunneling once, only when it was never set up. */
    var tunnelSplitDone: Boolean
        get() = prefs.getBoolean(KEY_TUNNEL_SPLIT, false)
        set(value) {
            prefs.edit().putBoolean(KEY_TUNNEL_SPLIT, value).apply()
        }

    /** The DPI rule of the normal client is not tied to a pool. */
    val antiDpiKey: String get() = if (client == ClientKind.VPN) VPN_ANTIDPI_KEY else ""

    private companion object {
        const val KEY_MODE = "app_mode"
        const val KEY_CLIENT = "client_kind"
        const val VPN_ANTIDPI_KEY = "vpn"
        const val KEY_NOVICE = "novice_mode"
        const val KEY_WIZARD_STEP = "wizard_step_"
        const val KEY_TUNNEL_SPLIT = "tunnel_split_done"
    }
}
