package com.dontpanicma.cfpicker.data

import android.content.Context
import android.net.VpnService
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.json.JSONArray

/** How the tunnel treats the selected packages. */
enum class SplitMode(val label: String) {
    OFF("Всё"),
    EXCLUDE("Кроме выбранных"),
    ONLY("Только выбранные"),
}

/**
 * Per-app routing stored on the device.
 *
 * The service reads this when it builds the TUN, so a change takes effect on the
 * next connect. The app's own package is always kept out of the tunnel except in
 * "only selected" mode, where it is simply not in the allowed list.
 */
class SplitTunnel(context: Context) {

    private val store = SecureStore(context)

    var mode by mutableStateOf(loadMode())
        private set

    var packages by mutableStateOf(loadPackages())
        private set

    /** True when local networks stay outside the VPN. On by default. */
    var lanDirect by mutableStateOf(loadLanDirect())
        private set

    fun choose(value: SplitMode) {
        mode = value
        persist()
    }

    /** Sets the rule and adds packages to it in one write (the wizard suggestion). */
    fun chooseWith(value: SplitMode, extra: Collection<String>) {
        mode = value
        if (extra.isNotEmpty()) packages = packages + extra
        persist()
    }

    fun chooseLanDirect(value: Boolean) {
        lanDirect = value
        persist()
    }

    fun toggle(packageName: String) {
        packages = if (packageName in packages) packages - packageName else packages + packageName
        persist()
    }

    fun clear() {
        packages = emptySet()
        persist()
    }

    fun summary(): String = describe(mode, packages.size)

    /** Applies the rules to a fresh [VpnService.Builder]. */
    fun apply(builder: VpnService.Builder, selfPackage: String) {
        val selected = packages
        val active = when (mode) {
            SplitMode.ONLY -> if (selected.isEmpty()) SplitMode.EXCLUDE else SplitMode.ONLY
            else -> mode
        }

        if (active != SplitMode.ONLY) {
            runCatching { builder.addDisallowedApplication(selfPackage) }
        }

        selected.forEach { packageName ->
            if (packageName == selfPackage) return@forEach
            runCatching {
                if (active == SplitMode.ONLY) {
                    builder.addAllowedApplication(packageName)
                } else {
                    builder.addDisallowedApplication(packageName)
                }
            }
        }
    }

    private fun loadLanDirect(): Boolean = store.get(KEY_LAN_DIRECT) != "0"

    private fun loadMode(): SplitMode {
        val stored = store.get(KEY_MODE).orEmpty()
        return SplitMode.entries.firstOrNull { it.name == stored } ?: SplitMode.OFF
    }

    private fun loadPackages(): Set<String> = runCatching {
        val array = JSONArray(store.get(KEY_PACKAGES).orEmpty())
        val result = mutableSetOf<String>()
        for (index in 0 until array.length()) {
            array.optString(index).takeIf { it.isNotEmpty() }?.let(result::add)
        }
        result
    }.getOrDefault(emptySet())

    private fun persist() {
        store.put(KEY_MODE, mode.name)
        val array = JSONArray()
        packages.forEach { array.put(it) }
        store.put(KEY_PACKAGES, array.toString())
        store.put(KEY_LAN_DIRECT, if (lanDirect) "1" else "0")
    }

    internal companion object {
        const val KEY_MODE = "split_mode"
        const val KEY_PACKAGES = "split_packages"
        const val KEY_LAN_DIRECT = "split_lan_direct"

        fun describe(mode: SplitMode, count: Int): String = when (mode) {
            SplitMode.OFF -> "весь трафик"
            SplitMode.EXCLUDE -> if (count == 0) "кроме выбранных · список пуст" else "кроме $count прил."
            SplitMode.ONLY -> if (count == 0) "только выбранные · список пуст" else "только $count прил."
        }
    }
}
