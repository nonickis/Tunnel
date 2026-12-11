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

    fun choose(value: SplitMode) {
        mode = value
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

    fun summary(): String = when (mode) {
        SplitMode.OFF -> "весь трафик"
        SplitMode.EXCLUDE -> if (packages.isEmpty()) "кроме выбранных · список пуст" else "кроме ${packages.size} прил."
        SplitMode.ONLY -> if (packages.isEmpty()) "только выбранные · список пуст" else "только ${packages.size} прил."
    }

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
    }

    private companion object {
        const val KEY_MODE = "split_mode"
        const val KEY_PACKAGES = "split_packages"
    }
}
