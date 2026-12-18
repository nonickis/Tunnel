package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * Light seasonal decoration behind the screens (snow in winter, petals in
 * spring and so on). One switch for every mode; off means a plain background.
 */
class Decor private constructor(context: Context) {

    private val prefs = context.getSharedPreferences("cfpicker_ui", Context.MODE_PRIVATE)

    var enabled by mutableStateOf(prefs.getBoolean(KEY_ENABLED, true))
        private set

    fun save(value: Boolean) {
        enabled = value
        prefs.edit().putBoolean(KEY_ENABLED, value).apply()
    }

    companion object {
        private const val KEY_ENABLED = "season_decor"
        private var shared: Decor? = null

        fun shared(context: Context): Decor =
            shared ?: Decor(context.applicationContext).also { shared = it }
    }
}
