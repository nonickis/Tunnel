package com.dontpanicma.cfpicker.data

import android.content.Context
import org.json.JSONObject

/**
 * The whole app state in one JSON text, for moving to another phone.
 *
 * Everything that matters already lives in two preferences files: the
 * keystore-backed vault (profiles, pools, DPI rules, split tunnel, schedule,
 * rotation) and the small plain file that remembers the last mode. Both are
 * copied key by key; vault values are decrypted on export and encrypted again
 * with the key of the new phone on import.
 *
 * The file contains server keys in plain text, so it is written only where the
 * owner chooses and the UI says so.
 */
object AppBackup {

    private const val FORMAT = "cfpicker-backup"
    private const val VERSION = 1

    fun export(context: Context): String {
        val json = JSONObject()
            .put("format", FORMAT)
            .put("version", VERSION)
            .put("createdAt", System.currentTimeMillis())

        val store = SecureStore(context)
        val vault = JSONObject()
        context.getSharedPreferences(VAULT, Context.MODE_PRIVATE).all.keys.forEach { key ->
            store.get(key)?.let { vault.put(key, it) }
        }
        json.put("vault", vault)

        val plain = JSONObject()
        context.getSharedPreferences(PLAIN, Context.MODE_PRIVATE).all.forEach { (key, value) ->
            if (value is String) plain.put(key, value)
        }
        json.put("prefs", plain)
        return json.toString(2)
    }

    /** Restores the file; returns how many stored values were written. */
    fun import(context: Context, text: String): Int {
        val json = JSONObject(text)
        require(json.optString("format") == FORMAT) { "это не файл настроек CF Picker" }

        val store = SecureStore(context)
        val vaultPrefs = context.getSharedPreferences(VAULT, Context.MODE_PRIVATE)
        vaultPrefs.edit().clear().commit()

        val vault = json.optJSONObject("vault") ?: JSONObject()
        var written = 0
        vault.keys().forEach { key ->
            val value = vault.optString(key)
            if (value.isNotEmpty()) {
                store.put(key, value)
                written++
            }
        }

        val plainPrefs = context.getSharedPreferences(PLAIN, Context.MODE_PRIVATE)
        val editor = plainPrefs.edit().clear()
        json.optJSONObject("prefs")?.let { plain ->
            plain.keys().forEach { key -> editor.putString(key, plain.optString(key)) }
        }
        editor.commit()
        return written
    }

    private const val VAULT = "cfpicker_vault"
    private const val PLAIN = "cfpicker"
}
