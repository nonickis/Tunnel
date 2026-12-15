package com.dontpanicma.cfpicker.data

import android.annotation.SuppressLint
import android.content.Context
import android.provider.Settings
import java.security.MessageDigest

/**
 * A stable ID for this device, for the services that ask for one.
 *
 * Some panels tie a subscription to a device: they refuse to hand out links
 * until the client names itself, and they count devices by that name. The value
 * is built from the Android ID of this install and the package name, hashed, so
 * it is stable across restarts and updates but is not a hardware serial.
 *
 * Nothing is sent unless the server asks: the app tries the plain request
 * first, and only repeats it with the ID when the first answer is a refusal
 * that mentions a device or a 4xx.
 */
object Hwid {

    private var cached = ""

    @SuppressLint("HardwareIds")
    fun value(context: Context): String {
        if (cached.isNotEmpty()) return cached
        val androidId = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        }.getOrNull().orEmpty()
        cached = sha256("cfpicker|$androidId|${context.packageName}").take(32)
        return cached
    }

    /** Replaces {hwid} and {device_id} in an URL, a path or a header value. */
    fun fill(text: String, id: String): String {
        if (text.isEmpty() || id.isEmpty()) return text
        return text.replace("{hwid}", id).replace("{device_id}", id)
    }

    /** A copy of the profile with the placeholders resolved; unchanged when it has none. */
    fun fill(profile: Profile, id: String): Profile {
        if (id.isEmpty()) return profile
        val path = fill(profile.path, id)
        val host = fill(profile.host, id)
        val service = fill(profile.serviceName, id)
        if (path == profile.path && host == profile.host && service == profile.serviceName) {
            return profile
        }
        return profile.copy(path = path, host = host, serviceName = service)
    }

    /** True when the profile wants a device ID in its own settings. */
    fun needed(profile: Profile): Boolean =
        profile.path.contains("{hwid}") || profile.path.contains("{device_id}") ||
            profile.host.contains("{hwid}") || profile.serviceName.contains("{hwid}")

    private fun sha256(text: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
}
