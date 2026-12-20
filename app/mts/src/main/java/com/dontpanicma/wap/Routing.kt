package com.dontpanicma.wap

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * The routing plan the core runs with: one default profile, the two servers
 * behind those profiles, and two name lists.
 *
 * The same shape is what the main app's Tunnel mode will need later, so the
 * screen only picks a server and edits text lists.
 */
data class Plan(
    val defaultTag: String,
    val ruServer: Server,
    val abroadServer: Server,
    val ruDomains: List<String>,
    val abroadDomains: List<String>,
    /** Ads and their counters are refused when this is on. */
    val blockAds: Boolean,
)

/**
 * Profile choice, the two chosen servers and the two name lists, stored on the
 * device.
 *
 * The service reads this when it starts the core, so a change applies on the
 * next connect. A list line is either a bare name (`example.com`, which also
 * covers its subdomains) or a core matcher the user typed in full
 * (`regexp:`, `full:`, `domain:`).
 */
class Routing(context: Context) {

    private val prefs = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)

    var ruServerId by mutableStateOf(prefs.getString(KEY_RU_SERVER, null))
        private set

    var abroadServerId by mutableStateOf(prefs.getString(KEY_ABROAD_SERVER, null))
        private set

    var ruText by mutableStateOf(prefs.getString(KEY_RU, null) ?: DEFAULT_RU)
        private set

    var abroadText by mutableStateOf(prefs.getString(KEY_ABROAD, null) ?: DEFAULT_ABROAD)
        private set

    /** On by default: a banner or a counter is never what the user came for. */
    var blockAds by mutableStateOf(prefs.getBoolean(KEY_ADS, true))
        private set

    /**
     * MAX sees the VPN flag of the system and blocks its keyboard. When this is
     * on, MAX is excluded from the TUN so the system shows it as a usual app;
     * its traffic then goes outside the chain.
     */
    var maxBypass by mutableStateOf(prefs.getBoolean(KEY_MAX_BYPASS, true))
        private set

    fun chooseRuServer(server: Server) {
        ruServerId = server.id
        prefs.edit().putString(KEY_RU_SERVER, server.id).apply()
    }

    fun chooseAbroadServer(server: Server) {
        abroadServerId = server.id
        prefs.edit().putString(KEY_ABROAD_SERVER, server.id).apply()
    }

    fun saveRu(text: String) {
        ruText = text
        prefs.edit().putString(KEY_RU, text).apply()
    }

    fun saveAbroad(text: String) {
        abroadText = text
        prefs.edit().putString(KEY_ABROAD, text).apply()
    }

    fun saveBlockAds(on: Boolean) {
        blockAds = on
        prefs.edit().putBoolean(KEY_ADS, on).apply()
    }

    fun saveMaxBypass(on: Boolean) {
        maxBypass = on
        prefs.edit().putBoolean(KEY_MAX_BYPASS, on).apply()
    }

    /**
     * The split is always automatic: a Russian name or address goes to the
     * Russian profile, everything else goes abroad. The stored choice of an
     * older build is ignored, so no profile switch is left to get wrong.
     *
     * Null while the server list is empty: the tunnel needs a server for each
     * profile, and the list holds only servers the user imported.
     */
    fun plan(servers: ServerStore): Plan? {
        val items = servers.items
        if (items.isEmpty()) return null
        // A chosen server that was removed falls back to the first one; the two
        // profiles take different servers when the list has more than one.
        val ru = items.firstOrNull { it.id == ruServerId } ?: items.first()
        val abroad = items.firstOrNull { it.id == abroadServerId }
            ?: items.firstOrNull { it.id != ru.id }
            ?: ru
        return Plan(
            defaultTag = Wap.TAG_ABROAD,
            ruServer = ru,
            abroadServer = abroad,
            ruDomains = matchers(ruText),
            abroadDomains = matchers(abroadText),
            blockAds = blockAds,
        )
    }

    /** One line for the status card. */
    fun summary(plan: Plan?): String = if (plan == null) {
        "серверы не добавлены"
    } else {
        "РФ — ${plan.ruServer.label}, остальное — ${plan.abroadServer.label}"
    }

    /**
     * Text lines to core matchers.
     *
     * A dot inside a pattern is written as `[.]`: the core's config parser
     * refuses a backslash inside a string, and `\.` there stops the core.
     */
    private fun matchers(text: String): List<String> = text.lineSequence()
        .map { it.trim() }
        .filter { it.isNotEmpty() && !it.startsWith("#") }
        .map { line ->
            when {
                line.startsWith("domain:") || line.startsWith("full:") || line.startsWith("regexp:") -> line
                else -> "domain:$line"
            }
        }
        .toList()

    private companion object {
        const val NAME = "wap_routing"
        const val KEY_RU_SERVER = "ru_server"
        const val KEY_ABROAD_SERVER = "abroad_server"
        const val KEY_RU = "ru_domains"
        const val KEY_ABROAD = "abroad_domains"
        const val KEY_ADS = "block_ads"
        const val KEY_MAX_BYPASS = "max_bypass"

        val DEFAULT_RU = """
            regexp:^.+[.]ru$
            regexp:^.+[.]su$
            regexp:^.+[.]xn--p1ai$
            mail.ru
            vk.com
            vk-cdn.me
            userapi.com
            yandex.net
            yastatic.net
            avito.ru
            ozon.ru
            wildberries.ru
        """.trimIndent()

        val DEFAULT_ABROAD = """
            google.com
            googleapis.com
            googleusercontent.com
            youtube.com
            youtu.be
            googlevideo.com
            gstatic.com
            ytimg.com
            ggpht.com
            telegram.org
            t.me
            instagram.com
            facebook.com
            fbcdn.net
            whatsapp.com
            whatsapp.net
            x.com
            discord.com
            openai.com
            chatgpt.com
            github.com
            netflix.com
            spotify.com
        """.trimIndent()
    }
}
