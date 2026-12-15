package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * Russian sites and addresses go past the tunnel.
 *
 * The phone reaches them on its own link, so a Russian app sees an ordinary
 * mobile connection: the same address, the same route, the same latency. The
 * server also stays free of traffic that does not need it.
 *
 * The split runs on the core, not on the app: a Russian name or an address in
 * the Russian range takes the direct outbound, everything else takes the
 * server. The app itself sits outside its own tunnel, so a direct connection
 * really leaves on the real link.
 */
class RuDirect(context: Context) {

    private val prefs = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)

    /** On by default: the tunnel is for what the link cannot reach. */
    var enabled by mutableStateOf(prefs.getBoolean(KEY_ON, true))
        private set

    fun save(on: Boolean) {
        enabled = on
        prefs.edit().putBoolean(KEY_ON, on).apply()
    }

    companion object {
        private const val NAME = "ru_direct"
        private const val KEY_ON = "ru_direct"

        /**
         * Core matchers of the Russian services. The `regexp:` lines cover every
         * .ru, .su and .рф site, so a site that moved to another range is still
         * recognised by its name; the country rule covers the rest by address.
         */
        val DOMAINS = listOf(
            "regexp:^.+[.]ru$",
            "regexp:^.+[.]su$",
            "regexp:^.+[.]xn--p1ai$",
            "vk.com",
            "ok.ru",
            "userapi.com",
            "vk-cdn.me",
            "yandex.net",
            "yastatic.net",
            "mail.ru",
            "imgsmail.ru",
            "gosuslugi.ru",
            "sber.ru",
            "sberbank.ru",
            "tinkoff.ru",
            "t-bank.ru",
            "vtb.ru",
            "alfabank.ru",
            "gazprombank.ru",
            "mts.ru",
            "beeline.ru",
            "megafon.ru",
            "tele2.ru",
            "kinopoisk.ru",
            "dzen.ru",
            "rambler.ru",
            "lenta.ru",
            "ria.ru",
            "rbc.ru",
            "hh.ru",
            "2gis.ru",
            "rzd.ru",
            "apteka.ru",
            "samokat.ru",
            "dns-shop.ru",
            "citilink.ru",
            "mvideo.ru",
            "wildberries.ru",
            "ozon.ru",
            "avito.ru",
        )

        @Volatile
        private var shared: RuDirect? = null

        fun shared(context: Context): RuDirect =
            shared ?: RuDirect(context.applicationContext).also { shared = it }
    }
}
