package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/** How the Tunnel routes traffic inside the VPN. */
enum class TunnelRoute(val label: String, val summary: String) {
    VPN("Всё через VPN", "весь трафик идёт через сервер"),
    RU_DIRECT("РФ напрямую", "российские сайты и адреса идут напрямую"),
    WHITELIST("Белый список", "напрямую только белые сервисы, остальное через VPN"),
}

/**
 * Routing of Russian and whitelisted traffic inside the Tunnel.
 *
 * The split runs on the core, not on the app. The app itself sits outside its
 * own tunnel, so a direct connection really leaves on the real link. Per-app
 * split ([SplitTunnel]) is applied earlier by Android: an app outside the VPN
 * never reaches the core, so these rules do not touch it.
 *
 * [TunnelRoute.RU_DIRECT] sends Russian sites and addresses direct, like
 * before. [TunnelRoute.WHITELIST] inverts the rule: only the explicit list of
 * services that work inside the operator's whitelist goes direct, while every
 * other address (including the rest of the Russian zone) uses the VPN.
 */
class RuDirect(context: Context) {

    private val prefs = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)

    /** On by default: the tunnel is for what the link cannot reach. */
    var route by mutableStateOf(loadRoute())
        private set

    fun save(value: TunnelRoute) {
        route = value
        prefs.edit()
            .putString(KEY_ROUTE, value.name)
            .putBoolean(KEY_ON, value != TunnelRoute.VPN)
            .apply()
    }

    private fun loadRoute(): TunnelRoute {
        val stored = prefs.getString(KEY_ROUTE, null).orEmpty()
        TunnelRoute.entries.firstOrNull { it.name == stored }?.let { return it }
        // Migration from the old on/off switch.
        return if (prefs.getBoolean(KEY_ON, true)) TunnelRoute.RU_DIRECT else TunnelRoute.VPN
    }

    companion object {
        private const val NAME = "ru_direct"
        private const val KEY_ON = "ru_direct"
        private const val KEY_ROUTE = "route"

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

        /**
         * Explicit list for [TunnelRoute.WHITELIST]. No broad `.ru` regexp and
         * no `geoip:ru`: a site outside this list must go through the tunnel,
         * or it will fail when the operator's whitelist does not cover it.
         */
        val WHITELIST_DOMAINS = listOf(
            // Yandex, VK, MAX and RuStore
            "yandex.ru",
            "ya.ru",
            "yandex.net",
            "yastatic.net",
            "yandex.com",
            "kinopoisk.ru",
            "dzen.ru",
            "vk.com",
            "vk.ru",
            "vk.me",
            "vkvideo.ru",
            "vkplay.ru",
            "vk-cdn.me",
            "userapi.com",
            "vk-portal.net",
            "ok.ru",
            "mail.ru",
            "imgsmail.ru",
            "my.mail.ru",
            "max.ru",
            "oneme.ru",
            "rustore.ru",
            // Government
            "gosuslugi.ru",
            "gov.ru",
            "nalog.ru",
            "nalog.gov.ru",
            "mos.ru",
            "kremlin.ru",
            "government.ru",
            "vybory.gov.ru",
            "digital.gov.ru",
            "mvd.ru",
            "xn--b1aew.xn--p1ai",
            // Banks and finance
            "cbr.ru",
            "moex.com",
            "nspk.ru",
            "mironline.ru",
            "finuslugi.ru",
            "sber.ru",
            "sberbank.ru",
            "sberbank.com",
            "sber2b.ru",
            "tinkoff.ru",
            "tbank.ru",
            "t-bank.ru",
            "vtb.ru",
            "alfabank.ru",
            "gazprombank.ru",
            "psbank.ru",
            "mkb.ru",
            "raiffeisen.ru",
            "sovcombank.ru",
            "mtsbank.ru",
            "otpbank.ru",
            "rshb.ru",
            "domclick.ru",
            // Operators and their services
            "mts.ru",
            "kion.ru",
            "mts-link.ru",
            "ticketland.ru",
            "beeline.ru",
            "megafon.ru",
            "tele2.ru",
            "t2.ru",
            "motiv.ru",
            "ertelecom.ru",
            "sbermobile.ru",
            "t-mobile.ru",
            // Shops, food and delivery
            "ozon.ru",
            "wildberries.ru",
            "wb.ru",
            "wbbasket.ru",
            "avito.ru",
            "megamarket.ru",
            "sbermarket.ru",
            "kuper.ru",
            "samokat.ru",
            "5ka.ru",
            "perekrestok.ru",
            "chizhik.club",
            "x5.ru",
            "x5group.ru",
            "magnit.ru",
            "dixy.ru",
            "av.ru",
            "krasyar.ru",
            "slata.ru",
            "vkusvill.ru",
            "auchan.ru",
            "metro-cc.ru",
            "spar.ru",
            "lenta.com",
            "okmarket.ru",
            "petrovich.ru",
            "dodo.ru",
            "dodopizza.ru",
            "vkusnoitochka.ru",
            "burgerking.ru",
            "detmir.ru",
            "edadeal.ru",
            "food.ru",
            "mvideo.ru",
            "dns-shop.ru",
            "citilink.ru",
            "apteka.ru",
            // Transport
            "rzd.ru",
            "tutu.ru",
            "aeroflot.ru",
            "pobeda.aero",
            "s7.ru",
            "s7airlines.net",
            "grand-express.ru",
            "dellin.ru",
            "delovielinii.ru",
            "cdek.ru",
            "topdelivery.ru",
            "dostavista.ru",
            "citydrive.ru",
            "delimobil.ru",
            "belkacar.ru",
            "taximaxim.ru",
            "urentbike.ru",
            "starline.ru",
            "pochta.ru",
            "russianpost.ru",
            "travelrussia.ru",
            // Media and news
            "rutube.ru",
            "okko.tv",
            "ivi.ru",
            "premier.one",
            "wink.ru",
            "more.tv",
            "1tv.ru",
            "ntv.ru",
            "tnt-online.ru",
            "ctc.ru",
            "matchtv.ru",
            "tvzvezda.ru",
            "vgtrk.ru",
            "smotrim.ru",
            "360tv.ru",
            "5-tv.ru",
            "ren.tv",
            "mir24.tv",
            "tv3.ru",
            "rt.ru",
            "rt.com",
            "ria.ru",
            "rbc.ru",
            "lenta.ru",
            "rambler.ru",
            "gazeta.ru",
            "kp.ru",
            "iz.ru",
            "tass.ru",
            "kommersant.ru",
            "rg.ru",
            "mk.ru",
            "vedomosti.ru",
            "aif.ru",
            "sport24.ru",
            "pnp.ru",
            // Maps, weather, jobs and other official services
            "2gis.ru",
            "hh.ru",
            "gismeteo.ru",
            "gismeteo.com",
            "roskachestvo.ru",
            "rosatom.ru",
            "rosseti.ru",
            "rostec.ru",
            "rosneft.ru",
            "dobro.ru",
            "dobro.rf",
            "znanierussia.ru",
            "rsv.ru",
            "tvoyhod.online",
            "ruwiki.ru",
            "lizaalert.org",
            "evotor.ru",
            "tensor.ru",
            "kontur.ru",
            "skbkontur.ru",
            "1c.ru",
            "trueconf.ru",
            "hrlink.ru",
            "rosagroleasing.ru",
        )

        @Volatile
        private var shared: RuDirect? = null

        fun shared(context: Context): RuDirect =
            shared ?: RuDirect(context.applicationContext).also { shared = it }
    }
}
