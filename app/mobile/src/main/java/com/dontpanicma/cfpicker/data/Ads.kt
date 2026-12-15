package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * The ad block of the core, and the names it refuses.
 *
 * Every name here serves ads only, so a refusal cannot take away a page or a
 * function of an app: the ad slot stays empty and the rest works. Names that
 * apps need for themselves (gstatic, yastatic, unity3d, branch.io,
 * graph.facebook.com and the like) are kept out on purpose.
 */
class Ads(context: Context) {

    private val prefs = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)

    /** On by default: a banner or a counter is never what the user came for. */
    var enabled by mutableStateOf(prefs.getBoolean(KEY_ADS, true))
        private set

    fun save(on: Boolean) {
        enabled = on
        prefs.edit().putBoolean(KEY_ADS, on).apply()
    }

    companion object {
        private const val NAME = "ads"
        private const val KEY_ADS = "block_ads"

        val DOMAINS = listOf(
            // Google: ads, the ad exchange and the counters
            "doubleclick.net", "googleadservices.com", "googlesyndication.com",
            "googletagservices.com", "2mdn.net", "adservice.google.com",
            "google-analytics.com", "admob.com", "app-measurement.com",
            // Yandex, VK and Mail.ru
            "an.yandex.ru", "yabs.yandex.ru", "adsdk.yandex.ru", "awaps.yandex.net",
            "adfox.ru", "adfox.yandex.ru", "mc.yandex.ru", "ads.yandex.com",
            "ad.mail.ru", "r.mail.ru", "mytarget.com", "target.my.com",
            "ads.yandex.net", "yandexadexchange.net", "digitaltarget.ru",
            "ads.vk.com", "ads.vk.ru", "vkads.com", "adtilt.com",
            "appmetrica.yandex.ru",
            // Russian exchanges and teaser networks
            "adriver.ru", "smi2.ru", "smi2.net", "counter.yadro.ru",
            "directadvert.ru", "luxup.ru", "buzzoola.com", "targetix.net",
            "hybrid.ai", "hybrid.ru", "kadam.net", "soloway.ru",
            "rtb.com.ru", "adx.com.ru", "adlook.com",
            // Ad networks inside apps
            "applovin.com", "applvn.com", "unityads.unity3d.com", "ironsrc.com",
            "chartboost.com", "vungle.com", "inmobi.com", "tapjoy.com",
            "mintegral.com", "pangleglobal.com", "pangle.io", "smaato.net",
            "moloco.com", "adcolony.com", "mopub.com", "startappservice.com",
            "start.io", "fyber.com", "supersonicads.com", "smartadserver.com",
            // Exchanges
            "adnxs.com", "rubiconproject.com", "pubmatic.com", "openx.net",
            "criteo.com", "criteo.net", "taboola.com", "outbrain.com",
            "amazon-adsystem.com", "ads-twitter.com", "ads.linkedin.com",
            "adform.net", "adsrvr.org", "bidswitch.net", "casalemedia.com",
            "33across.com", "magnite.com", "yieldmo.com", "triplelift.com",
            "sharethrough.com", "teads.tv", "spotxchange.com", "springserve.com",
            "sovrn.com", "lijit.com", "gumgum.com", "innovid.com", "zemanta.com",
            // Trackers, session recorders and view counters
            "scorecardresearch.com", "quantserve.com", "histats.com",
            "statcounter.com", "gemius.pl", "gemius.ru", "stat.radar.imgsmail.ru",
            "hotjar.com", "fullstory.com", "smartlook.com", "clarity.ms",
            "mouseflow.com", "luckyorange.com", "amplitude.com", "mixpanel.com",
            "segment.io", "segment.com", "heap.io", "kissmetrics.com",
            "connect.facebook.net", "analytics.twitter.com",
            // Install tracking and crash reports
            "appsflyer.com", "adjust.com", "kochava.com", "sentry.io",
            "bugsnag.com", "crashlytics.com",
        ).distinct()

        @Volatile
        private var shared: Ads? = null

        fun shared(context: Context): Ads =
            shared ?: Ads(context.applicationContext).also { shared = it }
    }
}
