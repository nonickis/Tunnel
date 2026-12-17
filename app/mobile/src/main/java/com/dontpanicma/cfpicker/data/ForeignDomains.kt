package com.dontpanicma.cfpicker.data

/**
 * Foreign services that must always use the foreign route.
 *
 * Google runs edge servers inside Russia, and some of its names are under
 * .ru. A phone resolver then returns a Russian address, and the country rule
 * sends the request to the Russian profile: the service sees a Russian exit
 * address and refuses to work (Gemini says it is not available in the
 * country). Gemini also uses googleapis.com and googleusercontent.com, which
 * the "google.com" line of the foreign list did not cover.
 *
 * The same matchers feed the core routing rules, before the Russian lists and
 * before geoip:ru, and the DoH resolver servers of the wap configs.
 */
object ForeignDomains {

    /** Core matchers, same syntax as the core's name lists. */
    val matchers = listOf(
        // Every Google name: google.com, googleapis.com, googleusercontent.com,
        // googlevideo.com, gstatic.com, google.ru, deepmind.google and the rest.
        "keyword:google",
        // Google names that do not contain the word "google": the app would
        // otherwise take a Russian edge address from the operator resolver or
        // reach them over IPv6 past the chain.
        "domain:gstatic.com",
        "domain:goog",
        "domain:g.co",
        "domain:goo.gl",
        "domain:goo.gle",
        "domain:gmodules.com",
        "domain:recaptcha.net",
        "domain:youtube.com",
        "domain:youtu.be",
        "domain:yt.be",
        "domain:youtube-nocookie.com",
        "domain:ytimg.com",
        "domain:ggpht.com",
        "domain:gvt1.com",
        "domain:gvt2.com",
        "domain:gvt3.com",
        "domain:1e100.net",
        "domain:deepmind.com",
        "domain:firebase.com",
        "domain:firebaseio.com",
        // The other foreign services of the default foreign list.
        "domain:telegram.org",
        "domain:telegram.me",
        "domain:t.me",
        "domain:whatsapp.com",
        "domain:whatsapp.net",
        "domain:instagram.com",
        "domain:cdninstagram.com",
        "domain:facebook.com",
        "domain:fbcdn.net",
        "domain:x.com",
        "domain:twimg.com",
        "domain:discord.com",
        "domain:discordapp.com",
        "domain:discordapp.net",
        "domain:openai.com",
        "domain:chatgpt.com",
        "domain:oaistatic.com",
        "domain:oaiusercontent.com",
        "domain:github.com",
        "domain:githubusercontent.com",
        "domain:netflix.com",
        "domain:spotify.com",
    )
}
