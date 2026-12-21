package com.dontpanicma.cfpicker.data

/**
 * Finds Russian apps on the phone for the simple wizard.
 *
 * A Russian app usually goes direct around the tunnel: banks, marketplaces and
 * government services often refuse a foreign address. There is no flag on an
 * app that says "made in Russia", so this is a heuristic: known package names
 * of popular Russian services, plus a Cyrillic name. The list is only a
 * suggestion; the owner can change it in the advanced mode.
 */
object RuApps {

    private val PREFIXES = listOf(
        // VK, Yandex, Mail, MAX
        "com.vkontakte", "com.vk.", "ru.yandex", "com.yandex", "ru.mail", "com.mail",
        "ru.max", "com.max", "ru.ok", "com.odnoklassniki", "ru.kinopoisk", "ru.ivi",
        "ru.wink", "ru.more.tv",
        // Banks and finance
        "ru.sber", "com.sber", "ru.tinkoff", "com.idamob.tinkoff", "com.tinkoff",
        "ru.alfabank", "com.alfa", "ru.vtb", "com.vtb", "ru.gazprombank", "ru.psbank",
        "ru.raiffeisen", "ru.sovcombank", "ru.rshb", "ru.domclick", "ru.nspk", "ru.cbr",
        // Shops, food, delivery
        "ru.ozon", "ru.wildberries", "ru.avito", "ru.sbermarket", "ru.kuper", "ru.samokat",
        "ru.megamarket", "ru.lenta", "ru.mvideo", "ru.dns", "ru.citilink", "ru.pochta",
        "ru.youla", "ru.delivery", "ru.food", "ru.pik",
        // Operators
        "ru.mts", "com.mts", "ru.megafon", "com.megafon", "ru.beeline", "com.beeline",
        "ru.tele2", "com.tele2", "ru.t2", "ru.rt.",
        // Government, maps, transport, travel
        "ru.gosuslugi", "com.gosuslugi", "ru.nalog", "ru.mos", "ru.rzd", "ru.2gis",
        "com.doublegis", "ru.tutu", "ru.aviasales", "com.aviasales",
        // Stores and other popular services
        "ru.rustore", "com.rustore", "ru.litres", "ru.afisha",
    )

    private val CYRILLIC = Regex("[А-Яа-яЁё]")

    /** True when the package or the name looks like a Russian app. */
    fun isRu(pkg: String, label: String): Boolean {
        val lower = pkg.lowercase()
        if (PREFIXES.any { lower == it || lower.startsWith(it) }) return true
        return CYRILLIC.containsMatchIn(label)
    }
}
