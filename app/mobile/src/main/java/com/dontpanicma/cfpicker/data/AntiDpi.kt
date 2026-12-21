package com.dontpanicma.cfpicker.data

import android.content.Context
import androidx.compose.runtime.mutableStateMapOf
import org.json.JSONArray
import org.json.JSONObject

/**
 * How the core chops up the first bytes it sends to the edge.
 *
 * A middle box that reads the TLS ClientHello learns the server name from it.
 * Cutting the hello into pieces the box cannot reassemble hides that name. Only
 * the connection to the edge is touched: the tunnel, the profile and the picker
 * stay exactly as they are.
 *
 * This helps when the network cuts by server name (SNI). It cannot help when the
 * network blocks a Cloudflare address itself.
 */
enum class AntiDpiMode(val label: String) {
    OFF("Выкл"),
    SOFT("Мягкий"),
    MEDIUM("Средний"),
    HARD("Жёсткий"),
    STRATEGY("Стратегии"),
    CUSTOM("Свой"),
}

/**
 * One named preset taken from the owner's zapret set (`general (ALT11).bat` and
 * the others). Only the split shape moves over: Xray can cut the ClientHello
 * into pieces, but it cannot send the decoy packets that zapret adds before it.
 * Sizes and split counts follow the cuts of each zapret strategy; the decoy
 * packet, the sequence overlap and the TCP timestamp tricks stay on Windows.
 */
data class AntiDpiStrategy(
    val id: String,
    val name: String,
    val lengths: List<String>,
    val delays: List<String>,
    val maxSplit: String,
) {
    /** One line for the list: sizes, pause and the split limit. */
    val detail: String
        get() {
            val pause = if (delays.all { it == "0" }) "без пауз" else "пауза ${delays.joinToString(",")} мс"
            return "${lengths.joinToString(",")} байт · $pause · до $maxSplit разрезов"
        }
}

/** The strategies of `zapret-discord-youtube-1.10.4`, as close as Xray can go. */
val AntiDpiStrategies: List<AntiDpiStrategy> = listOf(
    AntiDpiStrategy("alt11", "ALT11", listOf("1-2", "5-10"), listOf("0"), "8"),
    AntiDpiStrategy("alt12", "ALT12", listOf("1-2", "5-10"), listOf("1-2"), "10"),
    AntiDpiStrategy("alt13", "ALT13", listOf("1-2", "5-10"), listOf("1-3"), "8"),
    AntiDpiStrategy("alt6", "ALT6", listOf("1-2", "5-10"), listOf("0"), "12"),
    AntiDpiStrategy("exp", "EXP", listOf("1-2", "3-8"), listOf("0"), "8"),
    AntiDpiStrategy("alt", "ALT", listOf("1-2", "10-30"), listOf("0"), "16"),
    AntiDpiStrategy("alt2", "ALT2", listOf("2-3", "5-10"), listOf("0"), "12"),
    AntiDpiStrategy("alt7", "ALT7", listOf("2-3", "5-10"), listOf("1-2"), "12"),
    AntiDpiStrategy("alt3", "ALT3", listOf("1-2", "5-10", "10-30"), listOf("1-2"), "12"),
    AntiDpiStrategy("alt4", "ALT4", listOf("2-4", "5-10"), listOf("1-2"), "10"),
    AntiDpiStrategy("alt5", "ALT5", listOf("1-2", "2-5", "5-10"), listOf("0"), "14"),
    AntiDpiStrategy("alt9", "ALT9", listOf("1-2", "5-10", "20-40"), listOf("1-3"), "12"),
    AntiDpiStrategy("alt8", "ALT8", listOf("1-2", "10-20"), listOf("0"), "12"),
    AntiDpiStrategy("alt10", "ALT10", listOf("3-5", "10-20"), listOf("0"), "10"),
    AntiDpiStrategy("fake-tls", "FAKE TLS AUTO", listOf("2-4", "10-20"), listOf("1-2"), "12"),
    AntiDpiStrategy("simple-fake", "SIMPLE FAKE", listOf("1-2", "10-20"), listOf("5-10"), "12"),
)

/** One fragment rule for the outbound's own writes. */
data class Fragment(
    val packets: String,
    val lengths: List<String>,
    val delays: List<String>,
    val maxSplit: String = "",
) {
    /** The rule as the core reads it in `streamSettings.finalmask`. */
    fun toJson(): JSONObject {
        val settings = JSONObject()
            .put("packets", packets)
            .put("lengths", JSONArray(lengths))
            .put("delays", JSONArray(delays))
        if (maxSplit.isNotEmpty()) settings.put("maxSplit", maxSplit)
        return JSONObject().put("type", "fragment").put("settings", settings)
    }
}

/**
 * Remembers the rule of every pool.
 *
 * Wi-Fi and LTE are different paths, so each pool keeps its own rule: a
 * strategy that works at home can fail on mobile data. The rule of the active
 * pool is the one the core uses, so a network switch also switches the rule.
 * Off by default: a rule that suits one network can slow down another, so it is
 * a switch the owner flips himself.
 */
class AntiDpi private constructor(context: Context) {

    private val app = context.applicationContext
    private val prefs = app.getSharedPreferences("cfpicker", Context.MODE_PRIVATE)

    /** The rule of one pool, as stored. */
    private data class Rule(
        val mode: AntiDpiMode = AntiDpiMode.OFF,
        val strategy: String = "",
        val lengths: String = SOFT_LENGTHS,
        val delays: String = "0",
    )

    private val rules = mutableStateMapOf<String, Rule>()

    init {
        restore()
    }

    /**
     * Scope of the rule. The picker keeps one rule per pool, so a network
     * switch also switches the rule. The normal VPN client has no pool: it
     * keeps a single rule of its own.
     */
    private val key: String
        get() = ModeStore(app).antiDpiKey.ifEmpty { AddressPool.shared(app).activePoolId }

    private val rule: Rule get() = rules[key] ?: Rule()

    val mode: AntiDpiMode get() = rule.mode

    /** Chosen preset; the first one before any choice was made. */
    val strategy: AntiDpiStrategy
        get() = AntiDpiStrategies.firstOrNull { it.id == rule.strategy } ?: AntiDpiStrategies.first()

    val lengths: String get() = rule.lengths

    val delays: String get() = rule.delays

    fun choose(value: AntiDpiMode) {
        write { it.copy(mode = value, strategy = it.strategy.ifEmpty { AntiDpiStrategies.first().id }) }
    }

    /** Picks a preset and switches the block to ``Стратегии``. */
    fun chooseStrategy(id: String) {
        if (AntiDpiStrategies.none { it.id == id }) return
        write { it.copy(mode = AntiDpiMode.STRATEGY, strategy = id) }
    }

    /** Custom sizes; the tunnel picks them up on its next start. */
    fun updateCustom(newLengths: String, newDelays: String) {
        write { it.copy(lengths = newLengths.take(24), delays = newDelays.take(24)) }
    }

    val lengthsValid: Boolean get() = rangeOk(lengths, zeroAllowed = false)

    val delaysValid: Boolean get() = rangeOk(delays, zeroAllowed = true)

    /** The rule for the core; null when the switch is off or the input is unusable. */
    fun fragment(): Fragment? = when (mode) {
        AntiDpiMode.OFF -> null
        AntiDpiMode.SOFT -> Fragment("tlshello", listOf(SOFT_LENGTHS), listOf("0"))
        AntiDpiMode.MEDIUM -> Fragment("tlshello", listOf("40-80"), listOf("5-10"), "4-8")
        // Only the ClientHello: splitting the plain stream right after it made
        // the core hang on an XHTTP profile, so the harsh rule stays on TLS
        // records, which the edge accepts at any size above zero.
        AntiDpiMode.HARD -> Fragment("tlshello", listOf("5-10"), listOf("1-3"), "8-16")
        AntiDpiMode.STRATEGY -> strategy.let {
            Fragment("tlshello", it.lengths, it.delays, it.maxSplit)
        }
        AntiDpiMode.CUSTOM -> {
            if (!lengthsValid || !delaysValid) return null
            Fragment("tlshello", listOf(clean(lengths)), listOf(clean(delays)))
        }
    }

    /**
     * Stable key of the current rule, stored with every pool address that was
     * proven with it. A rule change then leaves those addresses alone.
     */
    fun key(): String = when (mode) {
        AntiDpiMode.OFF -> "off"
        AntiDpiMode.SOFT -> "soft"
        AntiDpiMode.MEDIUM -> "medium"
        AntiDpiMode.HARD -> "hard"
        AntiDpiMode.STRATEGY -> "s:${strategy.id}"
        AntiDpiMode.CUSTOM -> "c:${clean(lengths)}|${clean(delays)}"
    }

    /** Fragment of a stored rule key; null for [AntiDpiMode.OFF] or an unusable key. */
    fun fragmentFor(key: String): Fragment? = when (key) {
        "", "off" -> null
        "soft" -> Fragment("tlshello", listOf(SOFT_LENGTHS), listOf("0"))
        "medium" -> Fragment("tlshello", listOf("40-80"), listOf("5-10"), "4-8")
        "hard" -> Fragment("tlshello", listOf("5-10"), listOf("1-3"), "8-16")
        else -> when {
            key.startsWith("s:") -> AntiDpiStrategies
                .firstOrNull { it.id == key.removePrefix("s:") }
                ?.let { Fragment("tlshello", it.lengths, it.delays, it.maxSplit) }
            key.startsWith("c:") -> {
                val parts = key.removePrefix("c:").split('|')
                if (parts.size != 2) {
                    null
                } else {
                    val lengths = clean(parts[0])
                    val delays = clean(parts[1])
                    if (!rangeOk(lengths, zeroAllowed = false) || !rangeOk(delays, zeroAllowed = true)) {
                        null
                    } else {
                        Fragment("tlshello", listOf(lengths), listOf(delays))
                    }
                }
            }
            else -> null
        }
    }

    /** Short name of a stored rule key for the log. */
    fun labelFor(key: String): String = when (key) {
        "" -> "текущее"
        "off" -> "выключен"
        "soft" -> "мягкий"
        "medium" -> "средний"
        "hard" -> "жёсткий"
        else -> when {
            key.startsWith("s:") -> AntiDpiStrategies
                .firstOrNull { it.id == key.removePrefix("s:") }?.name ?: key
            else -> key
        }
    }

    val summary: String
        get() {
            if (mode == AntiDpiMode.STRATEGY) return "${strategy.name} · ${strategy.detail}"
            val rule = fragment() ?: return if (mode == AntiDpiMode.OFF) "выключен" else "неверный формат"
            val pause = if (rule.delays.joinToString(",") == "0") "без пауз" else "пауза ${rule.delays.joinToString(",")} мс"
            return "${rule.lengths.joinToString(",")} байт · $pause"
        }

    private fun write(change: (Rule) -> Rule) {
        rules[key] = change(rule)
        persist()
    }

    private fun persist() {
        val root = JSONObject()
        rules.forEach { (id, value) ->
            root.put(
                id,
                JSONObject()
                    .put("m", value.mode.name)
                    .put("s", value.strategy)
                    .put("l", value.lengths)
                    .put("d", value.delays),
            )
        }
        prefs.edit().putString(KEY_RULES, root.toString()).apply()
    }

    private fun restore() {
        val raw = prefs.getString(KEY_RULES, null)
        if (raw != null) {
            runCatching {
                val root = JSONObject(raw)
                root.keys().forEach { id ->
                    val item = root.getJSONObject(id)
                    rules[id] = Rule(
                        mode = runCatching { AntiDpiMode.valueOf(item.optString("m")) }
                            .getOrDefault(AntiDpiMode.OFF),
                        strategy = item.optString("s"),
                        lengths = item.optString("l").ifEmpty { SOFT_LENGTHS },
                        delays = item.optString("d").ifEmpty { "0" },
                    )
                }
            }
            return
        }
        // Older versions kept one rule for the whole app. It becomes the rule of
        // the pool that is active now, so the owner keeps his setting.
        val mode = runCatching { AntiDpiMode.valueOf(prefs.getString(KEY_MODE, null).orEmpty()) }
            .getOrDefault(AntiDpiMode.OFF)
        rules[key] = Rule(
            mode = mode,
            lengths = prefs.getString(KEY_LENGTHS, null)?.takeIf { it.isNotEmpty() } ?: SOFT_LENGTHS,
            delays = prefs.getString(KEY_DELAYS, null)?.takeIf { it.isNotEmpty() } ?: "0",
        )
    }

    companion object {
        private const val SOFT_LENGTHS = "100-200"
        private const val KEY_RULES = "antidpi_rules"
        private const val KEY_MODE = "antidpi_mode"
        private const val KEY_LENGTHS = "antidpi_lengths"
        private const val KEY_DELAYS = "antidpi_delays"

        private var shared: AntiDpi? = null

        fun shared(context: Context): AntiDpi =
            shared ?: AntiDpi(context.applicationContext).also { shared = it }

        private fun clean(text: String): String = text.replace(" ", "")

        /** "100-200", "40", "1-3,6-8" — numbers only, upper bound not below the lower one. */
        private fun rangeOk(text: String, zeroAllowed: Boolean): Boolean {
            val parts = clean(text).split(',').filter { it.isNotEmpty() }
            if (parts.isEmpty()) return false
            for (part in parts) {
                val bounds = part.split('-')
                if (bounds.size !in 1..2) return false
                val values = bounds.map { it.toIntOrNull() ?: return false }
                if (values.any { it > 4096 }) return false
                if (values.first() < 0) return false
                if (values.first() == 0 && !zeroAllowed) return false
                if (values.size == 2 && values[1] < values[0]) return false
            }
            return true
        }
    }
}
