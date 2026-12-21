package com.dontpanicma.cfpicker.data

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import com.dontpanicma.cfpicker.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

/** One APK of the latest public release. */
data class UpdateInfo(
    val version: String,
    val apkName: String,
    val apkUrl: String,
    val sizeBytes: Long,
    val notes: String,
)

/** Answer of the update check. */
sealed class UpdateState {
    data class Available(val info: UpdateInfo) : UpdateState()
    data class Latest(val version: String) : UpdateState()
    data class Failed(val message: String) : UpdateState()
}

/**
 * Looks for a newer APK in the public release repository [REPO] on GitHub.
 *
 * The check reads the newest release: its tag is the version name, its assets
 * are the APKs. The right asset is picked for this build: the F22 variant, the
 * 64-bit phone build or the 32-bit build. The download itself goes through the
 * browser: the app does not install packages by itself, so Play Protect does
 * not see an updater that drops another APK.
 */
object Updater {

    private const val REPO = "nonickis/Tunnel-APK"
    private const val RELEASES_API = "https://api.github.com/repos/$REPO/releases/latest"
    private const val USER_AGENT = "Tunnel-Android"

    fun currentVersion(): String = BuildConfig.VERSION_NAME

    /** Time of the last silent check at app start; a day between checks. */
    fun lastAutoCheckAt(context: Context): Long =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong(KEY_LAST_CHECK, 0L)

    fun markAutoChecked(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putLong(KEY_LAST_CHECK, System.currentTimeMillis())
            .apply()
    }

    /** Opens the release APK link in the browser; returns an error text or null. */
    fun openDownload(context: Context, info: UpdateInfo): String? {
        if (info.apkUrl.isEmpty()) return "В релизе нет ссылки на APK"
        return runCatching {
            context.startActivity(
                Intent(Intent.ACTION_VIEW, Uri.parse(info.apkUrl))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        }.exceptionOrNull()?.let { it.message ?: "Не удалось открыть браузер" }
    }

    private const val PREFS = "updater_prefs"
    private const val KEY_LAST_CHECK = "last_check"

    /** Picks the asset of this build from the release asset names. */
    fun assetFor(names: List<String>): String? =
        pickAsset(
            names = names,
            f22 = runCatching { BuildConfig.F22_UI }.getOrDefault(false),
            arm64 = (Build.SUPPORTED_ABIS ?: emptyArray()).any { it == "arm64-v8a" },
        )

    /** Pure asset choice, so the rules can be tested without an Android device. */
    internal fun pickAsset(names: List<String>, f22: Boolean, arm64: Boolean): String? {
        val apks = names.filter { it.endsWith(".apk", ignoreCase = true) }
        val wanted = when {
            f22 -> apks.filter { it.contains("F22", ignoreCase = true) }
            arm64 -> apks.filter { it.contains("arm64", ignoreCase = true) }
            else -> apks.filter {
                it.contains("v7a", ignoreCase = true) && !it.contains("F22", ignoreCase = true)
            }
        }
        return wanted.firstOrNull() ?: apks.firstOrNull()
    }

    /**
     * In the wap mode the app stays outside its own TUN (the package is
     * excluded from it), so its request bypasses the chain and the wap APN
     * lets it nowhere. The local HTTP inbound of the chain takes it instead.
     */
    private fun wapProxy(context: Context): Proxy? {
        if (ModeStore(context).client != ClientKind.WAP) return null
        val runner = XrayRunner.shared(context)
        if (!runner.running) return null
        return Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", runner.socksPort + 1))
    }

    /** Asks GitHub for the newest release and compares it with this build. */
    suspend fun check(context: Context? = null): UpdateState = withContext(Dispatchers.IO) {
        try {
            val proxy = context?.let { wapProxy(it) }
            val url = URL(RELEASES_API)
            val raw = if (proxy != null) url.openConnection(proxy) else url.openConnection()
            val connection = (raw as HttpURLConnection).apply {
                connectTimeout = 10_000
                readTimeout = 10_000
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("User-Agent", USER_AGENT)
            }
            val code = connection.responseCode
            val body = (if (code in 200..299) connection.inputStream else connection.errorStream)
                ?.bufferedReader()?.use { it.readText() }.orEmpty()
            connection.disconnect()
            if (code != 200) {
                return@withContext UpdateState.Failed(
                    if (code == 404 || code == 403) {
                        "GitHub не отдал релиз (HTTP $code)"
                    } else {
                        "GitHub ответил HTTP $code"
                    },
                )
            }
            val root = JSONObject(body)
            val tag = root.optString("tag_name").trim().removePrefix("v").removePrefix("V")
            val assets = root.optJSONArray("assets")
            val list = buildList {
                if (assets != null) {
                    for (index in 0 until assets.length()) {
                        val item = assets.optJSONObject(index) ?: continue
                        val name = item.optString("name")
                        if (name.isEmpty()) continue
                        add(
                            UpdateInfo(
                                version = tag,
                                apkName = name,
                                apkUrl = item.optString("browser_download_url"),
                                sizeBytes = item.optLong("size"),
                                notes = root.optString("body").trim(),
                            ),
                        )
                    }
                }
            }
            val picked = assetFor(list.map { it.apkName })?.let { name -> list.first { it.apkName == name } }
            if (tag.isEmpty() || picked == null) {
                return@withContext UpdateState.Failed("в релизе нет APK")
            }
            if (!isNewer(tag, currentVersion())) {
                UpdateState.Latest(currentVersion())
            } else {
                UpdateState.Available(picked)
            }
        } catch (error: Throwable) {
            UpdateState.Failed(error.message?.take(120) ?: "нет связи с GitHub")
        }
    }

    /** True when [remote] is a later version than [local]; numbers are compared one by one. */
    fun isNewer(remote: String, local: String): Boolean {
        val r = parts(remote)
        val l = parts(local)
        for (index in 0 until maxOf(r.size, l.size)) {
            val a = r.getOrElse(index) { 0 }
            val b = l.getOrElse(index) { 0 }
            if (a != b) return a > b
        }
        return false
    }

    private fun parts(version: String): List<Int> =
        version.split('.', '-', '+').mapNotNull { it.toIntOrNull() }
}
