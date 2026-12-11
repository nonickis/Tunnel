package com.dontpanicma.cfpicker.tv

import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.BaseColumns
import android.util.Log
import androidx.tvprovider.media.tv.TvContractCompat
import com.dontpanicma.cfpicker.MainActivity
import com.dontpanicma.cfpicker.R
import com.dontpanicma.cfpicker.util.isTelevision

/**
 * Publishes a home-screen channel with three quick-launch tiles: connect,
 * IP picker and subscriptions. The Google TV launcher shows such a channel as
 * a row; the user adds it once with the system "add to home screen" prompt.
 */
object TvChannelPublisher {

    private const val TAG = "TvChannelPublisher"
    private const val CHANNEL_NAME = "CF Picker"
    private const val PREFS = "tv_channel"
    private const val ASKED = "asked"

    private data class Tile(val title: String, val subtitle: String, val tab: Int, val art: Int)

    private val TILES = listOf(
        Tile("Подключение", "VPN одной кнопкой", 0, R.drawable.tv_tile_connect),
        Tile("Подбор IP", "Найти рабочие адреса", 3, R.drawable.tv_tile_picker),
        Tile("Подписки", "Профили и ссылки", 2, R.drawable.tv_tile_subs),
    )

    /** Creates or refreshes the channel; returns its id, or null when it is not a TV. */
    fun publish(context: Context): Long? {
        if (!context.isTelevision()) return null
        return runCatching {
            val channelId = findChannel(context) ?: insertChannel(context) ?: return null
            refreshPrograms(context, channelId)
            channelId
        }.onFailure { Log.w(TAG, "channel publish failed", it) }.getOrNull()
    }

    /** Shows the system prompt that adds the channel to the TV home screen. */
    fun requestBrowsable(context: Context) {
        val channelId = publish(context) ?: return
        runCatching { TvContractCompat.requestChannelBrowsable(context, channelId) }
            .onFailure { Log.w(TAG, "requestChannelBrowsable failed", it) }
    }

    /** Asks once after the first TV launch, so the row is easy to find. */
    fun maybeRequestBrowsable(context: Context) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.getBoolean(ASKED, false)) return
        prefs.edit().putBoolean(ASKED, true).apply()
        requestBrowsable(context)
    }

    private fun findChannel(context: Context): Long? {
        // The provider rejects any selection on the channel table ("Selection not
        // allowed") and already limits the result to this app's own channels, so
        // the package filter happens here in memory.
        val projection = arrayOf(BaseColumns._ID, TvContractCompat.Channels.COLUMN_PACKAGE_NAME)
        context.contentResolver.query(
            TvContractCompat.Channels.CONTENT_URI,
            projection,
            null,
            null,
            null,
        )?.use { cursor ->
            while (cursor.moveToNext()) {
                if (cursor.getString(1) == context.packageName) return cursor.getLong(0)
            }
        }
        return null
    }

    private fun insertChannel(context: Context): Long? {
        val intentUri = launchIntent(context, 0).toUri(Intent.URI_INTENT_SCHEME)
        val art = posterArt(context)
        val values = ContentValues().apply {
            put(TvContractCompat.Channels.COLUMN_DISPLAY_NAME, CHANNEL_NAME)
            put(TvContractCompat.Channels.COLUMN_DESCRIPTION, "VPN и подбор рабочих адресов")
            put(TvContractCompat.Channels.COLUMN_TYPE, TvContractCompat.Channels.TYPE_PREVIEW)
            put(TvContractCompat.Channels.COLUMN_APP_LINK_TEXT, "Открыть")
            put(TvContractCompat.Channels.COLUMN_APP_LINK_COLOR, 0xFF1F6FEB.toInt())
            put(TvContractCompat.Channels.COLUMN_APP_LINK_POSTER_ART_URI, art)
            put(TvContractCompat.Channels.COLUMN_APP_LINK_ICON_URI, appIcon(context))
            put(TvContractCompat.Channels.COLUMN_APP_LINK_INTENT_URI, intentUri)
        }
        val uri = context.contentResolver.insert(TvContractCompat.Channels.CONTENT_URI, values)
        return uri?.lastPathSegment?.toLongOrNull()
    }

    private fun refreshPrograms(context: Context, channelId: Long) {
        val resolver = context.contentResolver
        // Null selection removes only this app's programs, and avoids the
        // provider's "selection not allowed" guard.
        resolver.delete(TvContractCompat.PreviewPrograms.CONTENT_URI, null, null)
        TILES.forEachIndexed { index, tile ->
            val art = artUri(context, tile.art)
            val values = ContentValues().apply {
                put(TvContractCompat.PreviewPrograms.COLUMN_CHANNEL_ID, channelId)
                put(TvContractCompat.PreviewPrograms.COLUMN_TYPE, TvContractCompat.PreviewPrograms.TYPE_CLIP)
                put(TvContractCompat.PreviewPrograms.COLUMN_TITLE, tile.title)
                put(TvContractCompat.PreviewPrograms.COLUMN_SHORT_DESCRIPTION, tile.subtitle)
                put(TvContractCompat.PreviewPrograms.COLUMN_POSTER_ART_URI, art)
                put(
                    TvContractCompat.PreviewPrograms.COLUMN_POSTER_ART_ASPECT_RATIO,
                    TvContractCompat.PreviewPrograms.ASPECT_RATIO_16_9,
                )
                put(TvContractCompat.PreviewPrograms.COLUMN_INTENT_URI, launchIntent(context, tile.tab).toUri(Intent.URI_INTENT_SCHEME))
                put(TvContractCompat.PreviewPrograms.COLUMN_CONTENT_ID, "cfpicker-tab-${tile.tab}")
                put(TvContractCompat.PreviewPrograms.COLUMN_WEIGHT, TILES.size - index)
                put(
                    TvContractCompat.PreviewPrograms.COLUMN_AVAILABILITY,
                    TvContractCompat.PreviewPrograms.AVAILABILITY_FREE,
                )
            }
            resolver.insert(TvContractCompat.PreviewPrograms.CONTENT_URI, values)
        }
    }

    private fun launchIntent(context: Context, tab: Int): Intent =
        Intent(context, MainActivity::class.java)
            .putExtra(MainActivity.EXTRA_TAB, tab)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    private fun posterArt(context: Context): String = artUri(context, R.drawable.tv_poster)

    private fun appIcon(context: Context): String = artUri(context, R.mipmap.ic_launcher)

    private fun artUri(context: Context, resId: Int): String =
        Uri.parse("android.resource://${context.packageName}/$resId").toString()
}
