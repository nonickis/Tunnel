package com.dontpanicma.cfpicker.util

import android.app.UiModeManager
import android.content.Context
import android.content.pm.PackageManager
import android.content.res.Configuration

/**
 * True on Android TV boxes and TVs. Both checks are used because some boxes do
 * not report the leanback feature, while phones in desktop mode do not report
 * the television UI mode.
 */
fun Context.isTelevision(): Boolean {
    if (packageManager.hasSystemFeature(PackageManager.FEATURE_LEANBACK)) return true
    val uiMode = getSystemService(UiModeManager::class.java)
    return uiMode?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION
}
