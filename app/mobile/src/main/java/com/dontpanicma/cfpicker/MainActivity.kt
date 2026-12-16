package com.dontpanicma.cfpicker

import android.content.Intent
import android.content.pm.ActivityInfo
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import com.dontpanicma.cfpicker.data.NetworkFollow
import com.dontpanicma.cfpicker.tv.TvChannelPublisher
import com.dontpanicma.cfpicker.ui.CfPickerTheme
import com.dontpanicma.cfpicker.ui.F22Root
import com.dontpanicma.cfpicker.ui.Root
import com.dontpanicma.cfpicker.util.isTelevision

class MainActivity : ComponentActivity() {

    // A home-screen tile can arrive while the app is already open, so the tab
    // request is state, not a constructor value: onNewIntent updates it live.
    private val requestedTab = mutableIntStateOf(0)
    private val tabRequestSeq = mutableLongStateOf(0L)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val television = isTelevision()
        if (television) {
            requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE
        }
        enableEdgeToEdge()
        // The pool follows Wi-Fi and LTE from the first moment the app opens.
        NetworkFollow.shared(this).start()
        readTabRequest(intent)
        if (television) {
            // Keep the home-screen channel fresh; its tiles may be old after an update.
            TvChannelPublisher.publish(this)
        }
        // Build flag -Pf22=true: the Qin F22 keypad build opens the menu-driven
        // keypad interface and uses its own package, so the normal app is intact.
        val f22 = BuildConfig.F22_UI
        setContent {
            CfPickerTheme {
                if (f22) {
                    F22Root(startTab = requestedTab.intValue, startSeq = tabRequestSeq.longValue)
                } else {
                    Root(startTab = requestedTab.intValue, startSeq = tabRequestSeq.longValue)
                }
            }
        }
        if (television) {
            window.decorView.postDelayed(
                { TvChannelPublisher.maybeRequestBrowsable(this) },
                1500,
            )
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        readTabRequest(intent)
    }

    /** Only tile intents carry the extra; a plain launcher tap keeps the current tab. */
    private fun readTabRequest(intent: Intent?) {
        if (intent?.hasExtra(EXTRA_TAB) != true) return
        requestedTab.intValue = intent.getIntExtra(EXTRA_TAB, 0)
        tabRequestSeq.longValue += 1
    }

    companion object {
        /** Tab index opened from a TV home-screen tile. */
        const val EXTRA_TAB = "com.dontpanicma.cfpicker.EXTRA_TAB"
    }
}
