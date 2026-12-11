/*
 * VpnConsentActivity — hosts the system VPN consent dialog and hands the result
 * back to CfpickerVpnService.  A Service cannot receive an Activity result, so
 * this tiny Activity is the only correct place for VpnService.prepare().
 */
package com.dontpanicma.cloudflarepicker.vpn;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

import java.util.concurrent.CountDownLatch;

public class VpnConsentActivity extends Activity {
    private static volatile CountDownLatch latch;
    private static volatile boolean lastResult;

    public static void begin(CountDownLatch waiting) {
        lastResult = false;
        latch = waiting;
    }

    public static boolean lastResult() {
        return lastResult;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent prepare = android.net.VpnService.prepare(this);
        if (prepare == null) {
            finishWith(true);
            return;
        }
        startActivityForResult(prepare, CfpickerVpnService.consentRequestCode());
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        finishWith(resultCode == RESULT_OK);
    }

    private void finishWith(boolean granted) {
        lastResult = granted;
        CountDownLatch waiting = latch;
        if (waiting != null) {
            waiting.countDown();
        }
        finish();
    }
}
