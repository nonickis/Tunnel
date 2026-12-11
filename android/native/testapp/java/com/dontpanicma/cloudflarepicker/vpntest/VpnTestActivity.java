/*
 * VpnTestActivity — drives the VPN module on a device without the Python UI.
 *
 * Press "Start VPN": the activity asks for VpnService consent, starts the
 * service and hands it a plan (SOCKS port 1080 by default, half-default routes,
 * the probe endpoint).  The service's JSON answer, including the data-plane
 * probe result, is shown on screen -- so a failure is visible instead of silent.
 *
 * This activity belongs to the test APK only (android/native/testapp); the real
 * application starts the same service through pyjnius.
 */
package com.dontpanicma.cloudflarepicker.vpntest;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.dontpanicma.cloudflarepicker.vpn.CfpickerVpnService;

public class VpnTestActivity extends Activity {
    private static final String TAG = "CfpickerVpnTest";
    private TextView output;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(24, 48, 24, 24);

        Button start = new Button(this);
        start.setText("Start VPN (SOCKS 127.0.0.1:1080)");
        start.setOnClickListener(view -> startTunnel());

        Button stop = new Button(this);
        stop.setText("Stop VPN");
        stop.setOnClickListener(view -> show(CfpickerVpnService.stopTunnel(10f)));

        output = new TextView(this);
        output.setText("idle");

        layout.addView(start);
        layout.addView(stop);
        layout.addView(output);
        setContentView(layout);

        // Headless drivers (tools/android_tun_datapath.py) start and stop the
        // tunnel through intent extras, so the datapath can be exercised over
        // adb without synthetic taps on the screen.  The state JSON (including
        // the forwarder counters and its honest dataPlane result) is logged
        // under this activity's tag.
        handleExtras(getIntent());
    }

    /**
     * `adb shell am start` reuses the running instance and delivers the intent
     * here; without this override a second start/stop silently did nothing.
     */
    @Override
    protected void onNewIntent(android.content.Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleExtras(intent);
    }

    private void handleExtras(android.content.Intent intent) {
        if (intent == null) {
            return;
        }
        if (intent.getBooleanExtra("stop", false)) {
            new Thread(() -> show(CfpickerVpnService.stopTunnel(10f)), "vpn-test-stop").start();
        } else if (intent.getBooleanExtra("autostart", false)) {
            startTunnel();
        }
    }

    private void startTunnel() {
        // The service is instantiated on the main thread.  Sleeping on that
        // thread to wait for it is why the first attempt answered
        // `service_not_running`; the whole start now runs off the UI thread.
        new Thread(() -> {
            try {
                if (!CfpickerVpnService.requestPermission(this, 60000)) {
                    show("{\"ok\":false,\"error\":\"permission_denied\"}");
                    return;
                }
                startService(new android.content.Intent(this, CfpickerVpnService.class));
                for (int attempt = 0; attempt < 50 && !CfpickerVpnService.isReady(); attempt++) {
                    Thread.sleep(100);
                }
                if (!CfpickerVpnService.isReady()) {
                    show("{\"ok\":false,\"error\":\"service_not_created\"}");
                    return;
                }
                String spec = "{"
                        + "\"mode\":\"tun\","
                        + "\"socksPort\":1080,"
                        + "\"tunnel\":{\"name\":\"tun0\",\"address\":\"10.111.222.1\",\"prefix\":32,\"mtu\":1500},"
                        + "\"routes\":[{\"destination\":\"0.0.0.0\",\"prefix\":1},"
                        + "{\"destination\":\"128.0.0.0\",\"prefix\":1}],"
                        + "\"dns\":{\"servers\":[\"1.1.1.1\",\"1.0.0.1\"],\"through_tunnel\":true},"
                        + "\"blocking\":true,\"killSwitch\":true"
                        + "}";
                show(CfpickerVpnService.startTunnel(spec, 20f));
            } catch (Exception exc) {
                Log.e(TAG, "start failed", exc);
                show("{\"ok\":false,\"error\":\"" + exc.getClass().getSimpleName() + "\"}");
            }
        }, "vpn-test-start").start();
    }

    private void show(final String text) {
        Log.i(TAG, text);
        runOnUiThread(() -> {
            if (output != null) {
                output.setText(text);
            }
        });
    }
}
