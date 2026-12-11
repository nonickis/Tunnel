/*
 * EngineRunner — test-only driver for the on-device Xray engine.
 *
 * Why it exists: `run-as` starts a process in the runas_app SELinux domain,
 * which has no network access at all (even curl gets no reply), so the engine
 * must be spawned by the application itself -- exactly what the Python app does
 * with Xray.  The app is excluded from its own VPN, so the engine's outbound is
 * not captured and does not loop back into the TUN.
 *
 * Controlled over adb broadcasts so the datapath test can kill the engine while
 * the tunnel stays up (fail-closed) and start it again (recovery):
 *
 *   adb shell am broadcast -a ...ENGINE_START -n pkg/.EngineRunner$Receiver
 *   adb shell am broadcast -a ...ENGINE_KILL  -n pkg/.EngineRunner$Receiver
 */
package com.dontpanicma.cloudflarepicker.vpntest;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;

import java.io.File;

public final class EngineRunner {
    public static final String ACTION_START =
            "com.dontpanicma.cloudflarepicker.vpntest.ENGINE_START";
    public static final String ACTION_KILL =
            "com.dontpanicma.cloudflarepicker.vpntest.ENGINE_KILL";
    private static final String TAG = "CfpickerVpnTest";

    private static Process process;

    public static synchronized void start(Context context) {
        try {
            File directory = new File(context.getFilesDir(), "engine");
            // Executables must come from the read-only native lib dir: with
            // targetSdk >= 29 Android refuses to exec from writable app data.
            File binary = new File(context.getApplicationInfo().nativeLibraryDir, "libxray.so");
            File config = new File(directory, "xray.json");
            if (!binary.isFile() || !config.isFile()) {
                Log.i(TAG, "{\"ok\":false,\"error\":\"engine_missing\"}");
                return;
            }
            if (process != null && process.isAlive()) {
                Log.i(TAG, "{\"ok\":true,\"engine\":\"already_running\"}");
                return;
            }
            if (process != null) {
                // The engine exited on its own (a rejected config, a crash).
                // Without this the next start would answer "already_running"
                // while nothing is listening on the SOCKS port.
                Log.i(TAG, "{\"ok\":true,\"engine\":\"previous_exited\"}");
                process = null;
            }
            ProcessBuilder builder = new ProcessBuilder(
                    binary.getAbsolutePath(), "run", "-c", config.getAbsolutePath());
            builder.redirectErrorStream(true);
            builder.redirectOutput(ProcessBuilder.Redirect.appendTo(new File(directory, "xray.log")));
            Log.i(TAG, "engine binary: " + binary.getAbsolutePath());
            process = builder.start();
            // Process.pid() is missing from Android's libcore; do not call it.
            Log.i(TAG, "{\"ok\":true,\"engine\":\"started\"}");
        } catch (Exception exc) {
            Log.i(TAG, "{\"ok\":false,\"error\":\"" + exc.getClass().getSimpleName() + "\"}");
        }
    }

    public static synchronized void stop() {
        Process running = process;
        process = null;
        if (running == null) {
            Log.i(TAG, "{\"ok\":false,\"error\":\"engine_not_running\"}");
            return;
        }
        running.destroy();
        Log.i(TAG, "{\"ok\":true,\"engine\":\"stopped\"}");
    }

    public static final class Receiver extends BroadcastReceiver {
        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent == null ? null : intent.getAction();
            if (ACTION_START.equals(action)) {
                start(context);
            } else if (ACTION_KILL.equals(action)) {
                stop();
            }
        }
    }
}
