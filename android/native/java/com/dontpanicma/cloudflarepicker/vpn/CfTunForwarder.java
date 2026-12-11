/*
 * CfTunForwarder — the Android data plane of the Unified VPN Engine.
 *
 * The VpnService owns the TUN descriptor; this class hands that descriptor to
 * hev-socks5-tunnel, which terminates TCP/UDP in userspace and relays every
 * flow into the Xray SOCKS5 inbound on 127.0.0.1.  It is the Android half of the
 * same contract the Windows side implements with hev-socks5-tunnel.exe.
 *
 * Ownership rules (the reason this class exists at all):
 *   - the fd is owned by CfpickerVpnService and is NEVER closed here;
 *   - TProxyStopService() joins the native thread, so the service can close the
 *     descriptor afterwards without a write-after-close race;
 *   - the library is reached reflectively: `hev.htproxy.TProxyService` ships in
 *     the official AAR (android/libs/hev-htproxy.jar).  Reflection keeps this
 *     module compilable without the AAR and turns "library not packaged" into a
 *     clear runtime error instead of a crash at class load.
 *
 * The config argument is a FILE PATH, not the YAML text: the AAR's JNI glue
 * calls hev_socks5_tunnel_main(path, fd), which is the *_from_file variant.
 * Passing the YAML itself would be parsed as a file name and fail.
 */
package com.dontpanicma.cloudflarepicker.vpn;

import android.content.Context;
import android.util.Log;

import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public final class CfTunForwarder implements CfpickerVpnService.TunnelForwarder {
    private static final String TAG = CfpickerVpnService.TAG;
    private static final String LIBRARY_CLASS = "hev.htproxy.TProxyService";
    private static final String CONFIG_NAME = "hev-socks5-tunnel.yml";

    private volatile boolean running;
    private String configPath = "";

    @Override
    public void start(Context context, JSONObject spec, int tunFd) throws Exception {
        if (tunFd < 0) {
            throw new IllegalArgumentException("the TUN descriptor is invalid");
        }
        int socksPort = spec == null ? 0 : spec.optInt("socksPort", 0);
        if (socksPort <= 0) {
            throw new IllegalArgumentException("socksPort is required for the forwarder");
        }
        String yaml = buildConfig(spec, socksPort);
        File file = new File(context.getFilesDir(), CONFIG_NAME);
        write(file, yaml);
        configPath = file.getAbsolutePath();

        Class<?> binding = loadBinding();
        Boolean started = (Boolean) binding
                .getMethod("TProxyStartService", String.class, int.class)
                .invoke(null, configPath, tunFd);
        if (started == null || !started) {
            throw new IllegalStateException("hev_socks5_tunnel rejected the configuration");
        }
        running = true;
        Log.i(TAG, "forwarder started: socks=127.0.0.1:" + socksPort + " tun_fd=" + tunFd);
    }

    @Override
    public void stop() {
        running = false;
        try {
            Class<?> binding = Class.forName(LIBRARY_CLASS);
            binding.getMethod("TProxyStopService").invoke(null);
        } catch (ClassNotFoundException exc) {
            return;
        } catch (ReflectiveOperationException exc) {
            Log.w(TAG, "forwarder stop failed: " + exc.getClass().getSimpleName());
        }
    }

    @Override
    public boolean isRunning() {
        if (!running) {
            return false;
        }
        try {
            Class<?> binding = Class.forName(LIBRARY_CLASS);
            Object value = binding.getMethod("TProxyIsRunning").invoke(null);
            return value instanceof Boolean && (Boolean) value;
        } catch (ReflectiveOperationException exc) {
            // The class was loaded once already; a failure here means the library
            // went away, which must not be reported as "running".
            return false;
        }
    }

    @Override
    public long[] stats() {
        try {
            Class<?> binding = Class.forName(LIBRARY_CLASS);
            Object value = binding.getMethod("TProxyGetStats").invoke(null);
            if (value instanceof long[] && ((long[]) value).length >= 4) {
                return (long[]) value;
            }
        } catch (ReflectiveOperationException exc) {
            Log.w(TAG, "forwarder stats unavailable: " + exc.getClass().getSimpleName());
        }
        return null;
    }

    // ------------------------------------------------------------------ config
    private static Class<?> loadBinding() throws ClassNotFoundException {
        try {
            return Class.forName(LIBRARY_CLASS);
        } catch (ClassNotFoundException exc) {
            throw new ClassNotFoundException(
                    LIBRARY_CLASS + " is not packaged; add android/libs/hev-htproxy.jar "
                            + "and the libhev-socks5-tunnel.so files (tools/fetch_vpn_forwarder.py --android)",
                    exc);
        }
    }

    private static String buildConfig(JSONObject spec, int socksPort) {
        JSONObject tunnel = spec.optJSONObject("tunnel");
        String name = tunnel == null ? "tun0" : tunnel.optString("name", "tun0");
        int mtu = tunnel == null ? 1500 : tunnel.optInt("mtu", 1500);
        String ipv4 = tunnel == null ? "" : tunnel.optString("address", "");
        String ipv6 = tunnel == null ? "" : tunnel.optString("ipv6", "");
        boolean udp = spec.optBoolean("udp", true);

        StringBuilder yaml = new StringBuilder();
        yaml.append("tunnel:\n");
        yaml.append("  name: ").append(name).append('\n');
        yaml.append("  mtu: ").append(mtu).append('\n');
        if (!ipv4.isEmpty()) {
            yaml.append("  ipv4: ").append(ipv4).append('\n');
        }
        if (!ipv6.isEmpty()) {
            yaml.append("  ipv6: '").append(ipv6).append("'\n");
        }
        yaml.append("  icmp: 'off'\n");
        yaml.append("socks5:\n");
        yaml.append("  port: ").append(socksPort).append('\n');
        yaml.append("  address: 127.0.0.1\n");
        yaml.append("  udp: '").append(udp ? "udp" : "tcp").append("'\n");
        yaml.append("misc:\n");
        yaml.append("  log-level: warn\n");
        yaml.append("  log-file: null\n");
        return yaml.toString();
    }

    private static void write(File file, String contents) throws IOException {
        try (FileOutputStream stream = new FileOutputStream(file, false)) {
            stream.write(contents.getBytes(StandardCharsets.UTF_8));
        }
    }
}
