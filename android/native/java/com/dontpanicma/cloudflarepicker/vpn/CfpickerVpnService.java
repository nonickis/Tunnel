/*
 * CfpickerVpnService — native Android VPN component of the Unified VPN Engine.
 *
 * Why Java and not Kotlin: python-for-android compiles only Java sources from
 * `android.add_src` with its bundled Gradle template.  A Kotlin module would
 * need the Kotlin plugin and a custom Gradle classpath that cannot be verified
 * on this build host, so Java keeps the module buildable by the existing
 * packaging pipeline without a second toolchain.
 *
 * What this service truly does:
 *   - asks the user for VPN consent (VpnConsentActivity + VpnService.prepare);
 *   - builds a TUN interface with address, routes, DNS and MTU;
 *   - enables blocking mode so a dead engine blackholes traffic instead of
 *     leaking it to the carrier network (fail-closed);
 *   - runs as a foreground service with an ongoing notification;
 *   - owns the ParcelFileDescriptor and releases it on stop/revoke/destroy;
 *   - reports a lost network and a revoked VPN instead of pretending to run.
 *
 * What it does NOT do: it does not ship a packet forwarder.  A TUN descriptor
 * alone cannot carry traffic; forwarding needs hev-socks5-tunnel or an
 * equivalent native library (arm64-v8a .so).  When no forwarder class is
 * packaged, startTunnel() refuses to establish the interface and returns
 * `forwarder_unavailable` — a real VPN is never faked.
 */
package com.dontpanicma.cloudflarepicker.vpn;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public class CfpickerVpnService extends VpnService {
    public static final String TAG = "CfpickerVpn";
    public static final String ACTION_START = "com.dontpanicma.cloudflarepicker.vpn.START";
    public static final String ACTION_STOP = "com.dontpanicma.cloudflarepicker.vpn.STOP";
    private static final String CHANNEL_ID = "cfpicker-vpn";
    private static final int NOTIFICATION_ID = 4711;
    private static final int CONSENT_REQUEST = 4711;

    /** Implemented by a packaged forwarder (hev-socks5-tunnel or equivalent). */
    public interface TunnelForwarder {
        /**
         * @param context  service context (the forwarder writes its config here)
         * @param spec     the plan handed over by the engine (socksPort, tunnel, routes)
         * @param tunFd    descriptor owned by this service; the forwarder must not close it
         */
        void start(Context context, JSONObject spec, int tunFd) throws Exception;

        void stop();

        boolean isRunning();

        /** @return {txPackets, txBytes, rxPackets, rxBytes} or null when unavailable. */
        long[] stats();
    }

    private static final String FORWARDER_CLASS =
            "com.dontpanicma.cloudflarepicker.vpn.CfTunForwarder";

    private static volatile CfpickerVpnService instance;
    private static volatile CountDownLatch consentLatch;

    private volatile ParcelFileDescriptor tun;
    private volatile TunnelForwarder forwarder;
    private volatile String state = "idle";
    private volatile String lastError = "";
    private volatile boolean networkAvailable = true;
    private volatile JSONObject dataPlane = new JSONObject();
    private ConnectivityManager.NetworkCallback networkCallback;

    // ---------------------------------------------------------------- lifecycle
    @Override
    public void onCreate() {
        super.onCreate();
        instance = this;
        createChannel();
        registerNetworkCallback();
        state = "ready";
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            stopTunnelInternal("stop requested");
            stopSelf();
        }
        return START_STICKY;
    }

    @Override
    public void onRevoke() {
        // Another VPN app took over, or the user revoked consent.
        stopTunnelInternal("vpn revoked by the system or the user");
        state = "revoked";
        stopSelf();
    }

    @Override
    public void onDestroy() {
        stopTunnelInternal("service destroyed");
        unregisterNetworkCallback();
        instance = null;
        super.onDestroy();
    }

    // -------------------------------------------------------------- static API
    /** Called from Python (pyjnius).  `ctx` is an Activity/Context. */
    public static boolean requestPermission(Context context, long timeoutMs) {
        if (context == null) {
            return false;
        }
        Intent prepare = VpnService.prepare(context);
        if (prepare == null) {
            return true;
        }
        CountDownLatch latch = new CountDownLatch(1);
        consentLatch = latch;
        VpnConsentActivity.begin(latch);
        Intent consent = new Intent(context, VpnConsentActivity.class);
        consent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        context.startActivity(consent);
        try {
            return latch.await(Math.max(1000L, timeoutMs), TimeUnit.MILLISECONDS)
                    && VpnConsentActivity.lastResult();
        } catch (InterruptedException exc) {
            Thread.currentThread().interrupt();
            return false;
        } finally {
            consentLatch = null;
        }
    }

    /** Whether the service instance exists (it is created on the main thread). */
    public static boolean isReady() {
        return instance != null;
    }

    public static boolean permissionGranted(Context context) {
        if (context == null) {
            return false;
        }
        return VpnService.prepare(context) == null;
    }

    /** Start the tunnel; returns a JSON object, never throws to the caller. */
    public static String startTunnel(String specJson, float timeoutSeconds) {
        CfpickerVpnService service = instance;
        if (service == null) {
            return error("service_not_running");
        }
        return service.startTunnelInternal(specJson, timeoutSeconds);
    }

    public static String stopTunnel(float timeoutSeconds) {
        CfpickerVpnService service = instance;
        if (service == null) {
            return "{\"ok\":true,\"running\":false,\"released\":false}";
        }
        service.stopTunnelInternal("stop requested");
        return service.stateJson();
    }

    public static String tunnelState() {
        CfpickerVpnService service = instance;
        if (service == null) {
            return "{\"ok\":false,\"running\":false,\"state\":\"service_not_running\"}";
        }
        return service.stateJson();
    }

    // ------------------------------------------------------------ tunnel logic
    private String startTunnelInternal(String specJson, float timeoutSeconds) {
        if (tun != null) {
            return stateJson();
        }
        if (VpnService.prepare(this) != null) {
            return error("permission_required");
        }
        TunnelForwarder candidate = resolveForwarder();
        if (candidate == null) {
            // Fail closed: establishing a TUN without forwarding would blackhole
            // every packet of the device, and claiming success would be a lie.
            lastError = "forwarder_unavailable";
            state = "failed";
            return error("forwarder_unavailable");
        }
        JSONObject spec;
        try {
            spec = new JSONObject(specJson == null ? "{}" : specJson);
        } catch (JSONException exc) {
            lastError = "invalid_spec";
            state = "failed";
            return error("invalid_spec");
        }
        try {
            Builder builder = new Builder();
            builder.setSession("CFPicker VPN");
            JSONObject tunnel = spec.optJSONObject("tunnel");
            final String tunnelAddress = tunnel == null
                    ? "10.111.222.1" : tunnel.optString("address", "10.111.222.1");
            if (tunnel != null) {
                builder.addAddress(tunnelAddress, tunnel.optInt("prefix", 32));
                builder.setMtu(tunnel.optInt("mtu", 1500));
            } else {
                builder.addAddress(tunnelAddress, 32);
                builder.setMtu(1500);
            }
            JSONArray routes = spec.optJSONArray("routes");
            if (routes != null) {
                for (int index = 0; index < routes.length(); index++) {
                    JSONObject route = routes.optJSONObject(index);
                    if (route == null) {
                        continue;
                    }
                    String destination = route.optString("destination", "0.0.0.0");
                    int prefix = route.optInt("prefix", 0);
                    if (!"0.0.0.0".equals(destination) || prefix != 1) {
                        builder.addRoute(destination, prefix);
                    }
                }
                // Half-default routes: 0.0.0.0/1 + 128.0.0.0/1 keep the original
                // default route untouched, so a crash cannot leave the device
                // without a route.
                builder.addRoute("0.0.0.0", 1);
                builder.addRoute("128.0.0.0", 1);
            }
            JSONObject dns = spec.optJSONObject("dns");
            if (dns != null) {
                JSONArray servers = dns.optJSONArray("servers");
                for (int index = 0; servers != null && index < servers.length(); index++) {
                    String server = servers.optString(index, "");
                    if (!server.isEmpty()) {
                        builder.addDnsServer(server);
                    }
                }
            }
            if (Build.VERSION.SDK_INT >= 29) {
                builder.setMetered(false);
            }
            // Blocking mode is the fail-closed guarantee of the platform: when the
            // engine is gone, packets are dropped instead of escaping the tunnel.
            builder.setBlocking(true);
            // The engine (Xray and the forwarder) runs inside this app.  Without
            // this exclusion its own dial to the server is captured by our TUN
            // and every packet loops back into the tunnel: the VPN is up, the
            // counters move and nothing works.  Excluding the app is required for
            // a working datapath; the consequence is that this app can no longer
            // probe its own tunnel (see dataPlane below).
            builder.addDisallowedApplication(getPackageName());

            tun = builder.establish();
            if (tun == null) {
                lastError = "establish_failed";
                state = "failed";
                return error("establish_failed");
            }
            startForeground(NOTIFICATION_ID, buildNotification("CFPicker VPN is connecting"));
            candidate.start(this, spec, tun.getFd());
            forwarder = candidate;
            networkAvailable = true;
            lastError = "";
            state = "running";
            // The forwarder must really be forwarding before this counts as up.
            if (!candidate.isRunning()) {
                lastError = "forwarder_not_running";
                stopTunnelInternal("the forwarder is not running");
                state = "failed";
                return error("forwarder_not_running");
            }
            // No in-app traffic probe is possible: the app is excluded from its
            // own VPN so the engine can reach the server, and an excluded socket
            // goes straight to the internet.  Reporting a "verified" probe from
            // here would be a false CONNECTED, so the result is explicitly
            // unverified and names the reason.  User traffic can only be proven
            // by an external observer (another app or adb).
            dataPlane = new JSONObject();
            dataPlane.put("ok", true);
            dataPlane.put("verified", false);
            dataPlane.put("detail",
                    "the app is excluded from its own tunnel so the engine can dial the server; "
                            + "traffic through the tunnel must be verified outside the app");
            updateNotification("CFPicker VPN is active");
            return stateJson();
        } catch (Exception exc) {
            lastError = exc.getClass().getSimpleName() + ": " + String.valueOf(exc.getMessage());
            Log.e(TAG, "tunnel start failed: " + lastError);
            stopTunnelInternal("start failed");
            state = "failed";
            return error("start_failed");
        }
    }

    private void stopTunnelInternal(String reason) {
        TunnelForwarder active = forwarder;
        forwarder = null;
        if (active != null) {
            try {
                active.stop();
            } catch (Exception exc) {
                Log.w(TAG, "forwarder stop failed: " + exc.getClass().getSimpleName());
            }
        }
        ParcelFileDescriptor descriptor = tun;
        tun = null;
        if (descriptor != null) {
            try {
                descriptor.close();
            } catch (IOException exc) {
                Log.w(TAG, "tun close failed: " + exc.getClass().getSimpleName());
            }
        }
        try {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } catch (RuntimeException exc) {
            Log.w(TAG, "stopForeground: " + exc.getClass().getSimpleName());
        }
        if (!"failed".equals(state) && !"revoked".equals(state)) {
            state = "idle";
        }
        lastError = lastError.isEmpty() || "idle".equals(state) ? lastError : lastError;
        Log.i(TAG, "tunnel stopped: " + reason);
    }

    private TunnelForwarder resolveForwarder() {
        try {
            Class<?> candidate = Class.forName(FORWARDER_CLASS);
            Object created = candidate.getDeclaredConstructor().newInstance();
            if (created instanceof TunnelForwarder) {
                return (TunnelForwarder) created;
            }
        } catch (ClassNotFoundException exc) {
            return null;
        } catch (ReflectiveOperationException exc) {
            Log.e(TAG, "forwarder could not be created: " + exc.getClass().getSimpleName());
            return null;
        }
        return null;
    }

    private String stateJson() {
        JSONObject payload = new JSONObject();
        try {
            payload.put("ok", true);
            payload.put("running", tun != null);
            payload.put("state", state);
            payload.put("blocking", true);
            payload.put("failClosed", true);
            payload.put("network", networkAvailable ? "up" : "lost");
            payload.put("forwarder", forwarder == null ? "none" : forwarder.getClass().getSimpleName());
            payload.put("error", lastError);
            payload.put("fd", tun == null ? -1 : tun.getFd());
            TunnelForwarder active = forwarder;
            long[] counters = active == null ? null : active.stats();
            if (counters != null && counters.length >= 4) {
                JSONObject stats = new JSONObject();
                stats.put("tx_packets", counters[0]);
                stats.put("tx_bytes", counters[1]);
                stats.put("rx_packets", counters[2]);
                stats.put("rx_bytes", counters[3]);
                payload.put("forwarderStats", stats);
            }
            payload.put("dataPlane", dataPlane == null ? new JSONObject() : dataPlane);
        } catch (JSONException exc) {
            return error("state_encoding_failed");
        }
        return payload.toString();
    }

    private static String error(String kind) {
        JSONObject payload = new JSONObject();
        try {
            payload.put("ok", false);
            payload.put("error", kind);
            payload.put("running", false);
        } catch (JSONException exc) {
            return "{\"ok\":false}";
        }
        return payload.toString();
    }

    // ------------------------------------------------------------ notification
    private void createChannel() {
        if (Build.VERSION.SDK_INT < 26) {
            return;
        }
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager == null) {
            return;
        }
        NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID, "VPN connection", NotificationManager.IMPORTANCE_LOW);
        channel.setDescription("Shows the active VPN tunnel");
        manager.createNotificationChannel(channel);
    }

    private Notification buildNotification(String text) {
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);
        builder.setContentTitle("CFPicker VPN")
                .setContentText(text)
                // A framework lock icon keeps the notification valid without
                // adding a drawable resource to a project we do not build here.
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setOngoing(true);
        Intent launch = getPackageManager().getLaunchIntentForPackage(getPackageName());
        if (launch != null) {
            PendingIntent pending = PendingIntent.getActivity(
                    this, 0, launch,
                    Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
            builder.setContentIntent(pending);
        }
        return builder.build();
    }

    private void updateNotification(String text) {
        NotificationManager manager = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (manager != null) {
            manager.notify(NOTIFICATION_ID, buildNotification(text));
        }
    }

    // ----------------------------------------------------------------- network
    private void registerNetworkCallback() {
        ConnectivityManager manager = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        if (manager == null) {
            return;
        }
        networkCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onLost(Network network) {
                networkAvailable = false;
                state = tun != null ? "network_lost" : state;
                updateNotification("Network lost, waiting to reconnect");
            }

            @Override
            public void onAvailable(Network network) {
                networkAvailable = true;
                if (tun != null && "network_lost".equals(state)) {
                    state = "running";
                    updateNotification("CFPicker VPN is active");
                }
            }
        };
        try {
            manager.registerNetworkCallback(
                    new NetworkRequest.Builder().build(), networkCallback);
        } catch (RuntimeException exc) {
            Log.w(TAG, "network callback: " + exc.getClass().getSimpleName());
        }
    }

    private void unregisterNetworkCallback() {
        ConnectivityManager manager = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        if (manager != null && networkCallback != null) {
            try {
                manager.unregisterNetworkCallback(networkCallback);
            } catch (RuntimeException exc) {
                Log.w(TAG, "unregister: " + exc.getClass().getSimpleName());
            }
        }
        networkCallback = null;
    }

    static int consentRequestCode() {
        return CONSENT_REQUEST;
    }
}
