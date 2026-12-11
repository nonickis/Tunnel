[app]
title = Cloudflare Picker
package.name = cloudflarepicker
package.domain = com.dontpanicma
source.dir = .
source.include_exts = py,png,jpg,json,txt
version = 0.1.0
# certifi ships a Mozilla CA bundle inside site-packages: Android's OpenSSL has
# no system CA store, and source_update.py uses it for strict HTTPS checks.
requirements = python3,kivy==2.3.1,openssl,pyopenssl,certifi,paramiko,cryptography,android
orientation = portrait
fullscreen = 0
android.permissions = INTERNET, ACCESS_NETWORK_STATE, FOREGROUND_SERVICE, FOREGROUND_SERVICE_SPECIAL_USE, POST_NOTIFICATIONS
android.api = 34
android.minapi = 26
android.archs = arm64-v8a
android.allow_backup = False
android.accept_sdk_license = True

[app:android]
# Xray core and the TUN forwarder are shipped per ABI, not downloaded at runtime.
# libs/arm64-v8a/ contains libhev-socks5-tunnel.so (hev-socks5-tunnel 2.20.0).
android.add_libs_arm64_v8a = libs/arm64-v8a/*.so
# hev.htproxy.TProxyService — the JNI binding shipped in the upstream AAR.
# Fetched (pinned + sha256) by tools/fetch_vpn_forwarder.py --android.
android.add_jars = libs/hev-htproxy.jar
android.add_assets = assets/xray
# Native VPN module of the Unified VPN Engine (Java, compiled by p4a's Gradle).
# The VpnService declaration lives in native/AndroidManifest.vpn.xml and has to
# be merged into the generated AndroidManifest.xml after p4a creates it: p4a has
# no XML merge step. See android/README.md, section "VPN engine".
android.add_src = native/java

[buildozer]
log_level = 2
warn_on_root = 0
