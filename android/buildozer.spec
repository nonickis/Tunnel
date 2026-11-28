[app]
title = Cloudflare Picker
package.name = cloudflarepicker
package.domain = com.dontpanicma
source.dir = .
source.include_exts = py,png,jpg,json,txt
version = 0.1.0
requirements = python3,kivy==2.3.1,openssl,pyopenssl,android
orientation = portrait
fullscreen = 0
android.permissions = INTERNET, ACCESS_NETWORK_STATE, FOREGROUND_SERVICE, POST_NOTIFICATIONS
android.api = 34
android.minapi = 26
android.archs = arm64-v8a
android.allow_backup = False
android.accept_sdk_license = True

[app:android]
# Xray core is shipped per ABI, not downloaded at runtime.
android.add_libs_arm64_v8a = libs/arm64-v8a/*.so
android.add_assets = assets/xray

[buildozer]
log_level = 2
warn_on_root = 0
