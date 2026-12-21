import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Release signing lives in app/keystore.properties (git-ignored); without it the
// release build stays unsigned instead of failing the whole configuration.
val keystoreFile = rootProject.file("keystore.properties")
val keystore = Properties().apply {
    if (keystoreFile.exists()) keystoreFile.inputStream().use { load(it) }
}

android {
    namespace = "com.dontpanicma.cfpicker"
    compileSdk = 37

    val f22 = (findProperty("f22") as String?)?.toBoolean() ?: false
    val defaultVersionCode = 61
    val defaultVersionName = "0.1.60"
    defaultConfig {
        // -Pf22=true builds the keypad phone variant for Qin F22: a separate
        // package, so it installs beside the normal Tunnel app.
        applicationId = if (f22) "com.dontpanicma.cfpicker.f22" else "com.dontpanicma.cfpicker"
        minSdk = 26
        targetSdk = 37
        // Cloud build can override them: gradle ... -PversionName=0.1.44 -PversionCode=45
        versionCode = (findProperty("versionCode") as String?)?.toInt() ?: defaultVersionCode
        versionName = (findProperty("versionName") as String?) ?: defaultVersionName
        buildConfigField("boolean", "F22_UI", f22.toString())
        manifestPlaceholders["appLabel"] = if (f22) "Tunnel F22" else "@string/app_name"
        resourceConfigurations += listOf("ru", "en")
        // One ABI per APK: the phone build stays arm64, the 32-bit TV box build
        // asks for armeabi-v7a with -Pabi=armeabi-v7a. Both native libraries
        // (Xray core and hev TUN) are already in jniLibs for these two ABIs.
        ndk { abiFilters += (findProperty("abi") as String?) ?: "arm64-v8a" }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    // The Xray core is packaged as a native library because Android only lets an
    // app execute files from that location; legacy packaging keeps it extracted.
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    signingConfigs {
        if (keystoreFile.exists()) {
            create("release") {
                storeFile = rootProject.file(keystore.getProperty("storeFile", "../cert.jks"))
                storePassword = keystore.getProperty("storePassword")
                keyAlias = keystore.getProperty("keyAlias")
                keyPassword = keystore.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
            if (keystoreFile.exists()) signingConfig = signingConfigs.getByName("release")
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2026.09.00")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.17.0")
    implementation("androidx.activity:activity-compose:1.12.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.10.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    // hev-socks5-tunnel JNI binding (TProxyStartService) — upstream 2.20.0 jar.
    implementation(files("libs/hev-htproxy.jar"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    // QR rendering for share links: encoder only, ~500 KB, no Android UI parts.
    implementation("com.google.zxing:core:3.5.3")
    // QR reading: camera preview plus on-device barcode recognition.
    implementation("androidx.camera:camera-camera2:1.4.2")
    implementation("androidx.camera:camera-lifecycle:1.4.2")
    implementation("androidx.camera:camera-view:1.4.2")
    implementation("com.google.mlkit:barcode-scanning:17.3.0")
    // TV home-screen channel and quick-launch tiles for the Google TV launcher.
    implementation("androidx.tvprovider:tvprovider:1.1.0")
    debugImplementation("androidx.compose.ui:ui-tooling")
    testImplementation("junit:junit:4.13.2")
}
