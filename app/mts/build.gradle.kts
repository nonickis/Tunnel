import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Same release signing as :mobile; without the file the build stays unsigned.
val keystoreFile = rootProject.file("keystore.properties")
val keystore = Properties().apply {
    if (keystoreFile.exists()) keystoreFile.inputStream().use { load(it) }
}

android {
    namespace = "com.dontpanicma.wap"
    compileSdk = 37

    val f22 = (findProperty("f22") as String?)?.toBoolean() ?: false
    defaultConfig {
        // -Pf22=true builds the Qin F22 keypad variant in its own package,
        // so it installs beside the normal WAP Tunnel app.
        applicationId = if (f22) "com.dontpanicma.wap.f22" else "com.dontpanicma.wap"
        minSdk = 26
        targetSdk = 37
        versionCode = (findProperty("versionCode") as String?)?.toInt() ?: 6
        versionName = (findProperty("versionName") as String?) ?: "1.0.0"
        buildConfigField("boolean", "F22_UI", f22.toString())
        manifestPlaceholders["appLabel"] = if (f22) "WAP Tunnel F22" else "WAP Tunnel"
        resourceConfigurations += listOf("ru", "en")
        // Same two ABIs as :mobile, chosen the same way: -Pabi=armeabi-v7a for TV.
        ndk { abiFilters += (findProperty("abi") as String?) ?: "arm64-v8a" }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    // The Xray core and the hev forwarder are shared with :mobile instead of
    // being copied, so there is one copy of each native library in the repo.
    sourceSets.getByName("main") {
        jniLibs.srcDir("../mobile/src/main/jniLibs")
    }

    // Both native libraries are executables: legacy packaging keeps them on
    // disk, which is the only place Android lets a process start a file.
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
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2026.09.00")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.17.0")
    implementation("androidx.activity:activity-compose:1.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    // hev-socks5-tunnel JNI binding (TProxyStartService), the same jar :mobile uses.
    implementation(files("../mobile/libs/hev-htproxy.jar"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    debugImplementation("androidx.compose.ui:ui-tooling")
}
