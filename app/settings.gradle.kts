pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "cfpicker"
include(":mobile")
// Separate APK for the MTS wap-proxy chain; it shares the native core and the
// hev forwarder with :mobile but has no code of its own in common with it.
include(":mts")
