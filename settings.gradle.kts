pluginManagement {
    repositories {
        google()
        // code154 build infra: mavenCentral rate-limits this sandbox (HTTP 429)
        // on the plugin classpath too (AGP transitive deps) — Aliyun mirror
        // first, exactly like dependencyResolutionManagement below.
        maven { url = uri("https://maven.aliyun.com/repository/public") }
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // v97+: the patched -otared3 builds (OtaredCredsHook in openvpn,
        // RemoteCallbackList fix in basevpnprotocols) live in a repo-local
        // maven layout — they are NOT on mavenCentral. Restored from the
        // v134 tree after the second sandbox recycle wiped settings.
        maven { url = uri("$rootDir/local-maven") }
        google()
        // v135: mavenCentral rate-limits this sandbox (HTTP 429) — Aliyun's
        // public mirror serves the same artifacts (v135 test run needed the
        // Robolectric nativeruntime jar it could not fetch).
        maven { url = uri("https://maven.aliyun.com/repository/public") }
        mavenCentral()
    }
}

rootProject.name = "OtaredVPN"
include(":app")
include(":core")
