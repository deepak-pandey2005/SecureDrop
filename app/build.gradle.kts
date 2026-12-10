import org.jetbrains.compose.desktop.application.dsl.TargetFormat

plugins {
    alias(libs.plugins.kotlinMultiplatform)
    alias(libs.plugins.composeMultiplatform)
    alias(libs.plugins.composeCompiler)
    alias(libs.plugins.androidApplication) apply false
}

val enableAndroid = System.getenv("ANDROID_HOME") != null ||
    file("local.properties").exists() ||
    providers.gradleProperty("enableAndroid").orNull == "true"

if (enableAndroid) {
    apply(plugin = "com.android.application")
}

kotlin {
    if (enableAndroid) {
        androidTarget()
    }
    jvm("desktop")

    sourceSets {
        commonMain.dependencies {
            implementation(compose.runtime)
            implementation(compose.foundation)
            implementation(compose.material3)
            implementation(compose.materialIconsExtended)
            implementation(compose.ui)
            implementation(libs.kotlinx.coroutines.core)
        }
        val desktopMain by getting {
            dependencies {
                implementation(compose.desktop.currentOs)
                implementation(libs.kotlinx.coroutines.swing)
            }
        }
        if (enableAndroid) {
            val androidMain by getting {
                dependencies {
                    implementation(libs.androidx.activity.compose)
                }
            }
        }
    }
}

if (enableAndroid) {
    extensions.configure<com.android.build.api.dsl.ApplicationExtension> {
        namespace = "com.securedrop.app"
        compileSdk = 35

        defaultConfig {
            applicationId = "com.securedrop.app"
            minSdk = 26
            targetSdk = 35
            versionCode = 1
            versionName = "0.1.0"
        }

        compileOptions {
            sourceCompatibility = JavaVersion.VERSION_17
            targetCompatibility = JavaVersion.VERSION_17
        }
    }
}

compose.desktop {
    application {
        mainClass = "com.securedrop.app.MainKt"
        nativeDistributions {
            targetFormats(TargetFormat.AppImage, TargetFormat.Deb, TargetFormat.Msi, TargetFormat.Dmg)
            packageName = "SecureDrop"
            packageVersion = "0.1.0"
        }
    }
}
