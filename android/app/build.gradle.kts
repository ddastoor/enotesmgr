plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
    id("com.google.devtools.ksp")
}

android {
    namespace = "com.ddastoor.enotesmgr"
    compileSdk = 35

    val ciVersionCode = System.getenv("ENOTESMGR_VERSION_CODE")
        ?.trim()
        ?.toIntOrNull()
        ?.takeIf { it >= 1 }
        ?: 1
    val ciVersionName = System.getenv("ENOTESMGR_VERSION_NAME")
        ?.trim()
        ?.takeIf { it.isNotEmpty() }
        ?: "1.0.0"

    defaultConfig {
        applicationId = "com.ddastoor.enotesmgr"
        minSdk = 26
        targetSdk = 35
        versionCode = ciVersionCode
        versionName = ciVersionName

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
        }
    }

    val releaseKeystorePath = System.getenv("ENOTESMGR_KEYSTORE_PATH")?.trim().orEmpty()
    val releaseKeystorePassword = System.getenv("ENOTESMGR_KEYSTORE_PASSWORD")
    val releaseKeyAlias = System.getenv("ENOTESMGR_KEY_ALIAS")?.trim()
    val releaseKeyPassword = System.getenv("ENOTESMGR_KEY_PASSWORD")

    if (releaseKeystorePath.isNotEmpty()) {
        val keystoreFile = file(releaseKeystorePath)
        if (!keystoreFile.isFile) {
            throw org.gradle.api.GradleException(
                "Release signing requested via ENOTESMGR_KEYSTORE_PATH, but file does not exist: $releaseKeystorePath"
            )
        }
        val missingSigningVars = buildList {
            if (releaseKeystorePassword.isNullOrBlank()) add("ENOTESMGR_KEYSTORE_PASSWORD")
            if (releaseKeyAlias.isNullOrBlank()) add("ENOTESMGR_KEY_ALIAS")
            if (releaseKeyPassword.isNullOrBlank()) add("ENOTESMGR_KEY_PASSWORD")
        }
        if (missingSigningVars.isNotEmpty()) {
            throw org.gradle.api.GradleException(
                "Release signing requested via ENOTESMGR_KEYSTORE_PATH, but required environment variables are missing: ${missingSigningVars.joinToString(", ")}"
            )
        }
    }

    val hasReleaseSigning = releaseKeystorePath.isNotEmpty() &&
        file(releaseKeystorePath).isFile &&
        !releaseKeystorePassword.isNullOrBlank() &&
        !releaseKeyAlias.isNullOrBlank() &&
        !releaseKeyPassword.isNullOrBlank()

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseKeystorePath)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all {
                it.maxHeapSize = "2g"
                it.systemProperty(
                    "robolectric.dependency.repo.url",
                    "https://maven-central.storage-download.googleapis.com/maven2/",
                )
                it.systemProperty("robolectric.dependency.repo.id", "gcs-maven-central")
            }
        }
    }
}

dependencies {
    val lifecycleVersion = "2.8.7"
    val roomVersion = "2.7.1"
    val coroutinesVersion = "1.10.1"
    val okhttpVersion = "4.12.0"
    val composeBom = platform("androidx.compose:compose-bom:2025.02.00")

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:$lifecycleVersion")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:$lifecycleVersion")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:$lifecycleVersion")
    implementation("androidx.lifecycle:lifecycle-process:$lifecycleVersion")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.fragment:fragment-ktx:1.8.6")

    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("androidx.navigation:navigation-compose:2.8.9")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.autofill:autofill:1.1.0")
    implementation("androidx.credentials:credentials:1.5.0")
    implementation("androidx.work:work-runtime-ktx:2.10.0")
    implementation("com.google.zxing:core:3.5.3")
    implementation("com.google.android.gms:play-services-auth:21.3.0")
    implementation("com.google.android.gms:play-services-mlkit-text-recognition:19.0.1")

    implementation("com.goterl:lazysodium-android:5.2.0") {
        exclude(group = "net.java.dev.jna", module = "jna")
    }
    implementation("net.java.dev.jna:jna:5.17.0@aar")

    implementation("androidx.room:room-runtime:$roomVersion")
    implementation("androidx.room:room-ktx:$roomVersion")
    ksp("androidx.room:room-compiler:$roomVersion")

    implementation("com.squareup.okhttp3:okhttp:$okhttpVersion")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:$coroutinesVersion")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:$coroutinesVersion")
    testImplementation("com.squareup.okhttp3:mockwebserver:$okhttpVersion")
    testImplementation("com.goterl:lazysodium-java:5.2.0")
    testImplementation("net.java.dev.jna:jna:5.17.0")
    testImplementation(composeBom)
    testImplementation("androidx.compose.ui:ui-test-junit4")
    testImplementation("org.robolectric:robolectric:4.14.1")

    debugImplementation("androidx.compose.ui:ui-tooling")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
