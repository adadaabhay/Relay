plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    // Protobuf swap-in hook (once protoc + protobuf-gradle-plugin are enabled):
    // id("com.google.protobuf") version "0.9.4"
}

android {
    namespace = "dev.silentbridge"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.silentbridge"
        minSdk = 24
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0-g1"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // G7 Release signing template (env-var only — NEVER hardcode or commit signing keys/passwords).
    // signingConfigs {
    //     create("release") {
    //         val storePath = System.getenv("SILENTBRIDGE_KEYSTORE_PATH")
    //         if (!storePath.isNullOrBlank()) {
    //             storeFile = file(storePath)
    //             storePassword = System.getenv("SILENTBRIDGE_KEYSTORE_PASSWORD")
    //             keyAlias = System.getenv("SILENTBRIDGE_KEY_ALIAS")
    //             keyPassword = System.getenv("SILENTBRIDGE_KEY_PASSWORD")
    //         }
    //     }
    // }

    buildTypes {
        release {
            // Never sign with production keys during automated development gates.
            // Enable isMinifyEnabled = true + verify proguard-rules.pro before release candidate build.
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // signingConfig = signingConfigs.findByName("release")
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests.isReturnDefaultValues = false
        unitTests.all {
            // Allow VectorTest to resolve ../spec/vectors relative to repo root or android/app.
            it.systemProperty("silentbridge.repoRoot", rootDir.parentFile.absolutePath)
        }
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = false
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.activity.ktx)
    implementation(libs.kotlinx.coroutines.android)

    // G1 uses a self-contained bounded proto3 codec (dev.silentbridge.protocol.ProtoCodec)
    // with zero external protobuf runtime dependency. To swap in generated bindings later,
    // add protobuf-javalite here and point sourceSets to ../proto/bridge.proto.

    testImplementation(libs.junit)

    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.rules)
    androidTestImplementation(libs.androidx.test.core)
}
