plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.chaquopy)
}

// Repository root: the app runs the repo's own lbc/ package (no copy is kept in android/).
val repoRoot: File = rootProject.projectDir.parentFile
val codec2Out: File = rootProject.file("codec2/build/jniLibs")
val appAbis = listOf("arm64-v8a", "x86_64")   // Chaquopy ships Python 3.13 for 64-bit ABIs only

// Version comes from the repo's pyproject.toml, so the APK always matches the release tag.
// versionCode = major*10000 + minor*100 + patch (must grow for Android to accept an update).
val lbcVersion: String = Regex("^version\\s*=\\s*\"([^\"]+)\"", RegexOption.MULTILINE)
    .find(File(repoRoot, "pyproject.toml").readText())?.groupValues?.get(1) ?: "0.0.0"
val lbcVersionCode: Int = (lbcVersion.split(".").map { it.takeWhile(Char::isDigit).toIntOrNull() ?: 0 } +
    listOf(0, 0, 0)).take(3).let { (a, b, c) -> a * 10000 + b * 100 + c }

// Release signing: only when the keystore is provided through the environment (CI secrets or a
// local export), never from a file in the repo. Without it, assembleRelease yields an unsigned APK.
val signingStoreFile: String? = System.getenv("LBC_SIGNING_STORE_FILE")

android {
    namespace = "fi.lbc.app"
    compileSdk {
        version = release(37)
    }
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "fi.lbc.app"
        minSdk = 26
        targetSdk = 37
        versionCode = lbcVersionCode
        versionName = lbcVersion
        ndk {
            abiFilters += appAbis
        }
    }

    signingConfigs {
        if (signingStoreFile != null) {
            create("release") {
                storeFile = file(signingStoreFile)
                storeType = "pkcs12"
                storePassword = System.getenv("LBC_SIGNING_PASSWORD")
                keyAlias = System.getenv("LBC_SIGNING_KEY_ALIAS") ?: "lbc"
                keyPassword = System.getenv("LBC_SIGNING_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.findByName("release")
            optimization {
                enable = false
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets.getByName("main") {
        jniLibs.directories.add(codec2Out.path)   // libcodec2.so from codec2/build.sh
    }
    packaging {
        jniLibs {
            // Extract .so files to nativeLibraryDir so LBC_CODEC2_LIB can be a plain path.
            useLegacyPackaging = true
        }
    }
}

chaquopy {
    defaultConfig {
        version = "3.13"
        // buildPython must be 3.13 too: found as python3.13 on PATH, or set
        // -Plbc.buildPython=/path/to/python3.13 (or LBC_BUILD_PYTHON).
        (findProperty("lbc.buildPython") as String? ?: System.getenv("LBC_BUILD_PYTHON"))
            ?.let { buildPython(it) }
        pip {
            install("-r", "requirements.txt")   // pinned; see the comments in that file
        }
    }
    sourceSets {
        getByName("main") {
            // src/main/python (entry module, vendored msgpack) + the repo's lbc package.
            srcDir(repoRoot.path)
            include("lbc_android.py", "msgpack/**", "lbc/**")
            exclude("**/__pycache__/**", "**/*.pyc")
        }
    }
}

// Build libcodec2.so with the NDK (downloads + sha256-verifies the codec2 1.2.0 source once).
val buildCodec2 by tasks.registering(Exec::class) {
    description = "Cross-compiles libcodec2.so for ${appAbis.joinToString()}"
    val script = rootProject.file("codec2/build.sh")
    inputs.file(script)
    outputs.files(appAbis.map { File(codec2Out, "$it/libcodec2.so") })
    commandLine(listOf("bash", script.path, codec2Out.path) + appAbis)
}
tasks.named("preBuild") { dependsOn(buildCodec2) }

dependencies {
    implementation(libs.androidx.activity)
    implementation(libs.androidx.core.ktx)
}
