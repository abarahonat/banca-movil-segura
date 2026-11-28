plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "gt.atitlan.movil"
    compileSdk = 35

    defaultConfig {
        applicationId = "gt.atitlan.movil"
        minSdk = 26
        targetSdk = 35
        versionCode = 20
        versionName = "2.0.0"
        buildConfigField("String", "GATEWAY", "\"https://api.atitlan.lab:8443\"")
        buildConfigField("String", "EMISOR", "\"https://api.atitlan.lab:8443/realms/atitlan\"")
    }

    flavorDimensions += "seguridad"
    productFlavors {
        // Línea base v1.0: reproduce los hallazgos del análisis estático (no se distribuye).
        // Se compila como vulnerableDebug (depurable y sin R8), tal como se publicaba la v1.0.
        create("vulnerable") {
            dimension = "seguridad"
            applicationIdSuffix = ".v1"
            versionName = "1.0.0-lab"
        }
        // Versión endurecida v2.0.
        create("segura") {
            dimension = "seguridad"
            manifestPlaceholders["appAuthRedirectScheme"] = "gt.atitlan.movil"
        }
    }

    signingConfigs {
        // Clave de publicación: en CI se genera un almacén efímero; en producción se custodia en un HSM/secreto
        // del pipeline y Google Play App Signing conserva la clave de firma final.
        create("publicacion") {
            System.getenv("FIRMA_KEYSTORE")?.let {
                storeFile = file(it)
                storePassword = System.getenv("FIRMA_CLAVE")
                keyAlias = "atitlan"
                keyPassword = System.getenv("FIRMA_CLAVE")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = if (System.getenv("FIRMA_KEYSTORE") != null) signingConfigs.getByName("publicacion")
                            else signingConfigs.getByName("debug")
        }
    }

    buildFeatures { buildConfig = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    lint {
        abortOnError = false
    }
}

// Se bloquean (y se auditan con SCA) las dependencias que viajan dentro del APK.
configurations.matching { it.name.endsWith("RuntimeClasspath") && !it.name.contains("UnitTest") && !it.name.contains("AndroidTest") }
    .configureEach { resolutionStrategy.activateDependencyLocking() }

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    "seguraImplementation"("net.openid:appauth:0.11.1")
    "seguraImplementation"("androidx.biometric:biometric:1.1.0")
}
