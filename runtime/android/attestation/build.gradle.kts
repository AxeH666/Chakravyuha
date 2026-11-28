plugins {
    application
    kotlin("jvm") version "2.2.0"
}

repositories {
    mavenCentral()
    google()
}

dependencies {
    implementation("com.android.keyattestation:keyattestation:0.4")
    implementation("com.google.code.gson:gson:2.11.0")
}

kotlin {
    jvmToolchain(21)
}

application {
    mainClass.set("org.chakravyuh.attestation.MainKt")
}
