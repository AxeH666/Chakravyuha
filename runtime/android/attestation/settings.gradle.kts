rootProject.name = "chakravyuh-android-attestation"

includeBuild(
    providers.gradleProperty("androidAttestationSource").get()
) {
    dependencySubstitution {
        substitute(module("com.android.keyattestation:keyattestation")).using(project(":"))
    }
}
