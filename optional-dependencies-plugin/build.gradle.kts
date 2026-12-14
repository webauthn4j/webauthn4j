plugins {
    `kotlin-dsl`
}

repositories {
    // Prefer Google's public mirror to avoid Maven Central consumption limits on shared CI egress.
    // Keep Maven Central as a fallback because the mirror is synchronized periodically and may lag new releases.
    maven {
        name = "GoogleMavenCentralMirror"
        url = uri("https://maven-central.storage-download.googleapis.com/maven2/")
    }
    mavenCentral()
}

gradlePlugin {
    plugins {
        register("optionalDependencies") {
            id = "com.webauthn4j.optional-dependencies"
            implementationClass = "com.webauthn4j.gradle.OptionalDependenciesPlugin"
        }
    }
}
