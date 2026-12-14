plugins {
    `kotlin-dsl`
}

repositories {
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
