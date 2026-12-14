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
        register("toolchainPinning") {
            id = "com.webauthn4j.toolchain-pinning"
            implementationClass = "com.webauthn4j.gradle.toolchain.ToolchainPinningPlugin"
        }
    }
}
