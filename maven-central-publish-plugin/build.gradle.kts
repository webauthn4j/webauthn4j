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

dependencies {
    implementation(libs.jackson.databind)

    testImplementation(libs.junit.jupiter)
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testImplementation(libs.assertj.core)
    testImplementation(libs.mockwebserver)
}

tasks.test {
    useJUnitPlatform()
}


gradlePlugin {
    plugins {
        register("mavenCentralPublish") {
            id = "net.sharplab.maven-central-publish"
            implementationClass = "net.sharplab.gradle.mavencentral.MavenCentralPublishPlugin"
        }
    }
}
