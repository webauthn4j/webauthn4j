plugins {
    `kotlin-dsl`
    `java-library`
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
        register("testWithSecurityProvider") {
            id = "com.webauthn4j.test-with-security-provider"
            implementationClass = "com.webauthn4j.gradle.TestWithSecurityProviderPlugin"
        }
    }
}

tasks.jar {
    manifest {
        attributes("Premain-Class" to "com.webauthn4j.gradle.agent.SecurityProviderAgent")
    }
}
