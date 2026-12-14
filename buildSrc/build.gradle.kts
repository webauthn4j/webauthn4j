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

kotlin {

}
