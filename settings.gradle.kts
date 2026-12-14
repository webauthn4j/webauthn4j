/*
 * Copyright 2018 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

pluginManagement {
    repositories {
        // Prefer Google's public mirror to avoid Maven Central consumption limits on shared CI egress.
        // Keep Maven Central as a fallback because the mirror is synchronized periodically and may lag new releases.
        maven {
            name = "GoogleMavenCentralMirror"
            url = uri("https://maven-central.storage-download.googleapis.com/maven2/")
        }
        mavenCentral()
        gradlePluginPortal()
    }
    includeBuild("maven-central-publish-plugin")
    includeBuild("optional-dependencies-plugin")
    includeBuild("toolchain-pinning-plugin")
    includeBuild("test-with-security-provider-plugin")
}

plugins {
    id("com.webauthn4j.toolchain-pinning")
}

toolchainPinning {
    toolchainJdkVersion = providers.gradleProperty("toolchainJdkVersion")
}

include("webauthn4j-core")
include("webauthn4j-core-async")
include("webauthn4j-metadata")
include("webauthn4j-metadata-async")
include("webauthn4j-appattest")
include("webauthn4j-test")
include("webauthn4j-util")
include("integration-tests:spring-security-passkeys")
include("integration-tests:webauthn4j-spring-security")
include("integration-tests:quarkus-security-webauthn")
include("integration-tests:fido-mds-integration")
include("integration-tests:fido-integration-bdd")

rootProject.name = "webauthn4j"
