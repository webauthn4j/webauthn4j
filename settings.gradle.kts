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
// Loading the Quarkus 4 Gradle plugin requires a Java 21 or newer Gradle JVM.
if (JavaVersion.current().isCompatibleWith(JavaVersion.VERSION_21)) {
    include("integration-tests:quarkus-security-webauthn")
}
include("integration-tests:fido-mds-integration")
include("integration-tests:fido-integration-bdd")

rootProject.name = "webauthn4j"
