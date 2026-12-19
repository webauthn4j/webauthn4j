/*
 * Copyright 2002-2018 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.webauthn4j.metadata;

import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.data.AuthenticatorAttestationType;
import com.webauthn4j.data.attestation.authenticator.AAGUID;
import com.webauthn4j.metadata.data.MetadataBLOB;
import com.webauthn4j.metadata.data.MetadataBLOBPayloadEntry;
import com.webauthn4j.metadata.data.statement.MetadataStatement;
import com.webauthn4j.metadata.data.toc.AuthenticatorStatus;
import com.webauthn4j.metadata.data.toc.StatusReport;
import com.webauthn4j.util.HexUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class MetadataBLOBBasedMetadataStatementRepositoryTest {

    @TempDir
    Path tempDir;

    @Test
    void find_by_aaguid_test() throws IOException {
        AAGUID aaguid = new AAGUID("9c835346-796b-4c27-8898-d6032f515cc5");
        Path blobPath = new File("src/test/resources/integration/component/blob.jwt").toPath();
        Path dstPath = tempDir.resolve("blob.jwt");
        Files.copy(blobPath, dstPath);
        LocalFileMetadataBLOBProvider metadataBLOBProvider = new LocalFileMetadataBLOBProvider(new ObjectConverter(), dstPath);
        MetadataBLOBBasedMetadataStatementRepository target = new MetadataBLOBBasedMetadataStatementRepository(metadataBLOBProvider);
        assertThat(target.find(aaguid)).hasSize(1);
    }

    @Test
    void find_by_attestationCertificateKeyIdentifier_test() throws IOException {
        // YubiKey 5Ci (U2F, FIDO_CERTIFIED_L1)
        byte[] attestationCertificateKeyIdentifier = HexUtil.decode("bf7bcaa0d0c6187a8c6abbdd16a15640e7c7bde2");
        Path blobPath = new File("src/test/resources/integration/component/blob.jwt").toPath();
        Path dstPath = tempDir.resolve("blob.jwt");
        Files.copy(blobPath, dstPath);
        LocalFileMetadataBLOBProvider metadataBLOBProvider = new LocalFileMetadataBLOBProvider(new ObjectConverter(), dstPath);
        MetadataBLOBBasedMetadataStatementRepository target = new MetadataBLOBBasedMetadataStatementRepository(metadataBLOBProvider);
        assertThat(target.find(attestationCertificateKeyIdentifier)).hasSize(1);
    }

    @Test
    void find_by_attestationCertificateKeyIdentifier_applies_status_reports_test() {
        String identifier = "0123456789abcdef0123456789abcdef01234567";
        byte[] attestationCertificateKeyIdentifier = HexUtil.decode(identifier);
        MetadataStatement statement = mock(MetadataStatement.class);
        when(statement.getAttestationCertificateKeyIdentifiers()).thenReturn(List.of(identifier));
        when(statement.getAttestationTypes()).thenReturn(List.of(AuthenticatorAttestationType.BASIC_FULL));

        StatusReport statusReport = mock(StatusReport.class);
        MetadataBLOBPayloadEntry entry = mock(MetadataBLOBPayloadEntry.class);
        when(entry.getMetadataStatement()).thenReturn(statement);
        when(entry.getStatusReports()).thenReturn(List.of(statusReport));
        MetadataBLOB metadataBLOB = mock(MetadataBLOB.class, RETURNS_DEEP_STUBS);
        when(metadataBLOB.getPayload().getEntries()).thenReturn(List.of(entry));
        MetadataBLOBBasedMetadataStatementRepository target = new MetadataBLOBBasedMetadataStatementRepository(() -> metadataBLOB);

        when(statusReport.getStatus()).thenReturn(AuthenticatorStatus.FIDO_CERTIFIED_L1);
        assertThat(target.find(attestationCertificateKeyIdentifier)).containsExactly(statement);
        when(statusReport.getStatus()).thenReturn(AuthenticatorStatus.NOT_FIDO_CERTIFIED);
        assertThat(target.find(attestationCertificateKeyIdentifier)).isEmpty();
        when(statusReport.getStatus()).thenReturn(AuthenticatorStatus.REVOKED);
        assertThat(target.find(attestationCertificateKeyIdentifier)).isEmpty();
        when(statusReport.getStatus()).thenReturn(AuthenticatorStatus.ATTESTATION_KEY_COMPROMISE);
        assertThat(target.find(attestationCertificateKeyIdentifier)).isEmpty();
    }

    @Test
    void notFidoCertifiedAllowed_test() throws IOException {
        AAGUID aaguid = new AAGUID("3789da91-f943-46bc-95c3-50ea2012f03a");
        Path blobPath = new File("src/test/resources/integration/component/blob.jwt").toPath();
        Path dstPath = tempDir.resolve("blob.jwt");
        Files.copy(blobPath, dstPath);
        LocalFileMetadataBLOBProvider metadataBLOBProvider = new LocalFileMetadataBLOBProvider(new ObjectConverter(), dstPath);
        MetadataBLOBBasedMetadataStatementRepository target = new MetadataBLOBBasedMetadataStatementRepository(metadataBLOBProvider);
        target.setNotFidoCertifiedAllowed(false);
        assertThat(target.isNotFidoCertifiedAllowed()).isFalse();
        assertThat(target.find(aaguid)).isEmpty();
        target.setNotFidoCertifiedAllowed(true);
        assertThat(target.find(aaguid)).hasSize(1);
        assertThat(target.isNotFidoCertifiedAllowed()).isTrue();
    }

    @Test
    void selfAssertionSubmittedAllowed_test() throws IOException {
        AAGUID aaguid = new AAGUID("01d993d9-33d7-4db5-a7a9-7edc56ddfdb5");
        Path blobPath = new File("src/test/resources/integration/component/test-blob.jwt").toPath();
        Path dstPath = tempDir.resolve("blob.jwt");
        Files.copy(blobPath, dstPath);
        LocalFileMetadataBLOBProvider metadataBLOBProvider = new LocalFileMetadataBLOBProvider(new ObjectConverter(), dstPath);
        MetadataBLOBBasedMetadataStatementRepository target = new MetadataBLOBBasedMetadataStatementRepository(metadataBLOBProvider);

        target.setSelfAssertionSubmittedAllowed(false);
        assertThat(target.isSelfAssertionSubmittedAllowed()).isFalse();
        assertThat(target.find(aaguid)).isEmpty();

        target.setSelfAssertionSubmittedAllowed(true);
        assertThat(target.find(aaguid)).hasSize(1);
        assertThat(target.isSelfAssertionSubmittedAllowed()).isTrue();
    }
}