package com.webauthn4j.async.metadata;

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
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class MetadataBLOBBasedMetadataStatementAsyncRepositoryTest {

    @TempDir
    Path tempDir;

    @Test
    void find_by_aaguid_test() throws IOException, ExecutionException, InterruptedException {
        AAGUID aaguid = new AAGUID("9c835346-796b-4c27-8898-d6032f515cc5");
        Path blobPath = new File("src/test/resources/integration/component/blob.jwt").toPath();
        Path dstPath = tempDir.resolve("blob.jwt");
        Files.copy(blobPath, dstPath);
        LocalFileMetadataBLOBAsyncProvider metadataBLOBAsyncProvider = new LocalFileMetadataBLOBAsyncProvider(new ObjectConverter(), dstPath);
        MetadataBLOBBasedMetadataStatementAsyncRepository target = new MetadataBLOBBasedMetadataStatementAsyncRepository(metadataBLOBAsyncProvider);
        assertThat(target.find(aaguid).toCompletableFuture().get()).hasSize(1);
    }

    @Test
    void find_by_attestationCertificateKeyIdentifier_test() throws IOException, ExecutionException, InterruptedException {
        // YubiKey 5Ci (U2F, FIDO_CERTIFIED_L1)
        byte[] attestationCertificateKeyIdentifier = HexUtil.decode("bf7bcaa0d0c6187a8c6abbdd16a15640e7c7bde2");
        Path blobPath = new File("src/test/resources/integration/component/blob.jwt").toPath();
        Path dstPath = tempDir.resolve("blob.jwt");
        Files.copy(blobPath, dstPath);
        LocalFileMetadataBLOBAsyncProvider metadataBLOBAsyncProvider = new LocalFileMetadataBLOBAsyncProvider(new ObjectConverter(), dstPath);
        MetadataBLOBBasedMetadataStatementAsyncRepository target = new MetadataBLOBBasedMetadataStatementAsyncRepository(metadataBLOBAsyncProvider);
        assertThat(target.find(attestationCertificateKeyIdentifier).toCompletableFuture().get()).hasSize(1);
    }

    @Test
    void find_by_attestationCertificateKeyIdentifier_applies_status_reports_test() throws ExecutionException, InterruptedException {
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
        MetadataBLOBBasedMetadataStatementAsyncRepository target =
                new MetadataBLOBBasedMetadataStatementAsyncRepository(() -> CompletableFuture.completedFuture(metadataBLOB));

        when(statusReport.getStatus()).thenReturn(AuthenticatorStatus.FIDO_CERTIFIED_L1);
        assertThat(target.find(attestationCertificateKeyIdentifier).toCompletableFuture().get()).containsExactly(statement);
        when(statusReport.getStatus()).thenReturn(AuthenticatorStatus.NOT_FIDO_CERTIFIED);
        assertThat(target.find(attestationCertificateKeyIdentifier).toCompletableFuture().get()).isEmpty();
        when(statusReport.getStatus()).thenReturn(AuthenticatorStatus.REVOKED);
        assertThat(target.find(attestationCertificateKeyIdentifier).toCompletableFuture().get()).isEmpty();
        when(statusReport.getStatus()).thenReturn(AuthenticatorStatus.ATTESTATION_KEY_COMPROMISE);
        assertThat(target.find(attestationCertificateKeyIdentifier).toCompletableFuture().get()).isEmpty();
    }

    @Test
    void notFidoCertifiedAllowed_test() throws IOException, ExecutionException, InterruptedException {
        AAGUID aaguid = new AAGUID("3789da91-f943-46bc-95c3-50ea2012f03a");
        Path blobPath = new File("src/test/resources/integration/component/blob.jwt").toPath();
        Path dstPath = tempDir.resolve("blob.jwt");
        Files.copy(blobPath, dstPath);
        LocalFileMetadataBLOBAsyncProvider metadataBLOBAsyncProvider = new LocalFileMetadataBLOBAsyncProvider(new ObjectConverter(), dstPath);
        MetadataBLOBBasedMetadataStatementAsyncRepository target = new MetadataBLOBBasedMetadataStatementAsyncRepository(metadataBLOBAsyncProvider);
        target.setNotFidoCertifiedAllowed(false);
        assertThat(target.isNotFidoCertifiedAllowed()).isFalse();
        assertThat(target.find(aaguid).toCompletableFuture().get()).isEmpty();
        target.setNotFidoCertifiedAllowed(true);
        assertThat(target.find(aaguid).toCompletableFuture().get()).hasSize(1);
        assertThat(target.isNotFidoCertifiedAllowed()).isTrue();
    }

    @Test
    void selfAssertionSubmittedAllowed_test() throws IOException, ExecutionException, InterruptedException {
        AAGUID aaguid = new AAGUID("01d993d9-33d7-4db5-a7a9-7edc56ddfdb5");
        Path blobPath = new File("src/test/resources/integration/component/test-blob.jwt").toPath();
        Path dstPath = tempDir.resolve("blob.jwt");
        Files.copy(blobPath, dstPath);
        LocalFileMetadataBLOBAsyncProvider metadataBLOBAsyncProvider = new LocalFileMetadataBLOBAsyncProvider(new ObjectConverter(), dstPath);
        MetadataBLOBBasedMetadataStatementAsyncRepository target = new MetadataBLOBBasedMetadataStatementAsyncRepository(metadataBLOBAsyncProvider);

        target.setSelfAssertionSubmittedAllowed(false);
        assertThat(target.isSelfAssertionSubmittedAllowed()).isFalse();
        assertThat(target.find(aaguid).toCompletableFuture().get()).isEmpty();

        target.setSelfAssertionSubmittedAllowed(true);
        assertThat(target.find(aaguid).toCompletableFuture().get()).hasSize(1);
        assertThat(target.isSelfAssertionSubmittedAllowed()).isTrue();
    }


}