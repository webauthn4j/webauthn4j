package com.webauthn4j.async.metadata;

import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.metadata.CertPathCheckContext;
import com.webauthn4j.metadata.HttpClient;
import com.webauthn4j.metadata.exception.MDSException;
import com.webauthn4j.util.CertificateUtil;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.security.cert.TrustAnchor;
import java.util.Collections;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicReference;

import static java.net.HttpURLConnection.HTTP_OK;
import static java.net.HttpURLConnection.HTTP_UNAVAILABLE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class FidoMDS3MetadataBLOBAsyncProviderTest {

    @Test
    void provide_fails_with_MDSException_when_http_status_is_not_ok_test() throws IOException {
        InputStream body = mock(InputStream.class);
        FidoMDS3MetadataBLOBAsyncProvider target = createProvider(HTTP_UNAVAILABLE, body);

        assertThatThrownBy(() -> target.provide().toCompletableFuture().join())
                .isInstanceOf(CompletionException.class)
                .hasCauseInstanceOf(MDSException.class)
                .hasRootCauseMessage("failed to fetch " + FidoMDS3MetadataBLOBAsyncProvider.DEFAULT_BLOB_ENDPOINT + ": HTTP 503");

        verify(body, never()).readAllBytes();
        verify(body).close();
    }

    @Test
    void provide_fails_with_MDSException_when_response_body_cannot_be_read_test() throws IOException {
        InputStream body = mock(InputStream.class);
        when(body.readAllBytes()).thenThrow(new IOException("response interrupted"));
        FidoMDS3MetadataBLOBAsyncProvider target = createProvider(HTTP_OK, body);

        assertThatThrownBy(() -> target.provide().toCompletableFuture().join())
                .isInstanceOf(CompletionException.class)
                .hasCauseInstanceOf(MDSException.class)
                .hasRootCauseMessage("response interrupted");

        verify(body).close();
    }

    @Test
    void provide_parses_and_closes_http_ok_response_test() throws IOException {
        InputStream body = mock(InputStream.class);
        when(body.readAllBytes()).thenReturn(Files.readAllBytes(Path.of("src/test/resources/integration/component/blob.jwt")));
        FidoMDS3MetadataBLOBAsyncProvider target = createProvider(HTTP_OK, body);
        target.setCertPathAsyncValidator(context -> CompletableFuture.completedFuture(null));

        assertThat(target.provide().toCompletableFuture().join().getPayload().getNo()).isEqualTo(9);
        verify(body).close();
    }

    @Test
    void certPathValidation_is_executed_on_the_default_executor_test() {
        FidoMDS3MetadataBLOBAsyncProvider target = new FidoMDS3MetadataBLOBAsyncProvider(
                new ObjectConverter(),
                FidoMDS3MetadataBLOBAsyncProvider.DEFAULT_BLOB_ENDPOINT,
                mock(HttpAsyncClient.class),
                Collections.emptySet());
        CertPathCheckContext context = mock(CertPathCheckContext.class);
        when(context.getCertPath()).thenReturn(CertificateUtil.generateCertPath(Collections.emptyList()));
        when(context.getTrustAnchors()).thenReturn(Collections.singleton(new TrustAnchor(mock(X509Certificate.class), null)));
        when(context.isRevocationCheckEnabled()).thenReturn(false);

        CompletionStage<Void> result = target.getCertPathAsyncValidator().check(context);

        assertThatThrownBy(() -> result.toCompletableFuture().join())
                .isInstanceOf(CompletionException.class);
    }

    @Test
    void certPathValidation_is_delegated_to_the_configured_executor_test() {
        AtomicReference<Runnable> submittedTask = new AtomicReference<>();
        Executor executor = submittedTask::set;
        FidoMDS3MetadataBLOBAsyncProvider target = new FidoMDS3MetadataBLOBAsyncProvider(
                new ObjectConverter(),
                FidoMDS3MetadataBLOBAsyncProvider.DEFAULT_BLOB_ENDPOINT,
                mock(HttpAsyncClient.class),
                Collections.<TrustAnchor>emptySet(),
                executor);

        CompletionStage<Void> result = target.getCertPathAsyncValidator().check(mock(CertPathCheckContext.class));

        assertThat(submittedTask.get()).isNotNull();
        assertThat(result.toCompletableFuture()).isNotDone();
    }

    private FidoMDS3MetadataBLOBAsyncProvider createProvider(int statusCode, InputStream body) {
        HttpAsyncClient httpClient = uri -> CompletableFuture.completedFuture(new HttpClient.Response(statusCode, body));
        return new FidoMDS3MetadataBLOBAsyncProvider(
                new ObjectConverter(), FidoMDS3MetadataBLOBAsyncProvider.DEFAULT_BLOB_ENDPOINT, httpClient, Collections.emptySet());
    }
}
