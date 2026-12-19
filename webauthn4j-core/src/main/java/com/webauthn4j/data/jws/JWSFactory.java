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

package com.webauthn4j.data.jws;

import com.webauthn4j.converter.util.ObjectConverter;
import com.webauthn4j.util.AssertUtil;
import com.webauthn4j.util.Base64UrlUtil;
import com.webauthn4j.util.SignatureUtil;
import org.jetbrains.annotations.NotNull;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.SignatureException;

public class JWSFactory {

    private static final String HEADER_MUST_NOT_BE_NULL = "header must not be null";
    private static final String PAYLOAD_MUST_NOT_BE_NULL = "payload must not be null";

    private final ObjectConverter objectConverter;

    public JWSFactory(@NotNull ObjectConverter objectConverter) {
        AssertUtil.notNull(objectConverter, "objectConverter must not be null");
        this.objectConverter = objectConverter;
    }

    public JWSFactory() {
        this(new ObjectConverter());
    }

    public <T> @NotNull JWS<T> create(@NotNull JWSHeader header, @NotNull T payload, @NotNull PrivateKey privateKey) {
        AssertUtil.notNull(header, HEADER_MUST_NOT_BE_NULL);
        AssertUtil.notNull(payload, PAYLOAD_MUST_NOT_BE_NULL);
        AssertUtil.notNull(privateKey, "privateKey must not be null");

        String headerString = Base64UrlUtil.encodeToString(objectConverter.getJsonMapper().writeValueAsString(header).getBytes(StandardCharsets.UTF_8));
        String payloadString = Base64UrlUtil.encodeToString(objectConverter.getJsonMapper().writeValueAsString(payload).getBytes(StandardCharsets.UTF_8));
        String signedData = headerString + "." + payloadString;
        if (header.getAlg() == null) {
            throw new IllegalArgumentException("alg must not be null");
        }
        Signature signatureInstance = SignatureUtil.createSignature(header.getAlg().toSignatureAlgorithm());
        try {
            signatureInstance.initSign(privateKey);
            signatureInstance.update(signedData.getBytes());
            byte[] rawSignature = signatureInstance.sign();
            byte[] jwsSignature;
            if (header.getAlg() == JWAIdentifier.ES256 || header.getAlg() == JWAIdentifier.ES384 || header.getAlg() == JWAIdentifier.ES512) {
                jwsSignature = JWSSignatureUtil.convertDerSignatureToJwsSignature(rawSignature, header.getAlg());
            }
            else {
                jwsSignature = rawSignature;
            }
            return new JWS<>(header, headerString, payload, payloadString, jwsSignature);
        } catch (InvalidKeyException | SignatureException e) {
            throw new IllegalArgumentException(e);
        }
    }

    public <T> @NotNull JWS<T> create(@NotNull JWSHeader header, @NotNull T payload, @NotNull byte[] signature) {
        AssertUtil.notNull(header, HEADER_MUST_NOT_BE_NULL);
        AssertUtil.notNull(payload, PAYLOAD_MUST_NOT_BE_NULL);
        AssertUtil.notNull(signature, "signature must not be null");

        String headerString = Base64UrlUtil.encodeToString(objectConverter.getJsonMapper().writeValueAsString(header).getBytes(StandardCharsets.UTF_8));
        String payloadString = Base64UrlUtil.encodeToString(objectConverter.getJsonMapper().writeValueAsString(payload).getBytes(StandardCharsets.UTF_8));
        return new JWS<>(header, headerString, payload, payloadString, signature);
    }

    public <T> @NotNull JWS<T> parse(@NotNull String value, @NotNull Class<T> payloadType) {
        AssertUtil.notNull(value, "value must not be null");
        AssertUtil.notNull(payloadType, "payloadType must not be null");

        String[] data = value.split("\\.");
        if (data.length != 3) {
            throw new IllegalArgumentException("JWS value is not divided by two period.");
        }
        String headerString = data[0];
        String payloadString = data[1];
        String signatureString = data[2];
        JWSHeader header = objectConverter.getJsonMapper().readValue(new String(Base64UrlUtil.decode(headerString), StandardCharsets.UTF_8), JWSHeader.class);
        T payload = objectConverter.getJsonMapper().readValue(new String(Base64UrlUtil.decode(payloadString), StandardCharsets.UTF_8), payloadType);
        byte[] signature = Base64UrlUtil.decode(signatureString);

        AssertUtil.notNull(header, HEADER_MUST_NOT_BE_NULL);
        AssertUtil.notNull(payload, PAYLOAD_MUST_NOT_BE_NULL);

        return new JWS<>(header, headerString, payload, payloadString, signature);
    }

}
