// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.sun.net.httpserver.HttpServer;
import io.grpc.Status;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Google's JWKS as {@link GoogleJwksKeySource} reads it, served from a local HTTP server (kernel#80). */
class GoogleJwksKeySourceTest {

    private final KeyPair key = GceIdentityTokens.newKeyPair();
    private final AtomicInteger fetches = new AtomicInteger();
    private final AtomicInteger status = new AtomicInteger(200);
    private final AtomicLong now = new AtomicLong(1_000_000);
    private HttpServer server;

    private GoogleJwksKeySource source() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/oauth2/v3/certs", exchange -> {
            fetches.incrementAndGet();
            byte[] body = jwks().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Cache-Control", "public, max-age=600, must-revalidate");
            exchange.sendResponseHeaders(status.get(), body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        return new GoogleJwksKeySource(
                URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/oauth2/v3/certs"),
                HttpClient.newHttpClient(), now::get);
    }

    private String jwks() {
        RSAPublicKey rsa = (RSAPublicKey) key.getPublic();
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        return "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"" + GceIdentityTokens.KID
                + "\",\"n\":\"" + b64.encodeToString(rsa.getModulus().toByteArray())
                + "\",\"e\":\"" + b64.encodeToString(rsa.getPublicExponent().toByteArray()) + "\"}]}";
    }

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void readsGooglesKeys_andCachesThemForMaxAge() throws Exception {
        GoogleJwksKeySource source = source();

        assertEquals(key.getPublic(), source.key(GceIdentityTokens.KID));
        assertEquals(key.getPublic(), source.key(GceIdentityTokens.KID));
        assertEquals(1, fetches.get());

        now.addAndGet(601);
        assertEquals(key.getPublic(), source.key(GceIdentityTokens.KID));
        assertEquals(2, fetches.get());
    }

    @Test
    void unknownKid_refetchesAtMostEveryThirtySeconds() throws Exception {
        GoogleJwksKeySource source = source();
        source.key(GceIdentityTokens.KID);

        // Within thirty seconds of the last fetch, an unknown kid is unknown.
        assertNull(source.key("rotated-in"));
        assertEquals(1, fetches.get());

        now.addAndGet(GoogleJwksKeySource.MIN_REFETCH_SECONDS);
        assertNull(source.key("rotated-in"));
        assertNull(source.key("rotated-in"));
        assertEquals(2, fetches.get());
    }

    @Test
    void googleDown_keepsTheLastSet_butWithNoneIsUnavailable() throws Exception {
        GoogleJwksKeySource source = source();
        status.set(503);

        GceIdentityTokenVerifier.VerificationException e = assertThrows(
                GceIdentityTokenVerifier.VerificationException.class, () -> source.key(GceIdentityTokens.KID));
        assertEquals(Status.Code.UNAVAILABLE, e.status().getCode());

        status.set(200);
        now.addAndGet(GoogleJwksKeySource.MIN_REFETCH_SECONDS);
        assertEquals(key.getPublic(), source.key(GceIdentityTokens.KID));

        status.set(503);
        now.addAndGet(601);
        assertEquals(key.getPublic(), source.key(GceIdentityTokens.KID));
    }
}
