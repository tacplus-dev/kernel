// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.httpclient.TypedClient;
import com.github.tacplusdev.kernel.model.types.sys.httpclient.Httpclient.HttpClientConfig;
import com.github.tacplusdev.kernel.model.types.sys.x509.X509.X509Cert;
import com.sun.net.httpserver.HttpServer;
import io.grpc.Status;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
                new TypedClient(GoogleJwksKeySource.googleConfig()), now::get);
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
    void trustsExactlyGoogleTrustServicesRoots() throws Exception {
        // google-jwks-roots.pem: GTS Root R1 to R4 and GS Root R4, the roots Google's issuing CAs
        // chain to (the file says why). A root added or dropped must be a deliberate change here.
        Set<String> pinned = Set.of(
                "d947432abde7b7fa90fc2e6b59101b1280e0e1c7e4e40fa3c6887fff57a7f4cf", // GTS Root R1
                "8d25cd97229dbf70356bda4eb3cc734031e24cf00fafcfd32dc76eb5841c7ea8", // GTS Root R2
                "34d8a73ee208d9bcdb0d956520934b4e40e69482596e8b6f73c8426b010a6f48", // GTS Root R3
                "349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d", // GTS Root R4
                "b085d70b964f191a73e4af0d54ae7a0e07aafdaf9b71dd0862138ab7325a24a2"); // GS Root R4
        HttpClientConfig config = GoogleJwksKeySource.googleConfig();
        assertEquals(1, config.getRootCertsCount());
        assertFalse(config.getPubDefaultCerts(), "Google's JWKS must not trust the fleet's public roots");
        byte[] pem = Base64.getUrlDecoder().decode(config.getRootCerts(0).getBase64());
        try (InputStream in = GoogleJwksKeySource.class.getResourceAsStream(GoogleJwksKeySource.GOOGLE_ROOTS)) {
            assertEquals(new String(in.readAllBytes(), StandardCharsets.US_ASCII), new String(pem, StandardCharsets.US_ASCII));
        }
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        Set<String> roots = CertificateFactory.getInstance("X.509")
                .generateCertificates(new java.io.ByteArrayInputStream(pem)).stream()
                .map(c -> {
                    try {
                        return HexFormat.of().formatHex(sha256.digest(c.getEncoded()));
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                })
                .collect(Collectors.toSet());
        assertEquals(pinned, roots);
    }

    @Test
    void refusesAServerWhoseCaIsNotOneOfGooglesRoots() throws Exception {
        TestPki.Ca impostor = TestPki.Ca.create("impostor-ca");
        try (var https = new TestPki.Server(impostor, "/oauth2/v3/certs", exchange -> {
            fetches.incrementAndGet();
            byte[] body = jwks().getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        })) {
            URI uri = https.uri().resolve("/oauth2/v3/certs");
            GoogleJwksKeySource pinned = new GoogleJwksKeySource(uri,
                    new TypedClient(GoogleJwksKeySource.googleConfig()), now::get);

            GceIdentityTokenVerifier.VerificationException e = assertThrows(
                    GceIdentityTokenVerifier.VerificationException.class, () -> pinned.key(GceIdentityTokens.KID));
            assertEquals(Status.Code.UNAVAILABLE, e.status().getCode());
            assertEquals(0, fetches.get());

            // Control: the same server, with its CA trusted, answers.
            String caPem = Base64.getUrlEncoder().encodeToString(impostor.pem().getBytes(StandardCharsets.US_ASCII));
            GoogleJwksKeySource trusting = new GoogleJwksKeySource(uri, new TypedClient(HttpClientConfig.newBuilder()
                    .addRootCerts(X509Cert.newBuilder().setBase64(caPem)).build()), now::get);
            assertEquals(key.getPublic(), trusting.key(GceIdentityTokens.KID));
            assertEquals(1, fetches.get());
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
