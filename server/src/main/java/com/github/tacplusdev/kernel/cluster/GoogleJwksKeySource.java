// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.httpclient.HttpStatusException;
import com.github.tacplusdev.kernel.model.chassis.httpclient.RequestOptions;
import com.github.tacplusdev.kernel.model.chassis.httpclient.TypedClient;
import com.github.tacplusdev.kernel.model.chassis.httpclient.TypedResponse;
import com.github.tacplusdev.kernel.model.types.sys.httpclient.Httpclient.HttpClientConfig;
import com.github.tacplusdev.kernel.model.types.sys.httpclient.Httpclient.RetryConfig;
import com.github.tacplusdev.kernel.model.types.sys.x509.X509.X509Cert;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import io.grpc.Status;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.function.LongSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.annotation.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Google's token signing keys, read from Google's JWKS
 * ({@value #GOOGLE_CERTS_URL}) for the GCE instance identity path (kernel#80).
 *
 * <p>The set is cached for its {@code Cache-Control: max-age} (an hour when it
 * gives none). A kid the cached set does not hold refetches it, at most once
 * every {@link #MIN_REFETCH_SECONDS}, so a stream of tokens under made-up kids
 * cannot turn kernel into a load on Google. When Google cannot be reached, the
 * last set read keeps answering; with none read yet, every key is
 * {@link Status#UNAVAILABLE}.
 *
 * <p>It reads them through the generated typed HTTP client, which trusts
 * exactly Google Trust Services' roots ({@value #GOOGLE_ROOTS}), never the
 * JVM's default trust store or the fleet's public roots (tacplus#1300).
 */
public final class GoogleJwksKeySource implements GceIdentityTokenVerifier.KeySource {

    static final String GOOGLE_CERTS_URL = "https://www.googleapis.com/oauth2/v3/certs";
    static final long DEFAULT_MAX_AGE_SECONDS = 3600;
    static final long MIN_REFETCH_SECONDS = 30;
    static final int TIMEOUT_SECONDS = 10;
    /** The PEM bundle of the root CAs Google's JWKS host may chain to; the file says why these. */
    static final String GOOGLE_ROOTS = "/google-jwks-roots.pem";

    private static final Logger logger = LoggerFactory.getLogger(GoogleJwksKeySource.class);
    private static final Pattern MAX_AGE = Pattern.compile("max-age=(\\d+)");

    private final URI uri;
    private final TypedClient client;
    private final LongSupplier nowSeconds;
    // A private lock, not the instance's monitor, so no caller can hold it.
    private final Object lock = new Object();

    private Map<String, PublicKey> keys = Map.of();
    private long fetchedAt;
    private long freshUntil;
    private boolean attempted;
    private boolean fetched;

    public GoogleJwksKeySource(URI uri, TypedClient client, LongSupplier nowSeconds) {
        this.uri = uri;
        this.client = client;
        this.nowSeconds = nowSeconds;
    }

    /** Google's JWKS, over a typed client that trusts only {@value #GOOGLE_ROOTS}. */
    public static GoogleJwksKeySource google() {
        return new GoogleJwksKeySource(URI.create(GOOGLE_CERTS_URL), new TypedClient(googleConfig()),
                () -> System.currentTimeMillis() / 1000);
    }

    /**
     * The client configuration for Google's JWKS: root_certs is exactly {@value #GOOGLE_ROOTS}, and
     * each fetch is one attempt (the refetch limit above is the retry policy). Fails closed: without
     * the bundle there is no client.
     */
    static HttpClientConfig googleConfig() {
        byte[] roots;
        try (InputStream in = GoogleJwksKeySource.class.getResourceAsStream(GOOGLE_ROOTS)) {
            if (in == null) {
                throw new IllegalStateException(GOOGLE_ROOTS + " is missing from the kernel build");
            }
            roots = in.readAllBytes();
        } catch (IOException e) {
            throw new IllegalStateException("cannot read " + GOOGLE_ROOTS + ": " + e.getMessage(), e);
        }
        return HttpClientConfig.newBuilder()
                .setTimeoutSeconds(TIMEOUT_SECONDS)
                .setRetryConfig(RetryConfig.newBuilder().setMaxRetries(0))
                // sys/x509.proto: base64url of the PEM text. The client reads every block of it.
                .addRootCerts(X509Cert.newBuilder().setBase64(Base64.getUrlEncoder().encodeToString(roots)))
                .build();
    }

    @Override
    @Nullable
    public PublicKey key(String kid) throws GceIdentityTokenVerifier.VerificationException {
        synchronized (lock) {
            long now = nowSeconds.getAsLong();
            PublicKey key = keys.get(kid);
            if (key != null && now < freshUntil) {
                return key;
            }
            // fetchedAt is the last attempt, whatever came of it.
            if (attempted && now - fetchedAt < MIN_REFETCH_SECONDS) {
                if (!fetched) {
                    throw unavailable("the last fetch failed " + (now - fetchedAt) + "s ago");
                }
                return key;
            }
            attempted = true;
            fetchedAt = now;
            try {
                fetch(now);
            } catch (Exception e) {
                if (!fetched) {
                    throw unavailable(e.getMessage());
                }
                logger.warn("Refetching Google's JWKS failed, keeping the set it last read: {}", e.getMessage());
            }
            return keys.get(kid);
        }
    }

    private static GceIdentityTokenVerifier.VerificationException unavailable(String why) {
        return new GceIdentityTokenVerifier.VerificationException(Status.UNAVAILABLE,
                "Google's token signing keys are unavailable: " + why);
    }

    private void fetch(long now) throws Exception {
        // trace: unrelated: Google's JWKS is a key cache shared by every request, and Google takes no trace_id.
        TypedResponse<String> response;
        try {
            response = client.doGetResponse(uri.toString(),
                    bytes -> new String(bytes, StandardCharsets.UTF_8), RequestOptions.NONE);
        } catch (HttpStatusException e) {
            throw new IllegalStateException(uri + " answered " + e.statusCode());
        }
        if (response.statusCode() != 200) {
            throw new IllegalStateException(uri + " answered " + response.statusCode());
        }
        Map<String, PublicKey> parsed = parse(response.body());
        long maxAge = DEFAULT_MAX_AGE_SECONDS;
        String cacheControl = response.headers().firstValue("cache-control").orElse("");
        Matcher m = MAX_AGE.matcher(cacheControl);
        if (m.find()) {
            maxAge = Long.parseLong(m.group(1));
        }
        keys = parsed;
        fetched = true;
        freshUntil = now + maxAge;
    }

    /** The RSA keys of a JWKS document, by kid. */
    static Map<String, PublicKey> parse(String body) throws Exception {
        JsonElement keysElement = JsonParser.parseString(body).getAsJsonObject().get("keys");
        if (keysElement == null || !keysElement.isJsonArray()) {
            throw new IllegalStateException("JWKS has no keys");
        }
        Map<String, PublicKey> parsed = new HashMap<>();
        KeyFactory rsa = KeyFactory.getInstance("RSA");
        for (JsonElement element : keysElement.getAsJsonArray()) {
            JsonObject jwk = element.getAsJsonObject();
            if (!"RSA".equals(text(jwk, "kty")) || text(jwk, "kid").isEmpty()) {
                continue;
            }
            BigInteger n = new BigInteger(1, Base64.getUrlDecoder().decode(text(jwk, "n")));
            BigInteger e = new BigInteger(1, Base64.getUrlDecoder().decode(text(jwk, "e")));
            parsed.put(text(jwk, "kid"), rsa.generatePublic(new RSAPublicKeySpec(n, e)));
        }
        if (parsed.isEmpty()) {
            throw new IllegalStateException("JWKS has no RSA keys");
        }
        return Map.copyOf(parsed);
    }

    private static String text(JsonObject object, String name) {
        JsonElement value = object.get(name);
        return value != null && value.isJsonPrimitive() ? value.getAsString() : "";
    }
}
