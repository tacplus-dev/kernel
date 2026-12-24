// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.httpclient.TypedClient;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.httpclient.Httpclient.HttpClientConfig;
import com.github.tacplusdev.kernel.model.types.sys.httpclient.Httpclient.RetryConfig;
import com.github.tacplusdev.kernel.model.types.sys.x509.X509.X509Cert;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Map;
import java.util.function.Supplier;

/**
 * The typed HTTP client kernel calls its Kubernetes API server with: the TokenReview verifier and
 * the TenantNamespace requester (kernel#143, tacplus#1300).
 *
 * <p>It trusts exactly the in-cluster CA, the service account's {@code ca.crt}, every certificate
 * in it, and nothing else: not the JVM's default trust store and not the fleet's public roots.
 * Any certificate a public CA issued for the API server's name could otherwise forge the server's
 * answers. A CA rotation needs a restart. Each call is one attempt: the callers decide whether and
 * when to ask again.
 */
final class KubernetesApiClient {

    static final Path SERVICE_ACCOUNT = Path.of("/var/run/secrets/kubernetes.io/serviceaccount");
    static final String DEFAULT_CA_FILE = SERVICE_ACCOUNT.resolve("ca.crt").toString();
    static final int TIMEOUT_SECONDS = 10;

    private KubernetesApiClient() {}

    /**
     * A client that trusts exactly the CA certificates in caPath. Fails closed: a missing,
     * unreadable or empty file is an IOException, and one that holds no valid PEM certificate a
     * ProtoException (INVALID_ARGUMENT) from the client.
     */
    static TypedClient trustingOnly(Path caPath) throws IOException {
        if (!Files.isReadable(caPath) || Files.size(caPath) == 0) {
            throw new IOException("Kubernetes in-cluster CA file is missing, unreadable or empty: " + caPath);
        }
        return new TypedClient(config(Files.readAllBytes(caPath)));
    }

    /** The client configuration for CA certificates given as PEM text (one or more blocks). */
    static HttpClientConfig config(byte[] caPem) {
        return HttpClientConfig.newBuilder()
                .setTimeoutSeconds(TIMEOUT_SECONDS)
                .setRetryConfig(RetryConfig.newBuilder().setMaxRetries(0))
                // sys/x509.proto: base64url of the PEM text. The client reads every block of it.
                .addRootCerts(X509Cert.newBuilder().setBase64(Base64.getUrlEncoder().encodeToString(caPem)))
                .build();
    }

    static String readServiceAccountToken(Path path) {
        try {
            return Files.readString(path).strip();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * The headers of each call: kernel's service-account token as its credential, read for every
     * call because it rotates. A token that cannot be read fails the call before it is sent, with
     * a {@link TokenUnreadable} as the cause of the client's ProtoException.
     */
    static Supplier<Map<String, String>> serviceAccountHeaders(Supplier<String> token) {
        return () -> {
            String value;
            try {
                value = token.get();
            } catch (RuntimeException e) {
                throw new TokenUnreadable(e);
            }
            return Map.of("Authorization", "Bearer " + value, "Accept", "application/json");
        };
    }

    /** What a failed call that got no HTTP status says: the token read, or the request. */
    static String describe(ProtoException e, String tokenRead, String request) {
        if (e.getCause() instanceof TokenUnreadable unreadable) {
            return tokenRead + ": " + unreadable.getCause().getMessage();
        }
        return request + ": " + e.getMessage() + (e.getCause() == null ? "" : ": " + e.getCause().getMessage());
    }

    /** The service-account token could not be read. */
    static final class TokenUnreadable extends RuntimeException {
        TokenUnreadable(RuntimeException cause) {
            super(cause.getMessage(), cause);
        }
    }
}
