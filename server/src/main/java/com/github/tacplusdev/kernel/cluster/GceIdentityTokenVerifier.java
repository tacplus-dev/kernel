// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import io.grpc.Status;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import java.util.function.LongSupplier;
import javax.annotation.Nullable;

/**
 * Verifies a GCE instance identity token (kernel#80; tacplus-dev/roadmap
 * decisions/offcluster-tokens-2026-11-28.md): the RS256 JWT a VM's metadata
 * server returns for {@code instance/service-accounts/default/identity?audience=<aud>&format=full}.
 *
 * <p>It checks Google's signature against Google's keys ({@link KeySource}),
 * {@code iss}, {@code aud} exactly, {@code exp} and {@code iat} within
 * {@link #CLOCK_SKEW_SECONDS}, and an age of at most
 * {@link #MAX_TOKEN_AGE_SECONDS}, then returns the project and service account
 * the token names. Whether that pair may mint anything is the caller's
 * allow-list, not this class's.
 *
 * <p>Every refusal is {@link Status#UNAUTHENTICATED}, except Google's keys being
 * unreachable, which is {@link Status#UNAVAILABLE}.
 */
public final class GceIdentityTokenVerifier {

    /** The one issuer of a GCE instance identity token. */
    static final String GOOGLE_ISSUER = "https://accounts.google.com";

    /** How far {@code iat} may run ahead of kernel's clock, and {@code exp} behind it. */
    static final long CLOCK_SKEW_SECONDS = 60;

    /**
     * The oldest token kernel takes, by its {@code iat}. Google's are good for an
     * hour; a VM fetches a fresh one for every mint, so a few minutes is plenty,
     * and an identity token copied off a VM buys nothing after them.
     */
    static final long MAX_TOKEN_AGE_SECONDS = 300;

    /** Google's token signing keys, by {@code kid}. */
    @FunctionalInterface
    public interface KeySource {
        /**
         * The public key {@code kid} names, or null when Google publishes no such key.
         *
         * @throws VerificationException with {@link Status#UNAVAILABLE} when the keys cannot be read.
         */
        @Nullable
        PublicKey key(String kid) throws VerificationException;
    }

    /**
     * What a verified token says.
     *
     * @param projectId    {@code google.compute_engine.project_id}, the VM's project.
     * @param email        {@code email}, the VM's service account.
     * @param subject      {@code sub}, the service account's unique id.
     * @param instanceName {@code google.compute_engine.instance_name}, for the audit log.
     * @param instanceId   {@code google.compute_engine.instance_id}, for the audit log.
     */
    public record Verified(String projectId, String email, String subject, String instanceName, String instanceId) {
    }

    /** A refusal, carrying the gRPC status kernel answers with. */
    public static final class VerificationException extends Exception {
        private final transient Status status;

        public VerificationException(Status status, String message) {
            super(message);
            this.status = status;
        }

        public Status status() {
            return status;
        }
    }

    private final KeySource keys;
    private final LongSupplier nowSeconds;

    public GceIdentityTokenVerifier(KeySource keys, LongSupplier nowSeconds) {
        this.keys = java.util.Objects.requireNonNull(keys, "keys");
        this.nowSeconds = java.util.Objects.requireNonNull(nowSeconds, "nowSeconds");
    }

    /**
     * Verifies {@code token} for {@code audience}.
     *
     * @param audience the kernel's configured audience; never empty.
     */
    public Verified verify(String token, String audience) throws VerificationException {
        if (audience == null || audience.isEmpty()) {
            throw refuse("no audience to verify against");
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3) {
            throw refuse("not a compact JWS");
        }
        JsonObject header = json(parts[0], "header");
        JsonObject claims = json(parts[1], "claims");

        if (!"RS256".equals(string(header, "alg"))) {
            throw refuse("alg " + string(header, "alg") + " is not RS256");
        }
        String kid = string(header, "kid");
        if (kid.isEmpty()) {
            throw refuse("no kid");
        }
        PublicKey key = keys.key(kid);
        if (key == null) {
            throw refuse("kid " + kid + " is not one of Google's keys");
        }
        if (!signatureValid(key, parts)) {
            throw refuse("signature does not verify under Google's key " + kid);
        }

        String issuer = string(claims, "iss");
        if (!GOOGLE_ISSUER.equals(issuer)) {
            throw refuse("iss " + issuer + " is not " + GOOGLE_ISSUER);
        }
        JsonElement aud = claims.get("aud");
        if (aud == null || !aud.isJsonPrimitive() || !audience.equals(aud.getAsString())) {
            throw refuse("aud " + aud + " is not the kernel's audience");
        }

        long now = nowSeconds.getAsLong();
        long iat = number(claims, "iat");
        long exp = number(claims, "exp");
        if (exp + CLOCK_SKEW_SECONDS < now) {
            throw refuse("expired at " + exp + " (now " + now + ")");
        }
        if (iat - CLOCK_SKEW_SECONDS > now) {
            throw refuse("issued in the future, at " + iat + " (now " + now + ")");
        }
        if (now - iat > MAX_TOKEN_AGE_SECONDS) {
            throw refuse("issued at " + iat + ", more than " + MAX_TOKEN_AGE_SECONDS + "s ago (now " + now + ")");
        }

        String email = string(claims, "email");
        if (email.isEmpty()) {
            throw refuse("no email: the token names no service account");
        }
        JsonElement emailVerified = claims.get("email_verified");
        if (emailVerified != null && !(emailVerified.isJsonPrimitive() && emailVerified.getAsBoolean())) {
            throw refuse("email " + email + " is not verified");
        }
        JsonObject computeEngine = null;
        JsonElement google = claims.get("google");
        if (google != null && google.isJsonObject()) {
            JsonElement ce = google.getAsJsonObject().get("compute_engine");
            if (ce != null && ce.isJsonObject()) {
                computeEngine = ce.getAsJsonObject();
            }
        }
        String projectId = computeEngine == null ? "" : string(computeEngine, "project_id");
        if (projectId.isEmpty()) {
            throw refuse("no google.compute_engine.project_id: fetch the token with format=full");
        }
        return new Verified(projectId, email, string(claims, "sub"),
                string(computeEngine, "instance_name"), string(computeEngine, "instance_id"));
    }

    private static boolean signatureValid(PublicKey key, String[] parts) throws VerificationException {
        byte[] signature;
        try {
            signature = Base64.getUrlDecoder().decode(parts[2]);
        } catch (IllegalArgumentException e) {
            throw refuse("signature is not base64url");
        }
        try {
            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(key);
            verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static JsonObject json(String segment, String what) throws VerificationException {
        try {
            JsonElement parsed = JsonParser.parseString(
                    new String(Base64.getUrlDecoder().decode(segment), StandardCharsets.UTF_8));
            if (!parsed.isJsonObject()) {
                throw refuse(what + " is not a JSON object");
            }
            return parsed.getAsJsonObject();
        } catch (RuntimeException e) {
            throw refuse(what + " is not base64url JSON");
        }
    }

    private static String string(JsonObject object, String name) {
        JsonElement value = object.get(name);
        return value != null && value.isJsonPrimitive() ? value.getAsString() : "";
    }

    private static long number(JsonObject object, String name) throws VerificationException {
        JsonElement value = object.get(name);
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber()) {
            throw refuse("no numeric " + name);
        }
        return value.getAsLong();
    }

    private static VerificationException refuse(String why) {
        return new VerificationException(Status.UNAUTHENTICATED, "GCE identity token refused: " + why);
    }
}
