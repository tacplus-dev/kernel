// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.google.gson.JsonObject;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Base64;

/**
 * Builds GCE instance identity tokens for tests, signed RS256 by a local RSA
 * key standing in for Google's: the claims a VM's metadata server returns for
 * {@code identity?audience=<aud>&format=full}.
 */
final class GceIdentityTokens {

    static final String KID = "google-test-key";
    static final String PROJECT = "tacplus-looper-kernel";
    static final String EMAIL = "looper-vm@tacplus-looper-kernel.iam.gserviceaccount.com";

    private GceIdentityTokens() {
    }

    static KeyPair newKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** The claims of a token issued at {@code iat} for {@code audience}, from {@link #PROJECT} as {@link #EMAIL}. */
    static JsonObject claims(String audience, long iat) {
        JsonObject computeEngine = new JsonObject();
        computeEngine.addProperty("project_id", PROJECT);
        computeEngine.addProperty("project_number", 123456789012L);
        computeEngine.addProperty("zone", "europe-west1-b");
        computeEngine.addProperty("instance_id", "4242424242424242424");
        computeEngine.addProperty("instance_name", "looper-kernel-1");
        JsonObject google = new JsonObject();
        google.add("compute_engine", computeEngine);

        JsonObject claims = new JsonObject();
        claims.addProperty("iss", GceIdentityTokenVerifier.GOOGLE_ISSUER);
        claims.addProperty("aud", audience);
        claims.addProperty("azp", "108765432109876543210");
        claims.addProperty("sub", "108765432109876543210");
        claims.addProperty("email", EMAIL);
        claims.addProperty("email_verified", true);
        claims.addProperty("iat", iat);
        claims.addProperty("exp", iat + 3600);
        claims.add("google", google);
        return claims;
    }

    /** Sets {@code google.compute_engine.project_id}. */
    static JsonObject withProject(JsonObject claims, String projectId) {
        claims.getAsJsonObject("google").getAsJsonObject("compute_engine").addProperty("project_id", projectId);
        return claims;
    }

    static String sign(JsonObject claims, PrivateKey key) {
        return sign(claims, key, KID);
    }

    static String sign(JsonObject claims, PrivateKey key, String kid) {
        JsonObject header = new JsonObject();
        header.addProperty("alg", "RS256");
        header.addProperty("kid", kid);
        header.addProperty("typ", "JWT");
        String signingInput = b64(header.toString()) + "." + b64(claims.toString());
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(key);
            signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature.sign());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String b64(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }
}
