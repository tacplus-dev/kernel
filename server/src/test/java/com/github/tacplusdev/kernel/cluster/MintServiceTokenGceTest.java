// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.cloudidentity.Cloudidentity;
import com.github.tacplusdev.kernel.model.types.sys.cloudvendor.Cloudvendor;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.google.gson.JsonObject;
import java.security.KeyPair;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * kernel#80: a VM outside the cluster presents its GCE instance identity token
 * as {@code MintServiceToken.cloud_proof} (vendor GCP) and gets a one-hour
 * workload token for the delegate whose {@code cloud_identities} list its
 * project and service account. Google's signing key is a local RSA key here.
 */
class MintServiceTokenGceTest {

    private static final String TRUST_DOMAIN = "test.schematic.io";
    private static final String AUDIENCE = "https://kernel.test/gce";
    private static final String DELEGATE_NAME = "looper-vm-" + GceIdentityTokens.PROJECT;
    private static final Caller CALLER = new Caller("", "test-req");

    private final KeyPair google = GceIdentityTokens.newKeyPair();
    private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
    private final List<Kernel.Delegate> delegates = new ArrayList<>();
    private final WorkloadMap workloadMap = new WorkloadMap(new InMemoryManager());

    private IdentityServiceImpl newService() {
        KeyRotator keyRotator = new KeyRotator(
                3600, 86_400,
                verifyingKeys::add,
                kid -> verifyingKeys.removeIf(j -> j.getKid().equals(kid)),
                () -> verifyingKeys,
                null);
        keyRotator.start();
        IdentityServiceImpl svc = new IdentityServiceImpl(
                3600, 900, 86_400, 86_400, 86_400,
                keyRotator,
                () -> verifyingKeys,
                () -> delegates,
                List::of,        // grants
                null,            // grantsWriter
                null,            // serviceEntitlements
                null,            // signingCa
                name -> null,    // serviceCaReader
                (name, chain) -> { }, // serviceCaWriter
                () -> TRUST_DOMAIN,
                "https://kernel.test/oidc",
                null,            // opaEvalClient
                null,            // proxyPolicyOpaClient
                new ConfigMap(new InMemoryManager()),
                workloadMap,
                new PrincipalMap(new InMemoryManager()),
                new PeopleMap(new InMemoryManager()),
                null,            // writeIdentitySnapshot
                null,            // kubernetesTokenVerifier
                null,            // kubernetesTokenAudience
                null);           // webauthnRelyingParty
        svc.setGceIdentity(new GceIdentityTokenVerifier(
                kid -> GceIdentityTokens.KID.equals(kid) ? google.getPublic() : null,
                () -> Instant.now().getEpochSecond()), AUDIENCE);
        return svc;
    }

    /** The allow-list entry: (project, service account) -> {@link #DELEGATE_NAME}. */
    private void allow(String projectId, String email) {
        delegates.add(Kernel.Delegate.newBuilder()
                .setName(DELEGATE_NAME)
                .addCloudIdentities(Kernel.CloudIdentityMatcher.newBuilder()
                        .setVendor(Cloudvendor.CloudVendor.CLOUD_VENDOR_GCP)
                        .setExpectedIdentity(email)
                        .setGcpProjectId(projectId)
                        .build())
                .build());
    }

    private void allowLooperVm() {
        allow(GceIdentityTokens.PROJECT, GceIdentityTokens.EMAIL);
    }

    private static long now() {
        return Instant.now().getEpochSecond();
    }

    private JsonObject freshClaims() {
        return GceIdentityTokens.claims(AUDIENCE, now() - 5);
    }

    private String signed(JsonObject claims) {
        return GceIdentityTokens.sign(claims, google.getPrivate());
    }

    private static Tokenrequest.MintServiceTokenRequest gceReq(String identityToken) {
        return gceReq(identityToken, 0);
    }

    private static Tokenrequest.MintServiceTokenRequest gceReq(String identityToken, long exp) {
        return Tokenrequest.MintServiceTokenRequest.newBuilder()
                .setCloudProof(Cloudidentity.CloudIdentityProof.newBuilder()
                        .setVendor(Cloudvendor.CloudVendor.CLOUD_VENDOR_GCP)
                        .setIdentityToken(identityToken)
                        .build())
                .setExp(exp)
                .build();
    }

    private static int codeOf(Executable e) {
        ProtoException ex = assertThrows(ProtoException.class, e::run);
        return ex.getCode();
    }

    @FunctionalInterface
    private interface Executable {
        void run() throws Exception;
    }

    // ---- The mint -----------------------------------------------------------

    @Test
    void allowListedAccount_mintsOneHourWorkloadToken() throws Exception {
        allowLooperVm();
        IdentityServiceImpl svc = newService();

        Tokenrequest.TokenMintResponse resp = svc.mintServiceToken(CALLER, gceReq(signed(freshClaims())));

        TokenWrapper at = TokenWrapper.parse(resp.getAccessToken().getBase64());
        assertEquals(Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", DELEGATE_NAME), at.getSubject());
        assertEquals("service", at.getSubType());
        assertEquals("kernel", at.getAudience());
        // One hour from the mint (a second short when the clock ticks between
        // the ceiling and the signature).
        long lifetime = at.getExpiration() - at.getIssuedAt();
        assertTrue(lifetime == 3600 || lifetime == 3599, "lifetime " + lifetime);
        // No refresh token: the VM refreshes by presenting a fresh identity token.
        assertFalse(resp.hasRefreshToken());
    }

    @Test
    void shorterRequestedExp_isHonoured_longerIsRefused() throws Exception {
        allowLooperVm();
        IdentityServiceImpl svc = newService();

        long shorter = now() + 600;
        TokenWrapper at = TokenWrapper.parse(svc.mintServiceToken(CALLER,
                gceReq(signed(freshClaims()), shorter)).getAccessToken().getBase64());
        assertEquals(shorter, at.getExpiration());

        assertEquals(ProtoException.INVALID_ARGUMENT,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(freshClaims()), now() + 7200))));
    }

    // ---- Verification -------------------------------------------------------

    @Test
    void wrongAudience_refused() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        JsonObject claims = GceIdentityTokens.claims("https://some-other-service", now() - 5);

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(claims)))));
    }

    @Test
    void wrongIssuer_refused() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        JsonObject claims = freshClaims();
        claims.addProperty("iss", "https://evil.example.com");

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(claims)))));
    }

    @Test
    void expiredToken_refused() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        JsonObject claims = GceIdentityTokens.claims(AUDIENCE, now() - 7200);

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(claims)))));
    }

    @Test
    void tooOldToken_refused_thoughNotExpired() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        // Issued ten minutes ago: Google says it is good for fifty more, kernel
        // takes one no older than GceIdentityTokenVerifier.MAX_TOKEN_AGE_SECONDS.
        JsonObject claims = GceIdentityTokens.claims(AUDIENCE, now() - 600);

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(claims)))));
    }

    @Test
    void tokenIssuedInTheFuture_refused() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        JsonObject claims = GceIdentityTokens.claims(AUDIENCE, now() + 600);

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(claims)))));
    }

    @Test
    void badSignature_refused() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        // Signed by another key under Google's kid.
        String forged = GceIdentityTokens.sign(freshClaims(), GceIdentityTokens.newKeyPair().getPrivate());

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(forged))));
    }

    @Test
    void tamperedClaims_refused() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        String token = signed(GceIdentityTokens.withProject(freshClaims(), "some-other-project"));
        // Swap in the allow-listed project's claims under the other token's signature.
        String[] parts = token.split("\\.");
        String[] good = signed(freshClaims()).split("\\.");
        String tampered = parts[0] + "." + good[1] + "." + parts[2];

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(tampered))));
    }

    @Test
    void unknownSigningKey_refused() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        String token = GceIdentityTokens.sign(freshClaims(), google.getPrivate(), "not-a-google-kid");

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(token))));
    }

    @Test
    void standardFormatToken_withoutProject_refused() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        JsonObject claims = freshClaims();
        claims.remove("google");

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(claims)))));
    }

    @Test
    void malformedToken_refused() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();

        assertEquals(ProtoException.INVALID_ARGUMENT,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq("not-a-jwt"))));
    }

    // ---- The allow-list -----------------------------------------------------

    @Test
    void unlistedProject_refused() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        JsonObject claims = GceIdentityTokens.withProject(freshClaims(), "someone-elses-project");

        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(claims)))));
    }

    @Test
    void unlistedAccount_refused() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        JsonObject claims = freshClaims();
        claims.addProperty("email", "default@" + GceIdentityTokens.PROJECT + ".iam.gserviceaccount.com");

        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(claims)))));
    }

    @Test
    void matcherWithoutProject_allowsNothing() {
        allow("", GceIdentityTokens.EMAIL);
        IdentityServiceImpl svc = newService();

        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(freshClaims())))));
    }

    @Test
    void unverifiedEmail_refused() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        JsonObject claims = freshClaims();
        claims.addProperty("email_verified", false);

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(claims)))));
    }

    @Test
    void removingTheAccount_stopsNewMints() throws Exception {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        svc.mintServiceToken(CALLER, gceReq(signed(freshClaims())));

        delegates.clear();

        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(freshClaims())))));
    }

    // ---- The deny list ------------------------------------------------------

    @Test
    void deniedIdentity_refused() throws Exception {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        String subject = Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", DELEGATE_NAME);
        workloadMap.putRevocations(subject, Kernel.WorkloadRevocation.newBuilder()
                .setSpiffeId(subject)
                .setRevokedBy("spiffe://" + TRUST_DOMAIN + "/system/services/operator")
                .setRevokedAtMs(System.currentTimeMillis())
                .build());

        ProtoException e = assertThrows(ProtoException.class,
                () -> svc.mintServiceToken(CALLER, gceReq(signed(freshClaims()))));
        assertEquals(ProtoException.PERMISSION_DENIED, e.getCode());
        assertTrue(e.getMessage().contains("revoked"), e.getMessage());
    }

    @Test
    void deniedIdentity_tokenAlreadyMinted_buysNothingMore() throws Exception {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        String at = svc.mintServiceToken(CALLER, gceReq(signed(freshClaims()))).getAccessToken().getBase64();
        String subject = Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", DELEGATE_NAME);
        workloadMap.putRevocations(subject, Kernel.WorkloadRevocation.newBuilder()
                .setSpiffeId(subject)
                .setRevokedBy("spiffe://" + TRUST_DOMAIN + "/system/services/operator")
                .setRevokedAtMs(System.currentTimeMillis())
                .build());

        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintToken(CALLER, Tokenrequest.TokenMintRequest.newBuilder()
                        .setInputToken(at)
                        .setAud(DELEGATE_NAME)
                        .build())));
    }

    // ---- Wiring -------------------------------------------------------------

    @Test
    void noAudienceConfigured_refusesEveryGceToken() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        svc.setGceIdentity(null, "");

        assertEquals(ProtoException.FAILED_PRECONDITION,
                codeOf(() -> svc.mintServiceToken(CALLER, gceReq(signed(freshClaims())))));
    }

    @Test
    void otherCloudVendors_stayUnimplemented() {
        allowLooperVm();
        IdentityServiceImpl svc = newService();
        Tokenrequest.MintServiceTokenRequest aws = Tokenrequest.MintServiceTokenRequest.newBuilder()
                .setCloudProof(Cloudidentity.CloudIdentityProof.newBuilder()
                        .setVendor(Cloudvendor.CloudVendor.CLOUD_VENDOR_AWS)
                        .build())
                .build();

        assertEquals(ProtoException.UNIMPLEMENTED, codeOf(() -> svc.mintServiceToken(CALLER, aws)));
    }
}
