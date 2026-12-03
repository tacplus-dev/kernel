// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.chassis.x509.ImmutableCert;
import com.github.tacplusdev.kernel.model.chassis.x509.ImmutableCertChain;
import com.github.tacplusdev.kernel.model.types.sys.cloudvendor.Cloudvendor;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.key.KeyOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.token.TokenOuterClass;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.model.types.sys.x509.X509;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import com.github.tacplusdev.kernel.authz.InMemoryManager;
import io.grpc.Status;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Phase 2 test matrix for the kernel's Kubernetes service-account token credential
 * path on {@code MintServiceToken}. Runs entirely against a
 * {@link FakeKubernetesTokenVerifier} — no API server, no projected tokens.
 */
class MintServiceTokenKubernetesTest {

    private static final String TRUST_DOMAIN = "test.schematic.io";
    private static final String KERNEL_AUDIENCE = "schematic-kernel";
    private static final String K8S_NAMESPACE = "schematic";
    private static final String K8S_SA = "oauth-sa";
    private static final String DELEGATE_NAME = "oauth";
    // A tenant-owned service: one delegate per tenant, all carrying the same
    // name (the service path auth_services grants match on), told apart only by
    // tenant_namespace.
    private static final String TENANT_DELEGATE_NAME = "docmanager";
    private static final String ACME_NS = "/tenants/acme";
    private static final String BETA_NS = "/tenants/beta";
    private static final String ACME_SA = "docmanager-acme";
    private static final String BETA_SA = "docmanager-beta";
    // A fleet product's service (kernel#63): once per fleet, in the product's
    // own Kubernetes namespace, tac-<deployment>-<name>.
    private static final String PRODUCT = "billing";
    private static final String PRODUCT_NS = "/products/" + PRODUCT;
    private static final String PRODUCT_K8S_NS = "tac-dev-" + PRODUCT;
    private static final String PRODUCT_DELEGATE_NAME = "invoices";
    private static final Caller CALLER = new Caller("", "test-req");

    // ---- Harness -----------------------------------------------------------

    /** In-memory verifying-key store; doubles as KeyRotator publisher + reader. */
    private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
    private final List<Kernel.Delegate> delegates = new ArrayList<>();
    private final ConfigMap configMap = new ConfigMap(new InMemoryManager());
    private final ImmutableCertChain signingCa = newSigningCa();
    private KeyRotator keyRotator;

    /** The tenants the tenant-owned delegates name: kernel holds a record, with a tid, for each. */
    @BeforeEach
    void createTenants() throws Exception {
        TenantAdminServiceImpl admin = new TenantAdminServiceImpl(configMap, () -> TRUST_DOMAIN, () -> { });
        for (String ns : List.of(ACME_NS, BETA_NS)) {
            TestTenants.create(admin, configMap, ns);
        }
    }

    private String tidOf(String tenantNamespace) throws ProtoException {
        return configMap.getTenants(tenantNamespace).getTid();
    }

    private IdentityServiceImpl newService(KubernetesTokenVerifier verifier) {
        keyRotator = new KeyRotator(
                3600, 86_400,
                verifyingKeys::add,
                kid -> verifyingKeys.removeIf(j -> j.getKid().equals(kid)),
                () -> verifyingKeys,
                null);
        keyRotator.start();
        return new IdentityServiceImpl(
                3600, 900, 86_400, 86_400, 86_400,
                keyRotator,
                () -> verifyingKeys,
                () -> delegates,
                List::of,        // grants
                null,            // grantsWriter (no grant revocation on these paths)
                null,            // serviceEntitlements
                signingCa,       // for X509Mint; unused on the k8s/credpair mint path
                name -> null,    // serviceCaReader
                (name, chain) -> { }, // serviceCaWriter
                () -> TRUST_DOMAIN,
                "https://kernel.test/oidc",
                null,            // opaEvalClient
                null,            // proxyPolicyOpaClient
                configMap,
                new WorkloadMap(new InMemoryManager()),
                new PrincipalMap(new InMemoryManager()),
                null,            // writeIdentitySnapshot
                verifier,
                KERNEL_AUDIENCE,
                null);           // webauthnRelyingParty (fail closed)
    }

    private void addDelegateWithSa(String namespace, String sa) {
        addDelegate(DELEGATE_NAME, "", namespace, sa);
    }

    /** A delegate rooted at {@code tenantNamespace} ("" = the shared /system root). */
    private void addDelegate(String delegateName, String tenantNamespace, String k8sNamespace, String sa) {
        delegates.add(Kernel.Delegate.newBuilder()
                .setName(delegateName)
                .setTenantNamespace(tenantNamespace)
                .addKubernetesServiceAccounts(Kernel.KubernetesServiceAccountMatcher.newBuilder()
                        .setKubernetesNamespace(k8sNamespace)
                        .setKubernetesServiceAccount(sa)
                        .build())
                .build());
    }

    private String delegateSpiffe(String delegateName) {
        return Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", delegateName);
    }

    /** {@code spiffe://<td>/tenants/<tid>/services/<svc>}, rooted at the tenant's tid (kernel#23). */
    private String tenantDelegateSpiffe(String tenantNamespace, String delegateName) throws ProtoException {
        return Spiffe.namespaceSpiffeId(TRUST_DOMAIN, "/tenants/" + tidOf(tenantNamespace))
                + "/" + Spiffe.SERVICES_SEGMENT + "/" + delegateName;
    }

    /** {@code spiffe://<td>/tenants/<name>/services/<svc>}: the subject kernel minted before kernel#23. */
    private String nameFormSpiffe(String tenantNamespace, String delegateName) {
        return Spiffe.namespaceSpiffeId(TRUST_DOMAIN, tenantNamespace)
                + "/" + Spiffe.SERVICES_SEGMENT + "/" + delegateName;
    }

    /** Mints a service access token for whichever delegate claims {@code sa}. */
    private TokenWrapper mintAccessForSa(String sa) throws Exception {
        return mintAccessFor(K8S_NAMESPACE, sa);
    }

    /** Mints a service access token for whichever delegate claims {@code sa} in {@code k8sNamespace}. */
    private TokenWrapper mintAccessFor(String k8sNamespace, String sa) throws Exception {
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(k8sNamespace, sa, List.of(KERNEL_AUDIENCE))));
        Tokenrequest.TokenMintResponse resp = svc.mintServiceToken(CALLER, k8sReq(fakeJwt()));
        return TokenWrapper.parse(resp.getAccessToken().getBase64());
    }

    /** Mints a refresh (continuity) token bound to {@code subject} with the given instance_id. */
    private String mintContinuityToken(String subject, String instanceId) {
        ImmutableKey signingKey = keyRotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519);
        long now = Instant.now().getEpochSecond();
        TokenWrapper t = TokenWrapper.create()
                .setIssuer("https://kernel.test/oidc")
                .setSubject(subject)
                .setAudience("kernel")
                .setIssuedAt(now)
                .setExpiration(now + 3600)
                .setJTI(UUID.randomUUID().toString());
        // The continuity check binds the subject only; the claim is not read.
        t.setNamespace(Spiffe.namespaceFromSpiffe(subject));
        t.setTokenUse(com.github.tacplusdev.kernel.model.types.sys.token.Helpers
                .tokenUseToString(TokenOuterClass.TokenUse.TOKEN_USE_REFRESH));
        t.setCustomField("instance_id", instanceId);
        t.sign(signingKey);
        return t.getBase64();
    }

    private static int codeOf(Executable e) {
        ProtoException ex = assertThrows(ProtoException.class, e::run);
        return ex.getCode();
    }

    @FunctionalInterface
    private interface Executable {
        void run() throws Exception;
    }

    // ---- Tests -------------------------------------------------------------

    @Test
    void validK8sToken_mapsToDelegate_mintsServiceToken() throws Exception {
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(K8S_NAMESPACE, K8S_SA, List.of(KERNEL_AUDIENCE))));

        Tokenrequest.TokenMintResponse resp = svc.mintServiceToken(CALLER,
                Tokenrequest.MintServiceTokenRequest.newBuilder()
                        .setKubernetesToken(fakeJwt())
                        .build());

        assertNotNull(resp.getAccessToken());
        TokenWrapper at = TokenWrapper.parse(resp.getAccessToken().getBase64());
        assertEquals(delegateSpiffe(DELEGATE_NAME), at.getSubject());
        assertEquals("service", at.getSubType());
        assertFalse(at.getInstanceId().isEmpty());
        // Service mints carry no refresh token.
        assertFalse(resp.hasRefreshToken());
    }

    @Test
    void wrongAudience_rejected() {
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        // Verifier returns an identity whose audiences omit the kernel audience —
        // the kernel must re-check returned audiences (M4), not just trust the call.
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(K8S_NAMESPACE, K8S_SA, List.of("some-other-audience"))));

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, k8sReq(fakeJwt()))));
    }

    @Test
    void kmakerAudienceToken_rejected() {
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(K8S_NAMESPACE, K8S_SA, List.of("kmaker"))));

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, k8sReq(fakeJwt()))));
    }

    @Test
    void wrongServiceAccount_rejected() {
        // Namespace exists on a delegate, but the SA name is different.
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(K8S_NAMESPACE, "different-sa", List.of(KERNEL_AUDIENCE))));

        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintServiceToken(CALLER, k8sReq(fakeJwt()))));
    }

    @Test
    void unknownServiceAccount_rejected() {
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity("other-ns", "other-sa", List.of(KERNEL_AUDIENCE))));

        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintServiceToken(CALLER, k8sReq(fakeJwt()))));
    }

    @Test
    void tokenReviewApiFailure_failsClosed() {
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        IdentityServiceImpl svc = newService(
                FakeKubernetesTokenVerifier.failing(Status.UNAVAILABLE, "api server unreachable"));

        // Fails closed as UNAVAILABLE — not INTERNAL, not a mint.
        assertEquals(ProtoException.UNAVAILABLE,
                codeOf(() -> svc.mintServiceToken(CALLER, k8sReq(fakeJwt()))));
    }

    @Test
    void unwiredVerifier_failsClosedUnimplemented() {
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        // null verifier -> IdentityServiceImpl installs UnwiredKubernetesTokenVerifier.
        IdentityServiceImpl svc = newService(null);

        assertEquals(ProtoException.UNIMPLEMENTED,
                codeOf(() -> svc.mintServiceToken(CALLER, k8sReq(fakeJwt()))));
    }

    @Test
    void continuityToken_subjectMismatch_rejected() {
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(K8S_NAMESPACE, K8S_SA, List.of(KERNEL_AUDIENCE))));

        // Continuity token minted for a completely unrelated subject.
        String continuity = mintContinuityToken("spiffe://" + TRUST_DOMAIN + "/system/services/someone-else",
                "instance-xyz");

        assertEquals(ProtoException.INVALID_ARGUMENT,
                codeOf(() -> svc.mintServiceToken(CALLER,
                        Tokenrequest.MintServiceTokenRequest.newBuilder()
                                .setKubernetesToken(fakeJwt())
                                .setContinuityToken(continuity)
                                .build())));
    }

    @Test
    void continuityToken_delegateMismatch_rejected() {
        // H5: K8s token resolves delegate B (oauth), but the continuity token was
        // minted for delegate A. Even though the continuity token is validly signed
        // by the kernel key, it must be rejected because its sub != resolved delegate.
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(K8S_NAMESPACE, K8S_SA, List.of(KERNEL_AUDIENCE))));

        // Validly-signed continuity token for delegate A ("billing"), not the
        // resolved delegate B ("oauth").
        String continuity = mintContinuityToken(delegateSpiffe("billing"), "instance-A");

        assertEquals(ProtoException.INVALID_ARGUMENT,
                codeOf(() -> svc.mintServiceToken(CALLER,
                        Tokenrequest.MintServiceTokenRequest.newBuilder()
                                .setKubernetesToken(fakeJwt())
                                .setContinuityToken(continuity)
                                .build())));
    }

    @Test
    void continuityToken_matchingDelegate_preservesInstanceId() throws Exception {
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(K8S_NAMESPACE, K8S_SA, List.of(KERNEL_AUDIENCE))));

        // Continuity token minted for the RESOLVED delegate's SPIFFE subject.
        String continuity = mintContinuityToken(delegateSpiffe(DELEGATE_NAME), "instance-keep-me");

        Tokenrequest.TokenMintResponse resp = svc.mintServiceToken(CALLER,
                Tokenrequest.MintServiceTokenRequest.newBuilder()
                        .setKubernetesToken(fakeJwt())
                        .setContinuityToken(continuity)
                        .build());

        TokenWrapper at = TokenWrapper.parse(resp.getAccessToken().getBase64());
        assertEquals("instance-keep-me", at.getInstanceId());
    }

    @Test
    void multipleCredentialProofs_rejectedByRuntimeGuard() throws Exception {
        // The credential fields are FLAT proto fields (not a oneof), because the
        // Rust/Go identity-manager templates construct the request with flat field
        // names. So setting two of them leaves BOTH populated — the wire format does
        // not enforce exclusivity. Exclusivity (the H5 "reject >1" requirement) is
        // enforced entirely by the runtime credentialCount guard in mintServiceToken,
        // which fires before any verifier work.
        Tokenrequest.MintServiceTokenRequest req = Tokenrequest.MintServiceTokenRequest.newBuilder()
                .setInputToken("input-and-k8s-both-set")
                .setKubernetesToken(fakeJwt())
                .build();

        // Flat fields: both are retained (no oneof auto-clear), and survive a wire
        // round-trip.
        assertFalse(req.getInputToken().isEmpty());
        assertFalse(req.getKubernetesToken().isEmpty());
        Tokenrequest.MintServiceTokenRequest reparsed =
                Tokenrequest.MintServiceTokenRequest.parseFrom(req.toByteArray());
        assertFalse(reparsed.getInputToken().isEmpty());
        assertFalse(reparsed.getKubernetesToken().isEmpty());

        // The runtime guard rejects the >1 state with INVALID_ARGUMENT and never
        // reaches the verifier seam.
        FakeKubernetesTokenVerifier spy = FakeKubernetesTokenVerifier.neverCalled();
        IdentityServiceImpl svc = newService(spy);
        assertEquals(ProtoException.INVALID_ARGUMENT,
                codeOf(() -> svc.mintServiceToken(CALLER, req)));
        assertFalse(spy.wasInvoked(), "multi-credential request must be rejected before the verifier");
    }

    @Test
    void malformedK8sToken_rejectedBeforeVerifier() {
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        FakeKubernetesTokenVerifier spy = FakeKubernetesTokenVerifier.neverCalled();
        IdentityServiceImpl svc = newService(spy);

        assertEquals(ProtoException.INVALID_ARGUMENT,
                codeOf(() -> svc.mintServiceToken(CALLER, k8sReq("not-a-jwt"))));
        assertFalse(spy.wasInvoked(), "verifier must not be touched for a structurally-invalid token");
    }

    @Test
    void noCredentialProof_rejected() {
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.neverCalled());
        assertEquals(ProtoException.INVALID_ARGUMENT,
                codeOf(() -> svc.mintServiceToken(CALLER,
                        Tokenrequest.MintServiceTokenRequest.newBuilder().build())));
    }

    @Test
    void inputTokenPath_unknownToken_rejectedUnauthenticated() {
        // A well-formed but unknown input_token routes through the input_token
        // (exchange) path, matches no kernel verifying key, and is rejected
        // UNAUTHENTICATED. The fake k8s verifier must never be touched on the
        // input_token path.
        FakeKubernetesTokenVerifier spy = FakeKubernetesTokenVerifier.neverCalled();
        IdentityServiceImpl svc = newService(spy);

        // Unknown-but-well-formed JWT -> UNAUTHENTICATED from the input_token path.
        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, inputTokenReq(fakeJwt()))));
        assertFalse(spy.wasInvoked(), "input_token path must not touch the k8s verifier");
    }

    @Test
    void credPairBootstrapInputToken_nowRejectedUnauthenticated() {
        // Cred_pair-bootstrap removal: service delegates no longer carry static
        // cred_pair public keys, so input_token cannot bootstrap a service identity.
        // A non-kernel-signed token falls through to UNAUTHENTICATED. Service
        // bootstrap is via kubernetes_token only.

        FakeKubernetesTokenVerifier spy = FakeKubernetesTokenVerifier.neverCalled();
        IdentityServiceImpl svc = newService(spy);

        assertEquals(ProtoException.UNAUTHENTICATED,
                codeOf(() -> svc.mintServiceToken(CALLER, inputTokenReq(fakeJwt()))));
        assertFalse(spy.wasInvoked(), "input_token must not touch the k8s verifier");
    }

    @Test
    void mintsBothTheSystemAndTheTenantSubjectShape() throws Exception {
        // Same kernel, same K8s namespace: a shared platform service and a
        // tenant-owned instance, distinguished only by the delegate's
        // tenant_namespace.
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        addDelegate(TENANT_DELEGATE_NAME, ACME_NS, K8S_NAMESPACE, ACME_SA);

        TokenWrapper shared = mintAccessForSa(K8S_SA);
        assertEquals("spiffe://" + TRUST_DOMAIN + "/system/services/" + DELEGATE_NAME,
                shared.getSubject());
        Spiffe.ParsedSpiffeId sharedId = Spiffe.parseSpiffeId(shared.getSubject());
        assertEquals(Spiffe.SubjectKind.SERVICE, sharedId.subjectKind);
        assertEquals("/system", sharedId.namespace);
        assertEquals(DELEGATE_NAME, sharedId.subjectPath);
        assertEquals("/system", shared.getNamespace());

        TokenWrapper tenant = mintAccessForSa(ACME_SA);
        assertEquals("spiffe://" + TRUST_DOMAIN + "/tenants/" + tidOf(ACME_NS) + "/services/"
                + TENANT_DELEGATE_NAME, tenant.getSubject());
        Spiffe.ParsedSpiffeId tenantId = Spiffe.parseSpiffeId(tenant.getSubject());
        assertEquals(Spiffe.SubjectKind.SERVICE, tenantId.subjectKind);
        // The subject names the tenant by its tid; the token acts in its name.
        assertEquals("/tenants/" + tidOf(ACME_NS), tenantId.namespace);
        // The service path is the bare service name for both shapes, so
        // auth_services patterns match a tenant instance exactly as they match
        // the shared one.
        assertEquals(TENANT_DELEGATE_NAME, tenantId.subjectPath);
        // servicePath() is what the generated Authorizer matches auth_services
        // patterns against, and it is the same string for both shapes.
        assertEquals(DELEGATE_NAME, shared.servicePath());
        assertEquals(TENANT_DELEGATE_NAME, tenant.servicePath());
        assertEquals(ACME_NS, tenant.getNamespace());
    }

    @Test
    void twoDelegatesSharingANameUnderDifferentTenantsDoNotCollide() throws Exception {
        addDelegate(TENANT_DELEGATE_NAME, ACME_NS, K8S_NAMESPACE, ACME_SA);
        addDelegate(TENANT_DELEGATE_NAME, BETA_NS, K8S_NAMESPACE, BETA_SA);

        TokenWrapper acme = mintAccessForSa(ACME_SA);
        TokenWrapper beta = mintAccessForSa(BETA_SA);

        assertEquals(tenantDelegateSpiffe(ACME_NS, TENANT_DELEGATE_NAME), acme.getSubject());
        assertEquals(tenantDelegateSpiffe(BETA_NS, TENANT_DELEGATE_NAME), beta.getSubject());
        assertEquals(ACME_NS, acme.getNamespace());
        assertEquals(BETA_NS, beta.getNamespace());
        assertFalse(acme.getSubject().equals(beta.getSubject()));
    }

    /**
     * Each tenant gets a Kubernetes namespace of its own, named by its tid:
     * tac-<deployment>-<tid> (kernel#3). The matcher already names a
     * namespace, so a tenant-owned instance there is matched as itself, and
     * the same service account in another tenant's namespace is not.
     */
    @Test
    void aTenantOwnedInstanceIsMatchedInItsTenantsOwnNamespace() throws Exception {
        String acmeK8sNs = "tac-dev-q1w2e3r4";
        String betaK8sNs = "tac-dev-z9x8c7v6";
        addDelegate(TENANT_DELEGATE_NAME, ACME_NS, acmeK8sNs, TENANT_DELEGATE_NAME);
        addDelegate(TENANT_DELEGATE_NAME, BETA_NS, betaK8sNs, TENANT_DELEGATE_NAME);

        TokenWrapper acme = mintAccessFor(acmeK8sNs, TENANT_DELEGATE_NAME);
        TokenWrapper beta = mintAccessFor(betaK8sNs, TENANT_DELEGATE_NAME);

        assertEquals(tenantDelegateSpiffe(ACME_NS, TENANT_DELEGATE_NAME), acme.getSubject());
        assertEquals(ACME_NS, acme.getNamespace());
        assertEquals(tenantDelegateSpiffe(BETA_NS, TENANT_DELEGATE_NAME), beta.getSubject());
        assertEquals(BETA_NS, beta.getNamespace());
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> mintAccessFor("tac-dev-a1s2d3f4", TENANT_DELEGATE_NAME)),
                "the service account of a namespace no tenant's delegate names matches nothing");
    }

    @Test
    void continuityTokenFromAnotherTenantsInstanceIsRejected() {
        // The continuity cross-check binds to the RESOLVED delegate's canonical
        // subject, which now carries the tenant — so beta's refresh token cannot
        // carry an instance_id into acme's instance even though both delegates
        // are named docmanager.
        addDelegate(TENANT_DELEGATE_NAME, ACME_NS, K8S_NAMESPACE, ACME_SA);
        addDelegate(TENANT_DELEGATE_NAME, BETA_NS, K8S_NAMESPACE, BETA_SA);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(K8S_NAMESPACE, ACME_SA, List.of(KERNEL_AUDIENCE))));

        String continuity = mintContinuityToken(
                tenantDelegateSpiffe(BETA_NS, TENANT_DELEGATE_NAME), "instance-beta");

        assertEquals(ProtoException.INVALID_ARGUMENT,
                codeOf(() -> svc.mintServiceToken(CALLER,
                        Tokenrequest.MintServiceTokenRequest.newBuilder()
                                .setKubernetesToken(fakeJwt())
                                .setContinuityToken(continuity)
                                .build())));
    }

    @Test
    void continuityTokenFromTheSameTenantsInstancePreservesInstanceId() throws Exception {
        addDelegate(TENANT_DELEGATE_NAME, ACME_NS, K8S_NAMESPACE, ACME_SA);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(K8S_NAMESPACE, ACME_SA, List.of(KERNEL_AUDIENCE))));

        String continuity = mintContinuityToken(
                tenantDelegateSpiffe(ACME_NS, TENANT_DELEGATE_NAME), "instance-acme");

        Tokenrequest.TokenMintResponse resp = svc.mintServiceToken(CALLER,
                Tokenrequest.MintServiceTokenRequest.newBuilder()
                        .setKubernetesToken(fakeJwt())
                        .setContinuityToken(continuity)
                        .build());

        assertEquals("instance-acme", TokenWrapper.parse(resp.getAccessToken().getBase64()).getInstanceId());
    }

    /**
     * An instance whose refresh token was minted before kernel#23 carries the
     * name-form subject. It is the same delegate, so it keeps its instance_id
     * once, and its new token names the tid.
     */
    @Test
    void aNameFormContinuityTokenOfTheSameDelegatePreservesInstanceId() throws Exception {
        addDelegate(TENANT_DELEGATE_NAME, ACME_NS, K8S_NAMESPACE, ACME_SA);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(K8S_NAMESPACE, ACME_SA, List.of(KERNEL_AUDIENCE))));

        String continuity = mintContinuityToken(nameFormSpiffe(ACME_NS, TENANT_DELEGATE_NAME), "instance-acme");

        TokenWrapper access = TokenWrapper.parse(svc.mintServiceToken(CALLER,
                Tokenrequest.MintServiceTokenRequest.newBuilder()
                        .setKubernetesToken(fakeJwt())
                        .setContinuityToken(continuity)
                        .build()).getAccessToken().getBase64());

        assertEquals("instance-acme", access.getInstanceId());
        assertEquals(tenantDelegateSpiffe(ACME_NS, TENANT_DELEGATE_NAME), access.getSubject());
        assertEquals(ACME_NS, access.getNamespace());
    }

    @Test
    void aNameFormContinuityTokenOfAnotherTenantIsRejected() {
        addDelegate(TENANT_DELEGATE_NAME, ACME_NS, K8S_NAMESPACE, ACME_SA);
        addDelegate(TENANT_DELEGATE_NAME, BETA_NS, K8S_NAMESPACE, BETA_SA);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(K8S_NAMESPACE, ACME_SA, List.of(KERNEL_AUDIENCE))));

        String continuity = mintContinuityToken(nameFormSpiffe(BETA_NS, TENANT_DELEGATE_NAME), "instance-beta");

        assertEquals(ProtoException.INVALID_ARGUMENT,
                codeOf(() -> svc.mintServiceToken(CALLER,
                        Tokenrequest.MintServiceTokenRequest.newBuilder()
                                .setKubernetesToken(fakeJwt())
                                .setContinuityToken(continuity)
                                .build())));
    }

    /** No tenant record, no tid: the delegate's tenant cannot be named, so it mints nothing. */
    @Test
    void aDelegateWhoseTenantHasNoRecordMintsNothing() {
        addDelegate(TENANT_DELEGATE_NAME, "/tenants/unrecorded", K8S_NAMESPACE, ACME_SA);

        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> mintAccessForSa(ACME_SA)));
    }

    /** A sub-tenant has a tid of its own, and its instances hang flat from it. */
    @Test
    void aSubTenantsInstanceIsRootedAtItsOwnTid() throws Exception {
        String prodNs = ACME_NS + "/prod";
        TestTenants.create(new TenantAdminServiceImpl(configMap, () -> TRUST_DOMAIN, () -> { }), configMap, prodNs);
        addDelegate(TENANT_DELEGATE_NAME, prodNs, K8S_NAMESPACE, ACME_SA);

        TokenWrapper prod = mintAccessForSa(ACME_SA);

        assertEquals("spiffe://" + TRUST_DOMAIN + "/tenants/" + tidOf(prodNs) + "/services/"
                + TENANT_DELEGATE_NAME, prod.getSubject());
        assertEquals(prodNs, prod.getNamespace());
    }

    /**
     * A fleet product's service (kernel#63; tacplus-dev/roadmap
     * decisions/products-layer-2026-11-08.md) runs in its product's own
     * Kubernetes namespace, tac-<deployment>-<name>. Its identity is rooted at
     * the product, it acts in the product's namespace, and it is in no tenant,
     * so it carries no tid. The same service account in another namespace
     * matches nothing.
     */
    @Test
    void aProductInstanceIsMatchedInItsProductsOwnNamespace() throws Exception {
        addDelegate(PRODUCT_DELEGATE_NAME, PRODUCT_NS, PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME);

        TokenWrapper product = mintAccessFor(PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME);

        assertEquals("spiffe://" + TRUST_DOMAIN + "/products/" + PRODUCT + "/services/" + PRODUCT_DELEGATE_NAME,
                product.getSubject());
        assertEquals(PRODUCT_NS, product.getNamespace());
        assertNull(product.getTid(), "a product is not a tenant: its token carries no tid");
        assertEquals(PRODUCT, product.product());
        assertEquals("service", product.getSubType());
        // The service path is the bare service name, as for the other two roots.
        assertEquals(PRODUCT_DELEGATE_NAME, product.servicePath());
        Spiffe.Layer layer = Spiffe.callerLayer(product.getNamespace(), product.getSubject(), true);
        assertEquals(Spiffe.LayerKind.PRODUCT, layer.kind);
        assertEquals(PRODUCT, layer.product);
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> mintAccessFor("tac-dev-other", PRODUCT_DELEGATE_NAME)),
                "the service account of a namespace no product's delegate names matches nothing");
    }

    /** aud is the same as a /system service's: who the caller is, is its subject and namespace. */
    @Test
    void aProductTokensAudienceIsUnchanged() throws Exception {
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        addDelegate(PRODUCT_DELEGATE_NAME, PRODUCT_NS, PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME);

        assertEquals(mintAccessForSa(K8S_SA).getAudience(),
                mintAccessFor(PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME).getAudience());
    }

    /** A product's service gets the certificate of its subject: the leaf's URI SAN is the product identity. */
    @Test
    void aProductInstancesCertificateNamesItsProductIdentity() throws Exception {
        addDelegate(PRODUCT_DELEGATE_NAME, PRODUCT_NS, PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME);
        TokenWrapper product = mintAccessFor(PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.neverCalled());

        X509.X509CertChain chain = svc.mintX509Cert(CALLER, Tokenrequest.X509MintRequest.newBuilder()
                .setAud("kernel")
                .setInputToken(product.getBase64())
                .setCertRequest(X509.X509CertRequest.newBuilder()
                        .setKey(publicKeyProto(PRODUCT_DELEGATE_NAME + "-tls", generateEcKeyPair()))
                        .setExp(Instant.now().getEpochSecond() + 600))
                .build());

        X509Certificate leaf = ImmutableCert.from(chain.getChain(0)).getX509Certificate();
        List<String> sans = leaf.getSubjectAlternativeNames().stream()
                .map(entry -> String.valueOf(entry.get(1)))
                .toList();
        assertTrue(sans.contains(product.getSubject()), sans.toString());
        assertEquals("CN=" + PRODUCT_DELEGATE_NAME, leaf.getSubjectX500Principal().getName());
    }

    /**
     * A product's name follows the grammar [a-z][a-z0-9-]{0,30}[a-z0-9], never
     * a tid's shape (kernel#31: 8 of [0-9a-z]) and never a reserved name. A
     * delegate naming such a product mints nothing.
     */
    @Test
    void aTidShapedOrReservedProductNameIsRefused() {
        for (String name : List.of("q1w2e3r4", "abcdefgh", "12345678",
                "system", "tenants", "products", "tacplus", "users", "services",
                "Billing", "-billing", "billing-", "b", "a" + "b".repeat(32))) {
            delegates.clear();
            String k8sNs = "tac-dev-" + name;
            addDelegate(PRODUCT_DELEGATE_NAME, "/products/" + name, k8sNs, PRODUCT_DELEGATE_NAME);
            assertEquals(ProtoException.PERMISSION_DENIED,
                    codeOf(() -> mintAccessFor(k8sNs, PRODUCT_DELEGATE_NAME)), name);
        }
        for (String namespace : List.of("/products", "/products/", "/products/billing/eu")) {
            delegates.clear();
            addDelegate(PRODUCT_DELEGATE_NAME, namespace, PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME);
            assertEquals(ProtoException.PERMISSION_DENIED,
                    codeOf(() -> mintAccessFor(PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME)), namespace);
        }
    }

    /**
     * A product's identity is attested by its own namespace only. A product
     * delegate whose matcher names any other Kubernetes namespace (the
     * platform's, a tenant's tac-<deployment>-<tid>, another product's) mints
     * nothing, so a /system or tenant workload cannot obtain it.
     */
    @Test
    void aProductDelegateMatchingAnotherNamespaceIsRefused() {
        for (String k8sNs : List.of(K8S_NAMESPACE, "tac-dev", "tac-dev-q1w2e3r4", "tac-dev-payroll",
                "tac-" + PRODUCT, PRODUCT, "tac-dev-" + PRODUCT + "-x")) {
            delegates.clear();
            addDelegate(PRODUCT_DELEGATE_NAME, PRODUCT_NS, k8sNs, PRODUCT_DELEGATE_NAME);
            assertEquals(ProtoException.PERMISSION_DENIED,
                    codeOf(() -> mintAccessFor(k8sNs, PRODUCT_DELEGATE_NAME)), k8sNs);
        }
        // A product name whose last segment has a tid's shape would name a
        // tenant's namespace (tac-<deployment>-<tid>): it is never a product's.
        delegates.clear();
        addDelegate(PRODUCT_DELEGATE_NAME, "/products/dev-q1w2e3r4", "tac-a-dev-q1w2e3r4", PRODUCT_DELEGATE_NAME);
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> mintAccessFor("tac-a-dev-q1w2e3r4", PRODUCT_DELEGATE_NAME)));
    }

    /**
     * A /system or tenant-owned delegate whose matcher names a product's
     * Kubernetes namespace mints nothing: a workload there is the product's,
     * and gets the product's identity or none.
     */
    @Test
    void aSystemOrTenantDelegateInAProductsNamespaceIsRefused() throws Exception {
        addDelegate(PRODUCT_DELEGATE_NAME, PRODUCT_NS, PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME);
        addDelegate(DELEGATE_NAME, "", PRODUCT_K8S_NS, K8S_SA);
        addDelegate(TENANT_DELEGATE_NAME, ACME_NS, PRODUCT_K8S_NS, ACME_SA);

        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> mintAccessFor(PRODUCT_K8S_NS, K8S_SA)));
        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> mintAccessFor(PRODUCT_K8S_NS, ACME_SA)));
        // The product's own service still mints.
        assertEquals(PRODUCT_NS, mintAccessFor(PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME).getNamespace());
    }

    /** A /system and a tenant-owned workload, in their own namespaces, get their own identities, never a product's. */
    @Test
    void aSystemOrTenantWorkloadCannotObtainAProductIdentity() throws Exception {
        addDelegate(PRODUCT_DELEGATE_NAME, PRODUCT_NS, PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME);
        addDelegateWithSa(K8S_NAMESPACE, K8S_SA);
        addDelegate(TENANT_DELEGATE_NAME, ACME_NS, "tac-dev-q1w2e3r4", TENANT_DELEGATE_NAME);

        TokenWrapper system = mintAccessForSa(K8S_SA);
        TokenWrapper tenant = mintAccessFor("tac-dev-q1w2e3r4", TENANT_DELEGATE_NAME);
        assertEquals("/system", system.getNamespace());
        assertEquals(ACME_NS, tenant.getNamespace());
        assertEquals("", system.product());
        assertEquals("", tenant.product());
        // The product's service account name, presented from their namespaces, is no match.
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> mintAccessFor(K8S_NAMESPACE, PRODUCT_DELEGATE_NAME)));
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> mintAccessFor("tac-dev-q1w2e3r4", PRODUCT_DELEGATE_NAME)));
    }

    /** A product's identity is attested by its Kubernetes namespace only, never a cloud identity. */
    @Test
    void aProductDelegateWithACloudIdentityIsRefused() {
        delegates.add(Kernel.Delegate.newBuilder()
                .setName(PRODUCT_DELEGATE_NAME)
                .setTenantNamespace(PRODUCT_NS)
                .addKubernetesServiceAccounts(Kernel.KubernetesServiceAccountMatcher.newBuilder()
                        .setKubernetesNamespace(PRODUCT_K8S_NS)
                        .setKubernetesServiceAccount(PRODUCT_DELEGATE_NAME))
                .addCloudIdentities(Kernel.CloudIdentityMatcher.newBuilder()
                        .setVendor(Cloudvendor.CloudVendor.CLOUD_VENDOR_GCP)
                        .setGcpProjectId("p")
                        .setExpectedIdentity("invoices@p.iam.gserviceaccount.com"))
                .build());

        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> mintAccessFor(PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME)));
    }

    /** The exchange path reads the product subject back: a refresh-shaped continuity token keeps its instance. */
    @Test
    void aProductContinuityTokenPreservesInstanceId() throws Exception {
        addDelegate(PRODUCT_DELEGATE_NAME, PRODUCT_NS, PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME);
        IdentityServiceImpl svc = newService(FakeKubernetesTokenVerifier.returning(
                FakeKubernetesTokenVerifier.identity(PRODUCT_K8S_NS, PRODUCT_DELEGATE_NAME,
                        List.of(KERNEL_AUDIENCE))));

        String continuity = mintContinuityToken(
                Spiffe.productServiceSpiffeId(TRUST_DOMAIN, PRODUCT, PRODUCT_DELEGATE_NAME), "instance-p");

        assertEquals("instance-p", TokenWrapper.parse(svc.mintServiceToken(CALLER,
                Tokenrequest.MintServiceTokenRequest.newBuilder()
                        .setKubernetesToken(fakeJwt())
                        .setContinuityToken(continuity)
                        .build()).getAccessToken().getBase64()).getInstanceId());
    }

    // ---- helpers -----------------------------------------------------------

    private static KeyPair generateEcKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        return generator.generateKeyPair();
    }

    private static KeyOuterClass.PublicKey publicKeyProto(String id, KeyPair keyPair) {
        return KeyOuterClass.PublicKey.newBuilder()
                .setId(id)
                .setBase64(Base64.getUrlEncoder().withoutPadding()
                        .encodeToString(keyPair.getPublic().getEncoded()))
                .build();
    }

    private static KeyOuterClass.Key keyProto(String id, KeyPair keyPair) {
        String pem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(keyPair.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----\n";
        return KeyOuterClass.Key.newBuilder()
                .setId(id)
                .setBase64(Base64.getUrlEncoder().withoutPadding().encodeToString(pem.getBytes()))
                .build();
    }

    /** A self-signed signing CA, for the X509Mint path. */
    private static ImmutableCertChain newSigningCa() {
        try {
            ImmutableKey key = ImmutableKey.from(keyProto("signing-ca", generateEcKeyPair()));
            X509.X509Cert cert = ImmutableCertChain.forSelfSigning(key).selfSign(
                    "signing-ca",
                    Instant.now().plusSeconds(86_400).getEpochSecond(),
                    X509.X509KeyUsage.X509_KEY_USAGE_CERT_SIGN,
                    List.of());
            return ImmutableCertChain.from(X509.X509CertChain.newBuilder()
                    .setId("signing-ca")
                    .setKey(key.getProto())
                    .addChain(cert)
                    .build());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static Tokenrequest.MintServiceTokenRequest k8sReq(String token) {
        return Tokenrequest.MintServiceTokenRequest.newBuilder().setKubernetesToken(token).build();
    }

    private static Tokenrequest.MintServiceTokenRequest inputTokenReq(String token) {
        return Tokenrequest.MintServiceTokenRequest.newBuilder().setInputToken(token).build();
    }

    /** A structurally well-formed (3-segment) but otherwise meaningless JWT. */
    private static String fakeJwt() {
        return "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0"
                + ".eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQ6YmVkcm9jazpvYXV0aC1zYSJ9"
                + ".c2lnbmF0dXJl";
    }
}
