// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.jwk.ImmutableJwk;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.trace.Trace.TraceTokenClaims;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.protobuf.util.JsonFormat;
import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * kernel#113: trace tokens. Kernel signs them with its EdDSA key, verifiable
 * against its JWKS, with exactly the minimal claims and under the length
 * target; any caller in a tenant gets its own tenant's, another tenant's and
 * the platform's need the platform trace role; watching needs a trace role
 * covering the token's scope, and each watch is audited without the trace id.
 */
class TraceTokenTest {

    private static final String TRUST_DOMAIN = "test.schematic.io";
    private static final String ACME = "acme0001";
    private static final String GLOBEX = "globex01";
    private static final String XID = "0123456789abcdef0123456789abcdef";
    private static final String USER = "spiffe://" + TRUST_DOMAIN + "/users/" + XID;
    private static final String CRED_PAIR = "cred-pair:cp-e2e-acme";
    private static final String CRED_PAIR_PATH = "/tenants/acme0001/credentials/cred-pair/cp-e2e-acme";
    private static final String ACME_SKIPPER = "spiffe://" + TRUST_DOMAIN + "/tenants/" + ACME + "/services/skipper";
    private static final String GLOBEX_SKIPPER = "spiffe://" + TRUST_DOMAIN + "/tenants/" + GLOBEX + "/services/skipper";
    private static final String ACME_DOCS = "spiffe://" + TRUST_DOMAIN + "/tenants/" + ACME + "/services/docmanager";
    private static final String ADMIRAL = "spiffe://" + TRUST_DOMAIN + "/system/services/admiral";
    private static final String OPERATOR = "spiffe://" + TRUST_DOMAIN + "/system/services/operator";

    private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
    private final ConfigMap configMap = new ConfigMap(new InMemoryManager());
    private final ListAppender<ILoggingEvent> audit = new ListAppender<>();
    private ch.qos.logback.classic.Logger auditLogger;
    private IdentityServiceImpl svc;

    @BeforeEach
    void setUp() throws Exception {
        auditLogger = (ch.qos.logback.classic.Logger) LoggerFactory.getLogger(TraceTokens.class);
        audit.start();
        auditLogger.addAppender(audit);
        TenantIds.claim(configMap, ACME, "/tenants/acme");
        TenantIds.claim(configMap, GLOBEX, "/tenants/globex");
        svc = newService();
    }

    @AfterEach
    void tearDown() {
        auditLogger.detachAppender(audit);
    }

    private IdentityServiceImpl newService() {
        KeyRotator keyRotator = new KeyRotator(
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
                ArrayList::new,  // delegates
                List::of,        // grants
                null, null, null,
                name -> null,
                (name, chain) -> { },
                () -> TRUST_DOMAIN,
                "https://kernel.test/oidc",
                null, null,
                configMap,
                new WorkloadMap(new InMemoryManager()),
                new PrincipalMap(new InMemoryManager()),
                null, null, null, null);
    }

    private static Caller caller(String sub, String tid) {
        JsonObject payload = new JsonObject();
        payload.addProperty("sub", sub);
        if (tid != null) {
            payload.addProperty("tid", tid);
        }
        return new Caller(payload.toString(), "test-req");
    }

    private static Kernel.TraceTokenRequest scope(String scope) {
        return Kernel.TraceTokenRequest.newBuilder().setScope(scope).build();
    }

    private Kernel.TraceTokenResponse userToken() throws ProtoException {
        return svc.mintTraceToken(caller(USER, ACME), scope(""));
    }

    private Kernel.AuthorizeTraceWatchResponse watch(String token, String watcher, String watcherTid)
            throws ProtoException {
        return svc.authorizeTraceWatch(caller("spiffe://" + TRUST_DOMAIN + "/system/services/eventbus", null),
                Kernel.AuthorizeTraceWatchRequest.newBuilder()
                        .setTraceToken(token)
                        .setWatcher(watcher)
                        .setWatcherTid(watcherTid)
                        .build());
    }

    private static JsonObject part(String token, int i) {
        String json = new String(Base64.getUrlDecoder().decode(token.split("\\.")[i]), StandardCharsets.UTF_8);
        return JsonParser.parseString(json).getAsJsonObject();
    }

    private static int codeOf(Executable e) {
        return assertThrows(ProtoException.class, e::run).getCode();
    }

    private static void assertNoSubject(Executable action) {
        ProtoException refused = assertThrows(ProtoException.class, action::run);
        assertEquals(ProtoException.UNAUTHENTICATED, refused.getCode());
        assertEquals("the caller has no subject", refused.getMessage());
    }

    @FunctionalInterface
    private interface Executable {
        void run() throws Exception;
    }

    // ---- The token ----------------------------------------------------------

    @Test
    void claims_areExactlyTheMinimalSet() throws Exception {
        Kernel.TraceTokenResponse resp = userToken();
        JsonObject header = part(resp.getTraceToken(), 0);
        JsonObject payload = part(resp.getTraceToken(), 1);

        assertEquals(Set.of("alg", "kid"), header.keySet());
        assertEquals("EdDSA", header.get("alg").getAsString());
        assertEquals(Set.of("aud", "trace_id", "scope", "requester", "iat", "exp"), payload.keySet());
        assertEquals("trace", payload.get("aud").getAsString());
        assertEquals(resp.getTraceId(), payload.get("trace_id").getAsString());
        assertNull(TraceIds.refusal(resp.getTraceId()));
        assertEquals(ACME, payload.get("scope").getAsString());
        assertEquals("/users/" + XID, payload.get("requester").getAsString(), "the compact subject");
        long iat = payload.get("iat").getAsLong();
        long exp = payload.get("exp").getAsLong();
        assertEquals(3600, exp - iat, "exp is the 1 h hard cap");
        assertTrue(Math.abs(iat - Instant.now().getEpochSecond()) <= 5);
        assertEquals(ACME, resp.getScope());
        assertEquals(exp, resp.getExp());
    }

    @Test
    void encodedLength_staysUnderTheTarget_andFailsWhenAClaimIsAdded() throws Exception {
        String token = userToken().getTraceToken();

        assertTrue(token.length() <= TraceTokens.MAX_ENCODED_LENGTH, token.length() + " bytes");
        // Every input is of fixed length here (a UUID kid, a 22-character id, an
        // 8-character tid, a 10-digit iat and exp, a person's subject), so the
        // length is exact: any claim added, or any value lengthened, moves it.
        assertEquals(379, token.length());
        assertEquals(359, svc.mintTraceToken(caller(ADMIRAL, null), scope("platform")).getTraceToken().length());
    }

    @Test
    void signature_verifiesAgainstKernelsJwks() throws Exception {
        String token = userToken().getTraceToken();
        String kid = part(token, 0).get("kid").getAsString();
        JwkOuterClass.Jwk jwk = verifyingKeys.stream().filter(j -> j.getKid().equals(kid)).findFirst().orElseThrow();
        String[] parts = token.split("\\.");

        Signature ed = Signature.getInstance("Ed25519", new BouncyCastleProvider());
        ed.initVerify(ImmutableJwk.from(jwk).getPublicKey());
        ed.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8));
        assertTrue(ed.verify(Base64.getUrlDecoder().decode(parts[2])));
    }

    private ImmutableJwk keyFor(String kid) {
        return verifyingKeys.stream()
                .filter(j -> j.getKid().equals(kid)).findFirst().map(j -> {
                    try {
                        return ImmutableJwk.from(j);
                    } catch (Exception e) {
                        return null;
                    }
                }).orElse(null);
    }

    @Test
    void theGeneratedVerifier_takesKernelsToken_untilItExpires() throws Exception {
        // The chassis's TraceTokens.verify is what the gateway's ?trace_id= and
        // eventbus's WatchTrace run: kernel's token is one they take.
        Kernel.TraceTokenResponse resp = userToken();
        TraceTokenClaims claims = com.github.tacplusdev.kernel.model.chassis.token.TraceTokens.verify(
                resp.getTraceToken(), this::keyFor, Instant.now().getEpochSecond());
        assertEquals(resp.getTraceId(), claims.getId());
        assertEquals(ACME, claims.getScope());
        assertEquals("/users/" + XID, claims.getRequester());
        assertEquals(resp.getExp(), claims.getExp());

        var expired = assertThrows(
                com.github.tacplusdev.kernel.model.chassis.token.TraceTokens.InvalidTraceTokenException.class,
                () -> com.github.tacplusdev.kernel.model.chassis.token.TraceTokens.verify(
                        resp.getTraceToken(), this::keyFor, resp.getExp() + 120));
        assertEquals("trace token: expired", expired.getMessage());
    }

    @Test
    void accessTokenVerifier_neverTakesATraceTokenForAnIdentity() throws Exception {
        String token = userToken().getTraceToken();
        String kid = part(token, 0).get("kid").getAsString();
        JwkOuterClass.Jwk jwk = verifyingKeys.stream().filter(j -> j.getKid().equals(kid)).findFirst().orElseThrow();

        TokenWrapper asAccessToken = TokenWrapper.parse(token);
        assertThrows(IllegalArgumentException.class, () -> asAccessToken.verify(ImmutableJwk.from(jwk)));
    }

    @Test
    void eachToken_drawsItsOwnTraceId() throws Exception {
        assertFalse(userToken().getTraceId().equals(userToken().getTraceId()));
    }

    // ---- Who may request which scope -----------------------------------------

    @Test
    void explicitlyEmptyTraceRolesDisableIssuanceAndWatchingUntilReconfigured() throws Exception {
        String before = userToken().getTraceToken();
        assertEquals("tenant", watch(before, ACME_SKIPPER, ACME).getRole());
        svc.setTraceRoles(Kernel.TraceRoles.getDefaultInstance());
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintTraceToken(caller("", ACME), scope(""))));
        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> userToken()));
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintTraceToken(caller(CRED_PAIR, ACME), scope(ACME))));
        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> watch(before, ACME_SKIPPER, ACME)));
        svc.setTraceRoles(null);
        assertEquals(ACME, userToken().getScope());
        assertEquals("tenant", watch(before, ACME_SKIPPER, ACME).getRole());
    }

    @Test
    void configuredRolesKeepIssuanceEnabled() throws Exception {
        for (Kernel.TraceRoles roles : List.of(
                Kernel.TraceRoles.newBuilder().setRequesterMayWatch(true).build(),
                Kernel.TraceRoles.newBuilder().addTenantServices("skipper").build(),
                Kernel.TraceRoles.newBuilder().addPlatformServices("admiral").build())) {
            svc.setTraceRoles(roles);
            assertEquals(ACME, userToken().getScope());
        }
    }

    @Test
    void configDefaultsPreserveExplicitlyEmptyTraceRoles() throws Exception {
        assertFalse(Helpers.configDefaults(Kernel.Config.getDefaultInstance()).hasTraceRoles());
        Kernel.Config.Builder parsed = Kernel.Config.newBuilder();
        JsonFormat.parser().merge("{\"trace_roles\":{}}", parsed);
        Kernel.Config cfg = Helpers.configDefaults(parsed.build()).build();
        assertTrue(cfg.hasTraceRoles());
        assertEquals(Kernel.TraceRoles.getDefaultInstance(), cfg.getTraceRoles());
        String before = userToken().getTraceToken();
        assertEquals("tenant", watch(before, ACME_SKIPPER, ACME).getRole());
        ClusterServer.configureTraceRoles(svc, cfg);
        var denied = assertThrows(ProtoException.class, () -> userToken());
        assertEquals(ProtoException.PERMISSION_DENIED, denied.getCode());
        assertEquals("tracing is disabled for this fleet", denied.getMessage());
        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> watch(before, ACME_SKIPPER, ACME)));
        ClusterServer.configureTraceRoles(svc, Helpers.configDefaults(Kernel.Config.getDefaultInstance()).build());
        assertEquals(ACME, userToken().getScope());
        assertEquals("tenant", watch(before, ACME_SKIPPER, ACME).getRole());
    }

    @Test
    void anyCaller_getsItsOwnTenantsToken() throws Exception {
        assertEquals(ACME, svc.mintTraceToken(caller(USER, ACME), scope(ACME)).getScope());
        assertEquals(ACME, svc.mintTraceToken(caller(ACME_DOCS, ACME), scope("")).getScope());
    }

    @Test
    void credPairMintsItsOwnTenantsToken() throws Exception {
        Kernel.TraceTokenResponse token = svc.mintTraceToken(caller(CRED_PAIR, ACME), scope(""));
        TraceTokenClaims claims = com.github.tacplusdev.kernel.model.chassis.token.TraceTokens.verify(
                token.getTraceToken(), this::keyFor, Instant.now().getEpochSecond());

        assertEquals(ACME, token.getScope());
        assertEquals(ACME, claims.getScope());
        assertEquals(CRED_PAIR_PATH, claims.getRequester());
    }

    @Test
    void credPairGetsNoOtherTenantsOrPlatformToken() {
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintTraceToken(caller(CRED_PAIR, ACME), scope(GLOBEX))));
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintTraceToken(caller(CRED_PAIR, ACME), scope("platform"))));
    }

    @Test
    void subjectsThatNameNoOneStayUnauthenticated() throws Exception {
        String token = userToken().getTraceToken();
        for (String sub : List.of("", "cred-pair:", "cred-pair:a/b", "cred-pair:a b", "cred-pair:.x",
                "someservice", "cred-pair:café", "cred-pair:" + "a".repeat(220))) {
            assertNoSubject(() -> svc.mintTraceToken(caller(sub, ACME), scope("")));
            assertNoSubject(() -> watch(token, sub, ACME));
        }
    }

    @Test
    void credPairNeedsAWellFormedTenantClaim() throws Exception {
        String token = userToken().getTraceToken();
        assertNoSubject(() -> svc.mintTraceToken(caller(CRED_PAIR, null), scope("")));
        for (String tid : List.of("", "acme")) {
            assertNoSubject(() -> svc.mintTraceToken(caller(CRED_PAIR, tid), scope("")));
            assertNoSubject(() -> watch(token, CRED_PAIR, tid));
        }
    }

    @Test
    void compactSubjectWithoutTidRejectsBareCredPair() {
        assertNoSubject(() -> TraceTokens.compactSubject(CRED_PAIR));
    }

    @Test
    void anotherTenantsToken_isRefusedWithoutThePlatformRole() {
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintTraceToken(caller(USER, ACME), scope(GLOBEX))));
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintTraceToken(caller(ACME_SKIPPER, ACME), scope(GLOBEX))));
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintTraceToken(caller(OPERATOR, null), scope(GLOBEX))),
                "a /system service without the role");
    }

    @Test
    void platformToken_isRefusedWithoutThePlatformRole() {
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintTraceToken(caller(USER, ACME), scope("platform"))));
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintTraceToken(caller(ACME_SKIPPER, ACME), scope("platform"))));
    }

    @Test
    void thePlatformRole_getsAnyScope() throws Exception {
        assertEquals("platform", svc.mintTraceToken(caller(ADMIRAL, null), scope("platform")).getScope());
        assertEquals(GLOBEX, svc.mintTraceToken(caller(ADMIRAL, null), scope(GLOBEX)).getScope());
        assertEquals(ProtoException.INVALID_ARGUMENT,
                codeOf(() -> svc.mintTraceToken(caller(ADMIRAL, null), scope("nobody01"))), "no such tenant");
    }

    @Test
    void aCallerInNoTenant_mustNameTheScope() {
        assertEquals(ProtoException.FAILED_PRECONDITION,
                codeOf(() -> svc.mintTraceToken(caller(ADMIRAL, null), scope(""))));
    }

    @Test
    void configuredRoles_replaceTheDefaults() throws Exception {
        svc.setTraceRoles(Kernel.TraceRoles.newBuilder().addPlatformServices("operator").build());

        assertEquals("platform", svc.mintTraceToken(caller(OPERATOR, null), scope("platform")).getScope());
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> svc.mintTraceToken(caller(ADMIRAL, null), scope("platform"))));
    }

    // ---- Watching -----------------------------------------------------------

    @Test
    void theTenantsSkipper_watchesItsTenantsTrace_audited() throws Exception {
        Kernel.TraceTokenResponse token = userToken();

        Kernel.AuthorizeTraceWatchResponse allowed = watch(token.getTraceToken(), ACME_SKIPPER, ACME);

        assertEquals(token.getTraceId(), allowed.getTraceId());
        assertEquals(ACME, allowed.getScope());
        assertEquals("/users/" + XID, allowed.getRequester());
        assertEquals(token.getExp(), allowed.getExp());
        assertEquals("tenant", allowed.getRole());
        assertTrue(audited("audit: trace watch: watcher=/tenants/" + ACME + "/services/skipper",
                "role=tenant", "scope=" + ACME, "trace=" + TraceTokens.fingerprint(token.getTraceId())));
    }

    @Test
    void anotherTenantsSkipper_isRefused_audited() throws Exception {
        String token = userToken().getTraceToken();

        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> watch(token, GLOBEX_SKIPPER, GLOBEX)));
        assertTrue(audited("audit: trace watch refused: watcher=/tenants/" + GLOBEX + "/services/skipper"));
    }

    @Test
    void aServiceWithoutTheRole_andTheRequester_areRefusedByDefault() throws Exception {
        String token = userToken().getTraceToken();

        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> watch(token, ACME_DOCS, ACME)));
        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> watch(token, USER, ACME)),
                "end users watching their own traces is not a default");
    }

    @Test
    void requesterMayWatch_isAPolicyAFleetMayTurnOn() throws Exception {
        svc.setTraceRoles(TraceTokens.DEFAULT_ROLES.toBuilder().setRequesterMayWatch(true).build());
        String token = userToken().getTraceToken();

        assertEquals("requester", watch(token, USER, ACME).getRole());
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> watch(token, "spiffe://" + TRUST_DOMAIN + "/users/ffffffffffffffffffffffffffffffff",
                        ACME)), "another person of the tenant");
    }

    @Test
    void credPairWatchesItsOwnTraceOnlyWithRequesterMayWatch() throws Exception {
        String token = svc.mintTraceToken(caller(CRED_PAIR, ACME), scope("")).getTraceToken();

        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> watch(token, CRED_PAIR, ACME)));
        svc.setTraceRoles(TraceTokens.DEFAULT_ROLES.toBuilder().setRequesterMayWatch(true).build());
        Kernel.AuthorizeTraceWatchResponse allowed = watch(token, CRED_PAIR, ACME);
        assertEquals("requester", allowed.getRole());
        assertEquals(CRED_PAIR_PATH, allowed.getRequester());
        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> watch(token, "cred-pair:cp-other", ACME)));
        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> watch(token, CRED_PAIR, GLOBEX)));
    }

    @Test
    void seatrialsRoles_requesterWatchesOwnTraceOnly() throws Exception {
        svc.setTraceRoles(Kernel.TraceRoles.newBuilder().addTenantServices("skipper")
                .addPlatformServices("admiral").setRequesterMayWatch(true).build());
        String token = svc.mintTraceToken(caller(CRED_PAIR, ACME), scope("")).getTraceToken();

        assertEquals("requester", watch(token, CRED_PAIR, ACME).getRole());
        assertTrue(audited("audit: trace watch: watcher=" + CRED_PAIR_PATH, "role=requester"));
        assertWatchRefusedAndAudited(token, CRED_PAIR, GLOBEX);
        assertWatchRefusedAndAudited(token, "cred-pair:cp-other", ACME);
        assertWatchRefusedAndAudited(token, USER, ACME);
        assertWatchRefusedAndAudited(token, ACME_DOCS, ACME);
        assertWatchRefusedAndAudited(token, GLOBEX_SKIPPER, GLOBEX);
        assertEquals("tenant", watch(token, ACME_SKIPPER, ACME).getRole());
        assertEquals("platform", watch(token, ADMIRAL, "").getRole());
    }

    private void assertWatchRefusedAndAudited(String token, String watcher, String tid) {
        audit.list.clear();
        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> watch(token, watcher, tid)));
        assertTrue(audited("audit: trace watch refused"), watcher);
    }

    @Test
    void aRequesterPersonWithAnotherTenantsTidClaimIsRefused() throws Exception {
        svc.setTraceRoles(TraceTokens.DEFAULT_ROLES.toBuilder().setRequesterMayWatch(true).build());
        String token = userToken().getTraceToken();

        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> watch(token, USER, GLOBEX)));
    }

    @Test
    void aTenantServiceWhoseSubjectNamesAnotherTenantThanItsTidClaimIsRefused() throws Exception {
        String token = userToken().getTraceToken();

        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> watch(token, GLOBEX_SKIPPER, ACME)));
        assertEquals(ProtoException.PERMISSION_DENIED,
                codeOf(() -> watch(token, "/tenants/globex/services/skipper", ACME)));
    }

    @Test
    void theAdmiral_watchesAnyTenantsAndPlatformTraces_audited() throws Exception {
        assertEquals("platform", watch(userToken().getTraceToken(), ADMIRAL, "").getRole());
        String platform = svc.mintTraceToken(caller(ADMIRAL, null), scope("platform")).getTraceToken();
        assertEquals("platform", watch(platform, ADMIRAL, "").getRole());
        assertTrue(audited("audit: trace watch: watcher=/system/services/admiral", "role=platform"));
    }

    @Test
    void aPlatformTrace_isNotATenantRolesToWatch() throws Exception {
        String platform = svc.mintTraceToken(caller(ADMIRAL, null), scope("platform")).getTraceToken();

        assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> watch(platform, ACME_SKIPPER, ACME)));
    }

    @Test
    void aTokenThatDoesNotVerify_isUnauthenticated() throws Exception {
        String token = userToken().getTraceToken();
        String[] parts = token.split("\\.");
        JsonObject payload = part(token, 1);
        payload.addProperty("scope", GLOBEX);
        String forged = parts[0] + "." + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.toString().getBytes(StandardCharsets.UTF_8)) + "." + parts[2];

        assertEquals(ProtoException.UNAUTHENTICATED, codeOf(() -> watch(forged, GLOBEX_SKIPPER, GLOBEX)));
        assertEquals(ProtoException.UNAUTHENTICATED, codeOf(() -> watch("not.a-token", ACME_SKIPPER, ACME)));
        assertEquals(ProtoException.UNAUTHENTICATED, codeOf(() -> watch(token + "x", ACME_SKIPPER, ACME)));
        ProtoException refused = assertThrows(ProtoException.class, () -> watch(forged, GLOBEX_SKIPPER, GLOBEX));
        assertEquals("trace token: signature does not verify", refused.getMessage(), "the check, never the token");
    }

    @Test
    void malformedTraceTokensAreRefusedNamingTheCheckNeverTheToken() throws Exception {
        String token = userToken().getTraceToken();
        String[] parts = token.split("\\.");
        JsonObject payload = part(token, 1);
        payload.addProperty("trace_id", "AAAAAAAAAAAAAAAAAAAAAA");
        parts[1] = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.toString().getBytes(StandardCharsets.UTF_8));

        assertTokenRefused(String.join(".", parts), "signature does not verify");
        assertTokenRefused("x".repeat(600), "too long");
        assertTokenRefused("", "missing");
    }

    private void assertTokenRefused(String token, String check) {
        ProtoException refused = assertThrows(ProtoException.class, () -> watch(token, ACME_SKIPPER, ACME));
        assertEquals(ProtoException.UNAUTHENTICATED, refused.getCode());
        assertEquals("trace token: " + check, refused.getMessage());
    }

    @Test
    void noLogLine_carriesTheTraceIdOrTheToken() throws Exception {
        Kernel.TraceTokenResponse token = userToken();
        watch(token.getTraceToken(), ACME_SKIPPER, ACME);
        assertThrows(ProtoException.class, () -> watch(token.getTraceToken(), ACME_DOCS, ACME));

        assertFalse(audit.list.isEmpty());
        for (ILoggingEvent e : audit.list) {
            assertFalse(e.getFormattedMessage().contains(token.getTraceId()), e.getFormattedMessage());
            assertFalse(e.getFormattedMessage().contains(token.getTraceToken()), e.getFormattedMessage());
        }
    }

    private boolean audited(String... fragments) {
        return audit.list.stream().map(ILoggingEvent::getFormattedMessage).anyMatch(m -> {
            for (String f : fragments) {
                if (!m.contains(f)) {
                    return false;
                }
            }
            return true;
        });
    }
}
