// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.grpcserver.Authorizer;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.Mint;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.UserMint;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.sys.minter.Minter;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.kernel.MintGrpc;
import com.github.tacplusdev.kernel.model.types.services.kernel.UserMintGrpc;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.minter.MinterGrpc;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.model.types.sys.trace.Trace;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.ServerBuilder;
import io.grpc.ServerInterceptors;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.AbstractStub;
import io.grpc.stub.MetadataUtils;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * fleet-seatrials#132's question (kernel#113, tacplus#265): does every kernel
 * hop of a tenant caller's traced call carry the caller's tid? A hop with no
 * tid shows on the tenant's watch as a marker (eventbus#63).
 *
 * <p>Kernel's real generated wrappers, wired as {@code ClusterServer} wires
 * them ({@link ClusterServer#traceMints}) behind the production interceptors,
 * with a list standing in for eventbus's trace topic: each rpc is called with a trace id in
 * field 200 and a token kernel signed for a caller of tenant alpha, and every
 * TraceEvent the wrapper emits is checked for its trace id, tid, peer and
 * status.
 */
class TraceHopTidTest {

    private static final String TRUST_DOMAIN = "test.schematic.io";
    private static final String ISSUER = "https://kernel.test/oidc";
    private static final String ALPHA = "alpha001";
    private static final String ALPHA_NS = "/tenants/alpha";
    private static final String BETA = "beta0001";
    private static final String XID = "0123456789abcdef0123456789abcdef";
    private static final String ALPHA_DOCS = ALPHA_NS + "/services/docmanager";
    private static final String EVENTBUS = "/system/services/eventbus";
    // The peers tacplus#265 derives: a service's location-agnostic path
    // (cross-test/fixtures/trace_token_vectors.json). A person's is none yet:
    // the chassis builds it from a bare sub, and kernel signs a person's sub as
    // the SPIFFE id spiffe://<td>/users/<xid>, which it cannot take. When a
    // tacplus re-pin derives it, this fails: it is /users/<xid>, the path of
    // that id, as kernel's own compact subject (TraceTokens.compactSubject).
    private static final String ALPHA_USER_PEER = "";
    private static final String ALPHA_DOCS_PEER = "/system/services/docmanager";
    private static final String TRACE = "Px3k9QmZ_r2aT7vLc0Yh-w";

    private static final Metadata.Key<String> AUTHORIZATION =
            Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);

    private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
    private final ConfigMap configMap = new ConfigMap(new InMemoryManager());
    private final List<Trace.TraceEvent> events = new CopyOnWriteArrayList<>();
    private KeyRotator keyRotator;
    private Authorizer authorizer;
    private Server server;
    private ManagedChannel channel;

    @BeforeEach
    void setUp() throws Exception {
        TenantIds.claim(configMap, ALPHA, ALPHA_NS);
        TenantIds.claim(configMap, BETA, "/tenants/beta");
        keyRotator = new KeyRotator(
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
                ArrayList::new,  // delegates
                List::of,        // grants
                null, null, null,
                name -> null,
                (name, chain) -> { },
                () -> TRUST_DOMAIN,
                ISSUER,
                null, null,
                configMap,
                new WorkloadMap(new InMemoryManager()),
                new PrincipalMap(new InMemoryManager()),
                new com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap(new InMemoryManager()),
                null, null, null, null);
        authorizer = new Authorizer(new LocalJwkSource(() -> verifyingKeys));
        Mint.registerMethodAuth(authorizer);

        Mint mint = new Mint(svc, authorizer);
        Minter minter = new Minter(svc, authorizer);
        UserMint userMint = new UserMint(svc, authorizer);
        userMint.setAuthenticateFunc((UserMint.Authenticator) targetNamespace ->
                Authorizer.identityClaims(authorizer.authenticateWithToken(Authorizer.AUTH_HEADER_CTX_KEY.get())));
        ClusterServer.traceMints("kernel-0", events::add, mint, minter, userMint);

        server = ServerBuilder.forPort(0)
                .addService(ServerInterceptors.intercept(mint, Authorizer.headerCaptureInterceptor()))
                .addService(ServerInterceptors.intercept(minter, Authorizer.headerCaptureInterceptor()))
                .addService(ServerInterceptors.intercept(userMint, Authorizer.headerCaptureInterceptor()))
                .build()
                .start();
        channel = ManagedChannelBuilder.forAddress("localhost", server.getPort()).usePlaintext().build();
    }

    @AfterEach
    void tearDown() throws Exception {
        channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        authorizer.close();
        keyRotator.stop();
    }

    /** A service token kernel signed: sub the SPIFFE id of path, tid the tenant's (null: none). */
    private String serviceToken(String path, String tid) {
        TokenWrapper t = signed("spiffe://" + TRUST_DOMAIN + path);
        t.setSubType("service");
        t.setTokenUse("service");
        t.setServiceName(path.substring(path.lastIndexOf('/') + 1));
        t.setNamespace(path.substring(0, path.indexOf("/services/")));
        return sign(t, tid);
    }

    /**
     * A person's access token in alpha, as kernel's per-tenant exchange signs
     * it: sub the person's own SPIFFE id (SpiffeIds.userSubject), the tenant in
     * namespace and tid.
     */
    private String alphaUserToken() {
        TokenWrapper t = signed(SpiffeIds.userSubject(TRUST_DOMAIN, XID));
        t.setSubType("user");
        t.setTokenUse("access");
        t.setNamespace(ALPHA_NS);
        return sign(t, ALPHA);
    }

    private static TokenWrapper signed(String sub) {
        long now = Instant.now().getEpochSecond();
        return TokenWrapper.create()
                .setIssuer(ISSUER)
                .setSubject(sub)
                .setAudience("kernel")
                .setIssuedAt(now)
                .setExpiration(now + 3600)
                .setJTI(UUID.randomUUID().toString());
    }

    private String sign(TokenWrapper t, String tid) {
        if (tid != null) {
            t.setTid(tid);
        }
        t.sign(keyRotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519));
        return t.getBase64();
    }

    private static <S extends AbstractStub<S>> S as(S stub, String bearer) {
        Metadata h = new Metadata();
        h.put(AUTHORIZATION, "Bearer " + bearer);
        return stub.withInterceptors(MetadataUtils.newAttachHeadersInterceptor(h));
    }

    /** The two events of one traced hop: its request and its response, in order. */
    private void assertHop(String tid, String peer, int status) {
        assertEquals(2, events.size(), "one traced call is two events, request and response: " + events);
        assertEquals(Trace.TraceEventKind.TRACE_EVENT_KIND_INTERNAL_REQUEST, events.get(0).getKind());
        assertEquals(Trace.TraceEventKind.TRACE_EVENT_KIND_INTERNAL_RESPONSE, events.get(1).getKind());
        for (Trace.TraceEvent e : events) {
            assertEquals(TRACE, e.getTraceId(), "the inbound trace id");
            assertEquals("kernel", e.getRound().getService());
            assertEquals("kernel-0", e.getRound().getInstanceId());
            assertEquals(tid, e.getTid(), "the verified caller's tid claim");
            assertEquals(peer, e.getPeer(), "the verified caller's compact subject");
        }
        assertEquals(status, events.get(1).getStatus());
    }

    private static Kernel.TraceTokenRequest traced(String scope) {
        return Kernel.TraceTokenRequest.newBuilder().setScope(scope).setTraceId(TRACE).build();
    }

    // ---- MintTraceToken: alpha's person and alpha's service ------------------

    @Test
    void userMintTraceToken_carriesThePersonsTid() {
        Kernel.TraceTokenResponse r = as(UserMintGrpc.newBlockingStub(channel), alphaUserToken())
                .mintTraceToken(traced(""));
        assertEquals(ALPHA, r.getScope());
        assertHop(ALPHA, ALPHA_USER_PEER, Status.Code.OK.value());
    }

    @Test
    void userMintTraceToken_refused_carriesTheTidAndTheStatus() {
        StatusRuntimeException e = assertThrows(StatusRuntimeException.class,
                () -> as(UserMintGrpc.newBlockingStub(channel), alphaUserToken())
                        .mintTraceToken(traced(BETA)));
        assertEquals(Status.Code.PERMISSION_DENIED, e.getStatus().getCode());
        assertHop(ALPHA, ALPHA_USER_PEER, Status.Code.PERMISSION_DENIED.value());
    }

    @Test
    void mintTraceToken_carriesTheServicesTid() {
        Kernel.TraceTokenResponse r = as(MintGrpc.newBlockingStub(channel), serviceToken(ALPHA_DOCS, ALPHA))
                .mintTraceToken(traced(""));
        assertEquals(ALPHA, r.getScope());
        assertHop(ALPHA, ALPHA_DOCS_PEER, Status.Code.OK.value());
    }

    // ---- AuthorizeTraceWatch: eventbus asks, as itself ----------------------

    /**
     * Eventbus is the verified caller, a /system service with no tid; the
     * watcher and its tid are in the body, eventbus's word, which kernel's
     * wrapper does not verify. The hop carries none and is a marker on the
     * watcher's watch.
     */
    @Test
    void authorizeTraceWatch_carriesEventbusesNoTid() {
        String trace = as(UserMintGrpc.newBlockingStub(channel), alphaUserToken())
                .mintTraceToken(Kernel.TraceTokenRequest.getDefaultInstance()).getTraceToken();
        assertTrue(events.isEmpty(), "an untraced call emits nothing");
        Kernel.AuthorizeTraceWatchResponse r = as(MintGrpc.newBlockingStub(channel), serviceToken(EVENTBUS, null))
                .authorizeTraceWatch(Kernel.AuthorizeTraceWatchRequest.newBuilder()
                        .setTraceToken(trace)
                        .setWatcher("spiffe://" + TRUST_DOMAIN + ALPHA_NS + "/services/skipper")
                        .setWatcherTid(ALPHA)
                        .setTraceId(TRACE)
                        .build());
        assertEquals(ALPHA, r.getScope());
        assertHop("", EVENTBUS, Status.Code.OK.value());
    }

    // ---- The token exchange: minter.Minter/MintToken -------------------------

    /**
     * The exchange a tenant's client makes for each service it calls (the
     * generated client_im's MintToken, field 200 set by seatrials' client).
     * Pinned as it is: tacplus's generators trace no rpc whose request is a
     * sys type, and MintToken self-authenticates, so its wrapper verifies no
     * caller to take a tid from. When a tacplus re-pin starts tracing it, this
     * fails: assert the hop carries the tid of the token the handler verified.
     */
    @Test
    void mintToken_isNotTracedYet_aTacplusGap() {
        Tokenrequest.TokenMintRequest req = Tokenrequest.TokenMintRequest.newBuilder()
                .setInputToken(serviceToken(ALPHA_DOCS, ALPHA))
                .addServiceAuds("tenantecho")
                .setTraceId(TRACE)
                .build();
        try {
            MinterGrpc.newBlockingStub(channel).mintToken(req);
        } catch (StatusRuntimeException refused) {
            // The outcome is the handler's; the question is what the wrapper emits.
        }
        assertEquals(List.of(), events, "minter.Minter/MintToken emits no trace event (tacplus generator)");
    }
}
