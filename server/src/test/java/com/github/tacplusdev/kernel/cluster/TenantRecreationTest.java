// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.grpcserver.Authorizer;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Auth;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.TenantAdmin;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials.CredPair;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements.TokenEntitlements;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass.TenantConfig;
import com.github.tacplusdev.kernel.model.types.services.kernel.ConfigStateServiceGrpc;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.kernel.TenantAdminGrpc;
import com.github.tacplusdev.kernel.model.types.services.kernel.TenantAdminGrpc.TenantAdminBlockingStub;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.tacplusbackend.SecurityAuthenticator;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigStateServiceServer;
import com.google.protobuf.Message;
import com.google.protobuf.util.JsonFormat;
import com.google.protobuf.util.Timestamps;
import io.grpc.ClientInterceptor;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.ServerBuilder;
import io.grpc.ServerInterceptors;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.MetadataUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Pins the configuration and credential lifetime of a tenant incarnation (kernel#35, 2026-12-10). */
class TenantRecreationTest {
	private static final String ACME = "/tenants/acme";
	private static final String DISPO = "/tenants/dispo";
	private static final String DOMAIN = "test.schematic.io";
	private static final String ISSUER = "https://idp.example.com";
	private static final String GET = "KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG";
	private static final String UPDATE = "KERNEL_TENANT_ADMIN_UPDATE_TENANT_CONFIG";
	private static final String MANAGE = TenantAdminServiceImpl.GRANT_MANAGEMENT;
	private static final TokenEntitlements ADMIN_GRANTS = grants(GET, UPDATE, MANAGE);

	@TempDir Path disk;
	private final String one = "sentinel-secret-ONE-" + UUID.randomUUID();
	private final List<JwkOuterClass.Jwk> keys = new CopyOnWriteArrayList<>();
	private final InMemoryManager manager = new InMemoryManager();
	private final ConfigMap configMap = new ConfigMap(manager);
	private final KeyRotator rotator = new KeyRotator(3600, 86_400, keys::add,
			kid -> keys.removeIf(j -> j.getKid().equals(kid)), () -> keys, null);
	private String tenant;
	private TenantAdminServiceImpl impl;
	private IdentitySnapshot snapshot;
	private ConfigStateServiceServer stateServer;
	private Server server;
	private ManagedChannel channel;
	private TenantAdminBlockingStub parent;
	private TenantAdminBlockingStub bootstrapper;
	private CredPair reader;
	private CredPair firstAdmin;

	@BeforeEach
	void start() throws Exception {
		rotator.start();
		snapshot = new IdentitySnapshot(disk.toString(), null, null, null, () -> {
			try {
				return ClusterServer.snapshotConfigState(configMap);
			} catch (Exception e) {
				throw new IllegalStateException(e);
			}
		}, null, null, null);
		impl = new TenantAdminServiceImpl(configMap, () -> DOMAIN, snapshot::save);
		TestTenants.create(impl, configMap, ACME);
		var full = TenantAdminServiceImpl.buildFullEntitlements();
		var parentConfig = TenantConfig.newBuilder();
		parentConfig.getKernelBuilder().addCredPairs(pair(ACME, "cp-admin", full))
				.addCredPairs(pair(ACME, "cp-bootstrap", grants(MANAGE)));
		configMap.putTenantConfigs(ACME, Kernel.TenantConfigEntry.newBuilder()
				.setTenantName(ACME).setConfig(parentConfig).build());

		var authorizer = new Authorizer(new LocalJwkSource(() -> keys));
		TenantAdmin.registerMethodAuth(authorizer);
		var authenticator = new SecurityAuthenticator();
		authenticator.setKeyProvider(() -> JwkOuterClass.Jwks.newBuilder().addAllKeys(keys).build());
		stateServer = new ConfigStateServiceServer(manager, authenticator);
		server = ServerBuilder.forPort(0).intercept(Authorizer.headerCaptureInterceptor())
				.intercept(new TenantIncarnationInterceptor(() -> keys, configMap))
				.intercept(Auth.requestIdInterceptor()).addService(new TenantAdmin(impl, authorizer))
				.addService(ServerInterceptors.interceptForward(stateServer.bindService(), authenticator.callerInterceptor()))
				.build().start();
		channel = ManagedChannelBuilder.forAddress("localhost", server.getPort()).usePlaintext().build();
	}

	private void useTenant(String namespace, String parentNamespace) {
		tenant = namespace;
		parent = as("cp-admin", parentNamespace, TenantAdminServiceImpl.buildFullEntitlements());
		bootstrapper = as("cp-bootstrap", parentNamespace, grants(MANAGE));
		reader = pair(tenant, "cp-reader", grants(GET));
		firstAdmin = pair(tenant, "cp-first", ADMIN_GRANTS);
	}

	@AfterEach
	void stop() throws Exception {
		try {
			if (channel != null) channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
			if (server != null) server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
			if (stateServer != null) stateServer.close();
		} finally {
			rotator.stop();
		}
	}

	private static TokenEntitlements grants(String... names) {
		return TokenEntitlements.newBuilder().addAllGrants(List.of(names)).build();
	}

	private CredPair pair(String ns, String id, TokenEntitlements entitlements) {
		return CredPair.newBuilder().setTenantName(ns).setId(id).setPublicKey(keys.getFirst())
				.setEntitlements(entitlements).addNamespaces("*").build();
	}

	private TokenWrapper token(String subject, String ns) {
		long now = Instant.now().getEpochSecond();
		var token = TokenWrapper.create().setSubject(subject).setIssuer("https://kernel.test/oidc")
				.setAudience("kernel").setIssuedAt(now).setExpiration(now + 3600).setJTI(UUID.randomUUID().toString());
		token.setNamespace(ns);
		return token;
	}

	private ClientInterceptor bearer(TokenWrapper token) {
		token.sign(rotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519));
		return authorization("Bearer " + token.getBase64());
	}

	private ClientInterceptor authorization(String value) {
		var headers = new Metadata();
		headers.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER), value);
		return MetadataUtils.newAttachHeadersInterceptor(headers);
	}

	private TenantAdminBlockingStub as(String id, String ns, TokenEntitlements entitlements) {
		var token = token("cred-pair:" + id, ns);
		token.setServiceEntitlements(entitlements);
		return TenantAdminGrpc.newBlockingStub(channel).withInterceptors(bearer(token));
	}

	private Kernel.TenantConfigsValueResponse oauthRead() {
		var token = token(SpiffeIds.build(DOMAIN, "/system", "oauth"), "/system");
		token.setSubType("service");
		token.setServiceName("oauth");
		return ConfigStateServiceGrpc.newBlockingStub(channel).withInterceptors(bearer(token))
				.getTenantConfigs(Kernel.TenantConfigsGetRequest.newBuilder().setKey(tenant).build());
	}

	private TenantConfig configured() {
		var cfg = TenantConfig.newBuilder();
		cfg.getKernelBuilder().addCredPairs(reader).getWorkloadKeyPolicyBuilder().setMaxLifetimeSeconds(3600);
		cfg.getOpaBuilder().getEntitlementsPolicyBuilder().setEntryPoint("allow").setCreated(1_735_689_600L);
		cfg.getOauthBuilder().addProvidersBuilder().setIssuerUrl(ISSUER).setClientId("oauth-client");
		cfg.getOauthBuilder().addClaimMatchersBuilder().setProviderIssuerUrl(ISSUER).setClaimKey("team").setClaimValue("blue");
		return withSecrets(cfg.build(), one);
	}

	private static TenantConfig withSecrets(TenantConfig config, String secret) {
		var cfg = config.toBuilder();
		cfg.getOauthBuilder().setSigninIdpClientSecret(secret).getProvidersBuilder(0).setClientSecret(secret);
		return cfg.build();
	}

	private void assertNoSentinel(String value) {
		assertFalse(value.contains(one), "output contains a sentinel secret");
	}

	private <T extends Message> T assertNoSentinel(T response) throws Exception {
		assertNoSentinel(response.toString());
		assertNoSentinel(JsonFormat.printer().print(response));
		return response;
	}

	private StatusRuntimeException refusal(Executable call) {
		var error = assertThrows(StatusRuntimeException.class, call);
		assertNoSentinel(error.toString());
		var trailers = error.getTrailers();
		if (trailers != null) {
			for (String key : trailers.keys()) {
				if (key.endsWith(Metadata.BINARY_HEADER_SUFFIX)) {
					for (byte[] value : trailers.getAll(Metadata.Key.of(key, Metadata.BINARY_BYTE_MARSHALLER))) {
						assertNoSentinel(new String(value, StandardCharsets.ISO_8859_1));
					}
				} else {
					trailers.getAll(Metadata.Key.of(key, Metadata.ASCII_STRING_MARSHALLER)).forEach(this::assertNoSentinel);
				}
			}
		}
		return error;
	}

	private StatusRuntimeException refusal(Status.Code code, Executable call) {
		var error = refusal(call);
		assertEquals(code, error.getStatus().getCode());
		return error;
	}

	private Kernel.Tenant create() throws Exception {
		if (DISPO.equals(tenant)) {
			// Top-level tenants come from the registry's bootstrap path (kernel#69).
			return assertNoSentinel(TestTenants.create(impl, configMap, tenant,
					Kernel.Constraints.newBuilder().setEntitlementsCeiling(ADMIN_GRANTS).build()));
		}
		return assertNoSentinel(parent.createTenant(Kernel.CreateTenantRequest.newBuilder().setTenantNamespace(tenant)
				.setConstraints(Kernel.Constraints.newBuilder().setEntitlementsCeiling(ADMIN_GRANTS)).build()));
	}

	private void recreate(Kernel.Tenant first) throws Exception {
		assertNoSentinel(parent.deleteTenant(Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(tenant).build()));
		var saved = snapshot.load();
		assertNotNull(saved);
		assertNoSentinel(saved.toString());
		assertFalse(saved.getTenantConfigsList().stream().anyMatch(row -> row.getTenantName().equals(tenant)));
		var next = create();
		assertEquals(first.getName(), next.getName());
		assertFalse(first.getTid().isEmpty());
		assertFalse(next.getTid().isEmpty());
		assertNotEquals(first.getTid(), next.getTid());
		assertTrue(first.hasCreatedAt() && next.hasCreatedAt());
		assertTrue(Timestamps.compare(next.getCreatedAt(), first.getCreatedAt()) > 0);
	}

	private TenantConfig read(TenantAdminBlockingStub caller) throws Exception {
		return assertNoSentinel(caller.getTenantConfig(Kernel.GetTenantConfigRequest.newBuilder()
				.setTenantNamespace(tenant).build()));
	}

	private TenantConfig write(TenantAdminBlockingStub caller, TenantConfig cfg) throws Exception {
		return assertNoSentinel(caller.updateTenantConfig(Kernel.SetTenantConfigRequest.newBuilder()
				.setTenantNamespace(tenant).setConfig(cfg).build()));
	}

	private void setGrants(CredPair... pairs) throws Exception {
		var response = assertNoSentinel(bootstrapper.updateTenantGrants(Kernel.UpdateTenantGrantsRequest.newBuilder()
				.setTenantNamespace(tenant).addAllCredPairs(List.of(pairs)).build()));
		assertEquals(List.of(pairs), response.getCredPairsList());
	}

	private void bootstrapOnce(CredPair admin) throws Exception {
		assertFalse(configMap.getTenantConfigs(tenant).getFirstAdminBootstrapped());
		setGrants(reader, admin);
		assertTrue(configMap.getTenantConfigs(tenant).getFirstAdminBootstrapped());
		var second = pair(tenant, "cp-second", ADMIN_GRANTS);
		var error = refusal(Status.Code.PERMISSION_DENIED, () -> setGrants(reader, admin, second));
		assertTrue(error.getStatus().getDescription().endsWith("the tenant's first admin pair was already bootstrapped"));
	}

	/** Deletion clears the config, its secrets, its cred pairs and its one-time bootstrap (kernel#35). */
	@Test
	void recreatedTenantForgetsTheOldIncarnation() throws Exception {
		useTenant(ACME + "/dispo", ACME);
		var first = create();
		write(parent, configured());
		bootstrapOnce(firstAdmin);

		recreate(first);
		refusal(Status.Code.NOT_FOUND, () -> read(parent));
		var missing = configMap.getTenantConfigs(tenant);
		assertTrue(missing.getTenantName().isEmpty());
		assertEquals(0, missing.getConfig().getKernel().getCredPairsCount());
		assertFalse(missing.getFirstAdminBootstrapped());
		assertNoSentinel(configMap.proto().toString());
		assertFalse(assertNoSentinel(oauthRead()).getFound());

		// The recreated tenant holds none of the old pairs and may bootstrap its own first admin once.
		var fresh = TenantConfig.newBuilder();
		fresh.getKernelBuilder().addCredPairs(reader);
		write(parent, fresh.build());
		bootstrapOnce(pair(tenant, "cp-new", ADMIN_GRANTS));
		assertEquals(List.of("cp-reader", "cp-new"), configMap.getTenantConfigs(tenant).getConfig().getKernel()
				.getCredPairsList().stream().map(CredPair::getId).toList());
	}

	private TokenWrapper adminToken(CredPair admin, String tid) {
		var token = token("cred-pair:" + admin.getId(), tenant).setTid(tid);
		token.setServiceEntitlements(admin.getEntitlements());
		return token;
	}

	private TenantAdminBlockingStub adminWithTid(CredPair admin, String tid) {
		return TenantAdminGrpc.newBlockingStub(channel).withInterceptors(bearer(adminToken(admin, tid)));
	}

	private void assertStale(Executable call) {
		var status = refusal(Status.Code.PERMISSION_DENIED, call).getStatus();
		assertTrue(status.getDescription().startsWith(TenantIds.STALE_TID + ": "), status::getDescription);
	}

	private CredPair bootstrapNewAdmin() throws Exception {
		var fresh = TenantConfig.newBuilder();
		fresh.getKernelBuilder().addCredPairs(reader);
		write(parent, fresh.build());
		var admin = pair(tenant, "cp-new", ADMIN_GRANTS);
		bootstrapOnce(admin);
		return admin;
	}

	private List<TenantAdminBlockingStub> adminCallers(CredPair admin, String tid) {
		var token = adminToken(admin, tid);
		var stub = TenantAdminGrpc.newBlockingStub(channel);
		var bearerCaller = stub.withInterceptors(bearer(token));
		return List.of(bearerCaller, stub.withInterceptors(authorization(token.getBase64())));
	}

	private void bootstrapTopLevelAdmin(CredPair admin) throws Exception {
		assertFalse(configMap.getTenantConfigs(tenant).getFirstAdminBootstrapped());
		var pairs = List.of(reader, admin);
		var response = assertNoSentinel(parent.updateTenantGrants(Kernel.UpdateTenantGrantsRequest.newBuilder()
				.setTenantNamespace(tenant).addAllCredPairs(pairs).build()));
		assertEquals(pairs, response.getCredPairsList());
		assertTrue(configMap.getTenantConfigs(tenant).getFirstAdminBootstrapped());
	}

	private List<TenantAdminBlockingStub> bootstrapFirstIncarnation(String tid) throws Exception {
		assertEquals(tid, configMap.getTenants(tenant).getTid());
		write(parent, configured());
		bootstrapTopLevelAdmin(firstAdmin);
		var callers = adminCallers(firstAdmin, tid);
		var expected = read(parent);
		for (var caller : callers) {
			assertEquals(expected, read(caller));
		}
		return callers;
	}

	private void assertRecreatedIncarnation(String tid, List<TenantAdminBlockingStub> oldCallers) throws Exception {
		assertEquals(tid, configMap.getTenants(tenant).getTid());
		// The new incarnation holds a config before the old token tries it, so a
		// refusal is the incarnation check, not a NOT_FOUND of an empty tenant.
		var admin = pair(tenant, "cp-new", ADMIN_GRANTS);
		bootstrapTopLevelAdmin(admin);
		var original = read(parent);
		var edit = original.toBuilder();
		edit.getKernelBuilder().addCredPairs(pair(tenant, "cp-extra-reader", grants(GET)));
		// The old admin writing its own pair back into the new incarnation: a write
		// kernel would take from a token it lets through (it keeps the caller's pair).
		var takeover = edit.clone();
		takeover.getKernelBuilder().addCredPairs(firstAdmin);
		assertAll(oldCallers.stream().<Executable>flatMap(caller -> Stream.of(
				() -> assertStale(() -> read(caller)),
				() -> assertStale(() -> write(caller, takeover.build())))));
		assertEquals(original, read(parent));

		var callers = adminCallers(admin, tid);
		assertEquals(original, read(callers.getFirst()));
		assertEquals(edit.build(), write(callers.getFirst(), edit.build()));
		assertEquals(edit.build(), read(callers.getLast()));
		assertEquals(original, write(callers.getLast(), original));
		assertEquals(original, read(parent));
	}

	/** Registry removal and DeleteTenant allow the same top-level name to return under a new tid (kernel#35). */
	@Test
	void aTopLevelTenantRecreatedThroughTheRegistryRefusesTheOldIncarnation() throws Exception {
		useTenant("/tenants/zeta", "/");
		var registry = new TenantRegistry(configMap, snapshot::save);
		var first = Kernel.TenantRegistryEntry.newBuilder().setName("zeta").setTid("zeta0001")
				.setKubernetesNamespace("zeta").setVersion(1).build();
		var next = first.toBuilder().setTid("zeta0002").build();
		assertEquals(TenantRegistry.Outcome.APPLIED, registry.apply(first));
		var oldCallers = bootstrapFirstIncarnation(first.getTid());

		assertTrue(registry.remove(first.getTid()));
		var immutable = assertThrows(ProtoException.class, () -> registry.apply(next));
		assertEquals(ProtoException.FAILED_PRECONDITION, immutable.getCode());
		assertEquals(first.getTid(), configMap.getTenants(tenant).getTid());
		assertNoSentinel(parent.deleteTenant(Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(tenant).build()));
		var reused = assertThrows(ProtoException.class, () -> registry.apply(first.toBuilder().setVersion(2).build()));
		assertEquals(ProtoException.ALREADY_EXISTS, reused.getCode());
		assertEquals(Kernel.Tenant.getDefaultInstance(), configMap.getTenants(tenant));

		assertEquals(TenantRegistry.Outcome.APPLIED, registry.apply(next));
		assertRecreatedIncarnation(next.getTid(), oldCallers);
	}

	/** Boot seeding after DeleteTenant requires a new tid for the same top-level name (kernel#35). */
	@Test
	void aTopLevelTenantReseededAtBootRefusesTheOldIncarnation() throws Exception {
		useTenant("/tenants/zeta", "/");
		var first = Kernel.BootstrapTenant.newBuilder().setName("zeta").setTid("seed0001").build();
		var next = first.toBuilder().setTid("seed0002").build();
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(first));
		var oldCallers = bootstrapFirstIncarnation(first.getTid());

		assertNoSentinel(parent.deleteTenant(Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(tenant).build()));
		var reused = assertThrows(ProtoException.class,
				() -> TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(first)));
		assertEquals(ProtoException.FAILED_PRECONDITION, reused.getCode());
		assertTrue(reused.getMessage().contains("bootstrap tenant(s) not seeded"));
		assertEquals(Kernel.Tenant.getDefaultInstance(), configMap.getTenants(tenant));

		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(next));
		assertRecreatedIncarnation(next.getTid(), oldCallers);
	}

	/** Jody decided on 2026-12-11 to refuse the old incarnation's unexpired token (kernel#35 Q1). */
	@Test
	void anUnexpiredTokenOfTheOldIncarnationIsRefused() throws Exception {
		useTenant(DISPO, "/");
		var first = create();
		write(parent, configured());
		bootstrapOnce(firstAdmin);
		var oldAdmin = adminWithTid(firstAdmin, first.getTid());
		assertEquals(read(parent), read(oldAdmin));

		recreate(first);
		bootstrapNewAdmin();
		var edit = read(parent).toBuilder();
		edit.getKernelBuilder().getWorkloadKeyPolicyBuilder().setMaxLifetimeSeconds(60);
		assertAll(() -> assertStale(() -> read(oldAdmin)),
				() -> assertStale(() -> write(oldAdmin, edit.build())));
	}

	@Test
	void aRawTokenOfTheOldIncarnationCannotRead() throws Exception {
		useTenant(DISPO, "/");
		var first = create();
		write(parent, configured());
		bootstrapOnce(firstAdmin);
		var token = adminToken(firstAdmin, first.getTid());
		token.sign(rotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519));
		var caller = TenantAdminGrpc.newBlockingStub(channel).withInterceptors(authorization(token.getBase64()));
		assertEquals(read(parent), read(caller));

		recreate(first);
		bootstrapNewAdmin();
		assertStale(() -> read(caller));
	}

	@Test
	void aTokenNamingAnotherLiveTenantsTidIsRefused() throws Exception {
		useTenant(DISPO, "/");
		create();
		write(parent, configured());
		bootstrapOnce(firstAdmin);
		String acmeTid = configMap.getTenants(ACME).getTid();
		assertFalse(acmeTid.isEmpty());
		var other = adminWithTid(firstAdmin, acmeTid);
		assertStale(() -> read(other));
	}

	@Test
	void aTokenCarryingTheCurrentTidIsServed() throws Exception {
		useTenant(DISPO, "/");
		recreate(create());
		var admin = bootstrapNewAdmin();
		assertEquals(read(parent), read(adminWithTid(admin, configMap.getTenants(DISPO).getTid())));
	}

	@Test
	void aTokenOfADeletedTenantIsRefused() throws Exception {
		useTenant(DISPO, "/");
		var first = create();
		var oldAdmin = adminWithTid(firstAdmin, first.getTid());
		assertNoSentinel(parent.deleteTenant(Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(DISPO).build()));
		assertStale(() -> read(oldAdmin));
	}

	/** The full setter plus separate secrets and grants reproduces both saved payloads (kernel#35). */
	@Test
	void restoreReproducesTheSavedConfig() throws Exception {
		useTenant(ACME + "/dispo", ACME);
		var first = create();
		write(parent, configured());
		var export = read(parent);
		assertEquals(withSecrets(configured(), "REDACTED"), export);
		bootstrapOnce(firstAdmin);
		var bootstrappedExport = read(parent);
		var raw = configMap.getTenantConfigs(tenant);

		recreate(first);
		var error = refusal(Status.Code.INVALID_ARGUMENT, () -> write(parent, export));
		assertTrue(error.getStatus().getDescription().contains("client_secret"));
		write(parent, withSecrets(export, one));
		assertEquals(export, read(parent));
		bootstrapOnce(firstAdmin);
		assertEquals(bootstrappedExport, read(parent));
		// Compare the entire entry without printing either copy of the stored secrets on failure.
		assertTrue(raw.equals(configMap.getTenantConfigs(tenant)), "restored TenantConfigEntry differs");

		var row = oauthRead();
		assertTrue(row.getFound());
		assertEquals(tenant, row.getValue().getTenantName());
		var oauth = row.getValue().getConfig().getOauth();
		assertEquals(1, oauth.getProvidersCount());
		assertTrue(one.equals(oauth.getProviders(0).getClientSecret()), "runtime provider secret differs");
		assertTrue(one.equals(oauth.getSigninIdpClientSecret()), "runtime sign-in secret differs");
	}
}
