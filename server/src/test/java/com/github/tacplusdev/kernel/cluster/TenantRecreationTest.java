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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Pins the configuration and credential lifetime of a tenant incarnation (kernel#35, 2026-12-10). */
class TenantRecreationTest {
	private static final String ACME = "/tenants/acme";
	private static final String DISPO = ACME + "/dispo";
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
		var impl = new TenantAdminServiceImpl(configMap, () -> DOMAIN, snapshot::save);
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
				.intercept(Auth.requestIdInterceptor()).addService(new TenantAdmin(impl, authorizer))
				.addService(ServerInterceptors.interceptForward(stateServer.bindService(), authenticator.callerInterceptor()))
				.build().start();
		channel = ManagedChannelBuilder.forAddress("localhost", server.getPort()).usePlaintext().build();
		parent = as("cp-admin", ACME, full);
		bootstrapper = as("cp-bootstrap", ACME, grants(MANAGE));
		reader = pair(DISPO, "cp-reader", grants(GET));
		firstAdmin = pair(DISPO, "cp-first", ADMIN_GRANTS);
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
		var headers = new Metadata();
		headers.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER), "Bearer " + token.getBase64());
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
				.getTenantConfigs(Kernel.TenantConfigsGetRequest.newBuilder().setKey(DISPO).build());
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
		return assertNoSentinel(parent.createTenant(Kernel.CreateTenantRequest.newBuilder().setTenantNamespace(DISPO)
				.setConstraints(Kernel.Constraints.newBuilder().setEntitlementsCeiling(ADMIN_GRANTS)).build()));
	}

	private void recreate(Kernel.Tenant first) throws Exception {
		assertNoSentinel(parent.deleteTenant(Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(DISPO).build()));
		var saved = snapshot.load();
		assertNotNull(saved);
		assertNoSentinel(saved.toString());
		assertFalse(saved.getTenantConfigsList().stream().anyMatch(row -> row.getTenantName().equals(DISPO)));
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
				.setTenantNamespace(DISPO).build()));
	}

	private TenantConfig write(TenantAdminBlockingStub caller, TenantConfig cfg) throws Exception {
		return assertNoSentinel(caller.updateTenantConfig(Kernel.SetTenantConfigRequest.newBuilder()
				.setTenantNamespace(DISPO).setConfig(cfg).build()));
	}

	private void setGrants(CredPair... pairs) throws Exception {
		var response = assertNoSentinel(bootstrapper.updateTenantGrants(Kernel.UpdateTenantGrantsRequest.newBuilder()
				.setTenantNamespace(DISPO).addAllCredPairs(List.of(pairs)).build()));
		assertEquals(List.of(pairs), response.getCredPairsList());
	}

	private void bootstrapOnce(CredPair admin) throws Exception {
		assertFalse(configMap.getTenantConfigs(DISPO).getFirstAdminBootstrapped());
		setGrants(reader, admin);
		assertTrue(configMap.getTenantConfigs(DISPO).getFirstAdminBootstrapped());
		var second = pair(DISPO, "cp-second", ADMIN_GRANTS);
		var error = refusal(Status.Code.PERMISSION_DENIED, () -> setGrants(reader, admin, second));
		assertTrue(error.getStatus().getDescription().endsWith("the tenant's first admin pair was already bootstrapped"));
	}

	/** Deletion clears the config, its secrets, its cred pairs and its one-time bootstrap (kernel#35). */
	@Test
	void recreatedTenantForgetsTheOldIncarnation() throws Exception {
		var first = create();
		write(parent, configured());
		bootstrapOnce(firstAdmin);

		recreate(first);
		refusal(Status.Code.NOT_FOUND, () -> read(parent));
		var missing = configMap.getTenantConfigs(DISPO);
		assertTrue(missing.getTenantName().isEmpty());
		assertEquals(0, missing.getConfig().getKernel().getCredPairsCount());
		assertFalse(missing.getFirstAdminBootstrapped());
		assertNoSentinel(configMap.proto().toString());
		assertFalse(assertNoSentinel(oauthRead()).getFound());

		// The recreated tenant holds none of the old pairs and may bootstrap its own first admin once.
		var fresh = TenantConfig.newBuilder();
		fresh.getKernelBuilder().addCredPairs(reader);
		write(parent, fresh.build());
		bootstrapOnce(pair(DISPO, "cp-new", ADMIN_GRANTS));
		assertEquals(List.of("cp-reader", "cp-new"), configMap.getTenantConfigs(DISPO).getConfig().getKernel()
				.getCredPairsList().stream().map(CredPair::getId).toList());
	}

	/**
	 * Today's behaviour, open question for Jody (kernel#35): an access token minted for the old
	 * incarnation's admin pair, still unexpired, reads the recreated tenant of the same name, although
	 * its tid names the tombstoned incarnation. Decision tenant-deletion-2026-10-27 says tokens already
	 * issued are not chased because they are short-lived; it does not address a recreation within that
	 * lifetime. Invert this test if kernel is to refuse a token whose tid is not the tenant's current tid.
	 */
	@Test
	void today_anUnexpiredTokenOfTheOldIncarnationReadsTheRecreatedTenant() throws Exception {
		var first = create();
		write(parent, configured());
		bootstrapOnce(firstAdmin);
		var token = token("cred-pair:" + firstAdmin.getId(), DISPO).setTid(first.getTid());
		token.setServiceEntitlements(firstAdmin.getEntitlements());
		var oldAdmin = TenantAdminGrpc.newBlockingStub(channel).withInterceptors(bearer(token));
		assertEquals(read(parent), read(oldAdmin));

		recreate(first);
		var fresh = TenantConfig.newBuilder();
		fresh.getKernelBuilder().addCredPairs(reader);
		write(parent, fresh.build());
		bootstrapOnce(pair(DISPO, "cp-new", ADMIN_GRANTS));
		assertEquals(read(parent), read(oldAdmin));
		// Its settings write is refused only because the old pair is absent (self-lockout guard).
		var edit = read(parent).toBuilder();
		edit.getKernelBuilder().getWorkloadKeyPolicyBuilder().setMaxLifetimeSeconds(60);
		var error = refusal(Status.Code.INVALID_ARGUMENT, () -> write(oldAdmin, edit.build()));
		assertTrue(error.getStatus().getDescription().contains("self-lockout guard"));
	}

	/** The full setter plus separate secrets and grants reproduces both saved payloads (kernel#35). */
	@Test
	void restoreReproducesTheSavedConfig() throws Exception {
		var first = create();
		write(parent, configured());
		var export = read(parent);
		assertEquals(withSecrets(configured(), "REDACTED"), export);
		bootstrapOnce(firstAdmin);
		var bootstrappedExport = read(parent);
		var raw = configMap.getTenantConfigs(DISPO);

		recreate(first);
		var error = refusal(Status.Code.INVALID_ARGUMENT, () -> write(parent, export));
		assertTrue(error.getStatus().getDescription().contains("client_secret"));
		write(parent, withSecrets(export, one));
		assertEquals(export, read(parent));
		bootstrapOnce(firstAdmin);
		assertEquals(bootstrappedExport, read(parent));
		// Compare the entire entry without printing either copy of the stored secrets on failure.
		assertTrue(raw.equals(configMap.getTenantConfigs(DISPO)), "restored TenantConfigEntry differs");

		var row = oauthRead();
		assertTrue(row.getFound());
		assertEquals(DISPO, row.getValue().getTenantName());
		var oauth = row.getValue().getConfig().getOauth();
		assertEquals(1, oauth.getProvidersCount());
		assertTrue(one.equals(oauth.getProviders(0).getClientSecret()), "runtime provider secret differs");
		assertTrue(one.equals(oauth.getSigninIdpClientSecret()), "runtime sign-in secret differs");
	}
}
