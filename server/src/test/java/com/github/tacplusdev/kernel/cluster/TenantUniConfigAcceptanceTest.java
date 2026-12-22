// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.grpcserver.Authorizer;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Auth;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.grants.Grants;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.TenantAdmin;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass.TenantConfig;
import com.github.tacplusdev.kernel.model.types.services.kernel.ConfigStateServiceGrpc;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.kernel.TenantAdminGrpc;
import com.github.tacplusdev.kernel.model.types.services.kernel.TenantAdminGrpc.TenantAdminBlockingStub;
import com.github.tacplusdev.kernel.model.types.services.oauth.Oauth;
import com.github.tacplusdev.kernel.model.types.services.opa.Opa;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.opalib.Opalib;
import com.github.tacplusdev.kernel.model.types.sys.signin.Signin;
import com.github.tacplusdev.kernel.tacplusbackend.SecurityAuthenticator;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.CaMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigStateServiceServer;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.IdentityMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import com.google.protobuf.Message;
import com.google.protobuf.Timestamp;
import com.google.protobuf.util.JsonFormat;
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
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TenantUniConfigAcceptanceTest {
	private static final String ACME = "/tenants/acme";
	private static final String BETA = "/tenants/beta";
	private static final String DISPO = "/tenants/dispo";
	private static final String DOMAIN = "test.schematic.io";
	private static final String ISSUER = "https://idp.example.com";
	private static final String MARKER = "REDACTED";
	private static final String GET = "KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG";
	private static final String UPDATE = "KERNEL_TENANT_ADMIN_UPDATE_TENANT_CONFIG";
	private static final String GRANTS = TenantAdminServiceImpl.GRANT_MANAGEMENT;
	private static final String DELETE = "KERNEL_TENANT_ADMIN_DELETE_TENANT";
	private static final String ADMIN = "cred-pair:cp-admin";
	private static final String EDITOR = "cred-pair:cp-editor";
	private static final String READER = "cred-pair:cp-reader";
	private static final String PERSON = "spiffe://" + DOMAIN + "/users/person";

	private final String one = "sentinel-secret-ONE-" + UUID.randomUUID();
	private final String two = "sentinel-secret-TWO-" + UUID.randomUUID();
	private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
	@TempDir Path disk;
	private KeyRotator rotator;
	private InMemoryManager manager;
	private ConfigMap configMap;
	private IdentitySnapshot snapshot;
	private TenantAdminServiceImpl impl;
	private ConfigStateServiceServer stateServer;
	private Server server;
	private ManagedChannel channel;

	@BeforeEach
	void start() throws Exception {
		rotator = new KeyRotator(3600, 86_400, verifyingKeys::add,
				kid -> verifyingKeys.removeIf(j -> j.getKid().equals(kid)), () -> verifyingKeys, null);
		rotator.start();
		manager = new InMemoryManager();
		configMap = new ConfigMap(manager);
		seed(ACME, "acme");
		seed(BETA, "beta");
		startServer();
	}

	private void startServer() throws Exception {
		var authorizer = new Authorizer(new LocalJwkSource(() -> verifyingKeys));
		TenantAdmin.registerMethodAuth(authorizer);
		snapshot = new IdentitySnapshot(disk.toString(), null, null, null, () -> {
			try {
				return ClusterServer.snapshotConfigState(configMap);
			} catch (Exception e) {
				throw new IllegalStateException(e);
			}
		}, null, null, null);
		impl = new TenantAdminServiceImpl(configMap, () -> DOMAIN, snapshot::save, TestTenants.TYPES);
		var authenticator = new SecurityAuthenticator();
		authenticator.setKeyProvider(() -> JwkOuterClass.Jwks.newBuilder().addAllKeys(verifyingKeys).build());
		stateServer = new ConfigStateServiceServer(manager, authenticator);
		server = ServerBuilder.forPort(0)
				.intercept(Authorizer.headerCaptureInterceptor())
				.intercept(Auth.requestIdInterceptor())
				.addService(new TenantAdmin(impl, authorizer))
				.addService(ServerInterceptors.interceptForward(stateServer.bindService(), authenticator.callerInterceptor()))
				.build().start();
		channel = ManagedChannelBuilder.forAddress("localhost", server.getPort()).usePlaintext().build();
	}

	private void stopServer() throws InterruptedException {
		if (channel != null) channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
		if (server != null) server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
		if (stateServer != null) stateServer.close();
	}

	@AfterEach
	void stop() throws Exception {
		try {
			stopServer();
		} finally {
			rotator.stop();
		}
	}

	private void reload() throws Exception {
		stopServer();
		var saved = snapshot.load();
		assertNotNull(saved, "the mutating RPC must have written the kernel disk snapshot");
		manager = new InMemoryManager();
		configMap = new ConfigMap(manager);
		ClusterServer.rehydrateFromSnapshot(saved, new IdentityMap(manager), new CaMap(manager),
				new WorkloadMap(manager), configMap);
		startServer();
	}

	private void seed(String ns, String name) throws Exception {
		configMap.putTenants(ns, Kernel.Tenant.newBuilder().setName(name)
				.setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE).setConstraints(constraints()).build());
		configMap.putTenantConfigs(ns, Kernel.TenantConfigEntry.newBuilder()
				.setTenantName(ns).setConfig(baseline(ns)).build());
	}

	private static Kernel.Constraints constraints() {
		return Kernel.Constraints.newBuilder()
				.setEntitlementsCeiling(TenantAdminServiceImpl.buildFullEntitlements()).build();
	}

	private static Entitlements.TokenEntitlements grants(String... names) {
		return Entitlements.TokenEntitlements.newBuilder().addAllGrants(List.of(names)).build();
	}

	private TenantConfig baseline(String ns) {
		var editor = Credentials.CredPair.newBuilder().setId("cp-editor").setTenantName(ns)
				.setPublicKey(verifyingKeys.getFirst()).setEntitlements(grants(UPDATE)).addNamespaces("*").build();
		var retired = editor.toBuilder().setId("cp-retired")
				.setExpiresAt(Timestamp.newBuilder().setSeconds(1_735_689_600L));
		var reader = editor.toBuilder().setId("cp-reader").setEntitlements(grants(GET));
		var admin = editor.toBuilder().setId("cp-admin").setEntitlements(TenantAdminServiceImpl.buildFullEntitlements());
		return TenantConfig.newBuilder().setKernel(Credentials.KernelTenantConfig.newBuilder()
				.addCredPairs(editor).addCredPairs(retired).addCredPairs(reader).addCredPairs(admin)).build();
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

	private TenantAdminBlockingStub as(String subject, String ns, String... names) {
		var token = token(subject, ns);
		if (subject.equals(PERSON)) {
			token.setSubType("user");
			token.setTokenUse("access");
			token.setPrincipal(subject);
		}
		token.setServiceEntitlements(grants(names));
		return TenantAdminGrpc.newBlockingStub(channel).withInterceptors(bearer(token));
	}

	private static TenantConfig write(TenantAdminBlockingStub stub, String ns, TenantConfig cfg) {
		return stub.updateTenantConfig(Kernel.SetTenantConfigRequest.newBuilder()
				.setTenantNamespace(ns).setConfig(cfg).build());
	}

	private static TenantConfig read(TenantAdminBlockingStub stub, String ns) {
		return stub.getTenantConfig(Kernel.GetTenantConfigRequest.newBuilder().setTenantNamespace(ns).build());
	}

	private TenantConfig write(TenantConfig cfg) {
		return write(parentAdmin(), ACME, cfg);
	}

	private TenantConfig read() {
		return read(as(READER, ACME, GET), ACME);
	}

	private Oauth.OAuthTenantConfig oauthRead() {
		return oauthRead(ACME, ACME);
	}

	// The tenant pin admits an exact top-level tenant. Shared /system OAuth also serves nested tenants.
	private Oauth.OAuthTenantConfig oauthRead(String oauthNamespace, String tenantKey) {
		var token = token(SpiffeIds.build(DOMAIN, oauthNamespace, "oauth"), oauthNamespace);
		token.setSubType("service");
		token.setServiceName("oauth");
		var row = ConfigStateServiceGrpc.newBlockingStub(channel).withInterceptors(bearer(token))
				.getTenantConfigs(Kernel.TenantConfigsGetRequest.newBuilder().setKey(tenantKey).build());
		assertTrue(row.getFound());
		assertEquals(tenantKey, row.getValue().getTenantName());
		var cfg = row.getValue().getConfig();
		assertEquals(TenantConfig.newBuilder().setOauth(cfg.getOauth()).build(), cfg, "OAuth slice projection");
		return cfg.getOauth();
	}

	private static Oauth.OAuthProvider provider(String issuer, String secret) {
		return Oauth.OAuthProvider.newBuilder().setIssuerUrl(issuer).setClientId("oauth-client").setClientSecret(secret).build();
	}

	private static Opa.OpaTenantConfig opa(String entryPoint) {
		return Opa.OpaTenantConfig.newBuilder().setEntitlementsPolicy(Opalib.OpaPolicy.newBuilder()
				.setEntryPoint(entryPoint).setCreated(1_735_689_600L)).build();
	}

	private TenantConfig configured(String ns, String secret) {
		var cfg = baseline(ns).toBuilder().setOpa(opa("allow"));
		cfg.getKernelBuilder().getWorkloadKeyPolicyBuilder().setMaxLifetimeSeconds(3600);
		cfg.getOauthBuilder().setSigninIdpClientSecret(secret).addProviders(provider(ISSUER, secret))
				.addClaimMatchers(Oauth.ClaimMatcher.newBuilder().setProviderIssuerUrl(ISSUER)
						.setClaimKey("team").setClaimValue("blue"));
		return cfg.build();
	}

	private static TenantConfig withSecrets(TenantConfig original, String secret) {
		var cfg = original.toBuilder();
		boolean redacted = MARKER.equals(secret);
		cfg.getOauthBuilder().setSigninIdpClientSecret(secret).setSigninIdpClientSecretRedacted(redacted)
				.getProvidersBuilder(0).setClientSecret(secret).setClientSecretRedacted(redacted);
		return cfg.build();
	}

	private static void assertSecrets(Oauth.OAuthTenantConfig oauth, String expected) {
		assertEquals(1, oauth.getProvidersCount());
		assertEquals(ISSUER, oauth.getProviders(0).getIssuerUrl());
		assertAll(
				() -> assertEquals(expected, oauth.getProviders(0).getClientSecret(), "provider client_secret"),
				() -> assertEquals(expected, oauth.getSigninIdpClientSecret(), "signin_idp_client_secret"));
	}

	private static void assertNoSentinel(Object anyCallerVisibleOutput, String... sentinels) throws Exception {
		var representations = new ArrayList<String>();
		representations.add(anyCallerVisibleOutput.toString());
		if (anyCallerVisibleOutput instanceof Message message) {
			representations.add(JsonFormat.printer().print(message));
		} else if (anyCallerVisibleOutput instanceof StatusRuntimeException error) {
			representations.add(String.valueOf(error.getStatus().getDescription()));
			Metadata trailers = error.getTrailers();
			if (trailers != null) {
				representations.add(trailers.toString());
				for (String key : trailers.keys()) {
					if (key.endsWith(Metadata.BINARY_HEADER_SUFFIX)) {
						for (byte[] value : trailers.getAll(Metadata.Key.of(key, Metadata.BINARY_BYTE_MARSHALLER))) {
							representations.add(new String(value, StandardCharsets.ISO_8859_1));
						}
					} else {
						trailers.getAll(Metadata.Key.of(key, Metadata.ASCII_STRING_MARSHALLER)).forEach(representations::add);
					}
				}
			}
		}
		for (String value : representations) {
			for (String secret : sentinels) {
				assertFalse(value.contains(secret), "caller-visible output contains a sentinel secret");
			}
		}
	}

	private static StatusRuntimeException expect(Status.Code code, Executable call) {
		var error = assertThrows(StatusRuntimeException.class, call, "expected RPC status " + code);
		assertEquals(code, error.getStatus().getCode(), error.getStatus()::toString);
		return error;
	}

	private static void assertNamesField(StatusRuntimeException error, String field) {
		var description = error.getStatus().getDescription();
		assertNotNull(description);
		assertTrue(description.replace("_", "").toLowerCase(Locale.ROOT).contains(field), description);
	}

	@Test
	void oauthReadsBothWrittenSecrets() {
		write(configured(ACME, one));
		assertSecrets(oauthRead(), one);
	}

	@Test
	void updateResponseHidesSecrets() throws Exception {
		assertNoSentinel(write(configured(ACME, one)), one);
	}

	@Test
	void getResponseHidesSecrets() throws Exception {
		write(configured(ACME, one));
		assertNoSentinel(read(), one);
	}

	@Test
	void getReturnsValidatedRedactionMarkers() throws Exception {
		var cfg = configured(ACME, one);
		write(cfg);
		var exported = read(); // A successful Get has passed the generated response validator.
		assertSecrets(exported.getOauth(), MARKER);
		assertEquals(withSecrets(cfg, MARKER), exported);
		assertNoSentinel(exported, one);
	}

	@Test
	void unrelatedEditSurvivesDiskReloadWithBothSecrets() throws Exception {
		write(configured(ACME, one));
		write(read().toBuilder().setOpa(opa("updated")).build());
		reload();
		assertEquals(opa("updated"), read().getOpa());
		assertSecrets(oauthRead(), one);
	}

	@Test
	void markersPreserveBothStoredSecrets() {
		write(configured(ACME, one));
		write(as(EDITOR, ACME, UPDATE), ACME, read());
		assertSecrets(oauthRead(), one);
	}

	@Test
	void rotationWithARedactedFlagFailsWithoutChangingEitherSecret() throws Exception {
		write(configured(ACME, one));
		var exported = read();
		var changed = exported.toBuilder();
		changed.getOauthBuilder().setSigninIdpClientSecret(two);
		var error = expect(Status.Code.INVALID_ARGUMENT, () -> write(as(EDITOR, ACME, UPDATE), ACME, changed.build()));
		assertNoSentinel(error, one, two);
		reload();
		assertEquals(exported, read());
		assertSecrets(oauthRead(), one);
	}

	@Test
	void markerForNewIssuerRequiresASecret() throws Exception {
		var before = configured(ACME, one);
		write(before);
		var cfg = before.toBuilder();
		cfg.getOauthBuilder().addProviders(provider("https://new.example.com", MARKER));
		var error = expect(Status.Code.INVALID_ARGUMENT, () -> write(cfg.build()));
		assertNamesField(error, "clientsecret");
		assertNoSentinel(error, one);
		assertEquals(before.getOauth(), oauthRead());
	}

	@Test
	void signInMarkerFollowsOnlyTheSameIssuerAndClient() throws Exception {
		var cfg = configured(ACME, one).toBuilder();
		var signin = TestTenants.signInSettings(Signin.Provider.PROVIDER_CUSTOM).getSignin().toBuilder();
		signin.getIdpBuilder().setProtocol(Signin.IdpProtocol.IDP_PROTOCOL_OIDC)
				.setIssuer("https://company.example.com").setClientId("original")
				.setSubjectClaim("sub").setSubjectNonReassignable(true);
		cfg.getOauthBuilder().setSignin(signin);
		write(cfg.build());
		write(read());
		assertSecrets(oauthRead(), one);

		var before = oauthRead();
		var changed = read().toBuilder();
		var idp = changed.getOauthBuilder().getSigninBuilder().getIdpBuilder();
		idp.setIssuer("https://other.example.com");
		var error = expect(Status.Code.INVALID_ARGUMENT, () -> write(changed.build()));
		assertNamesField(error, "signinidpclientsecret");
		assertNoSentinel(error, one);
		idp.setIssuer(signin.getIdp().getIssuer()).setClientId("replacement");
		var clientError = expect(Status.Code.INVALID_ARGUMENT, () -> write(changed.build()));
		assertNamesField(clientError, "signinidpclientsecret");
		assertNoSentinel(clientError, one);
		var removed = read().toBuilder();
		removed.getOauthBuilder().clearSignin();
		var removalError = expect(Status.Code.INVALID_ARGUMENT, () -> write(removed.build()));
		assertTrue(removalError.getStatus().getDescription().contains("clear"));
		assertEquals(before, oauthRead());

		idp.setIssuer("https://other.example.com");
		changed.getOauthBuilder().setSigninIdpClientSecret(two).clearSigninIdpClientSecretRedacted();
		write(changed.build());
		reload();
		assertEquals(two, oauthRead().getSigninIdpClientSecret());
		assertEquals(one, oauthRead().getProviders(0).getClientSecret());
		assertNoSentinel(read(), one, two);
	}

	@Test
	void replacementRotatesBothRuntimeSecrets() {
		write(configured(ACME, one));
		assertSecrets(oauthRead(), one);
		write(as(EDITOR, ACME, UPDATE), ACME, withSecrets(read(), two));
		assertSecrets(oauthRead(), two);
	}

	@Test
	void rotationKeepsBothSecretsOutOfCallerOutputs() throws Exception {
		var outputs = new ArrayList<Object>();
		outputs.add(write(configured(ACME, one)));
		var exported = read();
		outputs.add(exported);
		outputs.add(write(as(EDITOR, ACME, UPDATE), ACME, withSecrets(exported, two)));
		outputs.add(read());
		outputs.add(expect(Status.Code.PERMISSION_DENIED, () -> read(as(EDITOR, ACME, UPDATE), ACME)));
		assertSecrets(oauthRead(), two);
		assertAll(outputs.stream().map(output -> () -> assertNoSentinel(output, one, two)));
	}

	@Test
	void rotatedSecretsSurviveDiskReload() throws Exception {
		write(configured(ACME, one));
		write(as(EDITOR, ACME, UPDATE), ACME, withSecrets(read(), two));
		reload();
		var runtime = oauthRead();
		var exported = read();
		assertEquals(1, runtime.getProvidersCount());
		assertEquals(1, exported.getOauth().getProvidersCount());
		// Boolean checks only: assertEquals would print a secret value when it fails.
		assertAll(
				() -> assertTrue(two.equals(runtime.getProviders(0).getClientSecret()),
						"recovered provider client_secret must be the replacement"),
				() -> assertTrue(two.equals(runtime.getSigninIdpClientSecret()),
						"recovered signin_idp_client_secret must be the replacement"),
				() -> assertFalse(JsonFormat.printer().print(runtime).contains(one),
						"recovered runtime config must not hold the old secret"),
				() -> assertTrue(MARKER.equals(exported.getOauth().getProviders(0).getClientSecret()),
						"provider client_secret must read back as the redaction marker"),
				() -> assertTrue(MARKER.equals(exported.getOauth().getSigninIdpClientSecret()),
						"signin_idp_client_secret must read back as the redaction marker"),
				() -> assertNoSentinel(exported, one, two));
	}

	/** Characterizes today's behaviour; it must be inverted when secret omission is supported on this write API. */
	@Test
	void today_omittedProviderSecretFailsRequestValidation() throws Exception {
		var cfg = configured(ACME, one);
		write(cfg);
		var omitted = cfg.toBuilder();
		omitted.getOauthBuilder().getProvidersBuilder(0).clearClientSecret();
		var error = expect(Status.Code.INVALID_ARGUMENT, () -> write(omitted.build()));
		assertNamesField(error, "clientsecret");
		assertNoSentinel(error, one);
		assertSecrets(oauthRead(), one);
	}

	@Test
	@Disabled("kernel#35: no UpdateConfig RPC exists yet; design only")
	void partialUpdatePreservesOmittedSecret() {
		write(configured(ACME, one));
		// Call UpdateConfig with a changed provider name and no client_secret.
		assertEquals("renamed", read().getOauth().getProviders(0).getName());
		assertSecrets(oauthRead(), one);
	}

	@Test
	@Disabled("kernel#35: no tenant config history RPC exists yet; design only")
	void historyHidesSecretsInEveryVersion() {
		// Write ONE, rotate to TWO, fetch each revision and check its output for both sentinels.
	}

	@Test
	void validationErrorDoesNotDiscloseRequestSecrets() throws Exception {
		var invalid = configured(ACME, one).toBuilder();
		invalid.getOauthBuilder().addProviders(provider("not-a-url", two));
		var error = expect(Status.Code.INVALID_ARGUMENT, () -> write(invalid.build()));
		assertNamesField(error, "issuerurl");
		assertNoSentinel(error, one, two);
	}

	private void assertPermittedEdit(String subject) {
		var before = read();
		var edited = edit(before, b -> b.getKernelBuilder().getWorkloadKeyPolicyBuilder().setMaxLifetimeSeconds(60));
		write(as(subject, ACME, UPDATE), ACME, edited);
		assertEquals(edited, read());
	}

	@Test
	void updateOnlyCredPairMayEditSettings() {
		assertPermittedEdit(EDITOR);
	}

	@Test
	void updateOnlyPersonMayEditSettings() {
		assertPermittedEdit(PERSON);
	}

	@Test
	void readOnlyCallerCannotWrite() {
		var before = read();
		var edited = edit(before, b -> b.getKernelBuilder().getWorkloadKeyPolicyBuilder().setMaxLifetimeSeconds(60));
		expect(Status.Code.PERMISSION_DENIED, () -> write(as(READER, ACME, GET), ACME, edited));
		assertEquals(before, read());
	}

	@Test
	void updateGrantCannotWriteSiblingTenant() {
		var betaReader = as(READER, BETA, GET);
		var before = read(betaReader, BETA);
		var edited = edit(before, b -> b.getKernelBuilder().getWorkloadKeyPolicyBuilder().setMaxLifetimeSeconds(60));
		expect(Status.Code.PERMISSION_DENIED, () -> write(as(EDITOR, ACME, UPDATE), BETA, edited));
		assertEquals(before, read(betaReader, BETA));
	}

	// The editor holds only UPDATE. Each edit gives a credential a grant its token does not hold.
	private static List<TenantConfig> selfGrants(TenantConfig before) {
		var ownPair = before.toBuilder();
		var editor = ownPair.getKernelBuilder().getCredPairsBuilder(0);
		assertEquals("cp-editor", editor.getId());
		assertEquals(grants(UPDATE), editor.getEntitlements());
		editor.getEntitlementsBuilder().addGrants(GET);
		var newPair = before.toBuilder();
		newPair.getKernelBuilder().addCredPairs(before.getKernel().getCredPairs(0).toBuilder()
				.setId("cp-minted").setEntitlements(TenantAdminServiceImpl.buildFullEntitlements()));
		return List.of(ownPair.build(), newPair.build());
	}

	@Test
	void delegatedEditorCannotGrantItselfMore() {
		var before = read();
		for (TenantConfig widened : selfGrants(before)) {
			expect(Status.Code.PERMISSION_DENIED, () -> write(as(EDITOR, ACME, UPDATE), ACME, widened));
			assertEquals(before, read());
		}
	}

	private static TenantConfig edit(TenantConfig before, Consumer<TenantConfig.Builder> change) {
		var edited = before.toBuilder();
		change.accept(edited);
		return edited.build();
	}

	private static TenantConfig addPair(TenantConfig before, String id, Entitlements.TokenEntitlements entitlements) {
		return edit(before, b -> b.getKernelBuilder().addCredPairs(before.getKernel().getCredPairs(0)
				.toBuilder().setId(id).setEntitlements(entitlements)));
	}

	private static Kernel.UpdateTenantGrantsResponse updateGrants(TenantAdminBlockingStub stub, TenantConfig cfg) {
		return stub.updateTenantGrants(Kernel.UpdateTenantGrantsRequest.newBuilder().setTenantNamespace(ACME)
				.addAllCredPairs(cfg.getKernel().getCredPairsList()).build());
	}

	private static String[] fullGrants() {
		return TenantAdminServiceImpl.buildFullEntitlements().getGrantsList().toArray(String[]::new);
	}

	private void assertDenied(TenantConfig before, Executable call) {
		expect(Status.Code.PERMISSION_DENIED, call);
		assertEquals(before, read());
	}

	@Test
	void editorCannotGrantAnotherPrincipalMore() {
		// Start the reader with no grants so adding GET is an actual delegation.
		var before = write(edit(read(), b -> b.getKernelBuilder().getCredPairsBuilder(2).clearEntitlements()));
		var editor = as(EDITOR, ACME, UPDATE);
		for (var attempt : List.of(
				edit(before, b -> b.getKernelBuilder().getCredPairsBuilder(2).setEntitlements(grants(GET))),
				edit(before, b -> b.getKernelBuilder().getCredPairsBuilder(1).clearExpiresAt()),
				edit(before, b -> b.getKernelBuilder().getCredPairsBuilder(2)
						.setPublicKey(rotator.getActiveJwk(KeyRotator.SigAlg.ES256))),
				addPair(before, "cp-new", grants(UPDATE)),
				edit(before, b -> b.getKernelBuilder().removeCredPairs(2)))) {
			assertDenied(before, () -> write(editor, ACME, attempt));
		}
	}

	@Test
	void editorCannotChangePeopleEntitlementsOrIdentitySources() {
		var before = write(configured(ACME, one));
		var editor = as(EDITOR, ACME, UPDATE);
		for (var attempt : List.of(
				edit(before, b -> b.setOpa(opa("changed"))),
				edit(before, b -> b.getOauthBuilder().addProviders(provider("https://other.example.com", two))),
				edit(before, b -> b.getOauthBuilder().addClaimMatchers(Oauth.ClaimMatcher.newBuilder()
						.setProviderIssuerUrl(ISSUER).setClaimKey("team").setClaimValue("green"))))) {
			assertDenied(before, () -> write(editor, ACME, attempt));
			assertSecrets(oauthRead(), one);
		}
	}

	@Test
	void editorNonGrantEditsStillWork() {
		var before = write(configured(ACME, one));
		var editor = as(EDITOR, ACME, UPDATE);
		var policy = edit(before, b -> b.getKernelBuilder().getWorkloadKeyPolicyBuilder().setMaxLifetimeSeconds(90));
		assertEquals(policy, write(editor, ACME, policy));
		var described = edit(policy, b -> b.getKernelBuilder().getCredPairsBuilder(3).setDescription("tenant admin"));
		assertEquals(described, write(editor, ACME, described));
		assertEquals(described, write(editor, ACME, withSecrets(described, two)));
		assertEquals(described, read());
		assertSecrets(oauthRead(), two);
	}

	@Test
	void grantAdminWithinScopeSucceeds() {
		var before = write(configured(ACME, one));
		var admin = as(EDITOR, ACME, UPDATE, GET, GRANTS);
		var added = addPair(before, "cp-added", grants(GET));
		assertEquals(added, write(admin, ACME, added));
		var another = addPair(added, "cp-another", grants(GET));
		assertEquals(another.getKernel().getCredPairsList(), updateGrants(admin, another).getCredPairsList());
		assertEquals(another, read());
		assertSecrets(oauthRead(), one);
		assertEquals(added.getKernel().getCredPairsList(), updateGrants(admin, added).getCredPairsList());
		assertEquals(added, read());
		assertSecrets(oauthRead(), one);
	}

	@Test
	void grantsOnlyCallerUsesUpdateTenantGrants() {
		var admin = as(PERSON, ACME, GRANTS, GET);
		var added = addPair(read(), "cp-added", grants(GET));
		updateGrants(admin, added);
		assertEquals(added, read());
		var harmless = edit(added, b -> b.getKernelBuilder().getWorkloadKeyPolicyBuilder().setMaxLifetimeSeconds(30));
		assertDenied(added, () -> write(admin, ACME, harmless));
	}

	@Test
	void grantAdminBeyondScopeRefused() {
		var before = write(edit(read(), b -> b.getKernelBuilder().getCredPairsBuilder(0)
				.setEntitlements(grants(UPDATE, GRANTS, GET))));
		var admin = as(EDITOR, ACME, UPDATE, GRANTS, GET);
		for (var attempt : List.of(
				addPair(before, "cp-too-wide", grants(DELETE)),
				edit(before, b -> b.getKernelBuilder().getCredPairsBuilder(0).getEntitlementsBuilder().addGrants(DELETE)),
				edit(before, b -> b.getKernelBuilder().removeCredPairs(3)),
				edit(before, b -> b.getKernelBuilder().getCredPairsBuilder(3).setEntitlements(grants(GET))))) {
			assertDenied(before, () -> write(admin, ACME, attempt));
			assertDenied(before, () -> updateGrants(admin, attempt));
		}
		assertDenied(before, () -> write(admin, ACME, edit(before, b -> b.setOpa(opa("changed")))));
	}

	@Test
	void rootPathsUnchanged() {
		assertTrue(Grants.lookup(GRANTS).isPresent());
		assertEquals("UpdateTenantGrants", Grants.lookup(GRANTS).orElseThrow().rpc);
		for (String wildcard : List.of("KERNEL_ANY", "KERNEL_WRITE_ANY")) {
			assertTrue(Grants.normalize(List.of(wildcard)).contains(GRANTS), wildcard);
		}
		var cfg = addPair(configured(ACME, one), "cp-full", TenantAdminServiceImpl.buildFullEntitlements());
		var response = write(as("cred-pair:root", "/", fullGrants()), ACME, cfg);
		assertEquals(withSecrets(cfg, MARKER), response);
		assertEquals(response, read());
		assertSecrets(oauthRead(), one);
	}

	// ---- sign-in settings (kernel#134) ----

	private static TenantConfig withSettings(TenantConfig before, long accessLifetimeSeconds) {
		return edit(before, b -> b.getKernelBuilder().setSettings(
				TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE).toBuilder()
						.setAccessTokenLifetimeSeconds(accessLifetimeSeconds)));
	}

	@Test
	void otherWritesKeepTheSignInSettings() throws Exception {
		TenantAdminServiceImpl.seedBootstrapTenants(configMap,
				List.of(Kernel.BootstrapTenant.newBuilder().setName("acme").setTid("acme0001").build()));
		var configured = withSettings(configured(ACME, one), 300);
		write(configured);
		var settings = configured.getKernel().getSettings();

		updateGrants(parentAdmin(), addPair(read(), "cp-added", grants(GET)));
		assertEquals(settings, read().getKernel().getSettings());
		var key = parentAdmin().createWorkloadKey(Kernel.CreateWorkloadKeyRequest.newBuilder().setTenantNamespace(ACME)
				.setPublicKey(rotator.getActiveJwk(KeyRotator.SigAlg.ES256))
				.setSubject("spiffe://" + DOMAIN + "/tenants/acme0001/services/worker").addAudiences("tenantecho").build());
		assertEquals(settings, read().getKernel().getSettings());
		parentAdmin().revokeWorkloadKey(Kernel.RevokeWorkloadKeyRequest.newBuilder()
				.setTenantNamespace(ACME).setId(key.getId()).build());
		assertEquals(settings, read().getKernel().getSettings());
		write(withSecrets(read(), two));
		reload();
		assertEquals(settings, read().getKernel().getSettings());
		assertSecrets(oauthRead(), two);
	}

	@Test
	void aSettingsEditKeepsTheOAuthSecrets() throws Exception {
		write(withSettings(configured(ACME, one), 300));
		var edited = withSettings(read(), 600);
		write(edited);
		reload();
		assertEquals(edited, read());
		assertSecrets(oauthRead(), one);
	}

	/** They decide who becomes a principal of the tenant, so editing them takes the tenant's full authority. */
	@Test
	void onlyTheTenantsFullAuthorityWritesSignInSettings() {
		var before = write(withSettings(read(), 300));
		var edited = withSettings(before, 600);
		assertDenied(before, () -> write(as(EDITOR, ACME, UPDATE), ACME, edited));
		assertDenied(before, () -> write(as(EDITOR, ACME, UPDATE, GET, GRANTS), ACME, edited));
		assertDenied(before, () -> write(as(ADMIN, BETA, fullGrants()), ACME, edited));
		assertDenied(before, () -> write(as(EDITOR, ACME, UPDATE), ACME,
				edit(before, b -> b.getKernelBuilder().clearSettings())));
		assertEquals(edited, write(parentAdmin(), ACME, edited));
		assertEquals(before, write(as("cred-pair:root", "/", fullGrants()), ACME, before));
	}

	/** Snapshots are validated whole: an invalid row let into memory would fail every later save. */
	@Test
	void invalidSignInSettingsAreRefusedAndLaterWritesStillSave() throws Exception {
		var before = write(withSettings(read(), 300));
		var noSignIn = edit(before, b -> b.getKernelBuilder().getSettingsBuilder().clearSignin());
		var negative = withSettings(before, -1);
		var badProofAge = edit(before, b -> b.getKernelBuilder().getSettingsBuilder().getSigninBuilder()
				.setMaxProofAgeSeconds(-1));
		for (var invalid : List.of(noSignIn, negative, badProofAge)) {
			expect(Status.Code.INVALID_ARGUMENT, () -> write(invalid));
			assertEquals(before, read());
		}
		var unrelated = edit(before, b -> b.getKernelBuilder().getWorkloadKeyPolicyBuilder().setMaxLifetimeSeconds(60));
		write(unrelated);
		reload();
		assertEquals(unrelated, read());
	}

	/**
	 * A write whose snapshot fails is not acknowledged. As for every tenant
	 * config write, the live value has changed: a restart restores the last
	 * saved one, unless a later save succeeded first.
	 */
	@Test
	void unsavedSignInSettingsAreNotAcknowledged() throws Exception {
		var before = write(withSettings(read(), 300));
		var edited = withSettings(before, 600);
		// A regular file where the snapshot's directory has to be (IdentitySnapshotFailureTest).
		Path saved = disk.resolve("_root");
		Path aside = disk.resolve("aside");
		Files.move(saved, aside);
		Files.writeString(saved, "not a directory");

		assertThrows(StatusRuntimeException.class, () -> write(edited));
		assertEquals(edited, read());

		Files.delete(saved);
		Files.move(aside, saved);
		reload();
		assertEquals(before, read());
	}

	@Test
	void aRecreatedTenantHasNoSignInSettings() throws Exception {
		var parent = as("cred-pair:root", "/", fullGrants());
		var first = createDisposable();
		write(parent, DISPO, withSettings(baseline(DISPO), 300));
		recreate(parent, first);
		reload();
		assertFalse(configMap.getTenantConfigs(DISPO).getConfig().getKernel().hasSettings());
	}

	@Test
	void getGrantCannotReadSiblingTenant() {
		expect(Status.Code.PERMISSION_DENIED, () -> read(as(READER, BETA, GET), ACME));
	}

	@Test
	void updateGrantCannotReadConfig() {
		expect(Status.Code.PERMISSION_DENIED, () -> read(as(EDITOR, ACME, UPDATE), ACME));
	}

	private TenantAdminBlockingStub parentAdmin() {
		return as(ADMIN, ACME, fullGrants());
	}

	private Kernel.Tenant createDisposable() {
		return impl.createTenant(TestTenants.provisioner(), Kernel.CreateTenantRequest.newBuilder().setTenantType(TestTenants.TYPE)
				.setTenantNamespace(DISPO).setConstraints(constraints()).build());
	}

	private void recreate(TenantAdminBlockingStub parent, Kernel.Tenant first) {
		parent.deleteTenant(Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(DISPO).build());
		var next = createDisposable();
		assertEquals(first.getName(), next.getName());
		assertFalse(first.getTid().isEmpty());
		assertFalse(next.getTid().isEmpty());
		assertNotEquals(first.getTid(), next.getTid(), "recreation must allocate a fresh tid");
		assertTrue(first.hasCreatedAt() && next.hasCreatedAt());
		assertTrue(Instant.ofEpochSecond(next.getCreatedAt().getSeconds(), next.getCreatedAt().getNanos())
				.isAfter(Instant.ofEpochSecond(first.getCreatedAt().getSeconds(), first.getCreatedAt().getNanos())));
		expect(Status.Code.NOT_FOUND, () -> read(parent, DISPO));
	}

	@Test
	void sanitizedRestoreRequiresSeparateSecrets() throws Exception {
		var parent = as("cred-pair:root", "/", fullGrants());
		var first = createDisposable();
		var initial = configured(DISPO, one);
		write(parent, DISPO, initial);
		var exported = read(parent, DISPO);
		assertSecrets(exported.getOauth(), MARKER);
		assertEquals(withSecrets(initial, MARKER), exported);
		assertNoSentinel(exported, one);
		recreate(parent, first);
		reload();
		var restoreParent = as("cred-pair:root", "/", fullGrants());
		expect(Status.Code.NOT_FOUND, () -> read(restoreParent, DISPO));
		var error = expect(Status.Code.INVALID_ARGUMENT, () -> write(restoreParent, DISPO, exported));
		assertNamesField(error, "clientsecret");
		assertNoSentinel(error, one, two);
		expect(Status.Code.NOT_FOUND, () -> read(restoreParent, DISPO));
		assertNoSentinel(write(restoreParent, DISPO, withSecrets(exported, two)), one, two);
		reload();
		var restored = read(as("cred-pair:root", "/", fullGrants()), DISPO);
		assertNoSentinel(restored, one, two);
		assertEquals(exported, restored);
		var runtime = oauthRead("/system", DISPO);
		assertSecrets(runtime, two);
		assertNoSentinel(runtime, one);
	}

	@Test
	void replacementDropsOmittedProvider() {
		var parent = as("cred-pair:root", "/", fullGrants());
		createDisposable();
		var both = configured(DISPO, one).toBuilder();
		both.getOauthBuilder().addProviders(provider("https://second.example.com", two));
		write(parent, DISPO, both.build());
		var export = read(parent, DISPO).toBuilder();
		assertEquals(2, export.getOauth().getProvidersCount());
		export.getOauthBuilder().removeProviders(1);
		write(parent, DISPO, export.build());
		var providers = read(parent, DISPO).getOauth().getProvidersList();
		assertEquals(List.of(ISSUER), providers.stream().map(Oauth.OAuthProvider::getIssuerUrl).toList());
	}

	@Test
	void grantUpdateAndExplicitCarryForwardReproduceWholeExport() throws Exception {
		var seed = Kernel.BootstrapTenant.newBuilder().setName("acme").setTid("acme0001").build();
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(seed));
		var root = as("cred-pair:root", "/", fullGrants());
		var whole = addPair(configured(ACME, one), "cp-added", grants(GET));
		write(root, ACME, whole);
		reload();
		assertEquals("acme0001", configMap.getTenants(ACME).getTid());
		var expected = read();
		assertNoSentinel(expected, one);
		assertEquals(withSecrets(whole, MARKER), expected);
		assertSecrets(oauthRead(), one);

		// The grant RPC changes only the pairs in an existing configuration.
		var admin = recreateAcme("acme0002", expected);
		var base = configured(ACME, two);
		write(admin, ACME, base);
		assertEquals(withSecrets(base, MARKER), read(admin, ACME));
		updateGrants(admin, whole);
		reload();
		assertEquals("acme0002", configMap.getTenants(ACME).getTid());
		var restored = read();
		assertNoSentinel(restored, one, two);
		assertEquals(expected, restored);
		assertSecrets(oauthRead(), two);

		// A full replacement must carry forward any grants the caller wants to keep.
		var third = "sentinel-secret-THREE-" + UUID.randomUUID();
		admin = recreateAcme("acme0003", expected);
		updateGrants(admin, whole);
		reload();
		var grantsOnly = read();
		assertEquals(whole.getKernel().getCredPairsList(), grantsOnly.getKernel().getCredPairsList());
		assertFalse(grantsOnly.hasOauth());
		var replacement = configured(ACME, third);
		var retained = replacement.toBuilder();
		retained.getKernelBuilder().clearCredPairs().addAllCredPairs(grantsOnly.getKernel().getCredPairsList());
		write(as("cred-pair:root", "/", fullGrants()), ACME, retained.build());
		reload();
		assertEquals("acme0003", configMap.getTenants(ACME).getTid());
		var roundTrip = read();
		assertNoSentinel(roundTrip, one, two, third);
		assertEquals(expected, roundTrip);
		assertSecrets(oauthRead(), third);

		// Omitting cp-added from a later replacement drops it.
		write(as("cred-pair:root", "/", fullGrants()), ACME, replacement);
		reload();
		var withoutAddedPair = read();
		assertNoSentinel(withoutAddedPair, one, two, third);
		assertEquals(withSecrets(replacement, MARKER), withoutAddedPair);
		assertNotEquals(expected, withoutAddedPair);
		assertSecrets(oauthRead(), third);
	}

	private TenantAdminBlockingStub recreateAcme(String tid, TenantConfig redacted) throws Exception {
		var root = as("cred-pair:root", "/", fullGrants());
		root.deleteTenant(Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(ACME).build());
		// Top-level tenants come from the registry or bootstrap, not CreateTenant.
		var seed = Kernel.BootstrapTenant.newBuilder().setName("acme").setTid(tid).build();
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(seed));
		expect(Status.Code.NOT_FOUND, () -> read(root, ACME));
		// The marker cannot recover a secret from a previous tenant with this name.
		var error = expect(Status.Code.INVALID_ARGUMENT, () -> write(root, ACME, redacted));
		assertNamesField(error, "clientsecret");
		assertNoSentinel(error, one, two);
		expect(Status.Code.NOT_FOUND, () -> read(root, ACME));
		return root;
	}

	@Test
	@Disabled("kernel#35: no UpdateConfig RPC exists yet; design only")
	void partialUpdatesReproduceExport() {
		// Restore the baseline, apply UpdateConfig partials and compare Get with the full replacement export.
	}

	@Test
	@Disabled("kernel#35: no partial UpdateConfig RPC exists yet; design only")
	void mixedWritesReproduceExport() {
		// Recreate, replace the baseline, apply a partial and a granular edit, then compare the equivalent Get payloads.
	}
}
