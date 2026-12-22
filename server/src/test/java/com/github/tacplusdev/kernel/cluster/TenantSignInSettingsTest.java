// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.clients.vservices.userentitlements.OpaEvalGrpcClient;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass.TenantConfig;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.signin.Signin;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.model.types.vservices.userentitlements.Userentitlements;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.CaMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.IdentityMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import com.google.protobuf.Struct;
import com.google.protobuf.Value;
import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.MethodDescriptor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A sign-in into a tenant fails closed on the tenant's sign-in settings
 * (kernel#70), which kernel keeps in the tenant's own config (kernel#134): a
 * tenant without them has every sign-in refused, writing nothing; a people
 * provider they do not offer is refused too; and their token lifetimes apply
 * to what a sign-in mints, a restored kernel's included. A personal login, into
 * {@code people}, needs none.
 */
class TenantSignInSettingsTest {

	private static final String TRUST_DOMAIN = "test.schematic.io";
	private static final String KERNEL_AUDIENCE = "schematic-kernel";
	private static final String ISSUER = "https://kernel.test/oidc";
	private static final String BROKER_NAME = "oauth";
	private static final String TID = "acme0001";
	private static final String ORG_NAMESPACE = "/tenants/acme";
	private static final String GOOGLE_ISSUER = "https://accounts.google.com";
	private static final String GOOGLE_SUB = "110169484474386276334";
	/** An issuer no people provider owns: an ordinary tenant login. */
	private static final String TENANT_ISSUER = "https://login.drpepper.example/oidc";
	private static final Caller CALLER = new Caller("", "test-req");

	private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
	private final List<Kernel.Delegate> delegates = new ArrayList<>();
	/** What OPA names as the tenant this login routes to; empty is "no tenant". */
	private String opaNamespace = ORG_NAMESPACE;
	private KeyRotator keyRotator;
	private PrincipalMap principalMap;
	private ConfigMap configMap;
	private IdentityServiceImpl svc;

	@BeforeEach
	void setUp() throws Exception {
		keyRotator = new KeyRotator(
				3600, 86_400,
				verifyingKeys::add,
				kid -> verifyingKeys.removeIf(j -> j.getKid().equals(kid)),
				() -> verifyingKeys,
				null);
		keyRotator.start();
		delegates.add(Kernel.Delegate.newBuilder()
				.setName(BROKER_NAME)
				.addAuthBrokerKinds(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.build());
		principalMap = new PrincipalMap(new InMemoryManager());
		configMap = new ConfigMap(new InMemoryManager());
		TestTenants.seedPeople(configMap, List.of());
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(
				Kernel.BootstrapTenant.newBuilder().setName("acme").setTid(TID).build()));
		svc = new IdentityServiceImpl(
				3600, 900, 86_400, 2_592_000, 7_776_000,
				keyRotator,
				() -> verifyingKeys,
				() -> delegates,
				List::of,
				g -> { },
				null,            // serviceEntitlements
				null,            // signingCa
				name -> null,    // serviceCaReader
				(name, chain) -> { }, // serviceCaWriter
				() -> TRUST_DOMAIN,
				ISSUER,
				new FakeOpaEvalGrpcClient(),
				null,            // proxyPolicyOpaClient
				configMap,
				new WorkloadMap(new InMemoryManager()),
				principalMap,
				null,            // writeIdentitySnapshot
				null,            // kubernetesTokenVerifier
				KERNEL_AUDIENCE,
				null);           // webauthnRelyingParty (fail closed)
		svc.setPersonalNamespace(TestTenants.PEOPLE);
		svc.setTenantSettings(new TenantSettings(configMap)::byNamespace);
	}

	/** The tenant's stored config carries {@code value}, as UpdateTenantConfig leaves it. */
	private void store(Credentials.KernelTenantSettings value) throws Exception {
		configMap.putTenantConfigs(ORG_NAMESPACE, Kernel.TenantConfigEntry.newBuilder().setTenantName(ORG_NAMESPACE)
				.setConfig(TenantConfig.newBuilder().setKernel(
						Credentials.KernelTenantConfig.newBuilder().setSettings(value)))
				.build());
	}

	@Test
	void anOrgSignInWithoutSettingsIsRefusedAndWritesNothing() throws Exception {
		ProtoException ex = assertThrows(ProtoException.class, () -> login(GOOGLE_ISSUER, GOOGLE_SUB));

		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());
		assertEquals(0, principalMap.proto().getPeopleCount(), "no person is created");
		assertEquals(0, principalMap.proto().getIdentityLinksCount(), "and no link");
	}

	@Test
	void anOrgSignInThroughAnOfferedProviderMints() throws Exception {
		store(TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE));

		Tokenrequest.TokenMintResponse resp = login(GOOGLE_ISSUER, GOOGLE_SUB);

		assertEquals(ORG_NAMESPACE, TokenWrapper.parse(resp.getAccessToken().getBase64()).getNamespace());
	}

	/** A sub-tenant signs in under its top tenant's settings. */
	@Test
	void aSubTenantUsesItsTopTenantsSettings() throws Exception {
		opaNamespace = ORG_NAMESPACE + "/research";
		assertEquals(ProtoException.PERMISSION_DENIED,
				assertThrows(ProtoException.class, () -> tenantIdpLogin()).getCode());
		store(TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE));

		assertEquals(opaNamespace, TokenWrapper.parse(tenantIdpLogin().getAccessToken().getBase64()).getNamespace());
	}

	@Test
	void aConfigWithoutSettingsIsNone() throws Exception {
		configMap.putTenantConfigs(ORG_NAMESPACE, Kernel.TenantConfigEntry.newBuilder().setTenantName(ORG_NAMESPACE)
				.setConfig(TenantConfig.newBuilder().setKernel(Credentials.KernelTenantConfig.getDefaultInstance()))
				.build());
		var settings = new TenantSettings(configMap);

		assertNull(settings.byNamespace(ORG_NAMESPACE));
		assertNull(settings.byNamespace("/tenants/other"));
		assertNull(settings.byNamespace("/system"));
		assertNull(settings.byNamespace("/"));
		assertEquals(ProtoException.PERMISSION_DENIED,
				assertThrows(ProtoException.class, () -> login(GOOGLE_ISSUER, GOOGLE_SUB)).getCode());
	}

	@Test
	void anOrgSignInThroughAProviderTheTenantDoesNotOfferIsRefused() throws Exception {
		store(TestTenants.signInSettings(Signin.Provider.PROVIDER_APPLE, Signin.Provider.PROVIDER_MICROSOFT));

		ProtoException ex = assertThrows(ProtoException.class, () -> login(GOOGLE_ISSUER, GOOGLE_SUB));

		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());
		assertTrue(ex.getMessage().contains("PEOPLE_IDP_PROVIDER_GOOGLE"), ex.getMessage());
		assertEquals(0, principalMap.proto().getPeopleCount(), "no person is created");
	}

	@Test
	void aTenantIdpSignInFailsClosedWithoutSettings() throws Exception {
		ProtoException ex = assertThrows(ProtoException.class, () -> tenantIdpLogin());
		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());

		store(TestTenants.signInSettings(Signin.Provider.PROVIDER_CUSTOM));
		TokenWrapper refresh = TokenWrapper.parse(tenantIdpLogin().getRefreshToken().getBase64());
		assertEquals(ORG_NAMESPACE, refresh.getNamespace());
	}

	@Test
	void aPersonalSignInNeedsNoTenantsSettings() throws Exception {
		opaNamespace = "";

		Tokenrequest.TokenMintResponse resp = login(GOOGLE_ISSUER, GOOGLE_SUB);

		assertEquals(TestTenants.PEOPLE, TokenWrapper.parse(resp.getAccessToken().getBase64()).getNamespace());
	}

	/** A failed read is an error, not "no settings": a refresh would then take the deployment's lifetimes. */
	@Test
	void anUnreadableConfigFailsTheMint() throws Exception {
		store(TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE).toBuilder()
				.setAccessTokenLifetimeSeconds(300).build());
		String refresh = tenantIdpLogin().getRefreshToken().getBase64();
		svc.setTenantSettings(new TenantSettings(new ConfigMap(new InMemoryManager()) {
			@Override
			public Kernel.TenantConfigEntry getTenantConfigs(String key) {
				throw new ProtoException(ProtoException.UNAVAILABLE, "state unavailable");
			}
		})::byNamespace);

		for (Executable mint : List.<Executable>of(
				() -> svc.mintToken(CALLER, Tokenrequest.TokenMintRequest.newBuilder().setInputToken(refresh).build()),
				this::tenantIdpLogin)) {
			assertTrue(assertThrows(ProtoException.class, mint).getMessage().contains("state unavailable"));
		}
	}

	/** What a restart does: the snapshot is saved, and restored into empty state. */
	@Test
	void aRestoredKernelSignsInWithTheTenantsLifetimes(@TempDir Path disk) throws Exception {
		store(TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE).toBuilder()
				.setAccessTokenLifetimeSeconds(300)
				.setRefreshTokenLifetimeSeconds(7_200)
				.build());
		var snapshot = new IdentitySnapshot(disk.toString(), null, null, null, ClusterServer.snapshotReader("ConfigState",
				() -> ClusterServer.snapshotConfigState(configMap)), null, null, null);
		snapshot.save();
		var restored = new ConfigMap(new InMemoryManager());
		ClusterServer.rehydrateFromSnapshot(snapshot.load(), new IdentityMap(new InMemoryManager()),
				new CaMap(new InMemoryManager()), new WorkloadMap(new InMemoryManager()), restored);
		svc.setTenantSettings(new TenantSettings(restored)::byNamespace);

		assertLifetimes(login(GOOGLE_ISSUER, GOOGLE_SUB), 300, 7_200);
		assertLifetimes(tenantIdpLogin(), 300, 7_200);
	}

	@Test
	void theTenantsLifetimesApplyToWhatItsSignInMints() throws Exception {
		store(TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE).toBuilder()
				.setAccessTokenLifetimeSeconds(300)
				.setRefreshTokenLifetimeSeconds(7_200)
				.build());

		assertLifetimes(login(GOOGLE_ISSUER, GOOGLE_SUB), 300, 7_200);
		assertLifetimes(tenantIdpLogin(), 300, 7_200);
	}

	@Test
	void aTenantThatSetsNoLifetimesGetsTheDeployments() throws Exception {
		store(TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE));

		assertLifetimes(login(GOOGLE_ISSUER, GOOGLE_SUB), 900, 86_400);
	}

	@Test
	void aTenantsLifetimeIsCappedAtTheDeploymentsCeiling() throws Exception {
		store(TestTenants.signInSettings(Signin.Provider.PROVIDER_CUSTOM).toBuilder()
				.setRefreshTokenLifetimeSeconds(99_999_999)
				.build());

		assertLifetimes(tenantIdpLogin(), 900, 2_592_000);
	}

	// ------------------------------------------------------------------
	// Harness
	// ------------------------------------------------------------------

	private static void assertLifetimes(Tokenrequest.TokenMintResponse resp, long access, long refresh)
			throws Exception {
		TokenWrapper at = TokenWrapper.parse(resp.getAccessToken().getBase64());
		TokenWrapper rt = TokenWrapper.parse(resp.getRefreshToken().getBase64());
		long now = Instant.now().getEpochSecond();
		assertTrue(Math.abs(at.getExpiration() - (now + access)) <= 5,
				"access token lifetime " + (at.getExpiration() - now) + ", expected " + access);
		assertTrue(Math.abs(rt.getExpiration() - (now + refresh)) <= 5,
				"refresh token lifetime " + (rt.getExpiration() - now) + ", expected " + refresh);
	}

	/** The claim shape oauth relays: the IdP's own iss/sub, verified, under origin_*. */
	private static Struct idpClaims(String issuer, String providerSubject) {
		return Struct.newBuilder()
				.putFields("origin_iss", Value.newBuilder().setStringValue(issuer).build())
				.putFields("origin_sub", Value.newBuilder().setStringValue(providerSubject).build())
				.putFields("azp", Value.newBuilder().setStringValue(BROKER_NAME).build())
				.build();
	}

	private Tokenrequest.TokenMintResponse login(String issuer, String providerSubject) throws Exception {
		return mint(Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject("whatever-the-broker-says")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(idpClaims(issuer, providerSubject))
				.build());
	}

	/** A login through the tenant's own IdP: the ordinary tenant path. */
	private Tokenrequest.TokenMintResponse tenantIdpLogin() throws Exception {
		return mint(Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject("alice")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(idpClaims(TENANT_ISSUER, "abc"))
				.build());
	}

	private Tokenrequest.TokenMintResponse mint(Tokenrequest.MintUserTokenRequest request) throws Exception {
		io.grpc.Context ctx = io.grpc.Context.current()
				.withValue(ClusterServer.RAW_AUTH_TOKEN_KEY, brokerToken());
		io.grpc.Context previous = ctx.attach();
		try {
			return svc.mintUserToken(CALLER, request);
		} finally {
			ctx.detach(previous);
		}
	}

	/** The fleet's oauth, rooted at /system: its own S2S token. */
	private String brokerToken() {
		ImmutableKey signingKey = keyRotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519);
		long now = Instant.now().getEpochSecond();
		String subject = Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", BROKER_NAME);
		TokenWrapper t = TokenWrapper.create()
				.setIssuer(ISSUER)
				.setSubject(subject)
				.setAudience("kernel")
				.setIssuedAt(now)
				.setExpiration(now + 3600)
				.setJTI(UUID.randomUUID().toString());
		t.setNamespace(Spiffe.namespaceFromSpiffe(subject));
		t.sign(signingKey);
		return t.getBase64();
	}

	/** Answers {@link #opaNamespace} as the routed tenant; the channel throws if ever used. */
	private class FakeOpaEvalGrpcClient extends OpaEvalGrpcClient {
		FakeOpaEvalGrpcClient() {
			super(UNUSABLE_CHANNEL, () -> "unused-token");
		}

		@Override
		public Userentitlements.EntitlementEvalResult evalEntitlement(
				Userentitlements.EntitlementEvalInput request) {
			return Userentitlements.EntitlementEvalResult.newBuilder()
					.setNamespace(opaNamespace)
					.setTokenEntitlements(Entitlements.TokenEntitlements.newBuilder()
							.addGrants("KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG")
							.build())
					.build();
		}
	}

	private static final Channel UNUSABLE_CHANNEL = new Channel() {
		@Override
		public <ReqT, RespT> ClientCall<ReqT, RespT> newCall(
				MethodDescriptor<ReqT, RespT> methodDescriptor, CallOptions callOptions) {
			throw new UnsupportedOperationException("fake channel must never be used");
		}

		@Override
		public String authority() {
			throw new UnsupportedOperationException("fake channel must never be used");
		}
	};
}
