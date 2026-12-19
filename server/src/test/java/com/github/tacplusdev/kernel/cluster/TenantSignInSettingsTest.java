// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.configpush.ConfigPushReceiver;
import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.clients.vservices.userentitlements.OpaEvalGrpcClient;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements;
import com.github.tacplusdev.kernel.model.types.generated.services.Services;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.configpush.Configpush.ConfigPushAck;
import com.github.tacplusdev.kernel.model.types.sys.configpush.Configpush.ConfigPushFrame;
import com.github.tacplusdev.kernel.model.types.sys.configpush.Configpush.ConfigPushSlice;
import com.github.tacplusdev.kernel.model.types.sys.configpush.Configpush.ConfigPushSnapshot;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.signin.Signin;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.model.types.vservices.userentitlements.Userentitlements;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import com.google.protobuf.ByteString;
import com.google.protobuf.Struct;
import com.google.protobuf.Value;
import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.MethodDescriptor;
import io.grpc.stub.StreamObserver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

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
 * A sign-in into a tenant fails closed on the tenant's pushed settings
 * (kernel#70): until the tenant's Stratum pushes its {@code KernelTenantSettings}
 * kernel holds none, after every restart too, and refuses every sign-in into
 * it, writing nothing; a people provider the settings do not offer is refused
 * too; and the tenant's token lifetimes apply to what its sign-in mints. A
 * personal login, into {@code people}, needs none.
 */
class TenantSignInSettingsTest {

	private static final String TRUST_DOMAIN = "test.schematic.io";
	private static final String KERNEL_AUDIENCE = "schematic-kernel";
	private static final String ISSUER = "https://kernel.test/oidc";
	private static final String BROKER_NAME = "oauth";
	private static final String TID = "acmetid1";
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
	private TenantRegistry registry;
	private IdentityServiceImpl svc;
	private TenantSettings settings;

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
		registry = new TenantRegistry(configMap, () -> { });
		registry.apply(Kernel.TenantRegistryEntry.newBuilder()
				.setTid(TID)
				.setName("acme")
				.setKubernetesNamespace("tac-dev-" + TID)
				.addServices(Kernel.TenantRegistryService.newBuilder()
						.setName("stratum")
						.setKubernetesServiceAccount("stratum")
						.addAuthorizedServices(Services.ServiceName.SERVICE_NAME_OPA))
				.setVersion(1)
				.setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE)
				.build());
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
		startKernel();
	}

	/** Kernel's settings as ClusterServer wires them; called again, it is a kernel restarted. */
	private void startKernel() {
		startKernel(TID, registry.pushers(true, List.of()));
	}

	private void startKernel(String tid, ConfigPushReceiver.TenantRegistry pushers) {
		settings = new TenantSettings(configMap, pushers, TRUST_DOMAIN,
				() -> "spiffe://" + TRUST_DOMAIN + "/tenants/" + tid + "/services/stratum");
		svc.setTenantSettings(settings::byNamespace);
	}

	/** The tenant's Stratum pushes its settings at {@code version}. */
	private void push(long version, Credentials.KernelTenantSettings value) {
		List<Throwable> errors = new ArrayList<>();
		StreamObserver<ConfigPushFrame> in = settings.receiver().push(new StreamObserver<ConfigPushAck>() {
			@Override
			public void onNext(ConfigPushAck ack) {
			}

			@Override
			public void onError(Throwable t) {
				errors.add(t);
			}

			@Override
			public void onCompleted() {
			}
		});
		in.onNext(ConfigPushFrame.newBuilder().setSnapshot(ConfigPushSnapshot.newBuilder()
				.addSlices(ConfigPushSlice.newBuilder()
						.setSliceField(TenantSettings.SLICE_FIELD)
						.setVersion(version)
						.setValue(ByteString.copyFrom(value.toByteArray()))))
				.build());
		assertEquals(List.of(), errors, "the push is admitted");
	}

	@Test
	void anOrgSignInBeforeTheTenantsSettingsArriveIsRefusedAndWritesNothing() throws Exception {
		ProtoException ex = assertThrows(ProtoException.class, () -> login(GOOGLE_ISSUER, GOOGLE_SUB));

		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());
		assertEquals(0, principalMap.proto().getPeopleCount(), "no person is created");
		assertEquals(0, principalMap.proto().getIdentityLinksCount(), "and no link");
	}

	@Test
	void anOrgSignInThroughAnOfferedProviderMintsOnceTheSettingsArrive() throws Exception {
		push(1, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE));

		Tokenrequest.TokenMintResponse resp = login(GOOGLE_ISSUER, GOOGLE_SUB);

		assertEquals(ORG_NAMESPACE, TokenWrapper.parse(resp.getAccessToken().getBase64()).getNamespace());
	}

	@Test
	void aConfiguredTenantCanSignInAfterItsStratumPushesWithoutARegistry() throws Exception {
		var gamma = Kernel.BootstrapTenant.newBuilder().setName("gamma").setTid("gammatd1").build();
		var configured = List.of(gamma);
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, configured);
		startKernel(gamma.getTid(), registry.pushers(false, configured));
		opaNamespace = "/tenants/gamma";
		push(1, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE));

		var token = login(GOOGLE_ISSUER, GOOGLE_SUB).getAccessToken();
		assertEquals(opaNamespace, TokenWrapper.parse(token.getBase64()).getNamespace());
	}

	@Test
	void anOrgSignInThroughAProviderTheTenantDoesNotOfferIsRefused() throws Exception {
		push(1, TestTenants.signInSettings(Signin.Provider.PROVIDER_APPLE, Signin.Provider.PROVIDER_MICROSOFT));

		ProtoException ex = assertThrows(ProtoException.class, () -> login(GOOGLE_ISSUER, GOOGLE_SUB));

		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());
		assertTrue(ex.getMessage().contains("PEOPLE_IDP_PROVIDER_GOOGLE"), ex.getMessage());
		assertEquals(0, principalMap.proto().getPeopleCount(), "no person is created");
	}

	@Test
	void aTenantIdpSignInFailsClosedUntilTheSettingsArrive() throws Exception {
		ProtoException ex = assertThrows(ProtoException.class, () -> tenantIdpLogin());
		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());

		push(1, TestTenants.signInSettings(Signin.Provider.PROVIDER_CUSTOM));
		TokenWrapper refresh = TokenWrapper.parse(tenantIdpLogin().getRefreshToken().getBase64());
		assertEquals(ORG_NAMESPACE, refresh.getNamespace());
	}

	@Test
	void aPersonalSignInNeedsNoTenantsSettings() throws Exception {
		opaNamespace = "";

		Tokenrequest.TokenMintResponse resp = login(GOOGLE_ISSUER, GOOGLE_SUB);

		assertEquals(TestTenants.PEOPLE, TokenWrapper.parse(resp.getAccessToken().getBase64()).getNamespace());
	}

	@Test
	void aRestartedKernelRefusesSignInsUntilTheTenantPushesAgain() throws Exception {
		push(4, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE));
		login(GOOGLE_ISSUER, GOOGLE_SUB);

		startKernel();
		assertNull(settings.byNamespace(ORG_NAMESPACE));
		ProtoException ex = assertThrows(ProtoException.class, () -> login(GOOGLE_ISSUER, GOOGLE_SUB));
		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());

		push(4, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE));
		login(GOOGLE_ISSUER, GOOGLE_SUB);
	}

	@Test
	void theTenantsLifetimesApplyToWhatItsSignInMints() throws Exception {
		push(1, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE).toBuilder()
				.setAccessTokenLifetimeSeconds(300)
				.setRefreshTokenLifetimeSeconds(7_200)
				.build());

		assertLifetimes(login(GOOGLE_ISSUER, GOOGLE_SUB), 300, 7_200);
		assertLifetimes(tenantIdpLogin(), 300, 7_200);
	}

	@Test
	void aTenantThatSetsNoLifetimesGetsTheDeployments() throws Exception {
		push(1, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE));

		assertLifetimes(login(GOOGLE_ISSUER, GOOGLE_SUB), 900, 86_400);
	}

	@Test
	void aTenantsLifetimeIsCappedAtTheDeploymentsCeiling() throws Exception {
		push(1, TestTenants.signInSettings(Signin.Provider.PROVIDER_CUSTOM).toBuilder()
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
