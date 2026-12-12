// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.clients.vservices.userentitlements.OpaEvalGrpcClient;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements;
import com.github.tacplusdev.kernel.model.types.generated.services.Services;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.model.types.vservices.userentitlements.Userentitlements;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import com.google.protobuf.Struct;
import com.google.protobuf.Value;
import com.hazelcast.core.Hazelcast;
import com.hazelcast.core.HazelcastInstance;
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

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Every token kernel signs into a tenant carries a {@code tid} claim: the tid
 * of the tenant at the top of its namespace, read from kernel's own tenant
 * record at mint (kernel#32; tacplus-dev/tacplus#284 option 1). A token whose
 * namespace is in no tenant carries none. Refresh and exchange re-derive it;
 * nothing a request carries can set it.
 *
 * <p>One fleet: a person who signs in through acme's routing, acme's own
 * {@code docmanager} instance on a Kubernetes service account and a workload
 * under it, a grant held by that instance, a {@code /system} service, and a
 * tenant seeded from the deployment's bootstrap config under a given tid.
 */
class TenantTidClaimTest {

	private static final String TRUST_DOMAIN = "test.schematic.io";
	private static final String KERNEL_AUDIENCE = "schematic-kernel";
	private static final String ISSUER = "https://kernel.test/oidc";
	private static final String BROKER_NAME = "oauth";
	private static final String SERVICE_NAME = "docmanager";
	private static final String SYSTEM_SERVICE_NAME = "fleetwatch";
	private static final String ACME_NS = "/tenants/acme";
	private static final String BETA_NS = "/tenants/beta";
	private static final String GAMMA_NS = "/tenants/gamma";
	private static final String GAMMA_TID = "g4mm4000";
	private static final String ACME_K8S_NS = "tac-dev-acme0001";
	private static final String GOOGLE_ISSUER = "https://accounts.google.com";
	private static final String GOOGLE_SUB = "110169484474386276334";
	/** An issuer no people provider owns: an ordinary tenant login. */
	private static final String TENANT_ISSUER = "https://login.acme.example/oidc";
	private static final String GRANT_ID = "grant-acme";
	private static final String FORGED_TID = "zzzzzzzz";
	/** An Entra directory (fleet-seatrials' beta claims one by it) and another. */
	private static final String ENTRA_DIRECTORY = "ec3604c3-01c7-4537-aa2b-c39874000664";
	private static final String OTHER_DIRECTORY = "72f988bf-86f1-41af-91ab-2d7cd011db47";
	private static final String ENTRA_OID = "00000000-0000-0000-66f3-3332eca7ea81";
	private static final Caller CALLER = new Caller("", "test-req");

	private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
	private final List<Kernel.Delegate> delegates = new ArrayList<>();
	private final List<Kernel.Grant> grants = new CopyOnWriteArrayList<>();
	/** What OPA names as the tenant a login (or a grant's replayed claims) routes to. */
	private String opaNamespace = ACME_NS;
	/** Every claim set the fake OPA was handed, in order. */
	private final List<Struct> opaClaims = new CopyOnWriteArrayList<>();
	private KeyRotator keyRotator;
	private ConfigMap configMap;
	private IdentityServiceImpl svc;
	private TenantAdminServiceImpl admin;
	private String acmeTid;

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
		delegates.add(Kernel.Delegate.newBuilder()
				.setName(SERVICE_NAME)
				.setTenantNamespace(ACME_NS)
				.addKubernetesServiceAccounts(Kernel.KubernetesServiceAccountMatcher.newBuilder()
						.setKubernetesNamespace(ACME_K8S_NS)
						.setKubernetesServiceAccount(SERVICE_NAME))
				.addAuthorizedServices(Services.ServiceName.SERVICE_NAME_OPA)
				.build());
		delegates.add(Kernel.Delegate.newBuilder()
				.setName(SYSTEM_SERVICE_NAME)
				.addAuthorizedServices(Services.ServiceName.SERVICE_NAME_OPA)
				.build());
		grants.add(Kernel.Grant.newBuilder()
				.setId(GRANT_ID)
				.setDelegateName(SERVICE_NAME)
				.setDelegateNamespace(ACME_NS)
				.setSubject("alice@acme.example")
				.setClaims(Struct.newBuilder()
						.putFields("sub", Value.newBuilder().setStringValue("alice@acme.example").build()))
				.setAuthorizedScope(Entitlements.TokenEntitlements.newBuilder()
						.addGrants("KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG"))
				.setCreatedAtMs(Instant.now().toEpochMilli())
				.build());

		configMap = new ConfigMap(new InMemoryManager());
		PeopleTenant.seed(configMap, List.of());
		svc = new IdentityServiceImpl(
				3600, 900, 86_400, 86_400, 86_400,
				keyRotator,
				() -> verifyingKeys,
				() -> delegates,
				() -> grants,
				updated -> grants.replaceAll(g -> g.getId().equals(updated.getId()) ? updated : g),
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
				new PrincipalMap(new InMemoryManager()),
				null,            // writeIdentitySnapshot
				FakeKubernetesTokenVerifier.returning(FakeKubernetesTokenVerifier.identity(
						ACME_K8S_NS, SERVICE_NAME, List.of(KERNEL_AUDIENCE))),
				KERNEL_AUDIENCE,
				null);           // webauthnRelyingParty (fail closed)
		// kernel#70: these sign-ins are about something else; every tenant has settings.
		svc.setTenantSettings(TestTenants.ANY_SIGN_IN);
		admin = new TenantAdminServiceImpl(configMap, () -> TRUST_DOMAIN, () -> { },
				svc::purgeDeletedTenant);
		// A top-level tenant comes from the tenant registry, which seeds it as a
		// bootstrap tenant (kernel#69); acme and beta take minted tids.
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(
				Kernel.BootstrapTenant.newBuilder().setName("acme").build(),
				Kernel.BootstrapTenant.newBuilder().setName("beta").build(),
				Kernel.BootstrapTenant.newBuilder().setName("gamma").setTid(GAMMA_TID).build()));
		acmeTid = configMap.getTenants(ACME_NS).getTid();
		assertTrue(acmeTid.matches("^[a-z][0-9a-z]{7}$"), acmeTid);
	}

	// ------------------------------------------------------------------
	// Every token kind, for /tenants/<name> and for a namespace below it
	// ------------------------------------------------------------------

	/**
	 * A person's session credential is the people tenant's and carries its
	 * reserved tid; the access tokens exchanged from it carry the tid of the
	 * tenant each one is for.
	 */
	@Test
	void aPersonsCredentialAndAccessTokensCarryTheirTenantsTid() throws Exception {
		Tokenrequest.TokenMintResponse login = personLogin();
		TokenWrapper credential = refreshToken(login);

		assertEquals(PeopleTenant.NAMESPACE, credential.getNamespace());
		assertEquals(TenantIds.PEOPLE, credential.getTid());
		assertTid(acmeTid, accessToken(login), ACME_NS);
		assertTid(acmeTid, accessToken(exchange(credential, ACME_NS)), ACME_NS);
		assertTid(TenantIds.PEOPLE, accessToken(exchange(credential, "")), PeopleTenant.NAMESPACE);
	}

	/** A tenant IdP login's refresh and access tokens, and every refresh after it. */
	@Test
	void aUsersRefreshAndAccessTokensCarryTheTenantsTid() throws Exception {
		Tokenrequest.TokenMintResponse login = tenantIdpLogin();

		assertTid(acmeTid, refreshToken(login), ACME_NS);
		assertTid(acmeTid, accessToken(login), ACME_NS);
		Tokenrequest.TokenMintResponse refreshed = mintFrom(refreshToken(login).getBase64());
		assertTid(acmeTid, accessToken(refreshed), ACME_NS);
	}

	/** A namespace below the tenant (its project) names the tenant at the top. */
	@Test
	void aTokenBelowTheTenantCarriesTheTopTenantsTid() throws Exception {
		opaNamespace = ACME_NS + "/default";
		Tokenrequest.TokenMintResponse login = tenantIdpLogin();

		assertTid(acmeTid, refreshToken(login), ACME_NS + "/default");
		assertTid(acmeTid, accessToken(login), ACME_NS + "/default");
		assertTid(acmeTid, accessToken(mintFrom(refreshToken(login).getBase64())), ACME_NS + "/default");
	}

	/**
	 * A tenant-owned service's tokens: the Kubernetes mint's access token, the
	 * S2S token exchanged from it, and a workload minted under it, bootstrap,
	 * refresh and access alike.
	 */
	@Test
	void aTenantServicesAndItsWorkloadsTokensCarryTheTid() throws Exception {
		TokenWrapper serviceAccess = accessToken(kubernetesMint());
		assertEquals(SpiffeIds.build(TRUST_DOMAIN, SpiffeIds.tenantRoot(acmeTid), SERVICE_NAME),
				serviceAccess.getSubject());
		assertTid(acmeTid, serviceAccess, ACME_NS);
		assertTid(acmeTid, accessToken(serviceTokenFor(serviceAccess)), ACME_NS);

		Tokenrequest.WorkloadMintResponse minted = withBearer(serviceAccess.getBase64(),
				() -> svc.mintWorkload(CALLER,
						Tokenrequest.WorkloadMintRequest.newBuilder().setWorkloadName("pigeon").build()));
		TokenWrapper bootstrap = TokenWrapper.from(minted.getBootstrapToken());
		assertTid(acmeTid, bootstrap, ACME_NS);
		Tokenrequest.TokenMintResponse workload = mintFrom(bootstrap.getBase64());
		assertTid(acmeTid, refreshToken(workload), ACME_NS);
		assertTid(acmeTid, accessToken(workload), ACME_NS);
		assertTid(acmeTid, accessToken(mintFrom(refreshToken(workload).getBase64())), ACME_NS);
	}

	/** A token a tenant's service mints from a grant is the consenting user's, in the user's tenant. */
	@Test
	void aGrantMintedTokenCarriesTheUsersTenantsTid() throws Exception {
		TokenWrapper token = TokenWrapper.parse(delegated(ACME_NS, GRANT_ID).getToken().getBase64());

		assertTid(acmeTid, token, ACME_NS);
	}

	/** Two tenants, two tids: a token in beta never carries acme's. */
	@Test
	void eachTenantsTokensCarryItsOwnTid() throws Exception {
		String betaTid = configMap.getTenants(BETA_NS).getTid();
		assertNotEquals(acmeTid, betaTid);

		opaNamespace = BETA_NS;
		assertTid(betaTid, accessToken(tenantIdpLogin()), BETA_NS);
		opaNamespace = ACME_NS;
		assertTid(acmeTid, accessToken(tenantIdpLogin()), ACME_NS);
	}

	/** A tenant the deployment seeds under a given tid stamps that tid. */
	@Test
	void aBootstrapTenantsTokensCarryItsSeededTid() throws Exception {
		opaNamespace = GAMMA_NS;

		assertTid(GAMMA_TID, accessToken(tenantIdpLogin()), GAMMA_NS);
	}

	// ------------------------------------------------------------------
	// Root and /system
	// ------------------------------------------------------------------

	/** A {@code /system} service's S2S token carries no tid claim at all. */
	@Test
	void aSystemServicesTokenCarriesNoTid() throws Exception {
		TokenWrapper input = TokenWrapper.parse(serviceToken("", SYSTEM_SERVICE_NAME));
		assertNull(TenantIds.topTenantOf(input.getNamespace()), input.getNamespace());

		TokenWrapper s2s = accessToken(serviceTokenFor(input));

		assertEquals(input.getNamespace(), s2s.getNamespace());
		assertNoTid(s2s);
	}

	/** A workload a {@code /system} service mints is {@code /system}'s too: no tid on any of its tokens. */
	@Test
	void aSystemWorkloadsTokensCarryNoTid() throws Exception {
		Tokenrequest.WorkloadMintResponse minted = withBearer(serviceToken("", SYSTEM_SERVICE_NAME),
				() -> svc.mintWorkload(CALLER,
						Tokenrequest.WorkloadMintRequest.newBuilder().setWorkloadName("pigeon").build()));
		TokenWrapper bootstrap = TokenWrapper.from(minted.getBootstrapToken());
		assertNull(TenantIds.topTenantOf(bootstrap.getNamespace()), bootstrap.getNamespace());
		assertNoTid(bootstrap);

		Tokenrequest.TokenMintResponse workload = mintFrom(bootstrap.getBase64());
		assertNoTid(refreshToken(workload));
		assertNoTid(accessToken(workload));
	}

	// ------------------------------------------------------------------
	// Never from a request
	// ------------------------------------------------------------------

	/**
	 * A relayed IdP claim named {@code tid} (Microsoft relays one) never sets
	 * the token's {@code tid}, which is kernel's: it is kept as the IdP's
	 * {@code origin_tid} (#79), and the tenant's tid is stamped beside it.
	 */
	@Test
	void aForgedTidInTheRelayedClaimsIsIgnored() throws Exception {
		Tokenrequest.TokenMintResponse login = userMint(TENANT_ISSUER, "alice", Struct.newBuilder()
				.putFields("tid", Value.newBuilder().setStringValue(FORGED_TID).build()));

		for (TokenWrapper token : List.of(refreshToken(login), accessToken(login),
				accessToken(mintFrom(refreshToken(login).getBase64())))) {
			assertTid(acmeTid, token, ACME_NS);
			assertEquals(FORGED_TID, token.getCustomField(IdentityServiceImpl.ORIGIN_TID),
					"the IdP's tid is the IdP's, under origin_tid");
		}
	}

	// ------------------------------------------------------------------
	// The IdP's tid, kept as origin_tid (#79)
	// ------------------------------------------------------------------

	/**
	 * An Entra sign-in: Microsoft relays its directory's GUID as {@code tid}.
	 * OPA sees it under both names, so a claim matcher on {@code origin_tid}
	 * routes the fresh login, and every token minted from it carries the
	 * directory as {@code origin_tid} next to its own tenant's {@code tid}.
	 */
	@Test
	void anEntraSignInCarriesTheDirectoryAsOriginTidNextToTheTokensTid() throws Exception {
		Tokenrequest.TokenMintResponse login = entraLogin();
		TokenWrapper credential = refreshToken(login);

		Struct seen = opaClaims.get(opaClaims.size() - 1);
		assertEquals(ENTRA_DIRECTORY, seen.getFieldsOrThrow("tid").getStringValue());
		assertEquals(ENTRA_DIRECTORY, seen.getFieldsOrThrow(IdentityServiceImpl.ORIGIN_TID).getStringValue());

		// The credential holds the login's claims in its proof, which every
		// exchange replays.
		assertTid(TenantIds.PEOPLE, credential, PeopleTenant.NAMESPACE);
		assertEquals(ENTRA_DIRECTORY, SessionCredential.proofsOf(credential).get(0).claims()
				.getFieldsOrThrow(IdentityServiceImpl.ORIGIN_TID).getStringValue());
		for (TokenWrapper token : List.of(accessToken(login), accessToken(exchange(credential, ACME_NS)))) {
			assertTid(acmeTid, token, ACME_NS);
			assertOriginTid(ENTRA_DIRECTORY, token);
		}
	}

	/**
	 * oauth's CLI re-auth ("already authenticated") reads the claims back off
	 * the caller's Schematic token, without Schematic's own (tid among them),
	 * and completes the nonce on kernel's CLI broker. The directory is still
	 * there as {@code origin_tid}: OPA routes on it again, and the token the
	 * broker delivers, and every refresh of it, carries it next to its tid.
	 */
	@Test
	void aReauthFromAnEntraTokenStillCarriesOriginTid() throws Exception {
		TokenWrapper callerToken = accessToken(entraLogin());
		opaClaims.clear();

		TokenWrapper reauthed = TokenWrapper.parse(completeCliNonce(callerToken.getSubject(),
				reauthClaims(callerToken)));

		assertEquals(1, opaClaims.size());
		assertFalse(opaClaims.get(0).containsFields("tid"), "oauth hands back no Schematic claim");
		assertEquals(ENTRA_DIRECTORY,
				opaClaims.get(0).getFieldsOrThrow(IdentityServiceImpl.ORIGIN_TID).getStringValue());
		for (TokenWrapper token : List.of(reauthed, accessToken(mintFrom(reauthed.getBase64())))) {
			assertTid(acmeTid, token, ACME_NS);
			assertOriginTid(ENTRA_DIRECTORY, token);
		}
	}

	/**
	 * The relayed {@code tid} is the one oauth verified against the issuer, so
	 * it wins over an {@code origin_tid} the id_token carries beside it: an IdP
	 * cannot name another directory under the matcher's claim.
	 */
	@Test
	void aRelayedOriginTidNextToATidIsTheTids() throws Exception {
		Tokenrequest.TokenMintResponse login = userMint(TENANT_ISSUER, "alice", Struct.newBuilder()
				.putFields("tid", Value.newBuilder().setStringValue(ENTRA_DIRECTORY).build())
				.putFields(IdentityServiceImpl.ORIGIN_TID,
						Value.newBuilder().setStringValue(OTHER_DIRECTORY).build()));

		assertEquals(ENTRA_DIRECTORY, opaClaims.get(opaClaims.size() - 1)
				.getFieldsOrThrow(IdentityServiceImpl.ORIGIN_TID).getStringValue());
		assertOriginTid(ENTRA_DIRECTORY, refreshToken(login));
		assertOriginTid(ENTRA_DIRECTORY, accessToken(login));
	}

	/** A login whose IdP relays no tid carries no origin_tid. */
	@Test
	void aLoginWithoutARelayedTidCarriesNoOriginTid() throws Exception {
		Tokenrequest.TokenMintResponse login = tenantIdpLogin();

		assertFalse(opaClaims.get(opaClaims.size() - 1).containsFields(IdentityServiceImpl.ORIGIN_TID));
		assertNull(refreshToken(login).getCustomField(IdentityServiceImpl.ORIGIN_TID));
		assertNull(accessToken(login).getCustomField(IdentityServiceImpl.ORIGIN_TID));
	}

	/** A delegate's custom claims cannot name the tid either: the platform's claim names are skipped. */
	@Test
	void aForgedTidInADelegatesCustomClaimsIsIgnored() throws Exception {
		delegates.replaceAll(d -> d.getName().equals(BROKER_NAME)
				? d.toBuilder().putCustomClaims("tid", FORGED_TID).putCustomClaims("team", "payments").build()
				: d);

		Tokenrequest.TokenMintResponse login = tenantIdpLogin();

		assertTid(acmeTid, refreshToken(login), ACME_NS);
		assertTid(acmeTid, accessToken(login), ACME_NS);
		assertEquals("payments", accessToken(login).getCustomField("team"), "other custom claims still land");
	}

	/** A refresh token can only mint access tokens while its tenant incarnation is current (kernel#35). */
	@Test
	void aRefreshOfTheOldIncarnationIsRefused() throws Exception {
		TokenWrapper oldRefresh = refreshToken(tenantIdpLogin());
		assertTid(acmeTid, oldRefresh, ACME_NS);

		admin.deleteTenant(CALLER, Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(ACME_NS).build());
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(
				Kernel.BootstrapTenant.newBuilder().setName("acme").build()));
		String newTid = configMap.getTenants(ACME_NS).getTid();
		assertNotEquals(acmeTid, newTid);

		var error = assertThrows(ProtoException.class, () -> mintFrom(oldRefresh.getBase64()));
		assertEquals(ProtoException.PERMISSION_DENIED, error.getCode());
		assertTrue(error.getMessage().startsWith(TenantIds.STALE_TID + ": "), error::getMessage);
		assertEquals(acmeTid, oldRefresh.getTid(), "the token minted before keeps the tid it was minted with");
		var login = tenantIdpLogin();
		assertTid(newTid, accessToken(login), ACME_NS);
		assertTid(newTid, refreshToken(login), ACME_NS);
		assertTid(newTid, accessToken(mintFrom(refreshToken(login).getBase64())), ACME_NS);
	}

	@Test
	void aStaleRefreshCannotMintABatchOfAccessAndServiceTokens() throws Exception {
		var old = refreshToken(tenantIdpLogin());
		assertTid(acmeTid, old, ACME_NS);
		admin.deleteTenant(CALLER, Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(ACME_NS).build());
		TestTenants.create(admin, configMap, ACME_NS);
		assertNotEquals(acmeTid, configMap.getTenants(ACME_NS).getTid());

		var request = Tokenrequest.TokenMintRequest.newBuilder().addServiceAuds("opa");
		var error = assertThrows(ProtoException.class, () -> svc.mintToken(CALLER,
				request.setInputToken(old.getBase64()).build()));
		assertEquals(ProtoException.PERMISSION_DENIED, error.getCode());
		assertTrue(error.getMessage().startsWith(TenantIds.STALE_TID + ": "), error::getMessage);

		var fresh = refreshToken(tenantIdpLogin());
		var batch = svc.mintToken(CALLER, request.setInputToken(fresh.getBase64()).build());
		assertTid(configMap.getTenants(ACME_NS).getTid(), accessToken(batch), ACME_NS);
		assertEquals(1, batch.getServiceTokensCount());
	}

	/** Registry removal, DeleteTenant and a new entry under a new tid: the old incarnation's refresh, offline renewal and exchange are refused (kernel#35). */
	@Test
	void onlyTokensOfTheRecreatedRegistryTenantCanBeUsed() throws Exception {
		var registry = new TenantRegistry(configMap, () -> { });
		var original = Kernel.TenantRegistryEntry.newBuilder()
				.setName("acme").setTid(acmeTid).setVersion(1).setKubernetesNamespace(ACME_K8S_NS).build();
		var replacement = original.toBuilder().setTid("acme0002").build();
		assertEquals(TenantRegistry.Outcome.APPLIED, registry.apply(original));
		var oldLogin = tenantIdpLogin();
		var oldOffline = tenantOfflineToken();

		assertTrue(registry.remove(acmeTid));
		assertEquals(acmeTid, configMap.getTenants(ACME_NS).getTid());
		var immutable = assertThrows(ProtoException.class, () -> registry.apply(replacement));
		assertEquals(ProtoException.FAILED_PRECONDITION, immutable.getCode());
		admin.deleteTenant(CALLER, Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(ACME_NS).build());
		var reused = assertThrows(ProtoException.class, () -> registry.apply(original.toBuilder().setVersion(2).build()));
		assertEquals(ProtoException.ALREADY_EXISTS, reused.getCode());
		assertTrue(configMap.getTenants(ACME_NS).getName().isEmpty());
		assertEquals(TenantRegistry.Outcome.APPLIED, registry.apply(replacement));

		assertTokensAfterRecreation(oldLogin, oldOffline, replacement.getTid());
	}

	/** DeleteTenant, then the boot seed under a new tid (the old one is refused): the same refusals (kernel#35). */
	@Test
	void onlyTokensOfTheRecreatedBootSeedTenantCanBeUsed() throws Exception {
		var original = Kernel.BootstrapTenant.newBuilder().setName("acme").setTid(acmeTid).build();
		var replacement = original.toBuilder().setTid("seed0002").build();
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(original));
		var oldLogin = tenantIdpLogin();
		var oldOffline = tenantOfflineToken();

		admin.deleteTenant(CALLER, Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(ACME_NS).build());
		var reused = assertThrows(ProtoException.class,
				() -> TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(original)));
		assertEquals(ProtoException.FAILED_PRECONDITION, reused.getCode());
		assertTrue(reused.getMessage().startsWith("bootstrap tenant(s) not seeded"));
		assertTrue(configMap.getTenants(ACME_NS).getName().isEmpty());
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(replacement));

		assertTokensAfterRecreation(oldLogin, oldOffline, replacement.getTid());
	}

	/**
	 * A namespace a deployment names without a kernel tenant record still mints
	 * (kernel#19), with no tid to stamp: the token carries no claim, and the
	 * generated readers refuse a tenant-scoped call without one.
	 */
	@Test
	void aTenantKernelHasNoRecordOfMintsWithoutATid() throws Exception {
		opaNamespace = "/tenants/unrecorded";
		TokenWrapper token = accessToken(tenantIdpLogin());

		assertEquals("/tenants/unrecorded", token.getNamespace());
		assertNoTid(token);
	}

	// ------------------------------------------------------------------
	// Harness
	// ------------------------------------------------------------------

	private void assertTokensAfterRecreation(Tokenrequest.TokenMintResponse oldLogin, TokenWrapper oldOffline,
			String newTid) throws Exception {
		var oldRefresh = refreshToken(oldLogin);
		var oldAccess = accessToken(oldLogin);
		assertTid(acmeTid, oldRefresh, ACME_NS);
		assertTid(acmeTid, oldOffline, ACME_NS);
		assertTid(acmeTid, oldAccess, ACME_NS);
		assertAll(() -> assertStaleTid(() -> mintFrom(oldRefresh.getBase64())),
				() -> assertStaleTid(() -> renewOfflineToken(oldOffline)),
				() -> assertStaleTid(() -> serviceTokenFor(oldAccess)));

		var login = tenantIdpLogin();
		var refresh = refreshToken(login);
		var access = accessToken(login);
		assertTid(newTid, refresh, ACME_NS);
		assertTid(newTid, access, ACME_NS);
		assertTid(newTid, accessToken(mintFrom(refresh.getBase64())), ACME_NS);
		var service = accessToken(serviceTokenFor(access));
		assertEquals("opa", service.getAudience());
		assertTid(newTid, service, ACME_NS);

		var offline = tenantOfflineToken();
		assertTid(newTid, offline, ACME_NS);
		var renewed = renewOfflineToken(offline);
		var renewedOffline = refreshToken(renewed);
		assertEquals("offline", renewedOffline.getTokenUse());
		assertNotEquals(offline.getJTI(), renewedOffline.getJTI());
		assertTid(newTid, renewedOffline, ACME_NS);
		assertTid(newTid, accessToken(renewed), ACME_NS);
	}

	private static void assertStaleTid(Call<?> mint) {
		var error = assertThrows(ProtoException.class, mint::call);
		assertEquals(ProtoException.PERMISSION_DENIED, error.getCode());
		assertTrue(error.getMessage().startsWith(TenantIds.STALE_TID + ": "), error::getMessage);
	}

	private TokenWrapper tenantOfflineToken() throws Exception {
		var request = Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject("alice")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(Struct.newBuilder()
						.putFields("origin_iss", Value.newBuilder().setStringValue(TENANT_ISSUER).build())
						.putFields("origin_sub", Value.newBuilder().setStringValue("alice").build()))
				.setOfflineAccess(true)
				.build();
		var offline = refreshToken(withBearer(serviceToken("", BROKER_NAME), () -> svc.mintUserToken(CALLER, request)));
		assertEquals("offline", offline.getTokenUse());
		return offline;
	}

	private Tokenrequest.TokenMintResponse renewOfflineToken(TokenWrapper offline) throws Exception {
		return svc.mintToken(CALLER, Tokenrequest.TokenMintRequest.newBuilder()
				.setInputToken(offline.getBase64()).setOfflineAccess(true).build());
	}

	private static void assertTid(String tid, TokenWrapper token, String namespace) {
		assertEquals(namespace, token.getNamespace());
		assertEquals(tid, token.getTid(), "tid of " + token.getSubject() + " in " + namespace);
		assertEquals(tid, token.getProto().getPayloadMap().get(IdentityServiceImpl.TID), "the claim as signed");
	}

	private static void assertOriginTid(String directory, TokenWrapper token) {
		assertEquals(directory, token.getCustomField(IdentityServiceImpl.ORIGIN_TID),
				"origin_tid of " + token.getSubject() + " in " + token.getNamespace());
	}

	private static void assertNoTid(TokenWrapper token) {
		assertFalse(token.getProto().getPayloadMap().containsKey(IdentityServiceImpl.TID),
				token.getSubject() + " in " + token.getNamespace() + " carries a tid: " + token.getTid());
		assertEquals("", token.getTid());
	}

	/** A Google login; OPA routes it into {@link #opaNamespace}. */
	private Tokenrequest.TokenMintResponse personLogin() throws Exception {
		return userMint(GOOGLE_ISSUER, GOOGLE_SUB, Struct.newBuilder());
	}

	/** A login through a tenant's own IdP; OPA names the tenant. */
	private Tokenrequest.TokenMintResponse tenantIdpLogin() throws Exception {
		return userMint(TENANT_ISSUER, "alice", Struct.newBuilder());
	}

	/**
	 * A Microsoft sign-in from {@link #ENTRA_DIRECTORY} as oauth relays it: the
	 * directory's issuer as origin_iss, tid and oid verbatim. OPA's claim
	 * matchers route it to acme.
	 */
	private Tokenrequest.TokenMintResponse entraLogin() throws Exception {
		return userMint("https://login.microsoftonline.com/" + ENTRA_DIRECTORY + "/v2.0", "pairwise-sub",
				Struct.newBuilder()
						.putFields("tid", Value.newBuilder().setStringValue(ENTRA_DIRECTORY).build())
						.putFields("oid", Value.newBuilder().setStringValue(ENTRA_OID).build()));
	}

	/**
	 * oauth's {@code reauth_claims}: every claim of the token that is not a
	 * Schematic payload type, the origin_ ones kept, and {@code sub} its subject.
	 */
	private static Struct reauthClaims(TokenWrapper token) {
		Struct.Builder claims = Struct.newBuilder();
		token.getProto().getPayloadMap().forEach((key, value) -> {
			if (key.startsWith("origin_")
					|| (!key.equals("typ") && !IdentityServiceImpl.STANDARD_JWT_CLAIMS.contains(key))) {
				claims.putFields(key, Value.newBuilder().setStringValue(value).build());
			}
		});
		return claims.putFields("sub", Value.newBuilder().setStringValue(token.getSubject()).build()).build();
	}

	/** Completes a CLI nonce on kernel's CLI broker, as oauth does; the refresh token it delivers. */
	private String completeCliNonce(String subject, Struct claims) throws Exception {
		int[] ports = {HazelcastTestMembers.freePort()};
		HazelcastInstance hz = Hazelcast.newHazelcastInstance(
				HazelcastTestMembers.hazelcastConfig("cli-broker-" + UUID.randomUUID(), ports[0], ports));
		try {
			List<Kernel.CliTokenBrokerResponse> responses = new CopyOnWriteArrayList<>();
			StreamObserver<Kernel.CliTokenBrokerRequest> requests =
					new CliTokenBrokerServiceImpl(svc, hz).brokerStream(null, new StreamObserver<>() {
						@Override
						public void onNext(Kernel.CliTokenBrokerResponse value) {
							responses.add(value);
						}

						@Override
						public void onError(Throwable t) {
						}

						@Override
						public void onCompleted() {
						}
					});
			String nonce = "n".repeat(64);
			requests.onNext(Kernel.CliTokenBrokerRequest.newBuilder()
					.setRegister(Kernel.CliTokenBrokerRegister.newBuilder().setInstanceId("oauth-a"))
					.build());
			requests.onNext(Kernel.CliTokenBrokerRequest.newBuilder()
					.setRegisterNonce(Kernel.CliTokenBrokerRegisterNonce.newBuilder().setNonce(nonce))
					.build());
			requests.onNext(Kernel.CliTokenBrokerRequest.newBuilder()
					.setCompleteNonce(Kernel.CliTokenBrokerCompleteNonce.newBuilder()
							.setNonce(nonce).setSubject(subject).setClaims(claims))
					.build());
			return responses.stream()
					.filter(Kernel.CliTokenBrokerResponse::hasTokenDelivery)
					.map(r -> r.getTokenDelivery().getRefreshToken())
					.findFirst()
					.orElseThrow(() -> new AssertionError("the broker minted nothing: " + responses));
		} finally {
			hz.shutdown();
		}
	}

	private Tokenrequest.TokenMintResponse userMint(String issuer, String subject, Struct.Builder claims)
			throws Exception {
		Tokenrequest.MintUserTokenRequest request = Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject(subject)
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(claims
						.putFields("origin_iss", Value.newBuilder().setStringValue(issuer).build())
						.putFields("origin_sub", Value.newBuilder().setStringValue(subject).build())
						.build())
				.build();
		return withBearer(serviceToken("", BROKER_NAME), () -> svc.mintUserToken(CALLER, request));
	}

	private Tokenrequest.TokenMintResponse exchange(TokenWrapper credential, String tenant) throws Exception {
		return svc.mintToken(CALLER, Tokenrequest.TokenMintRequest.newBuilder()
				.setInputToken(credential.getBase64())
				.setTenantNamespace(tenant)
				.build());
	}

	private Tokenrequest.TokenMintResponse mintFrom(String inputToken) throws Exception {
		return svc.mintToken(CALLER, Tokenrequest.TokenMintRequest.newBuilder().setInputToken(inputToken).build());
	}

	/** Acme's docmanager on its Kubernetes service account. */
	private Tokenrequest.TokenMintResponse kubernetesMint() throws Exception {
		return svc.mintServiceToken(CALLER,
				Tokenrequest.MintServiceTokenRequest.newBuilder().setKubernetesToken(fakeJwt()).build());
	}

	/** A token exchanged for a service token to opa. */
	private Tokenrequest.TokenMintResponse serviceTokenFor(TokenWrapper token) throws Exception {
		return svc.mintToken(CALLER, Tokenrequest.TokenMintRequest.newBuilder()
				.setInputToken(token.getBase64()).setAud("opa").build());
	}

	private Tokenrequest.MintDelegatedTokenResponse delegated(String delegateNamespace, String grantId)
			throws Exception {
		return withBearer(serviceToken(delegateNamespace, SERVICE_NAME), () -> svc.mintDelegatedToken(CALLER,
				Tokenrequest.MintDelegatedTokenRequest.newBuilder().setGrantId(grantId).build()));
	}

	private static TokenWrapper accessToken(Tokenrequest.TokenMintResponse resp) {
		return TokenWrapper.parse(resp.getAccessToken().getBase64());
	}

	private static TokenWrapper refreshToken(Tokenrequest.TokenMintResponse resp) {
		return TokenWrapper.parse(resp.getRefreshToken().getBase64());
	}

	@FunctionalInterface
	private interface Call<T> {
		T call() throws Exception;
	}

	private static <T> T withBearer(String token, Call<T> call) throws Exception {
		io.grpc.Context ctx = io.grpc.Context.current().withValue(ClusterServer.RAW_AUTH_TOKEN_KEY, token);
		io.grpc.Context previous = ctx.attach();
		try {
			return call.call();
		} finally {
			ctx.detach(previous);
		}
	}

	/**
	 * A kernel-signed S2S token for the delegate {@code name} of the tenant {@code namespace}
	 * ("" = /system), its subject rooted at the tenant's tid, as a running instance holds one.
	 */
	private String serviceToken(String namespace, String name) throws Exception {
		ImmutableKey signingKey = keyRotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519);
		long now = Instant.now().getEpochSecond();
		String subject = namespace.isEmpty()
				? Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", name)
				: SpiffeIds.build(TRUST_DOMAIN, SpiffeIds.tenantRoot(configMap.getTenants(namespace).getTid()), name);
		TokenWrapper t = TokenWrapper.create()
				.setIssuer(ISSUER)
				.setSubject(subject)
				.setAudience("kernel")
				.setIssuedAt(now)
				.setExpiration(now + 3600)
				.setJTI(UUID.randomUUID().toString());
		t.setNamespace(namespace.isEmpty() ? Spiffe.namespaceFromSpiffe(subject) : namespace);
		t.sign(signingKey);
		return t.getBase64();
	}

	/** A projected service-account token's shape; the fake verifier accepts any. */
	private static String fakeJwt() {
		return "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln";
	}

	/** Answers {@link #opaNamespace}; the channel throws if ever used. */
	private class FakeOpaEvalGrpcClient extends OpaEvalGrpcClient {
		FakeOpaEvalGrpcClient() {
			super(UNUSABLE_CHANNEL, () -> "unused-token");
		}

		@Override
		public Userentitlements.EntitlementEvalResult evalEntitlement(
				Userentitlements.EntitlementEvalInput request) {
			opaClaims.add(request.getClaims());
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
