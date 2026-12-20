// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.fencedlock.MemberPortFixture;
import com.github.tacplusdev.kernel.fencedlock.RatisFencedLock;
import java.net.InetSocketAddress;
import org.apache.ratis.protocol.RaftGroup;
import org.apache.ratis.util.NetUtils;
import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.clients.vservices.userentitlements.OpaEvalGrpcClient;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.model.types.vservices.userentitlements.Userentitlements;
import com.github.tacplusdev.kernel.tacplusbackend.BackendServers;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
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
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * People, end to end (identity decision record 2026-10-25, step 1): the
 * reserved {@code people} tenant's bootstrap, and the XID-keyed person created
 * on first IdP login — its first link and its {@code people} membership — found
 * through the link on every login after.
 *
 * <p>The fake OPA below answers whatever {@link #opaNamespace} says. It starts
 * EMPTY — the login no tenant routes, which is exactly what a Google sign-in on
 * a fleet with no claim matchers looks like — and the org tests set it to
 * {@code /tenants/acme}. Every namespace assertion on the people arm is
 * therefore also an assertion about which half of "org + people" the token
 * landed in.
 */
class PeopleTenantMintTest {

	private static final String TRUST_DOMAIN = "test.schematic.io";
	private static final String KERNEL_AUDIENCE = "schematic-kernel";
	private static final String ISSUER = "https://kernel.test/oidc";
	/** The broker's service path. One delegate per tenant may carry it. */
	private static final String BROKER_NAME = "oauth";
	private static final String ORG_NAMESPACE = "/tenants/acme";
	private static final String APPLE_ISSUER = "https://appleid.apple.com";
	private static final String GOOGLE_ISSUER = "https://accounts.google.com";
	/** An issuer no people provider owns: an ordinary tenant login. */
	private static final String TENANT_ISSUER = "https://login.drpepper.example/oidc";
	/** An Apple `sub`: dotted hex, and a legal path segment as it stands. */
	private static final String APPLE_SUB = "001672.9c4f1a33be7d4e1fb0c2.0913";
	private static final String GOOGLE_SUB = "110169484474386276334";
	private static final Caller CALLER = new Caller("", "test-req");

	private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
	private final List<Kernel.Delegate> delegates = new ArrayList<>();
	/** What OPA names as the tenant this login routes to; empty is "no tenant". */
	private String opaNamespace = "";
	private KeyRotator keyRotator;
	private PrincipalMap principalMap;
	private ConfigMap configMap;
	private IdentityServiceImpl svc;

	@BeforeEach
	void setUp() {
		keyRotator = new KeyRotator(
				3600, 86_400,
				verifyingKeys::add,
				kid -> verifyingKeys.removeIf(j -> j.getKid().equals(kid)),
				() -> verifyingKeys,
				null);
		keyRotator.start();
		// The fleet's oauth: ONE instance, rooted at /system, brokering every
		// login. And a people-tenant-rooted one, to show the root does not matter.
		delegates.add(Kernel.Delegate.newBuilder()
				.setName(BROKER_NAME)
				.addAuthBrokerKinds(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.build());
		delegates.add(Kernel.Delegate.newBuilder()
				.setName(BROKER_NAME)
				.setTenantNamespace(TestTenants.PEOPLE)
				.addAuthBrokerKinds(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.build());
		principalMap = new PrincipalMap(new InMemoryManager());
		configMap = new ConfigMap(new InMemoryManager());
		TestTenants.seedPeople(configMap, List.of());
		var admin = new TenantAdminServiceImpl(configMap, () -> TRUST_DOMAIN, () -> { }, TestTenants.TYPES);
		TestTenants.create(admin, configMap, ORG_NAMESPACE);
		startService(null);
	}

	private void startService(IdentityGraph graph) {
		svc = new IdentityServiceImpl(
				3600, 900, 86_400, 86_400, 86_400,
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
				null, graph);    // webauthnRelyingParty (fail closed)
		svc.setPersonalNamespace(TestTenants.PEOPLE);
		// kernel#70: these sign-ins are about something else; every tenant has settings.
		svc.setTenantSettings(TestTenants.ANY_SIGN_IN);
	}

	// ------------------------------------------------------------------
	// The XID, its first link, and the `people` membership
	// ------------------------------------------------------------------

	/**
	 * The create half: a login for a (idp_id, sub) nobody has seen mints exactly
	 * one XID, one Person keyed by it carrying that link and the {@code people}
	 * membership, and the index row that finds it next time.
	 */
	@Test
	void aFirstGoogleLoginCreatesExactlyOnePerson() throws Exception {
		Kernel.Person person = resolve("google", GOOGLE_SUB);

		assertEquals(1, principalMap.proto().getPeopleCount());
		assertEquals(1, principalMap.proto().getIdentityLinksCount());
		assertFalse(person.getXid().isEmpty(), "the XID is minted");
		assertEquals(person.getXid(), Spiffe.normalizeSegment(person.getXid()),
				"the XID is a legal SPIFFE path segment as minted");
		assertEquals(person, principalMap.getPeople(person.getXid()));
		assertEquals(person.getXid(), principalMap.getIdentityLinks(
				IdentityServiceImpl.identityLinkKey("google", GOOGLE_SUB)).getXid());
		assertEquals(1, person.getLinksCount());
		assertEquals("google", person.getLinks(0).getIdpId());
		assertEquals(GOOGLE_SUB, person.getLinks(0).getProviderSubject());
		assertEquals(1, person.getMembershipsCount());
		assertEquals(TestTenants.PEOPLE, person.getMemberships(0).getTenantNamespace());
		assertTrue(person.getCreatedAtMs() > 0, "the row records when the person was created");
	}

	/**
	 * The find half, and the point of the XID: the same human signing in again —
	 * from another device, another browser, any number of times — resolves to the
	 * SAME XID. A second XID here would be a second person with the same account.
	 */
	@Test
	void aRepeatLoginResolvesTheSameXidAndCreatesNoDuplicate() throws Exception {
		Kernel.Person first = resolve("google", GOOGLE_SUB);

		assertEquals(first, resolve("google", GOOGLE_SUB));
		assertEquals(first, resolve("google", GOOGLE_SUB));
		assertEquals(1, principalMap.proto().getPeopleCount(),
				"a repeat login must find the existing person, not create another");
		assertEquals(1, principalMap.proto().getIdentityLinksCount());
	}

	/**
	 * One provider identity is one person. The same subject STRING from a
	 * different provider is a different human until an explicit, both-sides-proven
	 * Link exists (the record's step 4); guessing otherwise is how accounts get
	 * hijacked. And two people are two XIDs, never one.
	 */
	@Test
	void distinctLinksAreDistinctPeople() throws Exception {
		Kernel.Person apple = resolve("apple", GOOGLE_SUB);
		Kernel.Person google = resolve("google", GOOGLE_SUB);
		Kernel.Person other = resolve("google", "9" + GOOGLE_SUB);

		assertEquals(3, principalMap.proto().getPeopleCount());
		assertNotEquals(apple.getXid(), google.getXid());
		assertNotEquals(google.getXid(), other.getXid());
	}

	/**
	 * The sign-ups kill switch refuses the create half: a link nobody has seen
	 * gets no person while it is on, and gets one as soon as it is off again.
	 */
	@Test
	void whileSignupsArePausedAFirstLoginCreatesNoPerson() throws Exception {
		svc.setPeopleSignupsPaused(() -> true);

		IdentityServiceImpl.StatusException refused = assertThrows(IdentityServiceImpl.StatusException.class,
				() -> resolve("apple", APPLE_SUB));
		assertEquals(io.grpc.Status.Code.PERMISSION_DENIED, refused.toGrpcStatus().getCode());
		assertPeopleRegistryEmpty();

		svc.setPeopleSignupsPaused(() -> false);
		resolve("apple", APPLE_SUB);
		assertEquals(1, principalMap.proto().getPeopleCount());
	}

	/** ...and only the create half: someone who already has a person signs in as before. */
	@Test
	void whileSignupsArePausedAReturningPersonStillSignsIn() throws Exception {
		Kernel.Person before = resolve("google", GOOGLE_SUB);
		svc.setPeopleSignupsPaused(() -> true);

		assertEquals(before, resolve("google", GOOGLE_SUB));
		assertEquals(1, principalMap.proto().getPeopleCount());
	}

	/** A disabled person cannot simply sign back in; the mark is what stops them. */
	@Test
	void aDisabledPersonIsRefused() throws Exception {
		Kernel.Person person = resolve("apple", APPLE_SUB);
		principalMap.putPeople(person.getXid(), person.toBuilder()
				.setDisabledAtMs(System.currentTimeMillis())
				.build());

		assertThrows(IdentityServiceImpl.StatusException.class, () -> resolve("apple", APPLE_SUB));
		assertEquals(1, principalMap.proto().getPeopleCount());
	}

	/**
	 * The XID is immutable, so losing the person or the link on a restart would
	 * not merely forget them — it would mint them a NEW XID on their next login.
	 * The round trip through the real snapshot and the real boot-time restore.
	 */
	@Test
	void aCreatedPersonAndItsLinkSurviveARestart(@TempDir Path dir) throws Exception {
		Kernel.Person live = resolve("apple", APPLE_SUB);

		IdentitySnapshot persistence = new IdentitySnapshot(
				dir.toString(), null, null, null, null, null, null,
				() -> {
					try {
						return principalMap.proto();
					} catch (Exception e) {
						throw new RuntimeException(e);
					}
				});
		persistence.save();
		PrincipalMap afterRestart = new PrincipalMap(new InMemoryManager());
		ClusterServer.restorePeople(persistence.load(), afterRestart);

		assertEquals(live, afterRestart.getPeople(live.getXid()),
				"the person must come back field-identical after a restart");
		assertEquals(live.getXid(), afterRestart.getIdentityLinks(
				IdentityServiceImpl.identityLinkKey("apple", APPLE_SUB)).getXid(),
				"the link must come back, or the next login mints a second XID");
	}

	// ------------------------------------------------------------------
	// The mint
	// ------------------------------------------------------------------

	/**
	 * The seatrials case, and the whole of step 1 end to end: ONE oauth instance
	 * rooted at /system brokers a Google login that no tenant routes. It creates
	 * the person and mints that person's own token — subject
	 * {@code spiffe://<td>/users/<xid>}, namespace {@code /tenants/people} — and
	 * a second login resolves to the same subject.
	 */
	@Test
	void aGoogleLoginNoTenantRoutesMintsThatPersonsPeopleToken() throws Exception {
		Tokenrequest.TokenMintResponse resp = login(GOOGLE_ISSUER, GOOGLE_SUB, "");

		assertEquals(1, principalMap.proto().getPeopleCount());
		Kernel.Person person = person("google", GOOGLE_SUB);
		TokenWrapper refresh = TokenWrapper.parse(resp.getRefreshToken().getBase64());
		assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, person.getXid()), refresh.getSubject());
		assertEquals("spiffe://" + TRUST_DOMAIN + "/users/" + person.getXid(), refresh.getSubject());
		// The long-lived token is the session credential; the first access token
		// is the people tenant's.
		assertTrue(SessionCredential.isCredential(refresh));
		assertEquals(TestTenants.PEOPLE, refresh.getNamespace());
		TokenWrapper access = TokenWrapper.parse(resp.getAccessToken().getBase64());
		assertEquals(refresh.getSubject(), access.getSubject());
		assertEquals(TestTenants.PEOPLE, access.getNamespace());

		// And again: the repeat login finds the same person rather than a second one.
		Tokenrequest.TokenMintResponse again = login(GOOGLE_ISSUER, GOOGLE_SUB, "");
		assertEquals(1, principalMap.proto().getPeopleCount());
		assertEquals(refresh.getSubject(),
				TokenWrapper.parse(again.getRefreshToken().getBase64()).getSubject());
	}

	/**
	 * The issuer selects the people arm, not the broker's root: a people-rooted
	 * broker and the /system broker resolve the same login to the same XID.
	 */
	@Test
	void theBrokersRootDoesNotChangeWhoThePersonIs() throws Exception {
		TokenWrapper viaSystem = TokenWrapper.parse(
				login(GOOGLE_ISSUER, GOOGLE_SUB, "").getRefreshToken().getBase64());
		TokenWrapper viaPeople = TokenWrapper.parse(
				login(GOOGLE_ISSUER, GOOGLE_SUB, TestTenants.PEOPLE).getRefreshToken().getBase64());

		assertEquals(viaSystem.getSubject(), viaPeople.getSubject());
		assertEquals(1, principalMap.proto().getPeopleCount());
	}

	/**
	 * An org login activates the org AND people. When the claim matchers route a
	 * Google login into acme, the token minted is acme's — same XID subject,
	 * namespace {@code /tenants/acme} — and the org membership is recorded once,
	 * at that first org login; a later login writes nothing.
	 */
	@Test
	void aGoogleLoginAnOrgRoutesMintsTheOrgTokenAndRecordsTheMembership() throws Exception {
		opaNamespace = ORG_NAMESPACE;

		Tokenrequest.TokenMintResponse resp = login(GOOGLE_ISSUER, GOOGLE_SUB, "");

		Kernel.Person person = person("google", GOOGLE_SUB);
		TokenWrapper refresh = TokenWrapper.parse(resp.getRefreshToken().getBase64());
		assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, person.getXid()), refresh.getSubject());
		assertEquals(ORG_NAMESPACE,
				TokenWrapper.parse(resp.getAccessToken().getBase64()).getNamespace());
		assertEquals(2, person.getMembershipsCount());
		assertEquals(TestTenants.PEOPLE, person.getMemberships(0).getTenantNamespace());
		assertEquals(ORG_NAMESPACE, person.getMemberships(1).getTenantNamespace());

		login(GOOGLE_ISSUER, GOOGLE_SUB, "");
		assertEquals(person, person("google", GOOGLE_SUB), "a repeat org login writes nothing");

		// The same person signing in where no tenant routes them gets `people`.
		opaNamespace = "";
		TokenWrapper personal = TokenWrapper.parse(
				login(GOOGLE_ISSUER, GOOGLE_SUB, "").getAccessToken().getBase64());
		assertEquals(refresh.getSubject(), personal.getSubject());
		assertEquals(TestTenants.PEOPLE, personal.getNamespace());
	}

	/** An org that removed a member: a revoked membership mints no org token. */
	@Test
	void aRevokedOrgMembershipMintsNoOrgToken() throws Exception {
		opaNamespace = ORG_NAMESPACE;
		login(GOOGLE_ISSUER, GOOGLE_SUB, "");
		Kernel.Person person = person("google", GOOGLE_SUB);
		principalMap.putPeople(person.getXid(), person.toBuilder()
				.setMemberships(1, person.getMemberships(1).toBuilder()
						.setRevokedAtMs(System.currentTimeMillis()))
				.build());

		ProtoException ex = assertThrows(ProtoException.class,
				() -> login(GOOGLE_ISSUER, GOOGLE_SUB, ""));

		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());
	}

	/**
	 * A people-provider login carrying no verified subject. The people arm takes
	 * NOTHING from {@code request.subject} — the field is set below and is
	 * deliberately ignored — so with no {@code origin_sub} there is no link to
	 * resolve, and the request cannot fall back to naming a person itself.
	 */
	@Test
	void aPeopleLoginWithNoVerifiedSubjectMintsNothing() {
		ProtoException ex = assertThrows(ProtoException.class, () -> mint(
				Tokenrequest.MintUserTokenRequest.newBuilder()
						.setSubject(GOOGLE_SUB)
						.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
						.setClaims(Struct.newBuilder()
								.putFields("origin_iss", Value.newBuilder().setStringValue(GOOGLE_ISSUER).build())
								.build())
						.build(),
				""));

		assertEquals(ProtoException.UNAUTHENTICATED, ex.getCode());
		assertPeopleRegistryEmpty();
	}

	/**
	 * The people providers are FIXED. An issuer outside the set is an ordinary
	 * tenant login on the untouched path — the subject the broker supplies, the
	 * namespace OPA names — and it creates nobody. (Which idp_id a tenant IdP
	 * carries, and so when its users become XIDs, is open; see IDENTITY.md.)
	 */
	@Test
	void anIssuerOutsideTheFixedSetIsAnOrdinaryTenantLogin() throws Exception {
		opaNamespace = ORG_NAMESPACE;

		Tokenrequest.TokenMintResponse resp = mint(
				Tokenrequest.MintUserTokenRequest.newBuilder()
						.setSubject("alice@example.com")
						.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
						.setClaims(idpClaims(TENANT_ISSUER, "abc"))
						.build(),
				"");

		TokenWrapper refresh = TokenWrapper.parse(resp.getRefreshToken().getBase64());
		assertEquals(ORG_NAMESPACE, refresh.getNamespace());
		assertEquals("alice@example.com", refresh.getSubject());
		assertPeopleRegistryEmpty();
	}

	// ------------------------------------------------------------------
	// Bootstrap
	// ------------------------------------------------------------------

	/**
	 * The bootstrap: kernel creates the tenant and writes the two fixed providers
	 * into its oauth slice, which is how oauth learns the people tenant's IdPs —
	 * through the same per-tenant config slice every other tenant uses.
	 */
	@Test
	void seedCreatesTheTenantWithBothFixedProviders() throws Exception {
		TestTenants.seedPeople(configMap, List.of(
				credential(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_APPLE, "apple-client"),
				credential(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_GOOGLE, "google-client")));

		assertEquals("people", configMap.getTenants(TestTenants.PEOPLE).getName());
		assertEquals(Kernel.TenantStatus.TENANT_STATUS_ACTIVE,
				configMap.getTenants(TestTenants.PEOPLE).getStatus());
		var oauth = configMap.getTenantConfigs(TestTenants.PEOPLE).getConfig().getOauth();
		assertEquals(2, oauth.getProvidersCount());
		assertEquals(APPLE_ISSUER, oauth.getProviders(0).getIssuerUrl());
		assertEquals("apple-client", oauth.getProviders(0).getClientId());
		assertEquals(GOOGLE_ISSUER, oauth.getProviders(1).getIssuerUrl());
		// No admin: nothing seeds a cred_pair, so no token is ever entitled here.
		assertEquals(0, configMap.getTenantConfigs(TestTenants.PEOPLE)
				.getConfig().getKernel().getCredPairsCount());
	}

	/**
	 * Kernel re-seeds at every boot. The client credentials the bundle declares
	 * are authoritative, but the tenant's own record must not be reborn each
	 * restart — a tenant whose created_at moves has no history.
	 */
	@Test
	void reSeedingKeepsTheTenantsCreatedAt() throws Exception {
		TestTenants.seedPeople(configMap, List.of(
				credential(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_APPLE, "apple-client")));
		var created = configMap.getTenants(TestTenants.PEOPLE).getCreatedAt();

		TestTenants.seedPeople(configMap, List.of(
				credential(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_APPLE, "rotated-client"),
				credential(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_GOOGLE, "google-client")));

		assertEquals(created, configMap.getTenants(TestTenants.PEOPLE).getCreatedAt());
		var oauth = configMap.getTenantConfigs(TestTenants.PEOPLE).getConfig().getOauth();
		assertEquals(2, oauth.getProvidersCount());
		assertEquals("rotated-client", oauth.getProviders(0).getClientId());
	}

	/**
	 * The reserved half of "reserved tenant": even a root-entitled caller — which
	 * passes the generated level-or-below check for every namespace — cannot
	 * create, reconfigure or delete it. That refusal is what makes "no admin"
	 * true rather than merely intended.
	 */
	@Test
	void tenantAdminRefusesTheReservedNamespace() throws Exception {
		TestTenants.seedPeople(configMap, List.of(
				credential(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_APPLE, "apple-client")));
		TenantAdminServiceImpl admin = new TenantAdminServiceImpl(
				configMap, () -> TRUST_DOMAIN, () -> { }, TestTenants.TYPES);

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> admin.createTenant(CALLER, Kernel.CreateTenantRequest.newBuilder().setTenantType(TestTenants.TYPE)
						.setTenantNamespace(TestTenants.PEOPLE).build())).getCode());
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> admin.deleteTenant(CALLER, Kernel.DeleteTenantRequest.newBuilder()
						.setTenantNamespace(TestTenants.PEOPLE).build())).getCode());
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> admin.updateTenantConfig(TestTenants.rootCaller(), Kernel.SetTenantConfigRequest.newBuilder()
						.setTenantNamespace(TestTenants.PEOPLE)
						.setConfig(configMap.getTenantConfigs(TestTenants.PEOPLE).getConfig())
						.build())).getCode());

		assertEquals("people", configMap.getTenants(TestTenants.PEOPLE).getName(),
				"the reserved tenant is still standing after all three refusals");
	}

	// ------------------------------------------------------------------
	// The personal identity tenant is the declared role's (kernel#142)
	// ------------------------------------------------------------------

	/**
	 * A deployment that declares no personal identity tenant has no personal
	 * sign-in: a login no tenant routes is refused before any write, as is a
	 * personal link leg.
	 */
	@Test
	void withNoPersonalIdentityTenantAnUnroutedLoginIsRefusedAndCreatesNobody() throws Exception {
		svc.setPersonalNamespace(null);

		assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class,
				() -> login(GOOGLE_ISSUER, GOOGLE_SUB, "")).getCode());
		assertPeopleRegistryEmpty();
		assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class,
				() -> mint(Tokenrequest.MintUserTokenRequest.newBuilder()
						.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
						.setClaims(idpClaims(GOOGLE_ISSUER, GOOGLE_SUB).toBuilder()
								.putFields(IdentityServiceImpl.CLAIM_SIGNIN_LEG, Value.newBuilder().setStringValue("link").build())
								.putFields(IdentityServiceImpl.CLAIM_SIGNIN_TRANSACTION, Value.newBuilder().setStringValue("t1").build()))
						.build(), "")).getCode());
		assertPeopleRegistryEmpty();
		assertEquals(null, IdentityServiceImpl.personUserKey(null, SpiffeIds.userSubject(TRUST_DOMAIN, "x")));
	}

	/**
	 * Without a personal identity tenant a routed login still signs the person
	 * in: the org's token and membership only, and a session credential rooted
	 * at the person's own platform namespace.
	 */
	@Test
	void withNoPersonalIdentityTenantARoutedLoginIsTheOrgsOnly() throws Exception {
		svc.setPersonalNamespace(null);
		opaNamespace = ORG_NAMESPACE;

		Tokenrequest.TokenMintResponse resp = login(GOOGLE_ISSUER, GOOGLE_SUB, "");

		Kernel.Person person = person("google", GOOGLE_SUB);
		assertEquals(List.of(ORG_NAMESPACE), person.getMembershipsList().stream()
				.map(Kernel.PersonMembership::getTenantNamespace).toList());
		assertEquals(ORG_NAMESPACE, TokenWrapper.parse(resp.getAccessToken().getBase64()).getNamespace());
		TokenWrapper credential = TokenWrapper.parse(resp.getRefreshToken().getBase64());
		assertEquals("/users/" + person.getXid(), credential.getNamespace());
		assertFalse(credential.getProto().toString().contains(TestTenants.PEOPLE));
	}

	/**
	 * The role, not the name: a deployment naming its personal identity tenant
	 * {@code individuals} gets every personal behaviour there, and nothing in
	 * {@code /tenants/people}.
	 */
	@Test
	void aPersonalIdentityTenantUnderAnotherNameCarriesEveryPersonalBehaviour() throws Exception {
		String individuals = "/tenants/individuals";
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(Kernel.BootstrapTenant.newBuilder()
				.setName("individuals").setTid("indi0001").setTenantType("individuals").build()),
				TenantTypes.of(List.of(TenantTypesTest.INDIVIDUALS)));
		PersonalIdentityTenant.seed(configMap, individuals, List.of());
		svc.setPersonalNamespace(individuals);

		Tokenrequest.TokenMintResponse resp = login(GOOGLE_ISSUER, GOOGLE_SUB, "");

		Kernel.Person person = person("google", GOOGLE_SUB);
		assertEquals(List.of(individuals), person.getMembershipsList().stream()
				.map(Kernel.PersonMembership::getTenantNamespace).toList());
		TokenWrapper access = TokenWrapper.parse(resp.getAccessToken().getBase64());
		assertEquals(individuals, access.getNamespace());
		assertEquals("indi0001", access.getTid());
		assertEquals(individuals, TokenWrapper.parse(resp.getRefreshToken().getBase64()).getNamespace());
		String sub = SpiffeIds.userSubject(TRUST_DOMAIN, person.getXid());
		assertEquals(individuals + "|" + sub, IdentityServiceImpl.personUserKey(individuals, sub));
		// An org login vouches the org and the personal identity tenant.
		opaNamespace = ORG_NAMESPACE;
		login(GOOGLE_ISSUER, GOOGLE_SUB, "");
		assertEquals(List.of(individuals, ORG_NAMESPACE), person("google", GOOGLE_SUB).getMembershipsList()
				.stream().map(Kernel.PersonMembership::getTenantNamespace).toList());
	}

	// ------------------------------------------------------------------
	// Harness
	// ------------------------------------------------------------------

	/** The mint's own resolve-or-create step, reached directly. */
	private Kernel.Person resolve(String idpId, String providerSubject) throws Exception {
		return svc.resolveOrCreatePerson(idpId, providerSubject);
	}

	/** The person a link resolves to, through the index. */
	private Kernel.Person person(String idpId, String providerSubject) {
		return principalMap.getPeople(principalMap.getIdentityLinks(
				IdentityServiceImpl.identityLinkKey(idpId, providerSubject)).getXid());
	}

	private void assertPeopleRegistryEmpty() {
		try {
			assertEquals(0, principalMap.proto().getPeopleCount());
			assertEquals(0, principalMap.proto().getIdentityLinksCount());
		} catch (ProtoException e) {
			throw new RuntimeException(e);
		}
	}

	private static Kernel.PeopleIdpCredential credential(
			Kernel.PeopleIdpProvider provider, String clientId) {
		return Kernel.PeopleIdpCredential.newBuilder()
				.setProvider(provider)
				.setClientId(clientId)
				.setClientSecret("secret-" + clientId)
				.build();
	}

	/** The claim shape oauth relays: the IdP's own iss/sub, verified, under origin_*. */
	private static Struct idpClaims(String issuer, String providerSubject) {
		return Struct.newBuilder()
				.putFields("origin_iss", Value.newBuilder().setStringValue(issuer).build())
				.putFields("origin_sub", Value.newBuilder().setStringValue(providerSubject).build())
				.putFields("azp", Value.newBuilder().setStringValue(BROKER_NAME).build())
				.build();
	}

	/** A people-provider login brokered by the delegate rooted at {@code brokerNamespace}. */
	private Tokenrequest.TokenMintResponse login(String issuer, String providerSubject,
			String brokerNamespace) throws Exception {
		return mint(Tokenrequest.MintUserTokenRequest.newBuilder()
				// Set, and deliberately ignored by the people arm: everything
				// identifying comes out of the verified claims.
				.setSubject("whatever-the-broker-says")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(idpClaims(issuer, providerSubject))
				.build(), brokerNamespace);
	}

	private Tokenrequest.TokenMintResponse mint(
			Tokenrequest.MintUserTokenRequest request, String brokerNamespace) throws Exception {
		io.grpc.Context ctx = io.grpc.Context.current()
				.withValue(ClusterServer.RAW_AUTH_TOKEN_KEY, brokerToken(brokerNamespace));
		io.grpc.Context previous = ctx.attach();
		try {
			return svc.mintUserToken(CALLER, request);
		} finally {
			ctx.detach(previous);
		}
	}

	/** The broker's own S2S token; its SPIFFE subject carries the namespace it is rooted at. */
	private String brokerToken(String brokerNamespace) {
		ImmutableKey signingKey = keyRotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519);
		long now = Instant.now().getEpochSecond();
		String subject = brokerNamespace.isEmpty()
				? Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", BROKER_NAME)
				: TenantServiceSubjects.of(configMap, TRUST_DOMAIN, brokerNamespace, BROKER_NAME);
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
	@Test
	void convertedFirstLogin(@TempDir Path root) throws Exception {
		runEnrollment(root, "first", "return");
	}

	@Test
	void firstLoginOnFreshKernelGraphSurvivesRestart(@TempDir Path root) throws Exception {
		runEnrollment(root, "fresh", "restart");
	}

	private static void runEnrollment(Path root, String... phases) throws Exception {
		for (String phase : phases) {
			var process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
					"-Xmx512m", "-cp", System.getProperty("java.class.path"), Enrollment.class.getName(), phase)
					.directory(root.toFile()).redirectError(ProcessBuilder.Redirect.INHERIT)
					.redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
			try {
				assertTrue(process.waitFor(90, java.util.concurrent.TimeUnit.SECONDS), phase);
			} finally {
				if (process.isAlive()) process.destroyForcibly();
			}
			assertEquals(0, process.exitValue(), phase);
		}
	}

	public static final class Enrollment {
		public static void main(String[] args) throws Exception {
			var test = new PeopleTenantMintTest();
			test.setUp();
			switch (args[0]) {
				case "first", "return" -> test.enroll("first".equals(args[0]));
				case "fresh", "restart" -> test.freshEnrollment("fresh".equals(args[0]));
				default -> throw new AssertionError(args[0]);
			}
			System.exit(0);
		}
	}

	private void enroll(boolean first) throws Exception {
		var disk = Path.of("store");
		if (first) {
			java.nio.file.Files.createDirectory(disk);
			DiskStores.saveKernelDiskState(disk, "/", Kernel.KernelDiskState.newBuilder()
					.setPeopleState(Kernel.PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
		}
		var people = new PeopleMap(new InMemoryManager());
		int port = NetUtils.getFreePort();
		var address = new InetSocketAddress("127.0.0.1", port);
		var peer = RatisFencedLock.peer("kernel-a", "127.0.0.1", port);
		try (var owner = IdentitySnapshot.claimVolume(disk.toString()); var fleet = new MemberPortFixture()) {
			assertTrue(owner.isOpen());
			var writer = new IdentitySnapshot(disk.toString(), null, null, null, configMap::proto,
					null, null, null, List::of, people::proto);
			var before = writer.loadWithCompanies(people, principalMap);
			assertEquals(first ? 0 : 1, people.proto().getEntriesCount());
			assertEquals(first, before.getFirstLoginFence() == 0);
			try (var lock = RatisFencedLock.start(peer.getId(), RaftGroup.valueOf(RatisFencedLock.GROUP_ID, peer),
					Path.of("raft").toFile(), fleet.kernelPort(300), address, before.getFirstLoginFence())) {
				var graph = writer.peopleGraph(people, new FlockClock("fixture", System::currentTimeMillis), TestTenants.PEOPLE);
				graph.setFirstLoginFence(new RatisFirstLoginFence(lock, "kernel-a"));
				startService(graph);
				checkEnrollment(first, disk, before);
			}
		}
	}

	private void freshEnrollment(boolean first) throws Exception {
		Path settings = Path.of("fixture.bin");
		Kernel.Config config;
		if (first) {
			var fixture = new KernelReadinessGatedOnListenerTest();
			fixture.disk = Path.of("").toAbsolutePath();
			var base = fixture.config(HazelcastTestMembers.freePort(), HazelcastTestMembers.freePort());
			var ca = TlsCertServiceImplTest.serviceCa("kernel",
					com.github.tacplusdev.kernel.model.chassis.x509.ImmutableCertChain.from(base.getSigningCa()));
			config = base.toBuilder().setSpiffeTrustDomain(TRUST_DOMAIN)
					// The deployment declares its personal identity tenant (kernel#142).
					.addTenantTypes(TestTenants.PEOPLE_TYPE)
					.addTenants(Kernel.BootstrapTenant.newBuilder().setName("people")
							.setTid(TestTenants.PEOPLE_TID).setTenantType(TestTenants.PEOPLE_TYPE.getName()))
					.clearTrustedCas().addTrustedCas(ca.getChain(0)).setSigningCa(ca)
					.setTls(TlsCertServiceImplTest.kernelListener(ca, Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", "kernel")))
					.build();
			Files.write(settings, Helpers.configToBinary(config));
		} else {
			// The member listener is the persisted Ratis peer ID. Reallocate the other ports.
			var restored = Helpers.configFromBinary(Files.readAllBytes(settings)).toBuilder();
			restored.getListenerBuilder().setPort(HazelcastTestMembers.freePort());
			restored.getHazelcastListenerBuilder().setPort(HazelcastTestMembers.freePort());
			restored.getRatisListenerBuilder().setPort(HazelcastTestMembers.freePort());
			config = restored.setHealthProbePort(HazelcastTestMembers.freePort()).build();
		}
		Path disk = Path.of(config.getDiskDir());
		try (var owner = IdentitySnapshot.claimVolume(config.getDiskDir())) {
			assertTrue(owner.isOpen());
			var prior = first ? null : DiskStores.loadKernelDiskState(disk, "/");
			var server = new ClusterServer(config);
			try {
				server.start();
				var before = DiskStores.loadKernelDiskState(disk, "/");
				assertTrue(before.hasPeopleState());
				assertEquals(config.getClusterId(), before.getClusterId());
				assertEquals(first ? 0 : 1, before.getPeopleState().getEntriesCount());
				if (!first) {
					assertEquals(prior.getPeopleState(), before.getPeopleState());
					assertEquals(prior.getFirstLoginFence(), before.getFirstLoginFence());
				}
				attachSyntheticBroker(server);
				checkEnrollment(first, disk, before);
			} finally {
				server.shutdown();
			}
		}
	}

	private void attachSyntheticBroker(ClusterServer server) throws ReflectiveOperationException {
		// Reuse the running kernel's graph and registry with the synthetic broker and OPA.
		// The server exposes neither through its public interface.
		var ageing = ClusterServer.class.getDeclaredField("xidAgeing");
		ageing.setAccessible(true);
		var graph = XidAgeing.class.getDeclaredField("graph");
		graph.setAccessible(true);
		var people = (PeopleIdentityGraph) graph.get(ageing.get(server));
		var companies = PeopleIdentityGraph.class.getDeclaredField("companies");
		companies.setAccessible(true);
		principalMap = (PrincipalMap) companies.get(people);
		var backends = ClusterServer.class.getDeclaredField("backendServers");
		backends.setAccessible(true);
		configMap = ((BackendServers) backends.get(server)).services().getConfigMap();
		assertEquals(TestTenants.PEOPLE_TID, TenantIds.liveTid(configMap, TestTenants.PEOPLE));
		startService(people);
	}

	private void checkEnrollment(boolean first, Path disk, Kernel.KernelDiskState before) throws Exception {
		svc.setPeopleSignupsPaused(() -> true);
		if (first) {
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> login(GOOGLE_ISSUER, GOOGLE_SUB, "")).getCode());
			var denied = DiskStores.loadKernelDiskState(disk, "/");
			if (before.getClusterId().isEmpty()) {
				assertEquals(before, denied);
			} else {
				// A running kernel can persist unrelated changes while signup is paused.
				assertTrue(denied.hasPeopleState());
				assertEquals(before.getPeopleState(), denied.getPeopleState());
				assertEquals(before.getFirstLoginFence(), denied.getFirstLoginFence());
				assertEquals(0, denied.getPeopleCount());
				assertEquals(0, denied.getIdentityLinksCount());
			}
			svc.setPeopleSignupsPaused(() -> false);
		}
		var response = login(GOOGLE_ISSUER, GOOGLE_SUB, "");
		var credential = TokenWrapper.parse(response.getRefreshToken().getBase64());
		assertTrue(SessionCredential.isCredential(credential));
		var xid = SessionCredential.xidOf(credential);
		assertFalse(xid.isEmpty());
		assertEquals(TestTenants.PEOPLE, credential.getNamespace());
		var stored = DiskStores.loadKernelDiskState(disk, "/");
		assertTrue(stored.hasPeopleState());
		assertEquals(1, stored.getPeopleState().getEntriesCount());
		var entry = stored.getPeopleState().getEntries(0);
		assertEquals(xid, entry.getXid());
		assertEquals(1, entry.getLinksCount());
		assertEquals("google", entry.getLinks(0).getIdpId());
		assertEquals(GOOGLE_SUB, entry.getLinks(0).getProviderSubject());
		assertEquals(1, entry.getMembershipsCount());
		assertEquals(TestTenants.PEOPLE, entry.getMemberships(0).getTenantNamespace());
		assertEquals(0, entry.getMemberships(0).getRevokedAtMs());
		assertEquals(0, stored.getPeopleCount());
		assertEquals(0, stored.getIdentityLinksCount());
		assertTrue(stored.getFirstLoginFence() > 0);
		if (!first) {
			assertEquals(before.getPeopleState().getEntries(0).getXid(), xid);
			assertEquals(before.getFirstLoginFence(), stored.getFirstLoginFence());
		}
	}
}
