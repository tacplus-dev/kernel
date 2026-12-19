// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.clients.vservices.userentitlements.OpaEvalGrpcClient;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.SignInRefusal;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.model.types.vservices.userentitlements.Userentitlements;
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
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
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
 * The first company sign-in's binding step, the kernel-owned company mappings
 * and their pairwise identifiers (kernel#26; roadmap
 * {@code decisions/login-flow-panel-2026-10-29/SYNTHESIS.md}, points 1, 2, 7,
 * 8 and 12, and Jody's answers A and C).
 *
 * <p>The legs arrive as oauth sends them (oauth#15): the company leg through
 * the tenant's authorized IdP, carrying {@code signin_tenant} and the
 * transaction; the personal leg through a people provider, carrying
 * {@code signin_leg: "binding"}, the same transaction and its fresh
 * {@code auth_time}. Each attack the synthesis's point 12 names that this
 * part covers has a test of its own below.
 */
class CompanySignInBindingTest {

	private static final String TRUST_DOMAIN = "test.schematic.io";
	private static final String KERNEL_AUDIENCE = "schematic-kernel";
	private static final String ISSUER = "https://kernel.test/oidc";
	private static final String BROKER_NAME = "oauth";
	private static final String OTHER_BROKER_NAME = "rogue-broker";
	private static final String ACME = "/tenants/acme";
	private static final String GLOBEX = "/tenants/globex";
	/** The tenant's authorized IdP: an issuer no people provider owns. */
	private static final String ACME_IDP = "https://login.acme.example/oidc";
	private static final String GOOGLE_ISSUER = "https://accounts.google.com";
	private static final String ACME_SUB = "acme-employee-00042";
	private static final String GOOGLE_SUB = "110169484474386276334";
	private static final String TRACE = "trace-binding-0123456789";
	private static final Caller CALLER = new Caller("", "test-req");

	private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
	private final List<Kernel.Delegate> delegates = new ArrayList<>();
	/** The trace_id of every OPA evaluation, in order. */
	private final List<String> opaTraces = new CopyOnWriteArrayList<>();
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
		delegates.add(Kernel.Delegate.newBuilder()
				.setName(OTHER_BROKER_NAME)
				.addAuthBrokerKinds(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.build());
		principalMap = new PrincipalMap(new InMemoryManager());
		configMap = new ConfigMap(new InMemoryManager());
		TestTenants.seedPeople(configMap, List.of());
		TenantAdminServiceImpl admin = new TenantAdminServiceImpl(configMap, () -> TRUST_DOMAIN, () -> { });
		TestTenants.create(admin, configMap, ACME);
		TestTenants.create(admin, configMap, GLOBEX);
		startWith(configMap, null);
	}

	private void startWith(ConfigMap configMap, IdentityGraph backend) {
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
				null, backend);           // webauthnRelyingParty
		svc.setPersonalNamespace(TestTenants.PEOPLE);
		// kernel#70: a sign-in into a tenant needs the settings its Stratum pushed.
		svc.setTenantSettings(TestTenants.ANY_SIGN_IN);
	}

	// ------------------------------------------------------------------
	// The binding step
	// ------------------------------------------------------------------

	@Test
	void unsupportedConvertedLogin() throws Exception {
		var people = new PeopleMap(new InMemoryManager());
		var backend = new PeopleIdentityGraph(people, new FlockClock("fixture", System::currentTimeMillis),
				OfflinePeopleConversionTest.noErasure(() -> { throw new AssertionError("unexpected save"); }));
		backend.setPersonalNamespace(TestTenants.PEOPLE);
		var before = principalMap.proto();
		startWith(configMap, backend);
		var refusal = assertThrows(ProtoException.class,
				() -> companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME));
		assertEquals(ProtoException.UNIMPLEMENTED, refusal.getCode());
		assertEquals(before, principalMap.proto());
		assertEquals(0, people.proto().getEntriesCount());
	}

	/** A first company sign-in opens the binding step: nothing minted, nothing written but the binding. */
	@Test
	void aFirstCompanySignInOpensTheBindingAndMintsNothing() throws Exception {
		String txn = transaction();

		Tokenrequest.TokenMintResponse resp = companyLeg(ACME, ACME_SUB, txn, BROKER_NAME);

		assertFalse(resp.hasAccessToken(), "a first company sign-in mints nothing before the binding");
		assertFalse(resp.hasRefreshToken());
		assertEquals(0, principalMap.proto().getPeopleCount(), "no person before the binding completes");
		assertEquals(0, principalMap.proto().getCompanyMappingsCount());
		assertEquals(ACME, principalMap.getSigninBindings(txn).getTenantNamespace());
	}

	/**
	 * The whole ceremony onto an existing personal account: the confirmation
	 * names both identities and writes nothing; confirming binds the subject
	 * to that person, and the tenant's token carries its pairwise identifier,
	 * never the XID, while the credential stays the person's.
	 */
	@Test
	void theBindingStepBindsTheCompanySubjectToTheExistingPersonalAccount() throws Exception {
		Kernel.Person existing = personalSignIn(GOOGLE_SUB);
		String txn = transaction();
		companyLeg(ACME, ACME_SUB, txn, BROKER_NAME);
		Tokenrequest.TokenMintResponse personalLeg = personalLeg(GOOGLE_SUB, txn, freshAuthTime(), personalClaims());
		assertFalse(personalLeg.hasAccessToken(), "the personal leg mints nothing either");

		Kernel.MintBoundSignInResponse view = complete(txn, false, false, BROKER_NAME);
		assertEquals(ACME, view.getTenantNamespace());
		assertEquals("jody@acme.example", view.getCompanyEmail());
		assertEquals("google", view.getPersonalIdpId());
		assertEquals("jody@gmail.com", view.getPersonalEmail());
		assertTrue(view.getPersonalHasAccount());
		assertFalse(view.hasTokens(), "without confirm the step only names the two");
		assertEquals(0, principalMap.proto().getCompanyMappingsCount());

		Kernel.MintBoundSignInResponse done = complete(txn, true, false, BROKER_NAME);

		Kernel.CompanyMapping mapping = mapping(ACME, ACME_SUB);
		assertFalse(mapping.getPairwiseId().isEmpty());
		assertNotEquals(existing.getXid(), mapping.getPairwiseId(), "the tenant never sees the XID");
		assertEquals(existing.getXid(), principalMap.getPairwiseIds(mapping.getPairwiseId()).getXid());
		assertTrue(mapping.getFirstSeenMs() > 0);
		TokenWrapper credential = TokenWrapper.parse(done.getTokens().getRefreshToken().getBase64());
		TokenWrapper access = TokenWrapper.parse(done.getTokens().getAccessToken().getBase64());
		assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, existing.getXid()), credential.getSubject());
		assertEquals(ACME, access.getNamespace());
		assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, mapping.getPairwiseId()), access.getSubject());
		assertEquals(1, principalMap.proto().getPeopleCount(), "bound to the existing person, no new XID");
		assertTrue(hasMembership(principalMap.getPeople(existing.getXid()), ACME));
	}

	/** After the binding, a company sign-in mints at once, as the same pairwise identifier. */
	@Test
	void aBoundSubjectSignsInDirectlyAsTheTenantsPairwiseIdentifier() throws Exception {
		bind(ACME, ACME_SUB, GOOGLE_SUB);
		String pairwise = mapping(ACME, ACME_SUB).getPairwiseId();

		Tokenrequest.TokenMintResponse resp = companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME);

		TokenWrapper access = TokenWrapper.parse(resp.getAccessToken().getBase64());
		assertEquals(ACME, access.getNamespace());
		assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, pairwise), access.getSubject());
		assertEquals(0, principalMap.proto().getSigninBindingsCount(), "a bound subject opens no binding");
	}

	/** Two tenants holding one person hold two identifiers that correlate nothing (Jody's answer A). */
	@Test
	void twoTenantsGetTwoUnrelatedIdentifiersForOnePerson() throws Exception {
		bind(ACME, ACME_SUB, GOOGLE_SUB);
		bind(GLOBEX, "globex-7", GOOGLE_SUB);

		String acme = mapping(ACME, ACME_SUB).getPairwiseId();
		String globex = mapping(GLOBEX, "globex-7").getPairwiseId();
		assertNotEquals(acme, globex);
		assertEquals(principalMap.getPairwiseIds(acme).getXid(), principalMap.getPairwiseIds(globex).getXid());
		assertEquals(1, principalMap.proto().getPeopleCount());
	}

	/** Skipping the personal account binds the subject to a new person with no personal link. */
	@Test
	void skippingThePersonalAccountMakesACompanyBornPersonWithNoLink() throws Exception {
		String txn = transaction();
		companyLeg(ACME, ACME_SUB, txn, BROKER_NAME);

		Kernel.MintBoundSignInResponse done = complete(txn, true, true, BROKER_NAME);

		Kernel.Person person = principalMap.getPeople(
				principalMap.getPairwiseIds(mapping(ACME, ACME_SUB).getPairwiseId()).getXid());
		assertEquals(0, person.getLinksCount(), "a company-born XID has no personal link");
		assertEquals(0, principalMap.proto().getIdentityLinksCount());
		assertTrue(done.hasTokens());
	}

	/** Confirming with neither a personal leg nor a skip binds nothing. */
	@Test
	void confirmingWithoutAPersonalLegOrASkipBindsNothing() throws Exception {
		String txn = transaction();
		companyLeg(ACME, ACME_SUB, txn, BROKER_NAME);

		assertEquals(ProtoException.FAILED_PRECONDITION,
				assertThrows(ProtoException.class, () -> complete(txn, true, false, BROKER_NAME)).getCode());
		assertEquals(0, principalMap.proto().getCompanyMappingsCount());
	}

	/** A binding is spent by its completion: replaying it binds nothing more. */
	@Test
	void aBindingIsUsedOnce() throws Exception {
		String txn = transaction();
		companyLeg(ACME, ACME_SUB, txn, BROKER_NAME);
		complete(txn, true, true, BROKER_NAME);

		assertEquals(ProtoException.NOT_FOUND,
				assertThrows(ProtoException.class, () -> complete(txn, true, true, BROKER_NAME)).getCode());
		assertEquals(1, principalMap.proto().getPeopleCount());
	}

	/**
	 * Concurrent first sign-ins of one subject are serialized: the second to
	 * complete is refused, and the subject keeps the one mapping and the one
	 * person the first made.
	 */
	@Test
	void concurrentFirstSignInsOfOneSubjectBindItOnce() throws Exception {
		String first = transaction();
		String second = transaction();
		companyLeg(ACME, ACME_SUB, first, BROKER_NAME);
		companyLeg(ACME, ACME_SUB, second, BROKER_NAME);

		complete(first, true, true, BROKER_NAME);

		assertEquals(ProtoException.ALREADY_EXISTS,
				assertThrows(ProtoException.class, () -> complete(second, true, true, BROKER_NAME)).getCode());
		assertEquals(1, principalMap.proto().getCompanyMappingsCount());
		assertEquals(1, principalMap.proto().getPeopleCount());
	}

	// ------------------------------------------------------------------
	// Point 12's attacks
	// ------------------------------------------------------------------

	/**
	 * Kiosk binding: a personal sign-in made before this binding (a session
	 * left signed in on a shared browser) is never reused for it. Only a fresh
	 * one, made after the company leg, is the personal leg.
	 */
	@Test
	void kioskBindingAPersonalProofOlderThanTheBindingIsRefused() throws Exception {
		String txn = transaction();
		companyLeg(ACME, ACME_SUB, txn, BROKER_NAME);
		long stale = Instant.now().getEpochSecond() - 600;

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> personalLeg(GOOGLE_SUB, txn, stale, personalClaims())).getCode());
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> personalLeg(GOOGLE_SUB, txn, -1, personalClaims())).getCode(),
				"a personal leg with no auth_time is not fresh");
		assertTrue(principalMap.getSigninBindings(txn).getPersonalIdpId().isEmpty());
	}

	/**
	 * Login CSRF: a personal leg for a transaction this browser's company leg
	 * did not open (none at all, or one another broker opened) binds nothing.
	 */
	@Test
	void loginCsrfAPersonalLegForATransactionNotOpenedHereIsRefused() throws Exception {
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> personalLeg(GOOGLE_SUB, transaction(), freshAuthTime(), personalClaims())).getCode());

		String txn = transaction();
		companyLeg(ACME, ACME_SUB, txn, OTHER_BROKER_NAME);
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> personalLeg(GOOGLE_SUB, txn, freshAuthTime(), personalClaims())).getCode());
		assertEquals(ProtoException.NOT_FOUND,
				assertThrows(ProtoException.class, () -> complete(txn, true, true, BROKER_NAME)).getCode(),
				"only the broker that opened a binding completes it");
	}

	/** A second personal leg on one binding is refused: the first one recorded stands. */
	@Test
	void aBindingTakesOnePersonalLeg() throws Exception {
		String txn = transaction();
		companyLeg(ACME, ACME_SUB, txn, BROKER_NAME);
		personalLeg(GOOGLE_SUB, txn, freshAuthTime(), personalClaims());

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> personalLeg("9" + GOOGLE_SUB, txn, freshAuthTime(), personalClaims())).getCode());
		assertEquals(GOOGLE_SUB, principalMap.getSigninBindings(txn).getPersonalSubject());
	}

	/**
	 * A company session linking a personal account: an account its
	 * organization controls (Google with {@code hd}) is never the personal leg.
	 */
	@Test
	void aCompanyControlledAccountIsNeverThePersonalLeg() throws Exception {
		String txn = transaction();
		companyLeg(ACME, ACME_SUB, txn, BROKER_NAME);
		Struct workspace = personalClaims().toBuilder()
				.putFields("hd", Value.newBuilder().setStringValue("acme.example").build())
				.build();
		Struct unverified = personalClaims().toBuilder().removeFields("email_domain").build();

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> personalLeg(GOOGLE_SUB, txn, freshAuthTime(), workspace)).getCode());
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> personalLeg(GOOGLE_SUB, txn, freshAuthTime(), unverified)).getCode(),
				"an account with no verified email is unknown, never personal");
	}

	/**
	 * An admin writing a foreign XID: there is no request field naming a
	 * person or an identifier. A company leg relaying claims that name one
	 * binds nothing to it: the subject stays unbound until the binding step.
	 */
	@Test
	void aCompanyLegCannotNameThePersonItBindsTo() throws Exception {
		Kernel.Person victim = personalSignIn(GOOGLE_SUB);
		String txn = transaction();
		Struct claims = companyClaims(ACME, ACME_SUB, txn).toBuilder()
				.putFields("principal_id", Value.newBuilder().setStringValue(victim.getXid()).build())
				.putFields("xid", Value.newBuilder().setStringValue(victim.getXid()).build())
				.build();

		Tokenrequest.TokenMintResponse resp = mint(claims, BROKER_NAME);
		complete(txn, true, true, BROKER_NAME);

		assertFalse(resp.hasAccessToken());
		assertNotEquals(victim.getXid(),
				principalMap.getPairwiseIds(mapping(ACME, ACME_SUB).getPairwiseId()).getXid());
	}

	/**
	 * A recycled subject: a mapping the tenant disabled signs nobody in, and
	 * is never bound again, to anybody.
	 */
	@Test
	void aDisabledMappingSignsNobodyInAndIsNeverReused() throws Exception {
		bind(ACME, ACME_SUB, GOOGLE_SUB);
		Kernel.CompanyMapping mapping = mapping(ACME, ACME_SUB);
		principalMap.putCompanyMappings(mapping.getMappingKey(),
				mapping.toBuilder().setDisabledAtMs(System.currentTimeMillis()).build());

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME)).getCode());
		assertEquals(0, principalMap.proto().getSigninBindingsCount(), "a disabled subject opens no binding");
	}

	/**
	 * An unknown XID fails closed (Jody's answer C): a mapping whose person
	 * kernel no longer holds never mints, and never makes a new XID; it opens
	 * a re-bind, which takes a personal account and refuses a skip.
	 */
	@Test
	void aMappingToAnUnknownXidFailsClosedAndNeverMintsANewXid() throws Exception {
		bind(ACME, ACME_SUB, GOOGLE_SUB);
		String pairwise = mapping(ACME, ACME_SUB).getPairwiseId();
		principalMap.putPairwiseIds(pairwise, principalMap.getPairwiseIds(pairwise).toBuilder()
				.setXid("00000000000000000000000000000000").build());
		int people = principalMap.proto().getPeopleCount();
		String txn = transaction();

		ProtoException opening = assertThrows(ProtoException.class,
				() -> companyLeg(ACME, ACME_SUB, txn, BROKER_NAME));
		assertEquals(ProtoException.FAILED_PRECONDITION, opening.getCode());
		assertEquals(people, principalMap.proto().getPeopleCount(), "no new XID");
		assertTrue(principalMap.getSigninBindings(txn).getRebind());
		ProtoException skip = assertThrows(ProtoException.class, () -> complete(txn, true, true, BROKER_NAME));
		assertEquals(ProtoException.FAILED_PRECONDITION, skip.getCode(),
				"a re-bind never makes a new person");
		assertReason(SignInRefusal.SIGN_IN_REFUSAL_RELINK_NEEDS_PERSONAL, skip);
		assertReason(SignInRefusal.SIGN_IN_REFUSAL_RELINK_NEEDED, opening);

		String again = transaction();
		assertReason(SignInRefusal.SIGN_IN_REFUSAL_RELINK_NEEDED, assertThrows(ProtoException.class,
				() -> companyLeg(ACME, ACME_SUB, again, BROKER_NAME)));
		personalLeg(GOOGLE_SUB, again, freshAuthTime(), personalClaims());
		complete(again, true, false, BROKER_NAME);
		assertEquals(principalMap.getIdentityLinks(IdentityServiceImpl.identityLinkKey("google", GOOGLE_SUB)).getXid(),
				principalMap.getPairwiseIds(mapping(ACME, ACME_SUB).getPairwiseId()).getXid(),
				"re-bound to the personal account's person");
		assertEquals(people, principalMap.proto().getPeopleCount());
	}

	/**
	 * A merged person's redirect is followed for 30 days, and after it the
	 * mapping fails closed (an expired redirect never resurrects or re-mints).
	 */
	@Test
	void aMergeRedirectIsFollowedForThirtyDaysThenFailsClosed() throws Exception {
		bind(ACME, ACME_SUB, GOOGLE_SUB);
		String loser = principalMap.getPairwiseIds(mapping(ACME, ACME_SUB).getPairwiseId()).getXid();
		Kernel.Person survivor = personalSignIn("9" + GOOGLE_SUB);
		long now = System.currentTimeMillis();
		principalMap.putPeople(loser, principalMap.getPeople(loser).toBuilder()
				.setMergedIntoXid(survivor.getXid())
				.setMergedAtMs(now - IdentityServiceImpl.MERGE_REDIRECT_MS + 60_000)
				.build());
		principalMap.putPeople(survivor.getXid(), survivor.toBuilder()
				.addMemberships(Kernel.PersonMembership.newBuilder().setTenantNamespace(ACME).setCreatedAtMs(now))
				.build());

		TokenWrapper credential = TokenWrapper.parse(
				companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME).getRefreshToken().getBase64());
		assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, survivor.getXid()), credential.getSubject(),
				"within its 30 days the redirect is followed");

		principalMap.putPeople(loser, principalMap.getPeople(loser).toBuilder()
				.setMergedAtMs(now - IdentityServiceImpl.MERGE_REDIRECT_MS - 60_000)
				.build());
		int people = principalMap.proto().getPeopleCount();
		ProtoException expired = assertThrows(ProtoException.class,
				() -> companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME));
		assertEquals(ProtoException.FAILED_PRECONDITION, expired.getCode());
		assertReason(SignInRefusal.SIGN_IN_REFUSAL_RELINK_NEEDED, expired);
		assertEquals(people, principalMap.proto().getPeopleCount(), "no new XID after the redirect");
	}

	/**
	 * The admin kick: a session's company proof resolves through the mapping
	 * at every exchange, so disabling the mapping stops the next tenant token.
	 */
	@Test
	void disablingTheMappingStopsTheSessionsNextTenantToken() throws Exception {
		TokenWrapper credential = TokenWrapper.parse(
				bind(ACME, ACME_SUB, GOOGLE_SUB).getTokens().getRefreshToken().getBase64());
		TokenWrapper access = TokenWrapper.parse(exchange(credential, ACME).getAccessToken().getBase64());
		assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, mapping(ACME, ACME_SUB).getPairwiseId()),
				access.getSubject(), "an exchanged tenant token carries the pairwise identifier too");
		assertEquals(TestTenants.PEOPLE, TokenWrapper.parse(
				exchange(credential, TestTenants.PEOPLE).getAccessToken().getBase64()).getNamespace(),
				"the personal proof vouches people");

		Kernel.CompanyMapping mapping = mapping(ACME, ACME_SUB);
		principalMap.putCompanyMappings(mapping.getMappingKey(),
				mapping.toBuilder().setDisabledAtMs(System.currentTimeMillis()).build());

		assertEquals(ProtoException.PERMISSION_DENIED,
				assertThrows(ProtoException.class, () -> exchange(credential, ACME)).getCode());
		assertEquals(TestTenants.PEOPLE, TokenWrapper.parse(
				exchange(credential, TestTenants.PEOPLE).getAccessToken().getBase64()).getNamespace(),
				"the person's personal side is untouched");
	}

	/** A company-only session (the personal account skipped) holds no people-tenant token. */
	@Test
	void aCompanyOnlySessionHoldsNoPeopleToken() throws Exception {
		String txn = transaction();
		companyLeg(ACME, ACME_SUB, txn, BROKER_NAME);
		TokenWrapper credential = TokenWrapper.parse(
				complete(txn, true, true, BROKER_NAME).getTokens().getRefreshToken().getBase64());

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> exchange(credential, TestTenants.PEOPLE)).getCode());
	}

	// ------------------------------------------------------------------
	// kernel#70's sign-in settings, and what a re-bind may bind to
	// ------------------------------------------------------------------

	/**
	 * kernel#70 holds for a company sign-in: into a tenant kernel holds no
	 * sign-in settings for, neither a first sign-in (no binding is opened) nor
	 * a bound subject's (no token) gets anywhere.
	 */
	@Test
	void aCompanySignInIntoATenantWithoutSignInSettingsIsRefusedBeforeAnyWrite() throws Exception {
		bind(GLOBEX, "globex-7", GOOGLE_SUB);
		svc.setTenantSettings(namespace -> null);
		String txn = transaction();

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> companyLeg(ACME, ACME_SUB, txn, BROKER_NAME)).getCode());
		assertTrue(principalMap.getSigninBindings(txn).getTransactionId().isEmpty(), "no binding opened");
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> companyLeg(GLOBEX, "globex-7", transaction(), BROKER_NAME)).getCode(),
				"a bound subject mints nothing either");
	}

	/** A binding confirmed after the tenant's settings are gone binds nothing and mints nothing. */
	@Test
	void aBindingsCompletionIntoATenantWithoutSignInSettingsBindsNothing() throws Exception {
		String txn = transaction();
		companyLeg(ACME, ACME_SUB, txn, BROKER_NAME);
		personalLeg(GOOGLE_SUB, txn, freshAuthTime(), personalClaims());
		svc.setTenantSettings(namespace -> null);

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> complete(txn, true, false, BROKER_NAME)).getCode());
		assertEquals(0, principalMap.proto().getCompanyMappingsCount());
		assertEquals(0, principalMap.proto().getPeopleCount(), "no person made");
	}

	/**
	 * A re-bind never makes a new XID (Jody's answer C), not even through its
	 * personal leg: a personal account kernel holds no person for is refused,
	 * and the mapping keeps failing closed.
	 */
	@Test
	void aRebindOntoAPersonalAccountWithNoPersonMakesNoXid() throws Exception {
		bind(ACME, ACME_SUB, GOOGLE_SUB);
		String pairwise = mapping(ACME, ACME_SUB).getPairwiseId();
		principalMap.putPairwiseIds(pairwise, principalMap.getPairwiseIds(pairwise).toBuilder()
				.setXid("00000000000000000000000000000000").build());
		int people = principalMap.proto().getPeopleCount();
		String txn = transaction();
		ProtoException opening = assertThrows(ProtoException.class, () -> companyLeg(ACME, ACME_SUB, txn, BROKER_NAME));
		personalLeg("7" + GOOGLE_SUB, txn, freshAuthTime(), personalClaims());

		ProtoException unknown = assertThrows(ProtoException.class, () -> complete(txn, true, false, BROKER_NAME));
		assertEquals(ProtoException.FAILED_PRECONDITION, unknown.getCode());
		assertReason(SignInRefusal.SIGN_IN_REFUSAL_RELINK_UNKNOWN_PERSONAL, unknown);
		assertReason(SignInRefusal.SIGN_IN_REFUSAL_RELINK_NEEDED, opening);
		assertEquals(people, principalMap.proto().getPeopleCount(), "no new XID");
		assertEquals(pairwise, mapping(ACME, ACME_SUB).getPairwiseId(), "the mapping is not re-pointed");
		ProtoException retry = assertThrows(ProtoException.class,
				() -> companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME));
		assertEquals(ProtoException.FAILED_PRECONDITION, retry.getCode(), "it still fails closed");
		assertReason(SignInRefusal.SIGN_IN_REFUSAL_RELINK_NEEDED, retry);
	}

	/**
	 * Only a re-bind replaces a mapping: a first sign-in's binding, completed
	 * after another bound the subject and that mapping then failed closed,
	 * re-points nothing and makes no company-born XID.
	 */
	@Test
	void aFirstBindingNeverReplacesAMappingThatFailsClosed() throws Exception {
		String first = transaction();
		companyLeg(ACME, ACME_SUB, first, BROKER_NAME);
		bind(ACME, ACME_SUB, GOOGLE_SUB);
		String pairwise = mapping(ACME, ACME_SUB).getPairwiseId();
		principalMap.putPairwiseIds(pairwise, principalMap.getPairwiseIds(pairwise).toBuilder()
				.setXid("00000000000000000000000000000000").build());
		int people = principalMap.proto().getPeopleCount();

		assertEquals(ProtoException.ALREADY_EXISTS, assertThrows(ProtoException.class,
				() -> complete(first, true, true, BROKER_NAME)).getCode());
		assertEquals(people, principalMap.proto().getPeopleCount(), "no company-born XID");
		assertEquals(pairwise, mapping(ACME, ACME_SUB).getPairwiseId());
	}

	// ------------------------------------------------------------------
	// Tenants, the snapshot and the trace
	// ------------------------------------------------------------------

	/** A sign-in naming no company tenant, or the people tenant, is refused. */
	@Test
	void aSignInTenantMustBeALiveCompanyTenant() {
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> companyLeg("/tenants/nobody", ACME_SUB, transaction(), BROKER_NAME)).getCode());
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> companyLeg(TestTenants.PEOPLE, ACME_SUB, transaction(), BROKER_NAME)).getCode());
	}

	/** A deleted tenant's mappings and identifiers go with it. */
	@Test
	void aDeletedTenantsMappingsGoWithIt() throws Exception {
		bind(ACME, ACME_SUB, GOOGLE_SUB);
		bind(GLOBEX, "globex-7", GOOGLE_SUB);

		svc.identityGraph().removeTenantMemberships(ACME);

		assertTrue(mapping(ACME, ACME_SUB).getMappingKey().isEmpty());
		assertEquals(1, principalMap.proto().getCompanyMappingsCount());
		assertEquals(1, principalMap.proto().getPairwiseIdsCount());
	}

	/**
	 * Pins today's behaviour under tenant-deletion-2026-10-27. Whether a recreated tenant should
	 * see its returning people under new identifiers is a question for Jody (kernel#35).
	 */
	@Test
	void aRecreatedTenantGivesAReturningPersonANewPairwiseIdentifier() throws Exception {
		bind(ACME, ACME_SUB, GOOGLE_SUB);
		bind(GLOBEX, "globex-7", GOOGLE_SUB);
		String first = mapping(ACME, ACME_SUB).getPairwiseId();
		String xid = principalMap.getPairwiseIds(first).getXid();
		assertFalse(xid.isEmpty());
		var globex = mapping(GLOBEX, "globex-7");
		var globexRow = principalMap.getPairwiseIds(globex.getPairwiseId());

		var admin = new TenantAdminServiceImpl(configMap, () -> TRUST_DOMAIN, null, svc::purgeDeletedTenant);
		admin.deleteTenant(CALLER, Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(ACME).build());
		assertEquals(Kernel.PairwiseIdRow.getDefaultInstance(), principalMap.getPairwiseIds(first));
		assertEquals(xid, principalMap.getPeople(xid).getXid());
		TestTenants.create(admin, configMap, ACME);
		bind(ACME, ACME_SUB, GOOGLE_SUB);

		String second = mapping(ACME, ACME_SUB).getPairwiseId();
		assertNotEquals(first, second);
		assertEquals(xid, principalMap.getPairwiseIds(second).getXid());
		assertEquals(globex, mapping(GLOBEX, "globex-7"));
		assertEquals(globexRow, principalMap.getPairwiseIds(globex.getPairwiseId()));
	}

	@Test
	void deletingATenantErasesItsPairwiseIdFromRotatedSnapshots(@TempDir Path dir) throws Exception {
		bind(ACME, ACME_SUB, GOOGLE_SUB);
		bind(GLOBEX, "globex-7", GOOGLE_SUB);
		String removed = mapping(ACME, ACME_SUB).getPairwiseId();
		String kept = mapping(GLOBEX, "globex-7").getPairwiseId();
		var tid = configMap.getTenants(ACME).getTid();
		var snapshot = new IdentitySnapshot(dir.toString(), null, null, null, configMap::proto, null, null, () -> {
			try {
				return principalMap.proto();
			} catch (ProtoException e) {
				throw new RuntimeException(e);
			}
		});
		snapshot.save();
		assertTrue(snapshot.load().getPairwiseIdsList().stream().anyMatch(row -> removed.equals(row.getPairwiseId())));
		var admin = new TenantAdminServiceImpl(configMap, () -> TRUST_DOMAIN, snapshot, svc::purgeDeletedTenant);
		admin.deleteTenant(CALLER, Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(ACME).build());
		try (var files = Files.walk(dir)) {
			var copies = files.filter(Files::isRegularFile).toList();
			assertEquals(1 + Snapshot.Opts.defaults().archiveCount, copies.size());
			for (Path file : copies) {
				String stored = Files.readString(file, StandardCharsets.ISO_8859_1);
				var state = Helpers.kernelDiskStateFromJson(new String(Snapshot.readSnapshot(file), StandardCharsets.UTF_8));
				assertTrue(state.getTenantIdsList().stream()
						.anyMatch(row -> tid.equals(row.getTid()) && row.getTombstonedAtMs() != 0));
				assertFalse(stored.contains(removed), "deleted pairwise ID retained in " + file);
				assertTrue(stored.contains(kept), "the unrelated tenant survives in " + file);
			}
		}
	}

	/** The mappings and identifiers ride the disk snapshot, as people do. */
	@Test
	void mappingsAndIdentifiersAreRestoredFromTheSnapshot() throws Exception {
		bind(ACME, ACME_SUB, GOOGLE_SUB);
		Kernel.KernelDiskState snapshot = Kernel.KernelDiskState.newBuilder()
				.addAllPeople(principalMap.proto().getPeopleList())
				.addAllIdentityLinks(principalMap.proto().getIdentityLinksList())
				.addAllCompanyMappings(principalMap.proto().getCompanyMappingsList())
				.addAllPairwiseIds(principalMap.proto().getPairwiseIdsList())
				.build();
		PrincipalMap afterRestart = new PrincipalMap(new InMemoryManager());

		ClusterServer.restorePeople(snapshot, afterRestart);

		assertEquals(mapping(ACME, ACME_SUB), afterRestart.getCompanyMappings(
				KernelIdentityGraph.mappingKey(ACME, ACME_SUB)));
		assertEquals(principalMap.proto().getPairwiseIdsList(), afterRestart.proto().getPairwiseIdsList());
	}

	/**
	 * Trace propagation (tacplus-dev/looper#51): the OPA evaluation a company
	 * sign-in and a binding's completion cause carries the request's trace_id.
	 */
	@Test
	void theOpaCallOfACompanySignInCarriesItsTraceId() throws Exception {
		String txn = transaction();
		companyLeg(ACME, ACME_SUB, txn, BROKER_NAME);
		complete(txn, true, true, BROKER_NAME);
		opaTraces.clear();

		companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME);

		assertEquals(List.of(TRACE), opaTraces, "the company sign-in's OPA call carries its trace_id");
	}

	/** The binding's completion's OPA call carries its trace_id. */
	@Test
	void theOpaCallOfABindingsCompletionCarriesItsTraceId() throws Exception {
		String txn = transaction();
		mint(companyClaims(ACME, ACME_SUB, txn), BROKER_NAME);
		opaTraces.clear();

		withBroker(BROKER_NAME, () -> svc.mintBoundSignIn(CALLER,
				Kernel.MintBoundSignInRequest.newBuilder()
						.setTransactionId(txn).setConfirm(true).setSkipPersonal(true).setTraceId(TRACE).build()));

		assertEquals(List.of(TRACE), opaTraces);
	}

	// ------------------------------------------------------------------
	// Harness
	// ------------------------------------------------------------------

	private static void assertReason(SignInRefusal reason, ProtoException error) {
		String message = error.getMessage();
		assertTrue(message.startsWith(reason.name() + ": "), message);
		assertEquals(reason, SignInRefusal.valueOf(message.substring(0, message.indexOf(": "))));
	}

	/** A transaction id as oauth draws one. */
	private static String transaction() {
		return UUID.randomUUID().toString().replace("-", "") + "-txn";
	}

	private static long freshAuthTime() {
		return Instant.now().getEpochSecond();
	}

	/** A whole binding of {@code subject} in {@code tenant} onto the Google account {@code googleSub}. */
	private Kernel.MintBoundSignInResponse bind(String tenant, String subject, String googleSub)
			throws Exception {
		String txn = transaction();
		companyLeg(tenant, subject, txn, BROKER_NAME);
		personalLeg(googleSub, txn, freshAuthTime(), personalClaims());
		return complete(txn, true, false, BROKER_NAME);
	}

	private Kernel.CompanyMapping mapping(String tenant, String subject) {
		return principalMap.getCompanyMappings(KernelIdentityGraph.mappingKey(tenant, subject));
	}

	private static boolean hasMembership(Kernel.Person person, String tenant) {
		return person.getMembershipsList().stream().anyMatch(m -> m.getTenantNamespace().equals(tenant));
	}

	/** An ordinary personal sign-in at Google, which makes (or finds) the person. */
	private Kernel.Person personalSignIn(String googleSub) throws Exception {
		mint(googleClaims(googleSub, personalClaims()), BROKER_NAME);
		return principalMap.getPeople(principalMap.getIdentityLinks(
				IdentityServiceImpl.identityLinkKey("google", googleSub)).getXid());
	}

	/** The company leg, as oauth relays a sign-in through the tenant's authorized IdP. */
	private Tokenrequest.TokenMintResponse companyLeg(String tenant, String subject, String txn, String broker)
			throws Exception {
		return mint(companyClaims(tenant, subject, txn), broker, TRACE);

	}

	private static Struct companyClaims(String tenant, String subject, String txn) {
		return Struct.newBuilder()
				.putFields("origin_iss", string(ACME_IDP))
				.putFields("origin_sub", string(subject))
				.putFields("email", string("jody@acme.example"))
				.putFields(IdentityServiceImpl.CLAIM_SIGNIN_TENANT, string(tenant))
				.putFields(IdentityServiceImpl.CLAIM_SIGNIN_TRANSACTION, string(txn))
				.putFields("azp", string(BROKER_NAME))
				.build();
	}

	/** The personal leg: a fresh Google sign-in for the binding; {@code authTime} -1 sends none. */
	private Tokenrequest.TokenMintResponse personalLeg(String googleSub, String txn, long authTime, Struct extra)
			throws Exception {
		Struct.Builder claims = googleClaims(googleSub, extra).toBuilder()
				.putFields(IdentityServiceImpl.CLAIM_SIGNIN_LEG, string(IdentityServiceImpl.SIGNIN_LEG_BINDING))
				.putFields(IdentityServiceImpl.CLAIM_SIGNIN_TRANSACTION, string(txn));
		if (authTime >= 0) {
			claims.putFields("auth_time", Value.newBuilder().setNumberValue(authTime).build());
		}
		return mint(claims.build(), BROKER_NAME);
	}

	/** A personal Gmail account's claims: a verified email domain and no {@code hd}. */
	private static Struct personalClaims() {
		return Struct.newBuilder()
				.putFields("email", string("jody@gmail.com"))
				.putFields("email_domain", string("gmail.com"))
				.build();
	}

	private static Struct googleClaims(String googleSub, Struct extra) {
		return extra.toBuilder()
				.putFields("origin_iss", string(GOOGLE_ISSUER))
				.putFields("origin_sub", string(googleSub))
				.putFields("azp", string(BROKER_NAME))
				.build();
	}

	private static Value string(String s) {
		return Value.newBuilder().setStringValue(s).build();
	}

	private Tokenrequest.TokenMintResponse mint(Struct claims, String broker) throws Exception {
		return mint(claims, broker, "");
	}

	private Tokenrequest.TokenMintResponse mint(Struct claims, String broker, String traceId) throws Exception {
		Tokenrequest.MintUserTokenRequest request = Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject("whatever-the-broker-says")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(claims)
				.setTraceId(traceId)
				.build();
		return withBroker(broker, () -> svc.mintUserToken(CALLER, request));
	}

	private Kernel.MintBoundSignInResponse complete(String txn, boolean confirm, boolean skip, String broker)
			throws Exception {
		return withBroker(broker, () -> svc.mintBoundSignIn(CALLER,
				Kernel.MintBoundSignInRequest.newBuilder()
						.setTransactionId(txn)
						.setConfirm(confirm)
						.setSkipPersonal(skip)
						.build()));
	}

	private Tokenrequest.TokenMintResponse exchange(TokenWrapper credential, String tenant) throws Exception {
		return svc.mintToken(CALLER, Tokenrequest.TokenMintRequest.newBuilder()
				.setInputToken(credential.getBase64())
				.setTenantNamespace(tenant)
				.build());
	}

	@FunctionalInterface
	private interface BrokerCall<T> {
		T call() throws Exception;
	}

	/** Runs {@code call} as the broker {@code broker}, its S2S token the bearer. */
	private <T> T withBroker(String broker, BrokerCall<T> call) throws Exception {
		io.grpc.Context ctx = io.grpc.Context.current()
				.withValue(ClusterServer.RAW_AUTH_TOKEN_KEY, brokerToken(broker));
		io.grpc.Context previous = ctx.attach();
		try {
			return call.call();
		} finally {
			ctx.detach(previous);
		}
	}

	private String brokerToken(String broker) {
		ImmutableKey signingKey = keyRotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519);
		long now = Instant.now().getEpochSecond();
		String subject = Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", broker);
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

	/** Routes nowhere (the namespace is kernel's to choose) and records each call's trace_id. */
	private class FakeOpaEvalGrpcClient extends OpaEvalGrpcClient {
		FakeOpaEvalGrpcClient() {
			super(UNUSABLE_CHANNEL, () -> "unused-token");
		}

		@Override
		public Userentitlements.EntitlementEvalResult evalEntitlement(
				Userentitlements.EntitlementEvalInput request) {
			opaTraces.add(request.getTraceId());
			return Userentitlements.EntitlementEvalResult.newBuilder()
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
	void convertedCompanySignInKeepsEachTenantSubject(@TempDir Path root) throws Exception {
		bind(ACME, ACME_SUB, GOOGLE_SUB);
		bind(GLOBEX, ACME_SUB, GOOGLE_SUB);
		var acme = mapping(ACME, ACME_SUB).getPairwiseId();
		var globex = mapping(GLOBEX, ACME_SUB).getPairwiseId();
		assertNotEquals(acme, globex);
		var xid = principalMap.getPairwiseIds(acme).getXid();
		assertEquals(xid, principalMap.getPairwiseIds(globex).getXid());
		String disabled = "disabled-company-user";
		var blocked = mapping(ACME, ACME_SUB).toBuilder().setSubject(disabled)
				.setMappingKey(KernelIdentityGraph.mappingKey(ACME, disabled)).setDisabledAtMs(1).build();
		principalMap.putCompanyMappings(blocked.getMappingKey(), blocked);
		var state = principalMap.proto();
		var before = Kernel.KernelDiskState.newBuilder()
				.addAllPeople(state.getPeopleList())
				.addAllIdentityLinks(state.getIdentityLinksList())
				.addAllCompanyMappings(state.getCompanyMappingsList())
				.addAllPairwiseIds(state.getPairwiseIdsList()).build();
		var first = Files.createDirectory(root.resolve("first"));
		var second = Files.createDirectory(root.resolve("second"));
		for (var dir : List.of(first, second)) {
			DiskStores.saveKernelDiskState(dir, "/", before, Snapshot.Opts.defaults());
		}
		var conversion = OfflinePeopleConversionTest.dryRun(first, second);
		var target = Files.createDirectory(root.resolve("target"));
		try (var claim = IdentitySnapshot.claimVolume(target.toString())) {
			assertTrue(claim.isOpen());
			DiskStores.saveKernelDiskState(target, "/", conversion.residual().toBuilder()
					.setPeopleState(conversion.people()).build(), Snapshot.Opts.defaults());
			var people = new PeopleMap(new InMemoryManager());
			var restored = new PrincipalMap(new InMemoryManager());
			var writer = new IdentitySnapshot(target.toString(), null, null, null, null, null, null,
					null, List::of, people::proto);
			writer.loadWithCompanies(people, restored);
			var graph = writer.peopleGraph(people, new FlockClock("fixture", System::currentTimeMillis), TestTenants.PEOPLE);
			// Equal records in a different registry do not convey volume ownership.
			principalMap = new PrincipalMap(new InMemoryManager());
			ClusterServer.restorePeople(conversion.residual(), principalMap);
			assertThrows(IllegalArgumentException.class, () -> startWith(configMap, graph));
			principalMap = restored;
			startWith(configMap, graph);
			for (var tenant : List.of(ACME, GLOBEX)) {
				var result = companyLeg(tenant, ACME_SUB, transaction(), BROKER_NAME);
				var access = TokenWrapper.parse(result.getAccessToken().getBase64());
				assertEquals(tenant, access.getNamespace());
				var expected = tenant.equals(ACME) ? acme : globex;
				assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, expected), access.getSubject());
				assertEquals(xid, graph.pairwiseId(expected).getXid());
			}
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> companyLeg(ACME, disabled, transaction(), BROKER_NAME)).getCode());
			assertEquals(blocked, graph.companyMapping(ACME, disabled));
			assertEquals(0, restored.proto().getSigninBindingsCount());
			assertEquals(3, restored.proto().getCompanyMappingsCount());
			assertEquals(2, restored.proto().getPairwiseIdsCount());
			assertEquals(1, people.proto().getEntriesCount());
			assertEquals(xid, people.proto().getEntries(0).getXid());
		}
	}

	private PeopleIdentityGraph startConverted(Path root, boolean grants) throws Exception {
		var people = new PeopleMap(new InMemoryManager());
		principalMap = new PrincipalMap(new InMemoryManager());
		var writer = new IdentitySnapshot(root.toString(), null, null, null, null, null, null,
				null, List::of, people::proto);
		var state = writer.loadWithCompanies(people, principalMap);
		var graph = writer.peopleGraph(people, new FlockClock("fixture", System::currentTimeMillis), TestTenants.PEOPLE);
		if (grants) graph.setFirstLoginFence(OfflinePeopleConversionTest.grantsAfter(state.getFirstLoginFence()));
		startWith(configMap, graph);
		svc.setPeopleSignupsPaused(() -> false);
		return graph;
	}

	@Test
	void convertedFirstBindingAndPairwiseReuse(@TempDir Path root) throws Exception {
		DiskStores.saveKernelDiskState(root, "/", Kernel.KernelDiskState.newBuilder()
				.setPeopleState(Kernel.PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
		String xid;
		String pair;
		try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
			assertTrue(claim.isOpen());
			var graph = startConverted(root, true);
			bind(ACME, ACME_SUB, GOOGLE_SUB);
			xid = graph.xidForLink("google", GOOGLE_SUB);
			pair = mapping(ACME, ACME_SUB).getPairwiseId();
			assertFalse(pair.isEmpty());
			assertNotEquals(xid, pair);
			assertEquals(xid, graph.pairwiseId(pair).getXid());
			assertTrue(hasMembership(graph.person(xid), ACME));
			var first = DiskStores.loadKernelDiskState(root, "/");
			assertEquals(1, first.getFirstLoginFence());
			assertEquals(1, first.getCompanyMappingsCount());
			assertEquals(1, first.getPairwiseIdsCount());
			assertEquals(1, first.getPeopleState().getEntriesCount());
			var duplicate = assertThrows(IdentityServiceImpl.StatusException.class, () ->
					graph.bindCompanySubject(ACME, ACME_SUB, "google", "different", true, m -> false));
			assertEquals(io.grpc.Status.Code.ALREADY_EXISTS, duplicate.toGrpcStatus().getCode());
			assertEquals(first, DiskStores.loadKernelDiskState(root, "/"));
			bind(ACME, "alias", GOOGLE_SUB);
			assertEquals(pair, mapping(ACME, "alias").getPairwiseId());
			bind(GLOBEX, ACME_SUB, GOOGLE_SUB);
			assertNotEquals(pair, mapping(GLOBEX, ACME_SUB).getPairwiseId());
		}
		try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
			assertTrue(claim.isOpen());
			var graph = startConverted(root, false);
			var access = companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME).getAccessToken();
			assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, pair), TokenWrapper.parse(access.getBase64()).getSubject());
			assertEquals(xid, graph.pairwiseId(pair).getXid());
			var saved = DiskStores.loadKernelDiskState(root, "/");
			assertEquals(1, saved.getFirstLoginFence());
			assertEquals(3, saved.getCompanyMappingsCount());
			assertEquals(2, saved.getPairwiseIdsCount());
			assertEquals(1, saved.getPeopleState().getEntriesCount());
		}
	}

	@Test
	void convertedCompanyBornAndProvenRebind(@TempDir Path root) throws Exception {
		DiskStores.saveKernelDiskState(root, "/", Kernel.KernelDiskState.newBuilder()
				.setPeopleState(Kernel.PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
		String originalPair;
		String target;
		try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
			assertTrue(claim.isOpen());
			var graph = startConverted(root, false);
			var noGrant = assertThrows(IdentityServiceImpl.StatusException.class, () ->
					graph.bindCompanySubject(ACME, ACME_SUB, null, null, true, m -> false));
			assertEquals(io.grpc.Status.Code.UNAVAILABLE, noGrant.toGrpcStatus().getCode());
			assertEquals(0, principalMap.proto().getCompanyMappingsCount());
			graph.setFirstLoginFence(OfflinePeopleConversionTest.grantsAfter(0));
			String txn = transaction();
			companyLeg(ACME, ACME_SUB, txn, BROKER_NAME);
			var result = complete(txn, true, true, BROKER_NAME);
			var session = TokenWrapper.parse(result.getTokens().getRefreshToken().getBase64());
			assertEquals(ProtoException.PERMISSION_DENIED,
					assertThrows(ProtoException.class, () -> exchange(session, TestTenants.PEOPLE)).getCode());
			originalPair = mapping(ACME, ACME_SUB).getPairwiseId();
			var original = graph.pairwiseId(originalPair).getXid();
			assertEquals(0, graph.person(original).getLinksCount());
			assertEquals(1, DiskStores.loadKernelDiskState(root, "/").getFirstLoginFence());
			graph.deleteAccount(original);
			var relink = transaction();
			assertReason(SignInRefusal.SIGN_IN_REFUSAL_RELINK_NEEDED, assertThrows(ProtoException.class,
					() -> companyLeg(ACME, ACME_SUB, relink, BROKER_NAME)));
			personalLeg(GOOGLE_SUB, relink, freshAuthTime(), personalClaims());
			assertReason(SignInRefusal.SIGN_IN_REFUSAL_RELINK_UNKNOWN_PERSONAL, assertThrows(ProtoException.class,
					() -> complete(relink, true, false, BROKER_NAME)));
			assertEquals(originalPair, mapping(ACME, ACME_SUB).getPairwiseId());
			target = graph.resolveOrCreate("google", GOOGLE_SUB).person().getXid();
			var retry = transaction();
			assertReason(SignInRefusal.SIGN_IN_REFUSAL_RELINK_NEEDED, assertThrows(ProtoException.class,
					() -> companyLeg(ACME, ACME_SUB, retry, BROKER_NAME)));
			personalLeg(GOOGLE_SUB, retry, freshAuthTime(), personalClaims());
			complete(retry, true, false, BROKER_NAME);
		}
		try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
			assertTrue(claim.isOpen());
			var graph = startConverted(root, false);
			var replaced = mapping(ACME, ACME_SUB).getPairwiseId();
			assertNotEquals(originalPair, replaced);
			assertEquals(target, graph.pairwiseId(replaced).getXid());
			assertTrue(graph.pairwiseId(originalPair).getXid().isEmpty());
			assertEquals(2, DiskStores.loadKernelDiskState(root, "/").getFirstLoginFence());
			assertEquals(1, principalMap.proto().getCompanyMappingsCount());
			assertEquals(1, principalMap.proto().getPairwiseIdsCount());
			assertEquals(List.of(target), graph.ageOut(Long.MAX_VALUE));
			assertReason(SignInRefusal.SIGN_IN_REFUSAL_RELINK_NEEDED, assertThrows(ProtoException.class,
					() -> companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME)));
		}
	}

	@Test
	void interruptedCompanyInsertCannotBeSavedByAnotherCaller(@TempDir Path root) throws Exception {
		interruptInsert(root, false);
	}

	@Test
	void failedCompanyInsertOnErrorCannotBeSaved(@TempDir Path root) throws Exception {
		interruptInsert(root, true);
	}

	private void interruptInsert(Path root, boolean fatal) throws Exception {
		var empty = Kernel.KernelDiskState.newBuilder().setPeopleState(Kernel.PeopleState.getDefaultInstance()).build();
		DiskStores.saveKernelDiskState(root, "/", empty, Snapshot.Opts.defaults());
		try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
			assertTrue(claim.isOpen());
			var people = new PeopleMap(new InMemoryManager());
			var registry = new PrincipalMap(new InMemoryManager()) {
				@Override public Kernel.PairwiseIdRow putIfAbsentPairwiseIds(String key, Kernel.PairwiseIdRow row) {
					if (fatal) throw new AssertionError("interrupted pairwise write");
					throw new IllegalStateException("interrupted pairwise write");
				}
			};
			var writer = new IdentitySnapshot(root.toString(), null, null, null, null, null, null,
					null, List::of, people::proto);
			writer.loadWithCompanies(people, registry);
			var graph = writer.peopleGraph(people, new FlockClock("fixture", System::currentTimeMillis), TestTenants.PEOPLE);
			graph.setSignupsPaused(() -> false);
			graph.setFirstLoginFence(OfflinePeopleConversionTest.grantsAfter(0));
			org.junit.jupiter.api.function.Executable insert =
					() -> graph.bindCompanySubject(ACME, ACME_SUB, null, null, true, m -> false);
			if (fatal) {
				assertEquals("interrupted pairwise write", assertThrows(AssertionError.class, insert).getMessage());
			} else {
				var refused = assertThrows(IdentityServiceImpl.StatusException.class, insert);
				assertEquals(io.grpc.Status.Code.UNAVAILABLE, refused.toGrpcStatus().getCode());
			}
			assertThrows(PeopleIdentityGraph.ReadFailure.class, () -> graph.companyMapping(ACME, ACME_SUB));
			assertThrows(PeopleIdentityGraph.ReadFailure.class, () -> graph.pairwiseId("test"));
			assertThrows(com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException.class, writer::save);
			assertEquals(empty, DiskStores.loadKernelDiskState(root, "/"));
		}
	}

	@Test
	void convertedMergeMovesProofsAndKeepsCompanySubject(@TempDir Path root) throws Exception {
		DiskStores.saveKernelDiskState(root, "/", Kernel.KernelDiskState.newBuilder()
				.setPeopleState(Kernel.PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
		String survivor;
		String loser;
		String pair;
		String second = "210169484474386276335";
		var key = DevicePrincipalTest.DeviceKey.generate("move-device");
		try (var owner = IdentitySnapshot.claimVolume(root.toString())) {
			assertTrue(owner.isOpen());
			var graph = startConverted(root, true);
			var first = TokenWrapper.parse(mint(googleClaims(GOOGLE_SUB, personalClaims()), BROKER_NAME)
					.getRefreshToken().getBase64());
			survivor = SessionCredential.xidOf(first);
			var other = TokenWrapper.parse(bind(ACME, ACME_SUB, second).getTokens().getRefreshToken().getBase64());
			loser = SessionCredential.xidOf(other);
			assertEquals(0, SessionCredential.generationOf(other));
			var losingCaller = PersonalLinkTest.callerOf(other);
			var linked = Kernel.GetLinkedAccountsRequest.getDefaultInstance();
			pair = mapping(ACME, ACME_SUB).getPairwiseId();
			graph.addDevice(loser, Kernel.PersonalCredential.newBuilder().setCredentialId(key.credentialId)
					.setPublicKey(key.publicJwk).setCreatedAtMs(17).build());
			var before = DiskStores.loadKernelDiskState(root, "/");
			var caller = PersonalLinkTest.callerOf(first);
			var request = Kernel.MergePeopleRequest.newBuilder()
					.setCredentialA(other.getBase64()).setCredentialB(first.getBase64());
			assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class,
					() -> svc.mergePeople(caller, request.build())).getCode());
			assertEquals(before, DiskStores.loadKernelDiskState(root, "/"));
			assertEquals(loser, svc.getLinkedAccounts(losingCaller, linked).getXid());
			assertEquals(0, graph.person(loser).getGeneration());
			var merged = svc.mergePeople(caller, request.setConfirm(true).build());
			assertEquals(0, graph.person(loser).getGeneration());
			assertEquals(survivor, SessionCredential.xidOf(TokenWrapper.parse(merged.getCredential().getBase64())));
			assertEquals(survivor, graph.xidForLink("google", second));
			assertEquals(survivor, graph.person(loser).getMergedIntoXid());
			assertEquals(survivor, graph.deviceOwner(key.credentialId).getXid());
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> exchange(other, ACME)).getCode());
			// Neither path needs a tenant membership. The redirect alone invalidates this login.
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> svc.getLinkedAccounts(losingCaller, linked)).getCode());
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> svc.mergePeople(caller, request.build())).getCode());
			assertEquals(survivor, svc.getLinkedAccounts(caller, linked).getXid());
		}
		try (var owner = IdentitySnapshot.claimVolume(root.toString())) {
			assertTrue(owner.isOpen());
			var graph = startConverted(root, false);
			assertEquals(survivor, graph.resolveOrCreate("google", second).person().getXid());
			assertEquals(survivor, graph.deviceOwner(key.credentialId).getXid());
			assertEquals(2, graph.person(survivor).getLinksCount());
			assertTrue(hasMembership(graph.person(survivor), ACME));
			assertEquals(survivor, graph.person(loser).getMergedIntoXid());
			var result = companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME);
			assertEquals(survivor, SessionCredential.xidOf(TokenWrapper.parse(result.getRefreshToken().getBase64())));
			assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, pair),
					TokenWrapper.parse(result.getAccessToken().getBase64()).getSubject());
			var saved = DiskStores.loadKernelDiskState(root, "/");
			assertEquals(2, saved.getFirstLoginFence());
			var redirect = saved.getPeopleState().getEntriesList().stream()
					.filter(row -> loser.equals(row.getXid())).findFirst().orElseThrow();
			assertEquals(0, redirect.getLinksCount());
			assertEquals(0, redirect.getDevicesCount());
			assertFalse(redirect.toByteString().toStringUtf8().contains(key.credentialId));
		}
	}

	@Test
	void interruptedMergeCannotSaveHalfAPair(@TempDir Path root) throws Exception {
		interruptMerge(root, MergeFailure.SECOND_CONFLICT);
	}

	@Test
	void interruptedMergeOnErrorCannotSaveHalfAPair(@TempDir Path root) throws Exception {
		interruptMerge(root, MergeFailure.SECOND_ERROR);
	}

	@Test
	void failedMergeSnapshotCannotBeSavedLater(@TempDir Path root) throws Exception {
		interruptMerge(root, MergeFailure.SNAPSHOT);
	}

	private enum MergeFailure { SECOND_CONFLICT, SECOND_ERROR, SNAPSHOT }

	private void interruptMerge(Path root, MergeFailure failure) throws Exception {
		DiskStores.saveKernelDiskState(root, "/", Kernel.KernelDiskState.newBuilder()
				.setPeopleState(Kernel.PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
		try (var owner = IdentitySnapshot.claimVolume(root.toString())) {
			assertTrue(owner.isOpen());
			var people = new PeopleMap(new InMemoryManager()) {
				int replaced;
				boolean interrupted;
				@Override public boolean replaceEntries(String xid, Kernel.PersonEntry before, Kernel.PersonEntry next) {
					if (++replaced == 2 && failure != MergeFailure.SNAPSHOT) {
						if (failure == MergeFailure.SECOND_ERROR) throw new AssertionError("interrupted merge");
						return false;
					}
					return super.replaceEntries(xid, before, next);
				}
			};
			var writer = new IdentitySnapshot(root.toString(), null, null, null, null, null, null,
					null, () -> {
						if (failure == MergeFailure.SNAPSHOT && people.replaced == 2 && !people.interrupted) {
							people.interrupted = true;
							throw new IllegalStateException("interrupted snapshot");
						}
						return List.of();
					}, people::proto);
			writer.loadWithCompanies(people, principalMap);
			var graph = writer.peopleGraph(people, new FlockClock("fixture", System::currentTimeMillis), TestTenants.PEOPLE);
			graph.setFirstLoginFence(OfflinePeopleConversionTest.grantsAfter(0));
			graph.setSignupsPaused(() -> false);
			var a = graph.resolveOrCreate("google", "first").person();
			var b = graph.resolveOrCreate("google", "second").person();
			var before = DiskStores.loadKernelDiskState(root, "/");
			org.junit.jupiter.api.function.Executable merge =
					() -> graph.mergePeople(a.getXid(), b.getXid(), p -> {}, p -> true);
			if (failure == MergeFailure.SECOND_ERROR) {
				assertEquals("interrupted merge", assertThrows(AssertionError.class, merge).getMessage());
			} else {
				var refused = assertThrows(IdentityServiceImpl.StatusException.class, merge);
				assertEquals(io.grpc.Status.Code.UNAVAILABLE, refused.toGrpcStatus().getCode());
			}
			assertEquals(2, people.replaced);
			assertEquals(failure == MergeFailure.SNAPSHOT, people.interrupted);
			assertThrows(PeopleIdentityGraph.ReadFailure.class, () -> graph.person(a.getXid()));
			assertThrows(com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException.class, writer::save);
			assertEquals(before, DiskStores.loadKernelDiskState(root, "/"));
		}
	}

	@Test
	void convertedRedirectExpiresWithoutMintingOrCreating(@TempDir Path root) throws Exception {
		DiskStores.saveKernelDiskState(root, "/", Kernel.KernelDiskState.newBuilder()
				.setPeopleState(Kernel.PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
		try (var owner = IdentitySnapshot.claimVolume(root.toString())) {
			assertTrue(owner.isOpen());
			var people = new PeopleMap(new InMemoryManager());
			var writer = new IdentitySnapshot(root.toString(), null, null, null, null, null, null,
					null, List::of, people::proto);
			writer.loadWithCompanies(people, principalMap);
			long past = System.currentTimeMillis() - IdentityServiceImpl.MERGE_REDIRECT_MS - 60_000;
			var graph = writer.peopleGraph(people, new FlockClock("fixture", () -> past), TestTenants.PEOPLE);
			graph.setFirstLoginFence(OfflinePeopleConversionTest.grantsAfter(0));
			startWith(configMap, graph);
			svc.setPeopleSignupsPaused(() -> false);
			var first = graph.resolveOrCreate("google", GOOGLE_SUB).person();
			var second = graph.bindCompanySubject(ACME, ACME_SUB, "google", "other", true, m -> false).person();
			assertEquals(first.getCreatedAtMs(), second.getCreatedAtMs());
			assertFalse(graph.firstSurvives(second.getXid(), first.getXid()));
			graph.mergePeople(first.getXid(), second.getXid(), p -> {}, p -> true);
			var before = DiskStores.loadKernelDiskState(root, "/");
			assertReason(SignInRefusal.SIGN_IN_REFUSAL_RELINK_NEEDED, assertThrows(ProtoException.class,
					() -> companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME)));
			assertEquals(before, DiskStores.loadKernelDiskState(root, "/"));
		}
	}

	@Test
	void tiedCreationAndTwoRedirectsKeepCompanySubject(@TempDir Path root) throws Exception {
		checkTiedMerge(root.resolve("survivor-first"), true);
		checkTiedMerge(root.resolve("survivor-second"), false);
	}

	private void checkTiedMerge(Path root, boolean survivorFirst) throws Exception {
		principalMap = new PrincipalMap(new InMemoryManager());
		DiskStores.saveKernelDiskState(root, "/", Kernel.KernelDiskState.newBuilder()
				.setPeopleState(Kernel.PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
		String pair;
		String survivor;
		String original;
		String via;
		try (var owner = IdentitySnapshot.claimVolume(root.toString())) {
			assertTrue(owner.isOpen());
			var people = new PeopleMap(new InMemoryManager());
			var writer = new IdentitySnapshot(root.toString(), null, null, null, null, null, null,
					null, List::of, people::proto);
			writer.loadWithCompanies(people, principalMap);
			var graph = writer.peopleGraph(people, new FlockClock("fixture", System::currentTimeMillis), TestTenants.PEOPLE);
			graph.setFirstLoginFence(OfflinePeopleConversionTest.grantsAfter(0));
			startWith(configMap, graph);
			svc.setPeopleSignupsPaused(() -> false);
			var first = TokenWrapper.parse(mint(googleClaims(GOOGLE_SUB, personalClaims()), BROKER_NAME)
					.getRefreshToken().getBase64());
			var second = TokenWrapper.parse(mint(googleClaims("210169484474386276335", personalClaims()), BROKER_NAME)
					.getRefreshToken().getBase64());
			var a = SessionCredential.xidOf(first);
			var b = SessionCredential.xidOf(second);
			// Legacy creation stamps may be identical, including the logical counter and node.
			var row = people.getEntries(b);
			assertTrue(people.replaceEntries(b, row, row.toBuilder().setCreated(people.getEntries(a).getCreated()).build()));
			boolean keepFirst = a.compareTo(b) < 0;
			assertEquals(keepFirst, graph.firstSurvives(a, b));
			assertEquals(!keepFirst, graph.firstSurvives(b, a));
			var keep = keepFirst ? first : second;
			var middle = keepFirst ? second : first;
			survivor = SessionCredential.xidOf(keep);
			var other = TokenWrapper.parse(bind(ACME, ACME_SUB, "210169484474386276336").getTokens()
					.getRefreshToken().getBase64());
			pair = mapping(ACME, ACME_SUB).getPairwiseId();
			original = SessionCredential.xidOf(other);
			via = SessionCredential.xidOf(middle);
			var intermediate = svc.mergePeople(PersonalLinkTest.callerOf(middle), Kernel.MergePeopleRequest.newBuilder()
					.setCredentialA(middle.getBase64()).setCredentialB(other.getBase64()).setConfirm(true).build());
			var middleCredential = intermediate.getCredential().getBase64();
			var merged = svc.mergePeople(PersonalLinkTest.callerOf(keep), Kernel.MergePeopleRequest.newBuilder()
					.setCredentialA(survivorFirst ? keep.getBase64() : middleCredential)
					.setCredentialB(survivorFirst ? middleCredential : keep.getBase64())
					.setConfirm(true).build());
			assertEquals(survivor, SessionCredential.xidOf(TokenWrapper.parse(merged.getCredential().getBase64())));
			assertEquals(SessionCredential.xidOf(middle), graph.person(SessionCredential.xidOf(other)).getMergedIntoXid());
			assertEquals(survivor, graph.person(SessionCredential.xidOf(middle)).getMergedIntoXid());
		}
		try (var owner = IdentitySnapshot.claimVolume(root.toString())) {
			assertTrue(owner.isOpen());
			var graph = startConverted(root, false);
			assertEquals(pair, graph.companyMapping(ACME, ACME_SUB).getPairwiseId());
			assertEquals(original, graph.pairwiseId(pair).getXid());
			assertEquals(via, graph.person(original).getMergedIntoXid());
			assertEquals(survivor, graph.person(via).getMergedIntoXid());
			var result = companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME);
			assertEquals(survivor, SessionCredential.xidOf(TokenWrapper.parse(result.getRefreshToken().getBase64())));
			assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, pair),
					TokenWrapper.parse(result.getAccessToken().getBase64()).getSubject());
		}
	}

	@Test
	void definitiveReplaceConflictsLeaveWriterUsable(@TempDir Path root) throws Exception {
		DiskStores.saveKernelDiskState(root, "/", Kernel.KernelDiskState.newBuilder()
				.setPeopleState(Kernel.PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
		try (var owner = IdentitySnapshot.claimVolume(root.toString())) {
			assertTrue(owner.isOpen());
			var people = new PeopleMap(new InMemoryManager()) {
				int attempts;
				@Override public boolean replaceEntries(String xid, Kernel.PersonEntry before, Kernel.PersonEntry next) {
					return ++attempts > 2 && super.replaceEntries(xid, before, next);
				}
			};
			var writer = new IdentitySnapshot(root.toString(), null, null, null, null, null, null,
					null, List::of, people::proto);
			writer.loadWithCompanies(people, principalMap);
			var graph = writer.peopleGraph(people, new FlockClock("fixture", System::currentTimeMillis), TestTenants.PEOPLE);
			graph.setFirstLoginFence(OfflinePeopleConversionTest.grantsAfter(0));
			graph.setSignupsPaused(() -> false);
			var a = graph.resolveOrCreate("google", "first").person();
			var b = graph.resolveOrCreate("google", "second").person();
			var before = DiskStores.loadKernelDiskState(root, "/");
			var edit = assertThrows(IdentityServiceImpl.StatusException.class, () -> graph.bumpGeneration(a.getXid()));
			assertEquals(io.grpc.Status.Code.ABORTED, edit.toGrpcStatus().getCode());
			var merge = assertThrows(IdentityServiceImpl.StatusException.class, () ->
					graph.mergePeople(a.getXid(), b.getXid(), p -> {}, p -> true));
			assertEquals(io.grpc.Status.Code.ABORTED, merge.toGrpcStatus().getCode());
			assertEquals(before, DiskStores.loadKernelDiskState(root, "/"));
			assertEquals(a, graph.person(a.getXid()));
			assertEquals(b, graph.person(b.getXid()));
			assertEquals(1, graph.bumpGeneration(a.getXid()).getGeneration());
		}
	}

	@Test
	void stoppedLegacyRedirectSignsInToOriginalCompany(@TempDir Path root) throws Exception {
		var clock = new java.util.concurrent.atomic.AtomicLong(System.currentTimeMillis() - 1000);
		startWith(configMap, new KernelIdentityGraph(principalMap, () -> {}, () -> false, clock::get));
		var first = TokenWrapper.parse(mint(googleClaims(GOOGLE_SUB, personalClaims()), BROKER_NAME)
				.getRefreshToken().getBase64());
		var target = SessionCredential.xidOf(first);
		clock.incrementAndGet();
		var second = TokenWrapper.parse(bind(ACME, ACME_SUB, "210169484474386276335").getTokens()
				.getRefreshToken().getBase64());
		var original = SessionCredential.xidOf(second);
		var pair = mapping(ACME, ACME_SUB).getPairwiseId();
		clock.incrementAndGet();
		svc.mergePeople(PersonalLinkTest.callerOf(first), Kernel.MergePeopleRequest.newBuilder()
				.setCredentialA(first.getBase64()).setCredentialB(second.getBase64()).setConfirm(true).build());
		var legacy = principalMap.proto();
		var source = Kernel.KernelDiskState.newBuilder()
				.addPeople(principalMap.getPeople(original)).addPeople(principalMap.getPeople(target))
				.addAllIdentityLinks(legacy.getIdentityLinksList())
				.addAllCompanyMappings(legacy.getCompanyMappingsList())
				.addAllPairwiseIds(legacy.getPairwiseIdsList()).build();
		assertEquals(target, source.getPeople(0).getMergedIntoXid());
		var left = root.resolve("left");
		var right = root.resolve("right");
		var restored = root.resolve("converted");
		for (var input : List.of(left, right))
			DiskStores.saveKernelDiskState(input, "/", source, Snapshot.Opts.defaults());
		var conversion = OfflinePeopleConversionTest.dryRun(left, right);
		var state = conversion.residual().toBuilder().setPeopleState(conversion.people()).build();
		DiskStores.saveKernelDiskState(restored, "/", state, Snapshot.Opts.defaults());
		try (var owner = IdentitySnapshot.claimVolume(restored.toString())) {
			assertTrue(owner.isOpen());
			var graph = startConverted(restored, false);
			assertEquals(original, graph.pairwiseId(pair).getXid());
			assertEquals(target, graph.person(original).getMergedIntoXid());
			assertEquals(clock.get(), graph.person(original).getMergedAtMs());
			var result = companyLeg(ACME, ACME_SUB, transaction(), BROKER_NAME);
			assertEquals(target, SessionCredential.xidOf(TokenWrapper.parse(result.getRefreshToken().getBase64())));
			assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, pair),
					TokenWrapper.parse(result.getAccessToken().getBase64()).getSubject());
		}
	}
}
