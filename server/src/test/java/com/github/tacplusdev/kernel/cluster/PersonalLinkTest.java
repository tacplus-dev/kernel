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
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.model.types.vservices.userentitlements.Userentitlements;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import com.google.protobuf.Struct;
import com.google.protobuf.Value;
import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.MethodDescriptor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.function.Executable;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.stream.Collectors;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Personal link transaction validation and fresh personal merges (kernel#26). */
class PersonalLinkTest {

	private static final String TRUST_DOMAIN = "test.schematic.io";
	private static final String KERNEL_AUDIENCE = "schematic-kernel";
	private static final String ISSUER = "https://kernel.test/oidc";
	private static final String BROKER_NAME = "oauth";
	private static final String OTHER_BROKER = "oauth-other";
	private static final String ACME = "/tenants/acme";
	/** The tenant's authorized IdP: an issuer no people provider owns. */
	private static final String ACME_IDP = "https://login.acme.example/oidc";
	private static final String GOOGLE_ISSUER = "https://accounts.google.com";
	private static final String ACME_SUB = "acme-employee-00042";
	private static final String GOOGLE_SUB = "110169484474386276334";
	private static final String SECOND_SUB = "second-personal-account";
	private static final Caller CALLER = new Caller("", "test-req");

	private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
	private KeyRotator keyRotator;
	private PrincipalMap principalMap;
	private IdentityServiceImpl svc;

	/** Creates a broker and an ACME tenant backed by in-memory state. */
	@BeforeEach
	void setUp() throws Exception {
		keyRotator = new KeyRotator(
				3600, 86_400,
				verifyingKeys::add,
				kid -> verifyingKeys.removeIf(j -> j.getKid().equals(kid)),
				() -> verifyingKeys,
				null);
		keyRotator.start();
		startService(null);
	}

	private void startService(IdentityGraph graph) throws Exception {
		Kernel.Delegate broker = Kernel.Delegate.newBuilder()
				.setName(BROKER_NAME)
				.addAuthBrokerKinds(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.build();
		principalMap = new PrincipalMap(new InMemoryManager());
		ConfigMap configMap = new ConfigMap(new InMemoryManager());
		TestTenants.seedPeople(configMap, List.of());
		TenantAdminServiceImpl admin = new TenantAdminServiceImpl(configMap, () -> TRUST_DOMAIN, () -> { });
		TestTenants.create(admin, configMap, ACME);
		svc = new IdentityServiceImpl(
				3600, 900, 86_400, 86_400, 86_400,
				keyRotator,
				() -> verifyingKeys,
				() -> List.of(broker, broker.toBuilder().setName(OTHER_BROKER).build()),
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
				null, graph);    // webauthnRelyingParty, identityGraph
		svc.setPersonalNamespace(TestTenants.PEOPLE);
		// kernel#70: a sign-in into a tenant needs the settings its Stratum pushed.
		svc.setTenantSettings(TestTenants.ANY_SIGN_IN);
	}

	/** Stops the fixture's scheduled key rotations after each case. */
	@AfterEach
	void tearDown() {
		keyRotator.stop();
	}

	/** A personal link leg needs an open transaction before it can record an identity. */
	@Test
	void aLinkLegWithNoOpenLinkStepIsRefusedAndMakesNoPerson() {
		Struct claims = googleClaims(GOOGLE_SUB).toBuilder()
				.putFields(IdentityServiceImpl.CLAIM_SIGNIN_LEG, string("link"))
				.putFields(IdentityServiceImpl.CLAIM_SIGNIN_TRANSACTION, string(transaction()))
				.build();
		String reason = "PERSONAL_LINK_REFUSAL_NO_OPEN_LINK";

		assertAll(
				() -> {
					ProtoException e = assertThrows(ProtoException.class, () -> mint(claims), reason);
					assertEquals(ProtoException.NOT_FOUND, e.getCode());
					assertTrue(e.getMessage().startsWith(reason + ": "), e.getMessage());
				},
				() -> assertTrue(googleXid(GOOGLE_SUB).isEmpty(), "the Google subject gained a link"),
				() -> assertEquals(0, principalMap.proto().getPeopleCount(), "a person was created"));
	}

	/** A link leg arriving through a company's IdP must be refused before a binding opens. */
	@Test
	void aCompanyLegCannotBeALinkLeg() {
		String txn = transaction();
		Struct claims = companyClaims(ACME, ACME_SUB, txn).toBuilder()
				.putFields(IdentityServiceImpl.CLAIM_SIGNIN_LEG, string("link"))
				.build();
		String reason = "PERSONAL_LINK_REFUSAL_COMPANY_LEG";

		assertAll(
				() -> {
					ProtoException e = assertThrows(ProtoException.class, () -> mint(claims), reason);
					assertEquals(ProtoException.PERMISSION_DENIED, e.getCode());
					assertTrue(e.getMessage().startsWith(reason + ": "), e.getMessage());
				},
				() -> assertTrue(principalMap.getSigninBindings(txn).getTransactionId().isEmpty(),
						"a company sign-in binding opened"));
	}

	/** A fresh personal proof can receive a second fresh personal account without confirmation. */
	@Test
	void aFreshPersonalAnchorStillAbsorbsAFreshPersonalAccount() throws Exception {
		String secondSub = "210169484474386276335";
		TokenWrapper anchor = TokenWrapper.parse(mint(googleClaims(GOOGLE_SUB)).getRefreshToken().getBase64());
		TokenWrapper second = TokenWrapper.parse(mint(googleClaims(secondSub)).getRefreshToken().getBase64());
		String survivor = SessionCredential.xidOf(anchor);
		assertEquals(SessionCredential.xidOf(second), googleXid(secondSub));
		assertNotEquals(survivor, googleXid(secondSub));

		Caller caller = new Caller("{\"sub\":\"" + anchor.getSubject() + "\",\"namespace\":\""
				+ TestTenants.PEOPLE + "\"}", "test-req");
		Kernel.MergePeopleResponse merged = svc.mergePeople(caller, Kernel.MergePeopleRequest.newBuilder()
				.setCredentialA(anchor.getBase64()).setCredentialB(second.getBase64()).build());

		assertEquals(survivor, SessionCredential.xidOf(TokenWrapper.parse(merged.getCredential().getBase64())));
		assertEquals(survivor, googleXid(secondSub));
	}

	/** The merge survivor needs an existing personal link, whatever the confirmation choice. */
	@Test
	void companyBornMergeSurvivorIsRefused() throws Exception {
		assertMergeSurvivorRefused(bindCompany(true), ProtoException.FAILED_PRECONDITION,
				"PERSONAL_LINK_REFUSAL_COMPANY_BORN_PERSON");
	}

	/** A personal link on the survivor needs a corresponding proof in the presented credential. */
	@Test
	void companyOnlyMergeSurvivorIsRefused() throws Exception {
		bindCompany(false);
		assertMergeSurvivorRefused(signIn(companyClaims(ACME, ACME_SUB, transaction())),
				ProtoException.PERMISSION_DENIED, "PERSONAL_LINK_REFUSAL_NO_PERSONAL_PROOF");
	}

	/** A merge checks when the survivor authenticated at its personal IdP. */
	@Test
	void staleMergeSurvivorIsRefused() throws Exception {
		assertMergeSurvivorRefused(signIn(stale(googleClaims(GOOGLE_SUB))), ProtoException.PERMISSION_DENIED,
				"PERSONAL_LINK_REFUSAL_ANCHOR_PROOF_STALE");
	}

	/**
	 * Attack 12 (SYNTHESIS points 3 and 12): a company-born person's session,
	 * holding only its company proof, cannot take in somebody's freshly signed-in
	 * personal account through a merge, warned or confirmed. Nothing moves.
	 */
	@Test
	void aCompanyBornPersonCannotAbsorbAPersonalAccount() throws Exception {
		TokenWrapper company = bindCompany(true);
		TokenWrapper personal = signIn(googleClaims(SECOND_SUB));
		String personalXid = SessionCredential.xidOf(personal);
		assertMergeRefusedAndNothingMoved(company, personal, ProtoException.FAILED_PRECONDITION,
				"PERSONAL_LINK_REFUSAL_COMPANY_BORN_PERSON");
		assertEquals(personalXid, googleXid(SECOND_SUB));
		assertEquals(0, principalMap.getPeople(SessionCredential.xidOf(company)).getLinksCount());
	}

	/**
	 * Attack 12, second form: the admin who controls the company IdP signs in as
	 * an employee who has a personal link. That session's only proof is the
	 * company's, so it cannot attach the admin's own fresh account to the
	 * employee's person.
	 */
	@Test
	void aCompanySessionCannotAttachAPersonalAccountToAPersonWithPersonalLinks() throws Exception {
		bindCompany(false);
		TokenWrapper company = signIn(companyClaims(ACME, ACME_SUB, transaction()));
		String employee = SessionCredential.xidOf(company);
		assertEquals(employee, googleXid(GOOGLE_SUB));
		TokenWrapper attacker = signIn(googleClaims(SECOND_SUB));
		String attackerXid = SessionCredential.xidOf(attacker);
		assertMergeRefusedAndNothingMoved(company, attacker, ProtoException.PERMISSION_DENIED,
				"PERSONAL_LINK_REFUSAL_NO_PERSONAL_PROOF");
		assertEquals(attackerXid, googleXid(SECOND_SUB));
		assertEquals(1, principalMap.getPeople(employee).getLinksCount());
	}

	/**
	 * A personal proof older than the link anchor's maximum age (its IdP
	 * auth_time) cannot take in a fresh personal account: a session left signed
	 * in is not a fresh proof.
	 */
	@Test
	void aStaleAnchorProofCannotAbsorbAPersonalAccount() throws Exception {
		TokenWrapper anchor = signIn(stale(googleClaims(GOOGLE_SUB)));
		TokenWrapper fresh = signIn(googleClaims(SECOND_SUB));
		String freshXid = SessionCredential.xidOf(fresh);
		assertMergeRefusedAndNothingMoved(anchor, fresh, ProtoException.PERMISSION_DENIED,
				"PERSONAL_LINK_REFUSAL_ANCHOR_PROOF_STALE");
		assertEquals(freshXid, googleXid(SECOND_SUB));
		assertEquals(1, principalMap.getPeople(SessionCredential.xidOf(anchor)).getLinksCount());
	}

	/**
	 * MergePeople(survivor, other), without and with {@code confirm}, is refused
	 * with {@code reason} and leaves the principal state as it was. The survivor
	 * is created first, so it is the older person that a merge keeps.
	 */
	private void assertMergeRefusedAndNothingMoved(TokenWrapper survivor, TokenWrapper other, int code,
			String reason) throws Exception {
		Kernel.PrincipalState before = principalMap.proto();
		for (boolean confirm : List.of(false, true)) {
			refused(code, reason, () -> svc.mergePeople(callerOf(survivor), Kernel.MergePeopleRequest.newBuilder()
					.setCredentialA(survivor.getBase64()).setCredentialB(other.getBase64()).setConfirm(confirm)
					.build()));
		}
		assertEquals(before, principalMap.proto());
	}

	/**
	 * Exercises survivor authorization in isolation. The second fixture has no accounts,
	 * devices, memberships or proofs to transfer. Its timestamp makes the survivor deterministic.
	 */
	private void assertMergeSurvivorRefused(TokenWrapper survivor, int code, String reason) throws Exception {
		String xid = "empty-merge-fixture";
		long created = principalMap.getPeople(SessionCredential.xidOf(survivor)).getCreatedAtMs() + 1;
		principalMap.putPeople(xid, Kernel.Person.newBuilder().setXid(xid).setCreatedAtMs(created).build());
		TokenWrapper empty = TokenWrapper.create().setIssuer(ISSUER)
				.setSubject(SpiffeIds.userSubject(TRUST_DOMAIN, xid)).setAudience("kernel")
				.setIssuedAt(created / 1000).setExpiration(created / 1000 + 600)
				.setJTI(UUID.randomUUID().toString());
		empty.setNamespace(TestTenants.PEOPLE);
		empty.setCustomField(SessionCredential.CLAIM_GENERATION, "0");
		empty.setCustomField(SessionCredential.CLAIM_PROOFS, "[]");
		empty.sign(keyRotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519));
		for (boolean confirm : List.of(false, true)) {
			refused(code, reason, () -> svc.mergePeople(callerOf(survivor), Kernel.MergePeopleRequest.newBuilder()
					.setCredentialA(survivor.getBase64()).setCredentialB(empty.getBase64()).setConfirm(confirm)
					.build()));
		}
	}

	@Test
	void convertedPersonalLinkSurvivesRestart(@TempDir Path disk) throws Exception {
		String xid;
		long granted;
		DiskStores.saveKernelDiskState(disk, "/", Kernel.KernelDiskState.newBuilder()
				.setPeopleState(Kernel.PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
		try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
			assertTrue(claim.isOpen());
			var graph = converted(disk);
			graph.setFirstLoginFence(OfflinePeopleConversionTest.grantsAfter(0));
			var txn = transaction();
			var anchor = open(txn);
			xid = SessionCredential.xidOf(anchor);
			granted = DiskStores.loadKernelDiskState(disk, "/").getFirstLoginFence();
			assertEquals(1, granted);
			mint(legClaims(SECOND_SUB, txn));
			assertTrue(graph.xidForLink("google", SECOND_SUB).isEmpty());
			var done = link(anchor, txn, true);
			assertEquals(Kernel.PersonalLinkStage.PERSONAL_LINK_STAGE_LINKED, done.getStage());
			var signed = TokenWrapper.parse(done.getCredential().getBase64());
			assertEquals(xid, SessionCredential.xidOf(signed));
			assertEquals(2, SessionCredential.proofsOf(signed).size());
			assertEquals(xid, graph.xidForLink("google", SECOND_SUB));
			assertEquals(xid, SessionCredential.xidOf(signIn(googleClaims(SECOND_SUB))));
			assertEquals(0, principalMap.proto().getPeopleCount());
			assertEquals(0, principalMap.proto().getIdentityLinksCount());
			refused(ProtoException.NOT_FOUND, "PERSONAL_LINK_REFUSAL_NO_OPEN_LINK", () -> link(anchor, txn, true));
		}
		try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
			assertTrue(claim.isOpen());
			var graph = converted(disk);
			for (String subject : List.of(GOOGLE_SUB, SECOND_SUB)) {
				assertEquals(xid, SessionCredential.xidOf(signIn(googleClaims(subject))));
			}
			assertEquals(2, graph.person(xid).getLinksCount());
			var duplicate = assertThrows(IdentityServiceImpl.StatusException.class,
					() -> graph.addPersonalLink(xid, "google", SECOND_SUB, p -> { throw new AssertionError(); }));
			assertTrue(duplicate.getMessage().startsWith("PERSONAL_LINK_REFUSAL_ALREADY_LINKED: "));
			var saved = DiskStores.loadKernelDiskState(disk, "/");
			assertEquals(1, saved.getPeopleState().getEntriesCount());
			assertEquals(granted, saved.getFirstLoginFence());
			var missing = assertThrows(IdentityServiceImpl.StatusException.class,
					() -> graph.resolveOrCreate("google", "new-subject"));
			assertEquals(io.grpc.Status.Code.UNAVAILABLE, missing.toGrpcStatus().getCode());
		}
	}

	private PeopleIdentityGraph converted(Path disk) throws Exception {
		var people = new PeopleMap(new InMemoryManager());
		var writer = new IdentitySnapshot(disk.toString(), null, null, null, null,
				null, null, null, List::of, people::proto);
		for (var entry : writer.load().getPeopleState().getEntriesList()) people.putEntries(entry.getXid(), entry);
		var graph = writer.peopleGraph(people, new FlockClock("fixture", System::currentTimeMillis), TestTenants.PEOPLE);
		startService(graph);
		svc.setPeopleSignupsPaused(() -> false);
		return graph;
	}

	@Test
	void convertedLinkRefusalsDoNotSpendOrWrite() throws Exception {
		var people = new PeopleMap(new InMemoryManager());
		var clock = new FlockClock("fixture", System::currentTimeMillis);
		var writes = new java.util.concurrent.atomic.AtomicInteger();
		var graph = new PeopleIdentityGraph(people, clock, OfflinePeopleConversionTest.noErasure(writes::incrementAndGet));
		graph.setPersonalNamespace(TestTenants.PEOPLE);
		var entry = FlockHelpers.flockNewPersonEntry("existing", clock.now()).toBuilder();
		people.putEntries("existing", entry.build());
		IdentityGraph.LinkCheck unspent = p -> { throw new AssertionError("refusal spent step"); };
		var noAnchor = assertThrows(IdentityServiceImpl.StatusException.class,
				() -> graph.addPersonalLink("existing", "google", SECOND_SUB, unspent));
		assertTrue(noAnchor.getMessage().startsWith("PERSONAL_LINK_REFUSAL_COMPANY_BORN_PERSON: "));
		for (int i = 0; i < 63; i++) {
			FlockHelpers.flockAddPersonEntryLinks(entry, Kernel.XidLink.newBuilder().setIdpId("google")
					.setProviderSubject("existing-" + i).setCreatedAtMs(1).build(), clock.now());
		}
		people.putEntries("existing", entry.build());
		assertEquals(0, writes.get());
		assertEquals(64, graph.addPersonalLink("existing", "google", GOOGLE_SUB, p -> {}).getLinksCount());
		var full = people.getEntries("existing");
		var overCap = assertThrows(IdentityServiceImpl.StatusException.class,
				() -> graph.addPersonalLink("existing", "google", SECOND_SUB, unspent));
		assertEquals(io.grpc.Status.Code.INVALID_ARGUMENT, overCap.toGrpcStatus().getCode());
		assertEquals(full, people.getEntries("existing"));
		assertEquals(1, writes.get());
	}

	@Test
	void convertedConfirmationRechecksOwnership() throws Exception {
		var people = new PeopleMap(new InMemoryManager());
		var graph = new PeopleIdentityGraph(people, new FlockClock("fixture", System::currentTimeMillis),
				OfflinePeopleConversionTest.noErasure(() -> {}));
		graph.setPersonalNamespace(TestTenants.PEOPLE);
		graph.setFirstLoginFence(OfflinePeopleConversionTest.grantsAfter(0));
		startService(graph);
		svc.setPeopleSignupsPaused(() -> false);
		String txn = transaction();
		var anchor = open(txn);
		mint(legClaims(SECOND_SUB, txn));
		var other = signIn(googleClaims(SECOND_SUB));
		var saved = people.proto();
		refused(ProtoException.ALREADY_EXISTS, "PERSONAL_LINK_REFUSAL_LINKED_TO_ANOTHER_PERSON",
				() -> link(anchor, txn, true));
		assertEquals(saved, people.proto());
		assertEquals(SessionCredential.xidOf(other), graph.xidForLink("google", SECOND_SUB));
		assertEquals(1, principalMap.proto().getPersonalLinkStepsCount());
	}

	/** A new sign-in is held for display and explicit confirmation, then spent exactly once. */
	@Test
	void aConfirmedPersonalLinkAddsOneLinkAndReturnsBothProofs() throws Exception {
		TokenWrapper anchor = signIn(googleClaims(GOOGLE_SUB));
		String txn = transaction();
		Kernel.BrokerPersonalLinkResponse opened = link(anchor, txn, false);
		assertEquals(Kernel.PersonalLinkStage.PERSONAL_LINK_STAGE_OPENED, opened.getStage());
		assertFalse(opened.hasCredential());
		assertEquals(opened, link(anchor, txn, false));

		Struct leg = legClaims(SECOND_SUB, txn);
		assertEquals(Tokenrequest.TokenMintResponse.getDefaultInstance(), mint(leg));
		assertTrue(googleXid(SECOND_SUB).isEmpty());
		assertEquals(1, principalMap.proto().getPeopleCount());
		Kernel.PrincipalState recorded = principalMap.proto();
		Kernel.BrokerPersonalLinkResponse view = link(anchor, txn, false);
		assertEquals(Kernel.PersonalLinkStage.PERSONAL_LINK_STAGE_AWAITING_CONFIRM, view.getStage());
		assertEquals("google", view.getAnchorIdpId());
		assertEquals(GOOGLE_SUB + "@gmail.com", view.getAnchorEmail());
		assertEquals("google", view.getNewIdpId());
		assertEquals(SECOND_SUB + "@gmail.com", view.getNewEmail());
		assertFalse(view.hasCredential());
		assertEquals(recorded, principalMap.proto());

		Kernel.BrokerPersonalLinkResponse done = link(anchor, txn, true);
		assertEquals(Kernel.PersonalLinkStage.PERSONAL_LINK_STAGE_LINKED, done.getStage());
		String xid = SessionCredential.xidOf(anchor);
		assertEquals(xid, googleXid(SECOND_SUB));
		assertEquals(2, principalMap.getPeople(xid).getLinksCount());
		assertEquals(1, principalMap.proto().getPeopleCount());
		TokenWrapper signed = TokenWrapper.parse(done.getCredential().getBase64());
		assertEquals(xid, SessionCredential.xidOf(signed));
		List<SessionCredential.Proof> proofs = SessionCredential.proofsOf(signed);
		assertEquals(2, proofs.size());
		assertEquals(SessionCredential.proofsOf(anchor).get(0), proofs.get(0));
		assertTrue(proofs.get(1).sameIdentity("google", SECOND_SUB));
		assertEquals(List.of(TestTenants.PEOPLE), proofs.get(1).tenants());
		assertEquals((long) leg.getFieldsOrThrow("auth_time").getNumberValue(), proofs.get(1).authTime());
		assertFalse(proofs.get(1).claims().containsFields(IdentityServiceImpl.CLAIM_SIGNIN_TRANSACTION));
		assertEquals(0, principalMap.proto().getPersonalLinkStepsCount());
		refused(ProtoException.NOT_FOUND, "PERSONAL_LINK_REFUSAL_NO_OPEN_LINK", () -> link(anchor, txn, true));
	}

	/** A company-born person has no existing personal link to authorize opening. */
	@Test
	void companyBornPersonCannotOpen() throws Exception {
		TokenWrapper anchor = bindCompany(true);
		refused(ProtoException.FAILED_PRECONDITION, "PERSONAL_LINK_REFUSAL_COMPANY_BORN_PERSON",
				() -> link(anchor, transaction(), false));
	}

	/** A company's proof alone cannot authorize opening even when its person has a personal link. */
	@Test
	void companyOnlyCredentialCannotOpen() throws Exception {
		bindCompany(false);
		TokenWrapper anchor = signIn(companyClaims(ACME, ACME_SUB, transaction()));
		refused(ProtoException.PERMISSION_DENIED, "PERSONAL_LINK_REFUSAL_NO_PERSONAL_PROOF",
				() -> link(anchor, transaction(), false));
	}

	/** Opening checks the IdP's authentication time. */
	@Test
	void staleAnchorCannotOpen() throws Exception {
		TokenWrapper anchor = signIn(stale(googleClaims(GOOGLE_SUB)));
		refused(ProtoException.PERMISSION_DENIED, "PERSONAL_LINK_REFUSAL_ANCHOR_PROOF_STALE",
				() -> link(anchor, transaction(), false));
	}

	/** A K1 sign-in binding reserves its id against a personal link. */
	@Test
	void signInBindingReservesTheTransaction() throws Exception {
		String txn = transaction();
		mint(companyClaims(ACME, ACME_SUB, txn));
		TokenWrapper anchor = signIn(googleClaims(GOOGLE_SUB));
		refused(ProtoException.PERMISSION_DENIED, "PERSONAL_LINK_REFUSAL_TRANSACTION_IN_USE",
				() -> link(anchor, txn, false));
	}

	/** Another person cannot open a link over an existing transaction. */
	@Test
	void openLinkReservesTheTransaction() throws Exception {
		String txn = transaction();
		open(txn);
		TokenWrapper other = signIn(googleClaims(SECOND_SUB));
		refused(ProtoException.PERMISSION_DENIED, "PERSONAL_LINK_REFUSAL_TRANSACTION_IN_USE",
				() -> link(other, txn, false));
	}

	/** Reserving an id with a personal link also excludes a subsequent company binding. */
	@Test
	void personalLinkReservesItsIdAgainstACompanyBinding() throws Exception {
		String txn = transaction();
		open(txn);
		refused(ProtoException.PERMISSION_DENIED, "PERSONAL_LINK_REFUSAL_TRANSACTION_IN_USE",
				() -> mint(companyClaims(ACME, ACME_SUB, txn)));
	}

	/** The bearer must name the person whose credential opens the step. */
	@Test
	void linkNeedsTheCredentialsOwnCaller() throws Exception {
		TokenWrapper anchor = signIn(googleClaims(GOOGLE_SUB));
		assertRefusal(ProtoException.PERMISSION_DENIED, "the credential is not the caller's own",
				() -> svc.brokerPersonalLink(CALLER, linkRequest(anchor, transaction(), false)));
	}

	/** An issuer outside the people providers cannot record a leg, even without a tenant claim. */
	@Test
	void linkLegNeedsAPeopleProvider() throws Exception {
		String txn = transaction();
		open(txn);
		Struct unknown = legClaims(SECOND_SUB, txn).toBuilder().putFields("origin_iss", string(ACME_IDP)).build();
		refused(ProtoException.PERMISSION_DENIED, "PERSONAL_LINK_REFUSAL_COMPANY_LEG", () -> mint(unknown));
	}

	/** After the leg, only its broker can address the transaction as a broker. */
	@Test
	void anotherBrokerCannotRecordALeg() throws Exception {
		String txn = transaction();
		open(txn);
		mint(legClaims(SECOND_SUB, txn));
		refused(ProtoException.NOT_FOUND, "PERSONAL_LINK_REFUSAL_NO_OPEN_LINK",
				() -> mint(legClaims("third", txn), OTHER_BROKER));
	}

	/** A Workspace account fails the new leg's personal-account check. */
	@Test
	void companyControlledAccountCannotBeTheNewLink() throws Exception {
		String txn = transaction();
		open(txn);
		Struct leg = legClaims(SECOND_SUB, txn).toBuilder().putFields("hd", string("acme.example")).build();
		refused(ProtoException.PERMISSION_DENIED, "PERSONAL_LINK_REFUSAL_NOT_PERSONAL_ACCOUNT", () -> mint(leg));
	}

	/** A new sign-in must have happened for this step, within clock skew. */
	@Test
	void linkLegMustBeFresh() throws Exception {
		String txn = transaction();
		open(txn);
		refused(ProtoException.PERMISSION_DENIED, "PERSONAL_LINK_REFUSAL_LEG_NOT_FRESH",
				() -> mint(stale(legClaims(SECOND_SUB, txn))));
	}

	/** The step holds exactly one leg, including when the same broker retries it. */
	@Test
	void recordedLegCannotBeReplaced() throws Exception {
		String txn = transaction();
		open(txn);
		mint(legClaims(SECOND_SUB, txn));
		refused(ProtoException.PERMISSION_DENIED, "PERSONAL_LINK_REFUSAL_LEG_ALREADY_RECORDED",
				() -> mint(legClaims("third", txn)));
	}

	/** Ownership is checked at the leg. */
	@Test
	void legRefusesAnAccountOfAnotherPerson() throws Exception {
		String txn = transaction();
		open(txn);
		signIn(googleClaims(SECOND_SUB));
		refused(ProtoException.ALREADY_EXISTS, "PERSONAL_LINK_REFUSAL_LINKED_TO_ANOTHER_PERSON",
				() -> mint(legClaims(SECOND_SUB, txn)));
	}

	/** An account already present on this person needs no new link. */
	@Test
	void legRefusesThePersonsOwnAccount() throws Exception {
		String txn = transaction();
		open(txn);
		refused(ProtoException.ALREADY_EXISTS, "PERSONAL_LINK_REFUSAL_ALREADY_LINKED",
				() -> mint(legClaims(GOOGLE_SUB, txn)));
	}

	/** An expired step cannot record a sign-in. The next open purges it. */
	@Test
	void expiredLinkCannotRecordALeg() throws Exception {
		String txn = transaction();
		TokenWrapper anchor = open(txn);
		principalMap.putPersonalLinkSteps(txn, principalMap.getPersonalLinkSteps(txn).toBuilder()
				.setExpiresAtMs(System.currentTimeMillis() - 1).build());
		refused(ProtoException.NOT_FOUND, "PERSONAL_LINK_REFUSAL_NO_OPEN_LINK",
				() -> mint(legClaims(SECOND_SUB, txn)));
		link(anchor, transaction(), false);
		assertTrue(principalMap.getPersonalLinkSteps(txn).getTransactionId().isEmpty());
	}

	/** Confirmation requires the personal leg. */
	@Test
	void confirmRequiresALeg() throws Exception {
		String txn = transaction();
		TokenWrapper anchor = open(txn);
		refused(ProtoException.FAILED_PRECONDITION, "PERSONAL_LINK_REFUSAL_NO_LEG_YET",
				() -> link(anchor, txn, true));
	}

	/** A transaction is visible at confirm only to its owner. */
	@Test
	void otherPersonCannotConfirm() throws Exception {
		String txn = transaction();
		open(txn);
		mint(legClaims(SECOND_SUB, txn));
		TokenWrapper other = signIn(googleClaims("third"));
		refused(ProtoException.NOT_FOUND, "PERSONAL_LINK_REFUSAL_NO_OPEN_LINK", () -> link(other, txn, true));
	}

	/** Confirmation re-reads link ownership before spending the step or writing the graph. */
	@Test
	void confirmRefusesAnAccountClaimedSinceTheLeg() throws Exception {
		String txn = transaction();
		TokenWrapper anchor = open(txn);
		mint(legClaims(SECOND_SUB, txn));
		signIn(googleClaims(SECOND_SUB));
		refused(ProtoException.ALREADY_EXISTS, "PERSONAL_LINK_REFUSAL_LINKED_TO_ANOTHER_PERSON",
				() -> link(anchor, txn, true));
	}

	/** A fresh opening does not vouch for a stale credential presented at confirmation. */
	@Test
	void confirmationRechecksThePresentedAnchor() throws Exception {
		String txn = transaction();
		TokenWrapper old = signIn(stale(googleClaims(GOOGLE_SUB)));
		open(txn);
		mint(legClaims(SECOND_SUB, txn));
		refused(ProtoException.PERMISSION_DENIED, "PERSONAL_LINK_REFUSAL_ANCHOR_PROOF_STALE",
				() -> link(old, txn, true));
	}

	/** Clients dispatch on these exact protobuf names. */
	@Test
	void personalLinkRefusalNamesAreStable() {
		assertEquals(Set.of(
				"PERSONAL_LINK_REFUSAL_UNSPECIFIED", "PERSONAL_LINK_REFUSAL_COMPANY_BORN_PERSON",
				"PERSONAL_LINK_REFUSAL_NO_PERSONAL_PROOF", "PERSONAL_LINK_REFUSAL_ANCHOR_PROOF_STALE",
				"PERSONAL_LINK_REFUSAL_COMPANY_LEG", "PERSONAL_LINK_REFUSAL_NOT_PERSONAL_ACCOUNT",
				"PERSONAL_LINK_REFUSAL_NO_OPEN_LINK", "PERSONAL_LINK_REFUSAL_LEG_ALREADY_RECORDED",
				"PERSONAL_LINK_REFUSAL_LEG_NOT_FRESH", "PERSONAL_LINK_REFUSAL_NO_LEG_YET",
				"PERSONAL_LINK_REFUSAL_LINKED_TO_ANOTHER_PERSON", "PERSONAL_LINK_REFUSAL_ALREADY_LINKED",
				"PERSONAL_LINK_REFUSAL_TRANSACTION_IN_USE"),
				Kernel.PersonalLinkRefusal.getDescriptor().getValues().stream()
						.map(v -> v.getName()).collect(Collectors.toSet()));
	}

	@Test
	void signInRefusalNamesAndNumbersAreStable() {
		assertEquals(1, Kernel.SignInRefusal.SIGN_IN_REFUSAL_RELINK_NEEDED.getNumber());
		assertEquals(2, Kernel.SignInRefusal.SIGN_IN_REFUSAL_RELINK_NEEDS_PERSONAL.getNumber());
		assertEquals(3, Kernel.SignInRefusal.SIGN_IN_REFUSAL_RELINK_UNKNOWN_PERSONAL.getNumber());
	}

	/** Checks the public refusal and the complete principal state, including the pending step. */
	private void refused(int code, String reason, Executable action) throws Exception {
		assertRefusal(code, reason + ": ", action);
	}

	/** Caller authentication has its existing text, while link refusals carry a reason prefix. */
	private void assertRefusal(int code, String prefix, Executable action) throws Exception {
		Kernel.PrincipalState before = principalMap.proto();
		ProtoException error = assertThrows(ProtoException.class, action);
		assertEquals(code, error.getCode());
		assertTrue(error.getMessage().startsWith(prefix), error.getMessage());
		assertEquals(before, principalMap.proto(), "refusal changed principal state");
	}

	/** Runs K1's binding ceremony and returns its signed session credential. */
	private TokenWrapper bindCompany(boolean skipPersonal) throws Exception {
		String txn = transaction();
		mint(companyClaims(ACME, ACME_SUB, txn));
		if (!skipPersonal) {
			mint(googleClaims(GOOGLE_SUB).toBuilder()
					.putFields(IdentityServiceImpl.CLAIM_SIGNIN_TRANSACTION, string(txn))
					.putFields(IdentityServiceImpl.CLAIM_SIGNIN_LEG, string("binding")).build());
		}
		Kernel.MintBoundSignInResponse result = withBroker(BROKER_NAME, () -> svc.mintBoundSignIn(CALLER,
				Kernel.MintBoundSignInRequest.newBuilder().setTransactionId(txn).setConfirm(true)
						.setSkipPersonal(skipPersonal).build()));
		return TokenWrapper.parse(result.getTokens().getRefreshToken().getBase64());
	}

	/** A session credential as the caller receives it. */
	private TokenWrapper signIn(Struct claims) throws Exception {
		return TokenWrapper.parse(mint(claims).getRefreshToken().getBase64());
	}

	/** Opens a fresh Google anchor's transaction. */
	private TokenWrapper open(String txn) throws Exception {
		TokenWrapper anchor = signIn(googleClaims(GOOGLE_SUB));
		link(anchor, txn, false);
		return anchor;
	}

	/** A view or confirmation request carrying the session credential. */
	private static Kernel.BrokerPersonalLinkRequest linkRequest(TokenWrapper credential, String txn, boolean confirm) {
		return Kernel.BrokerPersonalLinkRequest.newBuilder().setCredential(credential.getBase64())
				.setTransactionId(txn).setConfirm(confirm).build();
	}

	/** Calls the user RPC with this person's bearer subject. */
	private Kernel.BrokerPersonalLinkResponse link(TokenWrapper credential, String txn, boolean confirm)
			throws Exception {
		return svc.brokerPersonalLink(callerOf(credential), linkRequest(credential, txn, confirm));
	}

	/** The authenticated person's subject as supplied by the user RPC wrapper. */
	static Caller callerOf(TokenWrapper credential) {
		return new Caller("{\"sub\":\"" + credential.getSubject() + "\",\"namespace\":\""
				+ TestTenants.PEOPLE + "\"}", "test-req");
	}

	/** A fresh link leg as oauth relays it. */
	private static Struct legClaims(String subject, String txn) {
		return googleClaims(subject).toBuilder().putFields(IdentityServiceImpl.CLAIM_SIGNIN_LEG, string("link"))
				.putFields(IdentityServiceImpl.CLAIM_SIGNIN_TRANSACTION, string(txn)).build();
	}

	/** An authentication two hours before this transaction. */
	private static Struct stale(Struct claims) {
		Value old = Value.newBuilder().setNumberValue(Instant.now().getEpochSecond() - 7200).build();
		return claims.toBuilder().putFields("auth_time", old).putFields("origin_auth_time", old).build();
	}

	/** Reads the Google subject's index row without creating a person. */
	private String googleXid(String subject) {
		return principalMap.getIdentityLinks(IdentityServiceImpl.identityLinkKey("google", subject)).getXid();
	}

	/** The broker encodes 32 random bytes as 43 URL-safe characters without padding. */
	private static String transaction() {
		byte[] bytes = new byte[32];
		new SecureRandom().nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	/** A sign-in relayed by the tenant's authorized IdP. */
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

	/** A freshly authenticated Google subject with a verified personal email. */
	private static Struct googleClaims(String subject) {
		Value authTime = Value.newBuilder().setNumberValue(Instant.now().getEpochSecond()).build();
		return Struct.newBuilder()
				.putFields("origin_iss", string(GOOGLE_ISSUER))
				.putFields("origin_sub", string(subject))
				.putFields("azp", string(BROKER_NAME))
				.putFields("email", string(subject + "@gmail.com"))
				.putFields("email_domain", string("gmail.com"))
				.putFields("origin_auth_time", authTime)
				.putFields("auth_time", authTime)
				.build();
	}

	/** A string value for a relayed claim. */
	private static Value string(String s) {
		return Value.newBuilder().setStringValue(s).build();
	}

	/** Calls the mint with the signed broker bearer in the gRPC context. */
	private Tokenrequest.TokenMintResponse mint(Struct claims) throws Exception {
		return mint(claims, BROKER_NAME);
	}

	/** Calls the mint as a particular authenticated broker. */
	private Tokenrequest.TokenMintResponse mint(Struct claims, String broker) throws Exception {
		Tokenrequest.MintUserTokenRequest request = Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject("whatever-the-broker-says")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(claims)
				.build();
		return withBroker(broker, () -> svc.mintUserToken(CALLER, request));
	}

	/** Installs the broker's verified caller context for one service call. */
	private <T> T withBroker(String broker, Callable<T> action) throws Exception {
		io.grpc.Context ctx = io.grpc.Context.current()
				.withValue(ClusterServer.RAW_AUTH_TOKEN_KEY, brokerToken(broker));
		io.grpc.Context previous = ctx.attach();
		try {
			return action.call();
		} finally {
			ctx.detach(previous);
		}
	}

	/** Signs the test broker's bearer with the active kernel key. */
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

	/** Routes nowhere (the namespace is kernel's to choose). */
	private static class FakeOpaEvalGrpcClient extends OpaEvalGrpcClient {
		FakeOpaEvalGrpcClient() {
			super(UNUSABLE_CHANNEL, () -> "unused-token");
		}

		@Override
		public Userentitlements.EntitlementEvalResult evalEntitlement(
				Userentitlements.EntitlementEvalInput request) {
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
}
