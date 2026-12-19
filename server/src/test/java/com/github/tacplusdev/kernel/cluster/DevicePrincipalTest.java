// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.clients.vservices.userentitlements.OpaEvalGrpcClient;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.key.KeyOuterClass;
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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Device tokens on the XID (kernel#18): a device is a credential of a person
 * ({@code Person.devices}), and {@code Mint.MintUserToken} with
 * {@code AUTH_BROKER_KIND_DEVICE} turns a proof signed by that key into the
 * PERSON's token — {@code sub = spiffe://<td>/users/<xid>}, namespace
 * {@code /tenants/people} — with the device named by the {@code device} claim.
 * No {@code /people/<pid>} principal is minted (tacplus#131 retired the root).
 *
 * <p>The devices are enrolled through the identity graph's own write
 * ({@link KernelIdentityGraph#addDevice}); the ceremony that leads to that write
 * — a passkey beside the person's login — is {@code DeviceWebauthnLinkTest}'s.
 *
 * <p>The fake OPA below deliberately answers {@code /tenants/acme} for every
 * evaluation. Every namespace assertion here is therefore also an assertion that
 * the device arm does NOT take its namespace from OPA — if it ever falls back to
 * {@code requireNamespaceFromOpa}, the minted token comes back naming a tenant
 * and these tests say so.
 */
class DevicePrincipalTest {

	private static final String TRUST_DOMAIN = "test.schematic.io";
	private static final String KERNEL_AUDIENCE = "schematic-kernel";
	private static final String ISSUER = "https://kernel.test/oidc";
	private static final String DELEGATE_NAME = "device-broker";
	private static final String IDP_DELEGATE_NAME = "oauth";
	private static final String PLAIN_DELEGATE_NAME = "docmanager";
	private static final String OPA_NAMESPACE = "/tenants/acme";
	private static final Caller CALLER = new Caller("", "test-req");
	private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

	private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
	private final List<Kernel.Delegate> delegates = new ArrayList<>();
	private KeyRotator keyRotator;
	private PrincipalMap principalMap;
	private KernelIdentityGraph graph;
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
				.setName(DELEGATE_NAME)
				.addAuthBrokerKinds(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_DEVICE)
				.build());
		// A real, authenticated S2S delegate that brokers IdP logins only — oauth's
		// shape. It may not relay a device proof: being a delegate is not the check.
		delegates.add(Kernel.Delegate.newBuilder()
				.setName(IDP_DELEGATE_NAME)
				.addAuthBrokerKinds(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.build());
		// A delegate with no auth_broker_kinds at all — the default. Fail-closed.
		delegates.add(Kernel.Delegate.newBuilder()
				.setName(PLAIN_DELEGATE_NAME)
				.build());
		principalMap = new PrincipalMap(new InMemoryManager());
		graph = new KernelIdentityGraph(principalMap, () -> { }, () -> false);
		graph.setPersonalNamespace(TestTenants.PEOPLE);
		// The people tenant's record, under the tid the deployment gave it: what a device token's
		// tid claim is read from (kernel#32).
		startWith(TestTenants.acmeAndPeople(), null);
	}

	private void startWith(ConfigMap configMap, IdentityGraph converted) {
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
				null, converted);
		svc.setPersonalNamespace(TestTenants.PEOPLE);
		// kernel#70: these sign-ins are about something else; every tenant has settings.
		svc.setTenantSettings(TestTenants.ANY_SIGN_IN);
	}

	@Test
	void convertedRevocationDoesNotAcknowledgeAnUncertainWrite() throws Exception {
		var people = new PeopleMap(new InMemoryManager());
		var clock = new FlockClock("fixture", System::currentTimeMillis);
		var key = DeviceKey.generate("fixture-active");
		var row = FlockHelpers.flockNewPersonEntry("one", clock.now()).toBuilder();
		FlockHelpers.flockAddPersonEntryDevices(row,
				PeopleIdentityGraph.storedDevice(credential(key, "test")), clock.now());
		people.putEntries("one", row.build());
		var graph = new PeopleIdentityGraph(people, clock, OfflinePeopleConversionTest.noErasure(
				() -> { throw new IllegalStateException("uncertain write"); }));
		graph.setPersonalNamespace(TestTenants.PEOPLE);
		for (int attempt = 0; attempt < 2; attempt++) {
			assertEquals(io.grpc.Status.Code.UNAVAILABLE, assertThrows(IdentityServiceImpl.StatusException.class,
					() -> graph.revokeDevice("one", key.credentialId)).toGrpcStatus().getCode());
			assertTrue(people.getEntries("one").getDevices(0).getRevokedAtMs() > 0);
		}
		assertEquals(ProtoException.UNAVAILABLE, assertThrows(ProtoException.class,
				() -> graph.deviceOwner(key.credentialId)).getCode());
	}

	@Test
	void convertedDeviceOverflowPreservesBothAccounts(@TempDir Path disk) throws Exception {
		var clock = new FlockClock("fixture", System::currentTimeMillis);
		var people = new PeopleMap(new InMemoryManager());
		for (String xid : List.of("one", "two")) {
			var row = FlockHelpers.flockNewPersonEntry(xid, clock.now()).toBuilder();
			int count = xid.equals("one") ? KernelIdentityGraph.MAX_DEVICES_PER_PERSON : 1;
			for (int i = 0; i < count; i++) {
				var device = credential(DeviceKey.generate(xid + "-" + i), "test");
				FlockHelpers.flockAddPersonEntryDevices(row, PeopleIdentityGraph.storedDevice(device), clock.now());
			}
			people.putEntries(xid, row.build());
		}
		var first = people.getEntries("one");
		var second = people.getEntries("two");
		var before = Kernel.KernelDiskState.newBuilder().setPeopleState(people.proto()).build();
		try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
			assertTrue(claim.isOpen());
			DiskStores.saveKernelDiskState(disk, "/", before, Snapshot.Opts.defaults());
			var writer = new IdentitySnapshot(disk.toString(), null, null, null, null, null, null, null,
					List::of, people::proto);
			writer.load();
			var graph = writer.peopleGraph(people, clock, TestTenants.PEOPLE);
			var files = OfflinePeopleConversionTest.capture(disk);
			assertEquals(io.grpc.Status.Code.RESOURCE_EXHAUSTED, assertThrows(IdentityServiceImpl.StatusException.class,
					() -> graph.mergePeople("one", "two", p -> { }, p -> true)).toGrpcStatus().getCode());
			assertEquals(first, people.getEntries("one"));
			assertEquals(second, people.getEntries("two"));
			OfflinePeopleConversionTest.assertUnchanged(disk, files);
		}
	}

	@Test
	void convertedDeviceBoundaries() throws Exception {
		var people = new PeopleMap(new InMemoryManager());
		var clock = new FlockClock("fixture", System::currentTimeMillis);
		people.putEntries("one", FlockHelpers.flockNewPersonEntry("one", clock.now()));
		var graph = new PeopleIdentityGraph(people, clock, OfflinePeopleConversionTest.noErasure(() -> { }));
		graph.setPersonalNamespace(TestTenants.PEOPLE);
		assertEquals(io.grpc.Status.Code.NOT_FOUND, assertThrows(IdentityServiceImpl.StatusException.class,
				() -> graph.revokeDevice("one", "unknown")).toGrpcStatus().getCode());
		for (int i = 0; i < KernelIdentityGraph.MAX_DEVICES_PER_PERSON; i++) {
			graph.addDevice("one", credential(DeviceKey.generate("cap-" + i), "test"));
		}
		assertEquals(io.grpc.Status.Code.RESOURCE_EXHAUSTED, assertThrows(IdentityServiceImpl.StatusException.class,
				() -> graph.addDevice("one", credential(DeviceKey.generate("excess"), "test"))).toGrpcStatus().getCode());
		var old = people.getEntries("one");
		PeopleIdentityGraph.validateTable(people.proto());
		var excessive = old.toBuilder();
		FlockHelpers.flockAddPersonEntryDevices(excessive,
				PeopleIdentityGraph.storedDevice(credential(DeviceKey.generate("overflow"), "test")), clock.now());
		for (var invalid : List.of(Kernel.PeopleState.newBuilder().addEntries(old.toBuilder().clearXid()).build(),
				Kernel.PeopleState.newBuilder().addEntries(old).addEntries(old).build())) {
			var failure = assertThrows(ProtoException.class, () -> PeopleIdentityGraph.validateTable(invalid));
			assertEquals(ProtoException.FAILED_PRECONDITION, failure.getCode());
			assertEquals("missing or duplicate converted XID", failure.getMessage());
		}
		var cap = assertThrows(ProtoException.class, () -> PeopleIdentityGraph.validateTable(
				Kernel.PeopleState.newBuilder().addEntries(excessive).build()));
		assertEquals(ProtoException.FAILED_PRECONDITION, cap.getCode());
		assertEquals("converted account exceeds device cap", cap.getMessage());
		var revoked = graph.revokeDevice("one", old.getDevices(0).getCredentialId());
		assertEquals(io.grpc.Status.Code.RESOURCE_EXHAUSTED, assertThrows(IdentityServiceImpl.StatusException.class,
				() -> graph.addDevice("one", credential(DeviceKey.generate("after-revoke"), "test"))).toGrpcStatus().getCode());
		PeopleIdentityGraph.validateTable(people.proto());
		var current = people.getEntries("one");
		for (var merged : List.of(FlockHelpers.flockMergePersonEntry(old, current),
				FlockHelpers.flockMergePersonEntry(current, old))) {
			assertEquals(revoked.getRevokedAtMs(), merged.getDevices(0).getRevokedAtMs());
		}
		var duplicate = FlockHelpers.flockNewPersonEntry("two", clock.now()).toBuilder();
		FlockHelpers.flockAddPersonEntryDevices(duplicate, old.getDevices(0), clock.now());
		people.putEntries("two", duplicate.build());
		assertEquals(ProtoException.ALREADY_EXISTS, assertThrows(ProtoException.class,
				() -> PeopleIdentityGraph.validateTable(people.proto())).getCode());
		assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class,
				() -> graph.deviceOwner(old.getDevices(0).getCredentialId())).getCode());
		var malformed = FlockHelpers.flockNewPersonEntry("bad", clock.now()).toBuilder();
		FlockHelpers.flockAddPersonEntryDevices(malformed, old.getDevices(0).toBuilder()
				.setCredentialId("bad").setPublicKey(com.google.protobuf.ByteString.copyFromUtf8("bad")).build(), clock.now());
		people.putEntries("bad", malformed.build());
		assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class,
				() -> PeopleIdentityGraph.validateTable(Kernel.PeopleState.newBuilder()
						.addEntries(malformed).build())).getCode());
		assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class,
				() -> graph.person("bad")).getCode());
	}

	@Test
	void convertedDevices() throws Exception {
		var people = new PeopleMap(new InMemoryManager());
		var clock = new FlockClock("fixture", System::currentTimeMillis);
		for (String xid : List.of("one", "two")) {
			people.putEntries(xid, FlockHelpers.flockNewPersonEntry(xid, clock.now()));
		}
		var table = new PeopleIdentityGraph(people, clock, OfflinePeopleConversionTest.noErasure(() -> { }));
		table.setPersonalNamespace(TestTenants.PEOPLE);
		var config = new ConfigMap(new InMemoryManager());
		TestTenants.seedPeople(config, List.of());
		startWith(config, table);
		var key = DeviceKey.generate("fixture-active");
		var device = credential(key, "test");
		var owner = table.addDevice("one", device);
		assertEquals(List.of(device), owner.getDevicesList());
		assertEquals(owner, table.addDevice("one", device));
		assertEquals(owner, table.deviceOwner(key.credentialId));
		assertEquals(io.grpc.Status.Code.PERMISSION_DENIED, assertThrows(IdentityServiceImpl.StatusException.class,
				() -> table.addDevice("two", device)).toGrpcStatus().getCode());
		var issued = mintWithDeviceProof(key, "").getRefreshToken();
		assertTrue(exchange(issued.getBase64()).hasAccessToken());
		var revoked = table.revokeDevice("one", key.credentialId);
		assertTrue(revoked.getRevokedAtMs() > 0);
		assertEquals(revoked, table.revokeDevice("one", key.credentialId));
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> exchange(issued.getBase64())).getCode());
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> mintWithDeviceProof(key, "")).getCode());
		assertEquals(io.grpc.Status.Code.PERMISSION_DENIED, assertThrows(IdentityServiceImpl.StatusException.class,
				() -> table.addDevice("one", device)).toGrpcStatus().getCode());
		assertEquals(0, principalMap.proto().getPeopleCount());
	}

	// ------------------------------------------------------------------
	// AUTH_BROKER_KIND_DEVICE mint
	// ------------------------------------------------------------------

	/**
	 * The whole point: a fresh proof from an enrolled key mints the person's own
	 * token. Its subject is the XID, its namespace is the people tenant — not
	 * the tenant OPA named, not a {@code /people/<pid>} principal — and the
	 * {@code device} claim names the credential, on the refresh token and on the
	 * access token cloned from it. Both carry the people tenant's tid (kernel#32).
	 */
	@Test
	void deviceProofMintsThePersonsTokenNamingTheDevice() throws Exception {
		DeviceKey key = DeviceKey.generate("cred-iphone");
		String xid = enrol("google-sub-1", key);

		Tokenrequest.TokenMintResponse resp = mintWithDeviceProof(key, "");

		TokenWrapper refresh = TokenWrapper.parse(resp.getRefreshToken().getBase64());
		TokenWrapper access = TokenWrapper.parse(resp.getAccessToken().getBase64());
		String person = SpiffeIds.userSubject(TRUST_DOMAIN, xid);
		assertEquals("spiffe://" + TRUST_DOMAIN + "/users/" + xid, person);
		for (TokenWrapper token : List.of(refresh, access)) {
			assertEquals(person, token.getSubject());
			assertEquals(TestTenants.PEOPLE, token.getNamespace());
			assertEquals(TestTenants.PEOPLE_TID, token.getTid(), "a device token carries its tenant's tid");
			assertEquals("cred-iphone", token.getCustomField(IdentityServiceImpl.CLAIM_DEVICE));
			assertFalse(token.getNamespace().startsWith("/people/"));
		}
		assertNotEquals(OPA_NAMESPACE, refresh.getNamespace(),
				"the device arm must not take its namespace from OPA");
	}

	/**
	 * Two devices of one person mint the same subject, told apart by the claim
	 * alone: a device is a credential of the XID, not a principal of its own.
	 */
	@Test
	void twoDevicesOfOnePersonAreThatPersonToldApartByTheDeviceClaim() throws Exception {
		DeviceKey phone = DeviceKey.generate("cred-phone");
		DeviceKey laptop = DeviceKey.generate("cred-laptop");
		String xid = enrol("google-sub-1", phone);
		graph.addDevice(xid, credential(laptop, "laptop"));

		TokenWrapper fromPhone = TokenWrapper.parse(mintWithDeviceProof(phone, "").getRefreshToken().getBase64());
		TokenWrapper fromLaptop = TokenWrapper.parse(mintWithDeviceProof(laptop, "").getRefreshToken().getBase64());

		assertEquals(fromPhone.getSubject(), fromLaptop.getSubject());
		assertEquals("cred-phone", fromPhone.getCustomField(IdentityServiceImpl.CLAIM_DEVICE));
		assertEquals("cred-laptop", fromLaptop.getCustomField(IdentityServiceImpl.CLAIM_DEVICE));
	}

	/**
	 * The provenance half of the device arm: the minted token records WHICH
	 * broker brokered the login, so a device login stays distinguishable from an
	 * IdP login for the life of the token. That value is the calling Delegate's
	 * bare NAME — not a SPIFFE id, not the issuer — because that is what the
	 * mint stamps.
	 */
	@Test
	void theMintedTokenRecordsTheBrokeringDelegateAsAzp() throws Exception {
		DeviceKey key = DeviceKey.generate("cred-azp");
		enrol("google-sub-1", key);

		Tokenrequest.TokenMintResponse resp = mintWithDeviceProof(key, "");

		TokenWrapper refresh = TokenWrapper.parse(resp.getRefreshToken().getBase64());
		assertEquals(DELEGATE_NAME, refresh.getAzp());
	}

	/**
	 * Only a device broker may relay a device proof. A real delegate brokering
	 * IdP logins only, and a delegate with no broker kinds at all, are refused
	 * with a proof that is perfectly valid.
	 */
	@Test
	void onlyADeviceBrokerMayRelayADeviceProof() throws Exception {
		DeviceKey key = DeviceKey.generate("cred-via-oauth");
		enrol("google-sub-1", key);

		for (String delegate : List.of(IDP_DELEGATE_NAME, PLAIN_DELEGATE_NAME)) {
			ProtoException ex = assertThrows(ProtoException.class,
					() -> mintWithDeviceProofAs(delegate, key, ""));
			assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode(), delegate);
		}
	}

	/**
	 * A revoked credential must not verify. The mutation half is in the same
	 * test on purpose: the identical call succeeds once the revocation mark is
	 * cleared, so the refusal is the revocation check and not some unrelated
	 * precondition of the fixture.
	 */
	@Test
	void aRevokedCredentialCannotMintUntilItIsUnrevoked() throws Exception {
		DeviceKey key = DeviceKey.generate("cred-lost-phone");
		String xid = enrol("google-sub-1", key);
		graph.revokeDevice(xid, "cred-lost-phone");

		ProtoException ex = assertThrows(ProtoException.class, () -> mintWithDeviceProof(key, ""));
		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());

		setRevokedAt(xid, 0);
		assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, xid),
				TokenWrapper.parse(mintWithDeviceProof(key, "").getRefreshToken().getBase64())
						.getSubject());
	}

	/**
	 * Cross-person isolation, which is the security property of the whole arm.
	 * The broker relays A's proof but names B in {@code subject} — the one field
	 * it controls. The mint must follow the key, not the field: resolve A, mint
	 * for A. If the resolution ever consults {@code request.subject}, this comes
	 * back as B's subject.
	 */
	@Test
	void aProofFromOnePersonCannotMintForAnother() throws Exception {
		DeviceKey aliceKey = DeviceKey.generate("cred-alice");
		DeviceKey bobKey = DeviceKey.generate("cred-bob");
		String alice = enrol("google-alice", aliceKey);
		String bob = enrol("google-bob", bobKey);

		String bobSubject = SpiffeIds.userSubject(TRUST_DOMAIN, bob);
		Tokenrequest.TokenMintResponse resp = mintWithDeviceProof(aliceKey, bobSubject);

		TokenWrapper minted = TokenWrapper.parse(resp.getRefreshToken().getBase64());
		assertEquals(SpiffeIds.userSubject(TRUST_DOMAIN, alice), minted.getSubject());
		assertNotEquals(bobSubject, minted.getSubject());
	}

	/**
	 * An unenrolled key is refused, and refused with the same message a revoked
	 * one gets — and so is a device of a person who deleted their account. The
	 * messages are asserted verbatim so the refusals cannot drift apart into an
	 * oracle for which credentials exist.
	 */
	@Test
	void anUnknownCredentialIsRefusedIndistinguishablyFromARevokedOne() throws Exception {
		DeviceKey enrolled = DeviceKey.generate("cred-known");
		String xid = enrol("google-sub-1", enrolled);
		DeviceKey stranger = DeviceKey.generate("cred-unknown");
		DeviceKey deletedPersonsKey = DeviceKey.generate("cred-deleted");
		String deleted = enrol("google-sub-2", deletedPersonsKey);
		graph.deleteAccount(deleted);

		ProtoException unknown = assertThrows(ProtoException.class,
				() -> mintWithDeviceProof(stranger, ""));
		ProtoException gone = assertThrows(ProtoException.class,
				() -> mintWithDeviceProof(deletedPersonsKey, ""));
		graph.revokeDevice(xid, "cred-known");
		ProtoException revoked = assertThrows(ProtoException.class,
				() -> mintWithDeviceProof(enrolled, ""));

		assertEquals(ProtoException.PERMISSION_DENIED, unknown.getCode());
		for (ProtoException other : List.of(gone, revoked)) {
			assertEquals(unknown.getCode(), other.getCode());
			assertEquals(unknown.getMessage(), other.getMessage());
		}
	}

	/**
	 * A device token already out stops at its next exchange when its device
	 * does: the device revoked, the person signed out everywhere, the account
	 * deleted. Until then it exchanges like any refresh token — the control
	 * half, so the refusals are about the device and not the exchange.
	 */
	@Test
	void aDeviceTokenAlreadyOutStopsWhenItsDeviceDoes() throws Exception {
		DeviceKey revokedKey = DeviceKey.generate("cred-revoked");
		DeviceKey signedOutKey = DeviceKey.generate("cred-signed-out");
		DeviceKey deletedKey = DeviceKey.generate("cred-deleted");
		String revoked = enrol("google-revoked", revokedKey);
		String signedOut = enrol("google-signed-out", signedOutKey);
		String deleted = enrol("google-deleted", deletedKey);
		String revokedToken = mintWithDeviceProof(revokedKey, "").getRefreshToken().getBase64();
		String signedOutToken = mintWithDeviceProof(signedOutKey, "").getRefreshToken().getBase64();
		String deletedToken = mintWithDeviceProof(deletedKey, "").getRefreshToken().getBase64();
		for (String token : List.of(revokedToken, signedOutToken, deletedToken)) {
			assertTrue(exchange(token).hasAccessToken());
		}

		graph.revokeDevice(revoked, "cred-revoked");
		graph.bumpGeneration(signedOut);
		graph.deleteAccount(deleted);

		for (String token : List.of(revokedToken, signedOutToken, deletedToken)) {
			ProtoException ex = assertThrows(ProtoException.class, () -> exchange(token));
			assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());
		}
	}

	@Test
	void restoringALegacyMergeKeepsItsRedirectButOnlyTheSurvivorOwnsTheLink() throws Exception {
		String survivor = graph.resolveOrCreate("google", "survivor").person().getXid();
		Kernel.Person old = graph.resolveOrCreate("google", "absorbed").person();
		graph.mergePeople(survivor, old.getXid(), p -> { }, p -> true);
		Kernel.Person legacy = old.toBuilder().setMergedIntoXid(survivor).setMergedAtMs(123).build();
		var snapshot = Kernel.KernelDiskState.newBuilder().addPeople(legacy)
				.addPeople(graph.person(survivor))
				.addAllIdentityLinks(principalMap.proto().getIdentityLinksList()).build();
		PrincipalMap restored = new PrincipalMap(new InMemoryManager());
		ClusterServer.restorePeople(snapshot, restored);
		assertEquals(legacy.toBuilder().clearLinks().build(), restored.getPeople(old.getXid()));
		assertEquals(graph.person(survivor), restored.getPeople(survivor));
		assertEquals(survivor, restored.getIdentityLinks("google|absorbed").getXid());
	}

	private IdentitySnapshot onDisk(Path dir) {
		return new IdentitySnapshot(dir.toString(), null, null, null, null, null, null,
				() -> {
					try {
						return principalMap.proto();
					} catch (ProtoException e) {
						throw new RuntimeException(e);
					}
				});
	}

	private static int copiesContaining(Path dir, String text) throws Exception {
		int count = 0;
		try (var paths = Files.walk(dir)) {
			for (Path path : paths.filter(Files::isRegularFile).toList()) {
				if (Files.readString(path, StandardCharsets.ISO_8859_1).contains(text)) {
					count++;
				}
			}
		}
		return count;
	}

	@Test
	void loadingALegacyMergeScrubsTheActiveFileAndArchives(@TempDir Path dir) throws Exception {
		String survivor = graph.resolveOrCreate("google", "survivor").person().getXid();
		var old = graph.resolveOrCreate("google", "absorbed-subject").person();
		graph.mergePeople(survivor, old.getXid(), p -> { }, p -> true);
		graph.deleteAccount(survivor);
		principalMap.putPeople(old.getXid(), old.toBuilder().setMergedIntoXid(survivor).setMergedAtMs(123).build());
		var snapshot = onDisk(dir);
		snapshot.save();
		snapshot.save();
		assertTrue(copiesContaining(dir, "absorbed-subject") > 0);
		assertEquals(2, snapshot.load().getPeopleCount());
		assertEquals(0, copiesContaining(dir, "absorbed-subject"));
	}

	@Test
	void ordinaryBootKeepsEarlierRecoveryCopies(@TempDir Path dir) throws Exception {
		var snapshot = onDisk(dir);
		graph.resolveOrCreate("google", "existing-subject");
		snapshot.save();
		graph.resolveOrCreate("google", "recent-subject");
		snapshot.save();
		assertEquals(2, snapshot.load().getPeopleCount());
		assertEquals(2, copiesContaining(dir, "existing-subject"));
		assertEquals(1, copiesContaining(dir, "recent-subject"));
	}

	@Test
	void missingRowsAreNotProofOfErasure(@TempDir Path dir) throws Exception {
		graph.resolveOrCreate("google", "previous-subject");
		graph.resolveOrCreate("apple", "other-subject");
		onDisk(dir).save();
		var empty = new IdentitySnapshot(dir.toString(), null, null, null, null, null, null,
				Kernel.PrincipalState::getDefaultInstance);
		empty.save();
		assertEquals(1, copiesContaining(dir, "previous-subject"));
		assertEquals(0, empty.load().getPeopleCount());
		assertEquals(1, copiesContaining(dir, "previous-subject"));
		assertEquals(1, copiesContaining(dir, "other-subject"));
	}

	private void interruptUnlink(Path dir) throws Exception {
		var snapshot = onDisk(dir);
		String xid = graph.resolveOrCreate("google", "kept-subject").person().getXid();
		graph.addPersonalLink(xid, "apple", "removed-subject", p -> { });
		snapshot.save();
		graph.removeLink(xid, "apple", "removed-subject");
		var state = principalMap.proto();
		// Simulate a stop after committing the active file, before retiring backups.
		snapshot.beginErasure(Kernel.KernelDiskState.newBuilder()
				.addAllPeople(state.getPeopleList()).addAllIdentityLinks(state.getIdentityLinksList()).build());
	}

	@Test
	void ordinarySaveRetriesAnInterruptedErasure(@TempDir Path dir) throws Exception {
		interruptUnlink(dir);
		onDisk(dir).save();
		assertEquals(0, copiesContaining(dir, "removed-subject"));
	}

	@Test
	void aRestoredActiveSnapshotDoesNotInheritAnotherSnapshotsErasure(@TempDir Path dir) throws Exception {
		interruptUnlink(dir);
		DiskStores.saveKernelDiskState(dir, "/", Kernel.KernelDiskState.getDefaultInstance(), Snapshot.Opts.defaults());
		assertEquals(0, onDisk(dir).load().getPeopleCount());
		assertEquals(1, copiesContaining(dir, "removed-subject"));
	}

	@Test
	void failedRetryCannotForgetAnEarlierCommittedUnlink(@TempDir Path dir) throws Exception {
		interruptUnlink(dir);
		graph.resolveOrCreate("google", "later");
		Path namespace = dir.resolve("_root");
		Path previous = Files.move(namespace, dir.resolve("previous"));
		Files.writeString(namespace, "not a directory");
		assertThrows(DiskStoreException.class, () -> onDisk(dir).save());
		Files.delete(namespace);
		Files.move(previous, namespace);
		assertEquals(1, onDisk(dir).load().getIdentityLinksCount());
		assertEquals(0, copiesContaining(dir, "removed-subject"));
		assertTrue(copiesContaining(dir, "kept-subject") > 0);
	}

	@Test
	void restartFinishesAnInterruptedUnlinkRotation(@TempDir Path dir) throws Exception {
		interruptUnlink(dir);
		assertTrue(copiesContaining(dir, "removed-subject") > 0);
		assertEquals(1, onDisk(dir).load().getIdentityLinksCount());
		assertEquals(0, copiesContaining(dir, "removed-subject"));
		assertTrue(copiesContaining(dir, "kept-subject") > 0);
	}

	@Test
	void deletingAMergedAccountErasesItsLinksAndKeysFromEverySnapshot(@TempDir Path dir) throws Exception {
		IdentitySnapshot snapshot = onDisk(dir);
		graph = new KernelIdentityGraph(principalMap, snapshot, () -> false);
		graph.setPersonalNamespace(TestTenants.PEOPLE);
		DeviceKey phone = DeviceKey.generate("phone-deleted");
		String survivor = enrol("survivor-subject", phone);
		String absorbed = graph.resolveOrCreate("google", "absorbed-subject").person().getXid();
		graph.mergePeople(survivor, absorbed, p -> { }, p -> true);
		assertTrue(copiesContaining(dir, "survivor-subject") > 0);
		assertTrue(copiesContaining(dir, phone.publicJwk.getX()) > 0);
		graph.deleteAccount(survivor);

		List<Path> copies;
		try (var paths = Files.walk(dir)) {
			copies = paths.filter(Files::isRegularFile).toList();
		}
		assertTrue(copies.size() > 1, "exercise the rotated archives too");
		for (Path file : copies) {
			String stored = Files.readString(file, StandardCharsets.ISO_8859_1);
			assertFalse(stored.contains("survivor-subject"), "link retained in " + file);
			assertFalse(stored.contains("absorbed-subject"), "merged link retained in " + file);
			assertFalse(stored.contains(phone.publicJwk.getX()), "device retained in " + file);
		}
		assertEquals(survivor, principalMap.getPeople(absorbed).getMergedIntoXid());
		assertEquals(0, principalMap.getPeople(absorbed).getLinksCount());
	}

	@Test
	void revokedAndActiveDevicesSurviveTheDiskSnapshotOnTheSameXid(@TempDir Path dir) throws Exception {
		DeviceKey phone = DeviceKey.generate("cred-phone");
		DeviceKey laptop = DeviceKey.generate("cred-laptop");
		String xid = enrol("google-sub-1", phone);
		Kernel.PersonalCredential active = credential(laptop, "laptop");
		graph.addDevice(xid, active);
		Kernel.PersonalCredential revoked = graph.revokeDevice(xid, phone.credentialId);
		assertTrue(revoked.getRevokedAtMs() > 0);
		assertEquals(0, active.getRevokedAtMs());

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

		Kernel.Person restored = afterRestart.getPeople(xid);
		assertEquals(xid, restored.getXid());
		assertEquals(0, restored.getDeletedAtMs());
		assertEquals(List.of(revoked, active), restored.getDevicesList(),
				"both devices must retain their credential IDs, public keys and exact revocation timestamps");
	}

	/**
	 * Deletion survives a restart. The tombstone is kept so the XID is never
	 * reused, and it is all that is kept: round-tripped through the real disk
	 * snapshot into a fresh principal map, the deleted XID brings back neither
	 * its personal link nor its device's public key, and the old sign-in starts
	 * a new person. The unrelated person beside it comes back whole — the
	 * control half, so the absences are the deletion and not a lossy restore.
	 */
	@Test
	void aDeletedPersonsLinkAndDeviceKeyDoNotComeBackFromTheDiskSnapshot(@TempDir Path dir) throws Exception {
		DeviceKey deletedKey = DeviceKey.generate("cred-deleted");
		DeviceKey keptKey = DeviceKey.generate("cred-kept");
		String deleted = enrol("google-deleted", deletedKey);
		String kept = enrol("google-kept", keptKey);
		graph.deleteAccount(deleted);
		Kernel.Person keptLive = principalMap.getPeople(kept);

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
		Kernel.KernelDiskState written = persistence.load();
		PrincipalMap afterRestart = new PrincipalMap(new InMemoryManager());
		ClusterServer.restorePeople(written, afterRestart);
		KernelIdentityGraph restored = new KernelIdentityGraph(afterRestart, () -> { }, () -> false);

		// The snapshot itself holds the deleted key nowhere, under any field.
		String onDisk = written.toByteString().toStringUtf8();
		assertFalse(onDisk.contains(deletedKey.publicJwk.getX()), "the deleted device's public key is on disk");
		assertTrue(onDisk.contains(keptKey.publicJwk.getX()), "the other person's key must be on disk");

		Kernel.Person tombstone = afterRestart.getPeople(deleted);
		assertEquals(deleted, tombstone.getXid(), "the tombstone is retained, so the XID is never reused");
		assertTrue(tombstone.getDeletedAtMs() > 0);
		assertEquals(0, tombstone.getLinksCount());
		assertEquals(0, tombstone.getDevicesCount());
		assertEquals("", restored.xidForLink("google", "google-deleted"));
		assertEquals("", restored.deviceOwner("cred-deleted").getXid());

		assertEquals(keptLive, afterRestart.getPeople(kept),
				"the unrelated person must come back field-identical");
		assertEquals(kept, restored.xidForLink("google", "google-kept"));
		assertEquals(kept, restored.deviceOwner("cred-kept").getXid());
		assertEquals(keptKey.publicJwk, afterRestart.getPeople(kept).getDevices(0).getPublicKey());

		// The old sign-in after the restart is a new person, not the tombstone revived.
		Kernel.Person again = restored.resolveOrCreate("google", "google-deleted").person();
		assertNotEquals(deleted, again.getXid());
		assertNotEquals(kept, again.getXid());
		assertEquals(tombstone, afterRestart.getPeople(deleted), "the tombstone is untouched");
	}

	/**
	 * A device token is the people tenant's token and nothing more. The retired
	 * {@code /people/<pid>} principal could be exchanged into any tenant its
	 * memberships named; a device token naming a tenant is refused like every
	 * token that is not a session credential — a tenant needs a live proof from
	 * that tenant's IdP.
	 */
	@Test
	void aDeviceTokenCannotBeExchangedIntoATenant() throws Exception {
		DeviceKey key = DeviceKey.generate("cred-iphone");
		enrol("google-sub-1", key);
		Tokenrequest.TokenMintResponse device = mintWithDeviceProof(key, "");

		ProtoException ex = assertThrows(ProtoException.class,
				() -> svc.mintToken(CALLER, Tokenrequest.TokenMintRequest.newBuilder()
						.setInputToken(device.getRefreshToken().getBase64())
						.setTenantNamespace(OPA_NAMESPACE)
						.build()));

		assertEquals(ProtoException.INVALID_ARGUMENT, ex.getCode());
		assertTrue(ex.getMessage().contains("tenant_namespace"), ex.getMessage());
	}

	/**
	 * {@code device} is a claim only kernel sets. An ordinary tenant IdP that
	 * puts one in its id_token has it stripped before OPA and before the token,
	 * so no relayed login can pass for a device token.
	 */
	@Test
	void aRelayedDeviceClaimNeverReachesTheToken() throws Exception {
		Struct claims = Struct.newBuilder()
				.putFields("origin_iss", Value.newBuilder().setStringValue("https://idp.acme.example").build())
				.putFields("origin_sub", Value.newBuilder().setStringValue("jody").build())
				.putFields(IdentityServiceImpl.CLAIM_DEVICE, Value.newBuilder().setStringValue("cred-forged").build())
				.build();
		io.grpc.Context ctx = io.grpc.Context.current()
				.withValue(ClusterServer.RAW_AUTH_TOKEN_KEY, delegateToken(IDP_DELEGATE_NAME));
		io.grpc.Context previous = ctx.attach();
		Tokenrequest.TokenMintResponse resp;
		try {
			resp = svc.mintUserToken(CALLER, Tokenrequest.MintUserTokenRequest.newBuilder()
					.setSubject("spiffe://" + TRUST_DOMAIN + "/tenants/acme/users/jody")
					.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
					.setClaims(claims)
					.build());
		} finally {
			ctx.detach(previous);
		}

		TokenWrapper refresh = TokenWrapper.parse(resp.getRefreshToken().getBase64());
		assertEquals(OPA_NAMESPACE, refresh.getNamespace());
		assertNull(refresh.getCustomField(IdentityServiceImpl.CLAIM_DEVICE));
	}

	// ------------------------------------------------------------------
	// Fixture
	// ------------------------------------------------------------------

	/** The ordinary refresh exchange: a token in, an access token out. */
	private Tokenrequest.TokenMintResponse exchange(String refreshToken) throws Exception {
		return svc.mintToken(CALLER, Tokenrequest.TokenMintRequest.newBuilder()
				.setInputToken(refreshToken)
				.build());
	}

	/** A person created by a Google login, with {@code key} enrolled as their device; returns the XID. */
	private String enrol(String googleSub, DeviceKey key) throws Exception {
		String xid = graph.resolveOrCreate("google", googleSub).person().getXid();
		graph.addDevice(xid, credential(key, "iPhone"));
		return xid;
	}

	private static Kernel.PersonalCredential credential(DeviceKey key, String label) {
		return Kernel.PersonalCredential.newBuilder()
				.setCredentialId(key.credentialId)
				.setPublicKey(key.publicJwk)
				.setLabel(label)
				.setCreatedAtMs(System.currentTimeMillis())
				.build();
	}

	private void setRevokedAt(String xid, long revokedAtMs) throws Exception {
		Kernel.Person.Builder b = principalMap.getPeople(xid).toBuilder();
		b.getDevicesBuilder(0).setRevokedAtMs(revokedAtMs);
		principalMap.putPeople(xid, b.build());
	}

	/** A MintUserToken call authenticated as the device broker, carrying a fresh device proof. */
	private Tokenrequest.TokenMintResponse mintWithDeviceProof(DeviceKey key, String subject)
			throws Exception {
		return mintWithDeviceProofAs(DELEGATE_NAME, key, subject);
	}

	private Tokenrequest.TokenMintResponse mintWithDeviceProofAs(String delegateName, DeviceKey key,
			String subject) throws Exception {
		io.grpc.Context ctx = io.grpc.Context.current()
				.withValue(ClusterServer.RAW_AUTH_TOKEN_KEY, delegateToken(delegateName));
		io.grpc.Context previous = ctx.attach();
		try {
			return svc.mintUserToken(CALLER, Tokenrequest.MintUserTokenRequest.newBuilder()
					.setSubject(subject)
					.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_DEVICE)
					.setProofToken(key.proof())
					.build());
		} finally {
			ctx.detach(previous);
		}
	}

	/** A cluster-signed S2S token naming the given service — a delegate or not. */
	private String delegateToken(String serviceName) {
		ImmutableKey signingKey = keyRotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519);
		long now = Instant.now().getEpochSecond();
		String subject = Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", serviceName);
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

	/**
	 * One device key: the Ed25519 pair a phone holds, the public half as the JWK
	 * kernel stores, and a freshly-signed proof JWT whose {@code kid} is the
	 * credential id. Built the same way {@link KeyRotator} builds kernel's own
	 * signing keys, because the proof has to verify through the same
	 * {@code ImmutableJwk} path.
	 */
	static final class DeviceKey {
		final String credentialId;
		private final PrivateKey privateKey;
		final JwkOuterClass.Jwk publicJwk;

		private DeviceKey(String credentialId, PrivateKey privateKey, JwkOuterClass.Jwk publicJwk) {
			this.credentialId = credentialId;
			this.privateKey = privateKey;
			this.publicJwk = publicJwk;
		}

		static DeviceKey generate(String credentialId) throws Exception {
			KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
			// Ed25519 X.509 encoding: the last 32 bytes are the raw public key.
			byte[] x509Encoded = pair.getPublic().getEncoded();
			byte[] rawPub = new byte[32];
			System.arraycopy(x509Encoded, x509Encoded.length - 32, rawPub, 0, 32);
			JwkOuterClass.Jwk jwk = JwkOuterClass.Jwk.newBuilder()
					.setKid(credentialId)
					.setKty(KeyOuterClass.KeyType.KEY_TYPE_OKP)
					.setAlg("EdDSA")
					.setCrv("Ed25519")
					.setUse(JwkOuterClass.JwkUseType.JWK_USE_TYPE_SIG)
					.setX(B64.encodeToString(rawPub))
					.setCreated(Instant.now().getEpochSecond())
					.build();
			return new DeviceKey(credentialId, pair.getPrivate(), jwk);
		}

		/**
		 * A fresh possession proof: a plain EdDSA JWT whose {@code kid} is the
		 * credential id.
		 *
		 * <p>Assembled by hand rather than through {@code TokenWrapper.create()},
		 * and that is the point twice over. A device is an iOS/Android app, not a
		 * kernel node, so the proof kernel has to accept is whatever a normal JWT
		 * library emits. And kernel's own TokenWrapper cannot produce this token at
		 * all: {@code sign()} refuses a token with no namespace claim, which a
		 * device's proof does not have — the proof asserts possession of a key,
		 * not membership of a namespace.
		 */
		String proof() throws Exception {
			long now = Instant.now().getEpochSecond();
			String header = "{\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":\"" + credentialId + "\"}";
			String payload = "{\"iss\":\"" + credentialId + "\",\"sub\":\"" + credentialId
					+ "\",\"aud\":\"kernel\",\"iat\":" + now + ",\"exp\":" + (now + 60)
					+ ",\"jti\":\"" + UUID.randomUUID() + "\"}";
			String signingInput = B64.encodeToString(header.getBytes(StandardCharsets.UTF_8))
					+ "." + B64.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
			Signature signer = Signature.getInstance("Ed25519");
			signer.initSign(privateKey);
			signer.update(signingInput.getBytes(StandardCharsets.UTF_8));
			return signingInput + "." + B64.encodeToString(signer.sign());
		}
	}

	/**
	 * Answers a TENANT namespace for every evaluation, on purpose: the device arm
	 * must ignore it. Entitlements still come from here — OPA remains the sole
	 * entitlement authority; it just does not name the subtree.
	 */
	private static class FakeOpaEvalGrpcClient extends OpaEvalGrpcClient {
		FakeOpaEvalGrpcClient() {
			super(UNUSABLE_CHANNEL, () -> "unused-token");
		}

		@Override
		public Userentitlements.EntitlementEvalResult evalEntitlement(
				Userentitlements.EntitlementEvalInput request) {
			return Userentitlements.EntitlementEvalResult.newBuilder()
					.setNamespace(OPA_NAMESPACE)
					.setTokenEntitlements(Entitlements.TokenEntitlements.newBuilder()
							.addGrants("KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG")
							.build())
					.build();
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
}
