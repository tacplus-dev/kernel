// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.key.KeyOuterClass;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The one-time copy of kernel#2: a snapshot written before it holds the people
 * as {@code KernelDiskState.people} and their link index as
 * {@code identity_links} (seatrials' kernel holds a few). Booting it must put
 * every person into the people table as the graph reads them — same XID, same
 * links, memberships, devices, generation and sign-in, a tombstone still a
 * tombstone and a merged person still redirecting to its survivor — so no
 * login mints a second XID. The next snapshot carries the table and none of
 * the old rows.
 *
 * <p>Driven through the real boot entry point ({@code restorePeople}) and, for
 * the restart half, the real {@link IdentitySnapshot} over a temp dir.
 */
class PeopleTableCopyTest {

	private static final String ALICE = "a11ce0000000000000000000000000aa";
	private static final String BOB = "b0b00000000000000000000000000bbb";
	private static final String GONE = "dead0000000000000000000000000ddd";
	private static final String ORG = "/tenants/acme";
	private static final long T0 = 1_700_000_000_000L;

	private static Kernel.IdentityLink link(String idpId, String subject, long createdAtMs) {
		return Kernel.IdentityLink.newBuilder()
				.setIdpId(idpId).setProviderSubject(subject).setCreatedAtMs(createdAtMs).build();
	}

	private static Kernel.IdentityLinkRow index(Kernel.IdentityLink link, String xid) {
		String key = KernelIdentityGraph.linkKey(link.getIdpId(), link.getProviderSubject());
		return Kernel.IdentityLinkRow.newBuilder().setLinkKey(key).setXid(xid).build();
	}

	private static Kernel.PersonMembership membership(String namespace, long createdAtMs, long revokedAtMs) {
		return Kernel.PersonMembership.newBuilder()
				.setTenantNamespace(namespace).setCreatedAtMs(createdAtMs).setRevokedAtMs(revokedAtMs).build();
	}

	private static Kernel.PersonalCredential device(String id) {
		return Kernel.PersonalCredential.newBuilder()
				.setCredentialId(id)
				.setPublicKey(JwkOuterClass.Jwk.newBuilder()
						.setKid(id)
						.setKty(KeyOuterClass.KeyType.KEY_TYPE_OKP)
						.setAlg("EdDSA")
						.build())
				.setLabel("iPhone")
				.setPlatformSynced(true)
				.setCreatedAtMs(T0 + 50)
				.build();
	}

	private static final Kernel.IdentityLink ALICE_GOOGLE = link("google", "alice-g", T0);
	private static final Kernel.IdentityLink ALICE_APPLE = link("apple", "alice-a", T0 + 10);
	/** Bob's own sign-in, which Link moved onto Alice when Bob was merged into her. */
	private static final Kernel.IdentityLink BOB_GOOGLE = link("google", "bob-g", T0 + 20);

	/** Alice as a kernel before kernel#2 kept her: two links, Bob's too, an org, a device. */
	private static final Kernel.Person ALICE_ROW = Kernel.Person.newBuilder()
			.setXid(ALICE)
			.setCreatedAtMs(T0)
			.addLinks(ALICE_GOOGLE)
			.addLinks(ALICE_APPLE)
			.addLinks(BOB_GOOGLE)
			.addMemberships(membership(PeopleTenant.NAMESPACE, T0, 0))
			.addMemberships(membership(ORG, T0 + 30, T0 + 40))
			.setGeneration(3)
			.addDevices(device("cred-1"))
			.setLastSignedInAtMs(T0 + 60)
			.build();

	/** Bob, merged into Alice: his row keeps his link, the index binds it to her. */
	private static final Kernel.Person BOB_ROW = Kernel.Person.newBuilder()
			.setXid(BOB)
			.setCreatedAtMs(T0 + 20)
			.addLinks(BOB_GOOGLE)
			.addMemberships(membership(PeopleTenant.NAMESPACE, T0 + 20, 0))
			.setMergedIntoXid(ALICE)
			.build();

	/** A deleted account: its links revoked, its row kept so the XID is never reused. */
	private static final Kernel.Person GONE_ROW = Kernel.Person.newBuilder()
			.setXid(GONE)
			.setCreatedAtMs(T0 + 5)
			.addMemberships(membership(PeopleTenant.NAMESPACE, T0 + 5, 0))
			.setGeneration(1)
			.setDeletedAtMs(T0 + 7)
			.build();

	private static Kernel.KernelDiskState oldSnapshot() {
		return Kernel.KernelDiskState.newBuilder()
				.addPeople(ALICE_ROW)
				.addPeople(BOB_ROW)
				.addPeople(GONE_ROW)
				.addIdentityLinks(index(ALICE_GOOGLE, ALICE))
				.addIdentityLinks(index(ALICE_APPLE, ALICE))
				.addIdentityLinks(index(BOB_GOOGLE, ALICE))
				.build();
	}

	private static PeopleMap boot(Kernel.KernelDiskState snapshot) {
		PeopleMap people = new PeopleMap(new InMemoryManager());
		ClusterServer.restorePeople(snapshot, people);
		return people;
	}

	@Test
	void peopleMembershipLeadsWhenCreationTimesTie() {
		Kernel.PersonEntry person = Kernel.PersonEntry.newBuilder().setXid(ALICE)
				.addMemberships(Kernel.XidMembership.newBuilder().setTenantNamespace(ORG).setCreatedAtMs(T0))
				.addMemberships(Kernel.XidMembership.newBuilder()
						.setTenantNamespace(PeopleTenant.NAMESPACE).setCreatedAtMs(T0))
				.build();
		assertEquals(List.of(PeopleTenant.NAMESPACE, ORG), KernelIdentityGraph.view(person).getMembershipsList()
				.stream().map(Kernel.PersonMembership::getTenantNamespace).toList());
	}

	@Test
	void everyOldPersonIsInThePeopleTableAsTheGraphReadsThem() {
		PeopleMap people = boot(oldSnapshot());

		assertEquals(ALICE_ROW, PeopleTables.person(people, ALICE),
				"Alice comes across field-identical: links, memberships, device, generation, sign-in");
		assertEquals(Kernel.Person.newBuilder()
						.setXid(BOB)
						.setCreatedAtMs(T0 + 20)
						.addMemberships(membership(PeopleTenant.NAMESPACE, T0 + 20, 0))
						.setMergedIntoXid(ALICE)
						.build(),
				PeopleTables.person(people, BOB), "Bob still redirects to Alice, his link hers");
		assertEquals(GONE_ROW, PeopleTables.person(people, GONE), "a tombstone stays a tombstone");
	}

	@Test
	void everyOldLinkResolvesToItsXidAndNoLoginMintsASecondOne() throws Exception {
		PeopleMap people = boot(oldSnapshot());
		KernelIdentityGraph graph = new KernelIdentityGraph(people, () -> { }, () -> false);

		for (Kernel.IdentityLink link : List.of(ALICE_GOOGLE, ALICE_APPLE, BOB_GOOGLE)) {
			assertEquals(ALICE, graph.xidForLink(link.getIdpId(), link.getProviderSubject()));
			IdentityGraph.Resolved resolved = graph.resolveOrCreate(link.getIdpId(), link.getProviderSubject());
			assertEquals(ALICE, resolved.person().getXid());
			assertFalse(resolved.created(), "a copied link signs in to its person");
		}
		assertEquals(3, people.proto().getPeopleCount());
		String fresh = graph.resolveOrCreate("google", "someone-new").person().getXid();
		assertNotEquals(ALICE, fresh);
		assertEquals(4, people.proto().getPeopleCount());
	}

	/** The copy replays on every boot until the next snapshot: a person already in the table stays. */
	@Test
	void aPersonAlreadyInTheTableIsNotCopiedAgain() throws Exception {
		PeopleMap people = boot(oldSnapshot());
		KernelIdentityGraph graph = new KernelIdentityGraph(people, () -> { }, () -> false);
		graph.bumpGeneration(ALICE);
		Kernel.PersonEntry before = people.getPeople(ALICE);

		ClusterServer.restorePeople(oldSnapshot(), people);

		assertEquals(before, people.getPeople(ALICE), "the newer write is kept, not the old row");
		assertEquals(4, PeopleTables.person(people, ALICE).getGeneration());
	}

	@Test
	void olderTableSnapshotDoesNotOverwriteLivePerson() throws Exception {
		PeopleMap people = boot(oldSnapshot());
		Kernel.PersonEntry older = people.getPeople(ALICE);
		KernelIdentityGraph graph = new KernelIdentityGraph(people, () -> { }, () -> false);
		graph.bumpGeneration(ALICE);
		Kernel.PersonEntry current = people.getPeople(ALICE);

		ClusterServer.restorePeople(Kernel.KernelDiskState.newBuilder().addPersonEntries(older).build(), people);

		assertEquals(current, people.getPeople(ALICE));
	}

	/** A live link missing from the old lookup must not silently disappear. */
	@Test
	void migrationRejectsLiveLinkMissingFromIndex() {
		Kernel.IdentityLink stale = link("apple", "moved-on", T0 + 1);
		Kernel.KernelDiskState snapshot = Kernel.KernelDiskState.newBuilder()
				.addPeople(ALICE_ROW.toBuilder().clearLinks().addLinks(ALICE_GOOGLE).addLinks(stale))
				.addIdentityLinks(index(ALICE_GOOGLE, ALICE))
				.build();

		assertThrows(IllegalStateException.class, () -> boot(snapshot));
	}

	/**
	 * A merged person whose row still holds a device: the merge moves it to the
	 * survivor, which must not be refused as a device another person holds.
	 */
	@Test
	void aMergedPersonsDeviceMovesToItsSurvivor() {
		Kernel.KernelDiskState snapshot = oldSnapshot().toBuilder()
				.setPeople(1, BOB_ROW.toBuilder().addDevices(device("cred-bob")))
				.build();

		PeopleMap people = boot(snapshot);

		assertEquals(List.of("cred-1", "cred-bob"), PeopleTables.person(people, ALICE).getDevicesList().stream()
				.map(Kernel.PersonalCredential::getCredentialId).sorted().toList());
		assertEquals(ALICE, PeopleTables.person(people, BOB).getMergedIntoXid());
	}

	@Test
	void duplicateLiveLinkFailsClosedEvenAfterCachedLookup() throws Exception {
		PeopleMap people = boot(Kernel.KernelDiskState.newBuilder().addPeople(ALICE_ROW.toBuilder().clearLinks().addLinks(ALICE_GOOGLE))
				.addIdentityLinks(index(ALICE_GOOGLE, ALICE)).build());
		KernelIdentityGraph graph = new KernelIdentityGraph(people, () -> { }, () -> false);
		assertEquals(ALICE, graph.xidForLink("google", "alice-g"));
		PeopleMap other = boot(Kernel.KernelDiskState.newBuilder()
				.addPeople(ALICE_ROW.toBuilder().setXid(BOB).clearLinks().addLinks(ALICE_GOOGLE))
				.addIdentityLinks(index(ALICE_GOOGLE, BOB)).build());
		people.putPeople(BOB, other.getPeople(BOB));
		assertThrows(io.grpc.StatusRuntimeException.class, () -> graph.xidForLink("google", "alice-g"));
	}

	@Test
	void migrationRejectsIndexWithoutMatchingPersonLink() {
		Kernel.KernelDiskState snapshot = Kernel.KernelDiskState.newBuilder()
				.addPeople(ALICE_ROW.toBuilder().clearLinks())
				.addIdentityLinks(index(ALICE_GOOGLE, ALICE)).build();
		assertThrows(IllegalStateException.class, () -> boot(snapshot));
	}

	@Test
	void migrationRejectsMissingMergeSurvivor() {
		Kernel.KernelDiskState snapshot = Kernel.KernelDiskState.newBuilder().addPeople(BOB_ROW).build();
		assertThrows(IllegalStateException.class, () -> boot(snapshot));
	}

	@Test
	void migrationRefusesToReverseAnExistingMergeWhenLoserIsOlder() {
		Kernel.KernelDiskState snapshot = oldSnapshot().toBuilder()
				.setPeople(0, ALICE_ROW.toBuilder().setXid(BOB))
				.setPeople(1, BOB_ROW.toBuilder().setXid(ALICE).setCreatedAtMs(T0 - 1).setMergedIntoXid(BOB))
				.clearIdentityLinks()
				.build();

		assertThrows(IllegalStateException.class, () -> boot(snapshot));
	}

	@Test
	void equalTimeLegacyMergePreservesRecordedSurvivor() throws Exception {
		Kernel.Person survivor = ALICE_ROW.toBuilder().setXid(BOB).clearLinks().addLinks(ALICE_GOOGLE).build();
		Kernel.Person loser = BOB_ROW.toBuilder().setXid(ALICE).setCreatedAtMs(T0)
				.clearLinks().setMergedIntoXid(BOB).build();
		Kernel.KernelDiskState snapshot = Kernel.KernelDiskState.newBuilder()
				.addPeople(survivor).addPeople(loser).addIdentityLinks(index(ALICE_GOOGLE, BOB)).build();
		PeopleMap people = boot(snapshot);
		assertEquals(BOB, PeopleTables.person(people, ALICE).getMergedIntoXid());
		assertEquals(BOB, PeopleTables.xidForLink(people, "google", "alice-g"));
	}

	@Test
	void failedSurvivorWriteLeavesLoserLinkAvailable() throws Exception {
		class FailingPeopleMap extends PeopleMap {
			boolean fail;
			int writes;
			FailingPeopleMap() { super(new InMemoryManager()); }
			@Override public void putPeople(String xid, Kernel.PersonEntry person) {
				if (fail && ++writes == 2) throw new ProtoException(ProtoException.INTERNAL, "write failed");
				super.putPeople(xid, person);
			}
		}
		FailingPeopleMap people = new FailingPeopleMap();
		KernelIdentityGraph graph = new KernelIdentityGraph(people, () -> { }, () -> false);
		String first = graph.resolveOrCreate("google", "first").person().getXid();
		String second = graph.resolveOrCreate("google", "second").person().getXid();
		people.fail = true;
		assertThrows(IdentityServiceImpl.StatusException.class, () -> graph.mergePeople(first, second, person -> true));
		assertEquals(first, graph.xidForLink("google", "first"));
		assertEquals(second, graph.xidForLink("google", "second"));
	}


	private static class FailingPeopleMap extends PeopleMap {
		boolean fail;
		int writes;
		FailingPeopleMap() { super(new InMemoryManager()); }
		@Override public void putPeople(String xid, Kernel.PersonEntry person) {
			if (fail && ++writes == 2) throw new ProtoException(ProtoException.INTERNAL, "write failed");
			super.putPeople(xid, person);
		}
	}

	@Test
	void failedSecondMergeWriteKeepsEveryLoserIdentityResolvable() throws Exception {
		FailingPeopleMap people = new FailingPeopleMap();
		java.util.concurrent.atomic.AtomicLong time = new java.util.concurrent.atomic.AtomicLong(T0);
		KernelIdentityGraph graph = new KernelIdentityGraph(people, () -> { }, () -> false, time::getAndIncrement);
		String survivor = graph.resolveOrCreate("google", "first").person().getXid();
		String loser = graph.resolveOrCreate("google", "second").person().getXid();
		PeopleTables.write(people, loser, (entry, at) ->
				com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.flockAddPersonEntryLinks(
						entry, PeopleTables.link("apple", "second"), at));
		people.fail = true;
		assertThrows(IdentityServiceImpl.StatusException.class, () -> graph.mergePeople(survivor, loser, person -> true));
		assertFalse(KernelIdentityGraph.marked(people.getPeople(loser)));
		assertEquals(survivor, graph.resolveOrCreate("google", "first").person().getXid());
		assertEquals(survivor, graph.resolveOrCreate("google", "second").person().getXid());
		assertEquals(survivor, graph.resolveOrCreate("apple", "second").person().getXid());
	}

	@Test
	void interruptedMergeCanBeRepeated() throws Exception {
		FailingPeopleMap people = new FailingPeopleMap();
		java.util.concurrent.atomic.AtomicLong time = new java.util.concurrent.atomic.AtomicLong(T0);
		KernelIdentityGraph graph = new KernelIdentityGraph(people, () -> { }, () -> false, time::getAndIncrement);
		String survivor = graph.resolveOrCreate("google", "first").person().getXid();
		String loser = graph.resolveOrCreate("google", "second").person().getXid();
		people.fail = true;
		assertThrows(IdentityServiceImpl.StatusException.class, () -> graph.mergePeople(survivor, loser, person -> true));
		people.fail = false;
		assertEquals(survivor, graph.mergePeople(survivor, loser, person -> true).getXid());
		assertEquals(survivor, graph.xidForLink("google", "second"));
		assertEquals(survivor, graph.person(loser).getMergedIntoXid());
	}

	@Test
	void deviceOwnerFailsClosedWhenPeopleTableCannotBeRead() {
		PeopleMap people = new PeopleMap(new InMemoryManager()) {
			@Override
			public Kernel.PeopleState proto() {
				throw new ProtoException(ProtoException.INTERNAL, "people table unavailable");
			}
		};
		KernelIdentityGraph graph = new KernelIdentityGraph(people, () -> { }, () -> false);
		assertEquals(io.grpc.Status.Code.UNAVAILABLE,
				assertThrows(io.grpc.StatusRuntimeException.class, () -> graph.deviceOwner("credential"))
						.getStatus().getCode());
	}

	/**
	 * The restart half: the next snapshot carries the people table and none of
	 * the old rows, and booting it is the same people.
	 */
	@Test
	void failedPeopleReadKeepsTheLastSnapshot(@TempDir Path dir) throws Exception {
		PeopleMap copied = boot(oldSnapshot());
		IdentitySnapshot good = new IdentitySnapshot(dir.toString(), null, null, null, null, null, null, copied::proto);
		good.save();
		Kernel.KernelDiskState before = good.load();
		IdentitySnapshot failing = new IdentitySnapshot(dir.toString(), null, null, null, null, null, null,
				() -> { throw new IllegalStateException("people unavailable"); });
		assertThrows(IllegalStateException.class, failing::save);
		assertEquals(before, good.load());
	}

	@Test
	void theNextSnapshotCarriesTheTableAndNoOldRows(@TempDir Path dir) throws Exception {
		PeopleMap copied = boot(oldSnapshot());

		IdentitySnapshot persistence = new IdentitySnapshot(
				dir.toString(), null, null, null, null, null, null, copied::proto);
		persistence.save();
		Kernel.KernelDiskState written = persistence.load();

		assertEquals(0, written.getPeopleCount());
		assertEquals(0, written.getIdentityLinksCount());
		assertEquals(3, written.getPersonEntriesCount());
		PeopleMap afterRestart = boot(written);
		for (String xid : List.of(ALICE, BOB, GONE)) {
			assertEquals(copied.getPeople(xid), afterRestart.getPeople(xid), xid);
		}
		assertEquals(ALICE, PeopleTables.xidForLink(afterRestart, "google", "bob-g"));
	}
}
