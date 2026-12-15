// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.graphs.hazelcast.HazelcastManager;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.flock.Flock.DeleteReason;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleStateServiceServer;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalStateServiceServer;
import com.google.protobuf.ByteString;
import com.hazelcast.core.Hazelcast;
import com.hazelcast.core.HazelcastInstance;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PersonEntryErasureTest {
	private final FlockClock clock = new FlockClock("local", () -> 100L);
	private final Kernel.XidLink link = Kernel.XidLink.newBuilder()
			.setIdpId("google").setProviderSubject("removed-subject").build();
	private final Kernel.XidDevice device = Kernel.XidDevice.newBuilder()
			.setCredentialId("removed-credential").setLabel("removed-label")
			.setPublicKey(ByteString.copyFromUtf8("removed-key")).build();

	private Kernel.PersonEntry person() {
		var entry = FlockHelpers.flockNewPersonEntry("person", clock.now()).toBuilder();
		FlockHelpers.flockAddPersonEntryLinks(entry, link, clock.now());
		FlockHelpers.flockAddPersonEntryDevices(entry, device, clock.now());
		return entry.build();
	}

	private static String stored(Kernel.PersonEntry person) {
		return new String(Kernel.PeopleState.newBuilder().addEntries(person).build().toByteArray(),
				StandardCharsets.ISO_8859_1);
	}

	private static void assertErased(Kernel.PersonEntry person) {
		assertEquals(0, person.getLinksCount());
		assertEquals(0, person.getDevicesCount());
		assertFalse(stored(person).contains("removed-"));
		for (String field : List.of("links", "devices")) {
			assertTrue(person.getFlockMeta().getSetsList().stream()
					.anyMatch(s -> s.getPath().equals(field) && s.getPurgedCount() > 0));
		}
	}

	@Test
	void peopleMapStaysLocalWhilePrincipalStateRemainsRegistered() {
		var manager = new InMemoryManager();
		var people = new PeopleStateServiceServer(manager);
		var principal = new PrincipalStateServiceServer(manager);
		try {
			var existing = principal.bindService();
			assertEquals(List.of(existing), ClusterServer.networkStateServices(List.of(existing, people.bindService())));
		} finally {
			principal.close();
			people.close();
		}
	}

	@Test
	void deletionAndAgeingPurgeLiveAndPreviouslyRemovedElements() {
		for (var reason : List.of(DeleteReason.DELETE_REASON_USER, DeleteReason.DELETE_REASON_EXPIRED)) {
			var before = person().toBuilder();
			var old = link.toBuilder().setProviderSubject("removed-earlier").build();
			FlockHelpers.flockAddPersonEntryLinks(before, old, clock.now());
			FlockHelpers.flockRemovePersonEntryLinks(before, old, clock.now());
			assertTrue(stored(before.build()).contains("removed-earlier"));
			assertTrue(stored(before.build()).contains("removed-key"));
			var deleted = PersonEntryErasure.delete(before.build(), reason, clock);
			assertEquals(reason, deleted.getDeleted().getReason());
			assertEquals(1, deleted.getGeneration());
			assertThrows(ProtoException.class, () -> FlockHelpers.flockLivePersonEntry(deleted));
			assertErased(deleted);
			assertErased(FlockHelpers.flockMergePersonEntry(before.build(), deleted));
			assertErased(FlockHelpers.flockMergePersonEntry(deleted, before.build()));
		}
	}

	@Test
	void unlinkOnlyPurgesTheChosenIdentityEvenAfterALateUpdate() {
		var before = person().toBuilder();
		var keep = link.toBuilder().setProviderSubject("keep-me").build();
		FlockHelpers.flockAddPersonEntryLinks(before, keep, clock.now());
		var updated = PersonEntryErasure.unlink(before.build(), link, clock);
		var remote = new FlockClock("remote", () -> 200L);
		FlockHelpers.flockAddPersonEntryLinks(before, link.toBuilder().setCreatedAtMs(200).build(), remote.now());
		var merged = FlockHelpers.flockMergePersonEntry(updated, before.build());
		assertEquals(List.of(keep), merged.getLinksList());
		assertEquals(List.of(device), merged.getDevicesList());
		assertFalse(stored(merged).contains("removed-subject"));
		assertEquals(merged, FlockHelpers.flockMergePersonEntry(before.build(), updated));
	}

	@Test
	void conditionalUnlinkPreservesDeviceAndRejectsStaleDeletion() {
		var people = new PeopleMap(new InMemoryManager());
		var before = person();
		var xid = before.getXid();
		people.putEntries(xid, before);
		PersonEntryErasure.unlink(people, before, link, clock);
		var after = people.getEntries(xid);
		assertFalse(stored(after).contains("removed-subject"));
		assertEquals(List.of(device), after.getDevicesList());

		var stale = assertThrows(ProtoException.class, () ->
				PersonEntryErasure.delete(people, before, DeleteReason.DELETE_REASON_USER, clock));
		assertEquals(ProtoException.ABORTED, stale.getCode());
		assertEquals(after, people.getEntries(xid));

		PersonEntryErasure.delete(people, after, DeleteReason.DELETE_REASON_USER, clock);
		assertErased(people.getEntries(xid));
		assertEquals(after.getGeneration() + 1, people.getEntries(xid).getGeneration());
	}

	@Test
	void staleUnlinkCannotResurrectAnAccountAgedOutByAnotherMember() throws Exception {
		var members = new ArrayList<HazelcastInstance>();
		var cluster = "people-erase-" + UUID.randomUUID();
		int[] ports = {HazelcastTestMembers.freePort(), HazelcastTestMembers.freePort()};
		try {
			for (int port : ports) {
				members.add(Hazelcast.newHazelcastInstance(HazelcastTestMembers.hazelcastConfig(cluster, port, ports)));
			}
			HazelcastTestMembers.awaitPartitionsOnEveryMember(members);
			var a = new PeopleMap(new HazelcastManager(members.get(0)));
			var b = new PeopleMap(new HazelcastManager(members.get(1)));
			var before = person();
			var xid = before.getXid();
			a.putEntries(xid, before);
			var stale = b.getEntries(xid);
			PersonEntryErasure.delete(a, before, DeleteReason.DELETE_REASON_EXPIRED, new FlockClock("a", () -> 110L));
			var failure = assertThrows(ProtoException.class, () -> PersonEntryErasure.unlink(b, stale, link, new FlockClock("b", () -> 120L)));
			assertEquals(ProtoException.ABORTED, failure.getCode());
			var deleted = b.getEntries(xid);
			assertEquals(DeleteReason.DELETE_REASON_EXPIRED, deleted.getDeleted().getReason());
			assertEquals(a.getEntries(xid), deleted);
			assertErased(deleted);
		} finally {
			for (var member : members) member.getLifecycleService().terminate();
		}
	}

	@Test
	void generatedMapStoresOnlyThePurgedTombstoneAndRefusesAStaleWrite() {
		var map = new PeopleMap(new InMemoryManager());
		var original = person();
		String xid = original.getXid();
		map.putEntries(xid, original);
		assertTrue(stored(map.getEntries(xid)).contains("removed-key"));
		var deleted = PersonEntryErasure.delete(map.getEntries(xid), DeleteReason.DELETE_REASON_USER, clock);
		assertTrue(map.replaceEntries(xid, original, deleted));
		assertFalse(map.replaceEntries(xid, original, original));
		assertErased(map.proto().getEntries(0));
		assertThrows(ProtoException.class, () -> PersonEntryErasure.unlink(deleted, link, clock));
		assertThrows(ProtoException.class, () -> PersonEntryErasure.redirect(original, clock));
	}

	@Test
	void clockSkewDefersErasureRatherThanWritingAnOlderStamp() {
		var future = new FlockClock("future", () -> 86_400_000L);
		var remote = FlockHelpers.flockNewPersonEntry("remote", future.now()).toBuilder();
		FlockHelpers.flockAddPersonEntryLinks(remote, link, future.now());
		var failure = assertThrows(ProtoException.class, () -> PersonEntryErasure.unlink(remote.build(), link, clock));
		assertEquals(ProtoException.FAILED_PRECONDITION, failure.getCode());
	}

	@Test
	void unseenRemoteCredentialsCannotOutliveTheDeletionMark() {
		var original = person();
		var remote = original.toBuilder();
		var other = new FlockClock("other", () -> 200L);
		FlockHelpers.flockAddPersonEntryLinks(remote, link.toBuilder().setProviderSubject("removed-late").build(), other.now());
		FlockHelpers.flockAddPersonEntryDevices(remote, device.toBuilder().setCredentialId("removed-extra").build(), other.now());
		var deleted = PersonEntryErasure.delete(original, DeleteReason.DELETE_REASON_USER, clock);
		var repaired = PersonEntryErasure.mergeCopies(deleted, remote.build(), clock);
		assertErased(repaired);
		assertEquals(deleted.getDeleted(), repaired.getDeleted());
		assertErased(PersonEntryErasure.mergeCopies(remote.build(), deleted, clock));
		assertEquals(repaired, PersonEntryErasure.mergeCopies(repaired, remote.build(), clock));
	}

	@Test
	void concurrentMergeCannotReintroduceCredentialsOnADeletedSurvivor() {
		var survivor = FlockHelpers.flockNewPersonEntry("survivor", clock.now());
		var merged = FlockHelpers.flockMergeEntriesPersonEntry(survivor, person(), clock.now());
		var deleted = PersonEntryErasure.delete(survivor, DeleteReason.DELETE_REASON_EXPIRED, clock);
		assertErased(PersonEntryErasure.mergeCopies(merged.survivor(), deleted, clock));
		assertErased(PersonEntryErasure.mergeCopies(deleted, merged.survivor(), clock));
	}

	@Test
	void invalidDeleteReasonsAreRejected() {
		for (var reason : List.of(DeleteReason.DELETE_REASON_UNSPECIFIED, DeleteReason.DELETE_REASON_MERGED)) {
			var failure = assertThrows(ProtoException.class, () -> PersonEntryErasure.delete(person(), reason, clock));
			assertEquals(ProtoException.INVALID_ARGUMENT, failure.getCode());
		}
	}

	@Test
	void unlinkRequiresAnExistingIdentity() {
		var missing = link.toBuilder().setProviderSubject("never-linked").build();
		var failure = assertThrows(ProtoException.class, () -> PersonEntryErasure.unlink(person(), missing, clock));
		assertEquals(ProtoException.NOT_FOUND, failure.getCode());
	}

	@Test
	void freshRelinkSurvivesAfterUnlinkByIdentity() {
		var before = person();
		var fresh = link.toBuilder().setCreatedAtMs(55).build();
		var after = PersonEntryErasure.unlink(before, fresh, clock).toBuilder();
		assertEquals(0, after.getLinksCount());
		FlockHelpers.flockAddPersonEntryLinks(after, fresh, clock.now());
		assertEquals(List.of(fresh), FlockHelpers.flockMergePersonEntry(before, after.build()).getLinksList());
		assertEquals(List.of(fresh), FlockHelpers.flockMergePersonEntry(after.build(), before).getLinksList());
	}

	@Test
	void redirectKeepsALateLinkForTransferToTheSurvivor() {
		var survivor = FlockHelpers.flockNewPersonEntry("survivor", clock.now());
		var loser = person();
		var merged = FlockHelpers.flockMergeEntriesPersonEntry(survivor, loser, clock.now());
		var redirect = PersonEntryErasure.redirect(merged.loser(), clock);
		var remote = loser.toBuilder();
		var extra = link.toBuilder().setProviderSubject("late").build();
		FlockHelpers.flockAddPersonEntryLinks(remote, extra, new FlockClock("remote", () -> 200L).now());
		var refused = assertThrows(ProtoException.class,
				() -> PersonEntryErasure.mergeCopies(redirect, remote.build(), clock));
		assertEquals(ProtoException.FAILED_PRECONDITION, refused.getCode());
		var transferred = FlockHelpers.flockMergeEntriesPersonEntry(merged.survivor(), remote.build(), clock.now());
		assertTrue(transferred.survivor().getLinksList().containsAll(List.of(link, extra)));
		assertEquals(List.of(device), transferred.survivor().getDevicesList());
		assertEquals(0, PersonEntryErasure.redirect(transferred.loser(), clock).getLinksCount());
	}

	@Test
	void clockSkewDoesNotDelayTheDeletionMark() {
		var original = person();
		var farAhead = new FlockClock("future", () -> 86_400_000L);
		var deleted = PersonEntryErasure.delete(original, DeleteReason.DELETE_REASON_USER, farAhead);
		var merged = PersonEntryErasure.mergeCopies(original, deleted, clock);
		assertEquals(deleted.getDeleted(), merged.getDeleted());
		assertThrows(ProtoException.class, () -> FlockHelpers.flockLivePersonEntry(merged));
	}

	@Test
	void explicitRetryPurgesLateCredentialsAfterClockCatchUp() {
		var original = FlockHelpers.flockNewPersonEntry("winner", clock.now());
		var late = original.toBuilder();
		FlockHelpers.flockAddPersonEntryLinks(late, link, clock.now());
		FlockHelpers.flockAddPersonEntryDevices(late, device, clock.now());
		var future = new FlockClock("future", () -> 86_400_000L);
		var mark = PersonEntryErasure.delete(original, DeleteReason.DELETE_REASON_USER, future);
		var deferred = PersonEntryErasure.mergeCopies(late.build(), mark, clock);
		assertEquals(mark.getDeleted(), deferred.getDeleted());
		assertEquals(1, deferred.getLinksCount());
		assertEquals(1, deferred.getDevicesCount());
		var caughtUp = new FlockClock("local", () -> 86_400_010L);
		assertErased(PersonEntryErasure.mergeCopies(deferred, deferred, caughtUp));
	}

	@Test
	void mergeRedirectCannotKeepASecondCopy() {
		var survivor = FlockHelpers.flockNewPersonEntry("survivor", clock.now());
		var losing = person();
		var merged = FlockHelpers.flockMergeEntriesPersonEntry(survivor, losing, clock.now());
		var redirect = PersonEntryErasure.redirect(merged.loser(), clock);
		assertEquals(merged.loser().getDeleted(), redirect.getDeleted());
		assertErased(FlockHelpers.flockMergePersonEntry(redirect, losing));
		assertErased(FlockHelpers.flockMergePersonEntry(losing, redirect));
		assertEquals(List.of(link), merged.survivor().getLinksList());
		assertEquals(List.of(device), merged.survivor().getDevicesList());
	}
}
