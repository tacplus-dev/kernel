// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.flock.Flock.DeleteReason;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import com.google.protobuf.ByteString;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PersonEntryRepairTest {
	private final FlockClock local = new FlockClock("here", () -> 100L);
	private final FlockClock future = new FlockClock("there", () -> 86_400_000L);
	private final FlockClock ready = new FlockClock("here", () -> 86_400_010L);

	private Kernel.PersonEntry deferred(DeleteReason reason) {
		var original = FlockHelpers.flockNewPersonEntry("x", local.now());
		var late = original.toBuilder();
		FlockHelpers.flockAddPersonEntryLinks(late, Kernel.XidLink.newBuilder()
				.setIdpId("apple").setProviderSubject("removed-link").build(), local.now());
		FlockHelpers.flockAddPersonEntryDevices(late, Kernel.XidDevice.newBuilder()
				.setCredentialId("removed-id").setPublicKey(ByteString.copyFromUtf8("removed-key"))
				.setLabel("removed-label").build(), local.now());
		var deleted = PersonEntryErasure.delete(original, reason, future);
		return PersonEntryErasure.mergeCopies(late.build(), deleted, local);
	}

	@Test
	void retriesAgainstTheNewerEntry() {
		var before = deferred(DeleteReason.DELETE_REASON_USER);
		var concurrent = before.toBuilder();
		FlockHelpers.flockSetPersonEntryGeneration(concurrent, 8, future.now());
		var people = new PeopleMap(new InMemoryManager()) {
			int attempts;
			@Override
			public boolean replaceEntries(String key, Kernel.PersonEntry expected, Kernel.PersonEntry update) {
				if (++attempts == 1) assertTrue(super.replaceEntries(key, expected, concurrent.build()));
				return super.replaceEntries(key, expected, update);
			}
		};
		people.putEntries("x", before);
		PersonEntryErasure.repairDeleted(people, "x", ready);
		var after = people.getEntries("x");
		assertEquals(2, people.attempts);
		assertEquals(8, after.getGeneration());
		assertEquals(before.getDeleted(), after.getDeleted());
		assertEquals(0, after.getLinksCount());
		assertEquals(0, after.getDevicesCount());
		PersonEntryErasure.repairDeleted(people, "x", ready);
		assertEquals(2, people.attempts);
	}

	@Test
	void conflictsAreBounded() {
		var people = new PeopleMap(new InMemoryManager()) {
			int attempts;
			@Override
			public boolean replaceEntries(String key, Kernel.PersonEntry expected, Kernel.PersonEntry update) {
				assertTrue(++attempts <= PersonEntryErasure.MAX_ATTEMPTS);
				return false;
			}
		};
		var before = deferred(DeleteReason.DELETE_REASON_EXPIRED);
		people.putEntries("x", before);
		var failure = assertThrows(ProtoException.class, () -> PersonEntryErasure.repairDeleted(people, "x", ready));
		assertEquals(ProtoException.ABORTED, failure.getCode());
		assertEquals(PersonEntryErasure.MAX_ATTEMPTS, people.attempts);
		assertEquals(before, people.getEntries("x"));
	}

	@Test
	void skewDoesNotReportErasureUntilTheClockCatchesUp() {
		var people = new PeopleMap(new InMemoryManager());
		var before = deferred(DeleteReason.DELETE_REASON_EXPIRED);
		people.putEntries("x", before);
		var failure = assertThrows(ProtoException.class, () -> PersonEntryErasure.repairDeleted(people, "x", local));
		assertEquals(ProtoException.FAILED_PRECONDITION, failure.getCode());
		assertEquals(before, people.getEntries("x"));
		PersonEntryErasure.repairDeleted(people, "x", ready);
		assertEquals(0, people.getEntries("x").getDevicesCount());
	}

	@Test
	void neverRepairsAnActivePersonOrRedirect() {
		var people = new PeopleMap(new InMemoryManager());
		var a = FlockHelpers.flockNewPersonEntry("a", local.now());
		var b = FlockHelpers.flockNewPersonEntry("b", local.now());
		var merged = FlockHelpers.flockMergeEntriesPersonEntry(a, b, local.now());
		for (var entry : java.util.List.of(merged.survivor(), merged.loser())) {
			people.putEntries(entry.getXid(), entry);
			var failure = assertThrows(ProtoException.class,
					() -> PersonEntryErasure.repairDeleted(people, entry.getXid(), ready));
			assertEquals(ProtoException.FAILED_PRECONDITION, failure.getCode());
			assertEquals(entry, people.getEntries(entry.getXid()));
		}
	}
}
