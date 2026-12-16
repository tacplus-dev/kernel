// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.flock.Flock.DeleteReason;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;

/**
 * Link and device erasure on one people-table copy, conditional on the observed row.
 * Memberships and audit timestamps stay on a deleted XID, as in PrincipalState.
 */
final class PersonEntryErasure {
	static final int MAX_ATTEMPTS = 64;

	// Retry only cleanup of a committed deletion. Never replay an unlink or
	// account deletion against a newer row, or purge a merge redirect here.
	static void repairDeleted(PeopleMap people, String xid, FlockClock clock) {
		for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
			var current = people.getEntries(xid);
			var cleaned = cleanDeleted(current, clock);
			if (current.equals(cleaned) || people.replaceEntries(xid, current, cleaned)) {
				return;
			}
		}
		throw new ProtoException(ProtoException.ABORTED, "person kept changing during erasure");
	}

	static boolean isAccountDeletion(Kernel.PersonEntry row) {
		var reason = row.getDeleted().getReason();
		return reason == DeleteReason.DELETE_REASON_USER || reason == DeleteReason.DELETE_REASON_EXPIRED;
	}

	static Kernel.PersonEntry cleanDeleted(Kernel.PersonEntry row, FlockClock clock) {
		if (!isAccountDeletion(row)) {
			throw new ProtoException(ProtoException.FAILED_PRECONDITION, "expected a deleted person");
		}
		return removeCredentials(row, clock).build();
	}

	private PersonEntryErasure() {
	}

	static void unlink(PeopleMap people, Kernel.PersonEntry expected, Kernel.XidLink link, FlockClock clock) {
		replace(people, expected, unlink(expected, link, clock));
	}

	static void delete(PeopleMap people, Kernel.PersonEntry expected, DeleteReason reason, FlockClock clock) {
		replace(people, expected, delete(expected, reason, clock));
	}

	private static void replace(PeopleMap people, Kernel.PersonEntry expected, Kernel.PersonEntry updated) {
		if (!people.replaceEntries(expected.getXid(), expected, updated)) {
			throw new ProtoException(ProtoException.ABORTED, "person changed during erasure");
		}
	}

	static Kernel.PersonEntry unlink(Kernel.PersonEntry person, Kernel.XidLink link, FlockClock clock) {
		FlockHelpers.flockLivePersonEntry(person);
		if (person.getLinksList().stream().noneMatch(existing -> existing.getIdpId().equals(link.getIdpId())
				&& existing.getProviderSubject().equals(link.getProviderSubject()))) {
			throw new ProtoException(ProtoException.NOT_FOUND, "that sign-in is not linked to this account");
		}
		var entry = edit(person, clock);
		FlockHelpers.flockRemovePersonEntryLinks(entry, link, clock.now());
		FlockHelpers.flockPurgePersonEntryLinks(entry, link, clock.now());
		return entry.build();
	}

	static Kernel.PersonEntry delete(Kernel.PersonEntry person, DeleteReason reason, FlockClock clock) {
		FlockHelpers.flockLivePersonEntry(person);
		var entry = removeCredentials(person, clock);
		FlockHelpers.flockSetPersonEntryGeneration(entry, person.getGeneration() + 1, clock.now());
		FlockHelpers.flockMarkPersonEntry(entry, reason, clock.now());
		return entry.build();
	}

	// A late replica may carry credentials the deleting copy never observed.
	// Its dots can only be retired once the generated merge has included them.
	static Kernel.PersonEntry mergeCopies(Kernel.PersonEntry local, Kernel.PersonEntry remote, FlockClock clock) {
		var merged = FlockHelpers.flockMergePersonEntry(local, remote);
		var reason = merged.getDeleted().getReason();
		if (reason == DeleteReason.DELETE_REASON_MERGED
				&& (merged.getLinksCount() != 0 || merged.getDevicesCount() != 0)) {
			// The caller needs both original entries to transfer late credentials
			// to the survivor before purging the redirect again.
			throw new ProtoException(ProtoException.FAILED_PRECONDITION, "reconcile credentials with the merge survivor");
		}
		if (reason != DeleteReason.DELETE_REASON_USER && reason != DeleteReason.DELETE_REASON_EXPIRED) {
			return merged;
		}
		// Honor the mark immediately. If the remote clock is too far ahead,
		// the next merge can retire any late operations once it catches up.
		if (!clock.observe(merged.getWritten())) {
			return merged;
		}
		return removeCredentials(merged, clock).build();
	}

	static Kernel.PersonEntry redirect(Kernel.PersonEntry loser, FlockClock clock) {
		if (loser.getDeleted().getReason() != DeleteReason.DELETE_REASON_MERGED) {
			throw new ProtoException(ProtoException.FAILED_PRECONDITION, "expected a merge redirect");
		}
		return removeCredentials(loser, clock).build();
	}

	private static Kernel.PersonEntry.Builder removeCredentials(Kernel.PersonEntry person, FlockClock clock) {
		var entry = edit(person, clock);
		for (var link : person.getLinksList()) {
			FlockHelpers.flockRemovePersonEntryLinks(entry, link, clock.now());
		}
		for (var device : person.getDevicesList()) {
			FlockHelpers.flockRemovePersonEntryDevices(entry, device, clock.now());
		}
		// A remove alone retains the element's key and payload in flock_meta.
		// Purge the entire removed set, including earlier unlinks and devices.
		FlockHelpers.flockPurgeRemovedPersonEntryLinks(entry, clock.now());
		FlockHelpers.flockPurgeRemovedPersonEntryDevices(entry, clock.now());
		return entry;
	}

	private static Kernel.PersonEntry.Builder edit(Kernel.PersonEntry person, FlockClock clock) {
		if (!clock.observe(person.getWritten())) {
			throw new ProtoException(ProtoException.FAILED_PRECONDITION, "people entry is ahead of the local clock");
		}
		return person.toBuilder();
	}
}
