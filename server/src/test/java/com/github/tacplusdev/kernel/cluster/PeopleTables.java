// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.flock.Flock;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.UnaryOperator;

/**
 * The tests' reads and writes of the people table (kernel#2), as kernel makes
 * them: a read is the {@link KernelIdentityGraph}'s view of an entry, and a
 * write goes through the generated writers, stamped by a clock past the
 * entry's last write.
 */
final class PeopleTables {

	private static final FlockClock CLOCK = new FlockClock("test", System::currentTimeMillis);

	private PeopleTables() {
	}

	/** The person with this XID, as the graph reads it, or the default instance. */
	static Kernel.Person person(PeopleMap people, String xid) {
		return KernelIdentityGraph.view(people.getPeople(xid));
	}

	/** The XID a link resolves to, or {@code ""}. */
	static String xidForLink(PeopleMap people, String idpId, String providerSubject) {
		return new KernelIdentityGraph(people, () -> { }, () -> false).xidForLink(idpId, providerSubject);
	}

	/** The person a link resolves to, or the default instance. */
	static Kernel.Person byLink(PeopleMap people, String idpId, String providerSubject) {
		return person(people, xidForLink(people, idpId, providerSubject));
	}

	/** Every person in the table, live or marked. */
	static List<Kernel.Person> people(PeopleMap people) {
		List<Kernel.Person> out = new ArrayList<>();
		for (Kernel.PersonEntry entry : people.proto().getPeopleList()) {
			out.add(KernelIdentityGraph.view(entry));
		}
		return out;
	}

	/** How many links the table's live people hold. */
	static int linkCount(PeopleMap people) {
		int links = 0;
		for (Kernel.PersonEntry entry : people.proto().getPeopleList()) {
			if (!KernelIdentityGraph.marked(entry)) {
				links += entry.getLinksCount();
			}
		}
		return links;
	}

	/** One write of the person's entry, through the generated writers. */
	static void write(PeopleMap people, String xid, BiConsumer<Kernel.PersonEntry.Builder, Flock.Hlc> write) {
		Kernel.PersonEntry entry = people.getPeople(xid);
		Kernel.PersonEntry.Builder b = entry.toBuilder();
		Flock.Hlc at;
		synchronized (CLOCK) {
			CLOCK.observe(entry.getWritten());
			at = CLOCK.now();
		}
		write.accept(b, at);
		people.putPeople(xid, b.build());
	}

	/** A raw edit of the stored entry: a row as a kernel of another version left it. */
	static void edit(PeopleMap people, String xid, UnaryOperator<Kernel.PersonEntry.Builder> edit) {
		people.putPeople(xid, edit.apply(people.getPeople(xid).toBuilder()).build());
	}

	/** The link element of a set write. */
	static Kernel.XidLink link(String idpId, String providerSubject) {
		return Kernel.XidLink.newBuilder().setIdpId(idpId).setProviderSubject(providerSubject).build();
	}
}
