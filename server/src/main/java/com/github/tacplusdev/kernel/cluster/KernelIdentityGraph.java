// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.cluster.IdentityServiceImpl.StatusException;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockEntries;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.flock.Flock;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;

import com.google.protobuf.InvalidProtocolBufferException;
import io.grpc.Status;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.function.Predicate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The {@link IdentityGraph} on the people table: kernel's {@code PeopleState}
 * root (kernel#2), a flock root whose entries, {@code PersonEntry}, merge by
 * the rules the proto names. Every write goes through the tacplus-generated
 * {@link FlockHelpers} (its writers, its two-entry merge, its deletion marks
 * and its unique check), so none of the merge logic is kernel's; this class
 * reads each entry as the {@link Kernel.Person} its callers know, and is the
 * only code that touches the root. The identity snapshot makes it durable.
 *
 * <p>Writes are serialized on one node-local lock, like the other guards in
 * kernel that want a cluster lock and have none: two concurrent first logins
 * for one link must not mint two XIDs. The link lookup every login and every
 * mint makes is a node-local cache of the table's live links, each hit checked
 * against the person it names, so a link moved or removed elsewhere is never
 * served stale.
 */
final class KernelIdentityGraph implements IdentityGraph {

	private static final Logger logger = LoggerFactory.getLogger(KernelIdentityGraph.class);

	/**
	 * Cap on {@code PeopleState.people}, matching the proto's
	 * {@code assert_max_size}: a table grown past the bound fails validation
	 * on the way into the disk snapshot, so every later write would be lost
	 * rather than the one that overflowed.
	 */
	private static final int MAX_PEOPLE = 65536;

	/** Cap on one person's devices, matching {@code PersonEntry.devices}'s {@code assert_max_size}. */
	private static final int MAX_DEVICES_PER_PERSON = 16;

	/** Separates the two halves of a link key; neither half may contain it. */
	private static final String LINK_KEY_SEPARATOR = "|";

	private static final SecureRandom XID_RANDOM = new SecureRandom();

	/**
	 * How stale {@code Person.last_signed_in_at_ms} may get before a sign-in
	 * rewrites it. XID ageing counts in days, so an hour costs it nothing and
	 * spares the identity snapshot a write on every login.
	 */
	static final long SIGN_IN_RECORD_GRANULARITY_MS = 3_600_000L;

	private final PeopleMap peopleMap;
	private final Runnable persist;
	private final BooleanSupplier signupsPaused;
	private final LongSupplier clock;
	private final FlockClock flockClock;
	private final Object lock = new Object();
	/** Link key to the XID it was last seen live on; a hint, checked on every read. */
	private final Map<String, String> linkIndex = new ConcurrentHashMap<>();

	/**
	 * @param peopleMap     kernel's people table (PeopleState)
	 * @param persist       makes a write durable (the identity snapshot)
	 * @param signupsPaused the sign-ups kill switch, read on every create
	 */
	KernelIdentityGraph(PeopleMap peopleMap, Runnable persist, BooleanSupplier signupsPaused) {
		this(peopleMap, persist, signupsPaused, System::currentTimeMillis);
	}

	/** As above, with the clock every recorded time is read from (epoch ms). */
	KernelIdentityGraph(PeopleMap peopleMap, Runnable persist, BooleanSupplier signupsPaused,
			LongSupplier clock) {
		this.peopleMap = peopleMap;
		this.persist = persist;
		this.signupsPaused = signupsPaused;
		this.clock = clock;
		this.flockClock = new FlockClock(copyName(), clock);
	}

	/** The link index key: {@code <idp_id>|<provider_subject>}. */
	static String linkKey(String idpId, String providerSubject) {
		return idpId + LINK_KEY_SEPARATOR + providerSubject;
	}

	@Override
	public Resolved resolveOrCreate(String idpId, String providerSubject) throws StatusException {
		synchronized (lock) {
			String bound = xidForLink(idpId, providerSubject);
			if (!bound.isEmpty()) {
				Kernel.PersonEntry existing = peopleMap.getPeople(bound);
				if (marked(existing) || existing.getDisabledAtMs() != 0) {
					throw new StatusException(Status.PERMISSION_DENIED, "person is disabled");
				}
				long nowMs = clock.getAsLong();
				if (nowMs - existing.getLastSignedInAtMs() < SIGN_IN_RECORD_GRANULARITY_MS) {
					return new Resolved(view(existing), false);
				}
				Kernel.PersonEntry.Builder signedIn = existing.toBuilder();
				FlockHelpers.flockSetPersonEntryLastSignedInAtMs(signedIn, nowMs, stamp(existing));
				return new Resolved(view(put(signedIn, "sign-in time")), false);
			}
			// The sign-ups kill switch refuses the create half only: everyone with a
			// row signed in above, and a link kernel has never seen mints nothing.
			if (signupsPaused.getAsBoolean()) {
				throw new StatusException(Status.PERMISSION_DENIED, "sign-ups are paused: no new person is created");
			}
			if (people().size() >= MAX_PEOPLE) {
				throw new StatusException(Status.RESOURCE_EXHAUSTED, "people registry is full");
			}
			String xid = newXid();
			while (!peopleMap.getPeople(xid).getXid().isEmpty()) {
				// Never reused: a collision, however unlikely, must not land on an
				// existing person.
				xid = newXid();
			}
			// The person is created with its first link and its people membership:
			// both added at the creation stamp, which is what lets the unique check
			// tell a partition's two first logins from a takeover.
			Flock.Hlc created = flockClock.now();
			Kernel.PersonEntry.Builder person = FlockHelpers.flockNewPersonEntry(xid, created).toBuilder();
			FlockHelpers.flockSetPersonEntryCreatedAtMs(person, created.getWallMs(), created);
			FlockHelpers.flockSetPersonEntryLastSignedInAtMs(person, created.getWallMs(), created);
			FlockHelpers.flockAddPersonEntryLinks(person, Kernel.XidLink.newBuilder()
					.setIdpId(idpId)
					.setProviderSubject(providerSubject)
					.setCreatedAtMs(created.getWallMs())
					.build(), created);
			FlockHelpers.flockAddPersonEntryMemberships(person, Kernel.XidMembership.newBuilder()
					.setTenantNamespace(PeopleTenant.NAMESPACE)
					.setCreatedAtMs(created.getWallMs())
					.build(), created);
			Kernel.PersonEntry written = put(person, "person");
			logger.info("Created person: xid={} idp_id={}", xid, idpId);
			return new Resolved(view(written), true);
		}
	}

	@Override
	public Kernel.Person addMembership(String xid, String tenantNamespace) throws StatusException {
		synchronized (lock) {
			Kernel.PersonEntry person = requirePerson(xid);
			for (Kernel.XidMembership membership : person.getMembershipsList()) {
				if (tenantNamespace.equals(membership.getTenantNamespace())) {
					if (membership.getRevokedAtMs() != 0) {
						throw new StatusException(Status.PERMISSION_DENIED,
								"membership of " + tenantNamespace + " is revoked");
					}
					return view(person);
				}
			}
			Kernel.PersonEntry.Builder updated = person.toBuilder();
			FlockHelpers.flockAddPersonEntryMemberships(updated, Kernel.XidMembership.newBuilder()
					.setTenantNamespace(tenantNamespace)
					.setCreatedAtMs(clock.getAsLong())
					.build(), stamp(person));
			Kernel.PersonEntry written = put(updated, "membership");
			logger.info("Recorded membership: xid={} tenant={}", xid, tenantNamespace);
			return view(written);
		}
	}

	@Override
	public int removeTenantMemberships(String tenantNamespace) throws StatusException {
		synchronized (lock) {
			List<Kernel.PersonEntry.Builder> updated = new ArrayList<>();
			for (Kernel.PersonEntry person : people()) {
				Kernel.PersonEntry.Builder kept = null;
				for (Kernel.XidMembership membership : person.getMembershipsList()) {
					if (TenantIds.isWithin(membership.getTenantNamespace(), tenantNamespace)) {
						if (kept == null) {
							kept = person.toBuilder();
						}
						FlockHelpers.flockRemovePersonEntryMemberships(kept, membership, stamp(kept.build()));
					}
				}
				if (kept != null) {
					updated.add(kept);
				}
			}
			if (updated.isEmpty()) {
				return 0;
			}
			for (Kernel.PersonEntry.Builder person : updated) {
				putQuietly(person, "membership removal");
			}
			persist.run();
			logger.info("Removed the memberships of deleted tenant {} from {} person(s)",
					tenantNamespace, updated.size());
			return updated.size();
		}
	}

	@Override
	public Kernel.Person person(String xid) {
		return view(peopleMap.getPeople(xid));
	}

	@Override
	public String xidForLink(String idpId, String providerSubject) {
		String key = linkKey(idpId, providerSubject);
		String hint = linkIndex.get(key);
		if (hint != null && holdsLink(peopleMap.getPeople(hint), idpId, providerSubject)) {
			return hint;
		}
		// A miss, or a hint the table no longer bears out: read the table's live
		// links afresh. An unavailable table is not evidence that a link is absent.
		Map<String, String> live = new HashMap<>();
		try {
			for (Kernel.PersonEntry person : peopleMap.proto().getPeopleList()) {
				if (marked(person)) {
					continue;
				}
				for (Kernel.XidLink link : person.getLinksList()) {
					live.put(linkKey(link.getIdpId(), link.getProviderSubject()), person.getXid());
				}
			}
		} catch (ProtoException e) {
			throw Status.UNAVAILABLE.withDescription("people table unavailable").withCause(e).asRuntimeException();
		}
		linkIndex.keySet().retainAll(live.keySet());
		linkIndex.putAll(live);
		return live.getOrDefault(key, "");
	}

	@Override
	public Kernel.Person mergePeople(String xidA, String xidB, Predicate<Kernel.Person> mayAbsorb)
			throws StatusException {
		synchronized (lock) {
			// Read under the lock: rows a caller saw before may have moved.
			Kernel.PersonEntry a = requirePerson(xidA);
			Kernel.PersonEntry b = requirePerson(xidB);
			Flock.Hlc at = flockClock.now();
			FlockEntries<Kernel.PersonEntry> merged;
			try {
				// The generated two-entry merge: the older person survives, whichever
				// argument it is, and absorbs the other's links, memberships and
				// devices; the other is marked MERGED into it, its redirect.
				merged = FlockHelpers.flockMergeEntriesPersonEntry(a, b, at);
			} catch (ProtoException e) {
				throw new StatusException(Status.INTERNAL, "merge could not be made: " + e.getMessage());
			}
			Kernel.PersonEntry loser = merged.loser().getXid().equals(a.getXid()) ? a : b;
			if (!mayAbsorb.test(view(loser))) {
				throw new StatusException(Status.FAILED_PRECONDITION,
						"that sign-in already belongs to another account; merging moves that account into this one "
								+ "— confirm to proceed");
			}
			if (merged.survivor().getDevicesCount() > MAX_DEVICES_PER_PERSON) {
				throw new StatusException(Status.RESOURCE_EXHAUSTED,
						"the merged account would hold more than " + MAX_DEVICES_PER_PERSON + " devices");
			}
			Kernel.PersonEntry.Builder survivor = merged.survivor().toBuilder();
			// A merge presents both people's sign-ins: the survivor signed in now.
			FlockHelpers.flockSetPersonEntryLastSignedInAtMs(survivor, clock.getAsLong(), flockClock.now());
			Kernel.PersonEntry result = putMerged(survivor, merged.loser(), "merge");
			persist.run();
			logger.info("MergePeople: xid={} absorbed into xid={} ({} link(s) moved)",
					loser.getXid(), result.getXid(), loser.getLinksCount());
			return view(result);
		}
	}

	@Override
	public Kernel.Person removeLink(String xid, String idpId, String providerSubject) throws StatusException {
		synchronized (lock) {
			Kernel.PersonEntry person = requirePerson(xid);
			if (!holdsLink(person, idpId, providerSubject)) {
				throw new StatusException(Status.NOT_FOUND, "that sign-in is not linked to this account");
			}
			Kernel.PersonEntry.Builder updated = person.toBuilder();
			FlockHelpers.flockRemovePersonEntryLinks(updated, Kernel.XidLink.newBuilder()
					.setIdpId(idpId).setProviderSubject(providerSubject).build(), stamp(person));
			Kernel.PersonEntry written = put(updated, "unlink");
			linkIndex.remove(linkKey(idpId, providerSubject));
			logger.info("Unlinked: xid={} idp_id={}", xid, idpId);
			return view(written);
		}
	}

	@Override
	public void deleteAccount(String xid) throws StatusException {
		synchronized (lock) {
			Kernel.PersonEntry person = requirePerson(xid);
			tombstone(person, Flock.DeleteReason.DELETE_REASON_USER, "account deletion");
			logger.info("Deleted account: xid={} ({} link(s) revoked)", xid, person.getLinksCount());
		}
	}

	@Override
	public List<String> ageOut(long signedInBeforeMs) throws StatusException {
		List<Kernel.PersonEntry> people;
		try {
			people = peopleMap.proto().getPeopleList();
		} catch (ProtoException e) {
			// Fail closed: a sweep that cannot read the people ages out nobody.
			throw new StatusException(Status.INTERNAL, "principal registry unavailable");
		}
		List<String> agedOut = new ArrayList<>();
		for (Kernel.PersonEntry listed : people) {
			synchronized (lock) {
				// Read again under the lock: a sign-in since the listing resets the clock.
				Kernel.PersonEntry person = peopleMap.getPeople(listed.getXid());
				if (person.getXid().isEmpty() || person.getDisabledAtMs() != 0 || marked(person)) {
					continue;
				}
				if (person.getLastSignedInAtMs() == 0) {
					// No recorded sign-in (a person from before kernel#20): the
					// clock starts now rather than the person being aged out on a
					// time kernel never read.
					Kernel.PersonEntry.Builder started = person.toBuilder();
					FlockHelpers.flockSetPersonEntryLastSignedInAtMs(started, clock.getAsLong(), stamp(person));
					put(started, "sign-in time");
					continue;
				}
				if (person.getLastSignedInAtMs() >= signedInBeforeMs) {
					continue;
				}
				tombstone(person, Flock.DeleteReason.DELETE_REASON_EXPIRED, "XID ageing");
				agedOut.add(person.getXid());
				logger.info("Aged out: xid={} last signed in at {} ({} link(s) revoked)",
						person.getXid(), Instant.ofEpochMilli(person.getLastSignedInAtMs()),
						person.getLinksCount());
			}
		}
		return agedOut;
	}

	/**
	 * Delete account's write: every link revoked, the generation bumped, the
	 * person marked deleted (the entry kept, so the XID is never reused). The
	 * devices go with the links: a deleted person's keys authenticate nobody,
	 * and the same key may be enrolled on a new person later.
	 */
	private void tombstone(Kernel.PersonEntry person, Flock.DeleteReason reason, String what)
			throws StatusException {
		Kernel.PersonEntry.Builder tombstone = person.toBuilder();
		for (Kernel.XidLink link : person.getLinksList()) {
			FlockHelpers.flockRemovePersonEntryLinks(tombstone, link, stamp(tombstone.build()));
			linkIndex.remove(linkKey(link.getIdpId(), link.getProviderSubject()));
		}
		for (Kernel.XidDevice device : person.getDevicesList()) {
			FlockHelpers.flockRemovePersonEntryDevices(tombstone, device, stamp(tombstone.build()));
		}
		FlockHelpers.flockSetPersonEntryGeneration(tombstone, person.getGeneration() + 1, stamp(tombstone.build()));
		FlockHelpers.flockMarkPersonEntry(tombstone, reason, stamp(tombstone.build()));
		put(tombstone, what);
	}

	@Override
	public Kernel.Person bumpGeneration(String xid) throws StatusException {
		synchronized (lock) {
			Kernel.PersonEntry person = requirePerson(xid);
			Kernel.PersonEntry.Builder updated = person.toBuilder();
			FlockHelpers.flockSetPersonEntryGeneration(updated, person.getGeneration() + 1, stamp(person));
			Kernel.PersonEntry written = put(updated, "generation");
			logger.info("Signed out everywhere: xid={} generation={}", xid, written.getGeneration());
			return view(written);
		}
	}

	@Override
	public Kernel.Person deviceOwner(String credentialId) {
		try {
			for (Kernel.PersonEntry person : peopleMap.proto().getPeopleList()) {
				if (marked(person)) {
					continue;
				}
				for (Kernel.XidDevice device : person.getDevicesList()) {
					if (credentialId.equals(device.getCredentialId())) {
						return view(person);
					}
				}
			}
		} catch (ProtoException e) {
			logger.warn("people registry unavailable: {}", e.getMessage());
		}
		return Kernel.Person.getDefaultInstance();
	}

	@Override
	public Kernel.Person addDevice(String xid, Kernel.PersonalCredential credential) throws StatusException {
		if (!credential.hasPublicKey()) {
			throw new StatusException(Status.INVALID_ARGUMENT, "a device credential needs its public key");
		}
		synchronized (lock) {
			Kernel.PersonEntry person = requirePerson(xid);
			Kernel.Person owner = deviceOwner(credential.getCredentialId());
			if (!owner.getXid().isEmpty() && !owner.getXid().equals(xid)) {
				throw new StatusException(Status.PERMISSION_DENIED, "that device belongs to another account");
			}
			for (Kernel.XidDevice device : person.getDevicesList()) {
				if (device.getCredentialId().equals(credential.getCredentialId())) {
					if (device.getRevokedAtMs() != 0) {
						throw new StatusException(Status.PERMISSION_DENIED, "that device credential is revoked");
					}
					return view(person);
				}
			}
			if (person.getDevicesCount() >= MAX_DEVICES_PER_PERSON) {
				throw new StatusException(Status.RESOURCE_EXHAUSTED,
						"this account is at the " + MAX_DEVICES_PER_PERSON + "-device cap");
			}
			Kernel.PersonEntry.Builder updated = person.toBuilder();
			FlockHelpers.flockAddPersonEntryDevices(updated, xidDevice(credential), stamp(person));
			Kernel.PersonEntry written = put(updated, "device");
			logger.info("Enrolled device: xid={} platform_synced={}", xid, credential.getPlatformSynced());
			return view(written);
		}
	}

	@Override
	public Kernel.PersonalCredential revokeDevice(String xid, String credentialId) throws StatusException {
		synchronized (lock) {
			Kernel.PersonEntry person = requirePerson(xid);
			for (Kernel.XidDevice device : person.getDevicesList()) {
				if (!device.getCredentialId().equals(credentialId)) {
					continue;
				}
				if (device.getRevokedAtMs() != 0) {
					return personalCredential(device);
				}
				Kernel.PersonEntry.Builder updated = person.toBuilder();
				FlockHelpers.flockAddPersonEntryDevices(updated,
						device.toBuilder().setRevokedAtMs(clock.getAsLong()).build(), stamp(person));
				Kernel.PersonEntry written = put(updated, "device revocation");
				logger.info("Revoked device: xid={}", xid);
				for (Kernel.XidDevice revoked : written.getDevicesList()) {
					if (revoked.getCredentialId().equals(credentialId)) {
						return personalCredential(revoked);
					}
				}
			}
			throw new StatusException(Status.NOT_FOUND, "that device is not one of this account's");
		}
	}

	/**
	 * The one-time copy of a person kept by a kernel before kernel#2
	 * ({@code PrincipalState.people}, carried by the disk snapshot) into the
	 * people table, with the links its link index binds to it. A person already
	 * in the table is left as it is, so the copy is safe to replay on every
	 * boot. Each part is written through the generated writers, its first link
	 * at the person's creation stamp, as a first login writes it. Returns
	 * whether it copied the person.
	 */
	boolean copyLegacyPerson(Kernel.Person legacy, List<Kernel.IdentityLink> links) throws StatusException {
		synchronized (lock) {
			if (legacy.getXid().isEmpty() || !peopleMap.getPeople(legacy.getXid()).getXid().isEmpty()) {
				return false;
			}
			flockClock.observe(Flock.Hlc.newBuilder().setWallMs(legacy.getCreatedAtMs()).build());
			Flock.Hlc created = Flock.Hlc.newBuilder()
					.setWallMs(legacy.getCreatedAtMs())
					.setNode(copyName())
					.build();
			Kernel.PersonEntry.Builder person = FlockHelpers.flockNewPersonEntry(legacy.getXid(), created).toBuilder();
			FlockHelpers.flockSetPersonEntryCreatedAtMs(person, legacy.getCreatedAtMs(), created);
			FlockHelpers.flockSetPersonEntryDisabledAtMs(person, legacy.getDisabledAtMs(), created);
			FlockHelpers.flockSetPersonEntryGeneration(person, legacy.getGeneration(), created);
			FlockHelpers.flockSetPersonEntryLastSignedInAtMs(person, legacy.getLastSignedInAtMs(), created);
			boolean first = true;
			for (Kernel.IdentityLink link : links) {
				FlockHelpers.flockAddPersonEntryLinks(person, Kernel.XidLink.newBuilder()
						.setIdpId(link.getIdpId())
						.setProviderSubject(link.getProviderSubject())
						.setCreatedAtMs(link.getCreatedAtMs())
						.build(), first ? created : flockClock.now());
				first = false;
			}
			boolean firstMembership = true;
			for (Kernel.PersonMembership membership : legacy.getMembershipsList()) {
				FlockHelpers.flockAddPersonEntryMemberships(person, Kernel.XidMembership.newBuilder()
						.setTenantNamespace(membership.getTenantNamespace())
						.setCreatedAtMs(membership.getCreatedAtMs())
						.setRevokedAtMs(membership.getRevokedAtMs())
						.build(), firstMembership ? created : flockClock.now());
				firstMembership = false;
			}
			for (Kernel.PersonalCredential device : legacy.getDevicesList()) {
				FlockHelpers.flockAddPersonEntryDevices(person, xidDevice(device), flockClock.now());
			}
			if (!legacy.getMergedIntoXid().isEmpty()) {
				// A tombstone with a redirect: its survivor's merge is replayed by the
				// generated merge once both are in the table (copyLegacyMerge).
			} else if (legacy.getDeletedAtMs() != 0) {
				// Marked at the time it was deleted, which the mark keeps.
				FlockHelpers.flockMarkPersonEntry(person, Flock.DeleteReason.DELETE_REASON_USER,
						Flock.Hlc.newBuilder().setWallMs(legacy.getDeletedAtMs()).setNode(copyName()).build());
			}
			putQuietly(person, "the copy of a person");
			return true;
		}
	}

	/**
	 * The copy's second half: a person a kernel before kernel#2 merged into
	 * another ({@code Person.merged_into_xid}) is merged by the generated
	 * two-entry merge, so it carries the MERGED mark and redirect, never a
	 * hand-made one. The generated merge keeps the older person, which is the
	 * survivor Link chose. Returns whether it merged.
	 */
	boolean copyLegacyMerge(String loserXid, String survivorXid) throws StatusException {
		synchronized (lock) {
			Kernel.PersonEntry loser = peopleMap.getPeople(loserXid);
			Kernel.PersonEntry survivor = peopleMap.getPeople(survivorXid);
			if (loser.getXid().isEmpty() || survivor.getXid().isEmpty() || marked(loser)) {
				return false;
			}
			FlockEntries<Kernel.PersonEntry> merged;
			try {
				merged = FlockHelpers.flockMergeEntriesPersonEntry(survivor, loser, flockClock.now());
			} catch (ProtoException e) {
				throw new StatusException(Status.INTERNAL, "the copy of a merge failed: " + e.getMessage());
			}
			if (!merged.survivor().getXid().equals(survivorXid)) {
				// Both were made in the same millisecond: the generated merge breaks the
				// tie by XID, and the table keeps its choice.
				logger.warn("the copy of a merge: xid={} survives, not xid={}", merged.survivor().getXid(), survivorXid);
			}
			putMerged(merged.survivor().toBuilder(), merged.loser(), "the copy of a merge");
			return true;
		}
	}

	/** A live entry: present, not disabled, deleted or merged away. */
	private Kernel.PersonEntry requirePerson(String xid) throws StatusException {
		Kernel.PersonEntry person = peopleMap.getPeople(xid);
		if (person.getXid().isEmpty() || person.getDisabledAtMs() != 0 || marked(person)) {
			throw new StatusException(Status.PERMISSION_DENIED, "this session is no longer valid: sign in again");
		}
		return person;
	}

	/** Every entry of the table, live or marked; fails closed. */
	private List<Kernel.PersonEntry> people() throws StatusException {
		try {
			return peopleMap.proto().getPeopleList();
		} catch (ProtoException e) {
			throw new StatusException(Status.INTERNAL, "principal registry unavailable");
		}
	}

	/** Whether the entry carries a deletion mark (deleted, aged out or merged away). */
	static boolean marked(Kernel.PersonEntry person) {
		return person.getDeleted().getReason() != Flock.DeleteReason.DELETE_REASON_UNSPECIFIED;
	}

	private static boolean holdsLink(Kernel.PersonEntry person, String idpId, String providerSubject) {
		if (person.getXid().isEmpty() || marked(person)) {
			return false;
		}
		for (Kernel.XidLink link : person.getLinksList()) {
			if (link.getIdpId().equals(idpId) && link.getProviderSubject().equals(providerSubject)) {
				return true;
			}
		}
		return false;
	}

	/** A clock time for a write to person: later than its last write, whichever kernel made it. */
	private Flock.Hlc stamp(Kernel.PersonEntry person) {
		flockClock.observe(person.getWritten());
		return flockClock.now();
	}

	/**
	 * Writes one entry and makes it durable. The generated unique check runs
	 * first: no link or device of a live person may be another live person's.
	 */
	private Kernel.PersonEntry put(Kernel.PersonEntry.Builder entry, String what) throws StatusException {
		Kernel.PersonEntry written = putQuietly(entry, what);
		persist.run();
		return written;
	}

	/** {@link #put} without the snapshot, for a write of several entries that persists once. */
	private Kernel.PersonEntry putQuietly(Kernel.PersonEntry.Builder entry, String what) throws StatusException {
		Kernel.PersonEntry built = entry.build();
		try {
			Map<String, String> owners = uniqueOwners(built.getXid());
			FlockHelpers.flockCheckUniquePersonEntry(built, key -> Optional.ofNullable(owners.get(key)));
			peopleMap.putPeople(built.getXid(), built);
		} catch (ProtoException e) {
			if (e.getCode() == ProtoException.ALREADY_EXISTS) {
				throw new StatusException(Status.ALREADY_EXISTS, what + " refused: " + e.getMessage());
			}
			throw new StatusException(Status.INTERNAL, what + " could not be recorded: " + e.getMessage());
		}
		if (!marked(built)) {
			for (Kernel.XidLink link : built.getLinksList()) {
				linkIndex.put(linkKey(link.getIdpId(), link.getProviderSubject()), built.getXid());
			}
		}
		return built;
	}

	/**
	 * Writes a two-entry merge, without the snapshot. The survivor now holds the
	 * loser's links and devices, so its unique check leaves the loser out, and
	 * it is checked before either is written; the loser, marked, holds no unique
	 * key and is written first, so the survivor's own check then passes.
	 */
	private Kernel.PersonEntry putMerged(Kernel.PersonEntry.Builder survivor, Kernel.PersonEntry loser, String what)
			throws StatusException {
		Kernel.PersonEntry built = survivor.build();
		Map<String, String> owners = uniqueOwners(built.getXid());
		owners.values().removeIf(loser.getXid()::equals);
		try {
			FlockHelpers.flockCheckUniquePersonEntry(built, key -> Optional.ofNullable(owners.get(key)));
		} catch (ProtoException e) {
			if (e.getCode() == ProtoException.ALREADY_EXISTS) {
				throw new StatusException(Status.ALREADY_EXISTS, what + " refused: " + e.getMessage());
			}
			throw new StatusException(Status.INTERNAL, what + " could not be checked: " + e.getMessage());
		}
		putQuietly(loser.toBuilder(), what);
		return putQuietly(survivor, what);
	}

	/** The unique index of every live entry but {@code except}: unique key to the XID holding it. */
	private Map<String, String> uniqueOwners(String except) throws StatusException {
		Map<String, String> owners = new HashMap<>();
		for (Kernel.PersonEntry person : people()) {
			if (person.getXid().equals(except)) {
				continue;
			}
			for (String key : FlockHelpers.flockUniqueKeysPersonEntry(person)) {
				owners.put(key, person.getXid());
			}
		}
		return owners;
	}

	/** The entry as the {@link Kernel.Person} callers read; the default instance for none. */
	static Kernel.Person view(Kernel.PersonEntry entry) {
		if (entry.getXid().isEmpty()) {
			return Kernel.Person.getDefaultInstance();
		}
		Kernel.Person.Builder person = Kernel.Person.newBuilder()
				.setXid(entry.getXid())
				.setCreatedAtMs(entry.getCreatedAtMs())
				.setDisabledAtMs(entry.getDisabledAtMs())
				.setGeneration(entry.getGeneration())
				.setLastSignedInAtMs(entry.getLastSignedInAtMs());
		// The sets are held in their elements' order; a person reads them in the
		// order they were made, so the people membership and the first link lead.
		for (Kernel.XidLink link : byCreation(entry.getLinksList(), Kernel.XidLink::getCreatedAtMs)) {
			person.addLinks(Kernel.IdentityLink.newBuilder()
					.setIdpId(link.getIdpId())
					.setProviderSubject(link.getProviderSubject())
					.setCreatedAtMs(link.getCreatedAtMs()));
		}
		for (Kernel.XidMembership membership
				: byCreation(entry.getMembershipsList(), Kernel.XidMembership::getCreatedAtMs)) {
			person.addMemberships(Kernel.PersonMembership.newBuilder()
					.setTenantNamespace(membership.getTenantNamespace())
					.setCreatedAtMs(membership.getCreatedAtMs())
					.setRevokedAtMs(membership.getRevokedAtMs()));
		}
		Flock.DeletionMark mark = entry.getDeleted();
		switch (mark.getReason()) {
			case DELETE_REASON_MERGED:
				person.setMergedIntoXid(mark.getMergedInto());
				break;
			case DELETE_REASON_UNSPECIFIED:
				for (Kernel.XidDevice device : byCreation(entry.getDevicesList(), Kernel.XidDevice::getCreatedAtMs)) {
					person.addDevices(personalCredential(device));
				}
				break;
			default:
				person.setDeletedAtMs(Math.max(1, mark.getAt().getWallMs()));
				break;
		}
		return person.build();
	}

	private static <T> List<T> byCreation(List<T> elements, java.util.function.ToLongFunction<T> createdAtMs) {
		List<T> sorted = new ArrayList<>(elements);
		sorted.sort(java.util.Comparator.comparingLong(createdAtMs));
		return sorted;
	}

	static Kernel.XidDevice xidDevice(Kernel.PersonalCredential credential) {
		return Kernel.XidDevice.newBuilder()
				.setCredentialId(credential.getCredentialId())
				.setPublicKey(credential.getPublicKey().toByteString())
				.setLabel(credential.getLabel())
				.setPlatformSynced(credential.getPlatformSynced())
				.setCreatedAtMs(credential.getCreatedAtMs())
				.setRevokedAtMs(credential.getRevokedAtMs())
				.build();
	}

	static Kernel.PersonalCredential personalCredential(Kernel.XidDevice device) {
		Kernel.PersonalCredential.Builder credential = Kernel.PersonalCredential.newBuilder()
				.setCredentialId(device.getCredentialId())
				.setLabel(device.getLabel())
				.setPlatformSynced(device.getPlatformSynced())
				.setCreatedAtMs(device.getCreatedAtMs())
				.setRevokedAtMs(device.getRevokedAtMs());
		try {
			credential.setPublicKey(JwkOuterClass.Jwk.parseFrom(device.getPublicKey()));
		} catch (InvalidProtocolBufferException e) {
			// A key that does not decode verifies nothing: the credential is kept,
			// with no key, so its proofs fail rather than the person disappearing.
			logger.warn("device {} has an undecodable public key: {}", device.getCredentialId(), e.getMessage());
		}
		return credential.build();
	}

	/**
	 * This kernel's name as a writer of the table, in every clock time it makes:
	 * the pod's name, so two kernels of one cluster never make the same time.
	 */
	private static String copyName() {
		String host = System.getenv("HOSTNAME");
		return host != null && !host.isEmpty() ? host : COPY_FALLBACK;
	}

	private static final String COPY_FALLBACK = "kernel-" + HexFormat.of().formatHex(randomBytes(4));

	private static byte[] randomBytes(int n) {
		byte[] bytes = new byte[n];
		XID_RANDOM.nextBytes(bytes);
		return bytes;
	}

	/**
	 * A fresh XID: 128 random bits as lower-case hex, a legal SPIFFE path
	 * segment as it stands. Random rather than derived, so it names no tenant,
	 * cluster or IdP and survives every change to all three.
	 */
	private static String newXid() {
		return HexFormat.of().formatHex(randomBytes(16));
	}
}
