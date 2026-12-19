// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.cluster.IdentityServiceImpl.StatusException;
import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.flock.Flock.DeleteReason;
import io.grpc.Status;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.TreeSet;
import java.util.function.Predicate;

/**
 * Personal IdP sign-ins on a single, exclusively owned converted table.
 * This backend is not selected at startup.
 */
final class PeopleIdentityGraph implements IdentityGraph {
	private static final Logger logger = LoggerFactory.getLogger(PeopleIdentityGraph.class);
	private final PeopleMap people;
	private final PrincipalMap companies;
	private final FlockClock clock;
	// No default fallback to an ordinary save for a store retaining backups.
	interface Store extends SnapshotWriter {
		boolean ownsPeople(PeopleIdentityGraph caller);
		boolean acceptFirstLogin(long token);
		@Override void saveAfterErasure();
	}

	private final Store snapshot;
	private boolean failed;
	private FirstLoginFence firstLoginFence;

	synchronized void setFirstLoginFence(FirstLoginFence fence) {
		firstLoginFence = java.util.Objects.requireNonNull(fence);
	}
	private volatile java.util.function.BooleanSupplier signupsPaused = () -> true;
	@javax.annotation.Nullable
	private volatile String personalNamespace;

	void setSignupsPaused(java.util.function.BooleanSupplier paused) {
		signupsPaused = java.util.Objects.requireNonNull(paused);
	}

	@Override
	public void setPersonalNamespace(@javax.annotation.Nullable String namespace) {
		personalNamespace = namespace;
	}

	// Read methods on IdentityGraph do not declare StatusException. A
	// backend failure is distinct from an absent user or unbound subject.
	static final class ReadFailure extends ProtoException {
		ReadFailure(int code, String reason) {
			super(code, reason);
		}
	}

	private void requireReadable() {
		if (!snapshot.ownsPeople(this)) throw new ReadFailure(ProtoException.UNAVAILABLE, "people owner unavailable");
		if (failed) throw new ReadFailure(ProtoException.UNAVAILABLE, "people write outcome unknown");
	}

	PeopleIdentityGraph(PeopleMap people, FlockClock clock, Store snapshot) {
		this(people, clock, snapshot, null);
	}

	PeopleIdentityGraph(PeopleMap people, FlockClock clock, Store snapshot, PrincipalMap companies) {
		this.companies = companies;
		this.people = java.util.Objects.requireNonNull(people);
		this.clock = java.util.Objects.requireNonNull(clock);
		this.snapshot = java.util.Objects.requireNonNull(snapshot);
	}

	boolean restoredCompanies(PrincipalMap registry) {
		if (companies == null) return false;
		if (companies != registry || !(snapshot instanceof IdentitySnapshot) || !snapshot.ownsPeople(this)) {
			throw new IllegalArgumentException("converted graph requires its restored principal registry");
		}
		return true;
	}

	boolean boundTo(PeopleMap people, FlockClock clock, @javax.annotation.Nullable String personalNamespace) {
		return this.people == people && this.clock == clock
				&& java.util.Objects.equals(this.personalNamespace, personalNamespace);
	}

	// Keep the principal-owned company tables unchanged. A stopped conversion
	// cannot choose an owner or repair an incomplete binding.
	static void validateCompanies(Kernel.KernelDiskState source, Kernel.PeopleState table) {
		if (source.getCompanyMappingsCount()==0 && source.getPairwiseIdsCount()==0) return;
		var people = new HashMap<String,Kernel.PersonEntry>();
		for (var row : table.getEntriesList()) {
			if (people.put(row.getXid(),row) != null) throw new IllegalArgumentException("duplicate person");
		}
		record Owner(String tenant, String xid) {}
		var owners = new HashSet<Owner>();
		var pairs = new HashMap<String,Kernel.PairwiseIdRow>();
		for (var pair : source.getPairwiseIdsList()) {
			var tenant = pair.getTenantNamespace();
			var person = people.get(pair.getXid());
			if (person == null || person.getMembershipsList().stream()
					.noneMatch(m -> tenant.equals(m.getTenantNamespace()) && m.getRevokedAtMs()==0)
					|| !owners.add(new Owner(tenant,pair.getXid()))
					|| pairs.put(pair.getPairwiseId(),pair) != null)
				throw new IllegalArgumentException("unresolved or duplicate pairwise owner");
		}
		var keys = new HashSet<String>();
		var referenced = new HashSet<String>();
		for (var mapping : source.getCompanyMappingsList()) {
			var pair = pairs.get(mapping.getPairwiseId());
			if (pair == null || !pair.getTenantNamespace().equals(mapping.getTenantNamespace())
					|| !mapping.getMappingKey().equals(KernelIdentityGraph.mappingKey(
							mapping.getTenantNamespace(),mapping.getSubject()))
					|| !keys.add(mapping.getMappingKey()))
				throw new IllegalArgumentException("invalid or duplicate company mapping");
			referenced.add(pair.getPairwiseId());
		}
		if (!referenced.equals(pairs.keySet())) throw new IllegalArgumentException("orphan pairwise row");
	}

	// A membership names exactly one tenant. Reject aliases instead of
	// rewriting the key of an existing generated set element.
	private static boolean canonicalTenant(String tenant) {
		try {
			return tenant != null && tenant.equals(TenantIds.topTenantOf(tenant))
					&& tenant.equals(Spiffe.normalizeNamespace(tenant));
		} catch (IllegalArgumentException invalid) {
			return false;
		}
	}

	static void validateMemberships(Kernel.PeopleState table) {
		for (var row : table.getEntriesList()) {
			for (var membership : row.getMembershipsList()) {
				if (!canonicalTenant(membership.getTenantNamespace())) {
					throw new ReadFailure(ProtoException.FAILED_PRECONDITION, "noncanonical converted tenant membership");
				}
			}
		}
	}

	// Validate the entire snapshot before a single entry reaches the shared map.
	static void validateTable(Kernel.PeopleState table) {
		validateMemberships(table);
		var owners = new HashMap<String, String>();
		var ids = new HashSet<String>();
		for (var row : table.getEntriesList()) {
			if (row.getXid().isEmpty() || !ids.add(row.getXid())) {
				throw new ReadFailure(ProtoException.FAILED_PRECONDITION, "missing or duplicate converted XID");
			}
			if (row.getDevicesCount() > KernelIdentityGraph.MAX_DEVICES_PER_PERSON) {
				throw new ReadFailure(ProtoException.FAILED_PRECONDITION, "converted account exceeds device cap");
			}
			for (var stored : row.getDevicesList()) device(stored);
			FlockHelpers.flockCheckUniquePersonEntry(row, key -> Optional.ofNullable(owners.get(key)));
			for (var key : FlockHelpers.flockUniqueKeysPersonEntry(row)) owners.put(key, row.getXid());
		}
	}

	@Override
	public synchronized String xidForLink(String idp, String subject) {
		requireReadable();
		String owner = "";
		for (var row : people.proto().getEntriesList()) {
			if (row.hasDeleted()) continue;
			for (var link : row.getLinksList()) {
				if (!idp.equals(link.getIdpId()) || !subject.equals(link.getProviderSubject())) continue;
				if (!owner.isEmpty()) {
					throw new ReadFailure(ProtoException.FAILED_PRECONDITION, "ambiguous identity link");
				}
				owner = row.getXid();
			}
		}
		return owner;
	}

	@Override
	public synchronized Kernel.Person person(String xid) {
		requireReadable();
		if (xid.isEmpty()) return Kernel.Person.getDefaultInstance();
		return project(people.getEntries(xid));
	}

	static Kernel.XidDevice storedDevice(Kernel.PersonalCredential device) {
		com.github.tacplusdev.kernel.model.types.services.kernel.Helpers.validatePersonalCredentialAtRest(device);
		return Kernel.XidDevice.newBuilder().setCredentialId(device.getCredentialId())
				.setPublicKey(device.getPublicKey().toByteString()).setCreatedAtMs(device.getCreatedAtMs())
				.setRevokedAtMs(device.getRevokedAtMs()).setLabel(device.getLabel())
				.setPlatformSynced(device.getPlatformSynced()).build();
	}

	private static Kernel.PersonalCredential device(Kernel.XidDevice stored) {
		try {
			var key = com.github.tacplusdev.kernel.model.types.sys.jwk.Helpers.jwkFromBinary(stored.getPublicKey().toByteArray());
			return Kernel.PersonalCredential.newBuilder().setCredentialId(stored.getCredentialId())
					.setPublicKey(key).setCreatedAtMs(stored.getCreatedAtMs()).setRevokedAtMs(stored.getRevokedAtMs())
					.setPlatformSynced(stored.getPlatformSynced()).setLabel(stored.getLabel()).build();
		} catch (ProtoException malformed) {
			throw new ReadFailure(ProtoException.FAILED_PRECONDITION, "invalid converted device");
		}
	}

	private Kernel.Person project(Kernel.PersonEntry entry) {
		var target = FlockHelpers.flockRedirectPersonEntry(entry);
		if (target.isPresent()) {
			return Kernel.Person.newBuilder().setXid(entry.getXid()).setMergedIntoXid(target.get())
					.setMergedAtMs(entry.getDeleted().getAt().getWallMs()).build();
		}
		if (entry.getXid().isEmpty() || entry.hasDeleted()) {
			return Kernel.Person.getDefaultInstance();
		}
		var person = Kernel.Person.newBuilder().setXid(entry.getXid())
				.setCreatedAtMs(entry.getCreatedAtMs()).setDisabledAtMs(entry.getDisabledAtMs())
				.setGeneration(entry.getGeneration()).setLastSignedInAtMs(entry.getLastSignedInAtMs());
		for (var stored : entry.getDevicesList()) person.addDevices(device(stored));
		for (var link : entry.getLinksList()) {
			person.addLinks(Kernel.IdentityLink.newBuilder().setIdpId(link.getIdpId())
					.setProviderSubject(link.getProviderSubject()).setCreatedAtMs(link.getCreatedAtMs()));
		}
		for (var m : entry.getMembershipsList()) {
			// The generated set sorts by identity. The legacy projection
			// exposes the personal membership first, even after org sign-in.
			int at = m.getTenantNamespace().equals(personalNamespace) ? 0 : person.getMembershipsCount();
			person.addMemberships(at, Kernel.PersonMembership.newBuilder().setTenantNamespace(m.getTenantNamespace())
					.setCreatedAtMs(m.getCreatedAtMs()).setRevokedAtMs(m.getRevokedAtMs()));
		}
		return person.build();
	}

	private void requireWriter() throws StatusException {
		if (!snapshot.ownsPeople(this)) throw new StatusException(Status.UNAVAILABLE, "people owner unavailable");
		if (failed) throw new StatusException(Status.UNAVAILABLE, "people write outcome unknown");
	}

	private Kernel.PersonEntry active(String xid) throws StatusException {
		requireWriter();
		if (!xid.isEmpty()) {
			var entry = people.getEntries(xid);
			if (xid.equals(entry.getXid()) && !entry.hasDeleted() && entry.getDisabledAtMs() == 0) {
				return entry;
			}
		}
		throw new StatusException(Status.PERMISSION_DENIED, "no active identity");
	}

	// A snapshot triggered outside this graph must not capture a partially changed registry.
	private void invalidateConvertedState() {
		if (snapshot instanceof IdentitySnapshot writer) writer.invalidateConvertedState();
	}

	private Kernel.Person save(Kernel.PersonEntry before, Kernel.PersonEntry.Builder edited) throws StatusException {
		return save(before, edited.build(), snapshot::save);
	}

	private Kernel.Person save(Kernel.PersonEntry before, Kernel.PersonEntry next, Runnable persist)
			throws StatusException {
		requireWriter();
		// A write can fail after changing the row. Resume only on a
		// definitive conflict or an acknowledged, durable write.
		failed = true;
		try {
			boolean written = before == null
					? people.putIfAbsentEntries(next.getXid(), next).equals(next)
					: people.replaceEntries(before.getXid(), before, next);
			if (!written) {
				failed = false;
				throw new StatusException(Status.ABORTED, "identity changed");
			}
			persist.run();
			failed = false;
		} catch (RuntimeException e) {
			throw new StatusException(Status.UNAVAILABLE, "people write outcome unknown");
		} finally {
			if (failed) invalidateConvertedState();
		}
		return project(next);
	}

	private Kernel.PersonEntry.Builder edit(Kernel.PersonEntry entry) throws StatusException {
		if (!clock.observe(entry.getWritten())) {
			throw new StatusException(Status.FAILED_PRECONDITION, "people entry ahead of local clock");
		}
		return entry.toBuilder();
	}

	@Override
	public synchronized Resolved resolveOrCreate(String idp, String subject) throws StatusException {
		requireWriter();
		var xid = xidForLink(idp, subject);
		if (!xid.isEmpty()) return existing(xid, idp, subject);
		requireSignupsOpen();
		if (firstLoginFence == null) throw new StatusException(Status.UNAVAILABLE, "first sign-in fence unavailable");
		return firstLoginFence.run(idp, subject, token -> {
			requireWriter();
			// The previous holder may have committed while this grant was pending.
			var winner = xidForLink(idp, subject);
			if (!winner.isEmpty()) return existing(winner, idp, subject);
			return create(idp, subject, token);
		});
	}

	private Resolved existing(String xid, String idp, String subject) throws StatusException {
		var entry = active(xid);
		if (entry.getLinksList().stream().noneMatch(l -> idp.equals(l.getIdpId())
				&& subject.equals(l.getProviderSubject()))) {
			throw new StatusException(Status.ABORTED, "identity changed");
		}
		long now = clock.now().getWallMs();
		if (now - entry.getLastSignedInAtMs() < KernelIdentityGraph.SIGN_IN_RECORD_GRANULARITY_MS) {
			return new Resolved(project(entry), false);
		}
		var edited = edit(entry);
		FlockHelpers.flockSetPersonEntryLastSignedInAtMs(edited, now, clock.now());
		return new Resolved(save(entry, edited), false);
	}

	private void requireSignupsOpen() throws StatusException {
		if (signupsPaused.getAsBoolean()) {
			throw new StatusException(Status.PERMISSION_DENIED, "sign-ups are paused: no new person is created");
		}
	}

	// The same single writer holds the graph monitor from link lookup through durable save.
	private Resolved create(String idp, String subject, long token) throws StatusException {
		var entry = newPerson(idp, subject);
		// Keep unrelated snapshot saves outside the grant check and the person insertion.
		synchronized (snapshot) {
			requireWriter();
			if (!snapshot.acceptFirstLogin(token)) {
				throw new StatusException(Status.ABORTED, "stale first sign-in grant");
			}
			return new Resolved(save(null, entry), true);
		}
	}

	private Kernel.PersonEntry.Builder newPerson(String idp, String subject) throws StatusException {
		requireSignupsOpen();
		if (people.proto().getEntriesCount() >= KernelIdentityGraph.MAX_PEOPLE) {
			throw new StatusException(Status.RESOURCE_EXHAUSTED, "people registry is full");
		}
		String xid;
		do {
			xid = KernelIdentityGraph.newXid();
		} while (!people.getEntries(xid).getXid().isEmpty()
				|| (companies != null && !companies.getPairwiseIds(xid).getPairwiseId().isEmpty()));
		var stamp = clock.now();
		long now = stamp.getWallMs();
		var entry = FlockHelpers.flockNewPersonEntry(xid, stamp).toBuilder();
		FlockHelpers.flockSetPersonEntryCreatedAtMs(entry, now, stamp);
		FlockHelpers.flockSetPersonEntryLastSignedInAtMs(entry, now, stamp);
		if (idp != null) {
			// The generated overlap check distinguishes the birth link by its exact creation stamp.
			FlockHelpers.flockAddPersonEntryLinks(entry, Kernel.XidLink.newBuilder()
					.setIdpId(idp).setProviderSubject(subject).setCreatedAtMs(now).build(), stamp);
		}
		String personal = personalNamespace;
		if (personal != null) {
			FlockHelpers.flockAddPersonEntryMemberships(entry, Kernel.XidMembership.newBuilder()
					.setTenantNamespace(personal).setCreatedAtMs(now).build(), clock.now());
		}
		return entry;
	}

	@Override
	public synchronized Kernel.Person addMembership(String xid, String tenant) throws StatusException {
		var entry = active(xid);
		if (!canonicalTenant(tenant)) throw new StatusException(Status.INVALID_ARGUMENT, "expected a tenant namespace");
		for (var m : entry.getMembershipsList()) {
			if (!tenant.equals(m.getTenantNamespace())) continue;
			if (m.getRevokedAtMs() != 0) throw new StatusException(Status.PERMISSION_DENIED, "revoked membership");
			return project(entry);
		}
		var edited = edit(entry);
		FlockHelpers.flockAddPersonEntryMemberships(edited, Kernel.XidMembership.newBuilder()
				.setTenantNamespace(tenant).setCreatedAtMs(clock.now().getWallMs()).build(), clock.now());
		return save(entry, edited);
	}

	@Override
	public synchronized Kernel.Person bumpGeneration(String xid) throws StatusException {
		var entry = active(xid);
		var edited = edit(entry);
		FlockHelpers.flockSetPersonEntryGeneration(edited, Math.incrementExact(entry.getGeneration()), clock.now());
		return save(entry, edited);
	}

	private synchronized StatusException unsupported() {
		if (failed) return new StatusException(Status.UNAVAILABLE, "people write outcome unknown");
		return new StatusException(Status.UNIMPLEMENTED, "unsupported on converted identity table");
	}

	@Override
	public synchronized int removeTenantMemberships(String tenant) throws StatusException {
		requireWriter();
		record Update(Kernel.PersonEntry before, Kernel.PersonEntry after) {}
		var updates = new ArrayList<Update>();
		int affected = 0;
		// Include account tombstones. Prepare all changes before updating the shared map.
		for (var row : people.proto().getEntriesList()) {
			var edited = edit(row);
			boolean held = false;
			var purge = new TreeSet<String>();
			purge.add(tenant);
			for (var membership : row.getMembershipsList()) {
				if (!TenantIds.isWithin(membership.getTenantNamespace(), tenant)) continue;
				held = true;
				FlockHelpers.flockRemovePersonEntryMemberships(edited, membership, clock.now());
				purge.add(membership.getTenantNamespace());
			}
			// Removed memberships are absent from the live list. Even a remove-only
			// operation carries its sole identity, a length-prefixed absolute namespace.
			for (var set : row.getFlockMeta().getSetsList()) {
				if (!"memberships".equals(set.getPath())) continue;
				for (var op : set.getOpsList()) {
					if (!op.getRemove()) continue;
					var element = op.getElement();
					int root = element.indexOf('/');
					if (root < 0) continue;
					var namespace = element.substring(root);
					if (TenantIds.isWithin(namespace, tenant)) purge.add(namespace);
				}
			}
			for (var namespace : purge) {
				var target = Kernel.XidMembership.newBuilder().setTenantNamespace(namespace).build();
				FlockHelpers.flockPurgePersonEntryMemberships(edited, target, clock.now());
			}
			var after = edited.build();
			if (!row.equals(after)) updates.add(new Update(row, after));
			if (held) affected++;
		}
		var mappings = new ArrayList<String>();
		var pairs = new ArrayList<String>();
		if (companies != null) {
			var registry = companies.proto();
			for (var mapping : registry.getCompanyMappingsList()) {
				if (TenantIds.isWithin(mapping.getTenantNamespace(), tenant)) mappings.add(mapping.getMappingKey());
			}
			for (var pair : registry.getPairwiseIdsList()) {
				if (TenantIds.isWithin(pair.getTenantNamespace(), tenant)) pairs.add(pair.getPairwiseId());
			}
		}
		if (updates.isEmpty() && mappings.isEmpty() && pairs.isEmpty()) return 0;

		// Rewrite the whole store and managed archives once for this deletion. An
		// uncertain or partial batch must not let the next call acknowledge success.
		synchronized (snapshot) {
			requireWriter();
			failed = true;
			try {
				for (var update : updates) {
					if (!people.replaceEntries(update.before().getXid(), update.before(), update.after())) {
						throw new StatusException(Status.ABORTED, "identity changed during tenant erasure");
					}
				}
				for (var key : mappings) companies.deleteCompanyMappings(key);
				for (var id : pairs) companies.deletePairwiseIds(id);
				snapshot.saveAfterErasure();
				failed = false;
			} catch (RuntimeException e) {
				throw new StatusException(Status.UNAVAILABLE, "tenant erasure outcome unknown");
			} finally {
				if (failed) invalidateConvertedState();
			}
		}
		return affected;
	}

	@Override
	public synchronized Kernel.Person addPersonalLink(String xid, String idp, String subject, LinkCheck mayAdd)
			throws StatusException {
		var current = active(xid);
		if (current.getLinksCount() == 0) {
			throw IdentityServiceImpl.linkRefused(Status.FAILED_PRECONDITION,
					Kernel.PersonalLinkRefusal.PERSONAL_LINK_REFUSAL_COMPANY_BORN_PERSON,
					"a company-born person has no personal link to authorize this change");
		}
		requireUnboundLink(xid, idp, subject);
		var edited = edit(current);
		var stamp = clock.now();
		try {
			FlockHelpers.flockAddPersonEntryLinks(edited, Kernel.XidLink.newBuilder()
					.setIdpId(idp).setProviderSubject(subject).setCreatedAtMs(stamp.getWallMs()).build(), stamp);
			// Validate the complete entry, including the link cap, before spending the step.
			Helpers.validatePersonEntry(edited.build());
		} catch (ProtoException e) {
			throw new StatusException(Status.fromCodeValue(e.getCode()), e.getMessage());
		}
		mayAdd.check(project(current));
		return save(current, edited);
	}

	// The service must check the anchor of the same person that the generated
	// merge will retain, including two sign-ins in the same millisecond.
	synchronized boolean firstSurvives(String a, String b) throws StatusException {
		var first = active(a);
		var second = active(b);
		int order = FlockHelpers.flockHlcCompare(first.getCreated(), second.getCreated());
		if (order != 0) return order < 0;
		return FlockHelpers.flockMergeEntriesPersonEntry(first, second, clock.now()).survivor().getXid().equals(a);
	}

	@Override
	public synchronized Kernel.Person mergePeople(String to, String from, LinkCheck check,
			Predicate<Kernel.Person> allow) throws StatusException {
		var survivor = active(to);
		var loser = active(from);
		check.check(project(survivor));
		if (!allow.test(project(loser))) {
			throw new StatusException(Status.FAILED_PRECONDITION,
					"that sign-in already belongs to another account; confirm to merge it");
		}
		if (!clock.observe(survivor.getWritten()) || !clock.observe(loser.getWritten())) {
			throw new StatusException(Status.FAILED_PRECONDITION, "people entry ahead of local clock");
		}
		Kernel.PersonEntry merged;
		Kernel.PersonEntry redirect;
		try {
			var stamp = clock.now();
			var result = FlockHelpers.flockMergeEntriesPersonEntry(survivor, loser, stamp);
			if (!to.equals(result.survivor().getXid())) {
				throw new StatusException(Status.ABORTED, "merge survivor changed");
			}
			var next = result.survivor().toBuilder();
			if (next.getDevicesCount() > KernelIdentityGraph.MAX_DEVICES_PER_PERSON) {
				throw new StatusException(Status.RESOURCE_EXHAUSTED, "too many devices for the merged account");
			}
			FlockHelpers.flockSetPersonEntryLastSignedInAtMs(next, stamp.getWallMs(), stamp);
			merged = next.build();
			redirect = PersonEntryErasure.redirect(result.loser(), clock);
			Helpers.validatePersonEntry(merged);
			Helpers.validatePersonEntry(redirect);
		} catch (ProtoException e) {
			throw new StatusException(Status.fromCodeValue(e.getCode()), e.getMessage());
		}

		// No other snapshot may capture only half the move. Discard this
		// writer on a partial update and recover from the last complete file.
		synchronized (snapshot) {
			requireWriter();
			failed = true;
			try {
				if (!people.replaceEntries(to, survivor, merged)) {
					failed = false;
					throw new StatusException(Status.ABORTED, "merge survivor changed");
				}
				if (!people.replaceEntries(from, loser, redirect)) {
					throw new StatusException(Status.UNAVAILABLE, "merge outcome unknown");
				}
				snapshot.saveAfterErasure();
				failed = false;
			} catch (RuntimeException e) {
				throw new StatusException(Status.UNAVAILABLE, "merge outcome unknown");
			} finally {
				if (failed) invalidateConvertedState();
			}
		}
		return project(merged);
	}

	@Override public synchronized Kernel.CompanyMapping companyMapping(String tenant, String subject) {
		requireReadable();
		if (companies != null) return companies.getCompanyMappings(KernelIdentityGraph.mappingKey(tenant, subject));
		throw new ReadFailure(ProtoException.UNIMPLEMENTED, "company sign-in unavailable on converted table");
	}
	@Override public synchronized Kernel.PairwiseIdRow pairwiseId(String id) {
		requireReadable();
		if (companies != null) return companies.getPairwiseIds(id);
		throw new ReadFailure(ProtoException.UNIMPLEMENTED, "pairwise IDs unavailable on converted table");
	}
	@Override
	public synchronized BoundCompany bindCompanySubject(String tenant, String subject, String idp, String sub,
			boolean mayCreate, Predicate<Kernel.CompanyMapping> mayReplace) throws StatusException {
		if (companies == null) throw unsupported();
		requireWriter();
		if (!canonicalTenant(tenant)) throw new StatusException(Status.INVALID_ARGUMENT, "expected a tenant namespace");
		String key = KernelIdentityGraph.mappingKey(tenant, subject);
		var previous = companies.getCompanyMappings(key);
		boolean rebound = !previous.getMappingKey().isEmpty();
		if (rebound && (mayCreate || previous.getDisabledAtMs() != 0 || !mayReplace.test(previous))) {
			throw new StatusException(Status.ALREADY_EXISTS, "this account is already bound in " + tenant);
		}
		boolean personal = idp != null && sub != null;
		String xid = personal ? xidForLink(idp, sub) : "";
		if (!mayCreate && (!rebound || xid.isEmpty())) {
			throw IdentityServiceImpl.signInRefused(Status.FAILED_PRECONDITION,
					Kernel.SignInRefusal.SIGN_IN_REFUSAL_RELINK_UNKNOWN_PERSONAL,
					"re-linking needs a personal account that already has an account here");
		}
		if (!xid.isEmpty()) {
			return commitBinding(tenant, subject, previous, active(xid), null, 0);
		}
		requireSignupsOpen();
		if (firstLoginFence == null) throw new StatusException(Status.UNAVAILABLE, "first sign-in fence unavailable");
		// Company-only creation uses the broker's existing company proof identity.
		return firstLoginFence.run(personal ? idp : IdentityServiceImpl.COMPANY_IDP_PREFIX + tenant,
				personal ? sub : subject, token -> {
			requireWriter();
			if (!companies.getCompanyMappings(key).getMappingKey().isEmpty()) {
				throw new StatusException(Status.ALREADY_EXISTS, "company subject already bound");
			}
			var winner = personal ? xidForLink(idp, sub) : "";
			if (!winner.isEmpty()) return commitBinding(tenant, subject, previous, active(winner), null, 0);
			return commitBinding(tenant, subject, previous, null,
					newPerson(personal ? idp : null, sub), token);
		});
	}

	private BoundCompany commitBinding(String tenant, String subject, Kernel.CompanyMapping previous,
			Kernel.PersonEntry before, Kernel.PersonEntry.Builder fresh, long token) throws StatusException {
		boolean created = before == null;
		var entry = created ? fresh : edit(before);
		String xid = entry.getXid();
		var stamp = clock.now();
		if (!created && stamp.getWallMs() - before.getLastSignedInAtMs() >= KernelIdentityGraph.SIGN_IN_RECORD_GRANULARITY_MS) {
			FlockHelpers.flockSetPersonEntryLastSignedInAtMs(entry, stamp.getWallMs(), stamp);
		}
		var membership = entry.getMembershipsList().stream()
				.filter(m -> tenant.equals(m.getTenantNamespace())).findFirst();
		if (membership.isEmpty()) {
			FlockHelpers.flockAddPersonEntryMemberships(entry, Kernel.XidMembership.newBuilder()
					.setTenantNamespace(tenant).setCreatedAtMs(stamp.getWallMs()).build(), clock.now());
		} else if (membership.get().getRevokedAtMs() != 0) {
			throw new StatusException(Status.PERMISSION_DENIED, "revoked membership");
		}
		var registry = companies.proto();
		var known = registry.getPairwiseIdsList().stream()
				.filter(p -> tenant.equals(p.getTenantNamespace()) && xid.equals(p.getXid())).findFirst();
		var pair = known.orElseGet(() -> {
			String id;
			do {
				id = KernelIdentityGraph.newIdentifier();
			} while (id.equals(xid) || !people.getEntries(id).getXid().isEmpty()
					|| !companies.getPairwiseIds(id).getPairwiseId().isEmpty());
			return Kernel.PairwiseIdRow.newBuilder().setPairwiseId(id).setTenantNamespace(tenant).setXid(xid).build();
		});
		String key = KernelIdentityGraph.mappingKey(tenant, subject);
		var mapping = Kernel.CompanyMapping.newBuilder().setMappingKey(key)
				.setTenantNamespace(tenant).setSubject(subject).setFirstSeenMs(stamp.getWallMs())
				.setPairwiseId(pair.getPairwiseId()).build();
		var next = entry.build();
		try {
			Helpers.validatePersonEntry(next);
			Helpers.validateCompanyMapping(mapping);
			Helpers.validatePairwiseIdRow(pair);
		} catch (ProtoException e) {
			throw new StatusException(Status.fromCodeValue(e.getCode()), e.getMessage());
		}

		// One claimed volume and one snapshot. Keep unrelated saves outside the multi-map update.
		synchronized (snapshot) {
			requireWriter();
			if (created && !snapshot.acceptFirstLogin(token)) {
				throw new StatusException(Status.ABORTED, "stale first sign-in grant");
			}
			var person = save(before, next, () -> {
				if (known.isEmpty() && companies.putIfAbsentPairwiseIds(pair.getPairwiseId(), pair) != pair) {
					throw new IllegalStateException("pairwise identifier already in use");
				}
				if (previous.getMappingKey().isEmpty()) {
					if (companies.putIfAbsentCompanyMappings(key, mapping) != mapping) {
						throw new IllegalStateException("company subject already bound");
					}
				} else {
					if (!companies.replaceCompanyMappings(key, previous, mapping)) {
						throw new IllegalStateException("company subject changed");
					}
					// Other subjects can still use the same tenant/person identifier.
					if (!previous.getPairwiseId().equals(pair.getPairwiseId())
							&& registry.getCompanyMappingsList().stream().noneMatch(m ->
							!key.equals(m.getMappingKey()) && previous.getPairwiseId().equals(m.getPairwiseId()))) {
						companies.deletePairwiseIds(previous.getPairwiseId());
					}
				}
				snapshot.save();
			});
			return new BoundCompany(person, mapping, created);
		}
	}

	@Override
	public synchronized Kernel.Person removeLink(String xid, String idp, String sub) throws StatusException {
		var entry = active(xid);
		var link = entry.getLinksList().stream().filter(value -> idp.equals(value.getIdpId())
				&& sub.equals(value.getProviderSubject())).findFirst()
				.orElseThrow(() -> new StatusException(Status.NOT_FOUND, "that sign-in is not linked to this account"));
		return save(entry, PersonEntryErasure.unlink(entry, link, clock), snapshot::saveAfterErasure);
	}

	@Override
	public synchronized void deleteAccount(String xid) throws StatusException {
		var entry = active(xid);
		save(entry, PersonEntryErasure.delete(entry, DeleteReason.DELETE_REASON_USER, clock), snapshot::saveAfterErasure);
	}

	@Override
	public List<String> ageOut(long before) throws StatusException {
		List<Kernel.PersonEntry> listed;
		synchronized (this) {
			requireWriter();
			try {
				listed = people.proto().getEntriesList();
			} catch (ProtoException e) {
				throw new StatusException(Status.UNAVAILABLE, "people table unavailable");
			}
		}
		var expired = new ArrayList<String>();
		int deferred = 0;
		for (var candidate : listed) {
			synchronized (this) {
				// A login after the listing refreshes the row. Never expire the old copy.
				requireWriter();
				var row = people.getEntries(candidate.getXid());
				// A replica can carry late credentials on a committed deletion. Retry only
				// their removal, without deleting again or advancing the generation.
				if (PersonEntryErasure.isAccountDeletion(row)) {
					if (!clock.observe(row.getWritten())) {
						deferred++;
						continue;
					}
					var clean = PersonEntryErasure.cleanDeleted(row, clock);
					if (!row.equals(clean)) save(row, clean, snapshot::saveAfterErasure);
					continue;
				}
				if (row.getXid().isEmpty() || row.hasDeleted() || row.getDisabledAtMs() != 0) continue;
				if (row.getLastSignedInAtMs() == 0) {
					var edited = edit(row);
					var stamp = clock.now();
					FlockHelpers.flockSetPersonEntryLastSignedInAtMs(edited, stamp.getWallMs(), stamp);
					save(row, edited);
				} else if (row.getLastSignedInAtMs() < before) {
					save(row, PersonEntryErasure.delete(row, DeleteReason.DELETE_REASON_EXPIRED, clock),
							snapshot::saveAfterErasure);
					expired.add(row.getXid());
				}
			}
		}
		if (deferred != 0) {
			logger.warn("Account erasure check deferred for {} deletion(s) ahead of the local clock", deferred);
		}
		return expired;
	}

	@Override
	public synchronized Kernel.Person deviceOwner(String id) {
		requireReadable();
		Kernel.Person owner = Kernel.Person.getDefaultInstance();
		for (var row : people.proto().getEntriesList()) {
			if (row.hasDeleted()) continue;
			for (var device : row.getDevicesList()) {
				if (!id.equals(device.getCredentialId())) continue;
				if (!owner.getXid().isEmpty()) {
					throw new ReadFailure(ProtoException.FAILED_PRECONDITION, "ambiguous device owner");
				}
				owner = project(row);
			}
		}
		return owner;
	}

	@Override
	public synchronized Kernel.Person addDevice(String xid, Kernel.PersonalCredential credential) throws StatusException {
		var entry = active(xid);
		var owner = deviceOwner(credential.getCredentialId());
		if (!owner.getXid().isEmpty() && !owner.getXid().equals(xid)) {
			throw new StatusException(Status.PERMISSION_DENIED, "that device belongs to another account");
		}
		for (var device : entry.getDevicesList()) {
			if (!credential.getCredentialId().equals(device.getCredentialId())) continue;
			if (device.getRevokedAtMs() != 0) {
				throw new StatusException(Status.PERMISSION_DENIED, "that device credential is revoked");
			}
			return project(entry);
		}
		if (entry.getDevicesCount() >= KernelIdentityGraph.MAX_DEVICES_PER_PERSON) {
			throw new StatusException(Status.RESOURCE_EXHAUSTED, "account at device cap");
		}
		var edited = edit(entry);
		FlockHelpers.flockAddPersonEntryDevices(edited, storedDevice(credential), clock.now());
		return save(entry, edited);
	}

	@Override
	public synchronized Kernel.PersonalCredential revokeDevice(String xid, String id) throws StatusException {
		var entry = active(xid);
		for (var stored : entry.getDevicesList()) {
			if (!id.equals(stored.getCredentialId())) continue;
			if (stored.getRevokedAtMs() != 0) return device(stored);
			var edited = edit(entry);
			var now = clock.now();
			var revoked = stored.toBuilder().setRevokedAtMs(now.getWallMs()).build();
			FlockHelpers.flockAddPersonEntryDevices(edited, revoked, now);
			save(entry, edited);
			return device(revoked);
		}
		throw new StatusException(Status.NOT_FOUND, "that device is not one of this account's");
	}
}
