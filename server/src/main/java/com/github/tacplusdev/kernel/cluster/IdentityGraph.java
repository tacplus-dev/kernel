// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;

import io.grpc.Status;
import java.util.List;
import java.util.function.Predicate;

/**
 * The identity graph: XIDs, the {@code (idp_id, provider_subject)} links that
 * resolve to them, and each person's tenant memberships.
 *
 * <p>This is the contract of the people service (decision records
 * {@code identity-session-credential-2026-10-25} and
 * {@code stratum-per-tenant-2026-10-25}): a service in the personal identity
 * tenant owns the graph on that tenant's Stratum, and kernel calls it. Until
 * that service exists, {@link KernelIdentityGraph} implements this contract on
 * kernel's own state, so moving the graph is swapping the implementation, not
 * changing a caller. Every write here is one of the record's: the first-login
 * create, a membership the first time an org routes a person, Link (merge),
 * Unlink, delete account and sign out everywhere, a device enrolled on or
 * revoked from a person, a deleted tenant's memberships removed (the
 * tenant-deletion record), a sign-in's time and an XID aged out (the same
 * record's XID ageing). Everything else kernel does with identity — the
 * session credential, its proofs, Merge and Unmerge, the per-tenant exchange —
 * is stateless and stays in kernel.
 *
 * <p>Each operation is atomic on its own. The invariants are per entry: a link
 * key resolves to at most one XID, and an XID is never reused.
 */
interface IdentityGraph {

	/**
	 * Wires the personal identity tenant ({@link TenantTypes#personalNamespace}),
	 * which every person created from now on is a member of; null, the default,
	 * is none (kernel#142).
	 */
	void setPersonalNamespace(@javax.annotation.Nullable String namespace);

	/** A login's person, and whether this call created it (the XID began here). */
	record Resolved(Kernel.Person person, boolean created) {
	}

	/**
	 * The person a verified login resolves to, created on first sight with this
	 * link and, when the deployment has one, the personal identity tenant's
	 * membership. Refuses a disabled or deleted person, and a new person while
	 * sign-ups are paused.
	 */
	Resolved resolveOrCreate(String idpId, String providerSubject) throws IdentityServiceImpl.StatusException;

	/**
	 * Records that {@code tenantNamespace}'s IdP routed this person into it, the
	 * first time; later calls read and write nothing. A revoked membership is
	 * refused, never revived.
	 */
	Kernel.Person addMembership(String xid, String tenantNamespace) throws IdentityServiceImpl.StatusException;

	/**
	 * A deleted tenant's memberships (kernel#19): removed from every person who
	 * holds one, at or below {@code tenantNamespace}, tombstoned people
	 * included, with the tenants' company mappings and pairwise identifiers
	 * (kernel#26). The people stay; a person exists outside every tenant.
	 * Returns how many people held one.
	 */
	int removeTenantMemberships(String tenantNamespace) throws IdentityServiceImpl.StatusException;

	/** The person with this XID, or the default (empty) instance when there is none. */
	Kernel.Person person(String xid);

	/** The XID a link resolves to, or {@code ""} when the link is not bound. */
	String xidForLink(String idpId, String providerSubject);

	/** Checks the current person under the graph lock, before links move. */
	@FunctionalInterface
	interface LinkCheck {
		void check(Kernel.Person person) throws IdentityServiceImpl.StatusException;
	}

	/** Refuses an existing index row, both at the personal leg and under the final write. */
	default void requireUnboundLink(String xid, String idpId, String subject)
			throws IdentityServiceImpl.StatusException {
		String owner = xidForLink(idpId, subject);
		if (owner.equals(xid)) {
			throw IdentityServiceImpl.linkRefused(Status.ALREADY_EXISTS,
					Kernel.PersonalLinkRefusal.PERSONAL_LINK_REFUSAL_ALREADY_LINKED,
					"this account is already one of your sign-ins");
		}
		if (!owner.isEmpty()) {
			throw IdentityServiceImpl.linkRefused(Status.ALREADY_EXISTS,
					Kernel.PersonalLinkRefusal.PERSONAL_LINK_REFUSAL_LINKED_TO_ANOTHER_PERSON,
					"this account belongs to another person");
		}
	}

	/** Adds an unbound personal link after mayAdd checks the current person and spends the step. */
	Kernel.Person addPersonalLink(String xid, String idpId, String subject, LinkCheck mayAdd)
			throws IdentityServiceImpl.StatusException;

	/**
	 * Link: the loser's links and memberships move to the survivor, its index
	 * rows are repointed, and it is tombstoned with a redirect. {@code mayAbsorb}
	 * is evaluated on the loser as stored at the moment of the write; when it
	 * refuses, nothing moves and FAILED_PRECONDITION is thrown. Before it,
	 * {@code checkSurvivor} runs on the survivor as stored, under the same
	 * lock: the person that gains the links must still be one a personal link
	 * may be added to (kernel#26, K3); what it throws, nothing moves.
	 */
	Kernel.Person mergePeople(String survivorXid, String loserXid, LinkCheck checkSurvivor,
			Predicate<Kernel.Person> mayAbsorb)
			throws IdentityServiceImpl.StatusException;

	/**
	 * A company tenant's mapping of {@code subject} (kernel#26), disabled or
	 * not, or the default (empty) instance when the tenant has none.
	 */
	Kernel.CompanyMapping companyMapping(String tenantNamespace, String subject);

	/** The pairwise identifier's row, or the default (empty) instance when there is none. */
	Kernel.PairwiseIdRow pairwiseId(String pairwiseId);

	/** What {@link #bindCompanySubject} bound: the person, the mapping, and whether the person began here. */
	record BoundCompany(Kernel.Person person, Kernel.CompanyMapping mapping, boolean created) {
	}

	/**
	 * The binding step's write (kernel#26), the only one that sets what a
	 * company mapping points at: {@code subject} in {@code tenantNamespace}
	 * is bound to the person the personal link resolves to, created with that
	 * link when it has none, or, with no personal link, to a new person with
	 * none (a company-born XID). Without {@code mayCreatePerson} (a re-bind)
	 * the personal link must resolve to a person kernel holds already, and
	 * nothing is made (FAILED_PRECONDITION). The tenant's pairwise identifier for the
	 * person is made on its first mapping there, and the membership with it.
	 * All of it under one lock, so concurrent first sign-ins are serialized: a
	 * subject the tenant has mapped already is refused (ALREADY_EXISTS) and
	 * nothing is written, unless {@code mayReplace}, evaluated on the mapping
	 * as stored at the moment of the write, allows a re-bind of one that fails
	 * closed.
	 */
	BoundCompany bindCompanySubject(String tenantNamespace, String subject,
			@javax.annotation.Nullable String personalIdpId,
			@javax.annotation.Nullable String personalSubject,
			boolean mayCreatePerson,
			Predicate<Kernel.CompanyMapping> mayReplace) throws IdentityServiceImpl.StatusException;


	/** Unlink: removes one link from the person; the next login with it starts a new person. */
	Kernel.Person removeLink(String xid, String idpId, String providerSubject) throws IdentityServiceImpl.StatusException;

	/** Delete account: every link revoked, the generation bumped, the person tombstoned. */
	void deleteAccount(String xid) throws IdentityServiceImpl.StatusException;

	/**
	 * XID ageing (kernel#20): every live person whose last sign-in
	 * ({@code Person.last_signed_in_at_ms}) is before {@code signedInBeforeMs} is
	 * deleted as {@link #deleteAccount} deletes. Each person is read again under
	 * the write, so a sign-in during the sweep keeps them. A person with no
	 * recorded sign-in is left, and their clock starts now. A disabled,
	 * deleted or merged person is left as it is. Returns the XIDs aged out;
	 * throws, aging out nobody, when the people cannot be read.
	 */
	List<String> ageOut(long signedInBeforeMs) throws IdentityServiceImpl.StatusException;

	/** Sign out everywhere: one bump of the person's generation. */
	Kernel.Person bumpGeneration(String xid) throws IdentityServiceImpl.StatusException;

	/**
	 * The person holding the device credential {@code credentialId} (revoked or
	 * not), or the default (empty) instance when no person does. One key belongs
	 * to at most one person.
	 */
	Kernel.Person deviceOwner(String credentialId);

	/**
	 * Enrols a device credential on the person. Enrolling one the person already
	 * holds changes nothing; one held by another person, a revoked one, or one
	 * past the per-person cap is refused.
	 */
	Kernel.Person addDevice(String xid, Kernel.PersonalCredential credential)
			throws IdentityServiceImpl.StatusException;

	/**
	 * Marks one of the person's device credentials revoked and returns it;
	 * NOT_FOUND when the person holds no such credential. Revoking twice returns
	 * the mark already there.
	 */
	Kernel.PersonalCredential revokeDevice(String xid, String credentialId)
			throws IdentityServiceImpl.StatusException;
}
