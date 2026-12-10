// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;

/**
 * Thin kernel-side adapter over the generated {@link Spiffe} helper.
 *
 * <p>SPIFFE identity construction and the authorization namespace grammar are
 * owned by tacplus (the generated {@code libs/spiffe} helper). This class keeps
 * the kernel server on a small, stable surface and centralizes two kernel
 * conventions:
 *
 * <ul>
 *   <li>Kernel-minted token subjects are location-agnostic service identities:
 *       {@code spiffe://<td>/system/services/<svc>} for a shared platform
 *       service, {@code spiffe://<td>/tenants/<tid>/services/<svc>} for a
 *       tenant-owned instance, rooted at its tenant's tid (kernel#23). The
 *       instance still acts in its tenant's name, {@code /tenants/<name>}:
 *       its token's namespace claim is resolved from the tid
 *       ({@link TenantIds#namespaceOfSubject}), never read off the path.</li>
 *   <li>The authorization-tree root is {@code "/"}, at-or-above every
 *       {@code /system...} and {@code /tenants...} namespace.</li>
 * </ul>
 */
public final class SpiffeIds {

	/** The namespace every shared platform service identity is rooted at. */
	public static final String SYSTEM_NAMESPACE = "/" + Spiffe.SYSTEM_SEGMENT;

	private SpiffeIds() {
	}

	/**
	 * Builds the canonical location-agnostic service SPIFFE URI for a
	 * kernel-minted token subject rooted at {@code /system}.
	 */
	public static String build(String trustDomain, String serviceName) {
		return build(trustDomain, "", serviceName);
	}

	/**
	 * Builds a kernel-minted service subject rooted at {@code namespace}: an
	 * empty namespace is the shared {@code /system} root, a tenant-owned
	 * service instance passes its tenant's {@link #tenantRoot}. The
	 * service name is the same location-agnostic service path either way, so
	 * {@code auth_services} patterns match a tenant instance exactly as they
	 * match the shared one.
	 */
	public static String build(String trustDomain, String namespace, String serviceName) {
		if (namespace == null || namespace.isEmpty()) {
			return Spiffe.serviceSpiffeId(trustDomain, "", serviceName);
		}
		return Spiffe.namespaceSpiffeId(trustDomain, namespace)
				+ "/" + Spiffe.SERVICES_SEGMENT + "/" + Spiffe.normalizeSegment(serviceName);
	}

	/** The root a tenant-owned instance's subject hangs from: {@code /tenants/<tid>}. */
	public static String tenantRoot(String tid) {
		return "/tenants/" + tid;
	}

	/**
	 * A person's identity: {@code spiffe://<td>/users/<xid>}. Rooted at the
	 * tree's root, not at any tenant — the XID names no tenant, cluster or IdP,
	 * so the same human is the same subject in every tenant's access token. The
	 * tenant is the token's {@code namespace} claim, never part of the subject.
	 */
	public static String userSubject(String trustDomain, String xid) {
		return Spiffe.userSpiffeId(trustDomain, namespaceRoot(), xid);
	}

	/**
	 * The XID of a person's subject, {@code spiffe://<td>/users/<xid>} and nothing
	 * longer, or null for any other subject — a tenant user's
	 * {@code /tenants/<t>/users/<u>} included.
	 */
	public static String xidOf(String subject) {
		if (!isSpiffeUri(subject)) {
			return null;
		}
		try {
			Spiffe.ParsedSpiffeId parsed = Spiffe.parseSpiffeId(subject);
			if (parsed.pathSegments.size() == 2 && Spiffe.USERS_SEGMENT.equals(parsed.pathSegments.get(0))) {
				return parsed.pathSegments.get(1);
			}
		} catch (IllegalArgumentException e) {
			// Not a SPIFFE id the grammar accepts, so not a person.
		}
		return null;
	}

	/** Returns true if the value is a SPIFFE URI. */
	public static boolean isSpiffeUri(String value) {
		return value != null && value.startsWith(Spiffe.SCHEME + "://");
	}

	/**
	 * Normalized namespace path of a SPIFFE URI, for example /system. For a
	 * tenant-owned service this is {@code /tenants/<tid>}, not the namespace it
	 * acts in: use {@link TenantIds#namespaceOfSubject} for that.
	 */
	public static String namespaceFromSpiffe(String spiffeId) {
		return Spiffe.namespaceFromSpiffe(spiffeId);
	}

	/**
	 * The authorization-tree root namespace. A token at the root is at-or-above
	 * any tenant/project/system namespace for level-or-below checks.
	 */
	public static String namespaceRoot() {
		return "/";
	}

	/**
	 * Location-agnostic service path of a service SPIFFE URI, with any system
	 * location segments stripped.
	 */
	public static String serviceName(String spiffeId) {
		return Spiffe.servicePathFromSpiffe(spiffeId);
	}

	/**
	 * The service a service or workload SPIFFE URI belongs to: its bare service
	 * label, with any {@code /workloads/<child>} suffix dropped. For a service
	 * id it equals {@link #serviceName}; for
	 * {@code spiffe://<td>/tenants/<tid>/services/tenantecho/workloads/pigeon-<run>}
	 * it is {@code tenantecho}.
	 */
	public static String owningServiceName(String spiffeId) {
		String path = serviceName(spiffeId);
		int slash = path.indexOf('/');
		return slash < 0 ? path : path.substring(0, slash);
	}
}
