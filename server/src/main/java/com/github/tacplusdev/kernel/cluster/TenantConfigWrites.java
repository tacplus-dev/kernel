// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;

/**
 * The one way kernel changes a tenant's stored config entry: a compare-and-set
 * against the entry the change was computed from, retried on the entry another
 * kernel wrote in between (kernel#115).
 *
 * <p>Every writer reads the entry, changes part of it and writes the whole
 * entry back. Written with a plain put, a change another node completed between
 * the read and the write was lost: a mint recording {@code last_used_at} put a
 * revoked workload key back without its {@code revoked_at}. Here the write lands
 * only on the entry it was computed from; otherwise the change is computed
 * again from the entry now stored.
 */
final class TenantConfigWrites {

	/**
	 * Attempts before giving up. Each failed attempt means another write to the
	 * same tenant landed in between, so this many is contention no tenant sees.
	 */
	static final int MAX_ATTEMPTS = 64;

	private TenantConfigWrites() {
	}

	/** A change to one tenant's config entry. */
	@FunctionalInterface
	interface Change {
		/**
		 * The entry to store in place of {@code current}, or null to write nothing.
		 * {@code current} has no {@code tenant_name} when none is stored. It may
		 * run more than once, each time on the entry then stored, so it computes
		 * from {@code current} alone.
		 */
		Kernel.TenantConfigEntry apply(Kernel.TenantConfigEntry current) throws ProtoException;
	}

	/** The entry stored once {@link #update} returns, and whether it wrote it. */
	record Written(Kernel.TenantConfigEntry entry, boolean wrote) {
	}

	/**
	 * Applies {@code change} to {@code tenantNamespace}'s stored entry and
	 * writes the result only if the entry is still the one it was computed
	 * from, else computes it again; ABORTED after {@link #MAX_ATTEMPTS}.
	 */
	static Written update(ConfigMap configMap, String tenantNamespace, Change change) throws ProtoException {
		for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
			Kernel.TenantConfigEntry current = configMap.getTenantConfigs(tenantNamespace);
			Kernel.TenantConfigEntry next = change.apply(current);
			if (next == null || next.equals(current)) {
				return new Written(current, false);
			}
			if (current.getTenantName().isEmpty()) {
				if (configMap.putIfAbsentTenantConfigs(tenantNamespace, next) == next) {
					return new Written(next, true);
				}
			} else if (configMap.replaceTenantConfigs(tenantNamespace, current, next)) {
				return new Written(next, true);
			}
		}
		throw new ProtoException(ProtoException.ABORTED,
				"the config of " + tenantNamespace + " changed under " + MAX_ATTEMPTS + " attempts to write it");
	}
}
