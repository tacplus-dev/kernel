// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;

import javax.annotation.Nullable;

/**
 * Each tenant's {@link Credentials.KernelTenantSettings} (kernel#70), read from
 * its own kernel config: {@code TenantAdmin.UpdateTenantConfig} writes them,
 * and kernel's snapshot restores them with the rest of the config before
 * kernel serves (kernel#134).
 */
final class TenantSettings {

	private final ConfigMap configMap;

	TenantSettings(ConfigMap configMap) {
		this.configMap = configMap;
	}

	/**
	 * The settings of the tenant at the top of {@code namespace} (a sub-tenant
	 * signs in under its top tenant's, as its token carries that tid), or null
	 * when the namespace is in no tenant, or its tenant has none.
	 *
	 * @throws ProtoException the config could not be read: not the same as none, on
	 *                        which a refresh would take the deployment's lifetimes
	 */
	@Nullable
	Credentials.KernelTenantSettings byNamespace(String namespace) throws ProtoException {
		String tenant = TenantIds.topTenantOf(namespace);
		if (tenant == null) {
			return null;
		}
		var kernel = configMap.getTenantConfigs(tenant).getConfig().getKernel();
		return kernel.hasSettings() ? kernel.getSettings() : null;
	}
}
