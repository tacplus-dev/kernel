// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.configpush.ConfigPushReceiver;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.common.credentials.Helpers;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import javax.annotation.Nullable;

/**
 * Each tenant's {@link Credentials.KernelTenantSettings} as kernel holds them
 * (kernel#70): pushed by the tenant's own Stratum over
 * {@code configpush.ConfigPush}, held in memory only, none for a tenant until
 * its first snapshot arrives, after every restart too.
 *
 * <p>The receiver is tacplus's generated one, which makes every rule of the
 * contract: only {@code spiffe://<td>/tenants/<tid>/services/stratum} in
 * kernel's trust domain, for a tid {@link TenantRegistry} holds or, when no
 * registry is followed, the record tid of a tenant in {@code Config.tenants}; a snapshot
 * first; a version held only above the one held. Kernel serves it itself, as
 * it serves every other service, since it runs no generated ServiceManager.
 */
final class TenantSettings {

	private static final Logger logger = LoggerFactory.getLogger(TenantSettings.class);

	/**
	 * Kernel's registered {@code tenant_slice_field} (proto/registry.yaml): the
	 * pushed slice's identity on the wire, the same number its durable
	 * {@code KernelTenantConfig} has in {@code TenantConfig}.
	 */
	static final int SLICE_FIELD = 1;

	private final ConfigPushReceiver receiver;
	private final ConfigMap configMap;

	/**
	 * @param configMap   kernel ConfigState accessor: a namespace's tenant and its tid
	 * @param registry    which tids may push: the tenant registry
	 * @param trustDomain kernel's own trust domain, the only one a Stratum is admitted from
	 * @param subject     authenticates the current call's token and returns its subject
	 */
	TenantSettings(ConfigMap configMap, ConfigPushReceiver.TenantRegistry registry, String trustDomain,
			ConfigPushReceiver.Subject subject) {
		this.configMap = configMap;
		this.receiver = new ConfigPushReceiver(List.of(new ConfigPushReceiver.Slice(SLICE_FIELD, value -> {
			Credentials.KernelTenantSettings settings = Credentials.KernelTenantSettings.parseFrom(value);
			Helpers.validateKernelTenantSettings(settings);
			return settings;
		})), subject);
		this.receiver.setTrustDomain(trustDomain);
		this.receiver.setTenantRegistry(registry);
		// A serving Stratum may not have delivered its initial snapshot yet.
		this.receiver.watch(this::reportSettings);
	}

	private synchronized void reportSettings(String tid, int field) {
		ConfigPushReceiver.Value held = receiver.get(tid, field);
		if (held == null) {
			logger.info("Sign-in settings removed tenant={}", tid);
		} else {
			logger.info("Sign-in settings applied tenant={} version={}", tid, held.version());
		}
	}

	/** The {@code configpush.ConfigPush} service kernel serves. */
	ConfigPushReceiver receiver() {
		return receiver;
	}

	/** The settings held for {@code tid}, or null while none are. */
	@Nullable
	Credentials.KernelTenantSettings byTid(String tid) {
		ConfigPushReceiver.Value held = tid == null ? null : receiver.get(tid, SLICE_FIELD);
		return held == null ? null : (Credentials.KernelTenantSettings) held.message();
	}

	/**
	 * The settings of the tenant at the top of {@code namespace} (a sub-tenant
	 * signs in under its top tenant's, as its token carries that tid), or null
	 * when the namespace is in no tenant kernel holds a tid for, or kernel holds
	 * none for the tenant.
	 */
	@Nullable
	Credentials.KernelTenantSettings byNamespace(String namespace) {
		try {
			return byTid(TenantIds.tidOfNamespace(configMap, namespace));
		} catch (ProtoException e) {
			return null;
		}
	}
}
