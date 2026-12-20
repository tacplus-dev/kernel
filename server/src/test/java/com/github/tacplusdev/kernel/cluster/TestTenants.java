// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.common.tenanttypes.Tenanttypes;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.signin.Signin;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.google.gson.JsonObject;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.util.JsonFormat;

import java.util.List;
import java.util.function.Function;

/** Tenant fixtures including legacy descendants, which CreateTenant no longer provisions. */
final class TestTenants {

	private static final String TENANTS_PREFIX = "/tenants/";

	/**
	 * Every tenant's sign-in settings offering every provider: what a test that
	 * signs people in to a tenant, about something else, wires
	 * ({@link IdentityServiceImpl#setTenantSettings}), since kernel refuses a
	 * sign-in into a tenant it holds no settings for (kernel#70).
	 */
	static final Function<String, Credentials.KernelTenantSettings> ANY_SIGN_IN = namespace -> signInSettings(
			Signin.Provider.PROVIDER_APPLE, Signin.Provider.PROVIDER_GOOGLE,
			Signin.Provider.PROVIDER_MICROSOFT, Signin.Provider.PROVIDER_CUSTOM);

	/**
	 * The tenant type of tests about something else: one repeatable type with
	 * a fixed selection of no services (tacplus-dev/tacplus#1273).
	 */
	static final String TYPE = "customer";

	/**
	 * The personal identity tenant of tests about something else: a downstream's
	 * declared singleton, protected type carrying personal_identity (kernel#142),
	 * named {@code people} as one might name it, and its one tenant.
	 */
	static final Tenanttypes.TenantType PEOPLE_TYPE = Tenanttypes.TenantType.newBuilder().setName("people")
			.setSingleton(true).setProtected(true).setPersonalIdentity(true)
			.setSelection(Tenanttypes.TenantServiceSelection.TENANT_SERVICE_SELECTION_FIXED).build();
	static final String PEOPLE = "/tenants/people";
	static final String PEOPLE_TID = "peop0001";

	static final TenantTypes TYPES = TenantTypes.of(List.of(Tenanttypes.TenantType.newBuilder().setName(TYPE)
			.setSelection(Tenanttypes.TenantServiceSelection.TENANT_SERVICE_SELECTION_FIXED).build(), PEOPLE_TYPE));

	private TestTenants() {
	}

	/**
	 * Seeds {@link #PEOPLE} as kernel's boot does: its bootstrap entry, then its
	 * fixed IdP set from {@code credentials}.
	 */
	static void seedPeople(ConfigMap configMap, List<Kernel.PeopleIdpCredential> credentials) throws ProtoException {
		if (configMap.getTenants(PEOPLE).getName().isEmpty()) {
			TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(Kernel.BootstrapTenant.newBuilder()
					.setName("people").setTid(PEOPLE_TID).setTenantType(PEOPLE_TYPE.getName()).build()), TYPES);
		}
		PersonalIdentityTenant.seed(configMap, PEOPLE, credentials);
	}

	/** Live Acme and People rows for minting tests, including the permanent ID index. */
	static ConfigMap acmeAndPeople() {
		ConfigMap configMap = new ConfigMap(new InMemoryManager());
		try {
			seedPeople(configMap, List.of());
			TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(
					Kernel.BootstrapTenant.newBuilder().setName("acme").setTid("acme0001").build()));
		} catch (ProtoException e) {
			throw new AssertionError(e);
		}
		return configMap;
	}

	/** A verified root token for direct handler tests, including any explicit off-catalog grants. */
	static Caller rootCaller(String... extraGrants) {
		var entitlements = TenantAdminServiceImpl.buildFullEntitlements().toBuilder()
				.addAllGrants(List.of(extraGrants)).build();
		var payload = new JsonObject();
		payload.addProperty("namespace", "/");
		payload.addProperty("sub", "cred-pair:root");
		try {
			payload.addProperty("service_entitlements", JsonFormat.printer().print(entitlements));
		} catch (InvalidProtocolBufferException e) {
			throw new AssertionError(e);
		}
		return new Caller(payload.toString(), "test");
	}

	static Caller provisioner() {
		var payload = new JsonObject();
		payload.addProperty("namespace", "/system");
		payload.addProperty("sub", SpiffeIds.build("kernel.test", "/system", "provisioner"));
		return new Caller(payload.toString(), "test");
	}

	/** A tenant's sign-in settings offering {@code providers}, valid as the receiver validates them. */
	static Credentials.KernelTenantSettings signInSettings(Signin.Provider... providers) {
		return Credentials.KernelTenantSettings.newBuilder()
				.setSignin(Signin.Tenant.newBuilder()
						.addAllProviders(List.of(providers))
						.setJoinMode(Signin.JoinMode.JOIN_MODE_AUTOMATIC)
						.setMergeRedirectSeconds(2_592_000)
						.setRegistrationGraceSeconds(2_592_000)
						.setMaxProofAgeSeconds(86_400)
						.setDnsLapseGraceSeconds(604_800))
				.build();
	}

	/** The tenant at {@code ns}, made as kernel makes it. */
	static Kernel.Tenant create(TenantAdminServiceImpl admin, ConfigMap configMap, String ns) throws ProtoException {
		return create(admin, configMap, ns, Kernel.Constraints.getDefaultInstance());
	}

	/** The tenant at {@code ns} under {@code constraints}, made as kernel makes it. */
	static Kernel.Tenant create(TenantAdminServiceImpl admin, ConfigMap configMap, String ns,
			Kernel.Constraints constraints) throws ProtoException {
		String rest = ns.startsWith(TENANTS_PREFIX) ? ns.substring(TENANTS_PREFIX.length()) : "";
		if (rest.isEmpty()) {
			return admin.createTenant(TestTenants.provisioner(), Kernel.CreateTenantRequest.newBuilder()
					.setTenantType(TYPE).setTenantNamespace(ns).setConstraints(constraints).build());
		}
		// Legacy data remains readable and deletable without creating it via the RPC.
		rest = rest.substring(rest.lastIndexOf('/') + 1);
		Kernel.Tenant existing = configMap.getTenants(ns);
		if (!existing.getName().isEmpty()) {
			throw new ProtoException(ProtoException.ALREADY_EXISTS, "tenant already exists at " + ns);
		}
		TenantAdminServiceImpl.seedBootstrapTenant(configMap, ns,
				Kernel.BootstrapTenant.newBuilder().setName(rest).build(), TenantTypes.NONE);
		Kernel.Tenant seeded = configMap.getTenants(ns).toBuilder().setConstraints(constraints).build();
		configMap.putTenants(ns, seeded);
		return seeded;
	}
}
