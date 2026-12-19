// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.common.tenanttypes.Tenanttypes;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The tenant types a deployment declares ({@code Config.tenant_types},
 * tacplus-dev/tacplus#1273). Which tenants may exist is the downstream's
 * decision (kernel#142): every top-level tenant is of one declared type, kept
 * on its record ({@code Tenant.tenant_type}), and kernel enforces the type.
 *
 * <ul>
 *   <li>A tenant names a declared type ({@link #admit}).</li>
 *   <li>A singleton type has at most one tenant.</li>
 *   <li>A protected type's tenants are not offboarded by DeleteTenant
 *       ({@link #refuseOffboarding}).</li>
 *   <li>A FIXED type's tenants run the type's services and select none; a
 *       SUBSET type's tenants select one or more of them.</li>
 *   <li>Kernel does not start on a declaration that would invalidate a tenant
 *       it holds ({@link #checkHeld}): one of an undeclared type, a second of a
 *       singleton type, or a selection its type no longer allows.</li>
 * </ul>
 *
 * <p>The reserved {@code people} tenant has no type: kernel still seeds it
 * itself ({@link PeopleTenant}) until kernel#142 removes it.
 */
final class TenantTypes {

	/** No types declared: no tenant can be created. */
	static final TenantTypes NONE = new TenantTypes(Map.of());

	private static final String TENANTS_PREFIX = "/tenants/";
	private static final Pattern NAME = Pattern.compile("^[a-z][a-z0-9-]{0,62}$");

	private final Map<String, Tenanttypes.TenantType> types;

	private TenantTypes(Map<String, Tenanttypes.TenantType> types) {
		this.types = types;
	}

	/**
	 * Validates a deployment's declarations.
	 *
	 * @throws IllegalArgumentException for a malformed or duplicate name, an
	 *         unset selection, a malformed or repeated service, or a SUBSET type
	 *         with no service
	 */
	static TenantTypes of(List<Tenanttypes.TenantType> declared) {
		Map<String, Tenanttypes.TenantType> types = new LinkedHashMap<>();
		for (Tenanttypes.TenantType type : declared) {
			String name = type.getName();
			if (!NAME.matcher(name).matches()) {
				throw new IllegalArgumentException("tenant type \"" + name
						+ "\": a name is 1 to 63 of [a-z0-9-], starting with a letter");
			}
			if (types.putIfAbsent(name, type) != null) {
				throw new IllegalArgumentException("tenant type \"" + name + "\" is declared twice");
			}
			Set<String> services = new HashSet<>();
			for (String service : type.getServicesList()) {
				if (!NAME.matcher(service).matches()) {
					throw new IllegalArgumentException("tenant type \"" + name + "\": service \"" + service
							+ "\" is not a service name");
				}
				if (!services.add(service)) {
					throw new IllegalArgumentException("tenant type \"" + name + "\" lists service \""
							+ service + "\" twice");
				}
			}
			switch (type.getSelection()) {
				case TENANT_SERVICE_SELECTION_FIXED -> { }
				case TENANT_SERVICE_SELECTION_SUBSET -> {
					if (services.isEmpty()) {
						throw new IllegalArgumentException("tenant type \"" + name
								+ "\" selects by subset and so must list at least one service");
					}
				}
				default -> throw new IllegalArgumentException("tenant type \"" + name
						+ "\" must set selection to FIXED or SUBSET");
			}
		}
		return new TenantTypes(Map.copyOf(types));
	}

	/**
	 * Admits a new tenant of {@code typeName} selecting {@code services}, given
	 * the types of the top-level tenants already held.
	 *
	 * @param heldTypes the tenant_type of every live top-level tenant
	 * @throws ProtoException INVALID_ARGUMENT for no type, or a selection its
	 *         type does not allow; FAILED_PRECONDITION for an undeclared type;
	 *         ALREADY_EXISTS for a second tenant of a singleton type
	 */
	void admit(String typeName, List<String> services, Collection<String> heldTypes) throws ProtoException {
		if (typeName.isEmpty()) {
			throw new ProtoException(ProtoException.INVALID_ARGUMENT, "tenant_type is required");
		}
		Tenanttypes.TenantType type = types.get(typeName);
		if (type == null) {
			throw new ProtoException(ProtoException.FAILED_PRECONDITION,
					"tenant type \"" + typeName + "\" is not declared by this deployment");
		}
		String refused = refusedSelection(type, services);
		if (refused != null) {
			throw new ProtoException(ProtoException.INVALID_ARGUMENT, refused);
		}
		if (type.getSingleton() && heldTypes.contains(typeName)) {
			throw new ProtoException(ProtoException.ALREADY_EXISTS,
					"tenant type \"" + typeName + "\" is a singleton and already has its tenant");
		}
	}

	/**
	 * Refuses DeleteTenant of a tenant whose type is protected.
	 *
	 * @throws ProtoException FAILED_PRECONDITION
	 */
	void refuseOffboarding(Kernel.Tenant tenant) throws ProtoException {
		Tenanttypes.TenantType type = types.get(tenant.getTenantType());
		if (type != null && type.getProtected()) {
			throw new ProtoException(ProtoException.FAILED_PRECONDITION,
					"tenant type \"" + type.getName() + "\" is protected: its tenant is not offboarded");
		}
	}

	/**
	 * Checks the deployment's bootstrap tenants against the declarations,
	 * before kernel seeds any: each that names a type names a declared one and
	 * a selection it allows, and a singleton type is listed once. An entry
	 * naming no type only pins the tid and carries the Stratum seeds of a
	 * tenant kernel already holds; one kernel does not hold is seeded untyped
	 * and refused by {@link #checkHeld}. The {@code people} entry carries no
	 * type.
	 *
	 * @throws IllegalArgumentException naming every entry refused
	 */
	void checkBootstrap(List<Kernel.BootstrapTenant> tenants) {
		List<String> problems = new ArrayList<>();
		Map<String, List<String>> byType = new HashMap<>();
		for (Kernel.BootstrapTenant t : tenants) {
			String ns = TENANTS_PREFIX + t.getName();
			if (PeopleTenant.NAMESPACE.equals(ns)) {
				if (!t.getTenantType().isEmpty() || t.getServicesCount() != 0) {
					problems.add(ns + ": the reserved people tenant has no type");
				}
				continue;
			}
			if (t.getTenantType().isEmpty() && t.getServicesCount() == 0) {
				continue;
			}
			String problem = problemOf(t.getTenantType(), t.getServicesList());
			if (problem != null) {
				problems.add(ns + ": " + problem);
			} else {
				byType.computeIfAbsent(t.getTenantType(), k -> new ArrayList<>()).add(ns);
			}
		}
		singletonProblems(byType, problems);
		if (!problems.isEmpty()) {
			throw new IllegalArgumentException("bootstrap tenants do not match tenant_types: "
					+ String.join("; ", problems));
		}
	}

	/**
	 * Checks every live top-level tenant kernel holds against the
	 * declarations, so a declaration that would invalidate one (removing a type
	 * in use, making a type with two tenants a singleton, dropping a service a
	 * tenant selected, changing a selection mode in use) stops kernel instead of
	 * taking effect.
	 *
	 * @throws IllegalStateException naming every tenant the declarations invalidate
	 */
	void checkHeld(ConfigMap configMap) {
		List<String> problems = new ArrayList<>();
		Map<String, List<String>> byType = new HashMap<>();
		for (Map.Entry<String, Kernel.Tenant> held : heldTenants(configMap).entrySet()) {
			String ns = held.getKey();
			Kernel.Tenant tenant = held.getValue();
			if (PeopleTenant.NAMESPACE.equals(ns)) {
				continue;
			}
			String problem = problemOf(tenant.getTenantType(), tenant.getServicesList());
			if (problem != null) {
				problems.add(ns + ": " + problem);
			} else {
				byType.computeIfAbsent(tenant.getTenantType(), k -> new ArrayList<>()).add(ns);
			}
		}
		singletonProblems(byType, problems);
		if (!problems.isEmpty()) {
			throw new IllegalStateException("tenant_types would invalidate tenants kernel holds: "
					+ String.join("; ", problems));
		}
	}

	/** The tenant_type of every live top-level tenant {@code configMap} holds. */
	static List<String> heldTypes(ConfigMap configMap) {
		return heldTenants(configMap).values().stream().map(Kernel.Tenant::getTenantType).toList();
	}

	private static Map<String, Kernel.Tenant> heldTenants(ConfigMap configMap) {
		Kernel.ConfigState state = configMap.proto();
		Map<String, Kernel.Tenant> held = new LinkedHashMap<>();
		for (String ns : ClusterServer.tenantNamespaces(state.getTenantIdsList(),
				state.getTenantConfigsList(), state.getProjectConfigsList())) {
			if (!ns.equals(TenantIds.topTenantOf(ns))) {
				continue;
			}
			Kernel.Tenant tenant = configMap.getTenants(ns);
			if (!tenant.getName().isEmpty()) {
				held.put(ns, tenant);
			}
		}
		return held;
	}

	private String problemOf(String typeName, List<String> services) {
		if (typeName.isEmpty()) {
			return "no tenant_type";
		}
		Tenanttypes.TenantType type = types.get(typeName);
		if (type == null) {
			return "tenant type \"" + typeName + "\" is not declared";
		}
		return refusedSelection(type, services);
	}

	private void singletonProblems(Map<String, List<String>> byType, List<String> problems) {
		byType.forEach((name, namespaces) -> {
			if (namespaces.size() > 1 && types.get(name).getSingleton()) {
				problems.add("tenant type \"" + name + "\" is a singleton but has " + namespaces.size()
						+ " tenants: " + String.join(", ", namespaces));
			}
		});
	}

	/** Why {@code type} does not allow {@code services} as a tenant's selection, or null. */
	private static String refusedSelection(Tenanttypes.TenantType type, List<String> services) {
		if (type.getSelection() == Tenanttypes.TenantServiceSelection.TENANT_SERVICE_SELECTION_FIXED) {
			return services.isEmpty() ? null
					: "tenant type \"" + type.getName() + "\" is fixed: its tenants select no services";
		}
		if (services.isEmpty()) {
			return "tenant type \"" + type.getName() + "\" selects by subset: select at least one of "
					+ type.getServicesList();
		}
		Set<String> seen = new HashSet<>();
		for (String service : services) {
			if (!type.getServicesList().contains(service)) {
				return "tenant type \"" + type.getName() + "\" does not allow service \"" + service + "\"";
			}
			if (!seen.add(service)) {
				return "service \"" + service + "\" is selected twice";
			}
		}
		return null;
	}
}
