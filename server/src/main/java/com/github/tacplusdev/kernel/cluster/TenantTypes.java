// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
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
import javax.annotation.Nullable;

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
 *   <li>At most one type carries {@code personal_identity}, and only a
 *       singleton, protected one. Its tenant, named after it, is the personal
 *       identity tenant ({@link #personalNamespace}); it comes only from the
 *       deployment's bootstrap tenants, marked when kernel creates it
 *       ({@link #isPersonal}). An ordinary tenant kernel already holds under
 *       that name does not become it.</li>
 * </ul>
 */
final class TenantTypes {

	/** No types declared: no tenant can be created. */
	static final TenantTypes NONE = new TenantTypes(Map.of());

	private static final String TENANTS_PREFIX = "/tenants/";
	private static final Pattern NAME = Pattern.compile("^[a-z][a-z0-9-]{0,62}$");

	private final Map<String, Tenanttypes.TenantType> types;
	/** The type carrying personal_identity, or null. */
	@Nullable
	private final Tenanttypes.TenantType personal;

	private TenantTypes(Map<String, Tenanttypes.TenantType> types) {
		this.types = types;
		this.personal = types.values().stream().filter(Tenanttypes.TenantType::getPersonalIdentity)
				.findFirst().orElse(null);
	}

	/**
	 * Validates a deployment's declarations.
	 *
	 * @throws IllegalArgumentException for a malformed or duplicate name, an
	 *         unset selection, a malformed or repeated service, a SUBSET type
	 *         with no service, or personal_identity on more than one type, on
	 *         one that is not a protected singleton, or on one whose tenant
	 *         namespace the SPIFFE grammar refuses
	 */
	static TenantTypes of(List<Tenanttypes.TenantType> declared) {
		Map<String, Tenanttypes.TenantType> types = new LinkedHashMap<>();
		String personal = null;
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
			if (type.getPersonalIdentity()) {
				if (!type.getSingleton() || !type.getProtected()) {
					throw new IllegalArgumentException("tenant type \"" + name
							+ "\" carries personal_identity and so must be singleton and protected");
				}
				if (personal != null) {
					throw new IllegalArgumentException("tenant types \"" + personal + "\" and \"" + name
							+ "\" both carry personal_identity; at most one type may");
				}
				// Its tenant is /tenants/<name>, which every person's token names: the
				// chassis grammar must accept it (no reserved tag is a tenant name).
				String ns = TENANTS_PREFIX + name;
				String refused;
				try {
					refused = Spiffe.normalizeNamespace(ns).equals(ns) ? null : "it normalises otherwise";
				} catch (IllegalArgumentException e) {
					refused = e.getMessage();
				}
				if (refused != null) {
					throw new IllegalArgumentException("tenant type \"" + name + "\" carries personal_identity, but "
							+ ns + " is not a valid tenant namespace: " + refused);
				}
				personal = name;
			}
		}
		return new TenantTypes(Map.copyOf(types));
	}

	/**
	 * The personal identity tenant's namespace, {@code /tenants/<name>} of the
	 * type carrying {@code personal_identity}, or null when no type does: then
	 * kernel has no personal identity tenant.
	 */
	@Nullable
	String personalNamespace() {
		return personal == null ? null : TENANTS_PREFIX + personal.getName();
	}

	/**
	 * Whether a tenant {@code ns} of {@code typeName} is the personal identity
	 * tenant: kernel marks the record ({@code Tenant.personal_identity}) when it
	 * creates that tenant from the bootstrap tenants, in the same write.
	 */
	boolean isPersonal(String ns, String typeName) {
		return personal != null && typeName.equals(personal.getName()) && ns.equals(personalNamespace());
	}

	/**
	 * Admits a new tenant of {@code typeName} selecting {@code services}, given
	 * the types of the top-level tenants already held.
	 *
	 * @param heldTypes the tenant_type of every live top-level tenant
	 * @throws ProtoException INVALID_ARGUMENT for no type, or a selection its
	 *         type does not allow; FAILED_PRECONDITION for an undeclared type, or
	 *         the personal identity type, whose tenant only the deployment's
	 *         bootstrap tenants give; ALREADY_EXISTS for a second tenant of a
	 *         singleton type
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
		if (type.getPersonalIdentity()) {
			throw new ProtoException(ProtoException.FAILED_PRECONDITION, "tenant type \"" + typeName
					+ "\" carries personal_identity: its tenant comes only from the deployment's bootstrap tenants");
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
	 * a selection it allows, a singleton type is listed once, and the personal
	 * identity type's tenant is named after it. An entry naming no type only
	 * pins the tid and carries the Stratum seeds of a tenant kernel already
	 * holds; one kernel does not hold is seeded untyped and refused by
	 * {@link #checkHeld}.
	 *
	 * @throws IllegalArgumentException naming every entry refused
	 */
	void checkBootstrap(List<Kernel.BootstrapTenant> tenants) {
		List<String> problems = new ArrayList<>();
		Map<String, List<String>> byType = new HashMap<>();
		for (Kernel.BootstrapTenant t : tenants) {
			String ns = TENANTS_PREFIX + t.getName();
			if (t.getTenantType().isEmpty() && t.getServicesCount() == 0) {
				continue;
			}
			String problem = problemOf(ns, t.getTenantType(), t.getServicesList());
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
	 * tenant selected, changing a selection mode in use, moving personal_identity
	 * onto a type whose tenant is named otherwise, or off the tenant it marked,
	 * or onto the type of an ordinary tenant kernel holds unmarked) stops kernel
	 * instead of taking effect.
	 *
	 * @throws IllegalStateException naming every tenant the declarations invalidate
	 */
	void checkHeld(ConfigMap configMap) {
		List<String> problems = new ArrayList<>();
		Map<String, List<String>> byType = new HashMap<>();
		for (Map.Entry<String, Kernel.Tenant> held : heldTenants(configMap).entrySet()) {
			String ns = held.getKey();
			Kernel.Tenant tenant = held.getValue();
			String problem;
			if (tenant.getPersonalIdentity() && !ns.equals(personalNamespace())) {
				problem = "it is the personal identity tenant persons belong to: no other tenant type, or none, may "
						+ "take personal_identity from \"" + tenant.getTenantType() + "\" while kernel holds it";
			} else if (!tenant.getPersonalIdentity() && ns.equals(personalNamespace())) {
				// Unmarked, it was created as an ordinary tenant: making it the personal
				// identity tenant would replace its IdP set and pin the role to it.
				problem = "it is an ordinary tenant (created without the personal identity mark): kernel does not "
						+ "convert it into the personal identity tenant";
			} else {
				problem = problemOf(ns, tenant.getTenantType(), tenant.getServicesList());
			}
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

	private String problemOf(String ns, String typeName, List<String> services) {
		if (typeName.isEmpty()) {
			return "no tenant_type";
		}
		Tenanttypes.TenantType type = types.get(typeName);
		if (type == null) {
			return "tenant type \"" + typeName + "\" is not declared";
		}
		if (personal != null && ns.equals(personalNamespace()) && !typeName.equals(personal.getName())) {
			return "the personal identity tenant is of tenant type \"" + personal.getName() + "\", not \""
					+ typeName + "\"";
		}
		if (type.getPersonalIdentity() && !ns.equals(TENANTS_PREFIX + typeName)) {
			return "tenant type \"" + typeName + "\" carries personal_identity: its tenant is "
					+ TENANTS_PREFIX + typeName;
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
