// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.collection.CollectionRuntime;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Top-level creation, legacy descendant cleanup, and entitlement boundaries. */
class TenantAdminServiceImplTest {

	private static final String ACME = "/tenants/acme";
	private static final String GRANDCHILD = "/tenants/acme/ghost/evil";

	private ConfigMap configMap;
	private TenantAdminServiceImpl impl;

	@BeforeEach
	void setUp() throws Exception {
		configMap = new ConfigMap(new InMemoryManager());
		impl = new TenantAdminServiceImpl(configMap, () -> "test.schematic.io", () -> {}, TestTenants.TYPES);
		// /tenants/acme exists with a real, bounded ceiling: read-only config access.
		configMap.putTenants(ACME, Kernel.Tenant.newBuilder()
				.setName("acme")
				.setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE)
				.setConstraints(ceiling("KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG"))
				.build());
	}

	@Test
	void noNestedCreationEvenWithinTheParentCeiling() {
		for (String name : List.of(ACME + "/sub", GRANDCHILD)) {
			for (String grant : List.of("KERNEL_ANY", "KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG")) {
				var request = Kernel.CreateTenantRequest.newBuilder().setTenantType(TestTenants.TYPE).setTenantNamespace(name)
						.setConstraints(ceiling(grant)).build();
				var refused = assertThrows(ProtoException.class, () -> impl.createTenant(TestTenants.provisioner(), request));
				assertEquals(ProtoException.INVALID_ARGUMENT, refused.getCode());
				assertTrue(configMap.getTenants(name).getName().isEmpty());
				assertTrue(configMap.getProjectConfigs(name + "/default").getProjectNamespace().isEmpty());
			}
		}
		assertTrue(configMap.proto().getTenantIdsList().isEmpty());
	}

	@Test
	void existingLegacyParentStillCannotCreateDescendants() {
		TestTenants.create(impl, configMap, ACME + "/ghost");
		var request = Kernel.CreateTenantRequest.newBuilder().setTenantType(TestTenants.TYPE).setTenantNamespace(GRANDCHILD).build();
		assertEquals(ProtoException.INVALID_ARGUMENT,
				assertThrows(ProtoException.class, () -> impl.createTenant(TestTenants.provisioner(), request)).getCode());
		assertTrue(configMap.getTenants(GRANDCHILD).getName().isEmpty());
	}

	@Test
	void malformedAndReservedNamesNeverAllocateAnId() {
		for (String name : List.of("/system", "/tenants/", "/tenants/a_b", "/tenants/..",
				"/tenants/invalid-", "/tenants/" + "x".repeat(64), "/tenants/abcdef12",
				"/tenants/people")) {
			var request = Kernel.CreateTenantRequest.newBuilder().setTenantType(TestTenants.TYPE).setTenantNamespace(name).build();
			assertThrows(ProtoException.class, () -> impl.createTenant(TestTenants.provisioner(), request));
			assertTrue(configMap.getTenants(name).getName().isEmpty());
		}
		assertTrue(configMap.proto().getTenantIdsList().isEmpty());
	}

	@Test
	void topLevelCreationPreservesConstraints() {
		var constraints = ceiling("KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG");
		var request = Kernel.CreateTenantRequest.newBuilder().setTenantType(TestTenants.TYPE).setTenantNamespace("/tenants/globex")
				.setConstraints(constraints).build();
		var created = impl.createTenant(TestTenants.provisioner(), request);
		assertEquals(constraints, created.getConstraints());
		assertEquals(created, configMap.getTenants("/tenants/globex"));
	}

	@Test
	void dataGrantsAndScopeCannotWidenTheCeiling() {
		var grants = List.of("KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG");
		var data = List.of("KERNEL_TENANT_CONSTRAINTS");
		var limit = fullCeiling(grants, List.of(), "PRINCIPAL_SCOPE_SELF_ONLY").getEntitlementsCeiling();
		assertFalse(TenantAdminServiceImpl.entitlementsSubsetOf(
				fullCeiling(grants, data, "PRINCIPAL_SCOPE_SELF_ONLY").getEntitlementsCeiling(), limit));
		assertFalse(TenantAdminServiceImpl.entitlementsSubsetOf(
				fullCeiling(grants, List.of(), "PRINCIPAL_SCOPE_ANY").getEntitlementsCeiling(), limit));
	}

	@Test
	void dataGrantsAndScopeWithinTheCeilingAreAllowed() {
		var grants = List.of("KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG");
		var data = List.of("KERNEL_TENANT_CONSTRAINTS");
		assertTrue(TenantAdminServiceImpl.entitlementsSubsetOf(
				fullCeiling(grants, data, "PRINCIPAL_SCOPE_SELF_ONLY").getEntitlementsCeiling(),
				fullCeiling(grants, data, "PRINCIPAL_SCOPE_SUBTREE").getEntitlementsCeiling()));
	}

	/**
	 * The orphaning exploit. DeleteTenant removed only the named tenant's record
	 * and config, leaving every nested tenant beneath it live — its cred_pairs
	 * kept minting tokens under a parent that no longer existed. Against the
	 * unfixed handler this call SUCCEEDS and /tenants/acme/sub survives, with no
	 * tenant above it to ever narrow or revoke it.
	 */
	@Test
	void deleteTenantRefusesToOrphanNestedTenants() throws Exception {
		TestTenants.create(impl, configMap, ACME + "/sub", ceiling("KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG"));

		ProtoException e = assertThrows(ProtoException.class,
				() -> impl.deleteTenant(null, Kernel.DeleteTenantRequest.newBuilder()
						.setTenantNamespace(ACME)
						.build()));

		assertEquals(ProtoException.FAILED_PRECONDITION, e.getCode(), e.getMessage());
		assertTrue(e.getMessage().contains(ACME + "/sub"),
				"error should name the nested tenant, got: " + e.getMessage());

		// Nothing was partially removed.
		assertEquals("acme", configMap.getTenants(ACME).getName());
		assertEquals("sub", configMap.getTenants(ACME + "/sub").getName());
		assertEquals(ACME + "/sub/default",
				configMap.getProjectConfigs(ACME + "/sub/default").getProjectNamespace());
	}

	/** Negative control: leaf-first deletion of the whole subtree still works. */
	@Test
	void deleteTenantDeletesALeafTenantAndThenItsParent() throws Exception {
		TestTenants.create(impl, configMap, ACME + "/sub", ceiling("KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG"));

		impl.deleteTenant(null, Kernel.DeleteTenantRequest.newBuilder()
				.setTenantNamespace(ACME + "/sub")
				.build());
		assertTrue(configMap.getTenants(ACME + "/sub").getName().isEmpty());

		impl.deleteTenant(null, Kernel.DeleteTenantRequest.newBuilder()
				.setTenantNamespace(ACME)
				.build());
		assertTrue(configMap.getTenants(ACME).getName().isEmpty());
	}

	/**
	 * A project config row must have a live tenant above it. Without this check a
	 * SetProjectConfig under a namespace with no tenant record creates an orphan:
	 * ListProjects returns it (it filters on immediate-child shape, not on tenant
	 * existence) and DeleteTenant, which refuses on nested tenants, says nothing
	 * about nested projects.
	 */
	@Test
	void setProjectConfigRefusesAProjectWithNoTenantAboveIt() {
		ProtoException e = assertThrows(ProtoException.class,
				() -> impl.updateProjectConfig(null, Kernel.SetProjectConfigRequest.newBuilder()
						.setProjectNamespace("/tenants/ghost/prod")
						.setConfig(Kernel.ProjectConfig.getDefaultInstance())
						.build()));

		assertEquals(ProtoException.NOT_FOUND, e.getCode(), e.getMessage());
		assertTrue(e.getMessage().contains("/tenants/ghost"),
				"error should name the missing tenant, got: " + e.getMessage());
		assertTrue(configMap.getProjectConfigs("/tenants/ghost/prod").getProjectNamespace().isEmpty(),
				"the orphan project row must not have been written");
	}

	/** A suspended tenant is no more a home for new project config than a missing one. */
	@Test
	void setProjectConfigRefusesAProjectUnderASuspendedTenant() throws Exception {
		configMap.putTenants(ACME, configMap.getTenants(ACME).toBuilder()
				.setStatus(Kernel.TenantStatus.TENANT_STATUS_SUSPENDED)
				.build());

		ProtoException e = assertThrows(ProtoException.class,
				() -> impl.updateProjectConfig(null, Kernel.SetProjectConfigRequest.newBuilder()
						.setProjectNamespace(ACME + "/prod")
						.setConfig(Kernel.ProjectConfig.getDefaultInstance())
						.build()));

		assertEquals(ProtoException.NOT_FOUND, e.getCode(), e.getMessage());
	}

	/** Negative control: an active tenant still takes project config normally. */
	@Test
	void setProjectConfigWritesUnderALiveTenant() throws Exception {
		impl.updateProjectConfig(null, Kernel.SetProjectConfigRequest.newBuilder()
				.setProjectNamespace(ACME + "/prod")
				.setConfig(Kernel.ProjectConfig.getDefaultInstance())
				.build());

		assertEquals(ACME + "/prod",
				configMap.getProjectConfigs(ACME + "/prod").getProjectNamespace());
	}

	/**
	 * A zero limit is what a caller sends when it omits page_size — the ordinary
	 * "give me the default page" wiring. Returning an empty item list alongside
	 * the real total hands back a page nobody can act on and no cursor to resume
	 * from.
	 */
	@Test
	void listProjectsWithNoLimitReturnsTheDefaultPageRatherThanNothing() throws Exception {
		impl.updateProjectConfig(null, Kernel.SetProjectConfigRequest.newBuilder()
				.setProjectNamespace(ACME + "/prod")
				.setConfig(Kernel.ProjectConfig.getDefaultInstance())
				.build());
		impl.updateProjectConfig(null, Kernel.SetProjectConfigRequest.newBuilder()
				.setProjectNamespace(ACME + "/staging")
				.setConfig(Kernel.ProjectConfig.getDefaultInstance())
				.build());

		CollectionRuntime.Page<Kernel.ProjectNamespace> page = impl.listProjects(
				null,
				Kernel.ListProjectsRequest.newBuilder().setTenantNamespace(ACME).build(),
				new CollectionRuntime.PageParams(0, null));

		assertEquals(2, page.total);
		assertEquals(2, page.items.size(), "a zero limit must page, not return nothing");
		assertEquals(ACME + "/prod", page.items.get(0).getProjectNamespace());
		assertEquals(ACME + "/staging", page.items.get(1).getProjectNamespace());
	}

	/** And an explicit limit still bounds the page and hands back a cursor. */
	@Test
	void listProjectsHonoursAnExplicitLimit() throws Exception {
		impl.updateProjectConfig(null, Kernel.SetProjectConfigRequest.newBuilder()
				.setProjectNamespace(ACME + "/prod")
				.setConfig(Kernel.ProjectConfig.getDefaultInstance())
				.build());
		impl.updateProjectConfig(null, Kernel.SetProjectConfigRequest.newBuilder()
				.setProjectNamespace(ACME + "/staging")
				.setConfig(Kernel.ProjectConfig.getDefaultInstance())
				.build());

		CollectionRuntime.Page<Kernel.ProjectNamespace> page = impl.listProjects(
				null,
				Kernel.ListProjectsRequest.newBuilder().setTenantNamespace(ACME).build(),
				new CollectionRuntime.PageParams(1, null));

		assertEquals(1, page.items.size());
		assertEquals(2, page.total);
		assertEquals(List.of(ACME + "/prod"), page.nextAfter.keys);
	}

	private static Kernel.Constraints fullCeiling(
			List<String> grants, List<String> dataGrants, String principalScope) {
		return Kernel.Constraints.newBuilder()
				.setEntitlementsCeiling(Entitlements.TokenEntitlements.newBuilder()
						.addAllGrants(grants)
						.addAllDataGrants(dataGrants)
						.setPrincipalScope(principalScope))
				.build();
	}

	private static Kernel.Constraints ceiling(String... grants) {
		Entitlements.TokenEntitlements.Builder entitlements = Entitlements.TokenEntitlements.newBuilder();
		for (String g : grants) {
			entitlements.addGrants(g);
		}
		return Kernel.Constraints.newBuilder().setEntitlementsCeiling(entitlements).build();
	}
}
