// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.types.common.tenanttypes.Tenanttypes;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Downstream-declared tenant types (tacplus-dev/tacplus#1273): kernel holds no
 * tenant kinds of its own (kernel#142), and enforces the ones the deployment
 * declares in {@code Config.tenant_types}.
 */
class TenantTypesTest {

	private static final Tenanttypes.TenantServiceSelection FIXED =
			Tenanttypes.TenantServiceSelection.TENANT_SERVICE_SELECTION_FIXED;
	private static final Tenanttypes.TenantServiceSelection SUBSET =
			Tenanttypes.TenantServiceSelection.TENANT_SERVICE_SELECTION_SUBSET;

	/** One protected singleton type: a People-style tenant, declared by the downstream. */
	static final Tenanttypes.TenantType HOME = type("home", true, true, FIXED, "profiles");
	/** Repeatable types: uniform and variable service selections. */
	static final Tenanttypes.TenantType TEAM = type("team", false, false, FIXED, "tenantecho");
	static final Tenanttypes.TenantType CUSTOMER = type("customer", false, false, SUBSET, "tenantecho", "mailbox");

	private final ConfigMap configMap = new ConfigMap(new InMemoryManager());

	static Tenanttypes.TenantType type(String name, boolean singleton, boolean isProtected,
			Tenanttypes.TenantServiceSelection selection, String... services) {
		return Tenanttypes.TenantType.newBuilder().setName(name).setSingleton(singleton).setProtected(isProtected)
				.setSelection(selection).addAllServices(List.of(services)).build();
	}

	private TenantAdminServiceImpl admin(Tenanttypes.TenantType... declared) {
		return new TenantAdminServiceImpl(configMap, () -> "kernel.test", null, TenantTypes.of(List.of(declared)));
	}

	private static Kernel.CreateTenantRequest create(String name, String type, String... services) {
		return Kernel.CreateTenantRequest.newBuilder().setTenantNamespace("/tenants/" + name)
				.setTenantType(type).addAllServices(List.of(services)).build();
	}

	private static Kernel.DeleteTenantRequest delete(String name) {
		return Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace("/tenants/" + name).build();
	}

	private static int code(ProtoException e) {
		return e.getCode();
	}

	// ---- declarations ----

	@Test
	void malformedDeclarationsAreRefused() {
		for (var bad : List.of(
				List.of(type("Home", false, false, FIXED)),
				List.of(type("", false, false, FIXED)),
				List.of(type("a".repeat(64), false, false, FIXED)),
				List.of(TEAM, type("team", true, false, FIXED)),
				List.of(type("team", false, false, Tenanttypes.TenantServiceSelection.TENANT_SERVICE_SELECTION_UNSPECIFIED)),
				List.of(type("team", false, false, SUBSET)),
				List.of(type("team", false, false, FIXED, "echo", "echo")),
				List.of(type("team", false, false, FIXED, "Echo")))) {
			assertThrows(IllegalArgumentException.class, () -> TenantTypes.of(bad), bad.toString());
		}
		assertDoesNotThrow(() -> TenantTypes.of(List.of(HOME, TEAM, CUSTOMER, type("bare", false, false, FIXED))));
	}

	// ---- zero types ----

	@Test
	void withNoTypesDeclaredNoTenantCanBeCreated() {
		var admin = new TenantAdminServiceImpl(configMap, () -> "kernel.test", null);
		var e = assertThrows(ProtoException.class, () -> admin.createTenant(TestTenants.provisioner(),
				create("acme", "team")));
		assertEquals(ProtoException.FAILED_PRECONDITION, code(e));
		assertTrue(configMap.getTenants("/tenants/acme").getName().isEmpty());
		assertDoesNotThrow(() -> TenantTypes.NONE.checkHeld(configMap));
	}

	@Test
	void aTenantMustNameADeclaredType() {
		var admin = admin(TEAM);
		assertEquals(ProtoException.INVALID_ARGUMENT, code(assertThrows(ProtoException.class,
				() -> admin.createTenant(TestTenants.provisioner(), create("acme", "")))));
		assertEquals(ProtoException.FAILED_PRECONDITION, code(assertThrows(ProtoException.class,
				() -> admin.createTenant(TestTenants.provisioner(), create("acme", "customer", "tenantecho")))));
		assertTrue(configMap.getTenants("/tenants/acme").getName().isEmpty());
	}

	// ---- one singleton type ----

	@Test
	void aSingletonTypeHasOneTenant() throws Exception {
		var admin = admin(HOME, TEAM);
		var home = admin.createTenant(TestTenants.provisioner(), create("home", "home"));
		assertEquals("home", home.getTenantType());
		assertEquals("home", configMap.getTenants("/tenants/home").getTenantType());
		var second = assertThrows(ProtoException.class,
				() -> admin.createTenant(TestTenants.provisioner(), create("other-home", "home")));
		assertEquals(ProtoException.ALREADY_EXISTS, code(second));
		assertTrue(configMap.getTenants("/tenants/other-home").getName().isEmpty());
		// Another type is not counted against it.
		admin.createTenant(TestTenants.provisioner(), create("acme", "team"));
	}

	@Test
	void aSingletonsTenantCanBeCreatedAgainOnceItIsGone() throws Exception {
		var unprotected = type("home", true, false, FIXED);
		var admin = admin(unprotected);
		admin.createTenant(TestTenants.provisioner(), create("home", "home"));
		admin.deleteTenant(TestTenants.rootCaller(), delete("home"));
		admin.createTenant(TestTenants.provisioner(), create("home2", "home"));
	}

	@Test
	void aProtectedTenantIsNotOffboarded() throws Exception {
		var admin = admin(HOME, TEAM);
		admin.createTenant(TestTenants.provisioner(), create("home", "home"));
		var e = assertThrows(ProtoException.class, () -> admin.deleteTenant(TestTenants.rootCaller(), delete("home")));
		assertEquals(ProtoException.FAILED_PRECONDITION, code(e));
		assertFalse(configMap.getTenants("/tenants/home").getName().isEmpty(), "it is still there");
		assertTrue(configMap.getTenantIds(configMap.getTenants("/tenants/home").getTid()).getTombstonedAtMs() == 0);
		// An unprotected type's tenant is.
		admin.createTenant(TestTenants.provisioner(), create("acme", "team"));
		admin.deleteTenant(TestTenants.rootCaller(), delete("acme"));
		assertTrue(configMap.getTenants("/tenants/acme").getName().isEmpty());
	}

	// ---- several repeatable types ----

	@Test
	void repeatableTypesHoldManyTenantsEachWithItsSelection() throws Exception {
		var admin = admin(TEAM, CUSTOMER);
		admin.createTenant(TestTenants.provisioner(), create("red", "team"));
		admin.createTenant(TestTenants.provisioner(), create("blue", "team"));
		admin.createTenant(TestTenants.provisioner(), create("acme", "customer", "tenantecho"));
		admin.createTenant(TestTenants.provisioner(), create("globex", "customer", "mailbox", "tenantecho"));
		assertEquals(List.of(), configMap.getTenants("/tenants/red").getServicesList());
		assertEquals(List.of("tenantecho"), configMap.getTenants("/tenants/acme").getServicesList());
		assertEquals(List.of("mailbox", "tenantecho"), configMap.getTenants("/tenants/globex").getServicesList());
		assertEquals(List.of("customer", "customer", "team", "team"),
				TenantTypes.heldTypes(configMap).stream().sorted().toList());
		assertDoesNotThrow(() -> TenantTypes.of(List.of(TEAM, CUSTOMER)).checkHeld(configMap));
	}

	@Test
	void aSelectionItsTypeDoesNotAllowIsRefused() {
		var admin = admin(TEAM, CUSTOMER);
		for (var bad : List.of(
				create("a", "team", "tenantecho"),          // fixed: selects nothing
				create("b", "customer"),                     // subset: selects at least one
				create("c", "customer", "llmproxy"),         // not allowed by the type
				create("d", "customer", "mailbox", "mailbox"))) {
			var e = assertThrows(ProtoException.class, () -> admin.createTenant(TestTenants.provisioner(), bad),
					bad.toString());
			assertEquals(ProtoException.INVALID_ARGUMENT, code(e), bad.toString());
			assertTrue(configMap.getTenants(bad.getTenantNamespace()).getName().isEmpty());
		}
	}

	// ---- configuration changes against persisted tenants ----

	@Test
	void aDeclarationThatInvalidatesAHeldTenantIsRefused() throws Exception {
		var admin = admin(HOME, TEAM, CUSTOMER);
		admin.createTenant(TestTenants.provisioner(), create("home", "home"));
		admin.createTenant(TestTenants.provisioner(), create("red", "team"));
		admin.createTenant(TestTenants.provisioner(), create("blue", "team"));
		admin.createTenant(TestTenants.provisioner(), create("acme", "customer", "mailbox"));
		assertDoesNotThrow(() -> TenantTypes.of(List.of(HOME, TEAM, CUSTOMER)).checkHeld(configMap));
		// Loosening is allowed: protection off, another service allowed, a fixed
		// type's services changed for all its tenants at once.
		assertDoesNotThrow(() -> TenantTypes.of(List.of(type("home", true, false, FIXED),
				type("team", false, false, FIXED, "tenantecho", "mailbox"),
				type("customer", false, false, SUBSET, "tenantecho", "mailbox", "llmproxy"))).checkHeld(configMap));

		for (var bad : List.of(
				List.of(TEAM, CUSTOMER),                                              // removes "home", in use
				List.of(HOME, type("team", true, false, FIXED, "tenantecho"), CUSTOMER), // two teams, now a singleton
				List.of(HOME, TEAM, type("customer", false, false, SUBSET, "tenantecho")), // drops mailbox, selected
				List.of(HOME, TEAM, type("customer", false, false, FIXED, "mailbox")),  // subset to fixed in use
				List.of(HOME, type("team", false, false, SUBSET, "tenantecho"), CUSTOMER))) { // fixed to subset in use
			var e = assertThrows(IllegalStateException.class, () -> TenantTypes.of(bad).checkHeld(configMap),
					bad.toString());
			assertTrue(e.getMessage().contains("/tenants/"), e.getMessage());
		}
		var none = assertThrows(IllegalStateException.class, () -> TenantTypes.NONE.checkHeld(configMap));
		for (String ns : List.of("/tenants/home", "/tenants/red", "/tenants/blue", "/tenants/acme")) {
			assertTrue(none.getMessage().contains(ns), none.getMessage());
		}
	}

	@Test
	void theReservedPeopleTenantIsNotTyped() throws Exception {
		PeopleTenant.seed(configMap, List.of());
		assertDoesNotThrow(() -> TenantTypes.NONE.checkHeld(configMap));
		assertEquals(ProtoException.PERMISSION_DENIED, code(assertThrows(ProtoException.class,
				() -> admin(TEAM).createTenant(TestTenants.provisioner(), create("people", "team")))));
	}

	// ---- restore is no longer built in (kernel#142) ----

	@Test
	void restoreIsAnOrdinaryTenantName() throws Exception {
		var restore = admin(TEAM).createTenant(TestTenants.provisioner(), create("restore", "team"));
		assertTrue(Character.isLetter(restore.getTid().charAt(0)), "a minted tid, not a reserved one");
		admin(TEAM).deleteTenant(TestTenants.rootCaller(), delete("restore"));
	}

	/** AP-2 (tacplus-dev/tacplus#1295): kernel names no built-in restore tenant. */
	@Test
	void noKernelSourceNamesRestoreAsABuiltInTenant() throws Exception {
		var main = java.nio.file.Path.of("src/main");
		assertTrue(java.nio.file.Files.isDirectory(main), main.toAbsolutePath().toString());
		try (var files = java.nio.file.Files.walk(main)) {
			for (var file : files.filter(f -> f.toString().endsWith(".java")).toList()) {
				String text = java.nio.file.Files.readString(file);
				for (String hardwired : List.of("RestoreTenant", "tenants/restore", "00000002", "TenantIds.RESTORE")) {
					assertFalse(text.contains(hardwired), file + " names " + hardwired);
				}
			}
		}
	}

	// ---- bootstrap tenants ----

	@Test
	void bootstrapTenantsAreCheckedAgainstTheDeclarationsBeforeSeeding() {
		var types = TenantTypes.of(List.of(HOME, TEAM, CUSTOMER));
		assertDoesNotThrow(() -> types.checkBootstrap(List.of(
				bootstrap("people", ""), bootstrap("home", "home"), bootstrap("red", "team"),
				bootstrap("blue", "team"), bootstrap("acme", "customer", "mailbox"))));
		// An untyped entry is a held tenant's tid pin and seeds; checkHeld refuses a new one.
		assertDoesNotThrow(() -> types.checkBootstrap(List.of(bootstrap("acme", ""))));
		for (var bad : List.of(
				List.of(bootstrap("acme", "", "mailbox")),
				List.of(bootstrap("acme", "nope")),
				List.of(bootstrap("home", "home"), bootstrap("home2", "home")),
				List.of(bootstrap("acme", "customer")),
				List.of(bootstrap("red", "team", "tenantecho")),
				List.of(bootstrap("people", "team")))) {
			assertThrows(IllegalArgumentException.class, () -> types.checkBootstrap(bad), bad.toString());
		}
	}

	@Test
	void aSeededTenantKeepsItsTypeAndSelection() throws Exception {
		TenantAdminServiceImpl.seedBootstrapTenants(configMap,
				List.of(bootstrap("acme", "customer", "tenantecho", "mailbox")));
		var acme = configMap.getTenants("/tenants/acme");
		assertEquals("customer", acme.getTenantType());
		assertEquals(List.of("tenantecho", "mailbox"), acme.getServicesList());
		for (var changed : List.of(bootstrap("acme", "team"), bootstrap("acme", "customer", "tenantecho"))) {
			assertThrows(ProtoException.class,
					() -> TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(changed)));
		}
		assertEquals(acme, configMap.getTenants("/tenants/acme"));
		// A selection is a set: the same services listed in another order are no change.
		TenantAdminServiceImpl.seedBootstrapTenants(configMap,
				List.of(bootstrap("acme", "customer", "mailbox", "tenantecho")));
		assertEquals(acme, configMap.getTenants("/tenants/acme"));
		// An entry naming no type keeps the record as it is.
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(bootstrap("acme", "")));
		assertEquals(acme, configMap.getTenants("/tenants/acme"));
	}

	@Test
	void anUntypedBootstrapEntryForANewTenantStopsKernel() throws Exception {
		var types = TenantTypes.of(List.of(TEAM));
		var entries = List.of(bootstrap("acme", ""));
		types.checkBootstrap(entries);
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, entries);
		var e = assertThrows(IllegalStateException.class, () -> types.checkHeld(configMap));
		assertTrue(e.getMessage().contains("/tenants/acme: no tenant_type"), e.getMessage());
	}

	/** A bootstrap entry; its tid follows from its name, so a repeated entry names the same tid. */
	static Kernel.BootstrapTenant bootstrap(String name, String type, String... services) {
		var b = Kernel.BootstrapTenant.newBuilder().setName(name).setTenantType(type).addAllServices(List.of(services));
		if (!name.equals("people")) {
			b.setTid((name + "zzzzzzzz").substring(0, 8));
		}
		return b.build();
	}
}
