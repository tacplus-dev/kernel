// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.common.tenanttypes.Tenanttypes;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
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
	/** A personal identity type under a name kernel has never heard of (kernel#142). */
	static final Tenanttypes.TenantType INDIVIDUALS = personal(type("individuals", true, true, FIXED));

	static Tenanttypes.TenantType personal(Tenanttypes.TenantType type) {
		return type.toBuilder().setPersonalIdentity(true).build();
	}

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

	// ---- the personal identity role (kernel#142) ----

	@Test
	void personalIdentityIsOnOneProtectedSingletonType() {
		for (var bad : List.of(
				List.of(personal(type("individuals", false, true, FIXED))),
				List.of(personal(type("individuals", true, false, FIXED))),
				List.of(personal(type("individuals", false, false, FIXED))),
				List.of(INDIVIDUALS, personal(HOME)))) {
			var e = assertThrows(IllegalArgumentException.class, () -> TenantTypes.of(bad), bad.toString());
			assertTrue(e.getMessage().contains("personal_identity"), e.getMessage());
		}
		assertEquals("/tenants/individuals", TenantTypes.of(List.of(TEAM, INDIVIDUALS)).personalNamespace());
		assertEquals("/tenants/home", TenantTypes.of(List.of(personal(HOME))).personalNamespace());
	}

	@Test
	void noTypeCarryingTheRoleMeansNoPersonalIdentityTenant() {
		assertNull(TenantTypes.NONE.personalNamespace());
		assertNull(TenantTypes.of(List.of()).personalNamespace());
		assertNull(TenantTypes.of(List.of(HOME, TEAM, CUSTOMER)).personalNamespace(),
				"a protected singleton is not the personal identity tenant unless it says so");
	}

	@Test
	void thePersonalIdentityTenantComesOnlyFromTheBootstrapTenantsNamedAfterItsType() throws Exception {
		var types = TenantTypes.of(List.of(TEAM, INDIVIDUALS));
		assertDoesNotThrow(() -> types.checkBootstrap(List.of(bootstrap("individuals", "individuals"))));
		var misnamed = assertThrows(IllegalArgumentException.class,
				() -> types.checkBootstrap(List.of(bootstrap("folks", "individuals"))));
		assertTrue(misnamed.getMessage().contains("/tenants/folks"), misnamed.getMessage());
		// CreateTenant never makes it: under its name the namespace is not
		// administrable, and under another the type is not admitted.
		for (var refusal : Map.of("individuals", ProtoException.PERMISSION_DENIED,
				"folks", ProtoException.FAILED_PRECONDITION).entrySet()) {
			assertEquals(refusal.getValue(), code(assertThrows(ProtoException.class,
					() -> admin(TEAM, INDIVIDUALS).createTenant(TestTenants.provisioner(),
							create(refusal.getKey(), "individuals")))),
					refusal.getKey());
		}
		assertTrue(configMap.proto().getTenantsList().isEmpty());
	}

	@Test
	void thePersonalIdentityTenantHasNoAdmin() throws Exception {
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(bootstrap("individuals", "individuals")));
		var admin = admin(TEAM, INDIVIDUALS);
		assertEquals(ProtoException.PERMISSION_DENIED, code(assertThrows(ProtoException.class,
				() -> admin.deleteTenant(TestTenants.rootCaller(), delete("individuals")))));
		assertEquals(ProtoException.PERMISSION_DENIED, code(assertThrows(ProtoException.class,
				() -> admin.updateTenantConfig(TestTenants.rootCaller(), Kernel.SetTenantConfigRequest.newBuilder()
						.setTenantNamespace("/tenants/individuals").build()))));
		// Without the role the same name is an ordinary tenant.
		var people = admin(TEAM).createTenant(TestTenants.provisioner(), create("people", "team"));
		assertTrue(Character.isLetter(people.getTid().charAt(0)), "a minted tid, not a reserved one");
	}

	@Test
	void aHeldTenantOfThePersonalIdentityTypeMustBeNamedAfterIt() throws Exception {
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(bootstrap("folks", "home")));
		assertDoesNotThrow(() -> TenantTypes.of(List.of(HOME)).checkHeld(configMap));
		var e = assertThrows(IllegalStateException.class,
				() -> TenantTypes.of(List.of(personal(HOME))).checkHeld(configMap));
		assertTrue(e.getMessage().contains("/tenants/folks"), e.getMessage());
	}

	/** Under its name, only a tenant of the personal identity type is the personal identity tenant. */
	@Test
	void thePersonalIdentityTenantIsOfThePersonalIdentityType() throws Exception {
		var types = TenantTypes.of(List.of(TEAM, INDIVIDUALS));
		var listed = assertThrows(IllegalArgumentException.class,
				() -> types.checkBootstrap(List.of(bootstrap("individuals", "team"))));
		assertTrue(listed.getMessage().contains("/tenants/individuals"), listed.getMessage());
		// A tenant kernel already holds under that name, of another type.
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(bootstrap("individuals", "team")));
		assertDoesNotThrow(() -> TenantTypes.of(List.of(TEAM)).checkHeld(configMap));
		var held = assertThrows(IllegalStateException.class, () -> types.checkHeld(configMap));
		assertTrue(held.getMessage().contains("/tenants/individuals"), held.getMessage());
	}

	/** Every person's token names the tenant, so the chassis grammar must accept its namespace. */
	@Test
	void thePersonalIdentityTypeIsNotNamedAfterAReservedTag() {
		for (String reserved : List.of("users", "system", "services", "workspaces")) {
			var e = assertThrows(IllegalArgumentException.class,
					() -> TenantTypes.of(List.of(personal(type(reserved, true, true, FIXED)))), reserved);
			assertTrue(e.getMessage().contains("personal_identity"), e.getMessage());
			assertDoesNotThrow(() -> TenantTypes.of(List.of(type(reserved, true, true, FIXED))), reserved);
		}
	}

	/** Persons belong to the tenant the role marked, so the role cannot leave it while kernel holds it. */
	@Test
	void thePersonalIdentityRoleStaysOnTheTenantItMarked() throws Exception {
		var types = TenantTypes.of(List.of(TEAM, INDIVIDUALS));
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(bootstrap("individuals", "individuals")), types);
		assertTrue(configMap.getTenants("/tenants/individuals").getPersonalIdentity(), "marked as kernel creates it");
		PersonalIdentityTenant.seed(configMap, "/tenants/individuals", List.of());
		assertTrue(configMap.getTenants("/tenants/individuals").getPersonalIdentity());
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(bootstrap("individuals", "individuals")));
		assertTrue(configMap.getTenants("/tenants/individuals").getPersonalIdentity(), "a re-seed keeps the mark");

		assertDoesNotThrow(() -> TenantTypes.of(List.of(TEAM, INDIVIDUALS)).checkHeld(configMap));
		var unmarked = type("individuals", true, true, FIXED);
		for (var moved : List.of(List.of(TEAM, unmarked), List.of(unmarked, personal(HOME)))) {
			var e = assertThrows(IllegalStateException.class, () -> TenantTypes.of(moved).checkHeld(configMap),
					moved.toString());
			assertTrue(e.getMessage().contains("/tenants/individuals"), e.getMessage());
		}
	}

	/**
	 * Only the tenant kernel creates as the personal identity tenant is it: an
	 * ordinary tenant it already holds under that name, of that type, is not
	 * converted when the type takes the role (kernel#142).
	 */
	@Test
	void anOrdinaryTenantHeldDoesNotBecomeThePersonalIdentityTenant() throws Exception {
		var ordinary = type("individuals", true, true, FIXED);
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(bootstrap("individuals", "individuals")),
				TenantTypes.of(List.of(TEAM, ordinary)));
		assertFalse(configMap.getTenants("/tenants/individuals").getPersonalIdentity());
		assertDoesNotThrow(() -> TenantTypes.of(List.of(TEAM, ordinary)).checkHeld(configMap));

		var types = TenantTypes.of(List.of(TEAM, INDIVIDUALS));
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(bootstrap("individuals", "individuals")), types);
		assertFalse(configMap.getTenants("/tenants/individuals").getPersonalIdentity(), "a held tenant is not marked");
		var e = assertThrows(IllegalStateException.class, () -> types.checkHeld(configMap));
		assertTrue(e.getMessage().contains("/tenants/individuals") && e.getMessage().contains("ordinary tenant"),
				e.getMessage());
		var seeded = assertThrows(IllegalStateException.class,
				() -> PersonalIdentityTenant.seed(configMap, "/tenants/individuals", List.of(Kernel.PeopleIdpCredential
						.newBuilder().setProvider(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_GOOGLE)
						.setClientId("c").setClientSecret("s").build())));
		assertTrue(seeded.getMessage().contains("ordinary tenant"), seeded.getMessage());
		assertFalse(configMap.getTenantConfigs("/tenants/individuals").getConfig().hasOauth(), "no fixed IdP set");
		assertFalse(configMap.getTenants("/tenants/individuals").getPersonalIdentity());
	}

	/** It has no admin: a tenant someone administers does not become it. */
	@Test
	void anAdministeredTenantDoesNotBecomeThePersonalIdentityTenant() throws Exception {
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(bootstrap("individuals", "individuals")),
				TenantTypes.of(List.of(INDIVIDUALS)));
		configMap.putTenantConfigs("/tenants/individuals", Kernel.TenantConfigEntry.newBuilder()
				.setTenantName("/tenants/individuals")
				.setConfig(com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass.TenantConfig
						.newBuilder().setKernel(Credentials.KernelTenantConfig.newBuilder()
								.addCredPairs(Credentials.CredPair.newBuilder().setId("admin").setTenantName("/tenants/individuals")
										.setPublicKey(com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass.Jwk.newBuilder().setKid("admin").setCreated(1_800_000_000L)))))
				.build());
		var e = assertThrows(IllegalStateException.class,
				() -> PersonalIdentityTenant.seed(configMap, "/tenants/individuals", List.of()));
		assertTrue(e.getMessage().contains("cred_pairs"), e.getMessage());
		assertFalse(configMap.getTenantConfigs("/tenants/individuals").getConfig().hasOauth(), "no fixed IdP set");
	}

	@Test
	void thePersonalIdentitySeedNeedsItsTenant() throws Exception {
		var e = assertThrows(IllegalStateException.class,
				() -> PersonalIdentityTenant.seed(configMap, "/tenants/individuals", List.of()));
		assertTrue(e.getMessage().contains("/tenants/individuals"), e.getMessage());
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(bootstrap("individuals", "individuals")),
				TenantTypes.of(List.of(INDIVIDUALS)));
		PersonalIdentityTenant.seed(configMap, "/tenants/individuals", List.of(Kernel.PeopleIdpCredential.newBuilder()
				.setProvider(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_GOOGLE).setClientId("c").setClientSecret("s")
				.build()));
		assertEquals(1, configMap.getTenantConfigs("/tenants/individuals").getConfig().getOauth().getProvidersCount());
		assertTrue(configMap.getTenants("/people").getName().isEmpty());
		assertTrue(configMap.getTenants(TestTenants.PEOPLE).getName().isEmpty(), "no /tenants/people");
	}

	// ---- restore is no longer built in (kernel#142) ----

	@Test
	void restoreIsAnOrdinaryTenantName() throws Exception {
		var restore = admin(TEAM).createTenant(TestTenants.provisioner(), create("restore", "team"));
		assertTrue(Character.isLetter(restore.getTid().charAt(0)), "a minted tid, not a reserved one");
		admin(TEAM).deleteTenant(TestTenants.rootCaller(), delete("restore"));
	}

	/**
	 * AP-2 (tacplus-dev/tacplus#1295): kernel names no built-in tenant, neither
	 * restore nor people (kernel#142). People is the declared personal identity
	 * role, never a name or a fixed tid.
	 */
	@Test
	void noKernelSourceNamesABuiltInTenant() throws Exception {
		var hardwired = java.util.regex.Pattern.compile("RestoreTenant|PeopleTenant\\b|tenants/(restore|people)\\b"
				+ "|\\b0000000[12]\\b|TenantIds\\.(RESTORE|PEOPLE)|\"(people|restore)\"|\\bname:\\s*(people|restore)\\b");
		// The one "people" literal that names no tenant: the people table's snapshot label.
		String allowed = "snapshotReader(\"people\", people::proto)";
		int scanned = 0;
		for (var root : List.of(java.nio.file.Path.of("src/main"), java.nio.file.Path.of("../proto"))) {
			assertTrue(java.nio.file.Files.isDirectory(root), root.toAbsolutePath().toString());
			try (var files = java.nio.file.Files.walk(root)) {
				for (var file : files.filter(java.nio.file.Files::isRegularFile).toList()) {
					String text = new String(java.nio.file.Files.readAllBytes(file),
							java.nio.charset.StandardCharsets.ISO_8859_1).replace(allowed, "");
					var found = hardwired.matcher(text);
					assertFalse(found.find(), () -> file + " names " + found.group());
					scanned++;
				}
			}
		}
		assertTrue(scanned > 50, "scanned " + scanned + " files");
	}

	// ---- bootstrap tenants ----

	@Test
	void bootstrapTenantsAreCheckedAgainstTheDeclarationsBeforeSeeding() {
		var types = TenantTypes.of(List.of(HOME, TEAM, CUSTOMER));
		assertDoesNotThrow(() -> types.checkBootstrap(List.of(
				bootstrap("people", "team"), bootstrap("home", "home"), bootstrap("red", "team"),
				bootstrap("blue", "team"), bootstrap("acme", "customer", "mailbox"))));
		// An untyped entry is a held tenant's tid pin and seeds; checkHeld refuses a new one.
		assertDoesNotThrow(() -> types.checkBootstrap(List.of(bootstrap("acme", ""))));
		for (var bad : List.of(
				List.of(bootstrap("acme", "", "mailbox")),
				List.of(bootstrap("acme", "nope")),
				List.of(bootstrap("home", "home"), bootstrap("home2", "home")),
				List.of(bootstrap("acme", "customer")),
				List.of(bootstrap("red", "team", "tenantecho")))) {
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
		return Kernel.BootstrapTenant.newBuilder().setName(name).setTenantType(type).addAllServices(List.of(services))
				.setTid((name + "zzzzzzzz").substring(0, 8)).build();
	}
}
