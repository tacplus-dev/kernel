// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A top-level tenant's ceiling (kernel#81). The tenant registry and the boot
 * seed make a top-level tenant with no {@code entitlements_ceiling}, and no RPC
 * sets one, so the unset ceiling has to mean what it means for the tenants root
 * above it: unbounded (decisions/2026-09-21-people-tenant-bootstrap.md §3).
 * Read as "nothing granted", it refused every pair holding a grant, so the root
 * pair could never install the tenant's required admin pair.
 *
 * <p>The tenants here are made the way production makes them, with no
 * constraints written by hand.
 *
 * <p>A grant from outside kernel's catalog ({@code DOPPELGANGER_*}) normalized
 * to nothing in {@code Grants.containsAll}, on both sides: a sub-tenant's ceiling
 * could not hold one, and a pair holding one passed any ceiling. Such a grant is
 * compared as the literal token.
 */
class TopLevelTenantCeilingTest {

	private static final String ALPHA = "/tenants/alpha";
	private static final String DOPPELGANGER = "DOPPELGANGER_DOPPELGANGER_UPDATE_TENANT_CONTEXT";
	private static final List<String> ADMIN = List.of(
			"KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG", "KERNEL_TENANT_ADMIN_UPDATE_TENANT_CONFIG");

	private final ConfigMap configMap = new ConfigMap(new InMemoryManager());
	private final TenantAdminServiceImpl admin =
			new TenantAdminServiceImpl(configMap, () -> "test.schematic.io", () -> {});

	private static final JwkOuterClass.Jwk KEY = key();

	private static JwkOuterClass.Jwk key() {
		List<JwkOuterClass.Jwk> published = new ArrayList<>();
		KeyRotator keys = new KeyRotator(3600, 86_400, published::add, kid -> { }, () -> published, null);
		keys.start();
		try {
			return keys.getActiveJwk(KeyRotator.SigAlg.ED25519);
		} finally {
			keys.stop();
		}
	}

	private void registerAlpha() throws ProtoException {
		new TenantRegistry(configMap, () -> {}).apply(Kernel.TenantRegistryEntry.newBuilder()
				.setTid("alphatid")
				.setName("alpha")
				.setKubernetesNamespace("tac-dev-alphatid")
				.setVersion(1)
				.setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE)
				.build());
	}

	private static Credentials.CredPair pair(String id, String ns, List<String> grants) {
		return Credentials.CredPair.newBuilder()
				.setId(id)
				.setTenantName(ns)
				.setPublicKey(KEY)
				.setEntitlements(Entitlements.TokenEntitlements.newBuilder().addAllGrants(grants))
				.addNamespaces("*")
				.build();
	}

	private TenantConfigOuterClass.TenantConfig update(String ns, Credentials.CredPair... pairs)
			throws ProtoException {
		TenantConfigOuterClass.TenantConfig.Builder config = TenantConfigOuterClass.TenantConfig.newBuilder();
		config.getKernelBuilder().addAllCredPairs(List.of(pairs));
		return admin.updateTenantConfig(TestTenants.rootCaller(DOPPELGANGER), Kernel.SetTenantConfigRequest.newBuilder()
				.setTenantNamespace(ns)
				.setConfig(config)
				.build());
	}

	private static List<String> with(List<String> grants, String... more) {
		List<String> out = new ArrayList<>(grants);
		out.addAll(List.of(more));
		return out;
	}

	private static Kernel.Constraints ceiling(List<String> grants) {
		return Kernel.Constraints.newBuilder()
				.setEntitlementsCeiling(Entitlements.TokenEntitlements.newBuilder().addAllGrants(grants))
				.build();
	}

	private void createSub(String ns, List<String> grants) throws ProtoException {
		admin.createTenant(null, Kernel.CreateTenantRequest.newBuilder()
				.setTenantNamespace(ns)
				.setConstraints(ceiling(grants))
				.build());
	}

	@Test
	void aRegisteredTenantTakesItsFirstAdminPair() throws Exception {
		registerAlpha();

		TenantConfigOuterClass.TenantConfig stored =
				update(ALPHA, pair("ci-alpha", ALPHA, with(ADMIN, DOPPELGANGER)));

		assertEquals("ci-alpha", stored.getKernel().getCredPairs(0).getId());
	}

	@Test
	void aBootSeededTenantTakesItsFirstAdminPair() throws Exception {
		TenantAdminServiceImpl.seedBootstrapTenants(configMap,
				List.of(Kernel.BootstrapTenant.newBuilder().setName("beta").build()));

		update("/tenants/beta", pair("ci-beta", "/tenants/beta", with(ADMIN, "KERNEL_ANY")));

		assertEquals(1, configMap.getTenantConfigs("/tenants/beta").getConfig().getKernel().getCredPairsCount());
	}

	/** Negative control: a top-level tenant given a ceiling is still bounded by it. */
	@Test
	void aTopLevelTenantWithACeilingIsBoundedByIt() throws Exception {
		registerAlpha();
		configMap.putTenants(ALPHA, configMap.getTenants(ALPHA).toBuilder().setConstraints(ceiling(ADMIN)).build());

		ProtoException e = assertThrows(ProtoException.class,
				() -> update(ALPHA, pair("ci-alpha", ALPHA, with(ADMIN, "KERNEL_ANY"))));

		assertEquals(ProtoException.INVALID_ARGUMENT, e.getCode());
		assertTrue(e.getMessage().contains("exceed the tenant's ceiling"), e.getMessage());
	}

	/** A sub-tenant is bounded by its parent's ceiling, and a registered parent's is unbounded. */
	@Test
	void aRegisteredTenantsSubTenantTakesTheCeilingItAsksFor() throws Exception {
		registerAlpha();

		createSub(ALPHA + "/team", with(ADMIN, DOPPELGANGER));
		update(ALPHA + "/team", pair("team-admin", ALPHA + "/team", with(ADMIN, DOPPELGANGER)));

		assertEquals(1, configMap.getTenantConfigs(ALPHA + "/team").getConfig().getKernel().getCredPairsCount());
	}

	/** Negative control: a sub-tenant made with no ceiling still holds nothing. */
	@Test
	void aSubTenantWithNoCeilingTakesNoGrant() throws Exception {
		registerAlpha();
		admin.createTenant(null, Kernel.CreateTenantRequest.newBuilder().setTenantNamespace(ALPHA + "/team").build());

		ProtoException e = assertThrows(ProtoException.class,
				() -> update(ALPHA + "/team", pair("team-admin", ALPHA + "/team", ADMIN)));

		assertEquals(ProtoException.INVALID_ARGUMENT, e.getCode());
	}

	/** A grant outside kernel's catalog that the sub-tenant's ceiling does not hold is refused. */
	@Test
	void aPairsGrantFromAnotherServiceMustBeInTheCeiling() throws Exception {
		registerAlpha();
		createSub(ALPHA + "/team", ADMIN);

		ProtoException e = assertThrows(ProtoException.class,
				() -> update(ALPHA + "/team", pair("team-admin", ALPHA + "/team", with(ADMIN, DOPPELGANGER))));

		assertEquals(ProtoException.INVALID_ARGUMENT, e.getCode());
		assertTrue(e.getMessage().contains("exceed the tenant's ceiling"), e.getMessage());
	}

	/** And a sub-tenant's ceiling holding one bounds the sub-tenant below it. */
	@Test
	void aCeilingsGrantFromAnotherServiceBoundsTheSubTenantsBelow() throws Exception {
		registerAlpha();
		createSub(ALPHA + "/team", ADMIN);

		ProtoException e = assertThrows(ProtoException.class,
				() -> createSub(ALPHA + "/team/sub", with(ADMIN, DOPPELGANGER)));

		assertEquals(ProtoException.INVALID_ARGUMENT, e.getCode());
		assertTrue(e.getMessage().contains("exceeds the parent tenant's ceiling"), e.getMessage());
	}

	@Test
	void entitlementsSubsetOfComparesAGrantOutsideTheCatalogAsItsToken() {
		Entitlements.TokenEntitlements doppelganger =
				Entitlements.TokenEntitlements.newBuilder().addGrants(DOPPELGANGER).build();
		Entitlements.TokenEntitlements kernelAny =
				Entitlements.TokenEntitlements.newBuilder().addGrants("KERNEL_ANY").build();

		assertTrue(TenantAdminServiceImpl.entitlementsSubsetOf(doppelganger, doppelganger));
		assertTrue(!TenantAdminServiceImpl.entitlementsSubsetOf(doppelganger, kernelAny),
				"KERNEL_ANY is kernel's wildcard, not another service's");
		assertTrue(!TenantAdminServiceImpl.entitlementsSubsetOf(doppelganger,
				Entitlements.TokenEntitlements.getDefaultInstance()));
	}
}
