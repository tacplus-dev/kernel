// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials.CredPair;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements.TokenEntitlements;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass.TenantConfig;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass.Jwk;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass.JwkUseType;
import com.github.tacplusdev.kernel.model.types.sys.key.KeyOuterClass.KeyType;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.google.gson.JsonObject;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Timestamp;
import com.google.protobuf.util.JsonFormat;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exercises first-admin delegation: once per tenant with a ceiling, an ancestor may install a grant-manager pair
 * beyond its own entitlements. An unbounded tenant has no such exception.
 */
class FirstAdminBootstrapTest {
	private static final String ALPHA = "/tenants/alpha";
	private static final String ROOT_ID = "root-0f50076af3cfdb03";
	private static final String CI_ID = "ci-alpha-0000000000000001";
	private static final String OLD_WRITER = "settings-alpha-0000000000000002";
	private static final String NEW_WRITER = "settings-alpha-0000000000000003";
	private static final String ADMIN_ID = "admin-alpha-0000000000000005";
	private static final String SECOND_ID = "admin-alpha-0000000000000006";
	private static final String MANAGE = TenantAdminServiceImpl.GRANT_MANAGEMENT;
	private static final String ALREADY = "; the tenant's first admin pair was already bootstrapped";
	private static final String GET = "KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG";
	private static final String UPDATE = "KERNEL_TENANT_ADMIN_UPDATE_TENANT_CONFIG";
	private static final String CONTEXT = "OUTSIDE_PRODUCT_UPDATE_TENANT_CONTEXT";
	private static final String CREATE_KEY = "KERNEL_TENANT_ADMIN_CREATE_WORKLOAD_KEY";
	private static final String REVOKE_KEY = "KERNEL_TENANT_ADMIN_REVOKE_WORKLOAD_KEY";
	private static final TokenEntitlements PARENT_GRANTS = grants(GET, MANAGE);
	private static final TokenEntitlements ADMIN_GRANTS = grants(GET, MANAGE, CREATE_KEY, REVOKE_KEY);
	private static final TokenEntitlements WRITER_GRANTS = grants(CREATE_KEY, REVOKE_KEY);
	private static final TokenEntitlements CI_GRANTS = grants(GET, UPDATE, CONTEXT);
	private static final Kernel.Constraints CEILING = Kernel.Constraints.newBuilder()
			.setEntitlementsCeiling(grants(GET, UPDATE, MANAGE, CREATE_KEY, REVOKE_KEY, CONTEXT)).build();
	private static final Timestamp CREATED = Timestamp.newBuilder().setSeconds(1_796_774_400L).build();

	private final ConfigMap configMap = new ConfigMap(new InMemoryManager());
	private final TenantAdminServiceImpl admin = new TenantAdminServiceImpl(configMap, () -> "kernel.test", null);
	private Caller root;
	/** An ancestor that manages grants and lacks the workload-key grants of the pair it installs. */
	private Caller parent;

	@BeforeEach
	void setUp() throws InvalidProtocolBufferException {
		TestTenants.create(admin, configMap, ALPHA, CEILING);
		var operatorPair = pair("/", ROOT_ID, grants("KERNEL_ANY"));
		TenantAdminServiceImpl.seedRootCredPairs(configMap, List.of(operatorPair), "/");
		var seeded = configMap.getTenantConfigs("/").getConfig().getKernel().getCredPairs(0);
		assertEquals(ROOT_ID, seeded.getId());
		assertEquals(TenantAdminServiceImpl.buildFullEntitlements(), seeded.getEntitlements());
		// A merged fleet contributes additional package wildcards.
		var grants = Set.copyOf(seeded.getEntitlements().getGrantsList());
		assertTrue(grants.containsAll(Set.of("KERNEL_ANY", "OAUTH_ANY")));
		assertTrue(grants.stream().allMatch(grant -> grant.endsWith("_ANY")));
		root = caller("/", ROOT_ID, seeded.getEntitlements());
		parent = caller("/", "parent-0000000000000001", PARENT_GRANTS);
	}

	private static TokenEntitlements grants(String... names) {
		return TokenEntitlements.newBuilder().addAllGrants(List.of(names)).build();
	}

	private static Caller caller(String ns, String pairId, TokenEntitlements entitlements)
			throws InvalidProtocolBufferException {
		var payload = new JsonObject();
		payload.addProperty("namespace", ns);
		payload.addProperty("sub", "cred-pair:" + pairId);
		payload.addProperty("service_entitlements", JsonFormat.printer().print(entitlements));
		return new Caller(payload.toString(), "test");
	}

	private static CredPair pair(String ns, String id, TokenEntitlements entitlements) {
		var publicKey = Jwks.builder().key(Jwts.SIG.ES256.keyPair().build().getPublic()).build();
		var jwk = Jwk.newBuilder().setKty(KeyType.KEY_TYPE_EC).setCrv("P-256").setAlg("ES256")
				.setKid(id).setUse(JwkUseType.JWK_USE_TYPE_SIG).setCreated(CREATED.getSeconds())
				.setX((String) publicKey.get("x")).setY((String) publicKey.get("y"));
		String name = id.substring(0, id.lastIndexOf('-'));
		return CredPair.newBuilder().setId(id).setTenantName(ns).addNamespaces("*")
				.setDescription("seatrials client " + name).setPublicKey(jwk).setEntitlements(entitlements).build();
	}

	private Kernel.TenantConfigEntry entry(String ns) {
		return configMap.getTenantConfigs(ns);
	}

	private List<CredPair> pairs(String ns) {
		return entry(ns).getConfig().getKernel().getCredPairsList();
	}

	private List<CredPair> withPairs(String ns, CredPair... additions) {
		var result = new ArrayList<>(pairs(ns));
		result.addAll(List.of(additions));
		return result;
	}

	private void seedLegacy(String ns, CredPair... pairs) {
		var config = TenantConfig.newBuilder();
		config.getKernelBuilder().addAllCredPairs(List.of(pairs));
		configMap.putTenantConfigs(ns, Kernel.TenantConfigEntry.newBuilder().setTenantName(ns).setConfig(config).build());
	}

	private void write(Caller caller, String ns, List<CredPair> requested) {
		admin.updateTenantGrants(caller, Kernel.UpdateTenantGrantsRequest.newBuilder()
				.setTenantNamespace(ns).addAllCredPairs(requested).build());
	}

	private void writeConfig(Caller caller, List<CredPair> requested) {
		var config = entry(ALPHA).getConfig().toBuilder();
		config.getKernelBuilder().clearCredPairs().addAllCredPairs(requested);
		admin.updateTenantConfig(caller, Kernel.SetTenantConfigRequest.newBuilder()
				.setTenantNamespace(ALPHA).setConfig(config).build());
	}

	private CredPair bootstrap(String ns) {
		var first = pair(ns, ADMIN_ID, ADMIN_GRANTS);
		write(parent, ns, withPairs(ns, first));
		return first;
	}

	private void assertRefused(String ns, String pairId, String suffix, Executable write) {
		var before = entry(ns);
		var error = assertThrows(ProtoException.class, write);
		assertEquals(ProtoException.PERMISSION_DENIED, error.getCode());
		assertEquals("cred_pair '" + pairId + "' requires entitlements outside the caller's delegation scope" + suffix,
				error.getMessage());
		assertEquals(before, entry(ns));
	}

	@Test
	void anAncestorBootstrapsTheFirstAdminPairOnce() {
		var ci = pair(ALPHA, CI_ID, CI_GRANTS);
		seedLegacy(ALPHA, ci);
		var first = bootstrap(ALPHA);
		assertEquals(List.of(ci, first), pairs(ALPHA));
		assertEquals(ADMIN_GRANTS, pairs(ALPHA).get(1).getEntitlements());
		assertTrue(entry(ALPHA).getFirstAdminBootstrapped());
	}

	@Test
	void secondBootstrapRefused() {
		bootstrap(ALPHA);
		assertRefused(ALPHA, SECOND_ID, ALREADY, () -> write(parent, ALPHA,
				withPairs(ALPHA, pair(ALPHA, SECOND_ID, ADMIN_GRANTS))));
	}

	private boolean race(CountDownLatch ready, CountDownLatch start, String ns, CredPair candidate) throws Exception {
		ready.countDown();
		assertTrue(start.await(10, TimeUnit.SECONDS));
		try {
			write(parent, ns, List.of(candidate));
			return true;
		} catch (ProtoException e) {
			assertEquals(ProtoException.PERMISSION_DENIED, e.getCode());
			return false;
		}
	}

	@Test
	void concurrentBootstrapsYieldExactlyOne() throws Exception {
		try (var workers = Executors.newFixedThreadPool(2)) {
			for (int round = 0; round < 50; round++) {
				String ns = "/tenants/race-" + round;
				TestTenants.create(admin, configMap, ns, CEILING);
				var a = pair(ns, ADMIN_ID, ADMIN_GRANTS);
				var b = pair(ns, SECOND_ID, ADMIN_GRANTS);
				var ready = new CountDownLatch(2);
				var start = new CountDownLatch(1);
				var first = workers.submit(() -> race(ready, start, ns, a));
				var second = workers.submit(() -> race(ready, start, ns, b));
				assertTrue(ready.await(10, TimeUnit.SECONDS));
				start.countDown();
				boolean aWon = first.get(10, TimeUnit.SECONDS);
				boolean bWon = second.get(10, TimeUnit.SECONDS);
				assertTrue(aWon ^ bWon, "exactly one bootstrap must succeed in " + ns);
				assertEquals(List.of(aWon ? a : b), pairs(ns));
				assertTrue(entry(ns).getFirstAdminBootstrapped());
			}
		}
	}

	@Test
	void deletingTheAdminPairDoesNotReopen() throws Exception {
		var ci = pair(ALPHA, CI_ID, CI_GRANTS);
		seedLegacy(ALPHA, ci);
		bootstrap(ALPHA);
		write(root, ALPHA, List.of(ci));
		assertEquals(List.of(ci), pairs(ALPHA));
		assertTrue(entry(ALPHA).getFirstAdminBootstrapped());
		assertRefused(ALPHA, SECOND_ID, ALREADY, () -> write(parent, ALPHA,
				withPairs(ALPHA, pair(ALPHA, SECOND_ID, ADMIN_GRANTS))));
	}

	@Test
	void existingGrantManagerCountsAsBootstrapped() {
		var ci = pair(ALPHA, CI_ID, CI_GRANTS);
		var legacy = pair(ALPHA, ADMIN_ID, grants("KERNEL_ANY"));
		seedLegacy(ALPHA, ci, legacy);
		assertFalse(entry(ALPHA).getFirstAdminBootstrapped());
		assertRefused(ALPHA, SECOND_ID, ALREADY, () -> write(parent, ALPHA,
				withPairs(ALPHA, pair(ALPHA, SECOND_ID, ADMIN_GRANTS))));
		writeConfig(root, List.of(ci));
		assertTrue(entry(ALPHA).getFirstAdminBootstrapped());
		assertRefused(ALPHA, SECOND_ID, ALREADY, () -> write(parent, ALPHA,
				withPairs(ALPHA, pair(ALPHA, SECOND_ID, ADMIN_GRANTS))));

		String beta = "/tenants/beta";
		TestTenants.create(admin, configMap, beta, CEILING);
		var ciOnly = pair(beta, "ci-beta-0000000000000001", CI_GRANTS);
		seedLegacy(beta, ciOnly);
		assertFalse(entry(beta).getFirstAdminBootstrapped());
		var first = bootstrap(beta);
		assertEquals(List.of(ciOnly, first), pairs(beta));
		assertTrue(entry(beta).getFirstAdminBootstrapped());
	}

	@Test
	void bootstrapOutsideAllowedGrantsRefused() {
		for (var outside : List.of(ADMIN_GRANTS.toBuilder().addGrants("KERNEL_TENANT_ADMIN_DELETE_TENANT").build(),
				ADMIN_GRANTS.toBuilder().addGrants("KERNEL_ANY").build(),
				ADMIN_GRANTS.toBuilder().addDataGrants("KERNEL_TENANT_NAME").build(),
				ADMIN_GRANTS.toBuilder().setPrincipalScope("PRINCIPAL_SCOPE_ANY").build())) {
			assertRefused(ALPHA, ADMIN_ID, "", () -> write(parent, ALPHA, List.of(pair(ALPHA, ADMIN_ID, outside))));
		}
		String narrow = ALPHA + "/narrow";
		TestTenants.create(admin, configMap, narrow, Kernel.Constraints.newBuilder()
				.setEntitlementsCeiling(PARENT_GRANTS).build());
		assertRefused(narrow, ADMIN_ID, "", () -> bootstrap(narrow));

		String exact = ALPHA + "/exact";
		TestTenants.create(admin, configMap, exact, Kernel.Constraints.newBuilder()
				.setEntitlementsCeiling(ADMIN_GRANTS).build());
		assertEquals(List.of(bootstrap(exact)), pairs(exact));
	}

	/** A top-level tenant has no ceiling unless it was created with one. */
	@Test
	void anUnboundedTenantHasNoBootstrap() {
		String open = "/tenants/open";
		TestTenants.create(admin, configMap, open);
		assertRefused(open, ADMIN_ID, "", () -> bootstrap(open));
		assertRefused(open, ADMIN_ID, "", () -> write(root, open,
				List.of(pair(open, ADMIN_ID, ADMIN_GRANTS.toBuilder().addGrants(CONTEXT).build()))));

		// The pair the fleet's root installs in every tenant is within root's own grants.
		var first = pair(open, ADMIN_ID, grants(GET, MANAGE));
		write(root, open, List.of(first));
		assertEquals(List.of(first), pairs(open));
	}

	@Test
	void bootstrapPairMustManageGrants() {
		assertRefused(ALPHA, NEW_WRITER, "", () -> write(parent, ALPHA, List.of(pair(ALPHA, NEW_WRITER, WRITER_GRANTS))));
		var first = pair(ALPHA, ADMIN_ID, ADMIN_GRANTS);
		assertRefused(ALPHA, SECOND_ID, "", () -> write(parent, ALPHA, List.of(first, pair(ALPHA, SECOND_ID, ADMIN_GRANTS))));

		var existing = pair(ALPHA, ADMIN_ID, grants(GET));
		seedLegacy(ALPHA, existing);
		assertRefused(ALPHA, ADMIN_ID, "", () -> write(parent, ALPHA, List.of(first)));
	}

	@Test
	void tenantAdminInstallsTheSettingsWriter() throws Exception {
		var first = bootstrap(ALPHA);
		var holder = caller(ALPHA, ADMIN_ID, first.getEntitlements());
		var writer = pair(ALPHA, OLD_WRITER, WRITER_GRANTS);
		write(holder, ALPHA, withPairs(ALPHA, writer));
		assertEquals(List.of(first, writer), pairs(ALPHA));
		var rotated = pair(ALPHA, NEW_WRITER, WRITER_GRANTS);
		write(holder, ALPHA, List.of(first, rotated));
		assertEquals(List.of(first, rotated), pairs(ALPHA));
		var excessive = rotated.toBuilder().setEntitlements(WRITER_GRANTS.toBuilder().addGrants(UPDATE)).build();
		assertRefused(ALPHA, NEW_WRITER, "", () -> write(holder, ALPHA, List.of(first, excessive)));
	}

	@Test
	void tenantSideCallerNeverBootstraps() throws Exception {
		// A previously minted grant-management token whose stored pair now holds only GET.
		var oldToken = caller(ALPHA, CI_ID, grants(GET, MANAGE));
		seedLegacy(ALPHA, pair(ALPHA, CI_ID, grants(GET)));
		assertRefused(ALPHA, ADMIN_ID, "", () -> write(oldToken, ALPHA,
				withPairs(ALPHA, pair(ALPHA, ADMIN_ID, ADMIN_GRANTS))));
	}

	@Test
	void updateTenantConfigNeverBootstraps() {
		var first = pair(ALPHA, ADMIN_ID, ADMIN_GRANTS);
		assertRefused(ALPHA, ADMIN_ID, "", () -> writeConfig(parent, List.of(first)));
		assertFalse(entry(ALPHA).getFirstAdminBootstrapped());

		var withinScope = pair(ALPHA, ADMIN_ID, grants(GET, MANAGE));
		writeConfig(parent, List.of(withinScope));
		assertEquals(List.of(withinScope), pairs(ALPHA));
		assertTrue(entry(ALPHA).getFirstAdminBootstrapped());
	}

	@Test
	void flagSurvivesOtherWriters() throws Exception {
		var ci = pair(ALPHA, CI_ID, CI_GRANTS);
		seedLegacy(ALPHA, ci);
		bootstrap(ALPHA);
		write(root, ALPHA, List.of(ci));
		String member = "stratum-0.stratum." + configMap.getTenants(ALPHA).getTid() + ".svc.cluster.local:5001";
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(Kernel.BootstrapTenant.newBuilder()
				.setName("alpha").setTid(configMap.getTenants(ALPHA).getTid()).addStratumSeedMembers(member).build()));
		assertEquals(List.of(member), entry(ALPHA).getConfig().getStratum().getSeedMembersList());
		assertTrue(entry(ALPHA).getFirstAdminBootstrapped());
		var reader = pair(ALPHA, NEW_WRITER, grants(GET));
		write(root, ALPHA, withPairs(ALPHA, reader));
		assertEquals(List.of(ci, reader), pairs(ALPHA));
		assertTrue(entry(ALPHA).getFirstAdminBootstrapped());
	}
}
