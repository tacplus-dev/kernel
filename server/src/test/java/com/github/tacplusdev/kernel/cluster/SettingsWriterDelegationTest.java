// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.grants.Grants;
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
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Reproduces fleet-seatrials#142. Under kernel#35, removing a stored credential and
 * installing its replacement each require the caller to hold the affected pair's grants.
 */
class SettingsWriterDelegationTest {
	private static final String ALPHA = "/tenants/alpha";
	private static final String ROOT_ID = "root-0f50076af3cfdb03";
	private static final String CI_ID = "ci-alpha-0000000000000001";
	private static final String OLD_WRITER = "settings-alpha-0000000000000002";
	private static final String NEW_WRITER = "settings-alpha-0000000000000003";
	private static final Predicate<String> SETTINGS_ID = Pattern.compile("settings-alpha-[0-9a-fA-F]{16}").asMatchPredicate();
	private static final String GET = "KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG";
	private static final String UPDATE = "KERNEL_TENANT_ADMIN_UPDATE_TENANT_CONFIG";
	private static final String CONTEXT = "OUTSIDE_PRODUCT_UPDATE_TENANT_CONTEXT";
	// Grants outside the catalog: root's wildcards cover every catalog grant, and none of these.
	private static final String CREATE_SETTINGS = "OUTSIDE_PRODUCT_CREATE_SETTINGS";
	private static final String UPDATE_SETTINGS = "OUTSIDE_PRODUCT_UPDATE_SETTINGS";
	private static final TokenEntitlements WRITER_GRANTS = grants(CREATE_SETTINGS, UPDATE_SETTINGS);
	private static final TokenEntitlements CI_GRANTS = grants(GET, UPDATE, CONTEXT);
	private static final Timestamp CREATED = Timestamp.newBuilder().setSeconds(1_796_774_400L).build();

	private final ConfigMap configMap = new ConfigMap(new InMemoryManager());
	private final TenantAdminServiceImpl admin = new TenantAdminServiceImpl(configMap, () -> "kernel.test", null);
	private Caller root;

	@BeforeEach
	void setUp() throws InvalidProtocolBufferException {
		TestTenants.create(admin, configMap, ALPHA);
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

	private TenantConfig seedAlpha(boolean hasOldWriter) {
		var config = TenantConfig.newBuilder();
		var kernel = config.getKernelBuilder();
		kernel.addCredPairs(pair(ALPHA, CI_ID, CI_GRANTS).toBuilder().setCreatedAt(CREATED));
		if (hasOldWriter) {
			kernel.addCredPairs(pair(ALPHA, OLD_WRITER, WRITER_GRANTS).toBuilder().setCreatedAt(CREATED));
		}
		config.getOauthBuilder().addProvidersBuilder().setIssuerUrl("https://idp.example.com")
				.setClientId("alpha-client").setClientSecret("alpha-test-secret");
		var stored = config.build();
		configMap.putTenantConfigs(ALPHA, Kernel.TenantConfigEntry.newBuilder()
				.setTenantName(ALPHA).setConfig(stored).build());
		return stored;
	}

	// fleet 4114e61 reads the whole redacted config, filters the existing list and appends the new pair.
	private TenantConfig replacePair(Caller caller, Predicate<String> replaceId, CredPair replacement) {
		var read = admin.getTenantConfig(caller, Kernel.GetTenantConfigRequest.newBuilder()
				.setTenantNamespace(ALPHA).build());
		assertEquals("REDACTED", read.getOauth().getProviders(0).getClientSecret());
		var request = read.toBuilder();
		var kernel = request.getKernelBuilder().clearCredPairs();
		for (var existing : read.getKernel().getCredPairsList()) {
			if (!replaceId.test(existing.getId())) {
				kernel.addCredPairs(existing);
			}
		}
		kernel.addCredPairs(replacement);
		return request.build();
	}

	private TenantConfig settingsWrite(Caller caller, TokenEntitlements grants) {
		return replacePair(caller, SETTINGS_ID, pair(ALPHA, NEW_WRITER, grants));
	}

	private void updateConfig(Caller caller, TenantConfig request) {
		admin.updateTenantConfig(caller, Kernel.SetTenantConfigRequest.newBuilder()
				.setTenantNamespace(ALPHA).setConfig(request).build());
	}

	private void updateGrants(Caller caller, TenantConfig request) {
		admin.updateTenantGrants(caller, Kernel.UpdateTenantGrantsRequest.newBuilder()
				.setTenantNamespace(ALPHA).addAllCredPairs(request.getKernel().getCredPairsList()).build());
	}

	private TenantConfig storedConfig() {
		return configMap.getTenantConfigs(ALPHA).getConfig();
	}

	private void assertRefused(String pairId, TenantConfig before, Executable write) {
		var error = assertThrows(ProtoException.class, write);
		assertEquals(ProtoException.PERMISSION_DENIED, error.getCode());
		assertEquals("cred_pair '" + pairId + "' requires entitlements outside the caller's delegation scope",
				error.getMessage());
		assertEquals(before, storedConfig());
	}

	@Test
	void rootFixtureWriteRefusesTheRotatedSettingsPair() {
		var stored = seedAlpha(true);
		var request = settingsWrite(root, WRITER_GRANTS);
		// Both configs have empty workload keys and no Stratum slice, so only marker resolution affects the merge.
		var merged = TenantConfigSecrets.resolveMarkers(request, stored);
		assertEquals(stored.getOauth(), merged.getOauth());
		var changes = TenantConfigAuthority.between(stored, merged);
		assertEquals(Set.of(OLD_WRITER, NEW_WRITER), changes.credPairIds());
		assertFalse(changes.other());
		assertRefused(OLD_WRITER, stored, () -> updateConfig(root, request));
	}

	@Test
	void rootFirstInstallRefusesTheNewSettingsPair() {
		var stored = seedAlpha(false);
		var request = settingsWrite(root, WRITER_GRANTS);
		assertRefused(NEW_WRITER, stored, () -> updateConfig(root, request));
	}

	@Test
	void narrowRpcRefusesTheSameWrite() {
		var stored = seedAlpha(true);
		var request = settingsWrite(root, WRITER_GRANTS);
		assertRefused(OLD_WRITER, stored, () -> updateGrants(root, request));
	}

	@Test
	void rootDelegatesWithinItsOwnScope() {
		var stored = seedAlpha(false);
		var writer = pair(ALPHA, NEW_WRITER, grants(GET));
		var request = replacePair(root, SETTINGS_ID, writer);
		updateGrants(root, request);
		var expected = stored.toBuilder();
		expected.getKernelBuilder().addCredPairs(writer);
		assertEquals(expected.build(), storedConfig());
	}

	@Test
	void rootCannotRotateTheTenantAdminPair() {
		var stored = seedAlpha(true);
		var request = replacePair(root, id -> id.startsWith("ci-alpha-"),
				pair(ALPHA, "ci-alpha-0000000000000004", CI_GRANTS));
		assertEquals(List.of(CONTEXT), Grants.unknownTokens(CI_GRANTS.getGrantsList()));
		assertRefused(CI_ID, stored, () -> updateConfig(root, request));
	}

	@Test
	void anAncestorCannotDelegateACatalogGrantItLacks() throws InvalidProtocolBufferException {
		var stored = seedAlpha(false);
		var manager = caller("/", "grant-manager", grants(TenantAdminServiceImpl.GRANT_MANAGEMENT, GET));
		var held = replacePair(manager, SETTINGS_ID, pair(ALPHA, NEW_WRITER, grants(GET)));
		var beyond = replacePair(manager, SETTINGS_ID, pair(ALPHA, NEW_WRITER, grants(GET, UPDATE)));
		assertRefused(NEW_WRITER, stored, () -> updateGrants(manager, beyond));
		updateGrants(manager, held);
		assertEquals(held.getKernel().getCredPairsList(), storedConfig().getKernel().getCredPairsList());
	}

	@Test
	void holderOfTheExactGrantsMayDelegateThem() throws InvalidProtocolBufferException {
		var stored = seedAlpha(true);
		var holder = caller("/", "settings-delegator", grants(TenantAdminServiceImpl.GRANT_MANAGEMENT, GET,
				CREATE_SETTINGS, UPDATE_SETTINGS));
		var writer = pair(ALPHA, NEW_WRITER, WRITER_GRANTS);
		var request = replacePair(holder, SETTINGS_ID, writer);
		updateGrants(holder, request);
		assertEquals(List.of(stored.getKernel().getCredPairs(0), writer), storedConfig().getKernel().getCredPairsList());
		assertEquals(stored.getOauth(), storedConfig().getOauth());
	}
}
