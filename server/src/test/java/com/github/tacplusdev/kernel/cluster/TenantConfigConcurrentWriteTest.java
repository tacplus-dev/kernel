// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.graphs.Manager;
import com.github.tacplusdev.kernel.graphs.hazelcast.HazelcastManager;
import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.stratum.Stratum;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.CaMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.IdentityMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import com.hazelcast.core.Hazelcast;
import com.hazelcast.core.HazelcastInstance;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Every writer of the tenant config map writes against the entry it read
 * (kernel#115): a change another kernel completes between that read and the
 * write survives it.
 *
 * <p>Two real Hazelcast members share the config map, as two kernel nodes do.
 * Node A's {@link ConfigMap} runs node B's change right after A reads the
 * tenant's entry and before A writes, the interleaving the issue describes.
 * Before the fix each writer put its stale copy back whole: a mint recording
 * {@code last_used_at} brought a revoked workload key back to active.
 */
class TenantConfigConcurrentWriteTest {

	private static final String TRUST_DOMAIN = "test.schematic.io";
	private static final String ISSUER = "https://kernel.test/oidc";
	private static final String ACME = "/tenants/acme";
	private static final String AUD = "docstore";

	private final List<HazelcastInstance> members = new ArrayList<>();
	private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
	private final List<JwkOuterClass.Jwk> workloadPublicKeys = new CopyOnWriteArrayList<>();

	private KeyRotator kernelKeys;
	private KeyRotator workloadKeyPairs;
	/** Node A: the node whose read the other node's write lands behind. */
	private InterleavingConfigMap configA;
	private TenantAdminServiceImpl adminA;
	/** Node B: the other kernel. */
	private ConfigMap configB;
	private TenantAdminServiceImpl adminB;
	private String acmeSubject;

	@BeforeEach
	void setUp() throws Exception {
		String cluster = "tenant-config-cas-test-" + UUID.randomUUID();
		int[] ports = {HazelcastTestMembers.freePort(), HazelcastTestMembers.freePort()};
		for (int port : ports) {
			members.add(Hazelcast.newHazelcastInstance(HazelcastTestMembers.hazelcastConfig(cluster, port, ports)));
		}
		HazelcastTestMembers.awaitPartitionsOnEveryMember(members);

		kernelKeys = new KeyRotator(3600, 86_400, verifyingKeys::add,
				kid -> verifyingKeys.removeIf(j -> j.getKid().equals(kid)), () -> verifyingKeys, null);
		kernelKeys.start();
		workloadKeyPairs = new KeyRotator(3600, 86_400, workloadPublicKeys::add,
				kid -> workloadPublicKeys.removeIf(j -> j.getKid().equals(kid)), () -> workloadPublicKeys, null);
		workloadKeyPairs.start();

		configA = new InterleavingConfigMap(new HazelcastManager(members.get(0)));
		adminA = new TenantAdminServiceImpl(configA, () -> TRUST_DOMAIN, null);
		configB = new ConfigMap(new HazelcastManager(members.get(1)));
		adminB = new TenantAdminServiceImpl(configB, () -> TRUST_DOMAIN, null);
		TestTenants.create(adminB, configB, ACME, Kernel.Constraints.newBuilder()
				.setEntitlementsCeiling(TenantAdminServiceImpl.buildFullEntitlements())
				.build());
		acmeSubject = TenantServiceSubjects.of(configB, TRUST_DOMAIN, ACME, "ingest");
	}

	@AfterEach
	void tearDown() {
		kernelKeys.stop();
		workloadKeyPairs.stop();
		members.forEach(HazelcastInstance::shutdown);
	}

	// ---- the issue's proof: a mint recording use races a revocation ---------

	@Test
	void aMintRecordingUseCannotUndoARevocationCompletedOnAnotherNode() throws Exception {
		Credentials.WorkloadKey key = register(adminB, KeyRotator.SigAlg.ED25519);
		IdentityServiceImpl identityA = identityServiceOver(configA);

		configA.afterNextRead(ACME, () -> revoke(adminB, key.getId()));
		identityA.mintClientToken(null, request(assertion(key)));
		configA.assertInterleaved();

		Credentials.WorkloadKey stored = storedKey(configB, key.getId());
		assertTrue(stored.hasRevokedAt(), "the completed revocation survives the mint: " + stored);
		assertTrue(stored.hasLastUsedAt(), "and the mint's use is recorded on top of it");
		ProtoException again = assertThrows(ProtoException.class,
				() -> identityA.mintClientToken(null, request(assertion(key))));
		assertEquals(ProtoException.UNAUTHENTICATED, again.getCode());
		assertTrue(again.getMessage().contains("revoked"), "got: " + again.getMessage());
	}

	@Test
	void recordingUseKeepsAConcurrentPolicyChange() throws Exception {
		Credentials.WorkloadKey key = register(adminB, KeyRotator.SigAlg.ED25519);
		Credentials.WorkloadKeyPolicy policy = Credentials.WorkloadKeyPolicy.newBuilder()
				.setInactiveAfterSeconds(7 * 86_400).build();

		configA.afterNextRead(ACME, () -> setPolicy(adminB, policy));
		assertTrue(WorkloadKeys.recordUse(configA, ACME, key.getId(), Instant.now().getEpochSecond()));
		configA.assertInterleaved();

		assertEquals(policy, configB.getTenantConfigs(ACME).getConfig().getKernel().getWorkloadKeyPolicy());
		assertTrue(storedKey(configB, key.getId()).hasLastUsedAt());
	}

	// ---- the other writers of the map ---------------------------------------

	@Test
	void aRevocationKeepsAKeyRegisteredConcurrently() throws Exception {
		Credentials.WorkloadKey first = register(adminB, KeyRotator.SigAlg.ED25519);
		Credentials.WorkloadKey[] second = new Credentials.WorkloadKey[1];

		configA.afterNextRead(ACME, () -> second[0] = register(adminB, KeyRotator.SigAlg.ES256));
		revoke(adminA, first.getId());
		configA.assertInterleaved();

		assertTrue(storedKey(configB, first.getId()).hasRevokedAt());
		assertTrue(!storedKey(configB, second[0].getId()).hasRevokedAt(), "the concurrent registration is kept");
	}

	@Test
	void aRegistrationCannotUndoARevocationCompletedOnAnotherNode() throws Exception {
		Credentials.WorkloadKey first = register(adminB, KeyRotator.SigAlg.ED25519);

		configA.afterNextRead(ACME, () -> revoke(adminB, first.getId()));
		Credentials.WorkloadKey second = register(adminA, KeyRotator.SigAlg.ES256);
		configA.assertInterleaved();

		assertTrue(storedKey(configB, first.getId()).hasRevokedAt(), "the completed revocation survives");
		storedKey(configB, second.getId());
	}

	@Test
	void updateTenantConfigCannotUndoARevocationCompletedOnAnotherNode() throws Exception {
		Credentials.WorkloadKey key = register(adminB, KeyRotator.SigAlg.ED25519);
		Credentials.WorkloadKeyPolicy policy = Credentials.WorkloadKeyPolicy.newBuilder()
				.setMaxLifetimeSeconds(30 * 86_400).build();

		configA.afterNextRead(ACME, () -> revoke(adminB, key.getId()));
		setPolicy(adminA, policy);
		configA.assertInterleaved();

		assertTrue(storedKey(configB, key.getId()).hasRevokedAt(), "the completed revocation survives");
		assertEquals(policy, configB.getTenantConfigs(ACME).getConfig().getKernel().getWorkloadKeyPolicy());
	}

	@Test
	void configEditorCannotOverwriteAConcurrentGrantChange() throws Exception {
		var policy = Credentials.WorkloadKeyPolicy.newBuilder().setMaxLifetimeSeconds(60).build();
		setPolicy(adminB, policy);
		var before = configB.getTenantConfigs(ACME).getConfig();
		var edited = before.toBuilder();
		edited.getKernelBuilder().getWorkloadKeyPolicyBuilder().setMaxLifetimeSeconds(120);
		var concurrent = before.toBuilder();
		concurrent.getKernelBuilder().addCredPairs(before.getKernel().getCredPairs(0).toBuilder().setId("cp-new"));
		configA.afterNextRead(ACME, () -> adminB.updateTenantConfig(TestTenants.rootCaller(),
				Kernel.SetTenantConfigRequest.newBuilder().setTenantNamespace(ACME).setConfig(concurrent).build()));

		var editor = new Caller(
				"{\"service_entitlements\":{\"grants\":[\"KERNEL_TENANT_ADMIN_UPDATE_TENANT_CONFIG\"]}}", "test");
		var error = assertThrows(ProtoException.class, () -> adminA.updateTenantConfig(editor,
				Kernel.SetTenantConfigRequest.newBuilder().setTenantNamespace(ACME).setConfig(edited).build()));
		assertEquals(ProtoException.PERMISSION_DENIED, error.getCode());
		configA.assertInterleaved();
		assertEquals(concurrent.build(), configB.getTenantConfigs(ACME).getConfig());
	}

	@Test
	void theBootstrapStratumSeedCannotUndoARevocationCompletedOnAnotherNode() throws Exception {
		Credentials.WorkloadKey key = register(adminB, KeyRotator.SigAlg.ED25519);
		String tid = configB.getTenants(ACME).getTid();
		String seed = "stratum-0.stratum." + tid + ".svc.cluster.local:5001";

		configA.afterNextRead(ACME, () -> revoke(adminB, key.getId()));
		TenantAdminServiceImpl.seedBootstrapTenants(configA, List.of(Kernel.BootstrapTenant.newBuilder()
				.setName("acme").setTid(tid).addStratumSeedMembers(seed).build()));
		configA.assertInterleaved();

		assertTrue(storedKey(configB, key.getId()).hasRevokedAt(), "the completed revocation survives");
		assertEquals(List.of(seed), configB.getTenantConfigs(ACME).getConfig().getStratum().getSeedMembersList());
	}

	@Test
	void seedingRootCredPairsKeepsOnesAnotherNodeSeededConcurrently() throws Exception {
		Credentials.CredPair fromB = rootCredPair(KeyRotator.SigAlg.ED25519);
		Credentials.CredPair fromA = rootCredPair(KeyRotator.SigAlg.ES256);

		configA.afterNextRead("/", () -> TenantAdminServiceImpl.seedRootCredPairs(configB, List.of(fromB), "/"));
		TenantAdminServiceImpl.seedRootCredPairs(configA, List.of(fromA), "/");
		configA.assertInterleaved();

		List<String> ids = new ArrayList<>();
		for (Credentials.CredPair cp : configB.getTenantConfigs("/").getConfig().getKernel().getCredPairsList()) {
			ids.add(cp.getId());
		}
		assertTrue(ids.contains(fromA.getId()) && ids.contains(fromB.getId()), "both seeds kept: " + ids);
	}

	@Test
	void seedingThePeopleTenantKeepsAStratumSliceSeededConcurrently() throws Exception {
		TestTenants.seedPeople(configB, List.of());
		String seed = "stratum-0.stratum.people.svc.cluster.local:5001";

		configA.afterNextRead(TestTenants.PEOPLE, () -> TenantAdminServiceImpl.seedBootstrapTenants(configB,
				List.of(Kernel.BootstrapTenant.newBuilder().setName("people").setTid(TestTenants.PEOPLE_TID)
						.addStratumSeedMembers(seed).build())));
		TestTenants.seedPeople(configA, List.of());
		configA.assertInterleaved();

		TenantConfigOuterClass.TenantConfig stored = configB.getTenantConfigs(TestTenants.PEOPLE).getConfig();
		assertEquals(List.of(seed), stored.getStratum().getSeedMembersList(), "the concurrent slice is kept");
		assertTrue(stored.hasOauth(), "and the people tenant's own slice is written");
	}

	/**
	 * A kernel rejoining live peers rehydrates its disk snapshot into the shared
	 * map. A snapshot from before a revocation the cluster made while the pod
	 * was down must not put the key back: the live entry wins.
	 */
	@Test
	void rehydratingAnOlderSnapshotCannotUndoALiveRevocation() throws Exception {
		Credentials.WorkloadKey key = register(adminB, KeyRotator.SigAlg.ED25519);
		Kernel.ConfigState live = ClusterServer.snapshotConfigState(configB);
		Kernel.KernelDiskState older = Kernel.KernelDiskState.newBuilder()
				.addAllTenants(live.getTenantsList())
				.addAllTenantConfigs(live.getTenantConfigsList())
				.addAllProjectConfigs(live.getProjectConfigsList())
				.build();
		revoke(adminB, key.getId());

		Manager rejoining = new HazelcastManager(members.get(0));
		ClusterServer.rehydrateFromSnapshot(older, new IdentityMap(rejoining), new CaMap(rejoining),
				new WorkloadMap(rejoining), new ConfigMap(rejoining));

		assertTrue(storedKey(configB, key.getId()).hasRevokedAt(), "the live revocation survives the rejoin");
	}

	// ---- fixture -----------------------------------------------------------

	/** A change another node makes. */
	@FunctionalInterface
	interface OtherNode {
		void run() throws Exception;
	}

	/**
	 * Node A's view of the config map: after the next read of a tenant's entry
	 * it runs, once, the change another node makes, then hands A what it read.
	 */
	private static final class InterleavingConfigMap extends ConfigMap {

		private final Map<String, OtherNode> pending = new ConcurrentHashMap<>();

		InterleavingConfigMap(Manager manager) {
			super(manager);
		}

		void afterNextRead(String tenantNamespace, OtherNode change) {
			pending.put(tenantNamespace, change);
		}

		void assertInterleaved() {
			assertTrue(pending.isEmpty(), "the other node's change never ran: " + pending.keySet());
		}

		@Override
		public Kernel.TenantConfigEntry getTenantConfigs(String id) {
			Kernel.TenantConfigEntry read = super.getTenantConfigs(id);
			OtherNode change = pending.remove(id);
			if (change != null) {
				try {
					change.run();
				} catch (Exception e) {
					throw new AssertionError("the other node's change failed", e);
				}
			}
			return read;
		}
	}

	private Credentials.WorkloadKey register(TenantAdminServiceImpl admin, KeyRotator.SigAlg alg)
			throws ProtoException {
		return admin.createWorkloadKey(null, Kernel.CreateWorkloadKeyRequest.newBuilder()
				.setTenantNamespace(ACME)
				.setPublicKey(workloadKeyPairs.getActiveJwk(alg))
				.setSubject(acmeSubject)
				.addAudiences(AUD)
				.build());
	}

	private static void revoke(TenantAdminServiceImpl admin, String id) throws ProtoException {
		admin.revokeWorkloadKey(null, Kernel.RevokeWorkloadKeyRequest.newBuilder()
				.setTenantNamespace(ACME).setId(id).build());
	}

	private void setPolicy(TenantAdminServiceImpl admin, Credentials.WorkloadKeyPolicy policy)
			throws ProtoException {
		admin.updateTenantConfig(TestTenants.rootCaller(), Kernel.SetTenantConfigRequest.newBuilder()
				.setTenantNamespace(ACME)
				.setConfig(TenantConfigOuterClass.TenantConfig.newBuilder()
						.setKernel(Credentials.KernelTenantConfig.newBuilder()
								.addCredPairs(Credentials.CredPair.newBuilder()
										.setId("cp-admin")
										.setTenantName(ACME)
										.setPublicKey(kernelKeys.getActiveJwk(KeyRotator.SigAlg.ED25519))
										.setEntitlements(TenantAdminServiceImpl.buildFullEntitlements())
										.addNamespaces("*"))
								.setWorkloadKeyPolicy(policy)))
				.build());
	}

	private Credentials.CredPair rootCredPair(KeyRotator.SigAlg alg) {
		JwkOuterClass.Jwk jwk = workloadKeyPairs.getActiveJwk(alg);
		return Credentials.CredPair.newBuilder()
				.setId(jwk.getKid())
				.setTenantName("/")
				.setPublicKey(jwk)
				.addNamespaces("*")
				.build();
	}

	private static Credentials.WorkloadKey storedKey(ConfigMap configMap, String id) {
		for (Credentials.WorkloadKey k : configMap.getTenantConfigs(ACME).getConfig().getKernel()
				.getWorkloadKeysList()) {
			if (k.getId().equals(id)) {
				return k;
			}
		}
		throw new AssertionError("no key " + id + " in " + ACME);
	}

	private String assertion(Credentials.WorkloadKey key) {
		long now = Instant.now().getEpochSecond();
		TokenWrapper a = TokenWrapper.create()
				.setIssuer(key.getSubject())
				.setSubject(key.getSubject())
				.setAudience(Kernel.getDescriptor().getPackage())
				.setIssuedAt(now)
				.setExpiration(now + 60)
				.setJTI(UUID.randomUUID().toString());
		a.setNamespace(ACME);
		ImmutableKey signing = workloadKeyPairs.getActiveSigningKey(KeyRotator.SigAlg.ED25519);
		a.sign(ImmutableKey.from(signing.getProto().toBuilder().setId(key.getId()).build()));
		return a.getBase64();
	}

	private static Tokenrequest.MintClientTokenRequest request(String assertion) {
		return Tokenrequest.MintClientTokenRequest.newBuilder().setInputToken(assertion).build();
	}

	private IdentityServiceImpl identityServiceOver(ConfigMap tenantConfigs) {
		return new IdentityServiceImpl(
				3600, 900, 86_400, 86_400, 86_400,
				kernelKeys,
				() -> verifyingKeys,
				List::of,        // delegates
				List::of,        // grants
				null,            // grantsWriter
				null,            // serviceEntitlements
				null,            // signingCa
				name -> null,    // serviceCaReader
				(name, chain) -> { }, // serviceCaWriter
				() -> TRUST_DOMAIN,
				ISSUER,
				null,            // opaEvalClient
				null,            // proxyPolicyOpaClient
				tenantConfigs,
				new WorkloadMap(new InMemoryManager()),
				new PrincipalMap(new InMemoryManager()),
				null,            // writeIdentitySnapshot
				null,            // kubernetesTokenVerifier
				null,            // kubernetesTokenAudience
				null);           // webauthnRelyingParty (fail closed)
	}
}
