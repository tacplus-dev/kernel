// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.common.tenanttypes.Tenanttypes;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.host.HostOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.x509.X509;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Kernel boots with whatever tenant types the deployment declares, none
 * included (kernel#142, tacplus-dev/tacplus#1273), and refuses to start on a
 * declaration that would invalidate a tenant it holds.
 *
 * <p>Each boot runs in its own JVM, one after another on the same volume: a
 * refused construction leaves no server handle to stop its background threads.
 */
class TenantTypesBootTest {

	@TempDir
	Path root;

	private static final Tenanttypes.TenantType TEAM = TenantTypesTest.TEAM;
	private static final Tenanttypes.TenantType SOLO = TenantTypesTest.type(
			"team", true, false, Tenanttypes.TenantServiceSelection.TENANT_SERVICE_SELECTION_FIXED, "tenantecho");

	@Test
	void zeroTypesBootThenATypeInUseCannotBeRemovedOrNarrowed() throws Exception {
		Kernel.Config base = config(root);
		Files.write(root.resolve("zero.bin"), Helpers.configToBinary(base));
		Files.write(root.resolve("declare.bin"), Helpers.configToBinary(base.toBuilder().addTenantTypes(TEAM)
				.addTenants(TenantTypesTest.bootstrap("red", "team"))
				.addTenants(TenantTypesTest.bootstrap("blue", "team")).build()));
		Files.write(root.resolve("removed.bin"), Helpers.configToBinary(base));
		Files.write(root.resolve("singleton.bin"), Helpers.configToBinary(base.toBuilder().addTenantTypes(SOLO).build()));
		Files.write(root.resolve("retyped.bin"), Helpers.configToBinary(base.toBuilder().addTenantTypes(TEAM)
				.addTenantTypes(TenantTypesTest.CUSTOMER)
				.addTenants(TenantTypesTest.bootstrap("red", "customer", "tenantecho")).build()));
		Files.write(root.resolve("untyped.bin"), Helpers.configToBinary(base.toBuilder().addTenantTypes(TEAM)
				.addTenants(TenantTypesTest.bootstrap("green", "")).build()));

		run("zero", "boots");
		assertEquals(List.of(), held(base), "no tenant at all: kernel names none (kernel#142)");

		run("declare", "boots");
		run("removed", "refused", "/tenants/red", "/tenants/blue");
		run("singleton", "refused", "/tenants/red", "/tenants/blue");
		run("retyped", "refused", "immutable");
		run("untyped", "refused", "/tenants/green");
		run("declare", "boots");
		assertEquals(List.of("/tenants/blue", "/tenants/red"), held(base),
				"a refused start keeps nothing it seeded");
	}

	/**
	 * The personal identity tenant is the declared role's, under the name the
	 * deployment gave its type (kernel#142): kernel boots without it, refuses
	 * to start with the role and no tenant, and seeds its fixed IdP set when the
	 * deployment lists it.
	 */
	@Test
	void thePersonalIdentityTenantIsTheDeclaredRoles() throws Exception {
		Kernel.Config base = config(root);
		var google = Kernel.PeopleIdpCredential.newBuilder()
				.setProvider(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_GOOGLE)
				.setClientId("client").setClientSecret("secret").build();
		Kernel.Config roleOnly = base.toBuilder().addTenantTypes(TenantTypesTest.INDIVIDUALS)
				.addPeopleIdpCredentials(google).build();
		Files.write(root.resolve("role-only.bin"), Helpers.configToBinary(roleOnly));
		Files.write(root.resolve("listed.bin"), Helpers.configToBinary(roleOnly.toBuilder()
				.addTenants(TenantTypesTest.bootstrap("individuals", "individuals")).build()));

		run("role-only", "refused", "/tenants/individuals");
		assertEquals(List.of(), held(base), "a refused start keeps nothing it seeded");
		run("listed", "boots");
		assertEquals(List.of("/tenants/individuals"), held(base));
		var state = DiskStores.loadKernelDiskState(Path.of(base.getDiskDir()), "/");
		var oauth = state.getTenantConfigsList().stream()
				.filter(c -> c.getTenantName().equals("/tenants/individuals")).findFirst().orElseThrow()
				.getConfig().getOauth();
		assertEquals(List.of("https://accounts.google.com"),
				oauth.getProvidersList().stream().map(p -> p.getIssuerUrl()).toList());
		// Kept, it is held: the bootstrap entry is no longer needed.
		run("role-only", "boots");
	}

	/**
	 * Kernel makes only the tenant it creates from the bootstrap tenants the
	 * personal identity tenant (kernel#142): declaring the role on the type of
	 * an ordinary tenant it already holds does not turn that tenant into it.
	 */
	@Test
	void anOrdinaryTenantHeldDoesNotBecomeThePersonalIdentityTenant() throws Exception {
		Kernel.Config base = config(root);
		var club = TenantTypesTest.type("club", true, true, Tenanttypes.TenantServiceSelection.TENANT_SERVICE_SELECTION_FIXED);
		Kernel.Config ordinary = base.toBuilder().addTenantTypes(club)
				.addTenants(TenantTypesTest.bootstrap("club", "club")).build();
		Files.write(root.resolve("ordinary.bin"), Helpers.configToBinary(ordinary));
		Files.write(root.resolve("role.bin"), Helpers.configToBinary(base.toBuilder()
				.addTenantTypes(TenantTypesTest.personal(club))
				.addTenants(TenantTypesTest.bootstrap("club", "club"))
				.addPeopleIdpCredentials(Kernel.PeopleIdpCredential.newBuilder()
						.setProvider(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_GOOGLE)
						.setClientId("client").setClientSecret("secret"))
				.build()));

		run("ordinary", "boots");
		var before = DiskStores.loadKernelDiskState(Path.of(base.getDiskDir()), "/");
		run("role", "refused", "/tenants/club");
		var after = DiskStores.loadKernelDiskState(Path.of(base.getDiskDir()), "/");
		assertEquals(club(before), club(after), "the tenant's record is unchanged");
		assertEquals(clubConfig(before), clubConfig(after), "the tenant's config, its oauth slice included, is unchanged");
		assertEquals(0, clubConfig(after).getOauth().getProvidersCount(), "no fixed IdP set");
		assertFalse(club(after).getPersonalIdentity(), "no mark: the role is not pinned to it");
		// Unmarked, it is still the ordinary tenant it was.
		run("ordinary", "boots");
	}

	/** {@code /tenants/club}'s record as {@code state} holds it (the snapshot names it by namespace). */
	private static Kernel.Tenant club(Kernel.KernelDiskState state) {
		return state.getTenantsList().stream().filter(t -> t.getName().equals("/tenants/club")).findFirst().orElseThrow();
	}

	/** {@code /tenants/club}'s config as {@code state} holds it (none: the default). */
	private static TenantConfigOuterClass.TenantConfig clubConfig(Kernel.KernelDiskState state) {
		return state.getTenantConfigsList().stream().filter(c -> c.getTenantName().equals("/tenants/club"))
				.findFirst().map(Kernel.TenantConfigEntry::getConfig)
				.orElse(TenantConfigOuterClass.TenantConfig.getDefaultInstance());
	}

	@Test
	void personalIdpCredentialsWithoutTheRoleAreRefusedBeforeStartup() throws Exception {
		var invalid = config(root).toBuilder().addTenantTypes(TEAM)
				.addPeopleIdpCredentials(Kernel.PeopleIdpCredential.newBuilder()
						.setProvider(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_APPLE)
						.setClientId("client").setClientSecret("secret"))
				.build();
		var failure = assertThrows(IllegalArgumentException.class, () -> new ClusterServer(invalid));
		assertTrue(failure.getMessage().contains("personal_identity"), failure.getMessage());
	}

	private static List<String> held(Kernel.Config config) throws Exception {
		return DiskStores.loadKernelDiskState(Path.of(config.getDiskDir()), "/").getTenantIdsList().stream()
				.map(Kernel.TenantIdRow::getTenantNamespace).sorted().toList();
	}

	@Test
	void aBootstrapTenantOfAnUndeclaredTypeIsRefusedBeforeStartup() throws Exception {
		var invalid = config(root).toBuilder().addTenantTypes(TEAM)
				.addTenants(TenantTypesTest.bootstrap("acme", "customer", "tenantecho")).build();
		var failure = assertThrows(IllegalArgumentException.class, () -> new ClusterServer(invalid));
		assertTrue(failure.getMessage().contains("/tenants/acme"), failure.getMessage());
	}

	/** Boots {@code fixture} in a child JVM; a refusal's message names each of {@code named}. */
	private void run(String fixture, String expect, String... named) throws Exception {
		var command = new java.util.ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
				"-cp", System.getProperty("java.class.path"), Node.class.getName(), fixture + ".bin", expect));
		command.addAll(List.of(named));
		var child = new ProcessBuilder(command)
				.directory(root.toFile())
				// Child stdout would write directly into the Surefire protocol stream.
				.redirectError(ProcessBuilder.Redirect.INHERIT)
				.redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
		if (!child.waitFor(90, TimeUnit.SECONDS)) {
			child.destroyForcibly().waitFor();
			throw new AssertionError("kernel boot timed out: " + fixture);
		}
		assertEquals(0, child.exitValue(), fixture + " " + expect);
	}

	static final class Node {
		public static void main(String[] args) throws Exception {
			var config = Helpers.configFromBinary(Files.readAllBytes(Path.of(args[0])));
			try (var owner = IdentitySnapshot.claimVolume(config.getDiskDir())) {
				if (args[1].equals("refused")) {
					var refusal = assertThrows(Exception.class, () -> new ClusterServer(config));
					for (int i = 2; i < args.length; i++) {
						assertTrue(refusal.getMessage().contains(args[i]), refusal.getMessage());
					}
				} else {
					var server = new ClusterServer(config);
					try {
						server.start();
					} finally {
						server.shutdown();
					}
				}
			} catch (Throwable failure) {
				failure.printStackTrace();
				System.exit(1);
			}
			// A refused construction leaves background threads nothing can stop.
			System.exit(0);
		}
	}

	private static Kernel.Config config(Path root) throws Exception {
		X509.X509CertChain chain = KernelReadinessGatedOnListenerTest.selfSignedChain("tenant-types-boot-test");
		return Kernel.Config.newBuilder()
				.setClusterName("tenant-types-boot-test-" + java.util.UUID.randomUUID())
				.setClusterId("tenant-types-boot-copy")
				.setNodeCount(1)
				.setListener(host(HazelcastTestMembers.freePort()))
				.addMembers(host(0))
				.setHazelcastListener(host(HazelcastTestMembers.freePort()))
				.setRatisListener(host(HazelcastTestMembers.freePort()))
				.setMemberListener(host(HazelcastTestMembers.freePort()))
				.addTrustedCas(chain.getChain(0))
				.addClusterCa(chain.getChain(0))
				.setHealthProbePort(HazelcastTestMembers.freePort())
				.setDiskDir(root.resolve("kernel").toString())
				.setConfigOverridePath(root.resolve("override.json").toString())
				.setTls(chain)
				.setSigningCa(chain)
				.build();
	}

	private static HostOuterClass.Host host(int port) {
		return HostOuterClass.Host.newBuilder().setHost("127.0.0.1").setPort(port).build();
	}
}
