// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.common.tenanttypes.Tenanttypes;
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
		assertEquals(List.of(PeopleTenant.NAMESPACE), held(base), "no tenant but the reserved people tenant");

		run("declare", "boots");
		run("removed", "refused", "/tenants/red", "/tenants/blue");
		run("singleton", "refused", "/tenants/red", "/tenants/blue");
		run("retyped", "refused", "immutable");
		run("untyped", "refused", "/tenants/green");
		run("declare", "boots");
		assertEquals(List.of("/tenants/blue", PeopleTenant.NAMESPACE, "/tenants/red"), held(base),
				"a refused start keeps nothing it seeded");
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
