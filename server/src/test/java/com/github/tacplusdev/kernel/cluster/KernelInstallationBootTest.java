// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.Bootstrap;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class KernelInstallationBootTest {
	private static final String INSTALL = "c22b8a73-a2d1-4e33-a511-8366691aed02";
	private static final String VOLUME = "d3db2459-b247-4446-bf1a-86215c9c8958";
	private static final Kernel.KernelInstallation RECEIPT = Kernel.KernelInstallation.newBuilder()
			.setInstallationId(INSTALL).setVolumeId(VOLUME).build();

	@TempDir Path root;

	private static void write(Path path, String phase) throws Exception {
		Files.createDirectories(path.getParent());
		Files.writeString(path, """
				{"version":1,"phase":"%s","installation_id":"%s","volume_id":"%s"}
				""".formatted(phase, INSTALL, VOLUME));
	}

	@Test
	void noFallbackWhenEitherSourceIsMissingOrDisagrees() throws Exception {
		Path marker = root.resolve("installation/marker.json");
		var cfg = TenantTypesBootTest.config(root).toBuilder().setInstallation(RECEIPT).build();
		try (var claim = IdentitySnapshot.claimVolume(cfg.getDiskDir())) {
			assertThrows(IllegalStateException.class, () -> IdentitySnapshot.initializeInstallation(cfg, marker));
			write(marker, "initializing");
			for (var invalid : new Kernel.Config[] {
					cfg.toBuilder().clearInstallation().build(),
					cfg.toBuilder().setInstallation(Kernel.KernelInstallation.getDefaultInstance()).build(),
					cfg.toBuilder().setInstallation(RECEIPT.toBuilder().clearVolumeId()).build(),
					cfg.toBuilder().setInstallation(RECEIPT.toBuilder().setInstallationId(VOLUME)).build(),
					cfg.toBuilder().setInstallation(RECEIPT.toBuilder().setVolumeId(INSTALL)).build()}) {
				assertThrows(IllegalStateException.class, () -> IdentitySnapshot.initializeInstallation(invalid, marker));
			}
			assertNull(DiskStores.loadKernelDiskState(Path.of(cfg.getDiskDir()), "/"));
		}
	}

	@Test
	void noInitializationRetryOnAForeignLog() throws Exception {
		Path marker = root.resolve("installation/marker.json");
		var cfg = TenantTypesBootTest.config(root).toBuilder().setInstallation(RECEIPT).build();
		try (var claim = IdentitySnapshot.claimVolume(cfg.getDiskDir())) {
			write(marker, "initializing");
			assertTrue(IdentitySnapshot.initializeInstallation(cfg, marker));
			Files.createDirectory(Path.of(cfg.getDiskDir(), "fencedlock"));
			assertThrows(IllegalStateException.class, () -> IdentitySnapshot.initializeInstallation(cfg, marker));
		}
	}

	@Test
	void startupFilesRetainReceiptPresence() throws Exception {
		var config = SanitizedConfigCoverageTest.plantedConfig().config().toBuilder().clearInstallation().clearTenantNamespaceDeployment().build();
		var path = root.resolve("config.json");
		var args = new String[]{"--config", path.toString()};
		Files.writeString(path, Helpers.configToJson(config));
		assertFalse(Bootstrap.resolveConfig(args).hasInstallation());
		Files.writeString(path, Helpers.configToJson(config.toBuilder().setInstallation(RECEIPT).build()));
		assertEquals(RECEIPT, Bootstrap.resolveConfig(args).getInstallation());
	}

	@Test
	void namespaceOwnershipRequiresBoundStartupConfiguration() throws Exception {
		var config = SanitizedConfigCoverageTest.plantedConfig().config().toBuilder()
				.clearInstallation().setTenantNamespaceDeployment("trials");
		var path = root.resolve("config.json");
		var args = new String[]{"--config", path.toString()};
		Files.writeString(path, Helpers.configToJson(config.build()));
		assertThrows(IllegalArgumentException.class, () -> Bootstrap.resolveConfig(args));
		Files.writeString(path, Helpers.configToJson(config.setInstallation(RECEIPT).build()));
		assertEquals("trials", Bootstrap.resolveConfig(args).getTenantNamespaceDeployment());
		boot("env-deployment");
	}

	@Test
	void establishmentAndRestartAreRequiredForTraffic() throws Exception {
		var cfg = TenantTypesBootTest.config(root).toBuilder().setInstallation(RECEIPT).build();
		Files.write(root.resolve("config.bin"), Helpers.configToBinary(cfg));
		var marker = root.resolve("installation/marker.json");
		var volume = Path.of(cfg.getDiskDir());
		write(marker, "established");
		boot("missing");
		assertNull(DiskStores.loadKernelDiskState(volume, "/"));
		write(marker, "initializing");
		boot("initialize");
		var state = DiskStores.loadKernelDiskState(volume, "/");
		assertEquals(INSTALL, state.getInstallationId());
		assertEquals(VOLUME, state.getVolumeId());
		boot("initialize");
		write(marker, "established");
		boot("withdraw");
		write(marker, "established");
		boot("serve");
		assertEquals(VOLUME, DiskStores.loadKernelDiskState(volume, "/").getVolumeId());
	}

	@Test
	void boundSnapshotStillRequiresTheFirstLoginLog() throws Exception {
		var cfg = TenantTypesBootTest.config(root).toBuilder().setInstallation(RECEIPT).build();
		Files.write(root.resolve("config.bin"), Helpers.configToBinary(cfg));
		var marker = root.resolve("installation/marker.json");
		write(marker, "initializing");
		boot("initialize");
		var volume = Path.of(cfg.getDiskDir());
		var state = DiskStores.loadKernelDiskState(volume, "/");
		DiskStores.saveKernelDiskState(volume, "/", state.toBuilder().setFirstLoginFence(42).build(), Snapshot.Opts.strict());
		write(marker, "established");
		boot("fence");
	}

	@Test
	void noReceiptFromTheEnvironment() throws Exception {
		Files.writeString(root.resolve("config.json"), Helpers.configToJson(TenantTypesBootTest.config(root)));
		boot("env");
	}

	private void boot(String phase) throws Exception {
		var command = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
				"-cp", System.getProperty("java.class.path"), Node.class.getName(), phase)
				.directory(root.toFile()).redirectError(ProcessBuilder.Redirect.INHERIT)
				.redirectOutput(ProcessBuilder.Redirect.DISCARD);
		if (phase.equals("env-deployment")) {
			command.environment().put("PROTO_CONFIG_TENANT_NAMESPACE_DEPLOYMENT", "elsewhere");
		} else if (phase.equals("env")) {
			command.environment().put("PROTO_KERNEL_INSTALLATION_INSTALLATION_ID", INSTALL);
			command.environment().put("PROTO_KERNEL_INSTALLATION_VOLUME_ID", VOLUME);
		}
		var child = command.start();
		if (!child.waitFor(90, TimeUnit.SECONDS)) {
			child.destroyForcibly().waitFor();
			fail("kernel boot timed out: " + phase);
		}
		assertEquals(0, child.exitValue(), phase);
	}

	static final class Node {
		public static void main(String[] args) throws Exception {
			if (args[0].startsWith("env")) {
				var failure = assertThrows(IllegalArgumentException.class,
						() -> Bootstrap.resolveConfig(new String[]{"--config", "config.json"}));
				assertTrue(failure.getMessage().contains(args[0].equals("env") ? "receipt" : "deployment"));
				return;
			}
			var cfg = Helpers.configFromBinary(Files.readAllBytes(Path.of("config.bin")));
			var marker = Path.of("installation/marker.json");
			try (var claim = IdentitySnapshot.claimVolume(cfg.getDiskDir())) {
				boolean initialized = IdentitySnapshot.initializeInstallation(cfg, marker);
				assertEquals(args[0].equals("initialize"), initialized);
				switch (args[0]) {
					case "initialize" -> assertThrows(IllegalStateException.class, () -> new ClusterServer(cfg, marker));
					case "missing", "fence" -> {
						var failure = assertThrows(Exception.class, () -> new ClusterServer(cfg, marker));
						assertTrue(failure.getMessage().contains(args[0].equals("missing")
								? "Missing established kernel snapshot" : "missing FencedLock log"), failure.getMessage());
					}
					case "withdraw", "serve" -> {
						var server = new ClusterServer(cfg, marker);
						try {
							if (args[0].equals("withdraw")) {
								Files.delete(marker);
								assertThrows(IllegalStateException.class, server::start);
							} else {
								server.start();
							}
						} finally {
							server.shutdown();
						}
					}
					default -> fail(args[0]);
				}
			} catch (Throwable failure) {
				failure.printStackTrace();
				System.exit(1);
			}
			System.exit(0);
		}
	}
}
