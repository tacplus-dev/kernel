// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.key.KeyOuterClass;
import com.google.gson.JsonParser;
import com.google.protobuf.Timestamp;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The Java half of the kernel snapshot's cross-language round trip (kernel#90, docs/rust-rewrite.md): the Rust
 * kernel takes over the Java kernel's {@code <disk_dir>} as it is, and the Java kernel takes it back.
 *
 * <p>Two committed diskstore bases under {@code rust/testdata/kernel_disk_state/} hold the same state:
 * {@code java-written}, which this test proves is what the Java kernel writes, and {@code rust-written}, which the
 * Rust tests (rust/tests/kernel_disk_state.rs) prove is what the Rust kernel writes. Each language loads the
 * other's. The state is built the same way in both: change one, change the other and both files.
 */
class KernelDiskStateCrossLanguageTest {

	private static final Path FIXTURES = Paths.get("..", "rust", "testdata", "kernel_disk_state");

	/** The state both kernels write, field for field as rust/tests/kernel_disk_state.rs builds it. */
	static Kernel.KernelDiskState state() {
		return Kernel.KernelDiskState.newBuilder()
				.addVerifyingKeys(JwkOuterClass.Jwk.newBuilder()
						.setKty(KeyOuterClass.KeyType.KEY_TYPE_OKP)
						.setAlg("EdDSA")
						.setKid("kernel-rs-roundtrip-1")
						.setUse(JwkOuterClass.JwkUseType.JWK_USE_TYPE_SIG)
						.setCrv("Ed25519")
						.setX("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
						.setCreated(1_764_547_200L)
						.setExp(1_767_139_200L)
						.build())
				.addTenants(Kernel.Tenant.newBuilder()
						.setName("acme")
						.setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE)
						.setCreatedAt(Timestamp.newBuilder().setSeconds(1_764_547_200L).build())
						.setTid("t1a2b3c4")
						.build())
				.addTenantConfigs(Kernel.TenantConfigEntry.newBuilder()
						.setTenantName("/tenants/acme")
						.setConfig(TenantConfigOuterClass.TenantConfig.newBuilder()
								.setKernel(Credentials.KernelTenantConfig.newBuilder()
										.setWorkloadKeyPolicy(Credentials.WorkloadKeyPolicy.newBuilder()
												.setInactiveAfterSeconds(7_776_000L)
												.setMaxLifetimeSeconds(31_536_000L)
												.build())
										.build())
								.build())
						.build())
				.addWorkloadRevocations(Kernel.WorkloadRevocation.newBuilder()
						.setSpiffeId("spiffe://tacplus.dev/ns/t1a2b3c4/sa/worker")
						.setRevokedBy("admin@acme.example")
						.setRevokedAtMs(1_764_547_200_123L)
						.build())
				.addTenantRegistry(Kernel.TenantRegistryEntry.newBuilder()
						.setTid("t1a2b3c4")
						.setName("acme")
						.setKubernetesNamespace("tac-dev-t1a2b3c4")
						.setVersion(3)
						.setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE)
						.build())
				.build();
	}

	private static String snapshot(Path base) throws IOException {
		return Files.readString(base.resolve("_root").resolve("kernel_disk_state.snapshot"), StandardCharsets.UTF_8);
	}

	/** java-written is what the Java kernel writes today: if this fails, the message is the file to commit. */
	@Test
	void javaWrittenFixtureIsWhatJavaWrites(@TempDir Path dir) throws IOException {
		DiskStores.saveKernelDiskState(dir, "/", state(), Snapshot.Opts.defaults());
		String written = snapshot(dir);

		assertEquals(JsonParser.parseString(written), JsonParser.parseString(snapshot(FIXTURES.resolve("java-written"))),
				"rust/testdata/kernel_disk_state/java-written/_root/kernel_disk_state.snapshot is not what Java "
						+ "writes; Java writes:\n" + written);
	}

	/**
	 * {@link #state()} as the Java kernel reads it back today: the generated Java reader drops every Timestamp
	 * (tacplus-dev/tacplus#1060), so each tenant loses its created_at, from its own snapshot as from the Rust one.
	 * When a tacplus with the fix is pinned these reads keep it, this fails, and the reads compare state() whole.
	 */
	private static Kernel.KernelDiskState stateAsJavaReadsIt() {
		Kernel.KernelDiskState.Builder b = state().toBuilder();
		for (Kernel.Tenant.Builder t : b.getTenantsBuilderList()) {
			t.clearCreatedAt();
		}
		return b.build();
	}

	/** The Java kernel reads the Java fixture back: the fixture is a snapshot Java can boot from. */
	@Test
	void javaReadsJavaWrittenFixture() {
		assertEquals(stateAsJavaReadsIt(), DiskStores.loadKernelDiskState(FIXTURES.resolve("java-written"), "/"));
	}

	/** The way back: the Java kernel boots from a snapshot the Rust kernel wrote. */
	@Test
	void javaReadsRustWrittenFixture() {
		assertEquals(stateAsJavaReadsIt(), DiskStores.loadKernelDiskState(FIXTURES.resolve("rust-written"), "/"));
	}
}
