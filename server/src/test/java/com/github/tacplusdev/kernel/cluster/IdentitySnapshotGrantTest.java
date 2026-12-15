// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.x509.X509;
import com.google.protobuf.Struct;
import com.google.protobuf.UnknownFieldSet;
import com.google.protobuf.Value;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Round-trips standing delegation grants through the kernel disk snapshot:
 * {@link IdentitySnapshot#save()} must write {@code KernelDiskState.grants}
 * and {@link IdentitySnapshot#load()} must return them intact.
 */
class IdentitySnapshotGrantTest {

	private static Kernel.Grant grant() {
		return Kernel.Grant.newBuilder()
				.setId("grant-abc123")
				.setDelegateName("argus")
				.setSubject("user@example.com")
				.setAuthorizedScope(Entitlements.TokenEntitlements.newBuilder()
						.addGrants("KERNEL_IDENTITY_MINT")
						.addDataGrants("KERNEL_TENANT_NAME")
						.addAzp("argus")
						.build())
				.setClaims(Struct.newBuilder()
						.putFields("email", Value.newBuilder().setStringValue("user@example.com").build())
						.putFields("groups", Value.newBuilder().setStringValue("[\"eng\"]").build())
						.build())
				.setCreatedAtMs(1_700_000_000_000L)
				.setExpiresAtMs(1_700_086_400_000L)
				.build();
	}

	@Test
	void grantSurvivesSaveAndLoad(@TempDir Path dir) {
		Kernel.Grant expected = grant();

		IdentitySnapshot p = new IdentitySnapshot(
				dir.toString(), null, null, null, null, null, () -> List.of(expected), null);
		p.save();

		Kernel.KernelDiskState loaded = p.load();
		assertNotNull(loaded, "snapshot should load back");
		assertEquals(1, loaded.getGrantsCount());
		assertEquals(expected, loaded.getGrants(0));
	}

	@Test
	void inlineErasureRetiresArchivesWhenDiskCodecDropsUnknownFields(@TempDir Path dir) throws Exception {
		var previous = grant().toBuilder().setSubject("removed@example.com").build();
		new IdentitySnapshot(dir.toString(), null, null, null, null, null, () -> List.of(previous), null).save();

		var unknown = UnknownFieldSet.newBuilder().mergeVarintField(300, 1).build();
		var current = grant().toBuilder().setUnknownFields(unknown).build();
		var snapshot = new IdentitySnapshot(
				dir.toString(), null, null, null, null, null, () -> List.of(current), null);
		snapshot.saveAfterErasure();

		try (var files = Files.walk(dir)) {
			for (var file : files.filter(Files::isRegularFile).toList()) {
				assertFalse(Files.readString(file).contains("removed@example.com"));
			}
		}
		assertEquals(List.of(grant()), snapshot.load().getGrantsList());
	}

	@Test
	void restartCompletesErasureWhenTheGeneratedDiskCodecDropsUnknownFields(@TempDir Path dir) throws Exception {
		var previous = grant().toBuilder().setSubject("removed@example.com").build();
		var snapshot = new IdentitySnapshot(
				dir.toString(), null, null, null, null, null, () -> List.of(previous), null);
		snapshot.save();
		// A newer peer can send fields the local protobuf reader preserves but the disk JSON omits.
		var unknown = UnknownFieldSet.newBuilder().mergeVarintField(300, 1).build();
		var state = Kernel.KernelDiskState.newBuilder()
				.addGrants(grant().toBuilder().setUnknownFields(unknown))
				.addCaCerts(X509.X509Cert.newBuilder().setBase64("Y2E="))
				.addTenants(Kernel.Tenant.newBuilder().setName("acme").setTid("abcd1234"))
				.addPairwiseIds(Kernel.PairwiseIdRow.newBuilder()
						.setPairwiseId("pair").setTenantNamespace("/tenants/acme").setXid("person"))
				.addTenantRegistry(Kernel.TenantRegistryEntry.newBuilder().setTid("abcd1234")
						.setName("acme").setKubernetesNamespace("tac-test-abcd1234").setNamespace("/system"))
				.build();
		snapshot.beginErasure(state);

		var restarted = new IdentitySnapshot(dir.toString(), null, null, null, null, null, List::of, null);
		assertEquals(state.toBuilder().setGrants(0, grant()).build(), restarted.load());
		try (var files = Files.walk(dir)) {
			for (var file : files.filter(Files::isRegularFile).toList()) {
				assertFalse(Files.readString(file).contains("removed@example.com"));
			}
		}
	}

	@Test
	void coldStartHasNoGrants(@TempDir Path dir) {
		assertNull(new IdentitySnapshot(dir.toString(), null, null, null, null, null, List::of, null).load());
	}

	@Test
	void snapshotWithoutGrantsStillLoads(@TempDir Path dir) {
		IdentitySnapshot p = new IdentitySnapshot(
				dir.toString(), null, null, null, null, null, List::of, null);
		p.save();

		Kernel.KernelDiskState loaded = p.load();
		assertNotNull(loaded);
		assertEquals(0, loaded.getGrantsCount());
	}
}
