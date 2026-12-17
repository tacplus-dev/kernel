// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Failure-path contract for {@link IdentitySnapshot}: a write that does not
 * land must throw (so the mutating RPC that triggered it reports failure rather
 * than acking a revocation only held in memory), and a snapshot that exists but
 * cannot be read must throw rather than being mistaken for a cold start.
 */
class IdentitySnapshotFailureTest {

	/** {@code <base>/_root/kernel_disk_state.snapshot} — the UC1 root-namespace store file. */
	private static Path snapshotFile(Path base) {
		return base.resolve("_root").resolve("kernel_disk_state.snapshot");
	}

	private static Kernel.WorkloadRevocation revocation() {
		return Kernel.WorkloadRevocation.newBuilder()
				.setSpiffeId("spiffe://schematic/ns/default/sa/argus")
				.setRevokedBy("admin@example.com")
				.setRevokedAtMs(Instant.parse("2026-09-12T00:00:00Z").toEpochMilli())
				.build();
	}

	private static IdentitySnapshot persistence(Path dir) {
		return new IdentitySnapshot(
				dir.toString(), null, null, null, null, () -> List.of(revocation()), null, null);
	}

	/**
	 * A storage-layer write failure propagates. The RPC handlers call this
	 * through a {@code Runnable} hook, so the throw is what turns an unpersisted
	 * revocation into a non-OK status instead of a success the caller trusts.
	 */
	@Test
	void saveThrowsWhenTheUnderlyingWriteFails(@TempDir Path dir) throws IOException {
		// A regular file where the namespace directory has to go: createDirectories
		// fails, so nothing is ever written.
		Files.writeString(dir.resolve("_root"), "not a directory");

		assertThrows(DiskStoreException.class, () -> persistence(dir).save());
	}

	@Test
	void failedReadCannotReplaceTheLastGoodSnapshotWithEmptyState(@TempDir Path dir) {
		persistence(dir).save();
		var failing = new IdentitySnapshot(dir.toString(), null, null, null, null,
				ClusterServer.snapshotReader("revocations", () -> {
					throw new IOException("state unavailable");
				}), null, null);
		assertThrows(DiskStoreException.class, failing::save);
		assertEquals(revocation(), persistence(dir).load().getWorkloadRevocations(0));
	}

	@Test
	void incompleteReadCannotRetirePermanentIds(@TempDir Path dir) throws Exception {
		var live = Kernel.TenantIdRow.newBuilder().setTid("abcd1234").setTenantNamespace("/tenants/one").build();
		var gone = live.toBuilder().clearTenantNamespace().setTid("efgh1234").setTombstonedAtMs(100).build();
		var config = Kernel.ConfigState.newBuilder().addTenantIds(live).addTenantIds(gone).build();
		var input = new AtomicReference<>(config);
		var disk = new IdentitySnapshot(dir.toString(), null, null, null, input::get, null, null, null);
		for (int i = 0; i <= Snapshot.Opts.defaults().archiveCount; i++) disk.save();
		var original = Files.readString(snapshotFile(dir));
		input.set(config.toBuilder().removeTenantIds(1).build());
		assertThrows(DiskStoreException.class, disk::saveAfterErasure);
		assertFalse(Files.exists(dir.resolve("identity-erasure.pending")));
		assertEquals(original, Files.readString(snapshotFile(dir)));
		assertCleanCopies(dir);
		input.set(config.toBuilder().setTenantIds(0, live.toBuilder().clearTenantNamespace().setTombstonedAtMs(120)).build());
		disk.save();
		assertEquals(input.get().getTenantIdsList(), disk.load().getTenantIdsList());
		assertCleanCopies(dir);
	}

	@Test
	void ordinarySnapshotCannotReviveOrReassignAnId(@TempDir Path dir) {
		var row = Kernel.TenantIdRow.newBuilder().setTid("abcd1234")
				.setTombstonedAtMs(100).build();
		var config = Kernel.ConfigState.newBuilder().addTenantIds(row).build();
		var input = new AtomicReference<>(config);
		var disk = new IdentitySnapshot(dir.toString(), null, null, null, input::get, null, null, null);
		disk.save();
		for (var change : List.of(row.toBuilder().clearTombstonedAtMs().build(),
				row.toBuilder().setTombstonedAtMs(101).build(),
				row.toBuilder().setCreatedAtMs(20).build(),
				row.toBuilder().clearTombstonedAtMs().setTenantNamespace("/tenants/one").build(),
				row.toBuilder().setTenantNamespace("/tenants/other").build())) {
			input.set(config.toBuilder().setTenantIds(0, change).build());
			assertThrows(DiskStoreException.class, disk::save);
			assertEquals(row, disk.load().getTenantIds(0));
		}
	}

	@Test
	void knownWriterRepairsDamageButUnknownWriterMustReadHistory(@TempDir Path dir) throws IOException {
		var row = Kernel.TenantIdRow.newBuilder().setTid("abcd1234")
				.setTombstonedAtMs(100).build();
		var input = new AtomicReference<>(Kernel.ConfigState.newBuilder().addTenantIds(row).build());
		var disk = new IdentitySnapshot(dir.toString(), null, null, null, input::get, null, null, null);
		disk.save();
		Files.writeString(snapshotFile(dir), "}{");
		assertThrows(DiskStoreException.class, persistence(dir)::save);
		assertThrows(DiskStoreException.class, persistence(dir)::load);
		var full = input.getAndSet(Kernel.ConfigState.getDefaultInstance());
		assertThrows(DiskStoreException.class, disk::save);
		input.set(full);
		disk.save();
		assertEquals(row, persistence(dir).load().getTenantIds(0));
		assertThrows(DiskStoreException.class, persistence(dir)::save);
	}

	@Test
	void invalidOrdinaryRowCannotPoisonSubsequentWrites(@TempDir Path dir) {
		var rows = new AtomicReference<>(List.of(revocation()));
		var disk = new IdentitySnapshot(dir.toString(), null, null, null, null, rows::get, null, null);
		disk.save();
		rows.set(List.of(revocation().toBuilder().clearRevokedBy().build()));
		assertThrows(DiskStoreException.class, disk::save);
		assertEquals(revocation(), persistence(dir).load().getWorkloadRevocations(0));
		rows.set(List.of(revocation()));
		disk.save();
		assertEquals(revocation(), persistence(dir).load().getWorkloadRevocations(0));
	}

	@Test
	void unboundWriterRefusesCompleteAndPartialVolumeBindings(@TempDir Path dir) throws IOException {
		var bound = Kernel.KernelDiskState.newBuilder()
				.setInstallationId("33333333-3333-4333-8333-333333333333")
				.setVolumeId("44444444-4444-4444-8444-444444444444").build();
		for (var state : List.of(bound, bound.toBuilder().clearInstallationId().build(),
				bound.toBuilder().clearVolumeId().build())) {
			DiskStores.saveKernelDiskState(dir, "/", state, Snapshot.Opts.defaults());
			String before = Files.readString(snapshotFile(dir));
			assertThrows(DiskStoreException.class, persistence(dir)::load);
			assertThrows(DiskStoreException.class, persistence(dir)::save);
			assertThrows(DiskStoreException.class, persistence(dir)::saveAfterErasure);
			assertEquals(before, Files.readString(snapshotFile(dir)));
		}
	}

	@Test
	void duplicateDurableIdsAreRefusedBeforeRestoreOrReplacement(@TempDir Path dir) throws IOException {
		var row = Kernel.TenantIdRow.newBuilder().setTid("abcd1234").setTenantNamespace("/tenants/one").build();
		var legacy = Kernel.KernelDiskState.newBuilder().addTenantIds(row).addTenantIds(row).build();
		DiskStores.saveKernelDiskState(dir, "/", legacy, Snapshot.Opts.defaults());
		String before = Files.readString(snapshotFile(dir));
		assertThrows(DiskStoreException.class, persistence(dir)::load);
		var config = Kernel.ConfigState.newBuilder().addTenantIds(row).build();
		var writer = new IdentitySnapshot(dir.toString(), null, null, null, () -> config, null, null, null);
		assertThrows(DiskStoreException.class, writer::save);
		assertEquals(before, Files.readString(snapshotFile(dir)));
	}

	@Test
	void duplicateIdsFailEvenOnFirstWrite(@TempDir Path dir) {
		var row = Kernel.TenantIdRow.newBuilder().setTid("abcd1234").setTenantNamespace("/tenants/one").build();
		var config = Kernel.ConfigState.newBuilder().addTenantIds(row).addTenantIds(row).build();
		var disk = new IdentitySnapshot(dir.toString(), null, null, null, () -> config, null, null, null);
		assertThrows(DiskStoreException.class, disk::save);
		assertThrows(DiskStoreException.class, disk::saveAfterErasure);
		assertFalse(Files.exists(snapshotFile(dir)));
	}

	@Test
	void failedWriteForcesFreshReadBeforeRetry(@TempDir Path dir) throws IOException {
		var disk = persistence(dir);
		disk.save();
		Path namespace = snapshotFile(dir).getParent();
		Path previous = Files.move(namespace, dir.resolve("previous"));
		Files.writeString(namespace, "not a directory");
		assertThrows(DiskStoreException.class, disk::save);
		Files.delete(namespace);
		Files.move(previous, namespace);
		String valid = Files.readString(snapshotFile(dir));
		Files.writeString(snapshotFile(dir), "}{");
		assertThrows(DiskStoreException.class, disk::save);
		Files.writeString(snapshotFile(dir), valid);
		disk.save();
		assertEquals(revocation(), disk.load().getWorkloadRevocations(0));
	}

	@Test
	void interruptedErasureMustPreserveNewlyDurableTombstone(@TempDir Path dir) {
		var disk = persistence(dir);
		disk.save();
		var row = Kernel.TenantIdRow.newBuilder().setTid("abcd1234")
				.setTombstonedAtMs(100).build();
		disk.beginErasure(Kernel.KernelDiskState.newBuilder().addTenantIds(row).build());
		assertThrows(DiskStoreException.class, disk::save);
		assertEquals(row, disk.load().getTenantIds(0));
	}

	@Test
	void invalidReplacementCannotEraseTheLastUsableRecoveryState(@TempDir Path dir) {
		persistence(dir).save();
		var broken = new IdentitySnapshot(dir.toString(), null, null, null, null,
				() -> List.of(revocation().toBuilder().clearRevokedBy().build()), null, null);
		assertThrows(DiskStoreException.class, broken::saveAfterErasure);
		assertEquals(revocation(), persistence(dir).load().getWorkloadRevocations(0));
	}

	@Test
	void ordinarySaveRetiresRecoveryCopiesAfterAnActiveWriteFailure(@TempDir Path dir) throws IOException {
		persistence(dir).save();
		var snapshot = new IdentitySnapshot(dir.toString(), null, null, null, null, List::of, null, null);
		Path namespace = snapshotFile(dir).getParent();
		Path previous = Files.move(namespace, dir.resolve("previous"));
		Files.writeString(namespace, "not a directory");
		assertThrows(DiskStoreException.class, snapshot::saveAfterErasure);
		Files.delete(namespace);
		Files.move(previous, namespace);
		snapshot.save();
		assertCleanCopies(dir);
	}

	@Test
	void ordinarySaveRemembersAnErasureThatFailedBeforeWritingTheMarker(@TempDir Path dir) throws IOException {
		persistence(dir).save();
		var rows = new AtomicReference<>(List.of(revocation().toBuilder().clearRevokedBy().build()));
		var snapshot = new IdentitySnapshot(dir.toString(), null, null, null, null, rows::get, null, null);
		assertThrows(DiskStoreException.class, snapshot::saveAfterErasure);
		rows.set(List.of());
		snapshot.save();
		assertCleanCopies(dir);
	}

	private static void assertCleanCopies(Path dir) throws IOException {
		try (var files = Files.walk(dir)) {
			var copies = files.filter(Files::isRegularFile).toList();
			assertEquals(1 + Snapshot.Opts.defaults().archiveCount, copies.size());
			for (Path file : copies) {
				assertEquals(Files.readString(snapshotFile(dir)), Files.readString(file));
			}
		}
	}

	@Test
	void coldStartDiscardsAnUncommittedMarker(@TempDir Path dir) throws IOException {
		Path marker = Files.write(dir.resolve("identity-erasure.pending"), new byte[32]);
		assertNull(persistence(dir).load());
		assertFalse(Files.exists(marker));
	}

	/** A genuinely absent snapshot is still a clean cold start. */
	@Test
	void absentSnapshotColdStarts(@TempDir Path dir) {
		assertNull(persistence(dir).load(), "no snapshot on disk is a cold start");
	}

	/** Sanity: the happy path still round-trips, so the failure tests mean something. */
	@Test
	void writtenSnapshotLoadsBack(@TempDir Path dir) {
		IdentitySnapshot p = persistence(dir);
		p.save();

		Kernel.KernelDiskState loaded = p.load();
		assertNotNull(loaded);
		assertEquals(1, loaded.getWorkloadRevocationsCount());
		assertEquals(revocation(), loaded.getWorkloadRevocations(0));
	}

	@Test
	void malformedBackupDoesNotBlockAValidActiveSnapshot(@TempDir Path dir) throws IOException {
		var snapshot = persistence(dir);
		snapshot.save();
		snapshot.save();
		Path first = snapshotFile(dir).resolveSibling("kernel_disk_state.snapshot.bak.1");
		Files.writeString(first, "invalid json");
		assertEquals(revocation(), snapshot.load().getWorkloadRevocations(0));
		assertEquals("invalid json", Files.readString(first), "ordinary boot must not rewrite the backups");
	}

	/** A corrupt snapshot fails loudly rather than silently un-revoking everything. */
	@Test
	void corruptSnapshotThrowsInsteadOfColdStarting(@TempDir Path dir) throws IOException {
		IdentitySnapshot p = persistence(dir);
		p.save();
		Files.write(snapshotFile(dir), "}{ not json".getBytes(StandardCharsets.UTF_8));

		assertThrows(DiskStoreException.class, p::load);
	}

	/** Same for a half-written snapshot (interrupted write / torn file). */
	@Test
	void truncatedSnapshotThrowsInsteadOfColdStarting(@TempDir Path dir) throws IOException {
		IdentitySnapshot p = persistence(dir);
		p.save();

		Path file = snapshotFile(dir);
		String whole = Files.readString(file, StandardCharsets.UTF_8);
		Files.writeString(file, whole.substring(0, whole.length() / 2), StandardCharsets.UTF_8);

		assertThrows(DiskStoreException.class, p::load);
	}
}
