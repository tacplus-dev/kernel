// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.StorePath;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.*;
import com.google.protobuf.ByteString;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static com.github.tacplusdev.kernel.cluster.BackupManifestTest.LIMIT;
import static com.github.tacplusdev.kernel.cluster.BackupManifestTest.digest;
import static org.junit.jupiter.api.Assertions.*;

class ManagedRestoreTest {
    @TempDir Path root;

    private final BackupManifestTest cut = new BackupManifestTest();
    private final KernelInstallation target = KernelInstallation.newBuilder()
            .setInstallationId(BackupManifestTest.OTHER).setVolumeId(RestoreInputsTest.VOLUME).build();
    private final ByteString targets = ByteString.copyFrom(HexFormat.of().parseHex(RestoreInputsTest.TARGETS));
    private Path source, primary, replacement, marker, retained, pinPath;
    private KernelBackupManifest published;
    private ByteString manifest;
    private String json;

    @BeforeEach void setup() throws Exception {
        cut.root = Files.createDirectory(root.resolve("copy"));
        cut.cut();
        source = Files.createDirectory(root.resolve("stopped"));
        primary = StorePath.storePath(source, "/", "kernel_disk_state", ".snapshot");
        Files.createDirectories(primary.getParent());
        replacement = Files.createDirectory(root.resolve("replacement"));
        retained = Files.createDirectory(root.resolve("retained"));
        pinPath = StorePath.storePath(retained, "/", "kernel_backup_manifest", ".snapshot");
        Files.createDirectories(pinPath.getParent());
    }

    private void pinCut() throws Exception {
        DiskStores.saveKernelBackupManifest(retained, "/", cut.pin, Snapshot.Opts.strict());
        published = BackupManifest.readPinned(retained, LIMIT);
        manifest = digest(Snapshot.readStrict(pinPath, LIMIT));
        json = RestoreInputsTest.MARKER.formatted(target.getInstallationId(), target.getVolumeId(),
                HexFormat.of().formatHex(manifest.toByteArray()), RestoreInputsTest.TARGETS);
        marker = Files.writeString(replacement.resolve("marker.json"), json);
    }

    private KernelDiskState afterDenials() {
        return cut.state.toBuilder()
                .addGrantRevocations(GrantRevocation.newBuilder().setGrantIdSha256("ab".repeat(32)).setRevokedAtMs(3))
                .addWorkloadRevocations(WorkloadRevocation.newBuilder()
                        .setSpiffeId("spiffe://fixture.test/services/old").setRevokedBy("fixture").setRevokedAtMs(4))
                .removeTenants(1)
                .setTenantIds(2, TenantIdRow.newBuilder().setTid("beta0002").setTombstonedAtMs(5))
                .build();
    }

    private void rebind() throws Exception {
        ManagedRestore.rebind(source, cut.root, replacement, marker, published, cut.pin, target, manifest, targets, LIMIT);
    }

    private void requireClosed() throws Exception {
        assertEquals(json, Files.readString(marker));
        assertThrows(IllegalStateException.class, () -> InstallationMarker.forStartup(marker, target));
    }

    private void refuse() throws Exception {
        assertThrows(DiskStoreException.class, this::rebind);
        assertFalse(Files.exists(StorePath.storePath(replacement, "/", "kernel_disk_state", ".snapshot")));
        requireClosed();
    }

    @Test void coherentCutPredatesRevocationAndDeletion() throws Exception {
        pinCut();
        var pinBytes = Files.readAllBytes(pinPath);
        var stopped = afterDenials();
        DiskStores.saveKernelDiskState(source, "/", stopped, Snapshot.Opts.strict());
        var before = Files.readAllBytes(primary);
        assertEquals(stopped, DiskStores.loadKernelDiskState(source, "/"));
        var old = DiskStores.loadKernelDiskState(cut.root, "/");
        assertEquals(0, old.getWorkloadRevocationsCount());
        assertTrue(IdentitySnapshot.recoveryTenantIds(old).contains("beta0002"));
        assertEquals(java.util.Set.of("acme0001"), IdentitySnapshot.recoveryTenantIds(stopped));
        assertEquals(old.getFirstLoginFence(), stopped.getFirstLoginFence());

        var copy = Files.readAllBytes(cut.path("kernel_disk_state"));
        var staged = Files.readAllBytes(cut.path("kernel_backup_manifest"));
        var conflicting = published.toBuilder().setKernelGeneration(published.getKernelGeneration() + 1).build();
        assertThrows(DiskStoreException.class, () -> BackupManifest.requireRestoreInputs(
                cut.root, marker, conflicting, cut.pin, target, manifest, targets, LIMIT));
        // Even a perfect remeasurement of the old copy cannot see the later writes.
        BackupManifest.requireRestoreInputs(cut.root, marker, published, cut.pin, target, manifest, targets, LIMIT);
        refuse();
        assertArrayEquals(before, Files.readAllBytes(primary));
        assertArrayEquals(copy, Files.readAllBytes(cut.path("kernel_disk_state")));
        assertArrayEquals(staged, Files.readAllBytes(cut.path("kernel_backup_manifest")));
        assertArrayEquals(pinBytes, Files.readAllBytes(pinPath));
    }

    @Test void missingStoppedPrimaryEvenWithMatchingArchive() throws Exception {
        pinCut();
        DiskStores.saveKernelDiskState(source, "/", cut.state, Snapshot.Opts.strict());
        DiskStores.saveKernelDiskState(source, "/", cut.state, Snapshot.Opts.strict());
        Files.delete(primary);
        assertEquals(cut.state, DiskStores.loadKernelDiskState(source, "/"));
        refuse();
    }

    @Test void copyCannotStandInForIndependentSource() throws Exception {
        pinCut();
        source = cut.root;
        refuse();
    }

    @Test void grantRevocationAloneInvalidatesCut() throws Exception {
        pinCut();
        var changed = cut.state.toBuilder().addGrantRevocations(afterDenials().getGrantRevocations(0)).build();
        DiskStores.saveKernelDiskState(source, "/", changed, Snapshot.Opts.strict());
        refuse();
    }

    @Test void matchingNoncanonicalPrimariesAreRefused() throws Exception {
        var file = cut.path("kernel_disk_state");
        Files.writeString(file, " ", java.nio.file.StandardOpenOption.APPEND);
        Files.copy(file, primary);
        cut.pin = cut.pin.toBuilder().setKernelSha256(digest(Snapshot.readStrict(file, LIMIT))).build();
        cut.stage(cut.pin);
        pinCut();
        refuse();
    }

    @Test void pendingErasureBlocksTheHandoff() throws Exception {
        pinCut();
        Files.copy(cut.path("kernel_disk_state"), primary);
        Files.createFile(source.resolve("identity-erasure.pending"));
        refuse();
    }

    @Test void detachedMarkerRequiresAnEmptyIsolatedTarget() throws Exception {
        pinCut();
        Files.copy(cut.path("kernel_disk_state"), primary);
        marker = Files.move(marker, retained.resolve("marker.json"));
        var empty = replacement;
        for (var input : java.util.List.of(source, cut.root)) {
            replacement = Files.createDirectory(input.resolve("nested"));
            refuse();
        }
        replacement = root.resolve("missing");
        refuse();
        replacement = empty;
        var foreign = Files.writeString(replacement.resolve("other"), "keep");
        refuse();
        assertEquals("keep", Files.readString(foreign));
        Files.delete(foreign);
        rebind();
        requireClosed();
        assertEquals(cut.state.toBuilder().setVolumeId(target.getVolumeId()).build(),
                DiskStores.loadKernelDiskState(replacement, "/"));
    }

    @Test void latestStoppedCutRebindsOnlyVolumeOnce() throws Exception {
        var stopped = afterDenials();
        DiskStores.saveKernelDiskState(source, "/", stopped, Snapshot.Opts.strict());
        var pin = cut.pin.toBuilder().setKernelSha256(cut.saveState(stopped)).clearMembers();
        for (var member : cut.pin.getMembersList()) {
            if (member.getTid().equals("acme0001")) pin.addMembers(member);
        }
        cut.pin = pin.build();
        cut.stage(cut.pin);
        pinCut();
        var before = Files.readAllBytes(primary);
        var copy = Files.readAllBytes(cut.path("kernel_disk_state"));
        var latest = published;
        published = latest.toBuilder().setKernelGeneration(latest.getKernelGeneration() + 1).build();
        refuse();
        published = latest;
        Files.writeString(marker, json + "\n");
        assertThrows(java.io.IOException.class, this::rebind);
        assertEquals(json + "\n", Files.readString(marker));
        Files.writeString(marker, json);
        rebind();
        requireClosed();
        var restored = DiskStores.loadKernelDiskState(replacement, "/");
        assertEquals(stopped.toBuilder().setVolumeId(target.getVolumeId()).build(), restored);
        assertEquals(java.util.Set.of("acme0001"), IdentitySnapshot.recoveryTenantIds(restored));
        assertThrows(DiskStoreException.class, this::rebind);
        assertArrayEquals(before, Files.readAllBytes(primary));
        assertArrayEquals(copy, Files.readAllBytes(cut.path("kernel_disk_state")));
        requireClosed();
    }
}
