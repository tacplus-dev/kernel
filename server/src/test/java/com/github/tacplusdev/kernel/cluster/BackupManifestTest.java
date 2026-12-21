// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.FsUtil;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.StorePath;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.*;
import com.google.protobuf.ByteString;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class BackupManifestTest {
    static final String ATTEMPT = "c22b8a73-a2d1-4e33-a511-8366691aed02";
    static final String OTHER = "d3db2459-b247-4446-bf1a-86215c9c8958";
    static final int LIMIT = 65536;
    @TempDir Path root;
    KernelDiskState state;
    KernelBackupManifest pin;

    static ByteString digest(byte[] bytes) throws Exception {
        return ByteString.copyFrom(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    @BeforeEach void cut() throws Exception {
        var disk = KernelDiskState.newBuilder().setClusterId("local").setInstallationId(OTHER)
                .setVolumeId(UUID.randomUUID().toString()).setFirstLoginFence(7)
                .setPeopleState(PeopleState.getDefaultInstance())
                .addTenantIds(TenantIdRow.newBuilder().setTid("gone0003").setTombstonedAtMs(2));
        var backup = KernelBackupManifest.newBuilder().setFormatVersion(1).setKernelVersion("3.0")
                .setAttemptId(ATTEMPT).setExpiresAtMs(101).setClusterId("local").setInstallationId(OTHER)
                .setVolumeId(disk.getVolumeId()).setFirstLoginFence(7).setKernelGeneration(12)
                .setFencedLogSha256(digest(new byte[]{9}));
        for (String tid : List.of("acme0001", "beta0002")) {
            String ns = "/tenants/" + tid.substring(0, 4);
            disk.addTenantIds(TenantIdRow.newBuilder().setTid(tid).setTenantNamespace(ns));
            disk.addTenants(Tenant.newBuilder().setTid(tid).setName(ns).setStatus(TenantStatus.TENANT_STATUS_ACTIVE));
            for (int i = 0; i < 3; i++) {
                backup.addMembers(BackupMemberPoint.newBuilder().setTid(tid).setClaimName("data-stratum-" + i)
                        .setVolumeId(UUID.randomUUID().toString()).setSequence(tid.equals("acme0001") ? 7 : 0)
                        .setAttemptId(ATTEMPT).setSnapshotSha256(digest(new byte[]{(byte)i})));
            }
        }
        state = disk.build();
        Files.createDirectories(path("kernel_disk_state").getParent());
        pin = backup.setKernelSha256(saveState(state)).build();
        stage(pin);
    }

    Path path(String label) { return StorePath.storePath(root, "/", label, ".snapshot"); }

    ByteString saveState(KernelDiskState next) throws Exception {
        DiskStores.saveKernelDiskState(root, "/", next, Snapshot.Opts.strict());
        return digest(Snapshot.readStrict(path("kernel_disk_state"), LIMIT));
    }

    void stage(KernelBackupManifest manifest) {
        DiskStores.saveKernelBackupManifest(root, "/", manifest, Snapshot.Opts.strict());
    }

    void verify(KernelBackupManifest measured, String active, long now) {
        BackupManifest.requireComplete(root, pin, measured, active, Clock.fixed(Instant.ofEpochMilli(now), ZoneOffset.UTC), LIMIT);
    }

    void refuse(KernelBackupManifest measured) {
        assertThrows(DiskStoreException.class, () -> verify(measured, ATTEMPT, 100));
    }

    @Test void exactCutAndUnorderedMeasurements() {
        assertEquals(pin, DiskStores.loadKernelBackupManifest(root, "/"));
        verify(pin.toBuilder().setMembers(0, pin.getMembers(4)).setMembers(4, pin.getMembers(0)).build(), ATTEMPT, 100);
    }

    @Test void staleCoordinatorAndExpiryBoundary() {
        assertThrows(DiskStoreException.class, () -> verify(pin, OTHER, 100));
        assertThrows(DiskStoreException.class, () -> verify(pin, null, 100));
        assertThrows(DiskStoreException.class, () -> verify(pin, ATTEMPT, 101));
        assertThrows(DiskStoreException.class, () -> verify(pin, ATTEMPT, 102));
    }

    @Test void mismatchedMeasurements() {
        refuse(null);
        for (int i = 0; i < pin.getMembersCount(); i++) refuse(pin.toBuilder().removeMembers(i).build());
        refuse(pin.toBuilder().addMembers(pin.getMembers(0)).build());
        refuse(pin.toBuilder().setAttemptId(OTHER).build());
        refuse(pin.toBuilder().setExpiresAtMs(110).build());
        refuse(pin.toBuilder().setKernelGeneration(13).build());
        refuse(pin.toBuilder().setKernelVersion("older").build());
        refuse(pin.toBuilder().setFencedLogSha256(pin.getKernelSha256()).build());
        var first = pin.getMembers(0);
        refuse(pin.toBuilder().setMembers(0, first.toBuilder().setSequence(8)).build());
        refuse(pin.toBuilder().setMembers(0, first.toBuilder().setSnapshotSha256(pin.getKernelSha256())).build());
        refuse(pin.toBuilder().setMembers(0, first.toBuilder().setVolumeId(OTHER)).build());
    }

    @Test void matchingBadSetsDoNotProveCompleteness() {
        var original = pin;
        var first = pin.getMembers(0);
        for (var bad : List.of(original.toBuilder().clearMembers(),
                original.toBuilder().removeMembers(0),
                original.toBuilder().setMembers(0, original.getMembers(1)),
                original.toBuilder().setMembers(0, first.toBuilder().setVolumeId(original.getVolumeId())),
                original.toBuilder().setMembers(0, first.toBuilder().setVolumeId(original.getMembers(3).getVolumeId())),
                original.toBuilder().setMembers(0, first.toBuilder().setAttemptId(OTHER)),
                original.toBuilder().setMembers(0, first.toBuilder().setSequence(8)),
                original.toBuilder().setMembers(0, first.toBuilder().setClaimName("data-stratum-3")),
                original.toBuilder().setMembers(0, first.toBuilder().setTid("gone0003")),
                original.toBuilder().setFormatVersion(2), original.toBuilder().setKernelVersion(" "),
                original.toBuilder().setVolumeId(OTHER), original.toBuilder().setFirstLoginFence(8))) {
            pin = bad.build();
            stage(pin);
            refuse(pin);
        }
    }

    @Test void requiresBothIntactPrimaries() throws Exception {
        stage(pin.toBuilder().setKernelVersion("other").build());
        refuse(pin);
        stage(pin);
        Files.delete(path("kernel_backup_manifest"));
        refuse(pin);
        stage(pin);
        saveState(state.toBuilder().setFirstLoginFence(8).build());
        refuse(pin);
        Files.delete(path("kernel_disk_state"));
        refuse(pin);
    }

    @Test void corruptNamedManifestNeverUsesAnIntactArchive() throws Exception {
        stage(pin);
        Path file = path("kernel_backup_manifest");
        Files.writeString(file, "{");
        assertTrue(Files.size(FsUtil.archiveName(file, 1)) > 1);
        refuse(pin);
        Files.delete(file);
        assertEquals(pin, DiskStores.loadKernelBackupManifest(root, "/"));
        refuse(pin);
    }

    @Test void corruptNamedStateNeverUsesAnIntactArchiveEvenIfPinned() throws Exception {
        saveState(state);
        Path file = path("kernel_disk_state");
        Files.writeString(file, "{");
        pin = pin.toBuilder().setKernelSha256(digest(Files.readAllBytes(file))).build();
        stage(pin);
        refuse(pin);
        Files.delete(file);
        assertEquals(state, DiskStores.loadKernelDiskState(root, "/"));
        refuse(pin);
    }

    @Test void rejectsBrokenRegistryEvenWhenAllCopiesAgree() throws Exception {
        for (var bad : List.of(state.toBuilder().removeTenants(0),
                state.toBuilder().removeTenantIds(1), state.toBuilder().addTenantIds(state.getTenantIds(1)),
                state.toBuilder().addTenants(state.getTenants(1)))) {
            pin = pin.toBuilder().setKernelSha256(saveState(bad.build())).build();
            stage(pin);
            refuse(pin);
        }
    }
}
