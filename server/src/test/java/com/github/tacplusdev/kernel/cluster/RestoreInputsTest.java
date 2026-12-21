// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.*;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class RestoreInputsTest {
    static final String VOLUME = "ab9b2459-b247-4446-bf1a-86215c9c8958";
    static final String TARGETS = "cd".repeat(32);
    static final String MARKER = """
            {"version":1,"phase":"restoring","installation_id":"%s","volume_id":"%s","manifest_sha256":"%s","targets_sha256":"%s"}
            """.strip();
    @TempDir Path root;
    private final BackupManifestTest cut = new BackupManifestTest();
    private final KernelInstallation target = KernelInstallation.newBuilder()
            .setInstallationId(BackupManifestTest.OTHER).setVolumeId(VOLUME).build();
    private final ByteString targets = ByteString.copyFrom(HexFormat.of().parseHex(TARGETS));
    private Path marker;
    private ByteString manifest;
    private String json;

    @BeforeEach void setup() throws Exception {
        cut.root = Files.createDirectory(root.resolve("source"));
        cut.cut();
        writeMarker();
    }

    private void writeMarker() throws Exception {
        manifest = BackupManifestTest.digest(Snapshot.readStrict(
                cut.path("kernel_backup_manifest"), BackupManifestTest.LIMIT));
        json = MARKER.formatted(target.getInstallationId(), VOLUME, HexFormat.of().formatHex(manifest.toByteArray()), TARGETS);
        marker = Files.writeString(root.resolve("marker.json"), json);
    }

    private void verify(KernelInstallation replacement, KernelBackupManifest measured) throws IOException {
        BackupManifest.requireRestoreInputs(cut.root, marker, cut.pin, measured, replacement,
                manifest, targets, BackupManifestTest.LIMIT);
    }

    @Test void checksPublishedSourceReadOnlyAndKeepsStartupClosed() throws Exception {
        var source = Files.readAllBytes(cut.path("kernel_disk_state"));
        var pin = Files.readAllBytes(cut.path("kernel_backup_manifest"));
        verify(target, cut.pin);
        verify(target, cut.pin);
        assertThrows(IllegalStateException.class, () -> InstallationMarker.forStartup(marker, target));
        assertThrows(IllegalStateException.class, () -> InstallationMarker.requireEstablished(marker, target));
        assertArrayEquals(source, Files.readAllBytes(cut.path("kernel_disk_state")));
        assertArrayEquals(pin, Files.readAllBytes(cut.path("kernel_backup_manifest")));
        assertEquals(json, Files.readString(marker));
    }

    @Test void acceptsOnlyTheExactOperatorDocument() throws Exception {
        String vector = MARKER.formatted(target.getInstallationId(), VOLUME, "ab".repeat(32), TARGETS);
        var pin = ByteString.copyFrom(HexFormat.of().parseHex("ab".repeat(32)));
        Files.writeString(marker, vector);
        InstallationMarker.requireRestoring(marker, target, pin, targets);
        for (String bad : List.of(vector + "\n", vector + "{}", vector.replace("1,", "2,"),
                vector.replace("restoring", "initializing"), vector.replace("restoring", "established"),
                vector.replace(TARGETS, TARGETS.toUpperCase(java.util.Locale.ROOT)),
                vector.replace("{", "{\"version\":1,"), vector.replace("{", "{\"extra\":1,"),
                vector.replace(VOLUME, target.getInstallationId()), vector.replace("ab".repeat(32), TARGETS),
                vector.replace(TARGETS, "ab".repeat(32)))) {
            Files.writeString(marker, bad);
            assertThrows(IOException.class, () -> InstallationMarker.requireRestoring(marker, target, pin, targets));
        }
    }

    @Test void refusesInvalidEvidenceEvenIfTheMarkerAgrees() throws Exception {
        for (String id : List.of("00000000-0000-0000-0000-000000000000", "not-an-id",
                VOLUME.toUpperCase(java.util.Locale.ROOT))) {
            Files.writeString(marker, json.replace(VOLUME, id));
            var invalid = target.toBuilder().setVolumeId(id).build();
            assertThrows(IOException.class, () -> InstallationMarker.requireRestoring(marker, invalid, manifest, targets));
        }
        Files.writeString(marker, json.replace(TARGETS, "0".repeat(64)));
        assertThrows(IOException.class, () -> InstallationMarker.requireRestoring(marker, target, manifest,
                ByteString.copyFrom(new byte[32])));
    }

    @Test void requiresIndependentPins() throws Exception {
        assertThrows(IOException.class, () -> InstallationMarker.requireRestoring(marker, null, manifest, targets));
        for (ByteString bad : new ByteString[]{null, ByteString.EMPTY, ByteString.copyFrom(new byte[32]), targets.substring(1)}) {
            assertThrows(IOException.class, () -> InstallationMarker.requireRestoring(marker, target, manifest, bad));
            assertThrows(IOException.class, () -> InstallationMarker.requireRestoring(marker, target, bad, targets));
        }
        // A matching marker and supplied digest must still match the unmodified source primary.
        Files.writeString(marker, MARKER.formatted(target.getInstallationId(), VOLUME, TARGETS, TARGETS));
        manifest = targets;
        assertThrows(DiskStoreException.class, () -> verify(target, cut.pin));
    }

    @Test void rejectsAnOldVolumeOrAnotherInstallationEvenWithMatchingMarker() throws Exception {
        for (var wrong : List.of(target.toBuilder().setInstallationId(BackupManifestTest.ATTEMPT).build(),
                target.toBuilder().setVolumeId(cut.pin.getVolumeId()).build(),
                target.toBuilder().setVolumeId(cut.pin.getMembers(0).getVolumeId()).build())) {
            Files.writeString(marker, json.replace(VOLUME, wrong.getVolumeId())
                    .replace(target.getInstallationId(), wrong.getInstallationId()));
            assertThrows(DiskStoreException.class, () -> verify(wrong, cut.pin));
        }
    }

    @Test void refusesUnmeasuredLogEvenIfCopiesAgree() throws Exception {
        cut.pin = cut.pin.toBuilder().setFencedLogSha256(ByteString.copyFrom(new byte[32])).build();
        cut.stage(cut.pin);
        cut.refuse(cut.pin);
        writeMarker();
        assertThrows(DiskStoreException.class, () -> verify(target, cut.pin));
    }

    @Test void refusesUnmeasuredMemberEvenIfCopiesAgree() throws Exception {
        var member = cut.pin.getMembers(0).toBuilder().setSnapshotSha256(ByteString.copyFrom(new byte[32]));
        cut.pin = cut.pin.toBuilder().setMembers(0, member).build();
        cut.stage(cut.pin);
        cut.refuse(cut.pin);
        writeMarker();
        assertThrows(DiskStoreException.class, () -> verify(target, cut.pin));
    }

    @Test void rejectsMixedSourcesAndUnmeasuredClaims() throws Exception {
        assertThrows(DiskStoreException.class, () -> BackupManifest.requireRestoreInputs(cut.root, marker,
                null, cut.pin, target, manifest, targets, BackupManifestTest.LIMIT));
        assertThrows(DiskStoreException.class, () -> verify(target, null));
        assertThrows(DiskStoreException.class, () -> verify(target, cut.pin.toBuilder().removeMembers(0).build()));
        assertThrows(DiskStoreException.class, () -> verify(target, cut.pin.toBuilder().setFirstLoginFence(99).build()));
        cut.saveState(cut.state.toBuilder().setFirstLoginFence(99).build());
        assertThrows(DiskStoreException.class, () -> verify(target, cut.pin));
    }
}
