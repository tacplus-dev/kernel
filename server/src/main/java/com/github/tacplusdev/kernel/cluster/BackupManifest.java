// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.StorePath;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.BackupMemberPoint;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.KernelBackupManifest;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.KernelInstallation;
import com.google.protobuf.ByteString;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Clock;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Consistency of one stopped, immutable candidate. Never authorizes restore or publication. */
final class BackupManifest {
    private BackupManifest() {}

    // The coordinator supplies its independent pin and current attempt under its publication
    // fence. The owners of the stopped journals and Ratis log must measure the copies anew.
    static void requireComplete(Path root, KernelBackupManifest pinned, KernelBackupManifest measured,
            String activeAttempt, Clock clock, int maxBytes) {
        if (pinned == null || !pinned.getAttemptId().equals(activeAttempt)) {
            throw DiskStoreException.invalidData("Missing or invalid backup attempt");
        }
        requireContents(root, pinned, measured, maxBytes);
        if (clock.millis() >= pinned.getExpiresAtMs()) {
            throw DiskStoreException.invalidData("Expired backup attempt");
        }
    }

    /**
     * Check a stopped immutable source against an independently verified publication and
     * remeasured source stores. The backup lease bounds publication, not the published copy.
     * The installer must independently verify the replacement receipt against the complete
     * authorized target mapping before supplying its digest. This does not rebind any store,
     * confirm current revocations or deletions, or authorize startup.
     */
    static void requireRestoreInputs(Path root, Path marker, KernelBackupManifest published,
            KernelBackupManifest measured, KernelInstallation replacement, ByteString manifestSha256,
            ByteString targetsSha256, int maxBytes) throws IOException {
        InstallationMarker.requireRestoring(marker, replacement, manifestSha256, targetsSha256);
        var payload = primary(root, "kernel_backup_manifest", maxBytes);
        if (!manifestSha256.equals(ByteString.copyFrom(IdentitySnapshot.sha256(payload)))) {
            throw DiskStoreException.invalidData("Published manifest digest mismatch");
        }
        requireContents(root, published, measured, maxBytes);
        String volume = replacement.getVolumeId();
        if (!published.getInstallationId().equals(replacement.getInstallationId())
                || published.getVolumeId().equals(volume)
                || published.getMembersList().stream().anyMatch(member -> member.getVolumeId().equals(volume))) {
            throw DiskStoreException.invalidData("Invalid replacement Kernel volume binding");
        }
    }

    private static void requireContents(Path root, KernelBackupManifest pinned,
            KernelBackupManifest measured, int maxBytes) {
        if (pinned == null || measured == null || pinned.getFormatVersion() != 1
                || !InstallationMarker.canonicalId(pinned.getAttemptId())
                || !InstallationMarker.canonicalId(pinned.getInstallationId())
                || !InstallationMarker.canonicalId(pinned.getVolumeId())
                || !InstallationMarker.validDigest(pinned.getFencedLogSha256())
                || pinned.getKernelVersion().isBlank() || pinned.getClusterId().isBlank()) {
            throw DiskStoreException.invalidData("Missing or invalid backup attempt");
        }

        // DiskStores normally permits archive fallback. Only the named primaries count here.
        if (!pinned.equals(readPinned(root, maxBytes))
                || !pinned.toBuilder().clearMembers().build().equals(measured.toBuilder().clearMembers().build())) {
            throw DiskStoreException.invalidData("Manifest does not match pinned cut");
        }
        var bytes = primary(root, "kernel_disk_state", maxBytes);
        var state = DiskStores.loadKernelDiskState(root, "/");
        if (state == null || !pinned.getKernelSha256().equals(ByteString.copyFrom(IdentitySnapshot.sha256(bytes)))
                || !state.getInstallationId().equals(pinned.getInstallationId())
                || !state.getClusterId().equals(pinned.getClusterId())
                || !state.getVolumeId().equals(pinned.getVolumeId())
                || state.getFirstLoginFence() != pinned.getFirstLoginFence()) {
            throw DiskStoreException.invalidData("Kernel recovery point mismatch");
        }

        var tenants = IdentitySnapshot.recoveryTenantIds(state);
        if (!inventory(pinned, tenants).equals(inventory(measured, tenants))) {
            throw DiskStoreException.invalidData("Member recovery point mismatch");
        }
    }

    static KernelBackupManifest readPinned(Path root, int maxBytes) {
        primary(root, "kernel_backup_manifest", maxBytes);
        return DiskStores.loadKernelBackupManifest(root, "/");
    }

    private static byte[] primary(Path root, String store, int maxBytes) {
        var bytes = Snapshot.readStrict(StorePath.storePath(root, "/", store, ".snapshot"), maxBytes);
        if (bytes.length == 0 || bytes[0] != '{') {
            throw DiskStoreException.invalidData("Expected uncompressed backup snapshot");
        }
        return bytes;
    }

    private record Claim(String tid, String name) {}

    private static final Set<String> CLAIMS = Set.of("data-stratum-0", "data-stratum-1", "data-stratum-2");

    private static Map<Claim, BackupMemberPoint> inventory(KernelBackupManifest manifest, Set<String> tenants) {
        var points = new HashMap<Claim, BackupMemberPoint>();
        var sequences = new HashMap<String, Long>();
        var volumes = new HashSet<String>();
        volumes.add(manifest.getVolumeId());
        for (var point : manifest.getMembersList()) {
            String tid = point.getTid();
            if (!tenants.contains(tid) || !CLAIMS.contains(point.getClaimName())
                    || !InstallationMarker.validDigest(point.getSnapshotSha256())
                    || !point.getAttemptId().equals(manifest.getAttemptId())
                    || !InstallationMarker.canonicalId(point.getVolumeId()) || !volumes.add(point.getVolumeId())
                    || points.put(new Claim(tid, point.getClaimName()), point) != null
                    || sequences.computeIfAbsent(tid, ignored -> point.getSequence()) != point.getSequence()) {
                throw DiskStoreException.invalidData("Invalid or inconsistent member recovery point");
            }
        }
        if (points.size() != tenants.size() * CLAIMS.size()) {
            throw DiskStoreException.invalidData("Incomplete backup member set");
        }
        return points;
    }
}
