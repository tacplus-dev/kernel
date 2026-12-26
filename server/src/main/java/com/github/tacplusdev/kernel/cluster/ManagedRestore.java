// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.FsUtil;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.StorePath;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.KernelBackupManifest;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.KernelDiskState;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.KernelInstallation;
import com.google.protobuf.ByteString;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * Planned latest cut only. The caller independently pins the latest publication,
 * verifies the authorized volume mapping and holds the original and copy read-only
 * and the replacement exclusive throughout. No marker transition or startup.
 * After a partial write, discard the staging target and use a fresh replacement.
 */
final class ManagedRestore {
    private ManagedRestore() {}

    static KernelDiskState preflight(Path stopped, Path copy, Path marker, KernelBackupManifest latest,
            KernelBackupManifest measured, KernelInstallation target, ByteString manifestSha256,
            ByteString targetsSha256, int maxBytes) throws IOException {
        BackupManifest.requireRestoreInputs(copy, marker, latest, measured, target,
                manifestSha256, targetsSha256, maxBytes);
        if (stopped == null || !Files.isRegularFile(primary(stopped), LinkOption.NOFOLLOW_LINKS)
                || Files.isSameFile(primary(stopped), primary(copy))
                || !Files.notExists(stopped.resolve("identity-erasure.pending"), LinkOption.NOFOLLOW_LINKS)) {
            throw DiskStoreException.invalidData("Independent stopped Kernel primary required");
        }
        var bytes = strictPrimary(copy, maxBytes);
        if (!Arrays.equals(bytes, strictPrimary(stopped, maxBytes))) {
            throw DiskStoreException.invalidData("Copy differs from stopped Kernel primary");
        }
        return decodeCanonical(copy, bytes);
    }

    static void rebind(Path stopped, Path copy, Path replacement, Path marker, KernelBackupManifest latest,
            KernelBackupManifest measured, KernelInstallation target, ByteString manifestSha256,
            ByteString targetsSha256, int maxBytes) throws IOException {
        var state = preflight(stopped, copy, marker, latest, measured, target,
                manifestSha256, targetsSha256, maxBytes);
        if (!Files.isDirectory(replacement, LinkOption.NOFOLLOW_LINKS)) {
            throw DiskStoreException.invalidData("Missing Kernel replacement directory");
        }
        var destination = replacement.toRealPath();
        if (destination.startsWith(stopped.toRealPath()) || destination.startsWith(copy.toRealPath())) {
            throw DiskStoreException.invalidData("Isolated Kernel replacement required");
        }
        try (var entries = Files.list(replacement)) {
            if (entries.anyMatch(entry -> !entry.equals(marker))) {
                throw DiskStoreException.invalidData("Kernel replacement is not fresh");
            }
        }
        var rebound = state.toBuilder().setVolumeId(target.getVolumeId()).build();
        Files.createDirectory(primary(replacement).getParent());
        FsUtil.syncDirStrict(replacement);
        DiskStores.saveKernelDiskState(replacement, "/", rebound, Snapshot.Opts.strict());
        if (!rebound.equals(decodeCanonical(replacement, strictPrimary(replacement, maxBytes)))) {
            throw DiskStoreException.invalidData("Kernel replacement readback mismatch");
        }
    }

    private static Path primary(Path root) {
        return StorePath.storePath(root, "/", "kernel_disk_state", ".snapshot");
    }

    private static byte[] strictPrimary(Path root, int maxBytes) {
        var file = primary(root);
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            throw DiskStoreException.invalidData("Missing Kernel primary");
        }
        return Snapshot.readStrict(file, maxBytes);
    }

    // Both strict payloads must match the same lossless generated encoding.
    private static KernelDiskState decodeCanonical(Path root, byte[] bytes) {
        var state = DiskStores.loadKernelDiskState(root, "/");
        if (state == null || !Arrays.equals(bytes, Helpers.kernelDiskStateToJson(state).getBytes(StandardCharsets.UTF_8))) {
            throw DiskStoreException.invalidData("Noncanonical Kernel primary");
        }
        return state;
    }
}
