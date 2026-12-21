// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.FsUtil;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.StorePath;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.KernelBackupManifest;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Clock;

/**
 * One verification of an already pinned cut. The coordinator owns the store pause,
 * independent generation floor, trusted clock and exclusive publication fence.
 * Never use a staging or live volume as the retained attempt directory.
 */
final class BackupAttempt {
    private final Path slot;
    private final KernelBackupManifest pin;
    private final Clock clock;
    private final int limit;

    private BackupAttempt(Path slot, KernelBackupManifest pin, Clock clock, int limit) {
        this.slot = slot;
        this.pin = pin;
        this.clock = clock;
        this.limit = limit;
    }

    // Reserve the ID exactly once. No handle is issued until the pin is durable and reread.
    static BackupAttempt pin(Path attempts, KernelBackupManifest pin, String activeAttempt,
            long lastCompleteGeneration, Clock clock, int limit) {
        Path slot = slot(attempts, activeAttempt);
        if (pin == null || !pin.getAttemptId().equals(activeAttempt) || lastCompleteGeneration < 0
                || pin.getKernelGeneration() <= lastCompleteGeneration || clock.millis() >= pin.getExpiresAtMs()) {
            throw DiskStoreException.invalidData("Stale backup pin");
        }
        try {
            Files.createDirectory(slot);
            FsUtil.syncDirStrict(attempts);
            Files.createDirectory(StorePath.storePath(slot, "/", "kernel_backup_manifest", ".snapshot").getParent());
            FsUtil.syncDirStrict(slot);
        } catch (IOException failure) {
            throw DiskStoreException.io("Cannot reserve backup attempt", failure);
        }
        var attempt = new BackupAttempt(slot, pin, clock, limit);
        try {
            DiskStores.saveKernelBackupManifest(slot, "/", pin, Snapshot.Opts.strict());
            attempt.requirePin();
            return attempt;
        } catch (RuntimeException failure) {
            retire(slot);
            throw failure;
        }
    }

    private static Path slot(Path attempts, String id) {
        if (id == null || !InstallationMarker.canonicalId(id)
                || !Files.isDirectory(attempts, LinkOption.NOFOLLOW_LINKS)) {
            throw DiskStoreException.invalidData("Missing backup authority or invalid attempt ID");
        }
        return attempts.resolve(id);
    }

    private void requirePin() {
        if (!Files.isDirectory(slot, LinkOption.NOFOLLOW_LINKS)
                || !Files.notExists(slot.resolve("closed"), LinkOption.NOFOLLOW_LINKS)
                || !pin.equals(BackupManifest.readPinned(slot, limit)) || clock.millis() >= pin.getExpiresAtMs()) {
            throw DiskStoreException.invalidData("Lost or expired backup pin");
        }
    }

    // Recovery and the watchdog can only cancel. There is no path to reopen an old attempt.
    static void cancel(Path attempts, String id) {
        retire(slot(attempts, id));
    }

    // Atomic directory creation elects a single winner. Repeat callers must also
    // sync the directory in case an earlier process died before the sync completed.
    private static boolean retire(Path slot) {
        if (!Files.isDirectory(slot, LinkOption.NOFOLLOW_LINKS)) {
            throw DiskStoreException.invalidData("Missing backup attempt");
        }
        Path closed = slot.resolve("closed");
        boolean won = true;
        try {
            Files.createDirectory(closed);
        } catch (FileAlreadyExistsException alreadyClosed) {
            if (!Files.isDirectory(closed, LinkOption.NOFOLLOW_LINKS)) {
                throw DiskStoreException.invalidData("Invalid backup retirement");
            }
            won = false;
        } catch (IOException failure) {
            throw DiskStoreException.io("Cannot retire backup attempt", failure);
        }
        FsUtil.syncDirStrict(slot);
        return won;
    }

    // Still under the coordinator fence. The caller must independently fence
    // publication by current ID and expiry. No failure permits a retry of this ID.
    KernelBackupManifest verify(Path staged, KernelBackupManifest measured, String activeAttempt) {
        try {
            requirePin();
            BackupManifest.requireComplete(staged, pin, measured, activeAttempt, clock, limit);
        } catch (RuntimeException failure) {
            retire(slot);
            throw failure;
        }
        if (!retire(slot) || clock.millis() >= pin.getExpiresAtMs()) {
            throw DiskStoreException.invalidData("Cancelled or expired backup attempt");
        }
        return pin;
    }
}
