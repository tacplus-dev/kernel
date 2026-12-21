// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.StorePath;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.KernelBackupManifest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static com.github.tacplusdev.kernel.cluster.BackupManifestTest.*;
import static org.junit.jupiter.api.Assertions.*;

class BackupAttemptTest {
    @TempDir Path root;
    final BackupManifestTest cut = new BackupManifestTest();
    final TestClock clock = new TestClock();
    Path attempts;

    static class TestClock extends Clock {
        long now = 100;
        long advance;
        public ZoneId getZone() { return ZoneOffset.UTC; }
        public Clock withZone(ZoneId zone) { throw new UnsupportedOperationException(); }
        public Instant instant() {
            long current = now;
            now += advance;
            return Instant.ofEpochMilli(current);
        }
    }

    @BeforeEach void setup() throws Exception {
        attempts = Files.createDirectory(root.resolve("attempts"));
        cut.root = Files.createDirectory(root.resolve("copy"));
        cut.cut();
    }

    BackupAttempt pin() {
        return BackupAttempt.pin(attempts, cut.pin, ATTEMPT, 11, clock, LIMIT);
    }

    @Test void durablyPinsThenConsumesOnce() {
        var attempt = pin();
        assertEquals(cut.pin, DiskStores.loadKernelBackupManifest(attempts.resolve(ATTEMPT), "/"));
        assertEquals(cut.pin, attempt.verify(cut.root, cut.pin, ATTEMPT));
        assertThrows(DiskStoreException.class, () -> attempt.verify(cut.root, cut.pin, ATTEMPT));
        assertThrows(DiskStoreException.class, this::pin);
        assertEquals(cut.pin, DiskStores.loadKernelBackupManifest(attempts.resolve(ATTEMPT), "/"));
    }

    @Test void missingMemberCannotRepairAndRetry() {
        var attempt = pin();
        var missing = cut.pin.toBuilder().removeMembers(4).build();
        assertThrows(DiskStoreException.class, () -> attempt.verify(cut.root, missing, ATTEMPT));
        assertThrows(DiskStoreException.class, () -> attempt.verify(cut.root, cut.pin, ATTEMPT));
        assertThrows(DiskStoreException.class, this::pin);
    }

    @Test void staleOwnerCannotRetryAsCurrent() {
        var attempt = pin();
        assertThrows(DiskStoreException.class, () -> attempt.verify(cut.root, cut.pin, OTHER));
        assertThrows(DiskStoreException.class, () -> attempt.verify(cut.root, cut.pin, ATTEMPT));
    }

    @Test void expiresDuringFinalSync() {
        var attempt = pin();
        clock.now = 99;
        clock.advance = 1;
        assertThrows(DiskStoreException.class, () -> attempt.verify(cut.root, cut.pin, ATTEMPT));
        assertTrue(Files.isDirectory(attempts.resolve(ATTEMPT).resolve("closed")));
    }

    @Test void cannotTreatFailedRetirementAsSuccess() throws Exception {
        var attempt = pin();
        var bad = Files.writeString(attempts.resolve(ATTEMPT).resolve("closed"), "not a directory");
        assertThrows(DiskStoreException.class, () -> attempt.verify(cut.root, cut.pin, ATTEMPT));
        assertThrows(DiskStoreException.class, () -> BackupAttempt.cancel(attempts, ATTEMPT));
        assertEquals("not a directory", Files.readString(bad));
    }

    @Test void expiresWhileCheckingAndCannotResume() {
        var attempt = pin();
        clock.advance = 1;
        assertThrows(DiskStoreException.class, () -> attempt.verify(cut.root, cut.pin, ATTEMPT));
        clock.now = 100;
        clock.advance = 0;
        assertThrows(DiskStoreException.class, () -> attempt.verify(cut.root, cut.pin, ATTEMPT));
    }

    @Test void requiresFreshAttemptAndGeneration() {
        assertThrows(DiskStoreException.class, () -> BackupAttempt.pin(attempts, cut.pin, OTHER, 11, clock, LIMIT));
        assertThrows(DiskStoreException.class, () -> BackupAttempt.pin(attempts, cut.pin, ATTEMPT, 12, clock, LIMIT));
        clock.now = 101;
        assertThrows(DiskStoreException.class, this::pin);
    }

    @Test void lateResultCannotUseCancelledPin() {
        var attempt = pin();
        BackupAttempt.cancel(attempts, ATTEMPT);
        BackupAttempt.cancel(attempts, ATTEMPT);
        assertThrows(DiskStoreException.class, () -> attempt.verify(cut.root, cut.pin, ATTEMPT));
    }

    @Test void rejectsCorruptPinDespiteIntactStage() throws Exception {
        var attempt = pin();
        var path = StorePath.storePath(attempts.resolve(ATTEMPT), "/", "kernel_backup_manifest", ".snapshot");
        Files.writeString(path, "{");
        assertThrows(DiskStoreException.class, () -> attempt.verify(cut.root, cut.pin, ATTEMPT));
        assertThrows(DiskStoreException.class, this::pin);
    }

    @Test void lostCoordinatorRequiresFreshAttempt() throws Exception {
        var child = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"), Interrupted.class.getName(),
                attempts.toString(), cut.root.toString()).inheritIO().start();
        if (!child.waitFor(30, TimeUnit.SECONDS)) {
            child.destroyForcibly().waitFor();
            fail("coordinator did not exit");
        }
        assertEquals(17, child.exitValue());
        BackupAttempt.cancel(attempts, ATTEMPT);
        assertThrows(DiskStoreException.class, this::pin);

        String next = UUID.randomUUID().toString();
        var builder = cut.pin.toBuilder().setAttemptId(next);
        builder.getMembersBuilderList().forEach(member -> member.setAttemptId(next));
        KernelBackupManifest fresh = builder.build();
        cut.stage(fresh);
        var attempt = BackupAttempt.pin(attempts, fresh, next, 11, clock, LIMIT);
        BackupAttempt.cancel(attempts, ATTEMPT);
        assertEquals(fresh, attempt.verify(cut.root, fresh, next));
    }

    static class Interrupted {
        public static void main(String[] args) {
            var pin = DiskStores.loadKernelBackupManifest(Path.of(args[1]), "/");
            BackupAttempt.pin(Path.of(args[0]), pin, ATTEMPT, 11, new TestClock(), LIMIT);
            Runtime.getRuntime().halt(17);
        }
    }
}
