// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.StorePath;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.fencedlock.RatisFencedLock;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import java.util.concurrent.TimeUnit;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class StoppedInstallationTest {
    static final String INSTALL = "c22b8a73-a2d1-4e33-a511-8366691aed02";
    static final String VOLUME = "d3db2459-b247-4446-bf1a-86215c9c8958";
    @TempDir Path root;
    Kernel.Config config;
    Path volume;
    Path marker;
    Path active;
    Kernel.KernelDiskState initial;

    @BeforeEach void setup() throws Exception {
        config = TenantTypesBootTest.config(root).toBuilder().setInstallation(Kernel.KernelInstallation.newBuilder()
                .setInstallationId(INSTALL).setVolumeId(VOLUME)).build();
        volume = Path.of(config.getDiskDir());
        active = StorePath.storePath(volume, "/", "kernel_disk_state", ".snapshot");
        marker = root.resolve("marker.json");
        phase("initializing");
        initial = Kernel.KernelDiskState.newBuilder().setInstallationId(INSTALL).setVolumeId(VOLUME)
                .setClusterId(config.getClusterId()).setPeopleState(Kernel.PeopleState.getDefaultInstance()).build();
    }

    void phase(String phase) throws Exception {
        Files.writeString(marker, """
                {"version":1,"phase":"%s","installation_id":"%s","volume_id":"%s"}
                """.formatted(phase, INSTALL, VOLUME));
    }

    void save(Kernel.KernelDiskState state) throws Exception {
        Files.createDirectories(active.getParent());
        DiskStores.saveKernelDiskState(volume, "/", state, Snapshot.Opts.strict());
    }

    void refuse() {
        assertThrows(RuntimeException.class, () -> IdentitySnapshot.verifyStoppedInstallation(config, marker));
    }

    @Test void doesNotCreateAStoreOrTakeAWriteClaim() throws Exception {
        refuse();
        assertFalse(Files.exists(volume));
        save(initial);
        var attributes = Files.getLastModifiedTime(active);
        assertEquals(config.getInstallation(), IdentitySnapshot.verifyStoppedInstallation(config, marker));
        assertEquals(attributes, Files.getLastModifiedTime(active));
        assertFalse(Files.exists(volume.resolve("identity.lock")));
        assertFalse(Files.exists(volume.resolve("fencedlock")));
    }

    @Test void initializationRequiresPristineContents() throws Exception {
        save(initial);
        Files.createDirectory(volume.resolve("fencedlock"));
        refuse();
        Files.delete(volume.resolve("fencedlock"));
        Files.delete(active); // Isolate non-pristine state from any rotated archive.
        save(initial.toBuilder().addTenantIds(Kernel.TenantIdRow.newBuilder().setTid("gone0003")
                .setTombstonedAtMs(1)).build());
        refuse();
        phase("established");
        assertEquals(config.getInstallation(), IdentitySnapshot.verifyStoppedInstallation(config, marker));
        var intent = Files.writeString(volume.resolve("identity-erasure.pending"), "pending");
        refuse();
        assertEquals("pending", Files.readString(intent));
    }

    @Test void establishedPeopleAndCompaniesAreReadWithoutChangingFiles() throws Exception {
        phase("established");
        save(OfflinePeopleConversionTest.convertedCompanies().toBuilder()
                .setInstallationId(INSTALL).setVolumeId(VOLUME).setClusterId(config.getClusterId())
                .setFirstLoginFence(5).build());
        // This entrypoint checks the same group-directory presence as ClusterServer.
        // Only a real Ratis replay during startup checks the high-water mark.
        var group = volume.resolve("fencedlock").resolve(RatisFencedLock.GROUP_ID.getUuid().toString());
        Files.createDirectories(group);
        var before = OfflinePeopleConversionTest.capture(volume);
        assertEquals(config.getInstallation(), IdentitySnapshot.verifyStoppedInstallation(config, marker));
        var after = OfflinePeopleConversionTest.capture(volume);
        assertEquals(before.keySet(), after.keySet());
        before.forEach((path, data) -> assertArrayEquals(data, after.get(path)));
        try (var files = Files.list(group)) {
            assertEquals(0, files.count());
        }
    }

    @Test void independentlyBoundToCurrentPrimary() throws Exception {
        phase("established");
        save(initial);
        save(initial.toBuilder().setVolumeId(INSTALL).build());
        refuse();
        Files.delete(active);
        refuse();
        assertFalse(Files.exists(active));
        save(initial.toBuilder().setClusterId("other").build());
        refuse();
        save(initial.toBuilder().setFirstLoginFence(5).build());
        refuse();
        save(initial);
        assertThrows(RuntimeException.class, () -> IdentitySnapshot.verifyStoppedInstallation(
                config.toBuilder().clearInstallation().build(), marker));
        Files.delete(marker);
        refuse();
    }

    @Test void processExposesOnlyTheReceiptOrGenericFailure() throws Exception {
        save(initial);
        var cfg = SanitizedConfigCoverageTest.plantedConfig().config().toBuilder()
                .setClusterId(config.getClusterId()).setDiskDir(volume.toString())
                .setInstallation(config.getInstallation()).build();
        Path file = Files.writeString(root.resolve("config.json"), Helpers.configToJson(cfg));
        checkProcess(file, 0, Helpers.kernelInstallationToJson(cfg.getInstallation()) + "\n", "");
        String sentinel = "{\"sensitive-fixture\":";
        Files.writeString(active, sentinel);
        checkProcess(file, 1, "", "Kernel installation verification failed\n");
        Files.writeString(file, sentinel);
        checkProcess(file, 1, "", "Kernel installation verification failed\n");
    }

    private void checkProcess(Path file, int status, String stdout, String stderr) throws Exception {
        Path output = root.resolve("stdout"), errors = root.resolve("stderr");
        var cmd = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"), Child.class.getName(),
                marker.toString(), file.toString()).redirectOutput(output.toFile()).redirectError(errors.toFile());
        cmd.environment().keySet().removeAll(java.util.Set.of("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"));
        var child = cmd.start();
        if (!child.waitFor(30, TimeUnit.SECONDS)) {
            child.destroyForcibly().waitFor();
            fail("verifier did not exit");
        }
        assertEquals(status, child.exitValue());
        assertEquals(stdout, Files.readString(output));
        assertEquals(stderr, Files.readString(errors));
    }

    static class Child {
        public static void main(String[] args) {
            VerifyInstallation.run(new String[]{"--config", args[1]}, Path.of(args[0]));
        }
    }
}
