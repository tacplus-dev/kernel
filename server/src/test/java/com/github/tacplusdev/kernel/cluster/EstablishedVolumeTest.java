// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EstablishedVolumeTest {
    private static final String ID = "11111111111111111111111111111111";

    private static final String INSTALL = "c22b8a73-a2d1-4e33-a511-8366691aed02";
    private static final String VOLUME = "d3db2459-b247-4446-bf1a-86215c9c8958";

    @TempDir Path fixture;

    private InstallationMarker marker(boolean initializing, String install, String volume) throws Exception {
        Path path = fixture.resolve("marker.json");
        String phase = initializing ? "initializing" : "established";
        Files.writeString(path, """
                {"version":1,"phase":"%s","installation_id":"%s","volume_id":"%s"}
                """.formatted(phase, install, volume));
        return InstallationMarker.read(path, install, volume);
    }

    private Kernel.KernelDiskState load(Path root, String id, boolean initialize) throws Exception {
        return load(root, id, marker(initialize, INSTALL, VOLUME), false);
    }

    private Kernel.KernelDiskState load(Path root, String id, InstallationMarker marker, boolean save) throws Exception {
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            var people = new PeopleMap(new InMemoryManager());
            var registry = new PrincipalMap(new InMemoryManager());
            var disk = new IdentitySnapshot(root.toString(), null, null, null, null, null, null, null,
                    List::of, people::proto);
            var state = marker == null ? disk.loadWithCompanies(people, registry, id)
                    : disk.loadWithCompanies(people, registry, id, marker);
            if (save) {
                disk.save();
                disk.saveAfterErasure();
            }
            return state;
        }
    }

    @Test void replacementCannotInitializeAnEstablishedInstallation(@TempDir Path root) throws Exception {
        load(root.resolve("original"), ID, true);
        Path replacement = root.resolve("replacement");
        var refusal = assertThrows(DiskStoreException.class, () -> load(replacement, ID, false));
        assertTrue(refusal.getMessage().contains("Missing established kernel snapshot"));
        assertNull(DiskStores.loadKernelDiskState(replacement, "/"));
    }

    @Test void establishedInstallationReopensMatchingSnapshotOnly(@TempDir Path root) throws Exception {
        var initial = load(root, ID, true);
        assertEquals(ID, initial.getClusterId());
        assertTrue(initial.hasPeopleState());
        assertThrows(DiskStoreException.class, () -> load(root, "22222222222222222222222222222222", false));
        assertEquals(initial, load(root, ID, false));
    }

    @Test void corruptSnapshotCannotBeReinitialized(@TempDir Path root) throws Exception {
        load(root, ID, true);
        Path file = root.resolve("_root").resolve("kernel_disk_state.snapshot");
        Files.writeString(file, "}{");
        assertThrows(DiskStoreException.class, () -> load(root, ID, false));
        assertThrows(DiskStoreException.class, () -> load(root, ID, true));
        assertEquals("}{", Files.readString(file));
    }

    @Test void initialBindingSurvivesReopenAndSubsequentWrites(@TempDir Path root) throws Exception {
        var initial = load(root, ID, true);
        assertEquals(INSTALL, initial.getInstallationId());
        assertEquals(VOLUME, initial.getVolumeId());
        assertEquals(initial, load(root, ID, true));
        assertEquals(initial, load(root, ID, marker(false, INSTALL, VOLUME), true));
        assertEquals(initial, load(root, ID, false));
    }

    @Test void missingSnapshotAfterInitializationCannotBeRecreatedByReload(@TempDir Path root) throws Exception {
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            var people = new PeopleMap(new InMemoryManager());
            var registry = new PrincipalMap(new InMemoryManager());
            var disk = new IdentitySnapshot(root.toString(), null, null, null, null, null, null, null,
                    List::of, people::proto);
            disk.loadWithCompanies(people, registry, ID, marker(true, INSTALL, VOLUME));
            Files.delete(root.resolve("_root/kernel_disk_state.snapshot"));
            Files.delete(root.resolve("_root"));
            assertThrows(DiskStoreException.class, disk::save);
            assertThrows(DiskStoreException.class, disk::load);
            assertNull(DiskStores.loadKernelDiskState(root, "/"));
        }
    }

    @Test void aStaleArchiveCannotReplaceTheCurrentFence(@TempDir Path root) throws Exception {
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            var people = new PeopleMap(new InMemoryManager());
            var disk = new IdentitySnapshot(root.toString(), null, null, null, null, null, null, null,
                    List::of, people::proto);
            disk.loadWithCompanies(people, new PrincipalMap(new InMemoryManager()), ID, marker(true, INSTALL, VOLUME));
            assertTrue(disk.acceptFirstLogin(42));
            disk.save();
        }
        assertEquals(42, load(root, ID, false).getFirstLoginFence());
        Files.delete(root.resolve("_root/kernel_disk_state.snapshot"));
        assertEquals(0, DiskStores.loadKernelDiskState(root, "/").getFirstLoginFence());
        assertThrows(DiskStoreException.class, () -> load(root, ID, false));
        assertThrows(DiskStoreException.class, () -> load(root, ID, true));
    }

    @Test void aReplacementCannotBeOverwrittenByAnOpenWriter(@TempDir Path root) throws Exception {
        var other = root.resolve("other");
        var active = root.resolve("active");
        var replacement = load(other, ID, marker(true, INSTALL, INSTALL), false);
        try (var claim = IdentitySnapshot.claimVolume(active.toString())) {
            var people = new PeopleMap(new InMemoryManager());
            var disk = new IdentitySnapshot(active.toString(), null, null, null, null, null, null, null,
                    List::of, people::proto);
            disk.loadWithCompanies(people, new PrincipalMap(new InMemoryManager()), ID, marker(true, INSTALL, VOLUME));
            Files.copy(other.resolve("_root/kernel_disk_state.snapshot"),
                    active.resolve("_root/kernel_disk_state.snapshot"), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            assertThrows(DiskStoreException.class, disk::save);
            assertThrows(DiskStoreException.class, disk::saveAfterErasure);
            assertEquals(replacement, DiskStores.loadKernelDiskState(active, "/"));
        }
    }

    @Test void mismatchedDiskCannotBeAdoptedEvenDuringInitialization(@TempDir Path root) throws Exception {
        var initial = load(root, ID, true);
        for (boolean initializing : List.of(true, false)) {
            for (var wrong : List.of(marker(initializing, INSTALL, INSTALL), marker(initializing, VOLUME, VOLUME))) {
                assertThrows(DiskStoreException.class, () -> load(root, ID, wrong, false));
            }
        }
        assertThrows(DiskStoreException.class, () -> load(root, ID, null, false));
        assertEquals(initial, DiskStores.loadKernelDiskState(root, "/"));
    }

    @Test void unboundDiskCannotBeAdopted(@TempDir Path root) throws Exception {
        var unbound = load(root, ID, null, false);
        assertThrows(DiskStoreException.class, () -> load(root, ID, true));
        assertThrows(DiskStoreException.class, () -> load(root, ID, false));
        assertEquals(unbound, DiskStores.loadKernelDiskState(root, "/"));
    }

    @Test void initializationStillRequiresAnEmptyVolume(@TempDir Path root) throws Exception {
        Files.createFile(root.resolve("unexpected"));
        assertThrows(DiskStoreException.class, () -> load(root, ID, true));
        assertNull(DiskStores.loadKernelDiskState(root, "/"));
    }
}
