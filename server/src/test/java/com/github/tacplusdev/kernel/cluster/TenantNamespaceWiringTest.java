// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.CaMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.IdentityMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Kernel #135: production startup and deterministic scheduler passes. */
class TenantNamespaceWiringTest {

    private final ConfigMap config = new ConfigMap(new InMemoryManager());
    private final List<String> calls = new ArrayList<>();

    private static final Kernel.KernelInstallation RECEIPT = Kernel.KernelInstallation.newBuilder()
            .setInstallationId("c22b8a73-a2d1-4e33-a511-8366691aed02")
            .setVolumeId("d3db2459-b247-4446-bf1a-86215c9c8958").build();
    private static final Kernel.Config ENABLED = Kernel.Config.newBuilder()
            .setInstallation(RECEIPT).setTenantNamespaceDeployment("test").build();

    private static InstallationMarker established(Path dir) throws Exception {
        Path marker = dir.resolve("marker.json");
        Files.writeString(marker, """
                {"version":1,"phase":"established","installation_id":"%s","volume_id":"%s"}
                """.formatted(RECEIPT.getInstallationId(), RECEIPT.getVolumeId()));
        return InstallationMarker.requireEstablished(marker, RECEIPT);
    }

    @Test
    void emptyDeploymentSkipsProjectionAndScheduler(@TempDir Path dir) throws Exception {
        var reconcile = ClusterServer.tenantNamespaceReconciler(ENABLED.toBuilder()
                .clearTenantNamespaceDeployment().build(), established(dir), null, dir, config, () -> true);
        assertNull(reconcile);
        assertNull(ClusterServer.startTenantNamespaces(config, reconcile));
    }

    @Test
    void deploymentRequiresBoundInstallationBeforeReadingProjection(@TempDir Path dir) {
        var unbound = ENABLED.toBuilder().clearInstallation().build();
        assertThrows(IllegalStateException.class,
                () -> ClusterServer.tenantNamespaceReconciler(unbound, null, null, dir, config, () -> true));
    }

    @Test
    void deploymentMustMatchProjectedNamespaceBeforeLoadingCa(@TempDir Path dir) throws Exception {
        var installation = established(dir);
        Files.writeString(dir.resolve("namespace"), "tac-other");
        assertThrows(IllegalStateException.class,
                () -> ClusterServer.tenantNamespaceReconciler(ENABLED, installation, null, dir, config, () -> true));
    }

    @Test
    void enabledStartupPersistsIntentForActiveTenant(@TempDir Path dir) throws Exception {
        activate("acme", "abcd1234");
        var saving = new CountDownLatch(1);
        String disk = Files.createDirectory(dir.resolve("disk")).toString();
        var snapshot = new IdentitySnapshot(disk, null, null, null,
                ClusterServer.snapshotReader("ConfigState", () -> {
                    saving.countDown();
                    return ClusterServer.snapshotConfigState(config);
                }), null, null, null);
        snapshot.load();
        Files.writeString(dir.resolve("namespace"), "tac-test\n");
        Files.writeString(dir.resolve("ca.crt"), TestPki.Ca.create("test-ca").pem());
        // No token file. The request stops at the header provider, before any network call.
        var reconcile = ClusterServer.tenantNamespaceReconciler(ENABLED, established(dir), snapshot, dir, config, () -> true);
        var scheduler = ClusterServer.startTenantNamespaces(config, reconcile);
        try {
            assertTrue(saving.await(10, TimeUnit.SECONDS));
            // The synchronized read waits for the snapshot write to finish before stopping the worker.
            assertTrue(snapshot.tenantNamespaceRequests().containsKey("abcd1234"));
        } finally {
            scheduler.stop();
        }
        var reopened = new IdentitySnapshot(disk, null, null, null, null, null, null, null);
        reopened.load();
        var intent = reopened.tenantNamespaceRequests().get("abcd1234");
        assertEquals("tac-test", intent.getFleetNamespace());
        assertEquals("test", intent.getDeployment());
        assertEquals(Kernel.TenantNamespacePhase.TENANT_NAMESPACE_PHASE_INTENDED, intent.getPhase());
    }

    private static void pass(ConfigMap config, Consumer<String> reconcile) {
        TenantNamespaceScheduler.runPass(config, reconcile, () -> false);
    }

    @Test
    void ignoresClaimOnlyAndSuspendedTenants() throws Exception {
        TenantIds.claim(config, "abcd1234", "/tenants/acme");
        TenantIds.claim(config, "beta1234", "/tenants/beta");
        config.putTenants("/tenants/beta", Kernel.Tenant.newBuilder().setName("beta").setTid("beta1234")
                .setStatus(Kernel.TenantStatus.TENANT_STATUS_SUSPENDED).build());
        pass(config, calls::add);
        assertTrue(calls.isEmpty());
    }

    private void activate(String name, String tid) throws Exception {
        String namespace = "/tenants/" + name;
        TenantIds.claim(config, tid, namespace);
        config.putTenants(namespace, Kernel.Tenant.newBuilder().setName(name).setTid(tid)
                .setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE).build());
    }

    @Test
    void startupSelectsRestoredActiveTenantWithPendingRequest(@TempDir Path dir) throws Exception {
        String tid = "abcd1234";
        activate("acme", tid);
        var pending = Kernel.TenantNamespaceRequest.newBuilder().setTid(tid)
                .setFleetNamespace("fleet-a").setDeployment("test")
                .setRequestToken("synthetic-intent").setRequestUid("synthetic-uid")
                .setPhase(Kernel.TenantNamespacePhase.TENANT_NAMESPACE_PHASE_REQUESTED).build();
        var before = new IdentitySnapshot(dir.toString(), null, null, null,
                ClusterServer.snapshotReader("ConfigState", () -> ClusterServer.snapshotConfigState(config)),
                null, null, null);
        before.load();
        before.putTenantNamespaceRequest(pending);

        var reopened = new IdentitySnapshot(dir.toString(), null, null, null, null, null, null, null);
        var manager = new InMemoryManager();
        var restored = new ConfigMap(manager);
        ClusterServer.rehydrateFromSnapshot(reopened.load(), new IdentityMap(manager), new CaMap(manager),
                new WorkloadMap(manager), restored);
        assertEquals(tid, TenantIds.liveTid(restored, "/tenants/acme"));

        var resumed = new ArrayList<Kernel.TenantNamespaceRequest>();
        pass(restored, id -> resumed.add(reopened.tenantNamespaceRequests().get(id)));
        assertEquals(List.of(pending), resumed);
    }

    @Test
    void periodicPassDiscoversTenantCreatedAfterStartup() throws Exception {
        pass(config, calls::add);
        assertTrue(calls.isEmpty());

        activate("beta", "beta1234");
        pass(config, calls::add);
        assertEquals(List.of("beta1234"), calls);
    }

    @Test
    void startupAndPeriodicPassSkipTombstonesEvenWithStaleActiveRecords() throws Exception {
        TenantIds.claim(config, "oldtid12", "/tenants/acme");
        activate("reserved", "00000001");
        activate("gone", "gone1234");
        TenantIds.tombstone(config, "gone1234");
        activate("acme", "abcd1234");
        pass(config, calls::add);
        assertEquals(List.of("abcd1234"), calls);

        calls.clear();
        TenantIds.tombstone(config, "abcd1234");
        activate("beta", "beta1234");
        pass(config, calls::add);
        assertEquals(List.of("beta1234"), calls);
    }

    @Test
    void oneFailureDoesNotPreventOtherTenantsOrRetries() throws Exception {
        activate("alpha", "abcd1234");
        activate("beta", "beta1234");
        Consumer<String> reconcile = tid -> {
            calls.add(tid);
            if (calls.size() == 1) {
                throw new IllegalStateException("temporary failure");
            }
        };
        pass(config, reconcile);
        assertEquals(2, calls.size());
        String failed = calls.get(0);
        calls.clear();
        pass(config, reconcile);
        assertEquals(2, calls.size());
        assertTrue(calls.contains(failed));
    }

    @Test
    void failedSnapshotCanRetryOnNextTick() throws Exception {
        var flaky = new ConfigMap(new InMemoryManager()) {
            private boolean failed;
            @Override
            public Kernel.ConfigState proto() throws ProtoException {
                if (!failed) {
                    failed = true;
                    throw new IllegalStateException("temporary failure");
                }
                return super.proto();
            }
        };
        TenantIds.claim(flaky, "abcd1234", "/tenants/alpha");
        flaky.putTenants("/tenants/alpha", Kernel.Tenant.newBuilder().setName("alpha").setTid("abcd1234")
                .setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE).build());
        pass(flaky, calls::add);
        assertTrue(calls.isEmpty());
        pass(flaky, calls::add);
        assertEquals(List.of("abcd1234"), calls);
    }
}
