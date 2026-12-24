// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.CaMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.IdentityMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Kernel #135: drive the scheduler pass synchronously. */
class TenantNamespaceWiringTest {

    private final ConfigMap config = new ConfigMap(new InMemoryManager());
    private final List<String> calls = new ArrayList<>();

    private static Runnable start(ConfigMap config, Consumer<String> reconcile) {
        Runnable tick = () -> TenantNamespaceScheduler.runPass(config, reconcile, () -> false);
        tick.run();
        return tick;
    }

    @Test
    void ignoresClaimOnlyAndSuspendedTenants() throws Exception {
        TenantIds.claim(config, "abcd1234", "/tenants/acme");
        TenantIds.claim(config, "beta1234", "/tenants/beta");
        config.putTenants("/tenants/beta", Kernel.Tenant.newBuilder().setName("beta").setTid("beta1234")
                .setStatus(Kernel.TenantStatus.TENANT_STATUS_SUSPENDED).build());
        start(config, calls::add);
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
        start(restored, id -> resumed.add(reopened.tenantNamespaceRequests().get(id)));
        assertEquals(List.of(pending), resumed);
    }

    @Test
    void periodicPassDiscoversTenantCreatedAfterStartup() throws Exception {
        Runnable tick = start(config, calls::add);
        assertTrue(calls.isEmpty());

        activate("beta", "beta1234");
        tick.run();
        assertEquals(List.of("beta1234"), calls);
    }

    @Test
    void startupAndPeriodicPassSkipTombstonesEvenWithStaleActiveRecords() throws Exception {
        TenantIds.claim(config, "oldtid12", "/tenants/acme");
        activate("reserved", "00000001");
        activate("gone", "gone1234");
        TenantIds.tombstone(config, "gone1234");
        activate("acme", "abcd1234");
        Runnable tick = start(config, calls::add);
        assertEquals(List.of("abcd1234"), calls);

        calls.clear();
        TenantIds.tombstone(config, "abcd1234");
        activate("beta", "beta1234");
        tick.run();
        assertEquals(List.of("beta1234"), calls);
    }

    @Test
    void oneFailureDoesNotPreventOtherTenantsOrRetries() throws Exception {
        activate("alpha", "abcd1234");
        activate("beta", "beta1234");
        Runnable tick = start(config, tid -> {
            calls.add(tid);
            if (calls.size() == 1) {
                throw new IllegalStateException("temporary failure");
            }
        });
        assertEquals(2, calls.size());
        String failed = calls.get(0);
        calls.clear();
        tick.run();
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
        Runnable tick = start(flaky, calls::add);
        assertTrue(calls.isEmpty());
        tick.run();
        assertEquals(List.of("abcd1234"), calls);
    }
}
