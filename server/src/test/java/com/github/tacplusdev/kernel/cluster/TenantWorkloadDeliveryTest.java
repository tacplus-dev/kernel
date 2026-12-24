// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class TenantWorkloadDeliveryTest {
    private static final String ACME = "abcd1234";
    private static final String BETA = "beta1234";

    private static Kernel.BootstrapTenant seed(String name, String tid, String... manifests) {
        var tenant = Kernel.BootstrapTenant.newBuilder().setName(name).setTid(tid);
        for (String manifest : manifests) {
            tenant.addWorkloads(Kernel.BootstrapWorkload.newBuilder().setManifestYaml(manifest));
        }
        return tenant.build();
    }

    private static TenantNamespaceRequester.Outcome outcome(String tid, boolean ready) {
        // A pinned namespace can lose readiness without changing its persisted phase.
        var row = Kernel.TenantNamespaceRequest.newBuilder().setTid(tid)
                .setPhase(Kernel.TenantNamespacePhase.TENANT_NAMESPACE_PHASE_READY).build();
        return new TenantNamespaceRequester.Outcome(row, ready, "");
    }

    @Test
    void deliversOnlyOnCurrentReadinessForTheRequestedTid() {
        var results = List.of(outcome(ACME, false), outcome(BETA, true), outcome(ACME, true)).iterator();
        var delivered = new ArrayList<String>();
        var delivery = new TenantWorkloadDelivery(List.of(seed("acme", ACME, "kind: Service")),
                tid -> results.next(), (tid, workloads) -> delivered.add(tid));

        delivery.accept(ACME);
        delivery.accept(ACME);
        assertTrue(delivered.isEmpty());
        delivery.accept(ACME);
        assertEquals(List.of(ACME), delivered);
    }

    @Test
    void snapshotsOrderedWorkloadsByPermanentTid() {
        var acme = seed("acme", ACME, "kind: ConfigMap", "kind: Service");
        var beta = seed("beta", BETA, "kind: Deployment");
        var seeds = new ArrayList<>(List.of(acme, beta));
        var delivered = new ArrayList<String>();
        var delivery = new TenantWorkloadDelivery(seeds, tid -> outcome(tid, true), (tid, workloads) -> {
            delivered.add(tid);
            assertEquals((tid.equals(ACME) ? acme : beta).getWorkloadsList(), workloads);
            assertThrows(UnsupportedOperationException.class, workloads::clear);
        });
        seeds.clear();

        delivery.accept(BETA);
        delivery.accept(ACME);
        assertEquals(List.of(BETA, ACME), delivered);
    }

    @Test
    void rejectsAmbiguousBootstrapBindings() {
        var seeds = List.of(seed("acme", ACME, "kind: Service"), seed("beta", ACME, "kind: Deployment"));
        assertThrows(IllegalArgumentException.class, () -> new TenantWorkloadDelivery(
                seeds, tid -> outcome(tid, true), (tid, workloads) -> fail("Unexpected delivery")));
    }

    @Test
    void schedulerReconcilesLiveTenantsWithoutInheritingRetiredOrEmptyWorkloads() throws Exception {
        var config = new ConfigMap(new InMemoryManager());
        TenantIds.claim(config, ACME, "/tenants/acme");
        TenantIds.tombstone(config, ACME);
        TenantIds.claim(config, BETA, "/tenants/acme");
        config.putTenants("/tenants/acme", Kernel.Tenant.newBuilder().setName("acme").setTid(BETA)
                .setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE).build());
        var reconciled = new ArrayList<String>();
        var delivery = new TenantWorkloadDelivery(List.of(seed("acme", ACME, "kind: Service"),
                seed("other", "other123")), tid -> {
            reconciled.add(tid);
            return outcome(tid, true);
        }, (tid, workloads) -> fail("Unexpected delivery for " + tid));

        TenantNamespaceScheduler.runPass(config, delivery, () -> false);
        assertEquals(List.of(BETA), reconciled);
        delivery.accept("other123");
        assertEquals(List.of(BETA, "other123"), reconciled);
    }
}
