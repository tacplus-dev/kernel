// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;

/** Reconciles each live tid supplied by TenantNamespaceScheduler before delivering its bootstrap workloads. */
final class TenantWorkloadDelivery implements Consumer<String> {
    private final Map<String, List<Kernel.BootstrapWorkload>> workloadsByTid;
    private final Function<String, TenantNamespaceRequester.Outcome> reconcile;
    private final BiConsumer<String, List<Kernel.BootstrapWorkload>> deliver;

    TenantWorkloadDelivery(List<Kernel.BootstrapTenant> tenants, TenantNamespaceRequester requester,
            BiConsumer<String, List<Kernel.BootstrapWorkload>> deliver) {
        this(tenants, requester::reconcile, deliver);
    }

    TenantWorkloadDelivery(List<Kernel.BootstrapTenant> tenants,
            Function<String, TenantNamespaceRequester.Outcome> reconcile,
            BiConsumer<String, List<Kernel.BootstrapWorkload>> deliver) {
        var bindings = new HashMap<String, List<Kernel.BootstrapWorkload>>();
        for (var tenant : tenants) {
            if (bindings.putIfAbsent(tenant.getTid(), List.copyOf(tenant.getWorkloadsList())) != null) {
                throw new IllegalArgumentException("Duplicate bootstrap tid " + tenant.getTid());
            }
        }
        this.workloadsByTid = Map.copyOf(bindings);
        this.reconcile = reconcile;
        this.deliver = deliver;
    }

    @Override
    public void accept(String tid) {
        var outcome = reconcile.apply(tid);
        if (outcome.ready() && tid.equals(outcome.request().getTid())) {
            var workloads = workloadsByTid.getOrDefault(tid, List.of());
            if (!workloads.isEmpty()) {
                deliver.accept(tid, workloads);
            }
        }
    }
}
