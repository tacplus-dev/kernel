// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

final class TenantNamespaceScheduler {
    private static final Logger logger = LoggerFactory.getLogger(TenantNamespaceScheduler.class);
    private static final String NAME = "tenant-namespace-reconciliation";

    private final ScheduledExecutorService executor = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread thread = new Thread(r, NAME);
        thread.setDaemon(true);
        return thread;
    });

    private TenantNamespaceScheduler() {
    }

    static TenantNamespaceScheduler start(ConfigMap config, Consumer<String> reconcile, long delayMillis) {
        var scheduler = new TenantNamespaceScheduler();
        scheduler.executor.scheduleWithFixedDelay(() -> {
            try {
                runPass(config, reconcile, scheduler.executor::isShutdown);
            } catch (Throwable e) {
                // An uncaught failure would suppress every subsequent tick.
                logger.warn("Tenant namespace reconciliation pass failed", e);
            }
        }, 0, delayMillis, TimeUnit.MILLISECONDS);
        return scheduler;
    }

    static void runPass(ConfigMap config, Consumer<String> reconcile, BooleanSupplier stopping) {
        if (stopping.getAsBoolean()) {
            return;
        }
        Kernel.ConfigState state;
        try {
            state = config.proto();
        } catch (RuntimeException e) {
            logger.warn("Cannot read tenant IDs for namespace reconciliation", e);
            return;
        }
        for (var row : state.getTenantIdsList()) {
            if (stopping.getAsBoolean() || Thread.currentThread().isInterrupted()) {
                return;
            }
            String tid = row.getTid();
            try {
                if (row.getTombstonedAtMs() == 0 && TenantIds.isWellFormed(tid) && !TenantIds.isReserved(tid)
                        && tid.equals(TenantIds.liveTid(config, row.getTenantNamespace()))
                        && !stopping.getAsBoolean()) {
                    reconcile.accept(tid);
                }
            } catch (RuntimeException e) {
                logger.warn("Tenant namespace reconciliation failed for {}", tid, e);
            }
        }
    }

    void stop() {
        Pollers.stop(executor, NAME);
    }
}
