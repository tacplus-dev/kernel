// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Timeout.ThreadMode.SEPARATE_THREAD;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(value = 30, threadMode = SEPARATE_THREAD)
class TenantNamespaceSchedulerTest {
    private final ConfigMap config = new ConfigMap(new InMemoryManager());

    @BeforeEach
    void activateTenant() throws Exception {
        TenantIds.claim(config, "abcd1234", "/tenants/acme");
        config.putTenants("/tenants/acme", Kernel.Tenant.newBuilder().setName("acme").setTid("abcd1234")
                .setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE).build());
    }

    @Test
    void startupRunsOffThreadImmediatelyAndStopInterruptsIt() throws Exception {
        TenantIds.claim(config, "beta1234", "/tenants/beta");
        config.putTenants("/tenants/beta", Kernel.Tenant.newBuilder().setName("beta").setTid("beta1234")
                .setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE).build());
        var calls = new AtomicInteger();
        var worker = new AtomicReference<Thread>();
        var running = new CountDownLatch(1);
        var interrupted = new CountDownLatch(1);
        var scheduler = TenantNamespaceScheduler.start(config, tid -> {
            if (calls.incrementAndGet() > 1) {
                return;
            }
            worker.set(Thread.currentThread());
            running.countDown();
            try {
                new CountDownLatch(1).await();
            } catch (InterruptedException e) {
                interrupted.countDown();
                Thread.currentThread().interrupt();
            }
        }, TimeUnit.DAYS.toMillis(1));
        try {
            assertTrue(running.await(10, TimeUnit.SECONDS));
            assertNotSame(Thread.currentThread(), worker.get());
            assertTrue(worker.get().isDaemon());
        } finally {
            scheduler.stop();
        }
        assertEquals(0, interrupted.getCount());
        assertEquals(1, calls.get(), "stopping must prevent the next tenant request");
    }

    @Test
    void startupAndTicksShareOneWriterAndSurviveEscapingFailures() throws Exception {
        var workers = ConcurrentHashMap.<Thread>newKeySet();
        var attempts = new AtomicInteger();
        var recovered = new CountDownLatch(1);
        var scheduler = TenantNamespaceScheduler.start(config, tid -> {
            workers.add(Thread.currentThread());
            int attempt = attempts.incrementAndGet();
            // RuntimeExceptions are already isolated inside the shared pass.
            if (attempt == 1 || attempt == 3) {
                throw new AssertionError("failure escaping the pass");
            }
            if (attempt == 4) {
                recovered.countDown();
            }
        }, 1);
        try {
            assertTrue(recovered.await(10, TimeUnit.SECONDS));
        } finally {
            scheduler.stop();
        }
        assertEquals(1, workers.size());
    }
}
