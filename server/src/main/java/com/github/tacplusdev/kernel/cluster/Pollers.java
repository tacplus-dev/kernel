// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Bounded stop for the pollers {@link ClusterServer#shutdown()} stops (kernel#146).
 */
final class Pollers {
    private static final Logger logger = LoggerFactory.getLogger(Pollers.class);

    /**
     * How long {@link #stop} waits for an interrupted tick to end. Shutdown stops
     * three pollers in turn, so this bounds the poller phase alone at 15 s, half
     * of the Kubernetes default 30 s termination grace period. It does not bound
     * the rest of shutdown (the gRPC listener, Ratis, Hazelcast).
     */
    static final long STOP_SECONDS = 5;

    private Pollers() {
    }

    /**
     * Cancels the poller's schedule, interrupts a running tick and waits up to
     * {@link #STOP_SECONDS} for it to end. A tick that ignores the interrupt is
     * logged and left behind, so shutdown carries on instead of hanging; its
     * thread is a daemon.
     */
    static void stop(ExecutorService poller, String name) {
        poller.shutdownNow();
        try {
            if (!poller.awaitTermination(STOP_SECONDS, TimeUnit.SECONDS)) {
                logger.warn("{} did not stop within {} s; shutdown continues without it", name, STOP_SECONDS);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            logger.warn("Interrupted while stopping {}; shutdown continues without it", name);
        }
    }
}
