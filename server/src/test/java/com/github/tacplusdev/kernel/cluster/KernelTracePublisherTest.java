// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.github.tacplusdev.kernel.model.types.sys.trace.Trace;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * kernel#113: kernel's hops go to eventbus through a bounded queue the wrapper
 * never waits on; a send eventbus does not take is retried, in order; one it
 * refuses is dropped; a full queue drops; no log line names a trace id.
 */
class KernelTracePublisherTest {

    private static final String TRACE = "Px3k9QmZ_r2aT7vLc0Yh-w";

    private final ListAppender<ILoggingEvent> log = new ListAppender<>();
    private ch.qos.logback.classic.Logger logger;

    @BeforeEach
    void setUp() {
        logger = (ch.qos.logback.classic.Logger) LoggerFactory.getLogger(KernelTracePublisher.class);
        log.start();
        logger.addAppender(log);
    }

    @AfterEach
    void tearDown() {
        logger.detachAppender(log);
        for (ILoggingEvent e : log.list) {
            assertFalse(e.getFormattedMessage().contains(TRACE), "a log line names the trace id: " + e.getFormattedMessage());
        }
    }

    private static Trace.TraceEvent event(int n) {
        return Trace.TraceEvent.newBuilder().setTraceId(TRACE).setDurationMs(n).build();
    }

    private static void await(java.util.function.BooleanSupplier done) throws InterruptedException {
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!done.getAsBoolean() && System.nanoTime() < until) {
            Thread.sleep(10);
        }
    }

    @Test
    void eventsReachEventbusInOrder_andAFailedSendIsRetried() throws Exception {
        List<Long> sent = new CopyOnWriteArrayList<>();
        AtomicInteger attempts = new AtomicInteger();
        KernelTracePublisher pub = new KernelTracePublisher(e -> {
            if (attempts.incrementAndGet() == 2) {
                throw new IllegalStateException("eventbus unavailable");
            }
            sent.add(e.getDurationMs());
        });
        for (int i = 0; i < 3; i++) {
            pub.publish(event(i));
        }
        Thread t = pub.start();
        try {
            await(() -> sent.size() == 3);
        } finally {
            t.interrupt();
            t.join(5000);
        }
        assertEquals(List.of(0L, 1L, 2L), sent, "each event once, in order, the failed one retried");
        assertEquals(4, attempts.get());
        assertTrue(log.list.stream().anyMatch(e -> e.getFormattedMessage().contains("IllegalStateException")));
    }

    @Test
    void anEventEventbusRefusesIsDropped_notRetried() throws Exception {
        List<Long> sent = new CopyOnWriteArrayList<>();
        AtomicInteger attempts = new AtomicInteger();
        KernelTracePublisher pub = new KernelTracePublisher(e -> {
            attempts.incrementAndGet();
            if (e.getDurationMs() == 0) {
                // As the generated client reports eventbus's refusal: wrapped.
                throw new RuntimeException("publishToTraceEvents failed",
                        io.grpc.Status.PERMISSION_DENIED.withDescription("PublishToTraceEvents").asRuntimeException());
            }
            sent.add(e.getDurationMs());
        });
        pub.publish(event(0));
        pub.publish(event(1));
        Thread t = pub.start();
        try {
            await(() -> sent.size() == 1);
        } finally {
            t.interrupt();
            t.join(5000);
        }
        assertEquals(List.of(1L), sent, "the refused event is dropped and the next one goes");
        assertEquals(2, attempts.get(), "a refusal is not retried");
        assertEquals(1, pub.refused());
        assertTrue(log.list.stream().anyMatch(e -> e.getFormattedMessage().contains("PERMISSION_DENIED")));
    }

    @Test
    void aFullQueueDrops_andPublishNeverWaits() {
        KernelTracePublisher pub = new KernelTracePublisher(e -> { });
        long start = System.nanoTime();
        for (int i = 0; i < KernelTracePublisher.CAPACITY + 5; i++) {
            pub.publish(event(i));
        }
        assertTrue(System.nanoTime() - start < TimeUnit.SECONDS.toNanos(5), "publish blocked");
        assertEquals(5, pub.dropped());
        assertTrue(log.list.stream().anyMatch(e -> e.getFormattedMessage().contains("queue full")));
    }
}
