// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.sys.trace.Trace;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Kernel's hops of a traced call, to eventbus's ephemeral trace topic
 * ({@code eventbus.TraceEventBus.trace_events}, kernel#113, tacplus#265).
 *
 * <p>Every other service's generated ServiceManager wires this into its
 * wrappers; kernel builds its wrappers itself ({@link ClusterServer}), so it
 * wires them here, the same way: the wrapper's event goes on a bounded queue
 * and never waits on eventbus, and one daemon thread drains the queue, sending
 * each event and retrying it with backoff while eventbus is not there. A full
 * queue drops the event: a trace is a troubleshooting session, never a record.
 * An event eventbus refuses (PERMISSION_DENIED: today its trace topic takes
 * eventbus's own publishes only) is dropped too, not retried, so a refusal
 * never holds the queue. Nothing logged names a trace id.
 */
final class KernelTracePublisher {

	private static final Logger logger = LoggerFactory.getLogger(KernelTracePublisher.class);

	/** The generated ServiceManager's queue bound. */
	static final int CAPACITY = 256;

	private static final long INITIAL_BACKOFF_MS = 500;
	private static final long MAX_BACKOFF_MS = 30_000;

	/** Sends one event to eventbus and returns once it is acknowledged; throws when it is not. */
	@FunctionalInterface
	interface Sender {
		void send(Trace.TraceEvent event) throws Exception;
	}

	private final BlockingQueue<Trace.TraceEvent> queue = new ArrayBlockingQueue<>(CAPACITY);
	private final AtomicLong dropped = new AtomicLong();
	private final AtomicLong refused = new AtomicLong();
	private final Sender sender;

	KernelTracePublisher(Sender sender) {
		this.sender = sender;
	}

	/** The wrappers' TracePublisher: queues the event, or drops it when the queue is full. */
	void publish(Trace.TraceEvent event) {
		if (!queue.offer(event)) {
			long n = dropped.incrementAndGet();
			if (n == 1 || n % CAPACITY == 0) {
				logger.warn("Trace publisher queue full: {} trace events dropped so far", n);
			}
		}
	}

	/** Events dropped because the queue was full. */
	long dropped() {
		return dropped.get();
	}

	/** Events eventbus refused, dropped without a retry. */
	long refused() {
		return refused.get();
	}

	/** Starts the daemon thread that drains the queue to eventbus. */
	Thread start() {
		Thread t = new Thread(this::drain, "trace-publisher");
		t.setDaemon(true);
		t.start();
		return t;
	}

	void drain() {
		long backoff = INITIAL_BACKOFF_MS;
		Trace.TraceEvent pending = null;
		while (!Thread.currentThread().isInterrupted()) {
			try {
				if (pending == null) {
					pending = queue.poll(1, TimeUnit.SECONDS);
					if (pending == null) {
						continue;
					}
				}
				sender.send(pending);
				pending = null;
				backoff = INITIAL_BACKOFF_MS;
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				return;
			} catch (Exception e) {
				if (io.grpc.Status.fromThrowable(e).getCode() == io.grpc.Status.Code.PERMISSION_DENIED) {
					pending = null;
					long n = refused.incrementAndGet();
					if (n == 1 || n % CAPACITY == 0) {
						logger.warn("Trace publisher: eventbus refuses kernel's trace events (PERMISSION_DENIED): "
								+ "{} dropped so far", n);
					}
					continue;
				}
				logger.warn("Trace publisher: eventbus did not take a trace event ({}), retrying in {} ms",
						e.getClass().getSimpleName(), backoff);
				try {
					Thread.sleep(backoff);
				} catch (InterruptedException ie) {
					Thread.currentThread().interrupt();
					return;
				}
				backoff = Math.min(backoff * 2, MAX_BACKOFF_MS);
			}
		}
	}
}
