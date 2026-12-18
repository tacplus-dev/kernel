// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Timeout.ThreadMode.SEPARATE_THREAD;

/**
 * kernel#146: a stuck tick cannot hold up shutdown past {@link Pollers#STOP_SECONDS}.
 * The timeouts run the test in a separate thread because an unbounded stop
 * ({@code ExecutorService.close()}) ignores the interrupt a same-thread timeout sends.
 */
class PollersTest {

	@Test
	@Timeout(value = 30, threadMode = SEPARATE_THREAD)
	void stopInterruptsABlockedTick() throws Exception {
		ExecutorService poller = Executors.newSingleThreadExecutor();
		CountDownLatch running = new CountDownLatch(1);
		poller.execute(() -> {
			running.countDown();
			try {
				new CountDownLatch(1).await();
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
			}
		});
		assertTrue(running.await(10, TimeUnit.SECONDS));

		long start = System.nanoTime();
		Pollers.stop(poller, "test-poller");
		long seconds = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - start);

		assertTrue(poller.isTerminated(), "the interrupted tick ended");
		assertTrue(seconds < Pollers.STOP_SECONDS, "stop interrupted the tick, took " + seconds + " s");
	}

	@Test
	@Timeout(value = 30, threadMode = SEPARATE_THREAD)
	void stopReturnsWithinTheBoundWhenATickIgnoresInterrupts() throws Exception {
		ExecutorService poller = Executors.newSingleThreadExecutor();
		CountDownLatch running = new CountDownLatch(1);
		CountDownLatch release = new CountDownLatch(1);
		poller.execute(() -> {
			running.countDown();
			while (true) {
				try {
					release.await();
					return;
				} catch (InterruptedException ignored) {
					// a stuck tick: swallows the interrupt and keeps waiting
				}
			}
		});
		assertTrue(running.await(10, TimeUnit.SECONDS));
		try {
			long start = System.nanoTime();
			Pollers.stop(poller, "test-poller");
			long seconds = TimeUnit.NANOSECONDS.toSeconds(System.nanoTime() - start);

			assertFalse(poller.isTerminated(), "the tick ignored the interrupt");
			assertTrue(seconds >= Pollers.STOP_SECONDS - 1 && seconds < Pollers.STOP_SECONDS + 5,
					"stop waited out its bound, then gave up; took " + seconds + " s");
		} finally {
			release.countDown();
			assertTrue(poller.awaitTermination(10, TimeUnit.SECONDS));
		}
	}
}
