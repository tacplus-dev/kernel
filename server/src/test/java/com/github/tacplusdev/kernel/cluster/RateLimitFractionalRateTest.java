// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import io.grpc.Attributes;
import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerServiceDefinition;
import io.grpc.Status;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A rate below one request a second admits at that rate (kernel#116).
 *
 * <p>The rates are doubles ({@code hazelcast.proto}'s polling and unary rates,
 * zero alone meaning off), but the bucket held at most {@code rate} tokens and
 * spent one per call, so any rate between 0 and 1 never held a whole token and
 * refused every call forever. The bucket now holds at least one token and
 * refills at the configured rate: 0.5/s admits one call every two seconds.
 * Rates of one and more keep exactly their old bucket.
 *
 * <p>The clock is the test's, so the timing is exact.
 */
class RateLimitFractionalRateTest {

	private static final long SECOND = TimeUnit.SECONDS.toNanos(1);

	private final AtomicLong now = new AtomicLong(1_000 * SECOND);

	@Test
	void halfARequestASecondAdmitsOneEveryTwoSeconds() {
		RateLimitInterceptor.TokenBucket bucket = new RateLimitInterceptor.TokenBucket(0.5, now::get);

		assertTrue(bucket.tryConsume(), "a fresh bucket admits its first call");
		assertFalse(bucket.tryConsume(), "and no second one at once");
		now.addAndGet(SECOND);
		assertFalse(bucket.tryConsume(), "one second later half a token has come back");
		now.addAndGet(SECOND);
		assertTrue(bucket.tryConsume(), "two seconds later a whole one has");
		assertFalse(bucket.tryConsume());
	}

	@Test
	void aFractionalRateHoldsToItsRateOverAMinute() {
		RateLimitInterceptor.TokenBucket bucket = new RateLimitInterceptor.TokenBucket(0.5, now::get);
		int admitted = 0;
		for (int tick = 0; tick <= 600; tick++) {
			if (bucket.tryConsume()) {
				admitted++;
			}
			now.addAndGet(SECOND / 10);
		}
		// 60 s at 0.5/s, plus the one token a fresh bucket holds.
		assertTrue(admitted >= 30 && admitted <= 31, "admitted=" + admitted);
	}

	@Test
	void aFractionalBucketNeverHoldsMoreThanOneToken() {
		RateLimitInterceptor.TokenBucket bucket = new RateLimitInterceptor.TokenBucket(0.25, now::get);
		now.addAndGet(3_600 * SECOND);
		assertTrue(bucket.tryConsume());
		assertFalse(bucket.tryConsume(), "an idle hour buys one call, not a burst");
	}

	@Test
	void ratesOfOneAndMoreKeepTheirBucket() {
		RateLimitInterceptor.TokenBucket bucket = new RateLimitInterceptor.TokenBucket(10, now::get);
		int burst = 0;
		while (bucket.tryConsume()) {
			burst++;
		}
		assertEquals(10, burst, "a fresh bucket holds rate tokens");
		now.addAndGet(SECOND / 10);
		assertTrue(bucket.tryConsume(), "one token back every 1/rate seconds");
		assertFalse(bucket.tryConsume());
		now.addAndGet(60 * SECOND);
		burst = 0;
		while (bucket.tryConsume()) {
			burst++;
		}
		assertEquals(10, burst, "and never more than rate");
	}

	/** Through the interceptor: a Mint at unaryRate 0.5 is admitted, then held to its rate. */
	@Test
	void aMintAtHalfARequestASecondIsAdmitted() {
		RateLimitInterceptor interceptor = new RateLimitInterceptor(0.5, 0.5, List.of(mintService()), null, now::get);

		assertTrue(call(interceptor), "the first mint is admitted");
		assertFalse(call(interceptor), "the second, at once, is not");
		now.addAndGet(2 * SECOND);
		assertTrue(call(interceptor), "two seconds later one more is");
	}

	/**
	 * An idle bucket is dropped after a minute and the caller starts again with
	 * a full one. At a rate that takes longer than that to refill, dropping it
	 * sooner hands out tokens faster than the rate.
	 */
	@Test
	void aSlowBucketIsNotDroppedBeforeItWouldHaveRefilled() {
		RateLimitInterceptor interceptor = new RateLimitInterceptor(0.01, 0.01, List.of(mintService()), null, now::get);

		assertTrue(call(interceptor));
		now.addAndGet(61 * SECOND);
		interceptor.cleanupStale();
		assertFalse(call(interceptor), "61 s at 0.01/s is 0.61 of a token");
		now.addAndGet(40 * SECOND);
		interceptor.cleanupStale();
		assertTrue(call(interceptor), "100 s is one");
	}

	// ---- fixture -----------------------------------------------------------

	private static final String MINT_SERVICE = "kernel.Mint";

	private static final MethodDescriptor.Marshaller<byte[]> MARSHALLER = new MethodDescriptor.Marshaller<>() {
		@Override
		public InputStream stream(byte[] value) {
			return new ByteArrayInputStream(value);
		}

		@Override
		public byte[] parse(InputStream stream) {
			return new byte[0];
		}
	};

	private static final MethodDescriptor<byte[], byte[]> MINT_TOKEN = MethodDescriptor.<byte[], byte[]>newBuilder(
			MARSHALLER, MARSHALLER)
			.setType(MethodDescriptor.MethodType.UNARY)
			.setFullMethodName(MethodDescriptor.generateFullMethodName(MINT_SERVICE, "MintToken"))
			.build();

	private static ServerServiceDefinition mintService() {
		return ServerServiceDefinition.builder(MINT_SERVICE)
				.addMethod(MINT_TOKEN, (call, headers) -> new ServerCall.Listener<>() {
				})
				.build();
	}

	/** One MintToken call from a fixed peer; returns whether it was admitted. */
	private static boolean call(RateLimitInterceptor interceptor) {
		AtomicInteger admitted = new AtomicInteger();
		ServerCallHandler<byte[], byte[]> next = (call, headers) -> {
			admitted.incrementAndGet();
			return new ServerCall.Listener<>() {
			};
		};
		interceptor.interceptCall(new PeerCall(), new Metadata(), next);
		return admitted.get() == 1;
	}

	private static final class PeerCall extends ServerCall<byte[], byte[]> {
		private static final Attributes ATTRS = Attributes.newBuilder()
				.set(Grpc.TRANSPORT_ATTR_REMOTE_ADDR, new InetSocketAddress("10.0.0.1", 4242))
				.build();

		@Override
		public void request(int numMessages) {
		}

		@Override
		public void sendHeaders(Metadata headers) {
		}

		@Override
		public void sendMessage(byte[] message) {
		}

		@Override
		public void close(Status status, Metadata trailers) {
		}

		@Override
		public boolean isCancelled() {
			return false;
		}

		@Override
		public Attributes getAttributes() {
			return ATTRS;
		}

		@Override
		public MethodDescriptor<byte[], byte[]> getMethodDescriptor() {
			return MINT_TOKEN;
		}
	}
}
