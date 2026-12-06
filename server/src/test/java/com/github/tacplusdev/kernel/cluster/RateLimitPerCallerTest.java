// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.tacplusbackend.SecurityAuthenticator;
import io.grpc.Attributes;
import io.grpc.Context;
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
import java.net.SocketAddress;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Credential issuance is bounded per caller, and a new connection is not a
 * new caller (kernel#117).
 *
 * <p>The bucket was keyed on the transport's remote address with its source
 * port, so a caller that opened another connection got a fresh, full bucket
 * and could mint past the limit by reconnecting. It is keyed on the
 * authenticated caller (its principal, and its instance when the token names
 * one) where the caller authenticated, else on the peer's address without the
 * port.
 *
 * <p>The clock is the test's and does not move, so no bucket refills.
 */
class RateLimitPerCallerTest {

	private static final double RATE = 3;

	private final AtomicLong now = new AtomicLong(1_000_000_000_000L);

	@Test
	void reconnectingFromAnotherPortDoesNotRefillAnUnauthenticatedCallersBucket() {
		RateLimitInterceptor interceptor = interceptor();
		assertEquals(3, burst(interceptor, MINT_CLIENT_TOKEN, peer("10.0.0.1", 40001), 10));
		assertEquals(0, burst(interceptor, MINT_CLIENT_TOKEN, peer("10.0.0.1", 40002), 10),
				"a new connection from the same host is the same caller");
		assertEquals(3, burst(interceptor, MINT_CLIENT_TOKEN, peer("10.0.0.2", 40001), 10),
				"another host is another caller");
	}

	@Test
	void anAuthenticatedCallerIsOneCallerOnEveryConnection() throws Exception {
		RateLimitInterceptor interceptor = interceptor();
		Context alice = caller("spiffe://td/users/alice", "");
		assertEquals(3, alice.call(() -> burst(interceptor, MINT_TOKEN, peer("10.0.0.1", 40001), 10)));
		assertEquals(0, alice.call(() -> burst(interceptor, MINT_TOKEN, peer("10.0.0.1", 40002), 10)),
				"reconnecting does not refill the caller's bucket");
		assertEquals(0, alice.call(() -> burst(interceptor, MINT_TOKEN, peer("10.0.0.9", 40001), 10)),
				"nor does moving to another host");
	}

	@Test
	void callersSharingAnAddressEachHaveTheirOwnBucket() throws Exception {
		RateLimitInterceptor interceptor = interceptor();
		SocketAddress nat = peer("192.0.2.1", 50000);
		assertEquals(3, caller("spiffe://td/users/alice", "").call(() -> burst(interceptor, MINT_TOKEN, nat, 10)));
		assertEquals(3, caller("spiffe://td/users/bob", "").call(() -> burst(interceptor, MINT_TOKEN, nat, 10)),
				"one caller's use does not spend another's");
	}

	@Test
	void eachInstanceOfAServiceIsItsOwnCaller() throws Exception {
		RateLimitInterceptor interceptor = interceptor();
		String service = "spiffe://td/tenants/t1/services/ingest";
		SocketAddress pod = peer("10.0.0.1", 40001);
		assertEquals(3, caller(service, "i-1").call(() -> burst(interceptor, MINT_TOKEN, pod, 10)));
		assertEquals(3, caller(service, "i-2").call(() -> burst(interceptor, MINT_TOKEN, pod, 10)),
				"a replica's instance is a caller of its own");
		assertEquals(0, caller(service, "i-1").call(() -> burst(interceptor, MINT_TOKEN, peer("10.0.0.1", 40002), 10)));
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

	private static final MethodDescriptor<byte[], byte[]> MINT_TOKEN = method("MintToken");
	private static final MethodDescriptor<byte[], byte[]> MINT_CLIENT_TOKEN = method("MintClientToken");

	private static MethodDescriptor<byte[], byte[]> method(String bareName) {
		return MethodDescriptor.<byte[], byte[]>newBuilder(MARSHALLER, MARSHALLER)
				.setType(MethodDescriptor.MethodType.UNARY)
				.setFullMethodName(MethodDescriptor.generateFullMethodName(MINT_SERVICE, bareName))
				.build();
	}

	private RateLimitInterceptor interceptor() {
		ServerCallHandler<byte[], byte[]> noop = (call, headers) -> new ServerCall.Listener<>() {
		};
		ServerServiceDefinition mint = ServerServiceDefinition.builder(MINT_SERVICE)
				.addMethod(MINT_TOKEN, noop)
				.addMethod(MINT_CLIENT_TOKEN, noop)
				.build();
		return new RateLimitInterceptor(RATE, RATE, List.of(mint), null, now::get);
	}

	private static SocketAddress peer(String host, int port) {
		return new InetSocketAddress(host, port);
	}

	/** The context the caller interceptor publishes for a verified token. */
	private static Context caller(String principal, String instanceId) {
		Context ctx = Context.current().withValue(SecurityAuthenticator.CALLER_SERVICE_KEY, principal);
		return instanceId.isEmpty() ? ctx : ctx.withValue(SecurityAuthenticator.CALLER_INSTANCE_ID_KEY, instanceId);
	}

	/** {@code count} calls to {@code md} from {@code remote}; returns how many were admitted. */
	private static int burst(RateLimitInterceptor interceptor, MethodDescriptor<byte[], byte[]> md,
			SocketAddress remote, int count) {
		AtomicInteger admitted = new AtomicInteger();
		ServerCallHandler<byte[], byte[]> next = (call, headers) -> {
			admitted.incrementAndGet();
			return new ServerCall.Listener<>() {
			};
		};
		for (int i = 0; i < count; i++) {
			interceptor.interceptCall(new PeerCall(md, remote), new Metadata(), next);
		}
		return admitted.get();
	}

	private static final class PeerCall extends ServerCall<byte[], byte[]> {
		private final MethodDescriptor<byte[], byte[]> md;
		private final Attributes attrs;

		PeerCall(MethodDescriptor<byte[], byte[]> md, SocketAddress remote) {
			this.md = md;
			this.attrs = Attributes.newBuilder().set(Grpc.TRANSPORT_ATTR_REMOTE_ADDR, remote).build();
		}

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
			return attrs;
		}

		@Override
		public MethodDescriptor<byte[], byte[]> getMethodDescriptor() {
			return md;
		}
	}
}
