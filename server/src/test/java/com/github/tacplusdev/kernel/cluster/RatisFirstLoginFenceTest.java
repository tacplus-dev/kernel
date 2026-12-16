// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import static org.junit.jupiter.api.Assertions.*;

import com.github.tacplusdev.kernel.cluster.IdentityServiceImpl.StatusException;
import com.github.tacplusdev.kernel.fencedlock.MemberPortFixture;
import com.github.tacplusdev.kernel.fencedlock.RatisFencedLock;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import io.grpc.Status;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import org.apache.ratis.protocol.RaftGroup;
import org.apache.ratis.util.NetUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RatisFirstLoginFenceTest {
	@Test
	void stableFirstLoginNamespace() {
		String key = RatisFirstLoginFence.key("google", "new-user");
		assertEquals("kernel/first-login/e5c50c2fb2bdc5979e6f4e60da6b026f6bfcb85a7266bd9530d26ee5ab0481c5", key);
		assertNotEquals(key, RatisFirstLoginFence.key("other", "new-user"));
		assertNotEquals(key, RatisFirstLoginFence.key("google", "other"));
	}

	@Test
	void excludesAnotherMemberAndReleasesAfterFailure(@TempDir Path disk) throws Exception {
		int port = NetUtils.getFreePort();
		var peer = RatisFencedLock.peer("kernel-a", "127.0.0.1", port);
		try (var fleet = new MemberPortFixture();
				var lock = RatisFencedLock.start(peer.getId(), RaftGroup.valueOf(RatisFencedLock.GROUP_ID, peer),
						disk.toFile(), fleet.kernelPort(300), new InetSocketAddress("127.0.0.1", port))) {
			var a = new RatisFirstLoginFence(lock, "kernel-a");
			var b = new RatisFirstLoginFence(lock, "kernel-b");
			long first = a.run("a", "b|c", token -> {
				var busy = assertThrows(StatusException.class,
						() -> b.run("a", "b|c", other -> fail("second creator entered")));
				assertEquals(Status.Code.UNAVAILABLE, busy.toGrpcStatus().getCode());
				long independent = b.run("a|b", "c", other -> other);
				assertTrue(independent > token);
				return token;
			});
			var failure = new StatusException(Status.ABORTED, "save failed");
			assertSame(failure, assertThrows(StatusException.class,
					() -> b.run("a", "b|c", token -> { throw failure; })));
			long next = a.run("a", "b|c", token -> token);
			assertTrue(next > first);

			// A successful release whose acknowledgement was lost cannot undo
			// a durable first-login result. A repeated release will return false.
			String committed = a.run("google", "saved", token -> {
				var release = Kernel.FencedLockReleaseRequest.newBuilder()
						.setKey(RatisFirstLoginFence.key("google", "saved")).setFencingToken(token).build();
				assertTrue(assertDoesNotThrow(() -> lock.release("kernel/first-login/kernel-a", release)).getOk());
				return "created";
			});
			assertEquals("created", committed);
		}
	}

	@Test
	void sameMemberCanFinishAnInterruptedGrant(@TempDir Path disk) throws Exception {
		int port = NetUtils.getFreePort();
		var address = new InetSocketAddress("127.0.0.1", port);
		var peer = RatisFencedLock.peer("kernel-a", "127.0.0.1", port);
		var group = RaftGroup.valueOf(RatisFencedLock.GROUP_ID, peer);
		try (var fleet = new MemberPortFixture()) {
			long interrupted;
			try (var lock = RatisFencedLock.start(peer.getId(), group, disk.toFile(), fleet.kernelPort(300), address)) {
				var request = Kernel.FencedLockAcquireRequest.newBuilder()
						.setKey(RatisFirstLoginFence.key("google", "new-user")).build();
				var grant = lock.acquire("kernel/first-login/kernel-a", request);
				assertTrue(grant.getGranted());
				interrupted = grant.getFencingToken();
				// Leave the grant outstanding across a restart, before the first write.
			}
			try (var lock = RatisFencedLock.start(peer.getId(), group, disk.toFile(), fleet.kernelPort(300), address)) {
				var b = new RatisFirstLoginFence(lock, "kernel-b");
				assertThrows(StatusException.class, () -> b.run("google", "new-user", token -> fail()));
				var a = new RatisFirstLoginFence(lock, "kernel-a");
				long recovered = a.run("google", "new-user", token -> token);
				assertEquals(interrupted, recovered);
				long next = b.run("google", "new-user", token -> token);
				assertTrue(next > recovered);
			}
		}
	}

	@Test
	void refusesLaggingRestoreButAcceptsMatchingLog(@TempDir Path disk) throws Exception {
		int port = NetUtils.getFreePort();
		var address = new InetSocketAddress("127.0.0.1", port);
		var peer = RatisFencedLock.peer("kernel-a", "127.0.0.1", port);
		var group = RaftGroup.valueOf(RatisFencedLock.GROUP_ID, peer);
		var current = java.nio.file.Files.createDirectory(disk.resolve("current"));
		var older = java.nio.file.Files.createDirectory(disk.resolve("older"));
		try (var fleet = new MemberPortFixture()) {
			long first;
			try (var lock = RatisFencedLock.start(peer.getId(), group, current.toFile(), fleet.kernelPort(300), address)) {
				first = new RatisFirstLoginFence(lock, "kernel-a").run("google", "first", token -> token);
			}
			// Copy the stopped group before the second creation.
			try (var paths = java.nio.file.Files.walk(current)) {
				for (var path : paths.toList()) {
					if (!path.equals(current)) java.nio.file.Files.copy(path, older.resolve(current.relativize(path)));
				}
			}
			long second;
			try (var lock = RatisFencedLock.start(peer.getId(), group, current.toFile(), fleet.kernelPort(300), address, first)) {
				second = new RatisFirstLoginFence(lock, "kernel-a").run("google", "second", token -> token);
				assertTrue(second > first);
			}
			var refusal = assertThrows(java.io.IOException.class, () -> {
				try (var ignored = RatisFencedLock.start(peer.getId(), group, older.toFile(), fleet.kernelPort(300), address, second)) {
					fail("older log admitted alongside a newer identity snapshot");
				}
			});
			assertTrue(refusal.getMessage().contains("behind the first sign-in fence"));
			try (var lock = RatisFencedLock.start(peer.getId(), group, current.toFile(), fleet.kernelPort(300), address, second)) {
				long third = new RatisFirstLoginFence(lock, "kernel-a").run("google", "third", token -> token);
				assertTrue(third > second);
			}
		}
	}
}
