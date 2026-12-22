// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tacplusdev.kernel.fencedlock.MemberPortFixture;
import com.github.tacplusdev.kernel.fencedlock.RatisFencedLock;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;

import java.net.InetSocketAddress;
import java.nio.file.Path;

import org.apache.ratis.protocol.RaftGroup;
import org.apache.ratis.protocol.RaftPeer;
import org.apache.ratis.protocol.RaftPeerId;
import org.apache.ratis.util.NetUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Drives the s2s handler kernel actually registers, against a real single-peer
 * Ratis group — the same path a calling service reaches over gRPC, minus the
 * transport. The peer's Raft traffic rides its member port (kernel#42), as in
 * production. Multi-peer replication is covered by
 * {@code RatisFencedLockTest}; what this pins is that the handler returns the
 * state machine's answer unaltered (including the two "no" answers that are
 * ordinary replies rather than errors), and that the holder it records and
 * enforces is the verified caller rather than anything the request stated.
 */
class FencedLockServiceImplTest {

	private static final Caller ALICE = caller("spiffe://schematic/ns/alice/sa/alice");
	private static final Caller MALLORY = caller("spiffe://schematic/ns/mallory/sa/mallory");

	/** A Caller built the way the generated wrapper builds one: from a verified token payload. */
	private static Caller caller(String subject) {
		return instance(subject, "11111111-1111-4111-8111-111111111111", "pod-a", "token-a");
	}

	private static Caller instance(String subject, String id, String pod, String jti) {
		return new Caller("""
				{"sub":"%s","instance_id":"%s","pod_name":"%s","jti":"%s"}
				""".formatted(subject, id, pod, jti), "request-" + jti);
	}

	@TempDir
	Path storage;

	private RatisFencedLock lock;
	private FencedLockServiceImpl service;
	private MemberPortFixture fleet;

	@BeforeEach
	void start() throws Exception {
		int port = NetUtils.getFreePort();
		RaftPeer peer = RatisFencedLock.peer("127.0.0.1:" + port, "127.0.0.1", port);
		RaftGroup group = RaftGroup.valueOf(RatisFencedLock.GROUP_ID, peer);
		fleet = new MemberPortFixture();
		lock = RatisFencedLock.start(RaftPeerId.valueOf(peer.getId().toString()), group, storage.toFile(),
				fleet.kernelPort(300), new InetSocketAddress("127.0.0.1", port));
		service = new FencedLockServiceImpl(lock);
	}

	@AfterEach
	void stop() throws Exception {
		lock.close();
		fleet.close();
	}

	private Kernel.FencedLockAcquireResponse acquire(Caller caller, String key, String statedHolder) throws Exception {
		return service.acquire(caller, Kernel.FencedLockAcquireRequest.newBuilder()
				.setKey(key).setHolderId(statedHolder).build());
	}

	private Kernel.FencedLockReleaseResponse release(Caller caller, String key, long token) throws Exception {
		return service.release(caller, Kernel.FencedLockReleaseRequest.newBuilder()
				.setKey(key).setFencingToken(token).build());
	}

	@Test
	void handlerServesAcquireAndReleaseAndReportsRefusalsAsReplies() throws Exception {
		Kernel.FencedLockAcquireResponse granted = acquire(ALICE, "k", "h1");
		assertTrue(granted.getGranted());
		assertTrue(granted.getFencingToken() > 0);

		// A contender is refused with a reply, not an exception.
		Kernel.FencedLockAcquireResponse refused = acquire(MALLORY, "k", "h2");
		assertFalse(refused.getGranted());

		// A stale token is refused with a reply, not an exception.
		Kernel.FencedLockReleaseResponse stale = release(ALICE, "k", granted.getFencingToken() - 1);
		assertFalse(stale.getOk());

		Kernel.FencedLockReleaseResponse released = release(ALICE, "k", granted.getFencingToken());
		assertTrue(released.getOk());

		Kernel.FencedLockAcquireResponse next = acquire(MALLORY, "k", "h2");
		assertTrue(next.getGranted());
		assertTrue(next.getFencingToken() > granted.getFencingToken());
	}

	/**
	 * The request's holder_id is not an identity. Alice acquiring while claiming
	 * to be Mallory holds the lock as Alice — so Mallory is still refused, and
	 * Alice can still release with her own identity.
	 */
	@Test
	void statedHolderIdInTheRequestIsIgnoredInFavourOfTheVerifiedCaller() throws Exception {
		Kernel.FencedLockAcquireResponse held = acquire(ALICE, "spoof/acquire", MALLORY.getSubject());
		assertTrue(held.getGranted());

		assertFalse(acquire(MALLORY, "spoof/acquire", MALLORY.getSubject()).getGranted(),
				"a caller must not reach a lock by putting its own id in someone else's acquire");

		assertTrue(release(ALICE, "spoof/acquire", held.getFencingToken()).getOk(),
				"the verified holder must still be able to release its own lock");
	}

	/**
	 * The fencing token is a Raft log index — small, monotonic and therefore
	 * guessable — so knowing it must not be enough to unlock somebody else's key.
	 */
	@Test
	void anotherCallerCannotReleaseALockItDoesNotHoldEvenWithTheRightToken() throws Exception {
		Kernel.FencedLockAcquireResponse held = acquire(ALICE, "steal/release", ALICE.getSubject());
		assertTrue(held.getGranted());

		assertFalse(release(MALLORY, "steal/release", held.getFencingToken()).getOk(),
				"a caller that does not hold the lock must not release it");

		// The hold really is intact: Mallory still cannot take the key, and the
		// real holder's own release still works.
		assertFalse(acquire(MALLORY, "steal/release", MALLORY.getSubject()).getGranted());
		assertTrue(release(ALICE, "steal/release", held.getFencingToken()).getOk());
	}

	/**
	 * Reacquire is idempotent for the same verified caller, which is what a
	 * retried Acquire depends on — and the identity it matches on is the token's,
	 * not the field's.
	 */
	@Test
	void sameCallerReacquiringKeepsItsTokenRegardlessOfTheStatedHolder() throws Exception {
		Kernel.FencedLockAcquireResponse first = acquire(ALICE, "retry/key", "label-a");
		assertTrue(first.getGranted());

		Kernel.FencedLockAcquireResponse again = acquire(ALICE, "retry/key", "label-b");
		assertTrue(again.getGranted());
		assertEquals(first.getFencingToken(), again.getFencingToken());
	}

	@Test
	void onlyTheSameServiceInstanceCanRecoverAndReleaseItsGrant() throws Exception {
		String subject = ALICE.getSubject();
		Caller refreshed = instance(subject, "11111111-1111-4111-8111-111111111111", "pod-a", "token-new");
		Caller replica = instance(subject, "22222222-2222-4222-8222-222222222222", "pod-b", "token-b");
		Caller restarted = instance(subject, "33333333-3333-4333-8333-333333333333", "pod-a", "token-c");
		String key = "tenant/job";
		var first = acquire(ALICE, key, "claimed");
		assertTrue(first.getGranted());
		long token = first.getFencingToken();
		assertEquals(first, acquire(ALICE, key, "claimed"));
		assertEquals(first, acquire(refreshed, key, "different"));
		for (Caller contender : new Caller[] {replica, restarted}) {
			var refused = acquire(contender, key, "claimed");
			assertFalse(refused.getGranted());
			assertEquals(0, refused.getFencingToken());
			assertFalse(release(contender, key, token).getOk());
		}
		assertTrue(release(refreshed, key, token).getOk());
		var next = acquire(replica, key, "claimed");
		assertTrue(next.getGranted());
		assertTrue(next.getFencingToken() > token);
	}

	@Test
	void instanceIdentityCannotFallBackToSubjectOrRequest() {
		for (String field : new String[] {"", ",\"instance_id\":null", ",\"instance_id\":42",
				",\"instance_id\":\"\"", ",\"instance_id\":\" \""}) {
			Caller missing = new Caller("{\"sub\":\"" + ALICE.getSubject() + "\"" + field + "}", "request");
			assertThrows(ProtoException.class, () -> acquire(missing, "k", "claimed"));
			assertThrows(ProtoException.class, () -> release(missing, "k", 1));
		}
	}

	/** A call with nothing verified has no holder to record, so it is refused outright. */
	@Test
	void callWithNoVerifiedCallerIsRejected() {
		assertThrows(ProtoException.class, () -> acquire(null, "unauth", "h1"));
		assertThrows(ProtoException.class, () -> release(null, "unauth", 1));
		assertThrows(ProtoException.class, () -> acquire(caller(""), "unauth", "h1"));
	}

	@Test
	void firstLoginNamespaceIsReservedForInternalUse() throws Exception {
		String key = RatisFirstLoginFence.key("google", "new-user");
		assertThrows(ProtoException.class, () -> acquire(ALICE, key, "h1"));
		assertThrows(ProtoException.class, () -> release(ALICE, key, 1));
		assertTrue(acquire(ALICE, "kernel/first-login-other/job", "h1").getGranted());
	}
}
