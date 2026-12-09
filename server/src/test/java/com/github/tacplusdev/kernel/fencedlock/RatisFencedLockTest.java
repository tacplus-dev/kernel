// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.fencedlock;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tacplusdev.kernel.model.chassis.memberport.MemberPort;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.apache.ratis.RaftConfigKeys;
import org.apache.ratis.protocol.RaftGroup;
import org.apache.ratis.protocol.RaftPeer;
import org.apache.ratis.protocol.RaftPeerId;
import org.apache.ratis.util.NetUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Exercises kernel's FencedLock against a real, running three-peer Apache Ratis
 * group on loopback — not a stub. Every assertion here is about what the
 * replicated state machine actually decided after the operation was committed
 * to the Raft log.
 *
 * <p>The peers talk over kernel's member-port transport (kernel#42): each has
 * its own generated {@link MemberPort} on 127.0.0.1, a serving certificate the
 * test CA issued for {@code spiffe://test.local/system/services/kernel}, and
 * {@code member:kernel} tokens signed by the one test key every port's JWKS
 * lookup serves ({@link MemberPortFixture}).
 */
class RatisFencedLockTest {

	private static final int PEERS = 3;

	/** Member tokens' lifetime here: production's MEMBER_TOKEN_MAX_TTL_SECONDS. */
	private static final long TOKEN_TTL_SECONDS = 300;

	/**
	 * How long startPeers waits for a cold group to commit its first write: well
	 * above one election, which split votes can stretch past the client's own
	 * retry budget (#45).
	 */
	private static final long LEADER_DEADLINE_SECONDS = 30;

	private final List<RatisFencedLock> nodes = new ArrayList<>();

	@TempDir
	Path storageRoot;

	private RaftGroup group;
	private RatisFencedLock lock;
	private MemberPortFixture fleet;
	/** The member tokens' lifetime of the peers startPeers brings up. */
	private long tokenTtlSeconds = TOKEN_TTL_SECONDS;

	@BeforeEach
	void startCluster() throws Exception {
		fleet = new MemberPortFixture();
		final List<RaftPeer> peers = new ArrayList<>(PEERS);
		for (int i = 0; i < PEERS; i++) {
			int port = NetUtils.getFreePort();
			peers.add(RatisFencedLock.peer("127.0.0.1:" + port, "127.0.0.1", port));
		}
		group = RaftGroup.valueOf(RatisFencedLock.GROUP_ID, peers);
		startPeers();
	}

	/** startPeers brings every peer up against its own (persistent) storage dir. */
	private void startPeers() throws Exception {
		for (RaftPeer peer : group.getPeers()) {
			File storage = storageRoot.resolve(peer.getId().toString().replace(':', '-')).toFile();
			nodes.add(RatisFencedLock.start(RaftPeerId.valueOf(peer.getId().toString()), group, storage,
					fleet.kernelPort(tokenTtlSeconds), memberAddress(peer)));
		}
		// Any peer's client routes to the leader; use the first.
		lock = nodes.get(0);
		awaitLeader();
	}

	/**
	 * awaitLeader returns once the group has a leader that commits a write, so a
	 * test measures the lock and not how fast a cold group elects. The probe key
	 * is released again, leaving no hold behind; its log entries only raise the
	 * tokens later grants carry, which every assertion here compares relatively.
	 */
	private void awaitLeader() throws Exception {
		final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(LEADER_DEADLINE_SECONDS);
		IOException last = null;
		while (System.nanoTime() < deadline) {
			try {
				Kernel.FencedLockAcquireResponse probe = acquire("test/leader-ready", "setup");
				assertTrue(probe.getGranted(), "the setup probe key must be free");
				assertTrue(release("test/leader-ready", "setup", probe.getFencingToken()).getOk(),
						"the setup probe must release its own token");
				return;
			} catch (IOException e) {
				// No leader served it within the client's retry budget; try again.
				last = e;
			}
		}
		throw new AssertionError("no leader within " + LEADER_DEADLINE_SECONDS + " s: the group committed no write",
				last);
	}

	@AfterEach
	void stopCluster() {
		stopPeers();
		fleet.close();
	}

	/** memberAddress is where a peer's member port listens: its address in the group. */
	private static InetSocketAddress memberAddress(RaftPeer peer) {
		return NetUtils.createSocketAddr(peer.getAddress());
	}

	private void stopPeers() {
		for (RatisFencedLock node : nodes) {
			try {
				node.close();
			} catch (Exception e) {
				// A peer that is already down must not mask the test result.
			}
		}
		nodes.clear();
	}

	/**
	 * The holder is the identity kernel verified for the RPC, which is why it is
	 * a separate argument here rather than a request field: the request's
	 * holder_id is client-supplied and the lock does not trust it.
	 */
	private Kernel.FencedLockAcquireResponse acquire(String key, String holder) throws Exception {
		return lock.acquire(holder, Kernel.FencedLockAcquireRequest.newBuilder()
				.setKey(key).setHolderId(holder).build());
	}

	private Kernel.FencedLockReleaseResponse release(String key, String holder, long token) throws Exception {
		return lock.release(holder, Kernel.FencedLockReleaseRequest.newBuilder()
				.setKey(key).setFencingToken(token).build());
	}

	@Test
	void firstAcquireGrantsAndSecondHolderIsRefused() throws Exception {
		Kernel.FencedLockAcquireResponse first = acquire("workspace/a", "holder-1");
		assertTrue(first.getGranted(), "an unheld key must grant");
		assertTrue(first.getFencingToken() > 0, "a granted acquire must carry a fencing token");

		Kernel.FencedLockAcquireResponse second = acquire("workspace/a", "holder-2");
		assertFalse(second.getGranted(), "a held key must not grant to a different holder");
		assertEquals(0, second.getFencingToken(), "a refused acquire must carry no token");
	}

	@Test
	void twoConcurrentAcquiresForTheSameKeyGrantExactlyOne() throws Exception {
		final int contenders = 8;
		final CyclicBarrier startLine = new CyclicBarrier(contenders);
		final ExecutorService pool = Executors.newFixedThreadPool(contenders);
		try {
			final List<Callable<Kernel.FencedLockAcquireResponse>> calls = new ArrayList<>();
			for (int i = 0; i < contenders; i++) {
				final String holder = "holder-" + i;
				calls.add(() -> {
					startLine.await(30, TimeUnit.SECONDS);
					return acquire("workspace/contended", holder);
				});
			}
			int granted = 0;
			long grantedToken = 0;
			for (Future<Kernel.FencedLockAcquireResponse> future : pool.invokeAll(calls)) {
				Kernel.FencedLockAcquireResponse response = future.get(60, TimeUnit.SECONDS);
				if (response.getGranted()) {
					granted++;
					grantedToken = response.getFencingToken();
				} else {
					assertEquals(0, response.getFencingToken());
				}
			}
			assertEquals(1, granted, contenders + " simultaneous acquires must produce exactly one grant");
			assertTrue(grantedToken > 0);
		} finally {
			pool.shutdownNow();
		}
	}

	@Test
	void releaseThenReacquireGrantsAStrictlyHigherToken() throws Exception {
		Kernel.FencedLockAcquireResponse first = acquire("workspace/b", "holder-1");
		assertTrue(first.getGranted());

		assertTrue(release("workspace/b", "holder-1", first.getFencingToken()).getOk(),
				"the holder's own token must release");

		Kernel.FencedLockAcquireResponse second = acquire("workspace/b", "holder-2");
		assertTrue(second.getGranted(), "a released key must grant to the next contender");
		assertTrue(second.getFencingToken() > first.getFencingToken(),
				"the new token (" + second.getFencingToken() + ") must exceed the old one ("
						+ first.getFencingToken() + "): a fencing token that can repeat fences nothing");
	}

	@Test
	void aStaleFencingTokenIsDistinguishableFromTheCurrentOne() throws Exception {
		Kernel.FencedLockAcquireResponse stale = acquire("workspace/c", "holder-1");
		assertTrue(stale.getGranted());
		assertTrue(release("workspace/c", "holder-1", stale.getFencingToken()).getOk());

		Kernel.FencedLockAcquireResponse current = acquire("workspace/c", "holder-2");
		assertTrue(current.getGranted());

		// This is the property a resource owner relies on: the stale holder's
		// token is strictly below the live one, so a write carrying it is
		// rejectable without asking kernel anything.
		assertTrue(stale.getFencingToken() < current.getFencingToken());

		// And the stale holder cannot unlock the live one.
		assertFalse(release("workspace/c", "holder-1", stale.getFencingToken()).getOk(),
				"a stale token must not release the current holder");
		assertFalse(acquire("workspace/c", "holder-3").getGranted(),
				"the live holder must still hold the lock after a stale release attempt");
	}

	@Test
	void reacquireBySameHolderIsIdempotentAndKeepsItsToken() throws Exception {
		Kernel.FencedLockAcquireResponse first = acquire("workspace/d", "holder-1");
		assertTrue(first.getGranted());

		Kernel.FencedLockAcquireResponse again = acquire("workspace/d", "holder-1");
		assertTrue(again.getGranted(), "a holder re-asking for a lock it holds must not be refused");
		assertEquals(first.getFencingToken(), again.getFencingToken(),
				"a retried acquire must not move the token under a resource owner that already saw it");
	}

	@Test
	void distinctKeysDoNotContend() throws Exception {
		Kernel.FencedLockAcquireResponse a = acquire("workspace/e", "holder-1");
		Kernel.FencedLockAcquireResponse b = acquire("workspace/f", "holder-2");
		assertTrue(a.getGranted());
		assertTrue(b.getGranted());
		assertTrue(b.getFencingToken() > a.getFencingToken(),
				"tokens are global Raft log indexes, so a later grant on any key is higher");
	}

	@Test
	void releasingAnUnheldKeyReportsNotOk() throws Exception {
		assertFalse(release("workspace/never-held", "holder-1", 1).getOk());
	}

	/**
	 * The fencing token is a Raft log index: monotonic, small, and therefore
	 * guessable by anyone who has ever held any lock. Holding the right number
	 * must not be enough — only the recorded holder can release.
	 */
	@Test
	void aDifferentHolderCannotReleaseWithTheCurrentHoldersToken() throws Exception {
		Kernel.FencedLockAcquireResponse held = acquire("workspace/g", "holder-1");
		assertTrue(held.getGranted());

		assertFalse(release("workspace/g", "holder-2", held.getFencingToken()).getOk(),
				"a caller that is not the holder must not release, even with the holder's token");
		assertFalse(acquire("workspace/g", "holder-2").getGranted(),
				"the hold must survive the attempt");
		assertTrue(release("workspace/g", "holder-1", held.getFencingToken()).getOk(),
				"the real holder must still be able to release");
	}

	/**
	 * Tokens must not restart from zero. This is the property that picking the
	 * Raft log index buys: the log is durable, so a whole-cluster restart resumes
	 * numbering above every token any resource owner has already seen. A counter
	 * held only in memory would hand out a token a stale holder still carries.
	 */
	@Test
	void tokensStayMonotonicAcrossAWholeClusterRestart() throws Exception {
		Kernel.FencedLockAcquireResponse held = acquire("workspace/durable", "holder-1");
		assertTrue(held.getGranted());
		Kernel.FencedLockAcquireResponse other = acquire("workspace/other", "holder-2");
		assertTrue(other.getGranted());

		stopPeers();
		startPeers();

		// The hold survived the restart: a different holder is still refused.
		assertFalse(acquire("workspace/durable", "holder-9").getGranted(),
				"a hold committed to the Raft log must survive a restart");
		// And the next grant is above every token issued before the restart.
		assertTrue(release("workspace/other", "holder-2", other.getFencingToken()).getOk());
		Kernel.FencedLockAcquireResponse afterRestart = acquire("workspace/other", "holder-3");
		assertTrue(afterRestart.getGranted());
		assertTrue(afterRestart.getFencingToken() > other.getFencingToken(),
				"post-restart token (" + afterRestart.getFencingToken() + ") must exceed the pre-restart one ("
						+ other.getFencingToken() + ")");
		assertTrue(afterRestart.getFencingToken() > held.getFencingToken());
	}

	/**
	 * A state machine that never snapshots gives Ratis no purge point, so the log
	 * grows for the life of the cluster and every restart replays it from index 0.
	 * This asserts the snapshot is really written and really read back: the file
	 * exists on disk after the peers stop, and the holds it recorded are in force
	 * again after they start.
	 */
	@Test
	void holdsSurviveARestartThroughTheSnapshotOnDisk() throws Exception {
		Kernel.FencedLockAcquireResponse held = acquire("workspace/snapshotted", "holder-1");
		assertTrue(held.getGranted());

		stopPeers();

		List<Path> snapshots = snapshotFiles();
		assertFalse(snapshots.isEmpty(),
				"no snapshot was written under " + storageRoot + ": the log has no purge point");

		startPeers();

		assertFalse(acquire("workspace/snapshotted", "holder-2").getGranted(),
				"a hold recorded in the snapshot must still be in force after the restart");
		assertTrue(release("workspace/snapshotted", "holder-1", held.getFencingToken()).getOk(),
				"the snapshot must restore the holder identity and the token it was granted");
	}

	/** Every Ratis state-machine snapshot file below the test's storage root. */
	private List<Path> snapshotFiles() throws Exception {
		try (java.util.stream.Stream<Path> walk = java.nio.file.Files.walk(storageRoot)) {
			return walk.filter(p -> p.getFileName().toString().startsWith("snapshot.")).toList();
		}
	}

	// ---- The member-port transport (kernel#42) ----

	/** The peer that leads the group now. */
	private RatisFencedLock leader() throws Exception {
		final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(LEADER_DEADLINE_SECONDS);
		while (System.nanoTime() < deadline) {
			for (RatisFencedLock node : nodes) {
				if (node.isLeader()) {
					return node;
				}
			}
			Thread.sleep(50);
		}
		throw new AssertionError("no leader within " + LEADER_DEADLINE_SECONDS + " s");
	}

	/**
	 * The issue's first test: over the member port the group grants, elects a
	 * new leader and grants again when the leader goes away, and fences the
	 * holder whose token a later grant superseded.
	 */
	@Test
	void overTheMemberPortItGrantsReGrantsOnLeaderLossAndFencesAStaleHolder() throws Exception {
		Kernel.FencedLockAcquireResponse held = acquire("workspace/failover", "holder-1");
		assertTrue(held.getGranted(), "the group grants over the member port");

		RatisFencedLock gone = leader();
		gone.close();
		nodes.remove(gone);
		lock = nodes.get(0);

		// The hold was committed, so it survives the leader: a contender is refused
		// by whichever peer the remaining two elect.
		assertFalse(acquireOnceElected("workspace/failover", "holder-2").getGranted(),
				"a hold committed before the leader went away must survive it");
		assertTrue(release("workspace/failover", "holder-1", held.getFencingToken()).getOk(),
				"the holder releases through the new leader");
		Kernel.FencedLockAcquireResponse regranted = acquire("workspace/failover", "holder-2");
		assertTrue(regranted.getGranted(), "the new leader re-grants the released key");
		assertTrue(regranted.getFencingToken() > held.getFencingToken(),
				"the re-grant's token (" + regranted.getFencingToken() + ") exceeds the old one ("
						+ held.getFencingToken() + ")");

		assertFalse(release("workspace/failover", "holder-1", held.getFencingToken()).getOk(),
				"the stale holder's old token must not release the re-granted lock");
		assertFalse(acquire("workspace/failover", "holder-3").getGranted(),
				"the re-granted hold stands after the stale release");
	}

	/** acquireOnceElected retries an acquire until the remaining peers have a leader. */
	private Kernel.FencedLockAcquireResponse acquireOnceElected(String key, String holder) throws Exception {
		final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(LEADER_DEADLINE_SECONDS);
		IOException last = null;
		while (System.nanoTime() < deadline) {
			try {
				return acquire(key, holder);
			} catch (IOException e) {
				last = e;
			}
		}
		throw new AssertionError("the remaining peers elected no leader within " + LEADER_DEADLINE_SECONDS + " s", last);
	}

	/**
	 * The issue's second test: a member port without a valid member:kernel token
	 * (another audience, a key kernel never published, another service's
	 * identity, an expired token) opens no session to a peer, and the group is
	 * untouched: it still serves locks, and its peers are the three it had.
	 */
	@Test
	void aPeerWithoutAValidMemberTokenIsRefusedAndTheGroupIsUntouched() throws Exception {
		final InetSocketAddress member = memberAddress(group.getPeers().iterator().next());
		final var serving = fleet.servingChain(MemberPortFixture.KERNEL_ID);
		final List<MemberPort.TokenSource> refused = List.of(
				fleet.tokens(MemberPortFixture.KERNEL_ID, MemberPort.audienceFor("stratum"), 300, false),
				fleet.tokens(MemberPortFixture.KERNEL_ID, MemberPortFixture.KERNEL_AUDIENCE, 300, true),
				fleet.tokens("spiffe://test.local/system/services/stratum", MemberPortFixture.KERNEL_AUDIENCE, 300, false),
				fleet.tokens(MemberPortFixture.KERNEL_ID, MemberPortFixture.KERNEL_AUDIENCE, -60, false));
		final int servedBefore = sessionsServed();
		for (MemberPort.TokenSource minter : refused) {
			try (MemberPort stranger = fleet.port(serving, minter)) {
				assertThrows(IOException.class, () -> stranger.open(member),
						"a member port without a valid member:kernel token must open no session");
			}
		}
		assertEquals(servedBefore, sessionsServed(), "no refused session reached a Raft server");

		Kernel.FencedLockAcquireResponse after = acquire("workspace/after-refusals", "holder-1");
		assertTrue(after.getGranted(), "the group still serves locks");
		for (RatisFencedLock node : nodes) {
			final var peers = node.server().getDivision(RatisFencedLock.GROUP_ID).getGroup().getPeers();
			assertEquals(PEERS, peers.size(), "the group's peers are the three it started with");
			for (RaftPeer p : peers) {
				assertTrue(group.getPeer(p.getId()) != null, "a peer the group never had: " + p);
			}
		}
	}

	/**
	 * A kernel whose certificate does not chain to the fleet bundle is not
	 * dialled into: the opener refuses the receiver, whatever its token.
	 */
	@Test
	void aMemberWhoseCertificateIsNotTheFleetsIsRefused() throws Exception {
		final int port = NetUtils.getFreePort();
		try (MemberPort impostor = fleet.port(fleet.servingChainFromAnotherCa(MemberPortFixture.KERNEL_ID),
				fleet.kernelTokens(300))) {
			impostor.listen(new InetSocketAddress("127.0.0.1", port), MemberPort.ByteSession::close);
			assertThrows(IOException.class, () -> nodes.get(0).memberPort().open(
					new InetSocketAddress("127.0.0.1", port)),
					"a receiver whose certificate the fleet CA did not issue must not be admitted");
		}
	}

	/**
	 * The issue's third test, at runtime: the transport is the member port's and
	 * nothing listens on the retired ratis_listener port. Kernel's default
	 * ratis_listener (5002) is checked free before the group starts (skipped
	 * when something else on this machine holds it) and refused after.
	 */
	@Test
	void nothingListensOnTheRetiredRatisPort() throws Exception {
		final int ratisPort = Helpers.configDefaults(Kernel.Config.getDefaultInstance()).build().getRatisListener().getPort();
		stopPeers();
		Assumptions.assumeFalse(accepts(ratisPort), "port " + ratisPort + " is in use on this machine already");
		startPeers();
		assertFalse(accepts(ratisPort), "nothing may listen on the retired ratis_listener port " + ratisPort);
		for (RatisFencedLock node : nodes) {
			assertTrue(node.server().getFactory().getRpcType() instanceof MemberPortRpcType,
					"the running server's transport is the member port's, not " + node.server().getFactory().getRpcType());
		}
	}

	private static boolean accepts(int port) {
		try (Socket s = new Socket()) {
			s.connect(new InetSocketAddress("127.0.0.1", port), 1000);
			return true;
		} catch (ConnectException e) {
			return false;
		} catch (IOException e) {
			return false;
		}
	}

	/**
	 * The issue's third test, at the source: RatisFencedLock configures the
	 * member-port RpcType and references neither Ratis's gRPC transport
	 * (SupportedRpcType.GRPC, GrpcConfigKeys) nor its Netty one, which are not
	 * even on the classpath any more.
	 */
	@Test
	void theTransportIsTheMemberPortsAndRatisGrpcIsGone() throws Exception {
		assertTrue(RaftConfigKeys.Rpc.type(RatisFencedLock.properties(storageRoot.toFile()), s -> {})
				instanceof MemberPortRpcType, "RaftConfigKeys.Rpc.type must be kernel's MemberPortRpcType");
		final String constantPool;
		try (InputStream in = RatisFencedLock.class.getResourceAsStream("RatisFencedLock.class")) {
			constantPool = new String(in.readAllBytes(), StandardCharsets.ISO_8859_1);
		}
		for (String banned : List.of("org/apache/ratis/rpc/SupportedRpcType", "org/apache/ratis/grpc/",
				"GrpcConfigKeys", "org/apache/ratis/netty/")) {
			assertFalse(constantPool.contains(banned), "RatisFencedLock references " + banned);
		}
		assertThrows(ClassNotFoundException.class, () -> Class.forName("org.apache.ratis.grpc.GrpcFactory"),
				"ratis-grpc must not be on the classpath: nothing uses it since #42");
	}

	/**
	 * Raft sees no reset across token rotations: with member tokens living 4 s,
	 * a lock loop of 10 s crosses at least two rotations of every session, and
	 * every operation succeeds with no session opened after the warm-up (a
	 * rotation that dropped a session would make Ratis open a new one).
	 */
	@Test
	void bytesCrossTokenRotationsWithoutARaftReset() throws Exception {
		stopPeers();
		tokenTtlSeconds = 4;
		startPeers();
		// Warm-up: every peer's sessions (votes, appends, the client's) are open.
		for (int i = 0; i < 20; i++) {
			Kernel.FencedLockAcquireResponse r = acquire("workspace/warm", "holder-1");
			assertTrue(r.getGranted());
			assertTrue(release("workspace/warm", "holder-1", r.getFencingToken()).getOk());
		}
		final int mintsBefore = fleet.mints.get();
		final int servedBefore = sessionsServed();
		final long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
		long last = 0;
		int ops = 0;
		while (System.nanoTime() < end) {
			Kernel.FencedLockAcquireResponse r = acquire("workspace/rotating", "holder-1");
			assertTrue(r.getGranted(), "an acquire failed mid-rotation");
			assertTrue(r.getFencingToken() > last, "tokens stay monotonic across rotations");
			last = r.getFencingToken();
			assertTrue(release("workspace/rotating", "holder-1", r.getFencingToken()).getOk(),
					"a release failed mid-rotation");
			ops++;
			Thread.sleep(20);
		}
		assertTrue(ops > 20, "the loop ran: " + ops + " operations");
		assertTrue(fleet.mints.get() > mintsBefore, "the member ports rotated onto new tokens");
		assertEquals(servedBefore, sessionsServed(),
				"no Raft session was opened during the rotations: Raft saw no reset");
	}

	/** Sessions every running peer's Raft server has been handed, in total. */
	private int sessionsServed() throws Exception {
		int n = 0;
		for (RatisFencedLock node : nodes) {
			n += ((MemberPortServerRpc) node.server().getServerRpc()).sessionsServed();
		}
		return n;
	}
}
