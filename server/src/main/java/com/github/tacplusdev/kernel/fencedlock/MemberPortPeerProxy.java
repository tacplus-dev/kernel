// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.fencedlock;

import com.github.tacplusdev.kernel.model.chassis.memberport.MemberPort;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;

import org.apache.ratis.conf.RaftProperties;
import org.apache.ratis.client.RaftClientConfigKeys;
import org.apache.ratis.proto.RaftProtos.RaftRpcRequestProto;
import org.apache.ratis.proto.netty.NettyProtos.RaftNettyServerReplyProto;
import org.apache.ratis.proto.netty.NettyProtos.RaftNettyServerRequestProto;
import org.apache.ratis.protocol.RaftPeer;
import org.apache.ratis.protocol.exceptions.AlreadyClosedException;
import org.apache.ratis.protocol.exceptions.TimeoutIOException;
import org.apache.ratis.util.NetUtils;
import org.apache.ratis.util.PeerProxyMap;
import org.apache.ratis.util.TimeDuration;

/**
 * MemberPortPeerProxy reaches one Raft peer over the member port: a small pool
 * of byte sessions to the peer's member port, each carrying ONE request at a
 * time (write the request, read its reply), so a reply never needs matching to
 * its request and a session that fails takes down only the call it carried.
 *
 * <p>Ratis calls a peer from several threads at once (the leader's log
 * appender, an election, the FencedLock client's requests), and a request can
 * block on the peer for as long as a commit takes. A call that finds no idle
 * session opens a new one, so no call waits behind another; at most
 * {@link #MAX_IDLE} sessions are kept for reuse when the burst is over.
 *
 * <p>The peer's address is resolved again at every open, so a peer that comes
 * back on a new address (a rescheduled pod) is reached at the new one.
 */
final class MemberPortPeerProxy implements Closeable {

	/** Idle sessions kept per peer; more are opened under load and closed after it. */
	static final int MAX_IDLE = 4;

	private final RaftPeer peer;
	private final MemberPort port;
	private final ScheduledExecutorService timers;
	private final TimeDuration requestTimeout;
	private final ReentrantLock lock = new ReentrantLock();
	/** Guarded by lock. */
	private final ArrayDeque<MemberPort.ByteSession> idle = new ArrayDeque<>();
	/** Every session open now, idle or carrying a call: close() drops them all. */
	private final Set<MemberPort.ByteSession> open = ConcurrentHashMap.newKeySet();
	private final AtomicBoolean closed = new AtomicBoolean();

	MemberPortPeerProxy(RaftPeer peer, MemberPort port, ScheduledExecutorService timers, RaftProperties properties) {
		this.peer = peer;
		this.port = port;
		this.timers = timers;
		this.requestTimeout = RaftClientConfigKeys.Rpc.requestTimeout(properties);
	}

	/** peerMap is a PeerProxyMap whose proxies are this class, over one member port. */
	static PeerProxyMap<MemberPortPeerProxy> peerMap(String name, MemberPort port,
			ScheduledExecutorService timers, RaftProperties properties) {
		return new PeerProxyMap<>(name, peer -> new MemberPortPeerProxy(peer, port, timers, properties));
	}

	/**
	 * send carries one request to the peer and returns its reply. A reply that
	 * reports an exception is thrown as that exception; a call that takes longer
	 * than Ratis's request timeout (plus the request's own) drops its session
	 * and fails with a TimeoutIOException.
	 */
	RaftNettyServerReplyProto send(RaftRpcRequestProto request, RaftNettyServerRequestProto proto) throws IOException {
		final TimeDuration timeout = requestTimeout.add(request.getTimeoutMs(), TimeUnit.MILLISECONDS);
		final MemberPort.ByteSession session = borrow();
		final AtomicBoolean timedOut = new AtomicBoolean();
		final ScheduledFuture<?> deadline;
		try {
			deadline = timers.schedule(() -> {
				timedOut.set(true);
				session.close();
			}, timeout.toLong(TimeUnit.MILLISECONDS), TimeUnit.MILLISECONDS);
		} catch (RejectedExecutionException e) {
			discard(session);
			throw new AlreadyClosedException("member port: the proxy to " + peer.getId() + " is closed");
		}
		final RaftNettyServerReplyProto reply;
		try {
			// trace: unrelated: Raft's own messages between kernel peers (replication,
			// elections, and the Raft client's call to the leader) are not traced per
			// message for now: the roadmap's network-layer decision (fenced-lock-
			// consensus.md, option 1) leaves a typed, per-message-traced transport
			// for later. A FencedLock RPC's hop is published by its wrapper.
			final OutputStream out = session.getOutputStream();
			proto.writeDelimitedTo(out);
			out.flush();
			final InputStream in = session.getInputStream();
			reply = RaftNettyServerReplyProto.parseDelimitedFrom(in);
			if (reply == null) {
				throw new IOException("member port: " + peer.getId() + " ended the session before replying");
			}
		} catch (IOException e) {
			discard(session);
			if (timedOut.get()) {
				throw new TimeoutIOException("member port: " + peer.getId() + " did not reply to call #"
						+ request.getCallId() + " within " + timeout, e);
			}
			throw e;
		} catch (RuntimeException e) {
			discard(session);
			throw e;
		} finally {
			deadline.cancel(false);
		}
		if (timedOut.get()) {
			// The reply raced the deadline, which already dropped the session.
			discard(session);
			throw new TimeoutIOException("member port: " + peer.getId() + " did not reply to call #"
					+ request.getCallId() + " within " + timeout);
		}
		giveBack(session);
		if (reply.getRaftNettyServerReplyCase() == RaftNettyServerReplyProto.RaftNettyServerReplyCase.EXCEPTIONREPLY) {
			throw RaftEnvelope.toIOException(reply.getExceptionReply());
		}
		return reply;
	}

	private MemberPort.ByteSession borrow() throws IOException {
		lock.lock();
		try {
			final MemberPort.ByteSession s = idle.pollFirst();
			if (s != null) {
				return s;
			}
		} finally {
			lock.unlock();
		}
		if (closed.get()) {
			throw new AlreadyClosedException("member port: the proxy to " + peer.getId() + " is closed");
		}
		final InetSocketAddress remote = NetUtils.createSocketAddr(peer.getAddress());
		final MemberPort.ByteSession s = port.open(remote);
		open.add(s);
		if (closed.get()) {
			discard(s);
			throw new AlreadyClosedException("member port: the proxy to " + peer.getId() + " is closed");
		}
		return s;
	}

	private void giveBack(MemberPort.ByteSession s) {
		lock.lock();
		try {
			if (!closed.get() && idle.size() < MAX_IDLE) {
				idle.addFirst(s);
				return;
			}
		} finally {
			lock.unlock();
		}
		discard(s);
	}

	private void discard(MemberPort.ByteSession s) {
		open.remove(s);
		s.close();
	}

	@Override
	public void close() {
		if (!closed.compareAndSet(false, true)) {
			return;
		}
		lock.lock();
		try {
			idle.clear();
		} finally {
			lock.unlock();
		}
		final List<MemberPort.ByteSession> all = new ArrayList<>(open);
		open.clear();
		for (MemberPort.ByteSession s : all) {
			s.close();
		}
	}

	@Override
	public String toString() {
		return "MemberPortPeerProxy(" + peer.getId() + "@" + peer.getAddress() + ")";
	}
}
