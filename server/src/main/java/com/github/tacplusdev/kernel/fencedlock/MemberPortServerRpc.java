// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.fencedlock;

import com.github.tacplusdev.kernel.model.chassis.memberport.MemberPort;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.ratis.client.impl.ClientProtoUtils;
import org.apache.ratis.proto.RaftProtos.AppendEntriesReplyProto;
import org.apache.ratis.proto.RaftProtos.AppendEntriesRequestProto;
import org.apache.ratis.proto.RaftProtos.InstallSnapshotReplyProto;
import org.apache.ratis.proto.RaftProtos.InstallSnapshotRequestProto;
import org.apache.ratis.proto.RaftProtos.RaftRpcRequestProto;
import org.apache.ratis.proto.RaftProtos.RequestVoteReplyProto;
import org.apache.ratis.proto.RaftProtos.RequestVoteRequestProto;
import org.apache.ratis.proto.RaftProtos.StartLeaderElectionReplyProto;
import org.apache.ratis.proto.RaftProtos.StartLeaderElectionRequestProto;
import org.apache.ratis.proto.netty.NettyProtos.RaftNettyServerReplyProto;
import org.apache.ratis.proto.netty.NettyProtos.RaftNettyServerRequestProto;
import org.apache.ratis.protocol.RaftPeerId;
import org.apache.ratis.rpc.RpcType;
import org.apache.ratis.server.RaftServer;
import org.apache.ratis.server.RaftServerRpcWithProxy;
import org.apache.ratis.util.PeerProxyMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * MemberPortServerRpc is the Raft server's side of kernel's member-port
 * transport (kernel#42). Inbound, it serves every session the member port
 * admits on {@code member_listener} ({@link MemberPort#listen(InetSocketAddress,
 * MemberPort.SessionHandler)}): each session is a loop of one length-delimited
 * {@code RaftNettyServerRequestProto} in, its {@code RaftNettyServerReplyProto}
 * out, handled the way ratis-netty's NettyRpcService handles it. Outbound, its
 * requestVote/appendEntries/installSnapshot/startLeaderElection reach the other
 * peers through {@link MemberPortPeerProxy} sessions opened with
 * {@link MemberPort#open}.
 *
 * <p>The member port hands each session over only once it is admitted (a
 * kernel-signed member:kernel token for this service and namespace), on a
 * worker thread of its own, so one session blocked on a commit holds up no
 * other. A session the port drops (its token expired without a rotation, the
 * peer went away) fails the next read or write with an IOException; this side
 * ends that session, and the caller's side fails the one call it carried,
 * which Ratis retries like any network fault.
 */
final class MemberPortServerRpc extends RaftServerRpcWithProxy<MemberPortPeerProxy, PeerProxyMap<MemberPortPeerProxy>> {
	private static final Logger LOG = LoggerFactory.getLogger(MemberPortServerRpc.class);

	private final RaftServer server;
	private final MemberPort port;
	private final InetSocketAddress listenAddress;
	private final ScheduledExecutorService timers;
	private final Set<MemberPort.ByteSession> inbound = ConcurrentHashMap.newKeySet();
	private final AtomicBoolean closed = new AtomicBoolean();
	private volatile InetSocketAddress bound;
	/** Sessions the member port has handed this server, ever (tests: a rotation opens none). */
	private final AtomicInteger served = new AtomicInteger();

	MemberPortServerRpc(RaftServer server, MemberPort port, InetSocketAddress listenAddress) {
		this(server, port, listenAddress, Executors.newSingleThreadScheduledExecutor(daemon("raft-member-port-timer")));
	}

	private MemberPortServerRpc(RaftServer server, MemberPort port, InetSocketAddress listenAddress,
			ScheduledExecutorService timers) {
		super(server::getId, id -> MemberPortPeerProxy.peerMap(id.toString(), port, timers, server.getProperties()));
		this.server = server;
		this.port = port;
		this.listenAddress = listenAddress;
		this.timers = timers;
	}

	@Override
	public RpcType getRpcType() {
		return MemberPortRpcType.INSTANCE;
	}

	@Override
	protected void startImpl() throws IOException {
		bound = port.listen(listenAddress, this::serve);
		LOG.info("{}: Raft serves on the member port at {}", getId(), bound);
	}

	@Override
	public void closeImpl() throws IOException {
		closed.set(true);
		final List<MemberPort.ByteSession> all = new ArrayList<>(inbound);
		inbound.clear();
		for (MemberPort.ByteSession s : all) {
			s.close();
		}
		try {
			super.closeImpl();
		} finally {
			timers.shutdownNow();
		}
	}

	/** sessionsServed counts the sessions the member port has handed this server. */
	int sessionsServed() {
		return served.get();
	}

	@Override
	public InetSocketAddress getInetSocketAddress() {
		final InetSocketAddress b = bound;
		return b != null ? b : listenAddress;
	}

	/** serve runs one admitted session, on the member port's worker thread, until it ends. */
	private void serve(MemberPort.ByteSession session) {
		served.incrementAndGet();
		inbound.add(session);
		try {
			if (closed.get()) {
				return;
			}
			final InputStream in = session.getInputStream();
			final OutputStream out = session.getOutputStream();
			while (!closed.get()) {
				final RaftNettyServerRequestProto request = RaftNettyServerRequestProto.parseDelimitedFrom(in);
				if (request == null) {
					// The peer's fin: it is done with this session.
					return;
				}
				final RaftNettyServerReplyProto reply = handle(request);
				// trace: unrelated: the reply to a peer's Raft message; Raft's messages
				// are not traced per message for now (fenced-lock-consensus.md, option 1).
				reply.writeDelimitedTo(out);
				out.flush();
			}
		} catch (IOException e) {
			// A dropped session (the peer closed it, its token lapsed, the port
			// closed): the caller fails its one call and Ratis retries it.
			LOG.debug("{}: a Raft session on the member port ended: {}", getId(), e.toString());
		} catch (RuntimeException e) {
			LOG.warn("{}: dropping a Raft session on the member port: {}", getId(), e.toString());
		} finally {
			inbound.remove(session);
			session.close();
		}
	}

	/** handle answers one request, as ratis-netty's NettyRpcService.handle does. */
	RaftNettyServerReplyProto handle(RaftNettyServerRequestProto proto) {
		final RaftRpcRequestProto rpcRequest = RaftEnvelope.rpcRequest(proto);
		try {
			switch (proto.getRaftNettyServerRequestCase()) {
				case REQUESTVOTEREQUEST:
					return RaftNettyServerReplyProto.newBuilder()
							.setRequestVoteReply(server.requestVote(proto.getRequestVoteRequest()))
							.build();
				case APPENDENTRIESREQUEST:
					return RaftNettyServerReplyProto.newBuilder()
							.setAppendEntriesReply(server.appendEntries(proto.getAppendEntriesRequest()))
							.build();
				case INSTALLSNAPSHOTREQUEST:
					return RaftNettyServerReplyProto.newBuilder()
							.setInstallSnapshotReply(server.installSnapshot(proto.getInstallSnapshotRequest()))
							.build();
				case STARTLEADERELECTIONREQUEST:
					return RaftNettyServerReplyProto.newBuilder()
							.setStartLeaderElectionReply(server.startLeaderElection(proto.getStartLeaderElectionRequest()))
							.build();
				case RAFTCLIENTREQUEST:
					return clientReply(server.submitClientRequest(
							ClientProtoUtils.toRaftClientRequest(proto.getRaftClientRequest())));
				case SETCONFIGURATIONREQUEST:
					return clientReply(server.setConfiguration(
							ClientProtoUtils.toSetConfigurationRequest(proto.getSetConfigurationRequest())));
				case GROUPMANAGEMENTREQUEST:
					return clientReply(server.groupManagement(
							ClientProtoUtils.toGroupManagementRequest(proto.getGroupManagementRequest())));
				case TRANSFERLEADERSHIPREQUEST:
					return clientReply(server.transferLeadership(
							ClientProtoUtils.toTransferLeadershipRequest(proto.getTransferLeadershipRequest())));
				case SNAPSHOTMANAGEMENTREQUEST:
					return clientReply(server.snapshotManagement(
							ClientProtoUtils.toSnapshotManagementRequest(proto.getSnapshotManagementRequest())));
				case LEADERELECTIONMANAGEMENTREQUEST:
					return clientReply(server.leaderElectionManagement(
							ClientProtoUtils.toLeaderElectionManagementRequest(proto.getLeaderElectionManagementRequest())));
				case GROUPLISTREQUEST:
					return RaftNettyServerReplyProto.newBuilder()
							.setGroupListReply(ClientProtoUtils.toGroupListReplyProto(server.getGroupList(
									ClientProtoUtils.toGroupListRequest(proto.getGroupListRequest()))))
							.build();
				case GROUPINFOREQUEST:
					return RaftNettyServerReplyProto.newBuilder()
							.setGroupInfoReply(ClientProtoUtils.toGroupInfoReplyProto(server.getGroupInfo(
									ClientProtoUtils.toGroupInfoRequest(proto.getGroupInfoRequest()))))
							.build();
				default:
					throw new IllegalArgumentException("Raft envelope: unsupported request "
							+ proto.getRaftNettyServerRequestCase());
			}
		} catch (IOException e) {
			return RaftEnvelope.exceptionReply(rpcRequest, e);
		}
	}

	private static RaftNettyServerReplyProto clientReply(org.apache.ratis.protocol.RaftClientReply reply) {
		return RaftNettyServerReplyProto.newBuilder()
				.setRaftClientReply(ClientProtoUtils.toRaftClientReplyProto(reply))
				.build();
	}

	@Override
	public RequestVoteReplyProto requestVote(RequestVoteRequestProto request) throws IOException {
		return send(request.getServerRequest(), RaftNettyServerRequestProto.newBuilder()
				.setRequestVoteRequest(request).build()).getRequestVoteReply();
	}

	@Override
	public StartLeaderElectionReplyProto startLeaderElection(StartLeaderElectionRequestProto request)
			throws IOException {
		return send(request.getServerRequest(), RaftNettyServerRequestProto.newBuilder()
				.setStartLeaderElectionRequest(request).build()).getStartLeaderElectionReply();
	}

	@Override
	public AppendEntriesReplyProto appendEntries(AppendEntriesRequestProto request) throws IOException {
		return send(request.getServerRequest(), RaftNettyServerRequestProto.newBuilder()
				.setAppendEntriesRequest(request).build()).getAppendEntriesReply();
	}

	@Override
	public InstallSnapshotReplyProto installSnapshot(InstallSnapshotRequestProto request) throws IOException {
		return send(request.getServerRequest(), RaftNettyServerRequestProto.newBuilder()
				.setInstallSnapshotRequest(request).build()).getInstallSnapshotReply();
	}

	private RaftNettyServerReplyProto send(RaftRpcRequestProto request, RaftNettyServerRequestProto proto)
			throws IOException {
		// No proxy reset on a failure, unlike ratis-netty's one connection per
		// peer: the failed call's session is already dropped, and the peer's
		// other sessions (other calls in flight) are independent of it.
		return getProxies().getProxy(RaftPeerId.valueOf(request.getReplyId())).send(request, proto);
	}

	static java.util.concurrent.ThreadFactory daemon(String prefix) {
		final AtomicInteger n = new AtomicInteger();
		return r -> {
			final Thread t = new Thread(r, prefix + "-" + n.incrementAndGet());
			t.setDaemon(true);
			return t;
		};
	}
}
