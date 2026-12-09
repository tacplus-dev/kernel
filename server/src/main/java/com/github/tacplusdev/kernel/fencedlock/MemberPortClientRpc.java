// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.fencedlock;

import com.github.tacplusdev.kernel.model.chassis.memberport.MemberPort;

import java.io.IOException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;

import org.apache.ratis.client.impl.ClientProtoUtils;
import org.apache.ratis.client.impl.RaftClientRpcWithProxy;
import org.apache.ratis.conf.RaftProperties;
import org.apache.ratis.proto.netty.NettyProtos.RaftNettyServerReplyProto;
import org.apache.ratis.proto.netty.NettyProtos.RaftNettyServerRequestProto;
import org.apache.ratis.protocol.ClientId;
import org.apache.ratis.protocol.GroupInfoRequest;
import org.apache.ratis.protocol.GroupListRequest;
import org.apache.ratis.protocol.GroupManagementRequest;
import org.apache.ratis.protocol.LeaderElectionManagementRequest;
import org.apache.ratis.protocol.RaftClientReply;
import org.apache.ratis.protocol.RaftClientRequest;
import org.apache.ratis.protocol.SetConfigurationRequest;
import org.apache.ratis.protocol.SnapshotManagementRequest;
import org.apache.ratis.protocol.TransferLeadershipRequest;

/**
 * MemberPortClientRpc is the Raft client's side of kernel's member-port
 * transport (kernel#42): each request, enveloped as ratis-netty's
 * NettyClientRpc envelopes it, goes to the peer it names over a
 * {@link MemberPortPeerProxy} session.
 *
 * <p>Calls to this kernel's own peer go the same way, through its own member
 * port: one admission rule for every Raft byte, and no second code path into
 * the server for the local case. The extra hop is in-process TLS on loopback,
 * small next to a Raft commit.
 *
 * <p>Only the blocking API is served ({@link #sendRequest}), the one
 * RatisFencedLock uses ({@code client.io()}); the async and streaming APIs stay
 * unsupported, as the RaftClientRpc defaults say.
 */
final class MemberPortClientRpc extends RaftClientRpcWithProxy<MemberPortPeerProxy> {

	private final ScheduledExecutorService timers;

	MemberPortClientRpc(ClientId clientId, MemberPort port, RaftProperties properties) {
		this(clientId, port, properties,
				Executors.newSingleThreadScheduledExecutor(MemberPortServerRpc.daemon("raft-client-member-port-timer")));
	}

	private MemberPortClientRpc(ClientId clientId, MemberPort port, RaftProperties properties,
			ScheduledExecutorService timers) {
		super(MemberPortPeerProxy.peerMap(clientId.toString(), port, timers, properties));
		this.timers = timers;
	}

	@Override
	public RaftClientReply sendRequest(RaftClientRequest request) throws IOException {
		final MemberPortPeerProxy proxy = getProxies().getProxy(request.getServerId());
		final RaftNettyServerRequestProto proto = envelope(request);
		final RaftNettyServerReplyProto reply = proxy.send(RaftEnvelope.rpcRequest(proto), proto);
		if (request instanceof GroupListRequest) {
			return ClientProtoUtils.toGroupListReply(reply.getGroupListReply());
		} else if (request instanceof GroupInfoRequest) {
			return ClientProtoUtils.toGroupInfoReply(reply.getGroupInfoReply());
		}
		return ClientProtoUtils.toRaftClientReply(reply.getRaftClientReply());
	}

	/** envelope wraps a client request, as ratis-netty's NettyClientRpc.buildRequestProto does. */
	static RaftNettyServerRequestProto envelope(RaftClientRequest request) {
		final RaftNettyServerRequestProto.Builder b = RaftNettyServerRequestProto.newBuilder();
		if (request instanceof GroupManagementRequest r) {
			b.setGroupManagementRequest(ClientProtoUtils.toGroupManagementRequestProto(r));
		} else if (request instanceof SetConfigurationRequest r) {
			b.setSetConfigurationRequest(ClientProtoUtils.toSetConfigurationRequestProto(r));
		} else if (request instanceof GroupListRequest r) {
			b.setGroupListRequest(ClientProtoUtils.toGroupListRequestProto(r));
		} else if (request instanceof GroupInfoRequest r) {
			b.setGroupInfoRequest(ClientProtoUtils.toGroupInfoRequestProto(r));
		} else if (request instanceof TransferLeadershipRequest r) {
			b.setTransferLeadershipRequest(ClientProtoUtils.toTransferLeadershipRequestProto(r));
		} else if (request instanceof SnapshotManagementRequest r) {
			b.setSnapshotManagementRequest(ClientProtoUtils.toSnapshotManagementRequestProto(r));
		} else if (request instanceof LeaderElectionManagementRequest r) {
			b.setLeaderElectionManagementRequest(ClientProtoUtils.toLeaderElectionManagementRequestProto(r));
		} else {
			b.setRaftClientRequest(ClientProtoUtils.toRaftClientRequestProto(request));
		}
		return b.build();
	}

	@Override
	public void close() {
		try {
			super.close();
		} finally {
			timers.shutdownNow();
		}
	}
}
