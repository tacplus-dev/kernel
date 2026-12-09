// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.fencedlock;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.function.Function;

import org.apache.ratis.proto.RaftProtos.RaftRpcReplyProto;
import org.apache.ratis.proto.RaftProtos.RaftRpcRequestProto;
import org.apache.ratis.proto.netty.NettyProtos.RaftNettyExceptionReplyProto;
import org.apache.ratis.proto.netty.NettyProtos.RaftNettyServerReplyProto;
import org.apache.ratis.proto.netty.NettyProtos.RaftNettyServerRequestProto;
import org.apache.ratis.protocol.exceptions.AlreadyClosedException;
import org.apache.ratis.protocol.exceptions.AlreadyExistsException;
import org.apache.ratis.protocol.exceptions.GroupMismatchException;
import org.apache.ratis.protocol.exceptions.LeaderSteppingDownException;
import org.apache.ratis.protocol.exceptions.RaftException;
import org.apache.ratis.protocol.exceptions.ReadException;
import org.apache.ratis.protocol.exceptions.ReadIndexException;
import org.apache.ratis.protocol.exceptions.ReconfigurationInProgressException;
import org.apache.ratis.protocol.exceptions.ReconfigurationTimeoutException;
import org.apache.ratis.protocol.exceptions.ResourceUnavailableException;
import org.apache.ratis.protocol.exceptions.ServerNotReadyException;
import org.apache.ratis.protocol.exceptions.SetConfigurationException;
import org.apache.ratis.protocol.exceptions.StaleReadException;
import org.apache.ratis.protocol.exceptions.StateMachineException;
import org.apache.ratis.protocol.exceptions.TimeoutIOException;
import org.apache.ratis.protocol.exceptions.TransferLeadershipException;
import org.apache.ratis.thirdparty.com.google.protobuf.ByteString;

/**
 * RaftEnvelope is what the member-port transport sends: ratis-proto's own
 * Netty envelope ({@code RaftNettyServerRequestProto} /
 * {@code RaftNettyServerReplyProto}, Netty.proto in ratis-proto 3.3.1), a oneof
 * of every server- and client-side request and reply, each message written
 * length-delimited ({@code writeDelimitedTo}/{@code parseDelimitedFrom}) on a
 * member-port byte session.
 *
 * <p>An exception reply's {@code exception} bytes are NOT Java-serialized, as
 * ratis-netty's are: they are the exception's class name and message (UTF-8,
 * one newline between), and the receiving side rebuilds the exception from a
 * fixed table of Ratis's own exception types ({@link #REBUILT}), because the
 * Raft client acts on the type. An exception of another type is sent as its
 * nearest type in the table, else as a plain IOException naming it. Nothing a
 * peer sends is ever deserialized as a Java object.
 */
final class RaftEnvelope {

	/**
	 * The exception types that cross with their type: every Ratis exception with
	 * a message-only constructor that a server call can throw. A subclass not in
	 * the table (LeaderNotReadyException, say) crosses as its nearest superclass
	 * in it (ServerNotReadyException).
	 */
	static final Map<String, Function<String, IOException>> REBUILT = Map.ofEntries(
			Map.entry(AlreadyClosedException.class.getName(), AlreadyClosedException::new),
			Map.entry(AlreadyExistsException.class.getName(), AlreadyExistsException::new),
			Map.entry(GroupMismatchException.class.getName(), GroupMismatchException::new),
			Map.entry(LeaderSteppingDownException.class.getName(), LeaderSteppingDownException::new),
			Map.entry(ReadException.class.getName(), ReadException::new),
			Map.entry(ReadIndexException.class.getName(), ReadIndexException::new),
			Map.entry(ReconfigurationInProgressException.class.getName(), ReconfigurationInProgressException::new),
			Map.entry(ReconfigurationTimeoutException.class.getName(), ReconfigurationTimeoutException::new),
			Map.entry(ResourceUnavailableException.class.getName(), ResourceUnavailableException::new),
			Map.entry(ServerNotReadyException.class.getName(), ServerNotReadyException::new),
			Map.entry(SetConfigurationException.class.getName(), SetConfigurationException::new),
			Map.entry(StaleReadException.class.getName(), StaleReadException::new),
			Map.entry(StateMachineException.class.getName(), StateMachineException::new),
			Map.entry(TransferLeadershipException.class.getName(), TransferLeadershipException::new),
			Map.entry(TimeoutIOException.class.getName(), TimeoutIOException::new),
			Map.entry(RaftException.class.getName(), RaftException::new));

	/** The longest exception message sent; a longer one is cut. */
	static final int MAX_MESSAGE_CHARS = 4096;

	private RaftEnvelope() {
	}

	/** rpcRequest is the Raft RPC header of whichever request the envelope carries. */
	static RaftRpcRequestProto rpcRequest(RaftNettyServerRequestProto proto) {
		switch (proto.getRaftNettyServerRequestCase()) {
			case REQUESTVOTEREQUEST:
				return proto.getRequestVoteRequest().getServerRequest();
			case APPENDENTRIESREQUEST:
				return proto.getAppendEntriesRequest().getServerRequest();
			case INSTALLSNAPSHOTREQUEST:
				return proto.getInstallSnapshotRequest().getServerRequest();
			case RAFTCLIENTREQUEST:
				return proto.getRaftClientRequest().getRpcRequest();
			case SETCONFIGURATIONREQUEST:
				return proto.getSetConfigurationRequest().getRpcRequest();
			case GROUPMANAGEMENTREQUEST:
				return proto.getGroupManagementRequest().getRpcRequest();
			case GROUPLISTREQUEST:
				return proto.getGroupListRequest().getRpcRequest();
			case GROUPINFOREQUEST:
				return proto.getGroupInfoRequest().getRpcRequest();
			case TRANSFERLEADERSHIPREQUEST:
				return proto.getTransferLeadershipRequest().getRpcRequest();
			case STARTLEADERELECTIONREQUEST:
				return proto.getStartLeaderElectionRequest().getServerRequest();
			case SNAPSHOTMANAGEMENTREQUEST:
				return proto.getSnapshotManagementRequest().getRpcRequest();
			case LEADERELECTIONMANAGEMENTREQUEST:
				return proto.getLeaderElectionManagementRequest().getRpcRequest();
			default:
				throw new IllegalArgumentException("Raft envelope: no request set ("
						+ proto.getRaftNettyServerRequestCase() + ")");
		}
	}

	/**
	 * exceptionReply answers {@code request} with {@code e}: its type (the
	 * nearest one {@link #REBUILT} knows, else IOException) and its message.
	 */
	static RaftNettyServerReplyProto exceptionReply(RaftRpcRequestProto request, IOException e) {
		final RaftRpcReplyProto.Builder rpcReply = RaftRpcReplyProto.newBuilder()
				.setRequestorId(request.getRequestorId())
				.setReplyId(request.getReplyId())
				.setCallId(request.getCallId())
				.setSuccess(false);
		String type = IOException.class.getName();
		String message = String.valueOf(e.getMessage());
		for (Class<?> c = e.getClass(); c != null && c != IOException.class; c = c.getSuperclass()) {
			if (REBUILT.containsKey(c.getName())) {
				type = c.getName();
				break;
			}
		}
		if (type.equals(IOException.class.getName()) && e.getClass() != IOException.class) {
			message = e.getClass().getName() + ": " + message;
		}
		if (message.length() > MAX_MESSAGE_CHARS) {
			message = message.substring(0, MAX_MESSAGE_CHARS);
		}
		return RaftNettyServerReplyProto.newBuilder()
				.setExceptionReply(RaftNettyExceptionReplyProto.newBuilder()
						.setRpcReply(rpcReply)
						.setException(ByteString.copyFrom(type + "\n" + message, StandardCharsets.UTF_8)))
				.build();
	}

	/**
	 * toIOException rebuilds the exception a peer replied with: a type of
	 * {@link #REBUILT} as that type, anything else as a plain IOException.
	 */
	static IOException toIOException(RaftNettyExceptionReplyProto reply) {
		final String encoded = reply.getException().toString(StandardCharsets.UTF_8);
		final int nl = encoded.indexOf('\n');
		final String type = nl < 0 ? "" : encoded.substring(0, nl);
		String message = nl < 0 ? encoded : encoded.substring(nl + 1);
		if (message.length() > MAX_MESSAGE_CHARS) {
			message = message.substring(0, MAX_MESSAGE_CHARS);
		}
		final Function<String, IOException> rebuild = REBUILT.get(type);
		if (rebuild != null) {
			return rebuild.apply(message);
		}
		return new IOException("member port: call #" + reply.getRpcReply().getCallId() + " failed at the peer: "
				+ message);
	}
}
