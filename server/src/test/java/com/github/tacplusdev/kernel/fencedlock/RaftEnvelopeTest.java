// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.fencedlock;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.List;

import org.apache.ratis.proto.RaftProtos.RaftRpcReplyProto;
import org.apache.ratis.proto.RaftProtos.RaftRpcRequestProto;
import org.apache.ratis.proto.netty.NettyProtos.RaftNettyExceptionReplyProto;
import org.apache.ratis.proto.netty.NettyProtos.RaftNettyServerReplyProto;
import org.apache.ratis.protocol.RaftGroupMemberId;
import org.apache.ratis.protocol.RaftPeer;
import org.apache.ratis.protocol.RaftPeerId;
import org.apache.ratis.protocol.exceptions.GroupMismatchException;
import org.apache.ratis.protocol.exceptions.LeaderNotReadyException;
import org.apache.ratis.protocol.exceptions.NotLeaderException;
import org.apache.ratis.protocol.exceptions.RaftException;
import org.apache.ratis.protocol.exceptions.ResourceUnavailableException;
import org.apache.ratis.protocol.exceptions.ServerNotReadyException;
import org.apache.ratis.thirdparty.com.google.protobuf.ByteString;
import org.junit.jupiter.api.Test;

/**
 * The member-port transport's exception replies: the exceptions the Raft
 * client acts on by type come back as that type, rebuilt from their name and
 * message, and nothing a peer sends is deserialized as a Java object.
 */
class RaftEnvelopeTest {

	private static final RaftRpcRequestProto REQUEST = RaftRpcRequestProto.newBuilder()
			.setRequestorId(ByteString.copyFromUtf8("a"))
			.setReplyId(ByteString.copyFromUtf8("b"))
			.setCallId(7)
			.build();

	private static IOException roundTrip(IOException e) {
		RaftNettyServerReplyProto reply = RaftEnvelope.exceptionReply(REQUEST, e);
		assertEquals(7, reply.getExceptionReply().getRpcReply().getCallId());
		assertFalse(reply.getExceptionReply().getRpcReply().getSuccess());
		return RaftEnvelope.toIOException(reply.getExceptionReply());
	}

	@Test
	void ratisExceptionsKeepTheirTypeAndMessage() {
		IOException mismatch = roundTrip(new GroupMismatchException("no such group"));
		assertTrue(mismatch instanceof GroupMismatchException, "got " + mismatch);
		assertEquals("no such group", mismatch.getMessage());
		assertTrue(roundTrip(new ServerNotReadyException("starting")) instanceof ServerNotReadyException);
		assertTrue(roundTrip(new ResourceUnavailableException("busy")) instanceof ResourceUnavailableException);
	}

	/** A type outside the table crosses as its nearest supertype in it. */
	@Test
	void aSubtypeCrossesAsItsNearestKnownType() {
		RaftGroupMemberId member = RaftGroupMemberId.valueOf(RaftPeerId.valueOf("p1"), RatisFencedLock.GROUP_ID);
		IOException notReady = roundTrip(new LeaderNotReadyException(member));
		assertEquals(ServerNotReadyException.class, notReady.getClass(), "got " + notReady);
		assertTrue(notReady.getMessage().contains("not ready"), notReady.getMessage());

		RaftPeer leader = RaftPeer.newBuilder().setId("p2").setAddress("127.0.0.1:5003").build();
		IOException notLeader = roundTrip(new NotLeaderException(member, leader, List.of(leader)));
		assertEquals(RaftException.class, notLeader.getClass(), "got " + notLeader);
	}

	/** Anything else is a plain IOException naming what it was, never a class the peer chose. */
	@Test
	void anUnknownTypeIsAPlainIOException() {
		IOException e = roundTrip(new java.io.FileNotFoundException("gone"));
		assertEquals(IOException.class, e.getClass());
		assertTrue(e.getMessage().contains("java.io.FileNotFoundException: gone"), e.getMessage());

		// A reply naming a class outside the table is not loaded, whatever it names.
		IOException forged = RaftEnvelope.toIOException(RaftNettyExceptionReplyProto.newBuilder()
				.setRpcReply(RaftRpcReplyProto.newBuilder().setCallId(9))
				.setException(ByteString.copyFromUtf8("java.lang.ProcessBuilder\nrm -rf /"))
				.build());
		assertEquals(IOException.class, forged.getClass());
		assertTrue(forged.getMessage().contains("call #9"), forged.getMessage());
	}
}
