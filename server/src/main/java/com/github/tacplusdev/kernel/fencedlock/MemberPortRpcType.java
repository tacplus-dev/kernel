// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.fencedlock;

import com.github.tacplusdev.kernel.model.chassis.memberport.MemberPort;

import java.net.InetSocketAddress;
import java.util.Objects;

import org.apache.ratis.client.ClientFactory;
import org.apache.ratis.client.RaftClientRpc;
import org.apache.ratis.conf.Parameters;
import org.apache.ratis.conf.RaftProperties;
import org.apache.ratis.protocol.ClientId;
import org.apache.ratis.rpc.RpcFactory;
import org.apache.ratis.rpc.RpcType;
import org.apache.ratis.server.RaftServer;
import org.apache.ratis.server.RaftServerRpc;
import org.apache.ratis.server.ServerFactory;

/**
 * MemberPortRpcType is kernel's Ratis transport (kernel#42): Raft's own
 * messages, framed over the byte sessions of kernel's generated
 * {@link MemberPort}, so they cross the network only on the authenticated
 * member port (server TLS plus a kernel-signed {@code member:kernel} token,
 * make-before-break rotation, the close at expiry) and Ratis's own gRPC and
 * Netty servers never bind.
 *
 * <p>It plugs in at Ratis's RPC plug-in point,
 * {@code RaftConfigKeys.Rpc.setType(properties, new MemberPortRpcType())}:
 * Ratis reads the type back by its {@link #name()}, this class's name, and
 * instantiates it reflectively (so it keeps a public no-argument constructor),
 * then asks it for the factory with the {@link Parameters} the server and the
 * client were built with. Those carry the member port and the listen address
 * ({@link #setMemberPort}), since Ratis's properties are strings only.
 *
 * <p>docs/fenced-lock-transport.md describes the transport; it depends on
 * Ratis 3.3.1's RPC SPI, so a Ratis upgrade is a reviewed change.
 */
public final class MemberPortRpcType implements RpcType {

	/** The one instance the factory reports: every instance is the same type. */
	static final MemberPortRpcType INSTANCE = new MemberPortRpcType();

	private static final String PORT_KEY = MemberPortRpcType.class.getName() + ".memberPort";
	private static final String LISTEN_KEY = MemberPortRpcType.class.getName() + ".listenAddress";

	/** Ratis instantiates the type from its name; the instances are interchangeable. */
	public MemberPortRpcType() {
	}

	/**
	 * setMemberPort puts the member port into the parameters the Raft server and
	 * client are built with. Only the server listens, on {@code listenAddress};
	 * a client-only build may pass null for it.
	 */
	public static Parameters setMemberPort(Parameters parameters, MemberPort port, InetSocketAddress listenAddress) {
		parameters.put(PORT_KEY, Objects.requireNonNull(port, "member port"), MemberPort.class);
		if (listenAddress != null) {
			parameters.put(LISTEN_KEY, listenAddress, InetSocketAddress.class);
		}
		return parameters;
	}

	@Override
	public String name() {
		return MemberPortRpcType.class.getName();
	}

	@Override
	public RpcFactory newFactory(Parameters parameters) {
		return new Factory(parameters.getNonNull(PORT_KEY, MemberPort.class),
				parameters.get(LISTEN_KEY, InetSocketAddress.class));
	}

	@Override
	public boolean equals(Object o) {
		return o instanceof MemberPortRpcType;
	}

	@Override
	public int hashCode() {
		return MemberPortRpcType.class.hashCode();
	}

	@Override
	public String toString() {
		return "MEMBER_PORT";
	}

	/** The server and client RPCs over one member port. */
	static final class Factory implements ServerFactory, ClientFactory {
		private final MemberPort port;
		private final InetSocketAddress listenAddress;

		Factory(MemberPort port, InetSocketAddress listenAddress) {
			this.port = port;
			this.listenAddress = listenAddress;
		}

		@Override
		public RpcType getRpcType() {
			return INSTANCE;
		}

		@Override
		public RaftServerRpc newRaftServerRpc(RaftServer server) {
			return new MemberPortServerRpc(server, port,
					Objects.requireNonNull(listenAddress, "the member port's listen address"));
		}

		@Override
		public RaftClientRpc newRaftClientRpc(ClientId clientId, RaftProperties properties) {
			return new MemberPortClientRpc(clientId, port, properties);
		}
	}
}
