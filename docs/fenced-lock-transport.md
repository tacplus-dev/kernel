# FencedLock's Raft transport: the member port

Kernel runs the fleet's one Apache Ratis group, behind the FencedLock s2s service (FencedLockStateMachine,
RatisFencedLock). Since kernel#42 its Raft traffic between kernel instances crosses the network **only on
kernel's member port**: the generated `MemberPort` of tacplus (tacplus#212, #321, #1222), a gRPC bidi stream of
byte chunks with server TLS 1.3 and a kernel-signed `member:kernel` token, never mTLS. Ratis's own gRPC and Netty
servers never bind, and there is no loopback relay: Ratis's bytes are attached to the member port's in-process byte
sessions in code (tacplus-dev/roadmap `items/fenced-lock-consensus.md`, "Decided: the network layer"). The
FencedLock proto API is unchanged.

## The plug-in point

Ratis chooses its transport by `RaftConfigKeys.Rpc.setType(properties, RpcType)`. Kernel sets its own type,
`fencedlock.MemberPortRpcType`, whose factory (`ServerFactory` + `ClientFactory`) makes:

- the server RPC, `MemberPortServerRpc` (a `RaftServerRpcWithProxy`): it serves inbound Raft on
  `MemberPort.listen(member_listener, handler)` and reaches the other peers for requestVote, appendEntries,
  installSnapshot and startLeaderElection;
- the client RPC, `MemberPortClientRpc` (a `RaftClientRpcWithProxy`): the FencedLock client's requests.

Ratis reads the type back from the properties by name and instantiates it reflectively, so the member port itself
travels in the `Parameters` the server and client are built with (`MemberPortRpcType.setMemberPort`). This is the
smallest Ratis surface that keeps Ratis's bytes in code: Ratis's gRPC transport builds its own Netty server on a
port and takes no injected channel, so the alternative would be a loopback.

The server side answers every request the way ratis-netty's `NettyRpcService` does (it is the reference for which
methods a transport implements); the client side envelopes them the way `NettyClientRpc` does.

## The envelope and the framing

The envelope is ratis-proto's own `Netty.proto` (in ratis-proto 3.3.1): `RaftNettyServerRequestProto`, a oneof of
every server- and client-side request, and `RaftNettyServerReplyProto`, a oneof of every reply plus
`RaftNettyExceptionReplyProto`. No kernel-owned envelope was needed.

Each message is written length-delimited (`writeDelimitedTo` / `parseDelimitedFrom`) on a member-port
`ByteSession`. An exception reply's `exception` bytes are **not** Java-serialized, as ratis-netty's are: they are
the exception's class name and message, and the receiver rebuilds it from a fixed table of Ratis's own exception
types (`RaftEnvelope.REBUILT`: GroupMismatchException, ServerNotReadyException, ResourceUnavailableException, ...),
because the Raft client acts on the type. A subtype outside the table crosses as its nearest type in it
(LeaderNotReadyException as ServerNotReadyException, NotLeaderException as RaftException: the client gets
NotLeaderException in the reply proto, not as a thrown exception), anything else as a plain `IOException` naming
it. Nothing a peer sends is ever deserialized as a Java object.

## The session model

One request in flight per session, with a small per-peer pool (`MemberPortPeerProxy`): a call takes an idle
session or opens a new one with `MemberPort.open(peer)`, writes its request, reads its reply, and gives the session
back (at most 4 idle per peer are kept). Ratis calls a peer from several threads at once (the leader's log appender,
elections, the FencedLock client), and a client request blocks on the peer for as long as a commit takes, so no
call waits behind another and no reply needs matching to its request: the simpler of the two models that is
correct under Ratis's concurrency. Inbound, the member port hands each admitted session to the handler on a worker
thread of its own, which loops request → reply until the peer ends it.

A call that takes longer than Ratis's request timeout (`raft.client.rpc.request.timeout`, plus the request's own)
drops its session and fails with a `TimeoutIOException`. The peer's address is resolved again at every open, so a
peer back on a new address (a rescheduled pod) is reached at the new one.

Calls to this kernel's own peer go the same way, through its own member port: one admission rule for every Raft
byte, no second code path into the server. The extra hop is in-process TLS on loopback, small next to a commit.

## Admission, rotation, expiry: the member port's

None of it is kernel code; it is the generated `MemberPort`'s, used as is:

- **Admission.** A session is handed to Raft only after the receiver admits the opener's token: kernel-signed
  (a key of kernel's JWKS), unexpired, a service token with audience `member:kernel` for service `kernel` in the
  same namespace. The opener in turn checks the receiver's certificate (it must chain to `trusted_cas` and name
  `spiffe://<trust domain>/system/services/kernel`, as kernel's node certificates do) and the receiver's own
  token. Nothing reaches Ratis before that.
- **Rotation.** At 75% of the earlier token's lifetime the port opens a new stream with a fresh token and cuts
  over make-before-break; bytes are neither lost nor reordered, so Raft sees no reset.
- **Expiry.** A session that cannot rotate is dropped at its token's `exp`.

Kernel's material (`cluster.KernelMemberPort`, built in `ClusterServer` beside the gRPC listener): service label
`kernel`; `Config.spiffe_trust_domain`; `Config.trusted_cas`; a `member:kernel` token kernel mints for itself in
process, fresh on every call, living `MEMBER_TOKEN_MAX_TTL_SECONDS` (300 s; kernel#30's own-audience rule holds for
`spiffe://<td>/system/services/kernel`); its verifying keys by kid (the JWK view's); and `Config.tls` as the
serving certificate, read on every handshake. RatisFencedLock owns the port and closes it with the Raft server.

## A dropped session

A dropped session (the peer went away, its token lapsed without a rotation, the port closed) fails the session's
next read or write with an `IOException`, never an EOF. The calling side discards that session and fails the one
call it carried; Ratis treats it as any network fault (the log appender retries, an election counts no vote, the
client retries under its retry policy), and the next call opens a fresh session, admitted anew.

## Tracing

Raft's messages carry no trace_id: the roadmap's decision takes Ratis's own bytes "for now" and leaves a typed
transport, each Raft message a proto message traced per message (option 1), for later. A FencedLock RPC's own hop
is published by its generated wrapper as before; the send sites say `// trace: unrelated:` with that reason.

## Configuration

| Field (kernel.Config) | Default | |
|---|---|---|
| `member_listener` (46) | `0.0.0.0:5003` | The member port: Raft peers are `members` hosts on this port. Must be reachable from every kernel pod; the token, not the network, is the door. |
| `ratis_listener` (37) | `0.0.0.0:5002` | **Retired**: nothing listens on it since #42. Kept so older readers still parse it; its removal is a later change. |

## Ratis 3.3.1 is pinned; an upgrade is a reviewed change

The transport is written against Ratis's RPC SPI, which is Ratis-internal-ish surface. `pom.xml` pins
`ratis.version` 3.3.1 exactly; an upgrade must re-check these against the new release (ratis-netty of the same
version is the reference):

- `org.apache.ratis.rpc.RpcType`, `RpcFactory`, `org.apache.ratis.conf.Parameters`, `RaftConfigKeys.Rpc`;
- `org.apache.ratis.server.ServerFactory`, `RaftServerRpc`, `RaftServerRpcWithProxy`, `RaftServer`'s request
  methods (`requestVote`, `appendEntries`, `installSnapshot`, `startLeaderElection`, `submitClientRequest`,
  `setConfiguration`, `groupManagement`, `getGroupList`, `getGroupInfo`, `transferLeadership`,
  `snapshotManagement`, `leaderElectionManagement`);
- `org.apache.ratis.client.ClientFactory`, `RaftClientRpc`, `org.apache.ratis.client.impl.RaftClientRpcWithProxy`,
  `ClientProtoUtils`;
- `org.apache.ratis.util.PeerProxyMap`, `ProtoUtils`, `NetUtils`;
- ratis-proto's `Netty.proto` (`NettyProtos`) and `RaftRpcRequestProto`/`RaftRpcReplyProto`.

The `ratis-grpc` artifact is no longer a dependency.

## Tests

`fencedlock/RatisFencedLockTest` (a real three-peer group, each peer with its own member port on 127.0.0.1, a test
CA and one shared ED25519 signing key: grants, re-grant on leader loss, fencing a stale holder, a refused peer, a
receiver outside the fleet CA, nothing on the retired port, token rotation without a reset),
`fencedlock/RaftEnvelopeTest`, `cluster/KernelMemberPortTest` (the production material: admission by the same CA,
refusals, the self-minted token), `cluster/FencedLockServiceImplTest`, `cluster/SelfRatisPeerIdTest`.
