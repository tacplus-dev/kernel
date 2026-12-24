// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import static com.github.tacplusdev.kernel.cluster.PeerContext.PEER_KEY;

import com.github.tacplusdev.kernel.model.MetaData;

import com.github.tacplusdev.kernel.graphs.hazelcast.HazelcastManager;
// StateServer is in this package
import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.x509.ImmutableCertChain;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.x509.X509;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.kernel.PeopleStateServiceGrpc;
import com.github.tacplusdev.kernel.model.types.common.hazelcast.Hazelcast;
import com.github.tacplusdev.kernel.tacplusbackend.BackendServers;
import com.github.tacplusdev.kernel.tacplusbackend.SerializerRegistry;
import com.github.tacplusdev.kernel.model.chassis.httpclient.TypedClient;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.views.JwkVerifyingKeysViewServer;
import com.hazelcast.cluster.MembershipEvent;
import com.hazelcast.cluster.MembershipListener;
import com.hazelcast.config.ServerSocketEndpointConfig;
import com.hazelcast.config.TcpIpConfig;
import com.hazelcast.core.HazelcastInstance;
import io.grpc.Attributes;
import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.Server;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.ServerMethodDefinition;
import io.grpc.ServerServiceDefinition;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.ServerTransportFilter;
import io.grpc.protobuf.ProtoUtils;
import io.grpc.health.v1.HealthCheckResponse.ServingStatus;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.ClientAuth;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;
import io.grpc.protobuf.services.HealthStatusManager;
import io.grpc.stub.ServerCalls;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Auth;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.DeploymentConfigRead;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.Mint;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.sys.minter.Minter;
import com.github.tacplusdev.kernel.fencedlock.RatisFencedLock;
import org.apache.ratis.protocol.RaftGroup;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.FencedLock;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.PersonalIdentity;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.UserMint;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.TenantAdmin;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.TenantProvisioning;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * A single cluster node: one Hazelcast instance paired with one gRPC server.
 * The constructor wires everything together; call {@link #start()} to begin
 * serving and {@link #shutdown()} to tear down.
 *
 * <p>
 * All kernel boundaries are convergent. There are no distributed locks,
 * no Raft consensus, and no core/edge distinction.
 *
 * <p>Kernel is the cluster TRUST ROOT: it mints all tokens (via the
 * {@link IdentityServiceImpl} {@code Mint} handler with the dual-key
 * {@link KeyRotator}), signs X.509 certs, owns tenancy (the
 * {@link TenantAdminServiceImpl} {@code TenantAdmin} handler).
 *
 * <p>Kernel does NO durability for service state and holds no user data. Every
 * boundary is in-memory coordination, rebuilt from config seeding and from
 * peers on every start; durable data belongs in stratum records. The one thing
 * kernel writes to disk is its OWN identity snapshot ({@link IdentitySnapshot}
 * — signing keys, CAs, the tenant tree, grants, links, principals).
 */
public class ClusterServer {

	private static final Logger logger = LoggerFactory.getLogger(ClusterServer.class);

	/** Context key for the raw Bearer token (available for all methods, including auth-exempt). */
	static final Context.Key<String> RAW_AUTH_TOKEN_KEY = Context.key("raw-auth-token");

	private static final Metadata.Key<String> AUTH_HEADER_KEY =
			Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
	private static final String MINT_SERVICE_NAME = "kernel.Mint";
	// The minting contract (MintServiceToken, MintExternalServiceToken, MintToken,
	// MintX509Cert) is tacplus's sys/minter.proto, hosted here at label kernel.
	private static final String MINTER_SERVICE_NAME = "minter.Minter";
	private static final String MINT_X509_CERT_METHOD_NAME = MINTER_SERVICE_NAME + "/MintX509Cert";
	private static final MethodDescriptor<Tokenrequest.X509MintRequest, X509.X509CertChain> MINT_X509_CERT_METHOD =
			MethodDescriptor.<Tokenrequest.X509MintRequest, X509.X509CertChain>newBuilder()
					.setType(MethodDescriptor.MethodType.UNARY)
					.setFullMethodName(MINT_X509_CERT_METHOD_NAME)
					.setRequestMarshaller(ProtoUtils.marshaller(Tokenrequest.X509MintRequest.getDefaultInstance()))
					.setResponseMarshaller(ProtoUtils.marshaller(X509.X509CertChain.getDefaultInstance()))
					.build();

	private static StatusRuntimeException toGrpcError(Exception e) {
		if (e instanceof StatusRuntimeException statusRuntimeException) {
			return statusRuntimeException;
		}
		if (e instanceof ProtoException protoException) {
			return Status.fromCodeValue(protoException.getCode())
					.withDescription(protoException.getMessage())
					.withCause(protoException)
					.asRuntimeException();
		}
		return Status.INTERNAL
				.withDescription(e.getMessage() == null ? e.toString() : e.getMessage())
				.withCause(e)
				.asRuntimeException();
	}

	/**
	 * The WebAuthn relying party the device flows check assertions against, read
	 * from the environment beside kernel's other per-deployment values the
	 * bundle's {@code Config} has no field for.
	 *
	 * <p>Absent configuration is not "no check": it is a relying party that
	 * refuses every assertion. Logged at startup so an operator who meant to run
	 * the device flows sees why they are all being refused, and at INFO rather
	 * than WARN because most deployments never touch them.
	 */
	private static WebauthnProof.RelyingParty webauthnRelyingParty() {
		WebauthnProof.RelyingParty relyingParty =
				WebauthnProof.RelyingParty.fromEnvironment(System.getenv());
		if (!relyingParty.isConfigured()) {
			logger.info("No WebAuthn relying party configured ({} and {}); "
					+ "device link and device approval assertions will be refused",
					WebauthnProof.RelyingParty.RP_ID_ENV,
					WebauthnProof.RelyingParty.ORIGINS_ENV);
		}
		return relyingParty;
	}

	static List<ServerServiceDefinition> networkStateServices(List<ServerServiceDefinition> generated) {
		// PeopleState is an in-process table. Its generated RPCs would allow
		// direct writes without unlink, deletion and credential purging.
		return generated.stream()
				.filter(service -> !PeopleStateServiceGrpc.SERVICE_NAME.equals(service.getServiceDescriptor().getName()))
				.toList();
	}

	static String kubernetesTokenAudience(Kernel.Config cfg) {
		return cfg.getK8SServiceAccountAudience();
	}

	static void configureTraceRoles(IdentityServiceImpl identityService, Kernel.Config cfg) {
		identityService.setTraceRoles(cfg.hasTraceRoles() ? cfg.getTraceRoles() : null);
	}

	private static KubernetesTokenVerifier kubernetesTokenVerifier() {
		try {
			return TokenReviewKubernetesTokenVerifier.inCluster();
		} catch (IllegalStateException e) {
			logger.info("Kubernetes TokenReview verifier not configured: {}", e.getMessage());
			return null;
		} catch (Exception e) {
			logger.warn("Kubernetes TokenReview verifier is unavailable: {}", e.getMessage());
			return (token, requiredAudience) -> {
				throw new KubernetesTokenVerifier.K8sTokenVerificationException(
						Status.UNAVAILABLE,
						"kubernetes TokenReview verifier is unavailable: " + e.getMessage());
			};
		}
	}

	private static ServerServiceDefinition ensureMintX509CertBinding(
			ServerServiceDefinition base,
			IdentityServiceImpl identityService) {
		boolean hasMintX509Cert = base.getMethods().stream()
				.anyMatch(method -> method.getMethodDescriptor().getFullMethodName().equals(MINT_X509_CERT_METHOD_NAME));
		if (hasMintX509Cert) {
			return base;
		}

		ServerServiceDefinition.Builder builder = ServerServiceDefinition.builder(base.getServiceDescriptor().getName());
		for (ServerMethodDefinition<?, ?> method : base.getMethods()) {
			builder.addMethod((ServerMethodDefinition<?, ?>) method);
		}
		builder.addMethod(
				MINT_X509_CERT_METHOD,
				ServerCalls.asyncUnaryCall((Tokenrequest.X509MintRequest request,
						io.grpc.stub.StreamObserver<X509.X509CertChain> responseObserver) -> {
					try {
						com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Helpers.validateX509MintRequest(request);
						X509.X509CertChain response = identityService.mintX509Cert(null, request);
						responseObserver.onNext(response);
						responseObserver.onCompleted();
					} catch (Exception e) {
						logger.error("MintX509Cert direct binding failed", e);
						responseObserver.onError(toGrpcError(e));
					}
				}));
		logger.warn("{} missing from generated Mint service definition; installed direct kernel binding",
				MINT_X509_CERT_METHOD_NAME);
		return builder.build();
	}

	private static List<String> methodNames(ServerServiceDefinition serviceDefinition) {
		List<String> methods = new ArrayList<>();
		for (ServerMethodDefinition<?, ?> method : serviceDefinition.getMethods()) {
			methods.add(method.getMethodDescriptor().getFullMethodName());
		}
		return methods;
	}

	private final int grpcPort;
	private final HazelcastInstance hazelcast;
	private final BackendServers backendServers;
	private final JwkVerifyingKeysViewServer jwkViewServer;
	private final ClusterStatePublisher clusterPublisher;
	private final ClusterSetLogLevelHandler clusterSetLogLevelHandler;
	private final HealthStatusManager healthManager;
	private final Server healthProbeServer;
	private final Server grpcServer;
	private final KeyRotator keyRotator;
	private final IdentitySnapshot identitySnapshot;
	private final ConfigMap kernelConfigMap;
	private final Consumer<String> tenantReconciliation;
	private volatile boolean stopping;
	private TenantNamespaceScheduler tenantNamespaceScheduler;
	private final ImmutableCertChain signingCa;
	private final RatisFencedLock fencedLock;
	/** The XID ageing sweep (kernel#20); see {@link XidAgeing}. */
	private final XidAgeing xidAgeing;
	/**
	 * Feeds ServiceHealthState into kernel's outbound connections every 5 s.
	 * {@link #shutdown()} stops it, with {@link #clusterService}'s and
	 * {@link #kernelAuthorizer}'s pollers, before the Hazelcast instance they
	 * read goes down (kernel#146: pollers that were never stopped outlived
	 * their server and warned on this class's logger every few seconds).
	 */
	private final ScheduledExecutorService healthPoller = Executors.newSingleThreadScheduledExecutor(r -> {
		Thread t = new Thread(r, "health-poller");
		t.setDaemon(true);
		return t;
	});
	/**
	 * The kernel Authorizer's key source, assigned during construction (below the
	 * KeyRotator) and refreshed by {@link #onSigningKeysChanged}.
	 */
	private LocalJwkSource kernelJwkSource;
	/** WatchJwks; owns the watch-jwks-poller. */
	private final BackendServiceImpl clusterService;
	/**
	 * The kernel's gRPC Authorizer. It owns {@link #kernelJwkSource}: its
	 * constructor starts the source and its generated {@code close()} stops it,
	 * so {@link #shutdown()} closes the Authorizer, not the source. Closing stops
	 * only the refresh; the Authorizer keeps verifying with the last keys while
	 * the listener drains.
	 */
	private final com.github.tacplusdev.kernel.model.chassis.grpcserver.Authorizer kernelAuthorizer;

	private final TenantTypes tenantTypes;
	private final Path installationPath;
	private final Kernel.KernelInstallation installationReceipt;

	/**
	 * @param config the kernel configuration
	 */
	public ClusterServer(Kernel.Config config) {
		this(config, InstallationMarker.PATH);
	}

	static void requireSingleNode(Kernel.Config cfg) {
		if (cfg.getNodeCount() != 1 || cfg.getMembersCount() != 1) {
			throw new IllegalArgumentException("PeopleState requires a single node");
		}
		String clusterId = cfg.getClusterId();
		if (clusterId.isBlank() || !clusterId.equals(clusterId.strip()) || cfg.getClusterIdBytes().size() > 128) {
			throw new IllegalArgumentException("A permanent fleet-provided cluster_id is required");
		}
	}

	ClusterServer(Kernel.Config config, Path installationPath) {
		Kernel.Config cfg = Helpers.configDefaults(config).build();
		requireSingleNode(cfg);
		String clusterId = cfg.getClusterId();
		this.installationPath = installationPath;
		this.installationReceipt = cfg.hasInstallation() ? cfg.getInstallation() : null;
		var installation = InstallationMarker.requireEstablished(installationPath, installationReceipt);

		// Reject ambiguous deployment identities before opening any listeners.
		var seedNames = new java.util.HashSet<String>();
		for (var seed : cfg.getTenantsList()) {
			if (!seedNames.add(seed.getName())) {
				throw new IllegalArgumentException("Duplicate bootstrap tenant name");
			}
			if (!TenantIds.isWellFormed(seed.getTid()) || TenantIds.isReserved(seed.getTid())) {
				throw new IllegalArgumentException("A bootstrap tenant requires a permanent tid");
			}
		}
		// Which tenants may exist is the deployment's declaration (tacplus#1273).
		this.tenantTypes = TenantTypes.of(cfg.getTenantTypesList());
		tenantTypes.checkBootstrap(cfg.getTenantsList());
		// The fixed IdP set is the personal identity tenant's (kernel#142).
		if (tenantTypes.personalNamespace() == null && cfg.getPeopleIdpCredentialsCount() != 0) {
			throw new IllegalArgumentException(
					"people_idp_credentials needs a tenant type that carries personal_identity");
		}

		this.grpcPort = cfg.getListener().getPort();
		int hzPort = cfg.getHazelcastListener().getPort();
		var members = cfg.getMembersList();

		String hostname = System.getenv("HOSTNAME");
		if (hostname == null || hostname.isEmpty()) {
			hostname = cfg.getListener().getHost();
		}
		String instanceName = (hostname != null && !hostname.isEmpty() && !hostname.equals("0.0.0.0"))
				? "node-" + hostname
				: "node-" + hzPort;

		this.hazelcast = com.hazelcast.core.Hazelcast.newHazelcastInstance(hazelcastConfig(cfg, instanceName));

		logger.info(
				"Hazelcast {} started (cluster size={})",
				instanceName,
				hazelcast.getCluster().getMembers().size());

		// 2. Health management (start as NOT_SERVING until restore completes)
		this.healthManager = new HealthStatusManager();
		healthManager.setStatus("", ServingStatus.NOT_SERVING);

		// Start plaintext health probe server BEFORE any kernel-dependent init,
		// matching the pattern in the generated ServiceManager. This lets k8s
		// startup probes connect while kernel is still initialising.
		//
		// The `> 0` guard mirrors the generated path. Without it a config that
		// somehow carries 0 would bind an EPHEMERAL port rather than disabling the
		// listener — silently wrong, and exactly the sort of gap that made this
		// defect survive four rounds of diagnosis.
		if (cfg.getHealthProbePort() > 0) {
			try {
				this.healthProbeServer = com.github.tacplusdev.kernel.model.chassis.grpcserver.GrpcServer
						.startHealthProbeServer(cfg.getHealthProbePort(), healthManager);
			} catch (Exception e) {
				throw new RuntimeException("Failed to start health probe server on port " + cfg.getHealthProbePort(), e);
			}
		} else {
			this.healthProbeServer = null;
		}

		// 3. Create backend servers. Kernel coordinates state in-memory via
		// Hazelcast and writes none of it to disk: every boundary is
		// config-seeded, rebuildable from peers, or ephemeral. Durable data is
		// stratum's, not kernel's.
		HazelcastManager manager = new HazelcastManager(hazelcast);
		this.backendServers = new BackendServers(manager);

		// All boundaries are convergent — quorum is always available
		backendServers.services().setQuorumAvailable(true);

		// Every verifying-key read below goes through ONE last-known-good guard.
		// A read that throws — or that comes back empty after keys have been
		// seen — is a failed read, not "the cluster has zero valid keys", and
		// returning an empty list for it used to empty the served key set
		// through every consumer at once: the JWK view watchers, the WatchJwks
		// subscribers and kernel's own Authorizer all read from here, so one
		// Hazelcast partition-migration timeout became platform-wide
		// UNAUTHENTICATED until the next successful poll.
		final Supplier<List<JwkOuterClass.Jwk>> allKeysSupplier = lastKnownGoodVerifyingKeys(
				() -> backendServers.services().getIdentityMap().proto().getVerifyingKeysList());

		final Supplier<java.util.Map<String, JwkOuterClass.Jwk>> keysByKid = () -> {
			java.util.Map<String, JwkOuterClass.Jwk> result = new java.util.LinkedHashMap<>();
			for (JwkOuterClass.Jwk jwk : allKeysSupplier.get()) {
				result.put(Objects.requireNonNull(jwk.getKid(), "jwk.kid"), jwk);
			}
			return result;
		};

		// Create JWK verifying keys view server. Both member maps the generated
		// view declares (IdentityState and TokenExchangerInternal) resolve to
		// the same IdentityState verifying_keys boundary, as they did before;
		// buildMergedResponse merges them by kid.
		this.jwkViewServer = new JwkVerifyingKeysViewServer(
				backendServers.getAuthenticator(), keysByKid, keysByKid);

		// Wire JWT key provider for SecurityAuthenticator
		backendServers.getAuthenticator().setKeyProvider(() -> {
			return JwkOuterClass.Jwks.newBuilder()
					.addAllKeys(allKeysSupplier.get())
					.build();
		});

		// Install trusted CAs from Config into TrustedCaState
		installTrustedCas(cfg.getTrustedCasList());

		installConfigHolder(cfg);

		// ClusterState SetLogLevel handler
		this.clusterSetLogLevelHandler = new ClusterSetLogLevelHandler(backendServers.getAuthenticator());

		final var identityState = backendServers.services().getIdentityMap();
		final var caState = backendServers.services().getCaMap();
		final var workloadState = backendServers.services().getWorkloadMap();
		this.kernelConfigMap = backendServers.services().getConfigMap();
		final var principalState = backendServers.services().getPrincipalMap();
		final var people = backendServers.services().getPeopleMap();

		// KeyRotator: kernel's dual-key (EdDSA + ES256) signing authority. The
		// publisher/remover/reader operate on the IdentityState verifying_keys
		// boundary; onKeysChanged writes a fresh identity snapshot (the snapshot is
		// taken lazily via the identitySnapshot field, assigned just below).
		// Retention must outlast every token signed with the key, so it is
		// derived from the rotation interval and BOTH mint ceilings rather than
		// set to max_token_lifetime alone — see KeyRotator.retentionSecondsFor.
		// The defaults here mirror IdentityServiceImpl's own.
		final long keyRotationIntervalSeconds =
				cfg.getKeyRotationIntervalSeconds() > 0 ? cfg.getKeyRotationIntervalSeconds() : 604800;
		this.keyRotator = new KeyRotator(
				keyRotationIntervalSeconds,
				KeyRotator.retentionSecondsFor(
						keyRotationIntervalSeconds,
						cfg.getMaxTokenLifetimeSeconds() > 0 ? cfg.getMaxTokenLifetimeSeconds() : 2592000,
						cfg.getOfflineTokenLifetimeSeconds() > 0 ? cfg.getOfflineTokenLifetimeSeconds() : 7776000),
				jwk -> {
					try {
						String kid = Objects.requireNonNull(jwk.getKid(), "jwk.kid");
						identityState.putVerifyingKeys(kid, jwk);
					} catch (Exception e) {
						throw new RuntimeException("putVerifyingKeys failed", e);
					}
				},
				kid -> identityState.deleteVerifyingKeys(Objects.requireNonNull(kid, "kid")),
				() -> {
					try {
						return new java.util.ArrayList<>(identityState.proto().getVerifyingKeysList());
					} catch (Exception e) {
						logger.warn("Failed to read verifying keys: {}", e.getMessage());
						return List.of();
					}
				},
				this::onSigningKeysChanged);

		// Standing delegation grants (item 6, piece B): a live in-memory store
		// seeded from Config.grants at boot, mirroring how delegates (below) are
		// seeded. This is what MintDelegatedToken looks grants up by id against,
		// and what finally gives IdentitySnapshot's grantsReader (below) real
		// data instead of the former List::of stub.
		final var liveGrants = new java.util.concurrent.CopyOnWriteArrayList<>(cfg.getGrantsList());

		// Retain legacy workload delegates without deriving trust from a new tenant.
		final var tenantRegistry = new TenantRegistry(kernelConfigMap, this::saveIdentitySnapshot);

		// IdentitySnapshot builds the KernelDiskState snapshot from the rotator's
		// signing-key records plus the live boundary maps.
		this.identitySnapshot = new IdentitySnapshot(
				cfg.getDiskDir(),
				keyRotator,
				snapshotReader("verifying keys", () -> identityState.proto().getVerifyingKeysList()),
				snapshotReader("Ca", caState::proto),
				snapshotReader("ConfigState", () -> snapshotConfigState(kernelConfigMap)),
				snapshotReader("revocations", () -> workloadState.proto().getRevocationsList()),
				// Standing delegation grants have a real live store now (liveGrants,
				// above), seeded from Config.grants at boot — the snapshot round-trip
				// this supplier feeds is genuinely populated as of item 6, piece B.
				() -> java.util.List.copyOf(liveGrants),
				null, // The people graph owns the company registry too.
				tenantRegistry::entries,
				snapshotReader("people", people::proto));

		// Bind a fresh volume or restore its existing PeopleState before the
		// rotator and RPCs start. This writer requires a single live member.
		if (hazelcast.getCluster().getMembers().size() != 1) {
			throw new IllegalStateException("PeopleState requires a single-node backend");
		}
		Kernel.KernelDiskState snapshot = installation == null
				? identitySnapshot.loadWithCompanies(people, principalState, clusterId)
				: identitySnapshot.loadWithCompanies(people, principalState, clusterId, installation);
		var peopleClock = restorePeopleClock(clusterId, snapshot.getPeopleState(), System::currentTimeMillis);
		var ratisStorage = new java.io.File(cfg.getDiskDir(), "fencedlock");
		if (snapshot.getFirstLoginFence() != 0
				&& !RatisFencedLock.hasExistingLog(ratisStorage, RatisFencedLock.GROUP_ID)) {
			throw DiskStoreException.invalidData("Converted first sign-in state is missing FencedLock log");
		}
		rehydrateFromSnapshot(snapshot, identityState, caState, workloadState, kernelConfigMap);
		this.tenantReconciliation = tenantNamespaceReconciler(cfg, installation, identitySnapshot,
				KubernetesApiClient.SERVICE_ACCOUNT, kernelConfigMap, this::canReconcileTenants);
		restoreGrantRevocations(snapshot, liveGrants);
		// Restore existing workload trust separately from the active directory.
		tenantRegistry.restore(snapshot.getTenantRegistryList());
		keyRotator.restore(snapshot.getSigningKeysList());

		// 5. Build gRPC server
		StateServer backendServer = new StateServer();

		var networkServices = networkStateServices(backendServers.services().getGrpcServices());
		Hazelcast.RateLimitConfig rateLimit = cfg.getRateLimit();
		var rateLimiter = new RateLimitInterceptor(
				rateLimit.getPollingRate(),
				rateLimit.getUnaryRate(),
				networkServices,
				backendServer);

		ServerTransportFilter transportFilter = new ServerTransportFilter() {
			@Override
			public Attributes transportReady(Attributes transportAttrs) {
				var remote = transportAttrs.get(Grpc.TRANSPORT_ATTR_REMOTE_ADDR);
				logger.info("Node {} — client connected: {}", grpcPort, remote);
				rateLimiter.connectionOpened();
				return transportAttrs;
			}

			@Override
			public void transportTerminated(Attributes transportAttrs) {
				if (transportAttrs == null) {
					return;
				}
				var remote = transportAttrs.get(Grpc.TRANSPORT_ATTR_REMOTE_ADDR);
				logger.info("Node {} — client disconnected: {}", grpcPort, remote);
				rateLimiter.connectionClosed();
			}
		};

		@SuppressWarnings("Convert2Lambda")
		ServerInterceptor rpcInterceptor = new ServerInterceptor() {
			@Override
			public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(
					ServerCall<ReqT, RespT> call, Metadata headers, ServerCallHandler<ReqT, RespT> next) {
				String method = call.getMethodDescriptor().getFullMethodName();
				var remote = call.getAttributes().get(Grpc.TRANSPORT_ATTR_REMOTE_ADDR);
				String peer = remote != null ? remote.toString() : "unknown";
				logger.info("Node {} — {} from {}", grpcPort, method, peer);
				Context ctx = Context.current().withValue(PEER_KEY, peer);
				// Forward raw Bearer token so auth-exempt services (Mint) can
				// manually validate the caller for specific RPCs.
				String authHeader = headers.get(AUTH_HEADER_KEY);
				if (authHeader != null && authHeader.startsWith("Bearer ")) {
					ctx = ctx.withValue(RAW_AUTH_TOKEN_KEY, authHeader.substring(7));
				}
				return Contexts.interceptCall(ctx, call, headers, next);
			}
		};

		// Build gRPC server with TLS
		ImmutableCertChain grpcTlsChain = ImmutableCertChain.from(cfg.getTls());
		SslContext grpcSslContext;
		try {
			SslContextBuilder sslBuilder = SslContextBuilder.forServer(
					grpcTlsChain.getEffectiveKey(),
					grpcTlsChain.leaf().getX509Certificate())
					.clientAuth(ClientAuth.NONE);
			grpcSslContext = GrpcSslContexts.configure(sslBuilder).build();
		} catch (Exception e) {
			throw new RuntimeException("Failed to configure gRPC TLS", e);
		}

		NettyServerBuilder serverBuilder = permitPlatformKeepalive(NettyServerBuilder.forPort(grpcPort))
				.sslContext(grpcSslContext)
				.addTransportFilter(transportFilter)
				.intercept(rpcInterceptor)
				.intercept(Auth.requestIdInterceptor())
				// Populate AUTH_HEADER_CTX_KEY so the generated Authorizer on the
				// C2S management wrappers (TenantAdmin) can read the bearer. This
				// interceptor only captures the header; it rejects nothing. The
				// authenticator installed immediately below is what enforces.
				.intercept(com.github.tacplusdev.kernel.model.chassis.grpcserver.Authorizer.headerCaptureInterceptor());

		// gRPC runs the last-added interceptor outermost, so the rate limiter must
		// be added before the authenticator to run *inside* it: the limiter reads
		// the verified caller service path the authenticator publishes, to tell an
		// internal service->kernel state read from an end-user poll.
		serverBuilder.intercept(rateLimiter);
		serverBuilder.intercept(backendServers.getAuthenticator().callerInterceptor());

		// Load boundary metadata from registry.json (classpath resource generated by tacplus).
		RegistryReader registryReader;
		try {
			registryReader = RegistryReader.loadFromClasspath();
		} catch (java.io.IOException e) {
			logger.warn("Failed to load registry.json — map stats will lack boundary metadata", e);
			try {
				registryReader = RegistryReader.load(new java.io.ByteArrayInputStream("{}".getBytes()));
			} catch (java.io.IOException ignored) {
				throw new RuntimeException("unreachable");
			}
		}

		// Create cluster state publisher
		String nodeId = Objects.requireNonNull(
				hazelcast.getCluster().getLocalMember().getUuid().toString(),
				"nodeId");
		this.clusterPublisher = new ClusterStatePublisher(
				hazelcast,
				backendServers.services().getClusterMap(),
				manager.getMapRegistry(),
				cfg,
				grpcPort,
				rateLimiter,
				() -> Hazelcast.AdminTokenCacheStats.newBuilder()
						.setNodeId(nodeId)
						.setTimestampMs(System.currentTimeMillis())
						.build(),
				registryReader);

		// 6. Membership listener for cluster state publishing. Registered only
		// once clusterPublisher above is assigned: a join or leave landing before
		// that runs on a Hazelcast event thread, so the NPE it used to throw never
		// reached the constructor and the node came up looking healthy with the
		// publisher never told about the event. Startup is exactly when membership
		// events are most likely — this node is joining.
		hazelcast.getCluster().addMembershipListener(new MembershipListener() {
			@Override
			public void memberAdded(MembershipEvent e) {
				int totalSize = hazelcast.getCluster().getMembers().size();
				logger.info(
						"[node:{}] Member joined: {} — cluster size={}",
						grpcPort,
						e.getMember().getAddress(),
						totalSize);
				// Re-publish this node's signing keys into the now-merged IMap so
				// all nodes in the cluster can validate tokens this node issues.
				if (keyRotator != null) {
					keyRotator.republishCurrentKeys();
				}
				clusterPublisher.onMembershipChange();
			}

			@Override
			public void memberRemoved(MembershipEvent e) {
				int totalSize = hazelcast.getCluster().getMembers().size();
				logger.warn(
						"[node:{}] Member left: {} — cluster size={}",
						grpcPort,
						e.getMember().getAddress(),
						totalSize);
				clusterPublisher.onMembershipChange();
			}
		});

		// Register all gRPC services
		String clusterStateSvcName = "kernel.ClusterStateService";
		for (ServerServiceDefinition svc : networkServices) {
			if (svc.getServiceDescriptor().getName().equals(clusterStateSvcName)) {
				serverBuilder.addService(clusterSetLogLevelHandler.wrapWithSetLogLevel(svc));
			} else {
				serverBuilder.addService(svc);
			}
		}
		// Register libs gRPC services (ServiceConfigStateBackendService, etc.)
		for (ServerServiceDefinition svc : backendServers.sys().getGrpcServices()) {
			serverBuilder.addService(svc);
		}
		// allKeysSupplier (declared above) is the same source the authenticator's
		// key provider reads, so WatchJwks cannot disagree with verification.
		this.clusterService = new BackendServiceImpl(
				backendServer, grpcPort, hazelcast, cfg.getClusterName(), allKeysSupplier);
		serverBuilder.addService(clusterService);
		serverBuilder.addService(io.grpc.ServerInterceptors.interceptForward(
				jwkViewServer.bindService(),
				backendServers.getAuthenticator().callerInterceptor()));

		// Health service is always registered
		serverBuilder.addService(healthManager.getHealthService());

		// Kernel identity + tenancy control plane (the cluster trust root).
		{
			// SPIFFE trust domain (URI authority, no slash) plus deployment
			// location path. These replace the retired combined spiffe_prefix.
			String configuredTrustDomain = cfg.getSpiffeTrustDomain();
			final String spiffeTrustDomain = (configuredTrustDomain != null && !configuredTrustDomain.isEmpty())
					? configuredTrustDomain : "local.dev";
			final String spiffeLocationPath = cfg.getLocationPath();

			// Seed/refresh the root-admin cred_pairs (kernel.Config.root_cred_pairs)
			// into the root namespace's TenantConfig so MintClientToken can resolve
			// them (token namespace = root, full entitlements). This is what lets
			// the cluster/root admin call TenantAdmin to provision tenants/projects.
			try {
				TenantAdminServiceImpl.seedRootCredPairs(kernelConfigMap, cfg.getRootCredPairsList(),
						SpiffeIds.namespaceRoot());
			} catch (Exception e) {
				logger.warn("Failed to seed root cred_pairs: {}", e.getMessage());
			}

			// The tenants the deployment lists, under the tids it gave them (the
			// operator names their Kubernetes namespaces by tid before kernel
			// runs). Then every tenant still without a tid — written by a kernel
			// from before tids — gets one.
			TenantAdminServiceImpl.restoreBootstrapTenants(kernelConfigMap, cfg.getTenantsList(), tenantTypes);
			try {
				TenantIds.backfill(kernelConfigMap);
			} catch (Exception e) {
				logger.warn("Failed to backfill tenant ids: {}", e.getMessage());
			}
			// A declaration that would invalidate a tenant kernel holds (a type
			// in use removed, a selection no longer allowed, the personal identity
			// role on an ordinary tenant's type) stops kernel here.
			tenantTypes.checkHeld(kernelConfigMap);
			// The personal identity tenant, when a declared type carries the role,
			// is one of those tenants: write its fixed IdP set into its oauth
			// slice (see PersonalIdentityTenant). Kernel does not start without it.
			String personalNamespace = tenantTypes.personalNamespace();
			if (personalNamespace != null) {
				PersonalIdentityTenant.seed(kernelConfigMap, personalNamespace, cfg.getPeopleIdpCredentialsList());
			}
			// The fleet's record of deleted tenants keeps nothing of its own:
			// every start writes each tombstoned tid into it again (kernel#75).
			try {
				int recorded = TenantIds.recordDeletions(kernelConfigMap, backendServers.sys().getTenantDeletionsMap());
				logger.info("Recorded {} deleted tenant tid(s) in tenantdeletion.TenantDeletions", recorded);
			} catch (Exception e) {
				logger.error("Failed to record deleted tenants' tids: {}", e.getMessage());
			}
			// A backstop for kernel#31: a tenant name with a tid's shape is now
			// refused, so one found here predates the guard. It is reported,
			// not changed.
			try {
				List<String> tidShaped = TenantIds.tidShapedTenants(kernelConfigMap);
				for (String namespace : tidShaped) {
					logger.error("Tenant {} has a name with the shape of a tid (8 of [0-9a-z]): "
							+ "generated code can route it as that tid (tacplus-dev/tacplus#284)", namespace);
				}
				clusterPublisher.publishTidShapedTenants(tidShaped);
			} catch (Exception e) {
				logger.error("Failed to check tenant names for the shape of a tid: {}", e.getMessage());
			}

			// Mandatory, fail-closed Authorizer shared by the kernel's token-auth
			// gRPC wrappers. The kernel is the JWKS authority, so it uses a LOCAL
			// key source (verify against its own keys) rather than the
			// RemoteJwkSource consumers use. SPIFFE IDs are self-describing, so the
			// Authorizer derives caller scope from token subjects instead of a
			// configured prefix.
			this.kernelJwkSource = new LocalJwkSource(allKeysSupplier);
			this.kernelAuthorizer = new com.github.tacplusdev.kernel.model.chassis.grpcserver.Authorizer(
					this.kernelJwkSource);
			// The generated Authorizer has no tid check. Apply it here to every kernel gRPC service.
			serverBuilder.intercept(new TenantIncarnationInterceptor(allKeysSupplier, kernelConfigMap));
			Mint.registerMethodAuth(kernelAuthorizer);
			DeploymentConfigRead.registerMethodAuth(kernelAuthorizer);
			com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.CliTokenBroker.registerMethodAuth(kernelAuthorizer);
			TenantAdmin.registerMethodAuth(kernelAuthorizer);
			TenantProvisioning.registerMethodAuth(kernelAuthorizer);
			FencedLock.registerMethodAuth(kernelAuthorizer);

			seedServiceConfig(backendServers.sys().getServiceConfigStateMap(), spiffeTrustDomain, spiffeLocationPath);

			// Use schematic-issued signing chain from bootstrap config (intermediate CA).
			this.signingCa = ImmutableCertChain.from(cfg.getSigningCa());

			// Populate Ca.ca_certs with cluster root CA(s) from bootstrap config.
			for (X509.X509Cert rootCa : cfg.getClusterCaList()) {
				try {
					caState.putCaCerts(Objects.requireNonNull(rootCa.getId(), "rootCa.id"), rootCa);
				} catch (Exception e) {
					logger.warn("Failed to install cluster CA {}: {}", rootCa.getId(), e.getMessage());
				}
			}

			// Token issuer is the bare fleet origin, matching the gateway's
			// OIDC discovery issuer.
			String fqdn = cfg.getFqdn();
			final String tokenIssuer;
			if (fqdn != null && !fqdn.isEmpty()) {
				tokenIssuer = "https://" + fqdn;
				try {
					identityState.putFqdn(Kernel.IdentityFqdn.newBuilder().setFqdn(fqdn).build());
				} catch (Exception e) {
					logger.warn("Failed to publish FQDN: {}", e.getMessage());
				}
			} else {
				tokenIssuer = MetaData.PROJECT_NAME;
			}

			// Per-service connections for outbound S2S (OPA). Uses tacplus
			// ServiceConnection.channelFactory() — single code path for TLS context
			// + channel creation.
			com.github.tacplusdev.kernel.model.chassis.serviceconnection.ServiceConnection.ChannelFactory s2sChannelFactory;
			try {
				s2sChannelFactory = com.github.tacplusdev.kernel.model.chassis.serviceconnection.ServiceConnection.channelFactory(cfg.getTrustedCasList(), spiffeTrustDomain);
			} catch (Exception e) {
				throw new RuntimeException("Failed to create S2S channel factory", e);
			}

			var opaConn = new com.github.tacplusdev.kernel.model.chassis.serviceconnection.ServiceConnection("opa", s2sChannelFactory);
			// Per-tenant Stratum connections are pooled by tid.
			var stratumConns = new com.github.tacplusdev.kernel.model.chassis.serviceconnection.TenantConnections("stratum", s2sChannelFactory);
			// Eventbus takes kernel's hops of a traced call (kernel#113): the
			// generated wrappers' TraceEvents, through tracePublisher below.
			var eventbusConn = new com.github.tacplusdev.kernel.model.chassis.serviceconnection.ServiceConnection("eventbus", s2sChannelFactory);

			// Feed ServiceHealthState into the OPA ServiceConnection.
			var healthMap = backendServers.sys().getServiceHealthMap(); // the health root is the sys contract's now
			final String selfGrpcHost = selfAdvertisedHost(members, hostname);
			Runnable pollHealth = () -> {
				// Self-register the kernel as a resolvable backend so the gateway
				// can proxy /kernel.* RPCs (Mint / TenantAdmin / CliTokenBroker)
				// to it. Endpoint is this node's member FQDN (selfAdvertisedHost)
				// on the gRPC port (server-TLS, no client cert).
				try {
					var ib = com.github.tacplusdev.kernel.model.types.sys.healthreport.Healthreport.ServiceInstanceHealth.newBuilder()
							.setId("kernel@" + instanceName)
							.setServiceId("kernel")
							.setInstanceId(instanceName)
							.setStatus(com.github.tacplusdev.kernel.model.types.sys.healthreport.Healthreport.InstanceStatus.INSTANCE_STATUS_HEALTHY);
					ib.getGrpcEndpointBuilder().setHost(selfGrpcHost).setPort(grpcPort);
					healthMap.putInstances("kernel@" + instanceName, ib.build());
				} catch (Exception e) {
					logger.debug("kernel self-register failed: {}", e.getMessage());
				} catch (Throwable e) {
					// Not Exception: an Error would cancel the schedule; log it loudly.
					logger.warn("kernel self-register failed: {}", e.toString());
				}
				try {
					var instances = new java.util.ArrayList<>(healthMap.proto().getInstancesList());
					var relevant = new java.util.ArrayList<com.github.tacplusdev.kernel.model.types.sys.healthreport.Healthreport.ServiceInstanceHealth>();
					var stratumInstances = new java.util.ArrayList<com.github.tacplusdev.kernel.model.types.sys.healthreport.Healthreport.ServiceInstanceHealth>();
					var eventbusInstances = new java.util.ArrayList<com.github.tacplusdev.kernel.model.types.sys.healthreport.Healthreport.ServiceInstanceHealth>();
					for (var inst : instances) {
						var ep = inst.getGrpcEndpoint();
						if (ep == null || ep.getHost().isEmpty() || ep.getPort() <= 0) continue;
						if (inst.getServiceId().equals(opaConn.serviceId())) {
							relevant.add(inst);
						} else if (inst.getServiceId().equals(stratumConns.serviceId())) {
							stratumInstances.add(inst);
						} else if (inst.getServiceId().equals(eventbusConn.serviceId())) {
							eventbusInstances.add(inst);
						}
					}
					opaConn.reconcileFromHealth(relevant);
					stratumConns.reconcileFromHealth(stratumInstances);
					eventbusConn.reconcileFromHealth(eventbusInstances);
				} catch (Throwable e) {
					// Throwable, not Exception: anything a tick throws cancels the schedule.
					logger.warn("Health update failed: {}", e.getMessage());
				}
			};

			// GrpcClients with a per-target ChannelProvider for OPA. The token
			// provider self-mints a kernel service token (kernel IS the issuer).
			// (tacplus v1.2.187 folded the vservices.GrpcS2SClients aggregator into
			// the generated s2sm.internal.grpc.clients.GrpcClients.)
			var grpcClients = new com.github.tacplusdev.kernel.model.s2sm.internal.grpc.clients.GrpcClients(
					new com.github.tacplusdev.kernel.model.chassis.serviceconnection.ServiceConnection.ChannelProvider(opaConn),
					new com.github.tacplusdev.kernel.model.chassis.serviceconnection.ServiceConnection.ChannelProvider(stratumConns),
					aud -> () -> {
						try {
							return mintSelfToken(keyRotator, tokenIssuer, aud, () -> spiffeTrustDomain);
						} catch (Exception e) {
							throw new RuntimeException("failed to self-mint token for " + aud, e);
						}
					});

			healthPoller.scheduleWithFixedDelay(pollHealth, 0, 5, TimeUnit.SECONDS);

			// The trace topic's publisher (kernel#113, tacplus#265): what every
			// generated ServiceManager wires into its wrappers, wired here because
			// kernel builds its wrappers itself. Kernel's own service token for
			// eventbus, self-minted as for OPA.
			// trace: unrelated: each publish carries the hop's TraceEvent, whose
			// trace_id (field 1) is the trace; the publish itself is not a hop.
			var traceBus = new com.github.tacplusdev.kernel.model.s2sm.internal.state.services.eventbus.traceeventbus.StateClient();
			traceBus.setChannel(
					new com.github.tacplusdev.kernel.model.chassis.serviceconnection.ServiceConnection.ChannelProvider(eventbusConn),
					selfBearer(() -> {
						try {
							return mintSelfToken(keyRotator, tokenIssuer, "eventbus", () -> spiffeTrustDomain);
						} catch (Exception e) {
							throw new RuntimeException("failed to self-mint token for eventbus", e);
						}
					}));
			var tracePublisher = new KernelTracePublisher(traceBus::publishToTraceEvents);
			tracePublisher.start();

			// Publish committed tenant identities after restoration, reserved tenants and backfill.
			tenantRegistry.bindConfiguredDelegates(cfg);
			identitySnapshot.startDirectory(backendServers.services().getTenantDirectoryMap());

			// Both OPA clients (user-entitlement eval + proxy-policy eval). Each is
			// @Nullable in IdentityServiceImpl — null when OPA isn't reachable.
			var userEntitlementsOpa = grpcClients.vservices().userentitlementsOpaEval();
			var proxyPolicyOpa = grpcClients.vservices().proxypolicyOpaEval();
			KubernetesTokenVerifier kubernetesTokenVerifier = kubernetesTokenVerifier();

			var peopleGraph = identitySnapshot.peopleGraph(people, peopleClock, tenantTypes.personalNamespace());
			var identityService = new IdentityServiceImpl(
					cfg.getDefaultTokenExpirySeconds(),
					cfg.getAccessTokenLifetimeSeconds(),
					cfg.getRefreshTokenLifetimeSeconds(),
					cfg.getMaxTokenLifetimeSeconds(),
					cfg.getOfflineTokenLifetimeSeconds(),
					keyRotator,
					allKeysSupplier,
					// Config.delegates, then the ones the tenant registry derives.
					tenantRegistry::trustedDelegates,
					() -> liveGrants,
					// RevokeGrant's single write path: replace the record carrying the
					// same id in place, so the live list a concurrent mint reads is
					// never briefly missing the grant. A grant is marked revoked, never
					// removed, so the list length is stable and the audit trail survives.
					updated -> {
						for (int i = 0; i < liveGrants.size(); i++) {
							if (liveGrants.get(i).getId().equals(updated.getId())) {
								liveGrants.set(i, updated);
								return;
							}
						}
						throw new IllegalStateException("grant " + updated.getId() + " is no longer in the live store");
					},
					com.github.tacplusdev.kernel.tacplusbackend.SecurityInterceptor.SERVICE_ENTITLEMENTS,
					signingCa,
					serviceName -> caState.getServiceCas(serviceName),
					(serviceName, certPair) -> {
						try {
							caState.putServiceCas(serviceName, certPair);
							// service_cas are currently rebuilt on demand at startup, not
							// rehydrated from disk, so keep cert minting off the identity
							// snapshot hot path.
						} catch (Exception e) {
							throw new RuntimeException("putServiceCas failed", e);
						}
					},
					() -> spiffeTrustDomain,
					tokenIssuer,
					userEntitlementsOpa,
					proxyPolicyOpa,
					kernelConfigMap,
					workloadState,
					principalState,
					identitySnapshot,
					kubernetesTokenVerifier,
					kubernetesTokenAudience(cfg),
					webauthnRelyingParty(),
					peopleGraph);
			identityService.setPeopleSignupsPaused(cfg::getPeopleSignupsPaused);
			identityService.setPersonalNamespace(tenantTypes.personalNamespace());
			// The tenants' sign-in settings, from their stored configs (kernel#134).
			identityService.setTenantSettings(new TenantSettings(kernelConfigMap)::byNamespace);
			// GCE instance identity tokens (kernel#80): only with an audience
			// configured does kernel take them, or read Google's JWKS at all.
			String gceIdentityAudience = cfg.getGceIdentityAudience();
			if (!gceIdentityAudience.isEmpty()) {
				identityService.setGceIdentity(new GceIdentityTokenVerifier(GoogleJwksKeySource.google(),
						() -> System.currentTimeMillis() / 1000), gceIdentityAudience);
				logger.info("Taking GCE instance identity tokens for audience {}", gceIdentityAudience);
			}
			// The trace roles (kernel#113): unset is the Skipper and the Admiral.
			configureTraceRoles(identityService, cfg);
			this.xidAgeing = new XidAgeing(identityService.identityGraph(), cfg.getXidAgeingPeriodSeconds(),
					System::currentTimeMillis);

			Mint mintWrapper = new Mint(identityService, kernelAuthorizer);
			// minter.Minter: the sys minting contract every service's generated
			// ServiceManager calls; kernel hosts it (routing label kernel). The
			// same IdentityServiceImpl implements it.
			Minter minterWrapper = new Minter(identityService, kernelAuthorizer) {
				@Override
				public void mintX509Cert(Tokenrequest.X509MintRequest request,
						io.grpc.stub.StreamObserver<X509.X509CertChain> responseObserver) {
					try {
						logger.info("X509Mint direct dispatch aud={}, inputToken={}, keyId={}, issuer={}, exp={}",
								request.getAud(),
								!request.getInputToken().isEmpty(),
								request.hasCertRequest() && request.getCertRequest().hasKey()
										? request.getCertRequest().getKey().getId()
										: "",
								request.hasCertRequest() ? request.getCertRequest().getIssuer() : "",
								request.hasCertRequest() ? request.getCertRequest().getExp() : 0);
						X509.X509CertChain response = identityService.mintX509Cert(null, request);
						responseObserver.onNext(response);
						responseObserver.onCompleted();
					} catch (Exception e) {
						logger.error("X509Mint direct dispatch failed", e);
						responseObserver.onError(toGrpcError(e));
					}
				}
			};
			var userMintWrapper = new UserMint(identityService, kernelAuthorizer);
			traceMints(instanceName, tracePublisher::publish, mintWrapper, minterWrapper, userMintWrapper);
			ServerServiceDefinition mintServiceDefinition = mintWrapper.bindService();
			serverBuilder.addService(mintServiceDefinition);
			ServerServiceDefinition minterServiceDefinition =
					ensureMintX509CertBinding(minterWrapper.bindService(), identityService);
			serverBuilder.addService(minterServiceDefinition);
			// The rate limiter was built before these services existed, so its
			// classification map has no entry for their methods — and an
			// unclassified method is exempt. Register them now so credential
			// issuance is bounded per caller.
			rateLimiter.registerServices(List.of(mintServiceDefinition, minterServiceDefinition));
			logger.info("MintService registered on gRPC server ({} delegates, methods={})",
					tenantRegistry.trustedDelegates().size(), methodNames(mintServiceDefinition));
			logger.info("minter.Minter (sys minting contract) registered on gRPC server (methods={})",
					methodNames(minterServiceDefinition));

			// UserMint — the same IdentityServiceImpl, seen from the client side.
			// MintDelegateOfflineToken's caller is a PERSON holding their own
			// bearer token, so it is declared (spec.service_c2s) on its own
			// service (tacplus refuses two caller surfaces on one service) and
			// the gateway reaches it through its ordinary generic C2S routing —
			// no hand-written gateway front (token-management decision item 7).
			//
			// The authenticate func is token-only for the same reason
			// PersonalIdentity's is: the wrapper passes no target namespace for an
			// auth_any_user RPC with no target_namespace_field, and the
			// at-or-below rule would refuse the ordinary user callers this RPC
			// exists for. The handler re-reads and re-verifies the caller's token
			// itself (verifiedCallerToken) to get the subject it mints against.
			userMintWrapper.setAuthenticateFunc((UserMint.Authenticator) targetNamespace ->
					com.github.tacplusdev.kernel.model.chassis.grpcserver.Authorizer
							.identityClaims(kernelAuthorizer.authenticateWithToken(
									com.github.tacplusdev.kernel.model.chassis.grpcserver.Authorizer.AUTH_HEADER_CTX_KEY
											.get())));
			ServerServiceDefinition userMintServiceDefinition = userMintWrapper.bindService();
			serverBuilder.addService(userMintServiceDefinition);
			// Rate-limited for the same reason Mint is: this RPC issues a
			// credential, and it kept that property when it moved off Mint.
			rateLimiter.registerServices(List.of(userMintServiceDefinition));
			logger.info("UserMintService registered on gRPC server (methods={})",
					methodNames(userMintServiceDefinition));

			// TLS certificate lifecycle service (tlscert.TlsCertService/ManageCert
			// bidi stream): kernel is the cluster cert authority for auto_tls
			// services. Each service streams here to obtain/renew its per-instance
			// TLS cert under its per-service intermediate CA (Ca state). Without
			// this, services cannot get serving certs and never become ready.
			var tlsCertService = new TlsCertServiceImpl(
					cfg.getTlsCertLifetimeSeconds() > 0 ? cfg.getTlsCertLifetimeSeconds() : 86400,
					signingCa,
					serviceName -> caState.getServiceCas(serviceName),
					(serviceName, certPair) -> {
						try {
							caState.putServiceCas(serviceName, certPair);
							// service_cas are currently rebuilt on demand at startup, not
							// rehydrated from disk, so keep cert minting off the identity
							// snapshot hot path.
						} catch (Exception e) {
							throw new RuntimeException("putServiceCas failed", e);
						}
					},
					() -> spiffeTrustDomain,
					allKeysSupplier,
					workloadState,
					kernelConfigMap);
			serverBuilder.addService(tlsCertService);
			logger.info("TlsCertService registered (ManageCert auto-TLS, cert lifetime={}s)",
					cfg.getTlsCertLifetimeSeconds() > 0 ? cfg.getTlsCertLifetimeSeconds() : 86400);

			// CLI token broker — mediates nonce matching between oauth instances.
			var cliTokenBroker = new CliTokenBrokerServiceImpl(identityService, hazelcast);
			var cliTokenBrokerWrapper = new com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.CliTokenBroker(cliTokenBroker, kernelAuthorizer);
			cliTokenBrokerWrapper.setInstanceId(instanceName);
			cliTokenBrokerWrapper.setTracePublisher(tracePublisher::publish);
			serverBuilder.addService(cliTokenBrokerWrapper);
			logger.info("CliTokenBrokerService registered on gRPC server");

			var deploymentConfigRead = new DeploymentConfigRead(
					new SanitizedConfigRead(() -> cfg), kernelAuthorizer);
			deploymentConfigRead.setInstanceId(instanceName);
			deploymentConfigRead.setTracePublisher(tracePublisher::publish);
			serverBuilder.addService(deploymentConfigRead);

			// Multi-tenancy control plane (uniform ROOT/TENANT/PROJECT tree). The
			// shared kernelAuthorizer enforces the entitlement + level-or-below
			// check (target_namespace_field) declaratively per the generated
			// wrapper. Mutating writes trigger a fresh disk snapshot.
			// DeleteTenant removes the rest of what kernel holds for the tenant
			// (memberships, grants, localities) through the identity service, and
			// records its tid in the fleet's tenantdeletion.TenantDeletions.
			var tenantDeletionsMap = backendServers.sys().getTenantDeletionsMap();
			var tenantAdminImpl = new TenantAdminServiceImpl(
					kernelConfigMap, () -> spiffeTrustDomain, identitySnapshot,
					(ns, tid) -> {
						tenantRegistry.purgeDeletedTenant(ns);
						return identityService.purgeDeletedTenant(ns, tid);
					},
					() -> TenantIds.recordDeletions(kernelConfigMap, tenantDeletionsMap), identitySnapshot,
					tenantTypes);
			var tenantAdminWrapper = new TenantAdmin(tenantAdminImpl, kernelAuthorizer);
			tenantAdminWrapper.setInstanceId(instanceName);
			tenantAdminWrapper.setTracePublisher(tracePublisher::publish);
			serverBuilder.addService(tenantAdminWrapper);
			var provisioning = new TenantProvisioning(tenantAdminImpl, kernelAuthorizer);
			provisioning.setInstanceId(instanceName);
			provisioning.setTracePublisher(tracePublisher::publish);
			serverBuilder.addService(provisioning);
			logger.info("TenantAdminService registered on gRPC server");

			// A user's own links and approvals. auth_any_user: the wrapper
			// verifies the token and nothing else, and the handler scopes every
			// call to the caller's own rows by reading the verified token.
			//
			// The authenticate func is token-only (authenticateWithToken), NOT the
			// generated ServiceManager's authenticateAtOrBelowWithToken: the
			// wrapper passes the fixed target "/" for an auth_any_user RPC with no
			// target_namespace_field, and the at-or-below rule against "/" admits
			// only a root-namespace caller — which would refuse every tenant
			// caller this service exists for. See the item's decision doc.
			var personalIdentityImpl = new PersonalIdentityServiceImpl(
					backendServers.services().getPrincipalMap(), tenantTypes.personalNamespace());
			var personalIdentityWrapper = new PersonalIdentity(personalIdentityImpl, kernelAuthorizer);
			personalIdentityWrapper.setInstanceId(instanceName);
			personalIdentityWrapper.setTracePublisher(tracePublisher::publish);
			personalIdentityWrapper.setAuthenticateFunc((PersonalIdentity.Authenticator) targetNamespace ->
					com.github.tacplusdev.kernel.model.chassis.grpcserver.Authorizer
							.identityClaims(kernelAuthorizer.authenticateWithToken(
									com.github.tacplusdev.kernel.model.chassis.grpcserver.Authorizer.AUTH_HEADER_CTX_KEY
											.get())));
			serverBuilder.addService(personalIdentityWrapper);
			logger.info("PersonalIdentityService registered on gRPC server");

			// FencedLock — kernel is the ONE service that embeds Ratis; every other
			// service calls this s2s surface instead of running its own Raft group.
			// Peers are the configured cluster members on member_listener's port, so
			// lock membership tracks cluster membership rather than a second topology.
			// Raft's bytes cross the network only on kernel's member port (#42):
			// server TLS with Config.tls plus a member:kernel token, never the old
			// unauthenticated ratis_listener, which nothing binds any more.
			var memberListener = cfg.getMemberListener();
			int memberPort = memberListener.getPort();
			var ratisGroup = RaftGroup.valueOf(RatisFencedLock.GROUP_ID, ratisPeers(members, memberPort));
			// The Raft log, under kernel's on-disk directory (Config.disk_dir).
			// Raft-log durability is what makes a fence token monotonic; it is not the
			// generic state durability kernel does not do.
			try {
				var kernelMemberPort = KernelMemberPort.create(cfg, spiffeTrustDomain,
						KernelMemberPort.tokenSource(keyRotator, tokenIssuer, () -> spiffeTrustDomain), keysByKid);
				this.fencedLock = RatisFencedLock.start(
						selfRatisPeerId(members, memberPort, hostname), ratisGroup, ratisStorage,
						kernelMemberPort, new java.net.InetSocketAddress(memberListener.getHost(), memberPort),
						snapshot.getFirstLoginFence());
			} catch (Exception e) {
				throw new IllegalStateException("failed to start the FencedLock Ratis peer on the member port", e);
			}
			peopleGraph.setFirstLoginFence(new RatisFirstLoginFence(fencedLock,
					selfRatisPeerId(members, memberPort, hostname).toString()));
			var fencedLockWrapper = new FencedLock(new FencedLockServiceImpl(fencedLock), kernelAuthorizer);
			fencedLockWrapper.setInstanceId(instanceName);
			fencedLockWrapper.setTracePublisher(tracePublisher::publish);
			serverBuilder.addService(fencedLockWrapper);
			logger.info("FencedLockService registered on gRPC server (member port={}, peers={})",
					memberPort, ratisGroup.getPeers().size());
		}

		this.grpcServer = serverBuilder.build();
		logger.info("Kernel node configured (grpcPort={})", grpcPort);
	}

	/**
	 * Every tacplus-generated client (ServiceConnection, IdentityManager) pings
	 * every 30s with keepAliveWithoutCalls, and every generated server permits
	 * pings down to 10s (tacplus keepaliveconst TimeSecs / PermitMinTimeSecs).
	 * This server is hand-written, so it must apply the same policy itself:
	 * grpc-java's default permits one ping per 5 minutes (2 hours with no
	 * active call) and answers a 30s pinger with GOAWAY ENHANCE_YOUR_CALM
	 * too_many_pings, tearing down every state Watch and identity stream a
	 * service holds open to kernel.
	 */
	static NettyServerBuilder permitPlatformKeepalive(NettyServerBuilder builder) {
		return builder
				.permitKeepAliveTime(10, java.util.concurrent.TimeUnit.SECONDS)
				.permitKeepAliveWithoutCalls(true);
	}

	// A first sign-in can write a new row without first editing a restored row.
	// Advance the shared clock even when the host clock moved back on restart.
	static FlockClock restorePeopleClock(String clusterId, Kernel.PeopleState table, java.util.function.LongSupplier wall) {
		var clock = new FlockClock(clusterId, wall);
		for (var entry : table.getEntriesList()) {
			if (!clock.observe(entry.getWritten())) {
				throw DiskStoreException.invalidData("Restored people entry ahead of local clock");
			}
		}
		return clock;
	}

	/**
	 * The Hazelcast member config for a defaulted kernel config. Member traffic is
	 * plain Hazelcast over TCP: open-source Hazelcast has no member TLS or member
	 * authentication (an enabled SSLConfig is refused at start with "SSL/TLS
	 * requires Hazelcast Enterprise Edition"), so none is configured (kernel#24).
	 */
	static com.hazelcast.config.Config hazelcastConfig(Kernel.Config cfg, String instanceName) {
		int hzPort = cfg.getHazelcastListener().getPort();

		var hzConfig = new com.hazelcast.config.Config();
		hzConfig.setClusterName(Objects.requireNonNull(cfg.getClusterName(), "clusterName"));
		hzConfig.setInstanceName(Objects.requireNonNull(instanceName, "instanceName"));
		hzConfig.setProperty(
				"hazelcast.partition.count",
				Objects.requireNonNull(String.valueOf(cfg.getPartitionCount()), "hazelcast.partition.count"));
		hzConfig.setProperty("hazelcast.logging.type", "slf4j");
		hzConfig.setProperty("hazelcast.phone.home.enabled", "false");

		// Network configuration. The port takes members only (kernel#47): with the
		// plain network config, open-source Hazelcast also accepts clients on it,
		// and kernel uses no Hazelcast client. The advanced config's endpoints
		// are exactly the ones listed, so a member endpoint and nothing else (no
		// client, REST, memcache or WAN endpoint) refuses the client protocol.
		var networkConfig = hzConfig.getAdvancedNetworkConfig();
		networkConfig.setEnabled(true);
		networkConfig.setMemberEndpointConfig(new ServerSocketEndpointConfig()
				.setPort(hzPort)
				.setPortAutoIncrement(false));

		var joinConfig = networkConfig.getJoin();
		joinConfig.getMulticastConfig().setEnabled(false);
		TcpIpConfig tcp = joinConfig.getTcpIpConfig();
		tcp.setEnabled(true);
		for (var member : cfg.getMembersList()) {
			String memberHost = Objects.requireNonNull(member.getHost(), "member.host");
			tcp.addMember(memberHost + ":" + hzPort);
		}

		hzConfig.getRestConfig().setEnabled(false);

		SerializerRegistry.register(hzConfig);
		return hzConfig;
	}

	/**
	 * ratisPeers maps the configured cluster members onto Raft peers on the
	 * member port (member_listener's port). The peer id IS the "host:port" string, so every kernel
	 * instance derives the same ids from the same config without a second
	 * identity to keep in sync.
	 */
	private static List<org.apache.ratis.protocol.RaftPeer> ratisPeers(List<com.github.tacplusdev.kernel.model.types.sys.host.HostOuterClass.Host> members, int port) {
		List<org.apache.ratis.protocol.RaftPeer> peers = new ArrayList<>(members.size());
		for (var member : members) {
			String host = Objects.requireNonNull(member.getHost(), "member.host");
			peers.add(RatisFencedLock.peer(host + ":" + port, host, port));
		}
		return peers;
	}

	/**
	 * selfRatisPeerId picks which of the configured members this process is.
	 *
	 * <p>A member whose host is this node's hostname, or whose first DNS label
	 * is (StatefulSet pod {@code kernel-1} is member {@code kernel-1.kernel}),
	 * is this node, decided by name alone. DNS cannot decide it on a rolling
	 * restart: the replaced pod comes back on a new IP while kube-dns keeps
	 * serving the old one for up to its cache TTL, so the new process resolved
	 * its own member to an address that was not its own, found no member, and
	 * exited — once per pod, every rolling restart.
	 *
	 * <p>Without a name match it falls back to resolving each member's host and
	 * asking whether the address is one of this machine's own, the way
	 * Hazelcast identifies itself from the same member list. Deriving it rather
	 * than configuring it keeps a node from being told it is a peer it is not.
	 */
	static org.apache.ratis.protocol.RaftPeerId selfRatisPeerId(List<com.github.tacplusdev.kernel.model.types.sys.host.HostOuterClass.Host> members, int port, String hostname) {
		for (var member : members) {
			String host = Objects.requireNonNull(member.getHost(), "member.host");
			if (!hostname.isEmpty() && (host.equals(hostname) || host.startsWith(hostname + "."))) {
				return org.apache.ratis.protocol.RaftPeerId.valueOf(host + ":" + port);
			}
		}
		for (var member : members) {
			String host = Objects.requireNonNull(member.getHost(), "member.host");
			try {
				var address = java.net.InetAddress.getByName(host);
				if (address.isAnyLocalAddress() || address.isLoopbackAddress()
						|| java.net.NetworkInterface.getByInetAddress(address) != null) {
					return org.apache.ratis.protocol.RaftPeerId.valueOf(host + ":" + port);
				}
			} catch (java.io.IOException e) {
				logger.debug("member {} is not a local address: {}", host, e.getMessage());
			}
		}
		throw new IllegalStateException(
				"none of the configured members resolves to a local address; "
						+ "this node cannot tell which FencedLock Raft peer it is");
	}

	/**
	 * selfAdvertisedHost is the host kernel registers as its own gRPC endpoint
	 * in the service-health state, the one every ServiceConnection("kernel")
	 * dials.
	 *
	 * <p>It is the host of this node's own member, matched by name the way
	 * {@link #selfRatisPeerId} matches it, when that host is a DNS name and not
	 * a bare label: the pod name {@code kernel-0} resolves only inside kernel's
	 * own namespace, while a tenant service runs in its own and reaches kernel
	 * only by the member's cluster FQDN (tacplus-dev/operator#87). Otherwise it
	 * is the hostname, else {@code kernel-0}, as before.
	 */
	static String selfAdvertisedHost(List<com.github.tacplusdev.kernel.model.types.sys.host.HostOuterClass.Host> members, String hostname) {
		if (hostname == null || hostname.isEmpty() || hostname.equals("0.0.0.0")) {
			return "kernel-0";
		}
		for (var member : members) {
			String host = Objects.requireNonNull(member.getHost(), "member.host");
			if (host.startsWith(hostname + ".")) {
				return host;
			}
			if (host.equals(hostname)) {
				return hostname;
			}
		}
		return hostname;
	}

	/**
	 * Seeds ServiceConfigState with the trust domain and location path so all
	 * services build identities under the same self-describing SPIFFE root.
	 *
	 * <p>putConfig validates the whole Config, and a Config carrying only these
	 * two fields is refused ({@code listen_address} is required). So the two are
	 * merged into what the root already holds, and the rest is defaulted with the
	 * same {@code configDefaults} every service applies to the Config it fetches
	 * from here: what a service ends up with is unchanged, the seed just lands.
	 */
	static void seedServiceConfig(
			com.github.tacplusdev.kernel.tacplusbackend.sys.grpcconfig.ServiceConfigStateMap serviceConfigState,
			String spiffeTrustDomain, String spiffeLocationPath) {
		try {
			serviceConfigState.putConfig(
					com.github.tacplusdev.kernel.model.types.sys.grpcconfig.Helpers
							.configDefaults(serviceConfigState.getConfig().toBuilder()
									.setSpiffeTrustDomain(spiffeTrustDomain)
									.setLocationPath(spiffeLocationPath)
									.build())
							.build());
			logger.info("Seeded ServiceConfigState spiffe_trust_domain={}, location_path={}",
					spiffeTrustDomain, spiffeLocationPath);
		} catch (Exception e) {
			logger.warn("Failed to seed ServiceConfigState: {}", e.getMessage());
		}
	}

	/**
	 * Wraps a {@code verifying_keys} state read so that one failed read cannot
	 * empty the key set kernel serves.
	 *
	 * <p>Kernel keeps its own two active signing keys published for as long as
	 * it is running, and {@link KeyRotator}'s sweep never evicts them, so the
	 * set going empty is not a state the cluster reaches legitimately. Both an
	 * outright exception and an empty result after keys have been seen are
	 * therefore treated as a failed read, and the last successfully-read set is
	 * returned instead. Only a genuine cold start, where no read has ever
	 * succeeded, yields an empty list.
	 *
	 * <p>Serving a stale verifying key is the safe direction to fail: every JWK
	 * carries its own {@code exp} and every consumer still checks token expiry,
	 * whereas serving none rejects every caller on the platform at once.
	 */
	static Supplier<List<JwkOuterClass.Jwk>> lastKnownGoodVerifyingKeys(
			Supplier<List<JwkOuterClass.Jwk>> reader) {
		final java.util.concurrent.atomic.AtomicReference<List<JwkOuterClass.Jwk>> lastGood =
				new java.util.concurrent.atomic.AtomicReference<>(List.of());
		return () -> {
			List<JwkOuterClass.Jwk> keys;
			try {
				keys = List.copyOf(reader.get());
			} catch (Exception e) {
				List<JwkOuterClass.Jwk> previous = lastGood.get();
				logger.warn("Failed to read verifying keys ({}); serving last-known-good set of {} key(s)",
						e.getMessage(), previous.size());
				return previous;
			}
			if (keys.isEmpty()) {
				List<JwkOuterClass.Jwk> previous = lastGood.get();
				if (!previous.isEmpty()) {
					logger.warn("verifying_keys read came back empty; serving last-known-good set of {} key(s)",
							previous.size());
					return previous;
				}
				return keys;
			}
			lastGood.set(keys);
			return keys;
		};
	}

	private void installTrustedCas(List<X509.X509Cert> configCas) {
		var map = backendServers.services().getTrustedCaMap();
		int installed = 0;
		for (var ca : configCas) {
			String caId = Objects.requireNonNull(ca.getId(), "trustedCa.id");
			if (caId.isEmpty()) {
				logger.warn("Skipping trusted CA without id");
				continue;
			}
			try {
				map.putTrustedCas(caId, ca);
				installed++;
			} catch (Exception e) {
				logger.warn("Failed to install trusted CA {}: {}", caId, e.getMessage());
			}
		}
		if (installed > 0) {
			logger.info("Installed {} trusted CA(s) into TrustedCaState", installed);
		}
	}

	/**
	 * Installs the bundle's per-service configs into the ConfigHolder boundary maps.
	 * Kernel runs this on every start and the bundle always wins: every root the
	 * bundle carries is overwritten, whether or not it already holds a config.
	 * Config is code, so the git-committed bundle is the single source of truth —
	 * a changed bundle value always becomes live on the next restart or roll, and
	 * the bundle is the only writer: a config change is a bundle change plus a
	 * deploy, for every service alike.
	 */
	private void installConfigHolder(Kernel.Config config) {
		if (!config.hasConfigs()) {
			logger.info("No configs in Config — config state maps unchanged");
			return;
		}
		int installed = backendServers.services().installServices(config.getConfigs());
		logger.info("Installed {} config(s) into per-service config state maps "
				+ "(bundle wins, every seeded root overwritten)", installed);
	}

	/**
	 * The KeyRotator's key-change hook: writes a fresh identity snapshot and pushes
	 * the new key set to the kernel's own Authorizer at once.
	 *
	 * <p>Without the second half the Authorizer stayed up to LocalJwkSource's
	 * refresh interval behind a rotation and rejected tokens signed with the key
	 * this node had just published as "unknown signing key", so an RPC to
	 * TenantAdmin or FencedLock right after a rotation failed UNAUTHENTICATED —
	 * a status the caller cannot usefully retry.
	 *
	 * <p>Safe to call from any thread. The rotator only invokes it from
	 * {@code start()} onward, which is {@link #start()}, i.e. after construction;
	 * the guard mirrors {@link #saveIdentitySnapshot}'s.
	 */
	private void onSigningKeysChanged() {
		saveIdentitySnapshot();
		LocalJwkSource source = kernelJwkSource;
		if (source != null) {
			source.refreshNow();
		}
	}

	// An empty fallback here would overwrite even the recovery copies on erasure.
	static <T> Supplier<T> snapshotReader(String field, Callable<T> reader) {
		return () -> {
			try {
				return reader.call();
			} catch (Exception e) {
				throw DiskStoreException.io("Failed to read " + field + " for snapshot", e);
			}
		};
	}

	/** Writes kernel's identity snapshot to disk; safe to call from any thread. */
	private void saveIdentitySnapshot() {
		if (identitySnapshot != null) {
			identitySnapshot.save();
		}
	}

	/**
	 * Rehydrates Hazelcast-backed state from the loaded disk snapshot: the public
	 * verifying set, the cluster CA + per-service intermediate CAs, the
	 * tenant/project tree, and workload revocations. Signing keys are restored
	 * separately into the KeyRotator. A null snapshot (cold start) is a no-op.
	 */
	/**
	 * Re-applies the identity snapshot's grant revocations onto the boot-seeded live grants.
	 *
	 * <p>Config.grants remains the source of truth for WHICH grants exist — the
	 * catalog is seeded from config at every boot, so a grant added to config
	 * appears without a snapshot round-trip. Only {@code revoked_at_ms} is
	 * restored from the snapshot, because that is the one field the runtime
	 * (RevokeGrant) writes and config cannot know about: without this, a restart
	 * would silently resurrect every revoked delegation.
	 *
	 * <p>Package-private so the restart half of the revocation proof can exercise
	 * the real boot path rather than a copy of it.
	 */
	static void restoreGrantRevocations(
			Kernel.KernelDiskState snapshot, java.util.List<Kernel.Grant> liveGrants) {
		if (snapshot == null || snapshot.getGrantRevocationsCount() == 0) {
			return;
		}
		java.util.Map<String, Long> revokedById = new java.util.HashMap<>();
		for (var row : snapshot.getGrantRevocationsList()) {
			revokedById.put(row.getGrantIdSha256(), row.getRevokedAtMs());
		}
		int restored = 0;
		for (int i = 0; i < liveGrants.size(); i++) {
			Kernel.Grant live = liveGrants.get(i);
			Long revokedAtMs = revokedById.get(IdentitySnapshot.grantKey(live.getId()));
			if (revokedAtMs != null && live.getRevokedAtMs() == 0) {
				liveGrants.set(i, live.toBuilder().setRevokedAtMs(revokedAtMs).build());
				restored++;
			}
		}
		if (restored > 0) {
			logger.info("Restored {} revoked standing delegation(s) from the disk snapshot", restored);
		}
	}

	/** What {@link #migratePersonalPrincipals} did, for its log line and its test. */
	record PersonalPrincipalMigration(int migrated, int credentials, int dropped, int ignoredLinkRows) {
	}

	/**
	 * The one-time migration of kernel#18: the retired {@code /people/<pid>}
	 * device principals a pre-#18 snapshot still carries move onto the XIDs their
	 * device links name.
	 *
	 * <p>A principal is migrated when its live link edges into the personal
	 * identity tenant name exactly one person who is still live
	 * (following a merge's redirect to the survivor): its credentials become that
	 * person's {@code Person.devices}, keeping their ids, keys and revocation
	 * marks. Every other principal — no live link, a link to more than one
	 * person, a disabled principal, a person deleted since — is DROPPED, and
	 * counted: a device nobody linked authorized nothing, and only a personal
	 * login may anchor an XID. Its tenant memberships are dropped either way; the
	 * exchange that read them is retired. A credential some person already
	 * holds is not copied a second time.
	 *
	 * <p>The link edges are read from the snapshot itself: the tenant-user link
	 * registry is retired with the {@code linked} claim (kernel#4), so they are
	 * never restored into live state. Beyond naming a device's person they are
	 * IGNORED, and counted: an old snapshot holding them boots, and the next one
	 * written carries none.
	 * Runs after the people are restored, and writes nothing back to disk
	 * itself: until the next identity write the old snapshot still holds the
	 * rows, and replaying it gives the same result.
	 *
	 * <p>Fails closed like the restores around it: a migration that cannot be
	 * applied refuses the boot rather than lose devices silently.
	 */
	static PersonalPrincipalMigration migratePersonalPrincipals(
			Kernel.KernelDiskState snapshot,
			com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap principalState,
			@javax.annotation.Nullable String personalNamespace) {
		String peoplePrefix = RETIRED_DEVICE_ROOT;
		int migrated = 0;
		int credentials = 0;
		int dropped = 0;
		List<Kernel.TenantUserLinks> rows =
				snapshot == null ? List.of() : snapshot.getTenantUserLinksList();
		try {
			for (Kernel.PersonalPrincipal principal
					: snapshot == null ? List.<Kernel.PersonalPrincipal>of() : snapshot.getPersonalPrincipalsList()) {
				String xid = principal.getDisabledAtMs() != 0 ? null
						: linkedPerson(rows, peoplePrefix + principal.getPrincipalId() + "|", principalState,
								personalNamespace);
				if (xid == null) {
					dropped++;
					continue;
				}
				Kernel.Person person = principalState.getPeople(xid);
				Kernel.Person.Builder updated = person.toBuilder();
				for (Kernel.PersonalCredential credential : principal.getCredentialsList()) {
					if (updated.getDevicesCount() < MAX_DEVICES_PER_PERSON
							&& !deviceHeld(principalState, credential.getCredentialId())) {
						updated.addDevices(credential);
						credentials++;
					}
				}
				principalState.putPeople(xid, updated.build());
				migrated++;
			}
		} catch (Exception e) {
			logger.error("Failed to migrate the /people device principals onto their XIDs — refusing "
					+ "to start with a partial migration: {}", e.getMessage(), e);
			throw new IllegalStateException(
					"kernel refuses to start: /people device principals could not be migrated", e);
		}
		if (migrated + dropped > 0) {
			logger.info("Migrated {} /people device principal(s) ({} credential(s)) onto their XIDs; "
					+ "dropped {} with no live link to exactly one person",
					migrated, credentials, dropped);
		}
		if (!rows.isEmpty()) {
			logger.info("Ignored {} retired tenant-user link row(s) in the disk snapshot (kernel#4)",
					rows.size());
		}
		return new PersonalPrincipalMigration(migrated, credentials, dropped, rows.size());
	}

	/**
	 * The retired device root, {@code /people/<pid>} (a root, never a tenant);
	 * tacplus#131 removed it from the SPIFFE grammar.
	 */
	private static final String RETIRED_DEVICE_ROOT = "/people/";

	/** {@code Person.devices}'s {@code assert_max_size}. */
	private static final int MAX_DEVICES_PER_PERSON = 16;

	/**
	 * The XID a device principal's live edges into the personal identity tenant
	 * name, following merge redirects, when they name exactly one live person;
	 * else null, as always when there is no such tenant.
	 */
	private static String linkedPerson(List<Kernel.TenantUserLinks> rows, String deviceKeyPrefix,
			com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap principalState,
			@javax.annotation.Nullable String personalNamespace) {
		String found = null;
		for (Kernel.TenantUserLinks row : rows) {
			if (!row.getUserKey().startsWith(deviceKeyPrefix)) {
				continue;
			}
			for (Kernel.TenantUserLink link : row.getLinksList()) {
				if (link.getRevokedAtMs() != 0 || !link.getPeerNamespace().equals(personalNamespace)) {
					continue;
				}
				String xid = SpiffeIds.xidOf(link.getPeerSubject());
				Kernel.Person person = xid == null ? Kernel.Person.getDefaultInstance() : principalState.getPeople(xid);
				for (int hops = 0; hops < 16 && !person.getMergedIntoXid().isEmpty(); hops++) {
					person = principalState.getPeople(person.getMergedIntoXid());
				}
				if (person.getXid().isEmpty() || person.getDisabledAtMs() != 0 || person.getDeletedAtMs() != 0
						|| !person.getMergedIntoXid().isEmpty()) {
					continue;
				}
				if (found != null && !found.equals(person.getXid())) {
					return null;
				}
				found = person.getXid();
			}
		}
		return found;
	}

	/** Whether any person already holds the device credential {@code credentialId}. */
	private static boolean deviceHeld(
			com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap principalState,
			String credentialId) throws ProtoException {
		for (Kernel.Person person : principalState.proto().getPeopleList()) {
			for (Kernel.PersonalCredential device : person.getDevicesList()) {
				if (credentialId.equals(device.getCredentialId())) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Restores the XID-keyed people and their link index from the disk snapshot
	 * into the live {@code PrincipalState} boundary.
	 *
	 * <p>Fails closed: a person whose row
	 * or link does not come back is not merely absent, they are minted a NEW XID
	 * on their next login — and the XID is the one thing about a person that
	 * must never change.
	 */
	static void restorePeople(
			Kernel.KernelDiskState snapshot,
			com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap principalState) {
		if (snapshot == null || (snapshot.getPeopleCount() == 0 && snapshot.getIdentityLinksCount() == 0
				&& snapshot.getCompanyMappingsCount() == 0 && snapshot.getPairwiseIdsCount() == 0)) {
			return;
		}
		try {
			for (Kernel.Person person : snapshot.getPeopleList()) {
				// Older snapshots kept a second copy of the survivor's personal links
				// on each merge redirect. It must not outlive an unlink or deletion.
				if (!person.getMergedIntoXid().isEmpty() && person.getLinksCount() != 0) {
					person = person.toBuilder().clearLinks().build();
				}
				principalState.putPeople(
						Objects.requireNonNull(person.getXid(), "person.xid"), person);
			}
			for (Kernel.IdentityLinkRow link : snapshot.getIdentityLinksList()) {
				principalState.putIdentityLinks(
						Objects.requireNonNull(link.getLinkKey(), "identity_links.link_key"), link);
			}
			for (Kernel.CompanyMapping mapping : snapshot.getCompanyMappingsList()) {
				principalState.putCompanyMappings(
						Objects.requireNonNull(mapping.getMappingKey(), "company_mappings.mapping_key"), mapping);
			}
			for (Kernel.PairwiseIdRow row : snapshot.getPairwiseIdsList()) {
				principalState.putPairwiseIds(
						Objects.requireNonNull(row.getPairwiseId(), "pairwise_ids.pairwise_id"), row);
			}
			logger.info("Restored {} person row(s), {} identity link(s), {} company mapping(s) and {} "
					+ "pairwise identifier(s) from the disk snapshot",
					snapshot.getPeopleCount(), snapshot.getIdentityLinksCount(),
					snapshot.getCompanyMappingsCount(), snapshot.getPairwiseIdsCount());
		} catch (Exception e) {
			logger.error("Failed to restore people from the disk snapshot — refusing to start with "
					+ "a partial restore: {}", e.getMessage(), e);
			throw new IllegalStateException(
					"kernel refuses to start: people could not be restored from the disk snapshot", e);
		}
	}

	/**
	 * Collects every full tenant namespace a {@code ConfigState} implies.
	 *
	 * <p>Live ID rows retain a tenant's namespace even if it has no config
	 * and its last project was deleted. The sibling keys also cover stores
	 * written before tenant IDs existed.
	 */
	static java.util.Set<String> tenantNamespaces(List<Kernel.TenantIdRow> ids,
			List<Kernel.TenantConfigEntry> tenantConfigs, List<Kernel.ProjectConfigEntry> projectConfigs) {
		java.util.Set<String> keys = new java.util.LinkedHashSet<>();
		for (Kernel.TenantIdRow row : ids) {
			if (row.getTombstonedAtMs() == 0) {
				keys.add(row.getTenantNamespace());
			}
		}
		for (Kernel.TenantConfigEntry e : tenantConfigs) {
			keys.add(e.getTenantName());
		}
		for (Kernel.ProjectConfigEntry e : projectConfigs) {
			String pk = e.getProjectNamespace();
			int slash = pk.lastIndexOf('/');
			if (slash > 0) {
				keys.add(pk.substring(0, slash));
			}
		}
		return keys;
	}

	/**
	 * Builds the {@code ConfigState} written to the disk snapshot, stamping each
	 * tenant record with its FULL namespace in {@code Tenant.name}.
	 *
	 * <p>The live boundary stores a tenant under its full path but with only the
	 * leaf in {@code Tenant.name} (see {@code TenantAdminServiceImpl}), and
	 * {@code ConfigMap.proto()} keeps the values and throws the keys away — so a
	 * plain {@code proto()} snapshot cannot tell {@code /tenants/acme/prod} from
	 * {@code /tenants/beta/prod}. Restoring one then handed both namespaces
	 * whichever record happened to win, so after a restart a tenant could carry
	 * another tenant's status and entitlements ceiling. Each record is looked up
	 * by its own key here, so the snapshot is unambiguous;
	 * {@link #rehydrateFromSnapshot} puts the leaf back when it restores.
	 */
	static Kernel.ConfigState snapshotConfigState(
			com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap configMap)
			throws Exception {
		Kernel.ConfigState live = configMap.proto();
		Kernel.ConfigState.Builder b = live.toBuilder().clearTenants();
		for (String namespace : tenantNamespaces(live.getTenantIdsList(), live.getTenantConfigsList(), live.getProjectConfigsList())) {
			Kernel.Tenant t = configMap.getTenants(namespace);
			if (t.getName().isEmpty()) {
				continue;
			}
			b.addTenants(t.toBuilder().setName(namespace).build());
		}
		return b.build();
	}

	static void rehydrateFromSnapshot(
			Kernel.KernelDiskState snapshot,
			com.github.tacplusdev.kernel.tacplusbackend.services.kernel.IdentityMap identityState,
			com.github.tacplusdev.kernel.tacplusbackend.services.kernel.CaMap caState,
			com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap workloadState,
			com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap configMap) {
		if (snapshot == null) {
			return;
		}
		try {
			long nowEpoch = java.time.Instant.now().getEpochSecond();
			for (JwkOuterClass.Jwk jwk : snapshot.getVerifyingKeysList()) {
				// A key whose exp has already passed is dropped rather than
				// republished. putVerifyingKeys turns exp into a TTL of
				// exp - now, and a TTL of zero or less means "never expire" to
				// the state store — so restoring a stale snapshot would turn
				// exactly the keys that should be gone into permanent ones.
				if (jwk.getExp() > 0 && jwk.getExp() <= nowEpoch) {
					logger.info("Dropping expired verifying key from snapshot: kid={}, exp={}",
							jwk.getKid(), jwk.getExp());
					continue;
				}
				// Only where the live set has no such key. The snapshot holds
				// peers' keys at the exp they had when it was written; a live
				// copy carries any extension made since, and overwriting it
				// would drop a key its owner is still signing with at the
				// older exp.
				identityState.putIfAbsentVerifyingKeys(Objects.requireNonNull(jwk.getKid(), "jwk.kid"), jwk);
			}
			for (X509.X509Cert cert : snapshot.getCaCertsList()) {
				caState.putCaCerts(Objects.requireNonNull(cert.getId(), "caCert.id"), cert);
			}
			// NOTE: service_cas are NOT rehydrated here yet. X509CertChain.id now
			// carries the service-name key, so this can become a normal restore path
			// once the identity snapshot is wired to replay service_cas.
			if (snapshot.getServiceCasCount() > 0) {
				logger.info("Skipping rehydrate of {} service_cas (re-created on next X509Mint)",
						snapshot.getServiceCasCount());
			}
			// tenants/tenant_configs/project_configs are keyed by full namespace.
			// A tenant config the live cluster holds is newer than this pod's
			// snapshot, so it is kept: put back, the snapshot's copy undid a
			// workload key revocation made while the pod was down (kernel#115).
			for (Kernel.TenantConfigEntry e : snapshot.getTenantConfigsList()) {
				configMap.putIfAbsentTenantConfigs(e.getTenantName(), e);
			}
			for (Kernel.ProjectConfigEntry e : snapshot.getProjectConfigsList()) {
				configMap.putProjectConfigs(e.getProjectNamespace(), e);
			}
			// Every tid ever issued, tombstones included, so none is issued twice.
			for (Kernel.TenantIdRow row : snapshot.getTenantIdsList()) {
				configMap.putTenantIds(row.getTid(), row);
			}
			// snapshotConfigState stamps Tenant.name with the full namespace, so
			// each record maps to exactly one key. The live boundary holds the
			// leaf in Tenant.name, so the leaf goes back on the way in — the
			// restored row is field-identical to what TenantAdmin wrote.
			java.util.Map<String, Kernel.Tenant> byNamespace = new java.util.HashMap<>();
			java.util.Map<String, Kernel.Tenant> byLeaf = new java.util.HashMap<>();
			for (Kernel.Tenant t : snapshot.getTenantsList()) {
				if (t.getName().indexOf('/') >= 0) {
					byNamespace.put(t.getName(), t);
				} else {
					byLeaf.put(t.getName(), t);
				}
			}
			if (!byLeaf.isEmpty()) {
				// Snapshot written before Tenant.name carried the full namespace.
				// Leaf matching is ambiguous across same-named tenants under
				// different parents, which is the bug this format replaced.
				logger.warn("Snapshot carries {} tenant record(s) keyed by leaf name only "
						+ "(pre-namespace snapshot) — falling back to leaf matching, which cannot "
						+ "distinguish same-named tenants under different parents", byLeaf.size());
			}
			for (String key : tenantNamespaces(snapshot.getTenantIdsList(),
					snapshot.getTenantConfigsList(), snapshot.getProjectConfigsList())) {
				Kernel.Tenant t = byNamespace.get(key);
				if (t == null) {
					int slash = key.lastIndexOf('/');
					t = byLeaf.get(slash < 0 ? key : key.substring(slash + 1));
				}
				if (t != null) {
					int slash = key.lastIndexOf('/');
					String leaf = slash < 0 ? key : key.substring(slash + 1);
					configMap.putTenants(key, t.toBuilder().setName(leaf).build());
				}
			}
			for (Kernel.WorkloadRevocation rev : snapshot.getWorkloadRevocationsList()) {
				workloadState.putRevocations(Objects.requireNonNull(rev.getSpiffeId(), "rev.spiffe_id"), rev);
			}
			logger.info("Rehydrated kernel state from disk snapshot");
		} catch (Exception e) {
			// Fail closed, at the severity IdentitySnapshot.load() already uses
			// for an unreadable snapshot. One bad tenant, CA or revocation row
			// used to abort the rest of the loop and let the node come up with an
			// arbitrary prefix of the snapshot applied — revocations restored but
			// tenants not, or the reverse — which is exactly the silent-partial-
			// state the load hardening closed, one layer up.
			logger.error("Failed to rehydrate kernel snapshot — refusing to start with a partial "
					+ "restore: {}", e.getMessage(), e);
			throw new IllegalStateException(
					"kernel refuses to start: disk snapshot could not be fully rehydrated", e);
		}
	}

	private boolean canReconcileTenants() {
		try {
			return !stopping && !Thread.currentThread().isInterrupted() && fencedLock.isLeader();
		} catch (IOException e) {
			throw new UncheckedIOException("Cannot verify tenant reconciliation leadership", e);
		}
	}

	static Consumer<String> tenantNamespaceReconciler(Kernel.Config cfg, InstallationMarker installation,
			IdentitySnapshot snapshot, Path serviceAccount, ConfigMap config, BooleanSupplier running) {
		String deployment = cfg.getTenantNamespaceDeployment();
		if (deployment.isEmpty()) {
			return null;
		}
		if (installation == null) {
			throw new IllegalStateException("Tenant namespace provisioning requires a bound installation");
		}
		try {
			String namespace = Files.readString(serviceAccount.resolve("namespace")).strip();
			if (!namespace.equals("tac-" + deployment)) {
				throw new IllegalStateException("Projected namespace does not match tenant namespace deployment");
			}
			Path token = serviceAccount.resolve("token");
			URI api = URI.create("https://kubernetes.default.svc");
			var client = KubernetesApiClient.trustingOnly(serviceAccount.resolve("ca.crt"));
			Supplier<String> credential = () -> {
				if (!running.getAsBoolean()) {
					throw new IllegalStateException("Tenant reconciliation stopped");
				}
				return KubernetesApiClient.readServiceAccountToken(token);
			};
			var requester = new TenantNamespaceRequester(snapshot, api, credential, client, namespace, deployment);
			return tenantReconciliation(config, cfg, requester::reconcile, api, credential, client, running);
		} catch (IOException e) {
			throw new UncheckedIOException("Cannot load tenant namespace service account projection", e);
		}
	}

	static Consumer<String> tenantReconciliation(ConfigMap config, Kernel.Config cfg,
			Function<String, TenantNamespaceRequester.Outcome> request, URI api, Supplier<String> credential,
			TypedClient client, BooleanSupplier running) {
		var tenants = cfg.getTenantsList();
		var applier = new TenantWorkloadApplier(api, credential, client, cfg.getTenantNamespaceDeployment(), tenants,
				tenant -> running.getAsBoolean()
						&& tenant.getTid().equals(TenantIds.liveTid(config, "/tenants/" + tenant.getName())));
		var delivery = new TenantWorkloadDelivery(tenants, request, (tid, workloads) -> {
			applier.accept(tid, workloads);
			if (!applier.ready(tid, workloads)) {
				logger.debug("Tenant workloads pending for {}", tid);
			}
		});
		return tid -> {
			if (running.getAsBoolean()) {
				delivery.accept(tid);
			}
		};
	}

	static TenantNamespaceScheduler startTenantNamespaces(ConfigMap config, Consumer<String> reconcile) {
		return reconcile == null ? null
				: TenantNamespaceScheduler.start(config, reconcile, TimeUnit.SECONDS.toMillis(30));
	}

	public void start() throws IOException {
		InstallationMarker.requireEstablished(installationPath, installationReceipt);
		grpcServer.start();
		clusterPublisher.start();
		if (keyRotator != null) {
			keyRotator.start();
		}
		xidAgeing.start();
		tenantNamespaceScheduler = startTenantNamespaces(kernelConfigMap, tenantReconciliation);
		// SERVING only now that :5000 accepts. The kubelet probes the separate
		// 8444 listener, so reporting SERVING during construction left a pod Ready
		// while startup was still blocked ahead of grpcServer.start().
		healthManager.setStatus("", ServingStatus.SERVING);
		logger.info("gRPC server started on port {}", grpcPort);
	}

	/**
	 * Stops the node. Never called on a poller thread: Bootstrap calls it from
	 * its shutdown hook or main thread, tests from theirs, and no tick calls it.
	 *
	 * <p>The rotator stops first so no rotation starts while the key source
	 * stops; one already running is still safe, as {@code refreshNow()} pushes
	 * synchronously without the source's poller. Each poller stop is bounded
	 * ({@link Pollers#STOP_SECONDS}), each stop is caught (any Throwable), and
	 * the rest runs in {@code finally}, so a stuck tick or a failed stop cannot
	 * skip the cleanup after it.
	 */
	public void shutdown() {
		stopping = true;
		try {
			stopLogged("the key rotator", () -> {
				if (keyRotator != null) {
					keyRotator.stop();
				}
			});
			if (tenantNamespaceScheduler != null) {
				stopLogged("tenant namespace scheduler", tenantNamespaceScheduler::stop);
			}
			stopLogged("health-poller", () -> Pollers.stop(healthPoller, "health-poller"));
			stopLogged("watch-jwks-poller", clusterService::close);
			stopLogged("the kernel Authorizer", kernelAuthorizer::close);
		} finally {
			clusterPublisher.stop();
			xidAgeing.stop();
			healthManager.enterTerminalState();
			if (healthProbeServer != null) {
				healthProbeServer.shutdown();
			}
			grpcServer.shutdown();
			jwkViewServer.close();
			backendServers.services().close();
			try {
				fencedLock.close();
			} catch (java.io.IOException e) {
				logger.warn("FencedLock Ratis peer did not shut down cleanly: {}", e.getMessage());
			}
			hazelcast.shutdown();
			logger.info("Node {} shut down", grpcPort);
		}
	}

	private static void stopLogged(String what, Runnable stop) {
		try {
			stop.run();
		} catch (Throwable e) {
			logger.warn("Stopping {} failed: {}", what, e.toString());
		}
	}

	public void awaitTermination() throws InterruptedException {
		grpcServer.awaitTermination();
	}

	public int getGrpcPort() {
		return grpcPort;
	}

	/**
	 * Self-mints a service token using the kernel's own KeyRotator. Used for
	 * kernel's outgoing S2S calls (e.g. to OPA) where kernel cannot exchange a
	 * token because kernel IS the token issuer.
	 */
	/**
	 * The mint surfaces' trace wiring (kernel#113): each wrapper publishes its
	 * hops to sink, its rounds naming this instance. The wrapper fills each
	 * event's tid and peer from the caller it verified (tacplus#265).
	 */
	static void traceMints(String instanceId, java.util.function.Consumer<com.github.tacplusdev.kernel.model.types.sys.trace.Trace.TraceEvent> sink,
			Mint mint, Minter minter, UserMint userMint) {
		mint.setInstanceId(instanceId);
		mint.setTracePublisher(sink::accept);
		minter.setInstanceId(instanceId);
		minter.setTracePublisher(sink::accept);
		userMint.setInstanceId(instanceId);
		userMint.setTracePublisher(sink::accept);
	}

	/** Call credentials that send token's current value as the bearer. */
	private static io.grpc.CallCredentials selfBearer(Supplier<String> token) {
		return new io.grpc.CallCredentials() {
			@Override
			public void applyRequestMetadata(RequestInfo requestInfo, java.util.concurrent.Executor appExecutor,
					MetadataApplier applier) {
				appExecutor.execute(() -> {
					try {
						Metadata headers = new Metadata();
						headers.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER),
								"Bearer " + token.get());
						applier.apply(headers);
					} catch (RuntimeException e) {
						applier.fail(Status.UNAUTHENTICATED.withCause(e));
					}
				});
			}
		};
	}

	private static String mintSelfToken(KeyRotator keyRotator, String tokenIssuer,
			String audience, Supplier<String> trustDomainReader) throws Exception {
		return mintSelfToken(keyRotator, tokenIssuer, audience, trustDomainReader, 3600); // 1 hour
	}

	/**
	 * mintSelfToken mints kernel's own service token for {@code audience},
	 * living {@code ttlSeconds}: kernel IS the issuer, so it signs in process
	 * with its active ED25519 key rather than asking itself over RPC.
	 */
	static String mintSelfToken(KeyRotator keyRotator, String tokenIssuer,
			String audience, Supplier<String> trustDomainReader, long ttlSeconds) throws Exception {
		long now = java.time.Instant.now().getEpochSecond();
		long exp = now + ttlSeconds;
		com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey signingKey =
				keyRotator.reserve(KeyRotator.SigAlg.ED25519, exp);
		if (signingKey == null) {
			throw new IllegalStateException("no active signing key for self-mint");
		}

		String spiffeId = SpiffeIds.build(trustDomainReader.get(), "kernel");

		com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper token =
				com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper.create()
						.setIssuer(tokenIssuer)
						.setSubject(spiffeId)
						.setAudience(audience)
						.setIssuedAt(now)
						.setExpiration(exp)
						.setJTI(java.util.UUID.randomUUID().toString());

		token.setSubType("service");
		token.setTokenUse("service");
		token.setAzp(com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.getDescriptor().getPackage());
		token.setPrincipal(spiffeId);
		token.setNamespace(SpiffeIds.namespaceFromSpiffe(spiffeId));

		token.sign(signingKey);
		return token.getBase64();
	}
}
