// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.x509.ImmutableCertChain;
import com.github.tacplusdev.kernel.model.types.generated.services_config.ServicesConfig;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.oauth.Oauth;
import com.github.tacplusdev.kernel.tacplusbackend.BackendServers;
import com.google.protobuf.util.JsonFormat;
import com.github.tacplusdev.kernel.model.types.sys.host.HostOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.key.KeyOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.x509.X509;
import io.grpc.ManagedChannel;
import io.grpc.health.v1.HealthCheckRequest;
import io.grpc.health.v1.HealthCheckResponse.ServingStatus;
import io.grpc.health.v1.HealthGrpc;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.parallel.Isolated;
import org.junit.jupiter.api.io.TempDir;

import java.net.ConnectException;
import java.net.Socket;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Timeout.ThreadMode.SEPARATE_THREAD;

/**
 * The kubelet's readiness probe asks grpc.health.v1 on the plaintext 8444
 * listener, which is bound before any kernel init so startup probes can
 * connect. ClusterServer used to mark that health SERVING partway through
 * construction, ahead of the boot-time map work and of
 * {@code grpcServer.start()}: when that work hung on dev, :5000 never opened
 * while the pod stayed Ready. Readiness must report SERVING only once :5000
 * accepts.
 *
 * <p>Isolated: {@link #shutdownStopsTheServersPollers} finds pollers by thread
 * name, so a server another test starts concurrently would look like this one's.
 */
@Isolated
class KernelReadinessGatedOnListenerTest {

	@TempDir
	Path disk;

	private FileChannel owner;
	private ClusterServer server;
	private ManagedChannel probe;

	@AfterEach
	void tearDown() throws Exception {
		if (probe != null) {
			probe.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
		}
		if (server != null) {
			server.shutdown();
		}
		if (owner != null) {
			owner.close();
		}
	}

	@Test
	void requiresPermanentFleetClusterIdBeforeBootstrap() throws Exception {
		var base = config(HazelcastTestMembers.freePort(), HazelcastTestMembers.freePort());
		for (var value : java.util.List.of("", " ", " id", "id ", "a".repeat(129), "é".repeat(65))) {
			var invalid = base.toBuilder().setClusterId(value).build();
			var failure = assertThrows(IllegalArgumentException.class, () -> new ClusterServer(invalid));
			assertTrue(failure.getMessage().contains("cluster_id"));
		}
	}

	@Test
	void refusesUnpinnedBootstrapTenantBeforeStartup() throws Exception {
		var base = config(HazelcastTestMembers.freePort(), HazelcastTestMembers.freePort());
		var invalid = base.toBuilder().addClusterCa(base.getSigningCa().getChain(0))
				.addTenants(Kernel.BootstrapTenant.newBuilder().setName("acme")).build();
		owner = IdentitySnapshot.claimVolume(invalid.getDiskDir());
		var failure = assertThrows(IllegalArgumentException.class, () -> server = new ClusterServer(invalid));
		assertTrue(failure.getMessage().contains("tid"));
	}

	@Test
	void legacyFileCannotChangeTheStartupBundle() throws Exception {
		var base = config(HazelcastTestMembers.freePort(), HazelcastTestMembers.freePort());
		var oauth = com.github.tacplusdev.kernel.model.types.services.oauth.Helpers.configDefaults(
				Oauth.Config.newBuilder().setEnable(true).setSessionTimeoutSeconds(120).build()).build();
		var bundle = base.toBuilder().addClusterCa(base.getSigningCa().getChain(0))
				.setConfigs(ServicesConfig.Services.newBuilder().setOauthConfig(oauth)).build();
		var override = Kernel.ConfigOverride.newBuilder().setFlippedBy("operator")
				.addPaths("configs.oauth_config.session_timeout_seconds")
				.setConfigs(ServicesConfig.Services.newBuilder()
						.setOauthConfig(Oauth.Config.newBuilder().setSessionTimeoutSeconds(600))).build();
		Files.writeString(Path.of(bundle.getConfigOverridePath()), JsonFormat.printer().print(override));
		owner = IdentitySnapshot.claimVolume(bundle.getDiskDir());
		server = new ClusterServer(bundle);
		server.start();
		// As in PeopleTenantMintTest, inspect the actual generated state map behind the server.
		var field = ClusterServer.class.getDeclaredField("backendServers");
		field.setAccessible(true);
		var services = ((BackendServers) field.get(server)).services();
		assertEquals(oauth, services.getOauthConfigStateMap().getConfig());
		assertFalse(Thread.getAllStackTraces().keySet().stream()
				.anyMatch(t -> t.getName().equals("config-override-poller")));
	}

	@Test
	void healthProbeReportsNotServingUntilTheGrpcListenerHasStarted() throws Exception {
		int grpcPort = HazelcastTestMembers.freePort();
		int healthPort = HazelcastTestMembers.freePort();
		var base = config(grpcPort, healthPort);
		var config = base.toBuilder().addClusterCa(base.getSigningCa().getChain(0))
				.addTenantTypes(TenantTypesTest.TEAM)
				.addTenants(Kernel.BootstrapTenant.newBuilder().setName("acme").setTid("acme0001").setTenantType("team"))
				.build();
		owner = IdentitySnapshot.claimVolume(config.getDiskDir());
		server = new ClusterServer(config);
		probe = NettyChannelBuilder.forAddress("127.0.0.1", healthPort).usePlaintext().build();

		// Construction is done, the boot-time map work included, but :5000 is not
		// listening yet: readiness must not pass.
		assertThrows(ConnectException.class, () -> new Socket("127.0.0.1", grpcPort).close());
		assertEquals(ServingStatus.NOT_SERVING, health(),
				"8444 must report NOT_SERVING while :5000 is not listening");

		server.start();
		var saved = DiskStores.loadKernelDiskState(Path.of(config.getDiskDir()), "/");
		assertTrue(saved.hasPeopleState());
		assertEquals(config.getClusterId(), saved.getClusterId());
		assertEquals(0, saved.getPeopleCount());
		assertEquals(0, saved.getIdentityLinksCount());
		assertTrue(saved.getCaCertsList().contains(config.getClusterCa(0)));
		assertTrue(saved.getTenantIdsList().stream().anyMatch(row -> row.getTenantNamespace().equals("/tenants/acme")));

		new Socket("127.0.0.1", grpcPort).close();
		assertEquals(ServingStatus.SERVING, health(),
				"8444 must report SERVING once :5000 has started");
	}

	/**
	 * kernel#146: shutdown stops the pollers the server started. Pollers that were
	 * never stopped outlived their Hazelcast instance and warned on the shared
	 * ClusterServer logger every few seconds for the rest of the JVM, into
	 * whatever test ran next.
	 *
	 * <p>It covers the three pollers kernel#146 fixed: {@code health-poller}
	 * (ClusterServer), {@code watch-jwks-poller} (BackendServiceImpl) and
	 * {@code local-jwk-source} (LocalJwkSource, stopped by the kernel
	 * Authorizer). It does not cover kernel#148's {@code trace-publisher},
	 * {@code RateLimitCleaner} or {@code tls-cert-renewal}.
	 */
	@Test
	@Timeout(value = 120, threadMode = SEPARATE_THREAD)
	void shutdownStopsTheServersPollers() throws Exception {
		var base = config(HazelcastTestMembers.freePort(), HazelcastTestMembers.freePort());
		var config = base.toBuilder().addClusterCa(base.getSigningCa().getChain(0))
				.addTenantTypes(TenantTypesTest.TEAM)
				.addTenants(Kernel.BootstrapTenant.newBuilder().setName("acme").setTid("acme0001").setTenantType("team"))
				.build();
		owner = IdentitySnapshot.claimVolume(config.getDiskDir());
		Set<Thread> before = pollers();
		server = new ClusterServer(config);
		server.start();
		Set<Thread> started = pollers();
		started.removeAll(before);
		assertEquals(POLLERS, started.stream().map(Thread::getName).collect(Collectors.toSet()),
				"the server starts each poller");

		server.shutdown();
		server = null;
		for (Thread poller : started) {
			poller.join(TimeUnit.SECONDS.toMillis(10));
			assertFalse(poller.isAlive(), poller.getName() + " outlived its server");
		}
	}

	private static final Set<String> POLLERS = Set.of("health-poller", "watch-jwks-poller", "local-jwk-source");

	private static Set<Thread> pollers() {
		return Thread.getAllStackTraces().keySet().stream()
				.filter(t -> POLLERS.contains(t.getName()))
				.collect(Collectors.toCollection(HashSet::new));
	}

	private ServingStatus health() {
		return HealthGrpc.newBlockingStub(probe).withDeadlineAfter(5, TimeUnit.SECONDS)
				.check(HealthCheckRequest.getDefaultInstance()).getStatus();
	}

	Kernel.Config config(int grpcPort, int healthPort) throws Exception {
		X509.X509CertChain chain = selfSignedChain("kernel-readiness-test");
		return Kernel.Config.newBuilder()
				.setClusterName("kernel-readiness-test-" + UUID.randomUUID())
				.setClusterId("kernel-readiness-copy")
				.setNodeCount(1)
				.setListener(host(grpcPort))
				.addMembers(host(0))
				.setHazelcastListener(host(HazelcastTestMembers.freePort()))
				.setRatisListener(host(HazelcastTestMembers.freePort()))
				// The FencedLock's member port (#42): its own free port, and the
				// trust bundle it verifies peers against (it refuses to start
				// without one, as a production kernel's always carries).
				.setMemberListener(host(HazelcastTestMembers.freePort()))
				.addTrustedCas(chain.getChain(0))
				.setHealthProbePort(healthPort)
				.setDiskDir(disk.resolve("kernel").toString())
				.setConfigOverridePath(disk.resolve("override.json").toString())
				.setTls(chain)
				.setSigningCa(chain)
				.build();
	}

	private static HostOuterClass.Host host(int port) {
		return HostOuterClass.Host.newBuilder().setHost("127.0.0.1").setPort(port).build();
	}

	static X509.X509CertChain selfSignedChain(String name) throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp384r1"));
		KeyPair keyPair = generator.generateKeyPair();
		String pem = "-----BEGIN PRIVATE KEY-----\n"
				+ Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(keyPair.getPrivate().getEncoded())
				+ "\n-----END PRIVATE KEY-----\n";
		ImmutableKey key = ImmutableKey.from(KeyOuterClass.Key.newBuilder()
				.setId(name)
				.setBase64(Base64.getUrlEncoder().withoutPadding().encodeToString(pem.getBytes()))
				.build());
		X509.X509Cert cert = ImmutableCertChain.forSelfSigning(key).selfSign(
				name,
				Instant.now().plusSeconds(86_400).getEpochSecond(),
				X509.X509KeyUsage.X509_KEY_USAGE_CERT_SIGN,
				List.of());
		return X509.X509CertChain.newBuilder()
				.setId(name)
				.setKey(key.getProto())
				.addChain(cert)
				.build();
	}
}
