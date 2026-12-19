// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.clients.vservices.userentitlements.OpaEvalGrpcClient;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.UserMintGrpc;
import com.github.tacplusdev.kernel.model.chassis.serviceconnection.ServiceConnection;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.model.types.vservices.userentitlements.Userentitlements;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import com.google.protobuf.Struct;
import com.google.protobuf.Value;
import com.hazelcast.core.Hazelcast;
import com.hazelcast.core.HazelcastInstance;
import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientCall;
import io.grpc.MethodDescriptor;
import io.grpc.stub.StreamObserver;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import java.nio.file.Path;
import com.github.tacplusdev.kernel.model.chassis.diskstore.StorePath;
import com.github.tacplusdev.kernel.model.chassis.diskstore.FsUtil;
import com.github.tacplusdev.kernel.model.types.sys.flock.Flock.DeleteReason;
import java.nio.file.Files;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The session credential (identity decision record 2026-10-25, step 2): the
 * trust rule, proof by proof. A session is a set of proofs; each IdP assertion
 * activates exactly the tenants it routes to; proofs accumulate (Merge) and are
 * dropped (Unmerge) without a write; an access token is minted only against a
 * live proof for that tenant, else PERMISSION_DENIED with a step-up.
 *
 * <p>The fake OPA answers {@link #opaNamespace}: empty is a personal login (no
 * tenant routes it), {@code /tenants/acme} is acme's claim matchers routing it.
 */
class SessionCredentialTest {

	private static final String TRUST_DOMAIN = "test.schematic.io";
	private static final String KERNEL_AUDIENCE = "schematic-kernel";
	private static final String ISSUER = "https://kernel.test/oidc";
	private static final String BROKER_NAME = "oauth";
	private static final String ACME = "/tenants/acme";
	private static final String BETA = "/tenants/beta";
	private static final String GOOGLE_ISSUER = "https://accounts.google.com";
	private static final String APPLE_ISSUER = "https://appleid.apple.com";
	/** An issuer no people provider owns: an ordinary tenant login. */
	private static final String TENANT_ISSUER = "https://login.drpepper.example/oidc";
	/** Microsoft's consumer directory (personal accounts) and a work directory. */
	private static final String MSA_TID = "9188040d-6c67-4c5b-b112-36a304b66dad";
	private static final String WORK_TID = "72f988bf-86f1-41af-91ab-2d7cd011db47";
	private static final String OID = "00000000-0000-0000-66f3-3332eca7ea81";
	private static final String GOOGLE_SUB = "110169484474386276334";
	private static final String APPLE_SUB = "001672.9c4f1a33be7d4e1fb0c2.0913";
	private static final Caller CALLER = new Caller("", "test-req");
	private static final String STEP_UP = "sign in with that tenant's identity provider";

	private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
	private final List<Kernel.Delegate> delegates = new ArrayList<>();
	private String opaNamespace = "";
	/** Every claim set the fake OPA was handed, in order. */
	private final List<Struct> opaClaims = new CopyOnWriteArrayList<>();
	private KeyRotator keyRotator;
	private PrincipalMap principalMap;
	private IdentityServiceImpl svc;

	@BeforeEach
	void setUp() {
		keyRotator = new KeyRotator(
				3600, 86_400,
				verifyingKeys::add,
				kid -> verifyingKeys.removeIf(j -> j.getKid().equals(kid)),
				() -> verifyingKeys,
				null);
		keyRotator.start();
		delegates.add(Kernel.Delegate.newBuilder()
				.setName(BROKER_NAME)
				.addAuthBrokerKinds(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.build());
		startService(null, new PrincipalMap(new InMemoryManager()));
	}

	private void startService(IdentityGraph graph, PrincipalMap principals) {
		var config = new ConfigMap(new InMemoryManager());
		TestTenants.seedPeople(config, List.of());
		var admin = new TenantAdminServiceImpl(config, () -> TRUST_DOMAIN, () -> { });
		TestTenants.create(admin, config, ACME);
		TestTenants.create(admin, config, BETA);
		startService(graph, principals, config);
	}

	private void startService(IdentityGraph graph, PrincipalMap principals, ConfigMap config) {
		principalMap = principals;
		svc = new IdentityServiceImpl(
				3600, 900, 86_400, 86_400, 86_400,
				keyRotator,
				() -> verifyingKeys,
				() -> delegates,
				List::of,
				g -> { },
				null, null, name -> null, (name, chain) -> { },
				() -> TRUST_DOMAIN,
				ISSUER,
				new FakeOpaEvalGrpcClient(),
				null,
				config,
				new WorkloadMap(new InMemoryManager()),
				principalMap,
				null, null,
				KERNEL_AUDIENCE,
				null, graph);
		svc.setPersonalNamespace(TestTenants.PEOPLE);
		// kernel#70: these sign-ins are about something else; every tenant has settings.
		svc.setTenantSettings(TestTenants.ANY_SIGN_IN);
	}

	@Test
	void convertedRefusesCompanyWrites() {
		var people = new PeopleMap(new InMemoryManager());
		var graph = new PeopleIdentityGraph(people, new FlockClock("fixture", System::currentTimeMillis),
				OfflinePeopleConversionTest.noErasure(() -> { throw new AssertionError("unexpected write"); }));
		graph.setPersonalNamespace(TestTenants.PEOPLE);
		var clean = new PrincipalMap(new InMemoryManager());
		startService(graph, clean);
		var before = clean.proto();
		var refusal = assertThrows(IdentityServiceImpl.StatusException.class, () -> svc.identityGraph()
				.bindCompanySubject(ACME, "subject", "google", GOOGLE_SUB, true, mapping -> true));
		assertEquals(io.grpc.Status.Code.UNIMPLEMENTED, refusal.toGrpcStatus().getCode());
		assertEquals(before, clean.proto());
		assertEquals(0, people.proto().getEntriesCount());
		var mappings = new PrincipalMap(new InMemoryManager());
		mappings.putCompanyMappings("key", Kernel.CompanyMapping.newBuilder().setMappingKey("key")
				.setTenantNamespace(ACME).setSubject("subject").setPairwiseId("pair").build());
		assertThrows(IllegalArgumentException.class, () -> startService(graph, mappings));
		var pairwise = new PrincipalMap(new InMemoryManager());
		pairwise.putPairwiseIds("pair", Kernel.PairwiseIdRow.newBuilder().setPairwiseId("pair")
				.setTenantNamespace(ACME).setXid("person").build());
		assertThrows(IllegalArgumentException.class, () -> startService(graph, pairwise));
	}

	@Test
	void convertedServiceRequiresTheRestoredRegistry(@TempDir Path disk) throws Exception {
		var principals = new PrincipalMap(new InMemoryManager());
		PeopleIdentityGraph graph;
		try (var owner = IdentitySnapshot.claimVolume(disk.toString())) {
			assertTrue(owner.isOpen());
			var people = new PeopleMap(new InMemoryManager());
			var writer = new IdentitySnapshot(disk.toString(), null, null, null, null,
					null, null, null, List::of, people::proto);
			DiskStores.saveKernelDiskState(disk, "/", Kernel.KernelDiskState.newBuilder()
					.setPeopleState(Kernel.PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
			writer.loadWithCompanies(people, principals);
			graph = writer.peopleGraph(people, new FlockClock("fixture", System::currentTimeMillis), TestTenants.PEOPLE);
			assertThrows(IllegalArgumentException.class, () -> startService(graph, new PrincipalMap(new InMemoryManager())));
			startService(graph, principals);
		}
		assertThrows(IllegalArgumentException.class, () -> startService(graph, principals));
	}

	@Test
	void convertedServerRestart(@TempDir Path root) throws Exception {
		var seed = new ConfigMap(new InMemoryManager());
		TestTenants.seedPeople(seed, List.of());
		startService(null, new PrincipalMap(new InMemoryManager()), seed);
		var initial = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		var xid = SessionCredential.xidOf(initial);
		var pair = Kernel.PairwiseIdRow.newBuilder().setTenantNamespace(ACME).setXid(xid)
				.setPairwiseId("company-pair").build();
		var mapping = Kernel.CompanyMapping.newBuilder().setTenantNamespace(ACME).setSubject("company-user")
				.setMappingKey(KernelIdentityGraph.mappingKey(ACME, "company-user")).setPairwiseId(pair.getPairwiseId()).build();
		var person = principalMap.getPeople(xid).toBuilder().addMemberships(Kernel.PersonMembership.newBuilder()
				.setTenantNamespace(ACME).setCreatedAtMs(1));
		var source = Kernel.KernelDiskState.newBuilder().addAllVerifyingKeys(verifyingKeys)
				.addPeople(person).addCompanyMappings(mapping).addPairwiseIds(pair)
				.addAllIdentityLinks(principalMap.proto().getIdentityLinksList()).build();
		var a = root.resolve("a");
		var b = root.resolve("b");
		for (var path : List.of(a,b)) DiskStores.saveKernelDiskState(path, "/", source, Snapshot.Opts.defaults());
		var before = OfflinePeopleConversionTest.capture(root);
		var conversion = OfflinePeopleConversionTest.dryRun(a,b);
		var target = Files.createDirectory(root.resolve("kernel"));
		Files.writeString(root.resolve("first"), initial.getBase64());
		var issued = svc.mintToken(CALLER, Tokenrequest.TokenMintRequest.newBuilder()
				.setInputToken(initial.getBase64()).addServiceAuds("kernel").build());
		Files.writeString(root.resolve("user-kernel"), issued.getServiceTokens(0).getBase64());
		var fixture = new KernelReadinessGatedOnListenerTest();
		fixture.disk = root;
		var config = fixture.config(HazelcastTestMembers.freePort(), HazelcastTestMembers.freePort())
					.toBuilder().setNodeCount(1).setSpiffeTrustDomain(TRUST_DOMAIN)
					// The deployment declares the personal identity tenant the tokens name (kernel#142).
					.addTenantTypes(TestTenants.PEOPLE_TYPE)
					.addTenants(Kernel.BootstrapTenant.newBuilder().setName("people")
							.setTid(TestTenants.PEOPLE_TID).setTenantType(TestTenants.PEOPLE_TYPE.getName()))
					.build();
		var ca = TlsCertServiceImplTest.serviceCa("kernel",
				com.github.tacplusdev.kernel.model.chassis.x509.ImmutableCertChain.from(config.getSigningCa()));
		config = config.toBuilder().clearTrustedCas().addTrustedCas(ca.getChain(0))
				.setSigningCa(ca).setTls(TlsCertServiceImplTest.kernelListener(ca,
				Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", "kernel"))).build();
		try (var owner = IdentitySnapshot.claimVolume(target.toString())) {
			assertTrue(owner.isOpen());
			DiskStores.saveKernelDiskState(target, "/", conversion.residual().toBuilder()
					.setPeopleState(conversion.people()).setClusterId(config.getClusterId()).build(), Snapshot.Opts.defaults());
		}
		Files.write(root.resolve("fixture.bin"), Helpers.configToBinary(config));
		for (var phase : REFUSALS) {
			var rejected = Files.createDirectory(root.resolve(phase));
			try (var owner = IdentitySnapshot.claimVolume(rejected.toString())) {
				assertTrue(owner.isOpen());
				if (phase.equals("partial")) {
					Files.writeString(rejected.resolve("previous-installation"), "prior data");
				} else {
					var state = conversion.residual().toBuilder().setPeopleState(conversion.people())
							.setClusterId(config.getClusterId());
					switch (phase) {
						case "legacy" -> state = source.toBuilder();
						case "mixed" -> state = source.toBuilder().setPeopleState(conversion.people())
								.setClusterId(config.getClusterId());
						case "missing-raft" -> state.setFirstLoginFence(10);
						case "orphan" -> state.clearCompanyMappings();
						case "wrong-cluster" -> state.setClusterId("elsewhere");
						case "unbound" -> state.clearClusterId();
						default -> throw new AssertionError(phase);
					}
					DiskStores.saveKernelDiskState(rejected, "/", state.build(), Snapshot.Opts.defaults());
				}
			}
			var unchanged = OfflinePeopleConversionTest.capture(rejected);
			runNode(root, phase);
			OfflinePeopleConversionTest.assertUnchanged(rejected, unchanged);
		}
		for (var phase : List.of("start", "recover")) {
			runNode(root, phase);
			var saved = OfflinePeopleConversionTest.converted(DiskStores.loadKernelDiskState(target, "/"));
			assertEquals(config.getClusterId(), saved.getClusterId());
			assertEquals(List.of(mapping), saved.getCompanyMappingsList());
			assertEquals(List.of(pair), saved.getPairwiseIdsList());
			assertEquals(1, saved.getPeopleState().getEntriesCount());
			assertEquals(xid, saved.getPeopleState().getEntries(0).getXid());
			assertEquals(1, saved.getPeopleState().getEntries(0).getGeneration());
			assertEquals(config.getClusterId(), saved.getPeopleState().getEntries(0).getWritten().getNode());
			assertTrue(saved.getSigningKeysCount() > 0);
			assertTrue(saved.getTenantIdsCount() > 0);
			assertTrue(Files.notExists(StorePath.storePath(target, "/", "people_state", ".snapshot")));
			for (var file : before.entrySet()) {
				if (file.getValue() != null) org.junit.jupiter.api.Assertions.assertArrayEquals(
						file.getValue(), Files.readAllBytes(file.getKey()));
			}
		}
	}

	private static void runNode(Path root, String phase) throws Exception {
		var child = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
				"-cp", System.getProperty("java.class.path"), Node.class.getName(), phase)
				.directory(root.toFile())
				// Child stdout would write directly into the Surefire protocol stream.
				.redirectError(ProcessBuilder.Redirect.INHERIT)
				.redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
		if (!child.waitFor(80, java.util.concurrent.TimeUnit.SECONDS)) {
			child.destroyForcibly().waitFor();
			throw new AssertionError("kernel startup test timed out in " + phase);
		}
		assertEquals(0, child.exitValue(), phase);
	}

	private static final List<String> REFUSALS = List.of(
			"legacy", "mixed", "missing-raft", "orphan", "wrong-cluster", "unbound", "partial");

	static final class Node {
		public static void main(String[] args) throws Exception {
			var config = Helpers.configFromBinary(Files.readAllBytes(Path.of("fixture.bin")));
			if (REFUSALS.contains(args[0])) {
				var bad = config.toBuilder().setDiskDir(Path.of(args[0]).toAbsolutePath().toString()).build();
				try (var owner = IdentitySnapshot.claimVolume(bad.getDiskDir())) {
					assertTrue(owner.isOpen());
					var refusal = assertThrows(com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException.class,
							() -> new ClusterServer(bad));
					assertTrue(refusal.getMessage().contains(switch (args[0]) {
						case "wrong-cluster", "unbound" -> "cluster_id";
						case "legacy" -> "Legacy kernel snapshot";
						case "partial" -> "nonempty kernel volume";
						case "missing-raft" -> "missing FencedLock log";
						case "orphan" -> "orphan pairwise row";
						default -> "Expected exclusively converted store";
					}), refusal.getMessage());
					System.out.println("Converted startup refused: " + args[0]);
				} catch (Throwable failure) {
					failure.printStackTrace();
					System.exit(1);
				}
				// Failed construction leaves no server handle to stop the child JVM’s background threads.
				System.exit(0);
			}
			try (var owner = IdentitySnapshot.claimVolume(config.getDiskDir())) {
				assertTrue(owner.isOpen());
				var server = new ClusterServer(config);
				try {
					server.start();
					var session = TokenWrapper.parse(Files.readString(Path.of("first")));
					var xid = SessionCredential.xidOf(session);
					var channel = ServiceConnection.channelFactory(config.getTrustedCasList(), TRUST_DOMAIN)
							.create("kernel", "localhost:" + server.getGrpcPort());
					try {
						var client = UserMintGrpc.newBlockingStub(channel);
						var read = Kernel.GetLinkedAccountsRequest.getDefaultInstance();
						var anonymous = assertThrows(io.grpc.StatusRuntimeException.class, () -> client.withDeadlineAfter(10, java.util.concurrent.TimeUnit.SECONDS).getLinkedAccounts(read));
						if (anonymous.getStatus().getCode() != io.grpc.Status.Code.UNAUTHENTICATED) throw anonymous;
						var user = TraceHopTidTest.as(client, Files.readString(Path.of("user-kernel")));
						var linked = user.withDeadlineAfter(10, java.util.concurrent.TimeUnit.SECONDS).getLinkedAccounts(read);
						assertEquals(xid, linked.getXid());
						assertEquals(GOOGLE_SUB, linked.getLinks(0).getProviderSubject());
						var request = Kernel.RevokeSessionsRequest.newBuilder().setCredential(session.getBase64()).build();
						if (args[0].equals("start")) {
							var before = OfflinePeopleConversionTest.converted(
									DiskStores.loadKernelDiskState(Path.of(config.getDiskDir()), "/"));
							assertEquals(0, before.getPeopleState().getEntriesList().stream()
									.filter(row -> xid.equals(row.getXid())).findFirst().orElseThrow().getGeneration());
							user.withDeadlineAfter(10, java.util.concurrent.TimeUnit.SECONDS).revokeSessions(request);
						} else {
							assertEquals("recover", args[0]);
							var refusal = assertThrows(io.grpc.StatusRuntimeException.class, () -> user.withDeadlineAfter(10, java.util.concurrent.TimeUnit.SECONDS).revokeSessions(request));
							assertEquals(io.grpc.Status.Code.PERMISSION_DENIED, refusal.getStatus().getCode());
							assertTrue(refusal.getStatus().getDescription().contains("this session is no longer valid"));
						}
						var saved = OfflinePeopleConversionTest.converted(
								DiskStores.loadKernelDiskState(Path.of(config.getDiskDir()), "/"));
						assertEquals(xid, saved.getPeopleState().getEntries(0).getXid());
						assertEquals(1, saved.getPeopleState().getEntries(0).getGeneration());
						System.out.println("Generated TLS RPC passed before shutdown: " + args[0]);
					} finally {
						channel.shutdownNow().awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS);
					}
				} finally {
					server.shutdown();
				}
			} catch (Throwable failure) {
				failure.printStackTrace();
				System.exit(1);
			}
		}
	}

	@Test
	void wholeStoreRestart(@TempDir Path root) throws Exception {
		var initial = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		var xid = SessionCredential.xidOf(initial);
		var other = credential(microsoftLogin(MSA_TID, MSA_TID, OID, "other"));
		svc.identityGraph().addPersonalLink(xid, "apple", APPLE_SUB, person -> { });
		var key = DevicePrincipalTest.DeviceKey.generate("converted-device");
		svc.identityGraph().addDevice(xid, Kernel.PersonalCredential.newBuilder().setCredentialId(key.credentialId)
				.setPublicKey(key.publicJwk).setCreatedAtMs(17).setPlatformSynced(true).setLabel("fixture-label").build());
		principalMap.putPeople(xid, principalMap.getPeople(xid).toBuilder().setLastSignedInAtMs(1).build());
		var source = Kernel.KernelDiskState.newBuilder()
				.addTenantIds(Kernel.TenantIdRow.newBuilder().setTid("abcd5678").setTenantNamespace(ACME))
				.addAllVerifyingKeys(verifyingKeys)
				.addAllPeople(principalMap.proto().getPeopleList())
				.addAllIdentityLinks(principalMap.proto().getIdentityLinksList()).build();
		var a = root.resolve("a");
		var b = root.resolve("b");
		for (var path : List.of(a,b)) DiskStores.saveKernelDiskState(path, "/", source, Snapshot.Opts.defaults());
		var filesA = OfflinePeopleConversionTest.capture(a);
		var filesB = OfflinePeopleConversionTest.capture(b);
		var conversion = OfflinePeopleConversionTest.dryRun(a,b);
		var store = Files.createDirectory(root.resolve("fresh"));
		try (var owner = IdentitySnapshot.claimVolume(store.toString())) {
			assertTrue(owner.isOpen());
			var converted = OfflinePeopleConversionTest.converted(conversion.residual().toBuilder()
					.setPeopleState(conversion.people()).build());
			DiskStores.saveKernelDiskState(store, "/", converted, Snapshot.Opts.defaults());
			assertEquals(converted, DiskStores.loadKernelDiskState(store, "/"));
		}
		Files.writeString(root.resolve("first"), initial.getBase64());
		Files.writeString(root.resolve("other"), other.getBase64());
		for (var phase : List.of("signin", "revoke", "verify", "erase", "recover")) {
			var child = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
					"-cp", System.getProperty("java.class.path"), Restart.class.getName(), phase)
					.directory(root.toFile())
					// Child stdout would write directly into the Surefire protocol stream.
					.redirectError(ProcessBuilder.Redirect.INHERIT)
					.redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
			assertEquals(0, child.waitFor(), phase);
			var state = OfflinePeopleConversionTest.converted(DiskStores.loadKernelDiskState(store, "/"));
			assertEquals(conversion.residual().toBuilder().clearVerifyingKeys().build(),
					state.toBuilder().clearPeopleState().clearFirstLoginFence().clearVerifyingKeys().build());
			assertEquals(1, state.getFirstLoginFence());
			assertTrue(state.getVerifyingKeysList().containsAll(source.getVerifyingKeysList()));
			assertEquals(3, state.getPeopleState().getEntriesCount());
			var row = state.getPeopleState().getEntriesList().stream()
					.filter(e -> xid.equals(e.getXid())).findFirst().orElseThrow();
			if (phase.equals("erase") || phase.equals("recover")) {
				assertTrue(row.hasDeleted());
				assertFalse(new String(row.toByteArray(), java.nio.charset.StandardCharsets.ISO_8859_1)
						.contains(key.publicJwk.getX()));
			} else {
				assertEquals(key.publicJwk.toByteString(), row.getDevices(0).getPublicKey());
			}
			OfflinePeopleConversionTest.assertUnchanged(a, filesA);
			OfflinePeopleConversionTest.assertUnchanged(b, filesB);
		}
	}

	static final class Restart {
		public static void main(String[] args) throws Exception {
			var test = new SessionCredentialTest();
			try (var owner = IdentitySnapshot.claimVolume("fresh")) {
				assertTrue(owner.isOpen());
				test.setUp();
				try {
					test.runPhase(args[0]);
				} finally {
					test.keyRotator.stop();
				}
			}
		}
	}

	private static void assertPurged(String... subjects) throws Exception {
		var active = StorePath.storePath(Path.of("fresh"), "/", "kernel_disk_state", ".snapshot");
		var current = Snapshot.readSnapshot(active);
		for (int i = 0; i <= Snapshot.Opts.defaults().archiveCount; i++) {
			var stored = Snapshot.readSnapshot(i == 0 ? active : FsUtil.archiveName(active, i));
			org.junit.jupiter.api.Assertions.assertArrayEquals(current, stored);
			var text = new String(stored, java.nio.charset.StandardCharsets.UTF_8);
			for (String subject : subjects) assertFalse(text.contains(subject));
		}
		assertFalse(Files.exists(Path.of("fresh", "identity-erasure.pending")));
	}

	private void runPhase(String phase) throws Exception {
		var first = TokenWrapper.parse(Files.readString(Path.of("first")));
		var other = TokenWrapper.parse(Files.readString(Path.of("other")));
		var xid = SessionCredential.xidOf(first);
		var people = new PeopleMap(new InMemoryManager());
		var config = new ConfigMap(new InMemoryManager());
		var principals = new PrincipalMap(new InMemoryManager());
		var writer = new IdentitySnapshot("fresh", null, () -> verifyingKeys, null, config::proto,
				null, null, principals::proto, List::of, people::proto);
		var state = OfflinePeopleConversionTest.converted(writer.load());
		verifyingKeys.addAll(state.getVerifyingKeysList());
		for (var row : state.getTenantIdsList()) config.putTenantIds(row.getTid(),row);
		for (var row : state.getPeopleState().getEntriesList()) people.putEntries(row.getXid(),row);
		var converted = writer.peopleGraph(people, new FlockClock("fixture", System::currentTimeMillis), TestTenants.PEOPLE);
		converted.setFirstLoginFence(OfflinePeopleConversionTest.grantsAfter(state.getFirstLoginFence()));
		startService(converted, principals);
		var subject = "732849503263405215690";
		svc.setPeopleSignupsPaused(() -> true);
		if ("signin".equals(phase)) {
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> login(GOOGLE_ISSUER, subject)).getCode());
			assertEquals(2, people.proto().getEntriesCount());
			svc.setPeopleSignupsPaused(() -> false);
			var added = SessionCredential.xidOf(credential(login(GOOGLE_ISSUER, subject)));
			assertFalse(added.isEmpty());
			assertFalse(added.equals(xid));
			assertFalse(added.equals(SessionCredential.xidOf(other)));
			Files.writeString(Path.of("added"), added);
			svc.setPeopleSignupsPaused(() -> true);
		}
		var expected = Files.readString(Path.of("added"));
		assertEquals(expected, SessionCredential.xidOf(credential(login(GOOGLE_ISSUER, subject))));
		var created = people.getEntries(expected);
		assertEquals(1, created.getLinksCount());
		assertEquals(subject, created.getLinks(0).getProviderSubject());
		assertEquals(1, created.getMembershipsCount());
		assertEquals(TestTenants.PEOPLE, created.getMemberships(0).getTenantNamespace());
		assertEquals(3, people.proto().getEntriesCount());
		opaNamespace = ACME;
		assertEquals(TestTenants.PEOPLE, accessToken(exchange(other, "")).getNamespace());
		if ("recover".equals(phase)) {
			var removed = people.getEntries(xid);
			assertEquals(DeleteReason.DELETE_REASON_USER, removed.getDeleted().getReason());
			assertEquals(2, removed.getGeneration());
			assertEquals(0, removed.getLinksCount());
			assertEquals(0, removed.getDevicesCount());
			assertFalse(removed.getMembershipsList().isEmpty());
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> login(GOOGLE_ISSUER, GOOGLE_SUB)).getCode());
			var old = TokenWrapper.parse(Files.readString(Path.of("to-delete")));
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> exchange(old, ACME)).getCode());
			assertPurged(APPLE_SUB, GOOGLE_SUB, "converted-device", "fixture-label");
		} else if ("erase".equals(phase)) {
			var fresh = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
			assertEquals(2, people.getEntries(xid).getLinksCount());
			assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class,
					() -> unlink(fresh, "google", GOOGLE_SUB)).getCode());
			var apple = credential(login(APPLE_ISSUER, APPLE_SUB));
			assertEquals(ACME, accessToken(exchange(apple, ACME)).getNamespace());
			unlink(fresh, "apple", APPLE_SUB);
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> exchange(apple, ACME)).getCode());
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> login(APPLE_ISSUER, APPLE_SUB)).getCode());
			assertPurged(APPLE_SUB);
			assertEquals(1, people.getEntries(xid).getLinksCount());
			assertEquals(ACME, accessToken(exchange(fresh, ACME)).getNamespace());
			assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class,
					() -> deleteAccount(fresh, false)).getCode());
			Files.writeString(Path.of("to-delete"), fresh.getBase64());
			deleteAccount(fresh, true);
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> exchange(fresh, ACME)).getCode());
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> login(GOOGLE_ISSUER, GOOGLE_SUB)).getCode());
			assertPurged(APPLE_SUB, GOOGLE_SUB, "converted-device", "fixture-label");
		} else if ("signin".equals(phase)) {
			var device = svc.identityGraph().deviceOwner("converted-device").getDevices(0);
			assertEquals(17,device.getCreatedAtMs());
			assertEquals("fixture-label",device.getLabel());
			assertTrue(device.getPlatformSynced());
			assertEquals("converted-device",device.getPublicKey().getKid());
			assertEquals(1, people.getEntries(xid).getLastSignedInAtMs());
			var again = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
			assertEquals(xid, SessionCredential.xidOf(again));
			assertEquals(ACME, accessToken(exchange(again, ACME)).getNamespace());
			Files.writeString(Path.of("routed"), again.getBase64());
		} else {
			assertTrue(people.getEntries(xid).getLastSignedInAtMs() > 1);
			assertTrue(people.getEntries(xid).getMembershipsList().stream().anyMatch(m ->
					ACME.equals(m.getTenantNamespace()) && m.getRevokedAtMs() == 0));
			var routed = TokenWrapper.parse(Files.readString(Path.of("routed")));
			if ("revoke".equals(phase)) {
				assertEquals(0, people.getEntries(xid).getGeneration());
				assertEquals(ACME, accessToken(exchange(routed, ACME)).getNamespace());
				assertTrue(svc.revokeDeviceCredential(callerOf(routed), Kernel.RevokeDeviceCredentialRequest.newBuilder()
						.setCredential(routed.getBase64()).setCredentialId("converted-device").build()).getRevokedAtMs() > 0);
				svc.revokeSessions(callerOf(routed), Kernel.RevokeSessionsRequest.newBuilder()
						.setCredential(routed.getBase64()).build());
			} else {
				assertEquals("verify", phase);
				assertTrue(svc.identityGraph().deviceOwner("converted-device").getDevices(0).getRevokedAtMs() > 0);
				assertEquals(1, people.getEntries(xid).getGeneration());
				var refusal = assertThrows(ProtoException.class, () -> exchange(routed, ACME));
				assertEquals(ProtoException.PERMISSION_DENIED, refusal.getCode());
				assertEquals("this session is no longer valid: sign in again", refusal.getMessage());
				assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
						() -> exchange(first, "")).getCode());
				var fresh = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
				assertEquals(xid, SessionCredential.xidOf(fresh));
				assertEquals("1", fresh.getCustomField(SessionCredential.CLAIM_GENERATION));
				assertEquals(ACME, accessToken(exchange(fresh, ACME)).getNamespace());
			}
		}
		assertEquals(0, principalMap.proto().getPeopleCount());
		assertEquals(0, principalMap.proto().getIdentityLinksCount());
		assertEquals(people.proto(), OfflinePeopleConversionTest.converted(
				DiskStores.loadKernelDiskState(Path.of("fresh"), "/")).getPeopleState());
		System.out.println("Whole-store phase passed: " + phase);
	}

	// ------------------------------------------------------------------
	// What a proof vouches for
	// ------------------------------------------------------------------

	/** A personal login activates {@code people} only; any other tenant is a step-up. */
	@Test
	void aPersonalProofYieldsPeopleOnly() throws Exception {
		TokenWrapper credential = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));

		List<SessionCredential.Proof> proofs = SessionCredential.proofsOf(credential);
		assertEquals(1, proofs.size());
		assertEquals("google", proofs.get(0).idpId());
		assertEquals(GOOGLE_SUB, proofs.get(0).providerSubject());
		assertEquals(List.of(TestTenants.PEOPLE), proofs.get(0).tenants());

		TokenWrapper people = accessToken(exchange(credential, TestTenants.PEOPLE));
		assertEquals(TestTenants.PEOPLE, people.getNamespace());
		assertEquals(credential.getSubject(), people.getSubject());
		assertEquals(credential.getJTI(), people.getCustomField("parent_jti"));

		ProtoException ex = assertThrows(ProtoException.class, () -> exchange(credential, ACME));
		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());
		assertTrue(ex.getMessage().contains(STEP_UP), ex.getMessage());
	}

	/** An org login activates the org AND people — and not a second org. */
	@Test
	void anOrgProofYieldsTheOrgAndPeople() throws Exception {
		opaNamespace = ACME;
		Tokenrequest.TokenMintResponse resp = login(GOOGLE_ISSUER, GOOGLE_SUB);
		TokenWrapper credential = credential(resp);

		assertEquals(List.of(ACME, TestTenants.PEOPLE),
				SessionCredential.proofsOf(credential).get(0).tenants());
		assertEquals(ACME, accessToken(resp).getNamespace(), "the first AT is the org's");
		assertEquals(ACME, accessToken(exchange(credential, ACME)).getNamespace());
		assertEquals(TestTenants.PEOPLE,
				accessToken(exchange(credential, TestTenants.PEOPLE)).getNamespace());
		assertEquals(TestTenants.PEOPLE, accessToken(exchange(credential, "")).getNamespace(),
				"no tenant named means people");

		ProtoException ex = assertThrows(ProtoException.class, () -> exchange(credential, BETA));
		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());
		assertTrue(ex.getMessage().contains(STEP_UP), ex.getMessage());
	}

	/**
	 * With no personal identity tenant (kernel#142) an org login yields the org
	 * alone: the credential names the person's platform root, and an exchange
	 * must name its tenant, as there is none to default to.
	 */
	@Test
	void withNoPersonalIdentityTenantAnOrgProofYieldsTheOrgAlone() throws Exception {
		svc.setPersonalNamespace(null);
		opaNamespace = ACME;
		Tokenrequest.TokenMintResponse resp = login(GOOGLE_ISSUER, GOOGLE_SUB);
		TokenWrapper credential = credential(resp);

		assertEquals(List.of(ACME), SessionCredential.proofsOf(credential).get(0).tenants());
		assertEquals("/users/" + SessionCredential.xidOf(credential), credential.getNamespace());
		assertEquals(List.of(ACME), principalMap.getPeople(SessionCredential.xidOf(credential)).getMembershipsList()
				.stream().map(Kernel.PersonMembership::getTenantNamespace).toList(), "no personal membership");
		assertEquals(ACME, accessToken(resp).getNamespace());
		assertEquals(ACME, accessToken(exchange(credential, ACME)).getNamespace());
		assertEquals(ProtoException.INVALID_ARGUMENT,
				assertThrows(ProtoException.class, () -> exchange(credential, "")).getCode());
		assertEquals(ProtoException.PERMISSION_DENIED,
				assertThrows(ProtoException.class, () -> exchange(credential, TestTenants.PEOPLE)).getCode());
	}

	/**
	 * What a proof vouches for is fixed at login. A claim matcher added later
	 * routes the NEXT login into acme; it does not widen the session already out.
	 */
	@Test
	void aProofsTenantsAreFixedAtLoginNotReDerivedAtExchange() throws Exception {
		TokenWrapper personal = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		opaNamespace = ACME;

		assertEquals(ProtoException.PERMISSION_DENIED,
				assertThrows(ProtoException.class, () -> exchange(personal, ACME)).getCode());
		assertEquals(ACME, accessToken(login(GOOGLE_ISSUER, GOOGLE_SUB)).getNamespace(),
				"a fresh login through the new matcher is what activates acme");
	}

	// ------------------------------------------------------------------
	// Merge and Unmerge
	// ------------------------------------------------------------------

	/** Proofs accumulate: the org login merged into the personal session activates the org. */
	@Test
	void mergeUnionsProofsAndTheMergedCredentialMintsBoth() throws Exception {
		TokenWrapper personal = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		opaNamespace = ACME;
		// The same human, a second Google identity routed into acme.
		TokenWrapper org = credential(login(GOOGLE_ISSUER, "9" + GOOGLE_SUB, personal));

		TokenWrapper merged = TokenWrapper.parse(svc.mergeCredentials(callerOf(personal),
				Kernel.MergeCredentialsRequest.newBuilder()
						.addCredentials(personal.getBase64())
						.addCredentials(org.getBase64())
						.build()).getCredential().getBase64());

		assertEquals(personal.getSubject(), merged.getSubject());
		assertEquals(2, SessionCredential.proofsOf(merged).size());
		assertEquals(ACME, accessToken(exchange(merged, ACME)).getNamespace());
		assertEquals(TestTenants.PEOPLE,
				accessToken(exchange(merged, TestTenants.PEOPLE)).getNamespace());
	}

	/** The same identity presented twice is one proof — the fresher one. */
	@Test
	void mergeDedupesByIdentityKeepingTheFresherProof() throws Exception {
		TokenWrapper older = credential(login(GOOGLE_ISSUER, GOOGLE_SUB, 1_000L));
		TokenWrapper fresher = credential(login(GOOGLE_ISSUER, GOOGLE_SUB, 2_000L));

		TokenWrapper merged = TokenWrapper.parse(svc.mergeCredentials(callerOf(older),
				Kernel.MergeCredentialsRequest.newBuilder()
						.addCredentials(fresher.getBase64())
						.addCredentials(older.getBase64())
						.build()).getCredential().getBase64());

		List<SessionCredential.Proof> proofs = SessionCredential.proofsOf(merged);
		assertEquals(1, proofs.size());
		assertEquals(2_000L, proofs.get(0).authTime());
	}

	/** Two people are never merged: that is Link, a write with its own warning path. */
	@Test
	void mergeRefusesCredentialsOfDifferentPeople() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		TokenWrapper apple = credential(login(APPLE_ISSUER, APPLE_SUB));
		assertFalse(google.getSubject().equals(apple.getSubject()));

		ProtoException ex = assertThrows(ProtoException.class, () -> svc.mergeCredentials(
				callerOf(google),
				Kernel.MergeCredentialsRequest.newBuilder()
						.addCredentials(google.getBase64())
						.addCredentials(apple.getBase64())
						.build()));
		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());
	}

	/** Unmerge drops a proof and what it vouched for; dropping the last one is a sign-out. */
	@Test
	void unmergeDropsAProofAndTheLastOneSignsOut() throws Exception {
		TokenWrapper personal = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		opaNamespace = ACME;
		TokenWrapper org = credential(login(GOOGLE_ISSUER, "9" + GOOGLE_SUB, personal));
		TokenWrapper merged = TokenWrapper.parse(svc.mergeCredentials(callerOf(personal),
				Kernel.MergeCredentialsRequest.newBuilder()
						.addCredentials(personal.getBase64()).addCredentials(org.getBase64())
						.build()).getCredential().getBase64());

		Kernel.RevokeCredentialProofResponse one = svc.revokeCredentialProof(callerOf(personal),
				Kernel.RevokeCredentialProofRequest.newBuilder()
						.setCredential(merged.getBase64())
						.setIdpId("google").setProviderSubject("9" + GOOGLE_SUB)
						.build());
		TokenWrapper remaining = TokenWrapper.parse(one.getCredential().getBase64());
		assertEquals(1, SessionCredential.proofsOf(remaining).size());
		assertEquals(ProtoException.PERMISSION_DENIED,
				assertThrows(ProtoException.class, () -> exchange(remaining, ACME)).getCode(),
				"the dropped proof no longer vouches acme");
		assertEquals(TestTenants.PEOPLE,
				accessToken(exchange(remaining, TestTenants.PEOPLE)).getNamespace());
		// Unmerge changes only what the credential can mint: the link remains.
		assertEquals(2, principalMap.proto().getIdentityLinksCount());

		Kernel.RevokeCredentialProofResponse last = svc.revokeCredentialProof(callerOf(personal),
				Kernel.RevokeCredentialProofRequest.newBuilder()
						.setCredential(remaining.getBase64())
						.setIdpId("google").setProviderSubject(GOOGLE_SUB)
						.build());
		assertFalse(last.hasCredential(), "dropping the last proof returns nothing");

		assertEquals(ProtoException.NOT_FOUND, assertThrows(ProtoException.class,
				() -> svc.revokeCredentialProof(callerOf(personal),
						Kernel.RevokeCredentialProofRequest.newBuilder()
								.setCredential(remaining.getBase64())
								.setIdpId("apple").setProviderSubject("nobody")
								.build())).getCode());
	}

	/**
	 * Sign out of one provider: naming only the provider drops its proof, the
	 * credential keeps the other, and the response carries the re-signed
	 * credential and an access token in a tenant the remaining proofs vouch —
	 * the bearer's own when one still does, else {@code people}.
	 */
	@Test
	void signingOutOfOneProviderKeepsTheOtherProof() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		opaNamespace = ACME;
		TokenWrapper apple = credential(login(APPLE_ISSUER, APPLE_SUB, google));
		TokenWrapper merged = TokenWrapper.parse(svc.mergeCredentials(callerOf(google),
				Kernel.MergeCredentialsRequest.newBuilder()
						.addCredentials(google.getBase64()).addCredentials(apple.getBase64())
						.build()).getCredential().getBase64());

		// Out of Apple, the org proof, while working in acme: acme goes with it.
		Kernel.RevokeCredentialProofResponse outOfApple = svc.revokeCredentialProof(callerOf(merged, ACME),
				Kernel.RevokeCredentialProofRequest.newBuilder()
						.setCredential(merged.getBase64()).setIdpId("apple").build());
		TokenWrapper googleOnly = TokenWrapper.parse(outOfApple.getCredential().getBase64());
		List<SessionCredential.Proof> left = SessionCredential.proofsOf(googleOnly);
		assertEquals(1, left.size());
		assertEquals("google", left.get(0).idpId());
		TokenWrapper at = TokenWrapper.parse(outOfApple.getAccessToken().getBase64());
		assertEquals(googleOnly.getSubject(), at.getSubject());
		assertEquals(TestTenants.PEOPLE, at.getNamespace(), "acme is no longer vouched: the AT is people's");
		ProtoException stepUp = assertThrows(ProtoException.class, () -> exchange(googleOnly, ACME));
		assertEquals(ProtoException.PERMISSION_DENIED, stepUp.getCode());
		assertTrue(stepUp.getMessage().contains(STEP_UP), "the removed proof is a step-up away again");

		// Out of Google instead: the Apple proof still vouches acme, so the AT stays there.
		Kernel.RevokeCredentialProofResponse outOfGoogle = svc.revokeCredentialProof(callerOf(merged, ACME),
				Kernel.RevokeCredentialProofRequest.newBuilder()
						.setCredential(merged.getBase64()).setIdpId("google").build());
		TokenWrapper appleOnly = TokenWrapper.parse(outOfGoogle.getCredential().getBase64());
		assertEquals("apple", SessionCredential.proofsOf(appleOnly).get(0).idpId());
		assertEquals(ACME, TokenWrapper.parse(outOfGoogle.getAccessToken().getBase64()).getNamespace());
	}

	/** Signing out of the last provider ends the session: no credential, no access token. */
	@Test
	void signingOutOfTheLastProviderEndsTheSession() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		Kernel.RevokeCredentialProofResponse out = svc.revokeCredentialProof(callerOf(google),
				Kernel.RevokeCredentialProofRequest.newBuilder()
						.setCredential(google.getBase64()).setIdpId("google").build());
		assertFalse(out.hasCredential());
		assertFalse(out.hasAccessToken());
	}

	/** A provider the credential carries no proof of — unknown or simply not signed in — is refused. */
	@Test
	void signingOutOfAProviderTheSessionDoesNotCarryIsRefused() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		for (String idpId : List.of("facebook", "apple")) {
			assertEquals(ProtoException.NOT_FOUND, assertThrows(ProtoException.class,
					() -> svc.revokeCredentialProof(callerOf(google),
							Kernel.RevokeCredentialProofRequest.newBuilder()
									.setCredential(google.getBase64()).setIdpId(idpId).build())).getCode(),
					idpId);
		}
	}

	/** Naming only the provider signs out of every sign-in of it the session carries. */
	@Test
	void signingOutOfAProviderDropsEachOfItsProofs() throws Exception {
		TokenWrapper personal = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		TokenWrapper second = credential(login(GOOGLE_ISSUER, "9" + GOOGLE_SUB, personal));
		TokenWrapper apple = credential(login(APPLE_ISSUER, APPLE_SUB, personal));
		TokenWrapper merged = TokenWrapper.parse(svc.mergeCredentials(callerOf(personal),
				Kernel.MergeCredentialsRequest.newBuilder()
						.addCredentials(personal.getBase64()).addCredentials(second.getBase64())
						.addCredentials(apple.getBase64())
						.build()).getCredential().getBase64());

		TokenWrapper left = TokenWrapper.parse(svc.revokeCredentialProof(callerOf(merged),
				Kernel.RevokeCredentialProofRequest.newBuilder()
						.setCredential(merged.getBase64()).setIdpId("google").build())
				.getCredential().getBase64());
		List<SessionCredential.Proof> proofs = SessionCredential.proofsOf(left);
		assertEquals(1, proofs.size());
		assertEquals("apple", proofs.get(0).idpId());
	}

	/** A credential is the caller's own: another person's bearer cannot merge or unmerge it. */
	@Test
	void anotherPersonCannotMergeOrUnmergeYourCredential() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		TokenWrapper apple = credential(login(APPLE_ISSUER, APPLE_SUB));

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> svc.mergeCredentials(callerOf(apple), Kernel.MergeCredentialsRequest.newBuilder()
						.addCredentials(google.getBase64()).build())).getCode());
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> svc.revokeCredentialProof(callerOf(apple),
						Kernel.RevokeCredentialProofRequest.newBuilder()
								.setCredential(google.getBase64())
								.setIdpId("google").setProviderSubject(GOOGLE_SUB).build())).getCode());
	}

	// ------------------------------------------------------------------
	// What stops a mint
	// ------------------------------------------------------------------

	/** An expired proof no longer mints, while a live one beside it still does. */
	@Test
	void anExpiredProofNoLongerMints() throws Exception {
		TokenWrapper personal = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		opaNamespace = ACME;
		long shortExp = Instant.now().getEpochSecond() + 2;
		TokenWrapper org = credential(login(GOOGLE_ISSUER, "9" + GOOGLE_SUB, personal, shortExp));
		TokenWrapper merged = TokenWrapper.parse(svc.mergeCredentials(callerOf(personal),
				Kernel.MergeCredentialsRequest.newBuilder()
						.addCredentials(personal.getBase64()).addCredentials(org.getBase64())
						.build()).getCredential().getBase64());
		assertEquals(ACME, accessToken(exchange(merged, ACME)).getNamespace());

		Thread.sleep(3_000);

		ProtoException ex = assertThrows(ProtoException.class, () -> exchange(merged, ACME));
		assertEquals(ProtoException.PERMISSION_DENIED, ex.getCode());
		assertTrue(ex.getMessage().contains(STEP_UP), ex.getMessage());
		assertEquals(TestTenants.PEOPLE,
				accessToken(exchange(merged, TestTenants.PEOPLE)).getNamespace(),
				"the personal proof is the long-lived one");
	}

	/** The first mint-time read: an unlinked identity's proof no longer mints. */
	@Test
	void aProofWhoseLinkIsGoneNoLongerMints() throws Exception {
		TokenWrapper credential = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		principalMap.deleteIdentityLinks(IdentityServiceImpl.identityLinkKey("google", GOOGLE_SUB));

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> exchange(credential, TestTenants.PEOPLE)).getCode());
	}

	/** The second mint-time read: an org that removed the member stops the org token at the next mint. */
	@Test
	void aRevokedMembershipNoLongerMintsThatTenant() throws Exception {
		opaNamespace = ACME;
		TokenWrapper credential = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		Kernel.Person person = person();
		principalMap.putPeople(person.getXid(), person.toBuilder()
				.setMemberships(1, person.getMemberships(1).toBuilder()
						.setRevokedAtMs(System.currentTimeMillis()))
				.build());

		assertEquals(ProtoException.PERMISSION_DENIED,
				assertThrows(ProtoException.class, () -> exchange(credential, ACME)).getCode());
		assertEquals(TestTenants.PEOPLE,
				accessToken(exchange(credential, TestTenants.PEOPLE)).getNamespace(),
				"people is not the org's to take");
	}

	/** Sign out everywhere is one write: the generation bump fails every outstanding credential. */
	@Test
	void aGenerationBumpFailsEveryOutstandingCredential() throws Exception {
		TokenWrapper credential = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		Kernel.Person person = person();
		principalMap.putPeople(person.getXid(), person.toBuilder().setGeneration(1).build());

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> exchange(credential, TestTenants.PEOPLE)).getCode());
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> svc.mergeCredentials(callerOf(credential), Kernel.MergeCredentialsRequest.newBuilder()
						.addCredentials(credential.getBase64()).build())).getCode());

		TokenWrapper fresh = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		assertEquals("1", fresh.getCustomField(SessionCredential.CLAIM_GENERATION));
		assertEquals(TestTenants.PEOPLE,
				accessToken(exchange(fresh, TestTenants.PEOPLE)).getNamespace());
	}

	/** A disabled person's credential mints nothing. */
	@Test
	void aDisabledPersonsCredentialMintsNothing() throws Exception {
		TokenWrapper credential = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		Kernel.Person person = person();
		principalMap.putPeople(person.getXid(), person.toBuilder()
				.setDisabledAtMs(System.currentTimeMillis()).build());

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> exchange(credential, TestTenants.PEOPLE)).getCode());
	}

	// ------------------------------------------------------------------
	// Credential and legacy refresh token are distinguished by shape
	// ------------------------------------------------------------------

	/**
	 * A legacy single-namespace refresh token is never read as a proof set: with
	 * a tenant named it is refused the way it always was (INVALID_ARGUMENT, not
	 * the credential arm's step-up), and without one it exchanges the legacy way.
	 */
	@Test
	void aLegacyRefreshTokenIsNeverAProofSet() throws Exception {
		opaNamespace = ACME;
		Tokenrequest.TokenMintResponse resp = mint(Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject("alice@example.com")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(idpClaims(TENANT_ISSUER, "abc", 0, 0))
				.build());
		TokenWrapper legacy = TokenWrapper.parse(resp.getRefreshToken().getBase64());
		assertFalse(SessionCredential.isCredential(legacy));
		assertNull(legacy.getCustomField(SessionCredential.CLAIM_PROOFS));

		ProtoException ex = assertThrows(ProtoException.class,
				() -> exchange(legacy, TestTenants.PEOPLE));
		assertEquals(ProtoException.INVALID_ARGUMENT, ex.getCode());
		assertFalse(ex.getMessage().contains(STEP_UP), "the credential arm never saw it");

		assertEquals(ACME, accessToken(exchange(legacy, "")).getNamespace(),
				"the legacy exchange is untouched");
	}

	/**
	 * A credential never takes the legacy clone path: its access token carries
	 * none of the credential's own claims, and the checks the legacy path does
	 * not make (here, the generation) are made.
	 */
	@Test
	void aCredentialNeverTakesTheLegacyRefreshPath() throws Exception {
		TokenWrapper credential = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));

		TokenWrapper access = accessToken(exchange(credential, ""));
		assertNull(access.getCustomField(SessionCredential.CLAIM_PROOFS),
				"a clone would have copied the proofs into the access token");
		assertNull(access.getCustomField(SessionCredential.CLAIM_GENERATION));
		assertEquals(TestTenants.PEOPLE, access.getNamespace());

		// offline_access hands the same credential back, not a renewed one.
		Tokenrequest.TokenMintResponse withCredential = svc.mintToken(CALLER,
				Tokenrequest.TokenMintRequest.newBuilder()
						.setInputToken(credential.getBase64()).setOfflineAccess(true).build());
		assertEquals(credential.getBase64(), withCredential.getRefreshToken().getBase64());
	}

	/** A token kernel did not sign, or signed as something else, is no credential to Merge. */
	@Test
	void mergeRefusesWhatIsNotASessionCredential() throws Exception {
		TokenWrapper credential = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		TokenWrapper access = accessToken(exchange(credential, ""));

		assertEquals(ProtoException.INVALID_ARGUMENT, assertThrows(ProtoException.class,
				() -> svc.mergeCredentials(callerOf(credential), Kernel.MergeCredentialsRequest.newBuilder()
						.addCredentials(access.getBase64()).build())).getCode());
		assertEquals(ProtoException.INVALID_ARGUMENT, assertThrows(ProtoException.class,
				() -> svc.mergeCredentials(callerOf(credential), Kernel.MergeCredentialsRequest.newBuilder()
						.addCredentials("not.a.token").build())).getCode());
	}

	// ------------------------------------------------------------------
	// Microsoft is a people provider, keyed by (tid, oid)
	// ------------------------------------------------------------------

	/** A Microsoft login no tenant routes is a person, linked as microsoft|<tid>:<oid>. */
	@Test
	void aMicrosoftLoginIsAPersonKeyedByTidAndOid() throws Exception {
		TokenWrapper credential = credential(microsoftLogin(MSA_TID, MSA_TID, OID, "pairwise-sub-1"));

		SessionCredential.Proof proof = SessionCredential.proofsOf(credential).get(0);
		assertEquals("microsoft", proof.idpId());
		assertEquals(MSA_TID + ":" + OID, proof.providerSubject());
		assertEquals(List.of(TestTenants.PEOPLE), proof.tenants());
		assertEquals(SessionCredential.xidOf(credential), principalMap.getIdentityLinks(
				IdentityServiceImpl.identityLinkKey("microsoft", MSA_TID + ":" + OID)).getXid());

		// The pairwise `sub` is not the key: the same account through another
		// app registration (another sub) is the same person.
		TokenWrapper again = credential(microsoftLogin(MSA_TID, MSA_TID, OID, "pairwise-sub-2"));
		assertEquals(credential.getSubject(), again.getSubject());
		assertEquals(1, principalMap.proto().getPeopleCount());
	}

	/** The same oid in another directory is another account, so another person. */
	@Test
	void theSameOidInAnotherDirectoryIsAnotherPerson() throws Exception {
		TokenWrapper personal = credential(microsoftLogin(MSA_TID, MSA_TID, OID, "s"));
		TokenWrapper work = credential(microsoftLogin(WORK_TID, WORK_TID, OID, "s"));

		assertFalse(personal.getSubject().equals(work.getSubject()));
	}

	/** No oid, or a tid the issuer does not name, is no Microsoft identity at all. */
	@Test
	void aMicrosoftLoginWithoutAMatchingTidAndOidMintsNothing() {
		assertEquals(ProtoException.UNAUTHENTICATED, assertThrows(ProtoException.class,
				() -> microsoftLogin(MSA_TID, WORK_TID, OID, "s")).getCode());
		assertEquals(ProtoException.UNAUTHENTICATED, assertThrows(ProtoException.class,
				() -> microsoftLogin(MSA_TID, MSA_TID, null, "s")).getCode());
		try {
			assertEquals(0, principalMap.proto().getPeopleCount());
		} catch (ProtoException e) {
			throw new RuntimeException(e);
		}
	}

	// ------------------------------------------------------------------
	// MergePeople: the record's Link
	// ------------------------------------------------------------------

	/**
	 * Multi-login: signed in with Google, the person adds a Microsoft sign-in
	 * nobody has seen. That login made a throwaway XID; MergePeople folds it
	 * into the older Google person without a warning, and the merged credential
	 * carries both proofs. A fresh Microsoft login later resolves to the Google
	 * person.
	 */
	@Test
	void addingAFreshSecondSignInFoldsItIntoThePersonWithoutAWarning() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		TokenWrapper microsoft = credential(microsoftLogin(MSA_TID, MSA_TID, OID, "s"));
		String loserXid = SessionCredential.xidOf(microsoft);

		TokenWrapper merged = mergePeople(google, google, microsoft, false);

		assertEquals(google.getSubject(), merged.getSubject(), "the older person survives");
		assertEquals(2, SessionCredential.proofsOf(merged).size());
		assertEquals(TestTenants.PEOPLE,
				accessToken(exchange(merged, TestTenants.PEOPLE)).getNamespace());
		Kernel.Person survivor = person();
		assertEquals(2, survivor.getLinksCount());
		assertEquals(survivor.getXid(), principalMap.getPeople(loserXid).getMergedIntoXid(),
				"the absorbed XID is tombstoned with a redirect");
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> exchange(microsoft, TestTenants.PEOPLE)).getCode(),
				"the absorbed person's own credential mints nothing");

		TokenWrapper later = credential(microsoftLogin(MSA_TID, MSA_TID, OID, "s"));
		assertEquals(google.getSubject(), later.getSubject(),
				"the Microsoft account now signs in as the Google person");
	}

	/** Either order: the survivor is the older XID, whoever's bearer asked. */
	@Test
	void theOlderPersonSurvivesWhicheverSideAsks() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		TokenWrapper microsoft = credential(microsoftLogin(MSA_TID, MSA_TID, OID, "s"));

		TokenWrapper merged = mergePeople(microsoft, microsoft, google, true);

		assertEquals(google.getSubject(), merged.getSubject());
	}

	/** Absorbing somebody's existing account is the warning path: confirm or nothing moves. */
	@Test
	void absorbingAnExistingAccountTakesConfirm() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		credential(microsoftLogin(MSA_TID, MSA_TID, OID, "s"));
		// The Microsoft person signs in again: no longer the login that made it.
		TokenWrapper returning = credential(microsoftLogin(MSA_TID, MSA_TID, OID, "s"));
		assertFalse(SessionCredential.proofsOf(returning).get(0).first());

		ProtoException ex = assertThrows(ProtoException.class,
				() -> mergePeople(google, google, returning, false));
		assertEquals(ProtoException.FAILED_PRECONDITION, ex.getCode());
		assertEquals(2, principalMap.proto().getPeopleList().stream()
				.filter(p -> p.getMergedIntoXid().isEmpty()).count(), "nothing moved");

		TokenWrapper merged = mergePeople(google, google, returning, true);
		assertEquals(google.getSubject(), merged.getSubject());
	}

	/** The org memberships of the absorbed person move with it. */
	@Test
	void membershipsMoveToTheSurvivor() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		opaNamespace = ACME;
		TokenWrapper work = credential(microsoftLogin(WORK_TID, WORK_TID, OID, "s"));

		TokenWrapper merged = mergePeople(google, google, work, true);

		assertEquals(ACME, accessToken(exchange(merged, ACME)).getNamespace(),
				"the work proof still vouches acme, and the membership moved");
	}

	/** Two credentials of one person are a Merge: nothing is written. */
	@Test
	void mergePeopleOfOnePersonIsAMerge() throws Exception {
		TokenWrapper one = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		TokenWrapper two = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));

		TokenWrapper merged = mergePeople(one, one, two, false);

		assertEquals(one.getSubject(), merged.getSubject());
		assertEquals(1, SessionCredential.proofsOf(merged).size());
		assertEquals(1, principalMap.proto().getPeopleCount());
	}

	/** A third person's bearer cannot join two others. */
	@Test
	void mergePeopleNeedsTheCallerToBeOneOfThem() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		TokenWrapper microsoft = credential(microsoftLogin(MSA_TID, MSA_TID, OID, "s"));
		TokenWrapper apple = credential(login(APPLE_ISSUER, APPLE_SUB));

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> mergePeople(apple, google, microsoft, true)).getCode());
	}

	// ------------------------------------------------------------------
	// Step 4: linked accounts, Unlink, delete account, sign out everywhere
	// ------------------------------------------------------------------

	/** The linked-accounts screen: the caller's own links and memberships, nobody else's. */
	@Test
	void getLinkedAccountsListsTheCallersLinksAndMemberships() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		TokenWrapper microsoft = credential(microsoftLogin(MSA_TID, MSA_TID, OID, "s"));
		mergePeople(google, google, microsoft, false);

		Kernel.GetLinkedAccountsResponse resp = svc.getLinkedAccounts(callerOf(google),
				Kernel.GetLinkedAccountsRequest.getDefaultInstance());

		assertEquals(SessionCredential.xidOf(google), resp.getXid());
		assertEquals(2, resp.getLinksCount());
		assertEquals(TestTenants.PEOPLE, resp.getMemberships(0).getTenantNamespace());
	}

	/**
	 * Unlink removes a sign-in the session is not using; the next login with it
	 * is a new person. The sign-in the session uses is refused.
	 */
	@Test
	void unlinkRemovesAnotherSignInButNotTheOneInUse() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		TokenWrapper microsoft = credential(microsoftLogin(MSA_TID, MSA_TID, OID, "s"));
		mergePeople(google, google, microsoft, false);

		assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class,
				() -> unlink(google, "google", GOOGLE_SUB)).getCode(), "not the one you are signed in with");

		unlink(google, "microsoft", MSA_TID + ":" + OID);

		assertEquals(1, person().getLinksCount());
		TokenWrapper again = credential(microsoftLogin(MSA_TID, MSA_TID, OID, "s"));
		assertFalse(google.getSubject().equals(again.getSubject()), "an unlinked sign-in starts a new person");
		assertEquals(ProtoException.NOT_FOUND, assertThrows(ProtoException.class,
				() -> unlink(google, "apple", "never-linked")).getCode());
	}

	/** Delete account warns first; confirmed, the person is gone and the sign-in starts over. */
	@Test
	void deleteAccountIsWarnedThenTombstonesThePerson() throws Exception {
		TokenWrapper credential = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		String xid = SessionCredential.xidOf(credential);

		ProtoException warned = assertThrows(ProtoException.class, () -> deleteAccount(credential, false));
		assertEquals(ProtoException.FAILED_PRECONDITION, warned.getCode());
		assertTrue(warned.getMessage().contains("cannot be undone"), warned.getMessage());
		assertEquals(TestTenants.PEOPLE, accessToken(exchange(credential, "")).getNamespace(),
				"the warning changes nothing");

		deleteAccount(credential, true);

		assertTrue(principalMap.getPeople(xid).getDeletedAtMs() > 0, "the person is tombstoned, not removed");
		assertEquals(0, principalMap.getPeople(xid).getLinksCount());
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> exchange(credential, "")).getCode(), "every credential is dead");
		TokenWrapper fresh = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		assertFalse(credential.getSubject().equals(fresh.getSubject()), "the XID is never reused");
	}

	/** Sign out everywhere: the caller's own credential dies too; a new login works. */
	@Test
	void signOutEverywhereKillsEveryOutstandingCredential() throws Exception {
		TokenWrapper one = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		TokenWrapper two = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));

		svc.revokeSessions(callerOf(one), Kernel.RevokeSessionsRequest.newBuilder()
				.setCredential(one.getBase64()).build());

		for (TokenWrapper dead : List.of(one, two)) {
			assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
					() -> exchange(dead, "")).getCode());
		}
		TokenWrapper fresh = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		assertEquals(one.getSubject(), fresh.getSubject(), "the same person signs back in");
		assertEquals(TestTenants.PEOPLE, accessToken(exchange(fresh, "")).getNamespace());
	}

	/** Another person's bearer can unlink, delete or sign out nothing of yours. */
	@Test
	void step4WritesNeedTheCredentialsOwnBearer() throws Exception {
		TokenWrapper google = credential(login(GOOGLE_ISSUER, GOOGLE_SUB));
		TokenWrapper apple = credential(login(APPLE_ISSUER, APPLE_SUB));

		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> svc.deleteAccount(callerOf(apple), Kernel.DeleteAccountRequest.newBuilder()
						.setCredential(google.getBase64()).setConfirm(true).build())).getCode());
		assertEquals(ProtoException.PERMISSION_DENIED, assertThrows(ProtoException.class,
				() -> svc.revokeSessions(callerOf(apple), Kernel.RevokeSessionsRequest.newBuilder()
						.setCredential(google.getBase64()).build())).getCode());
		assertEquals(0, person().getDeletedAtMs());
	}

	private void unlink(TokenWrapper credential, String idpId, String subject) throws Exception {
		svc.deleteIdentityLink(callerOf(credential), Kernel.DeleteIdentityLinkRequest.newBuilder()
				.setCredential(credential.getBase64()).setIdpId(idpId).setProviderSubject(subject).build());
	}

	private void deleteAccount(TokenWrapper credential, boolean confirm) throws Exception {
		svc.deleteAccount(callerOf(credential), Kernel.DeleteAccountRequest.newBuilder()
				.setCredential(credential.getBase64()).setConfirm(confirm).build());
	}

	private TokenWrapper mergePeople(TokenWrapper bearer, TokenWrapper a, TokenWrapper b,
			boolean confirm) throws Exception {
		return TokenWrapper.parse(svc.mergePeople(callerOf(bearer), Kernel.MergePeopleRequest.newBuilder()
				.setCredentialA(a.getBase64()).setCredentialB(b.getBase64()).setConfirm(confirm)
				.build()).getCredential().getBase64());
	}

	/** A Microsoft login as oauth relays one: origin_iss names the directory; tid, oid verbatim. */
	private Tokenrequest.TokenMintResponse microsoftLogin(String issuerTid, String tid, String oid,
			String sub) throws Exception {
		Struct.Builder claims = Struct.newBuilder()
				.putFields("origin_iss", Value.newBuilder()
						.setStringValue("https://login.microsoftonline.com/" + issuerTid + "/v2.0").build())
				.putFields("origin_sub", Value.newBuilder().setStringValue(sub).build())
				.putFields("tid", Value.newBuilder().setStringValue(tid).build());
		if (oid != null) {
			claims.putFields("oid", Value.newBuilder().setStringValue(oid).build());
		}
		return mint(Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject("whatever-the-broker-says")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(claims.build())
				.build());
	}

	// ------------------------------------------------------------------
	// Relayed claims: kernel alone sets the names it synthesizes for OPA
	// ------------------------------------------------------------------

	/**
	 * An IdP can put any claim in its id_token, and oauth relays it under its
	 * own name. A people login's claims reach OPA, the proof and the tokens
	 * minted from it without the names kernel synthesizes for OPA, at login and
	 * at every exchange that replays the proof.
	 */
	@Test
	void aPeopleLoginsRelayedSynthesizedClaimsNeverReachOpaOrItsTokens() throws Exception {
		Tokenrequest.TokenMintResponse resp = mint(Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject("whatever-the-broker-says")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(withSynthesizedClaims(idpClaims(GOOGLE_ISSUER, GOOGLE_SUB, 0, 0)))
				.build());
		TokenWrapper credential = credential(resp);
		TokenWrapper exchanged = accessToken(exchange(credential, TestTenants.PEOPLE));

		assertEquals(2, opaClaims.size(), "the login and the exchange each asked OPA once");
		for (Struct claims : opaClaims) {
			assertNoSynthesizedClaim(claims, "OPA");
			assertEquals(GOOGLE_SUB, claims.getFieldsOrThrow("origin_sub").getStringValue(),
					"the rest of the relayed set still reaches OPA");
		}
		assertNoSynthesizedClaim(SessionCredential.proofsOf(credential).get(0).claims(), "the proof");
		for (TokenWrapper token : List.of(accessToken(resp), exchanged)) {
			for (String name : IdentityServiceImpl.SYNTHESIZED_CLAIMS) {
				assertNull(token.getCustomField(name), name + " must not be stamped on the access token");
			}
		}
	}

	/** An ordinary tenant login's relayed claims reach OPA without the synthesized names. */
	@Test
	void aTenantLoginsRelayedSynthesizedClaimsNeverReachOpa() throws Exception {
		opaNamespace = ACME;
		mint(Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject("alice@example.com")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(withSynthesizedClaims(idpClaims(TENANT_ISSUER, "abc", 0, 0)))
				.build());

		assertEquals(1, opaClaims.size());
		assertNoSynthesizedClaim(opaClaims.get(0), "OPA");
		assertEquals("abc", opaClaims.get(0).getFieldsOrThrow("origin_sub").getStringValue());
	}

	/** The CLI broker relays oauth's claim set to the mint; OPA sees none of the synthesized names in it. */
	@Test
	void theCliTokenBrokerHandsOpaNoRelayedSynthesizedClaim() throws Exception {
		opaNamespace = ACME;
		int[] ports = {HazelcastTestMembers.freePort()};
		HazelcastInstance hz = Hazelcast.newHazelcastInstance(
				HazelcastTestMembers.hazelcastConfig("cli-broker-" + UUID.randomUUID(), ports[0], ports));
		try {
			List<Kernel.CliTokenBrokerResponse> responses = new CopyOnWriteArrayList<>();
			StreamObserver<Kernel.CliTokenBrokerRequest> requests =
					new CliTokenBrokerServiceImpl(svc, hz).brokerStream(null, new StreamObserver<>() {
						@Override
						public void onNext(Kernel.CliTokenBrokerResponse value) {
							responses.add(value);
						}

						@Override
						public void onError(Throwable t) {
						}

						@Override
						public void onCompleted() {
						}
					});
			String nonce = "n".repeat(64);
			requests.onNext(Kernel.CliTokenBrokerRequest.newBuilder()
					.setRegister(Kernel.CliTokenBrokerRegister.newBuilder().setInstanceId("oauth-a"))
					.build());
			requests.onNext(Kernel.CliTokenBrokerRequest.newBuilder()
					.setRegisterNonce(Kernel.CliTokenBrokerRegisterNonce.newBuilder().setNonce(nonce))
					.build());
			requests.onNext(Kernel.CliTokenBrokerRequest.newBuilder()
					.setCompleteNonce(Kernel.CliTokenBrokerCompleteNonce.newBuilder()
							.setNonce(nonce)
							.setSubject("cli-user")
							.setClaims(withSynthesizedClaims(idpClaims(TENANT_ISSUER, "abc", 0, 0))))
					.build());

			assertTrue(responses.stream().anyMatch(Kernel.CliTokenBrokerResponse::hasTokenDelivery),
					"the broker must have minted and delivered");
			assertEquals(1, opaClaims.size());
			assertNoSynthesizedClaim(opaClaims.get(0), "OPA");
			assertEquals("abc", opaClaims.get(0).getFieldsOrThrow("origin_sub").getStringValue());
		} finally {
			hz.shutdown();
		}
	}

	/**
	 * Every access token a credential mints carries the person's name as their
	 * IdP sent it, the org's as well as people's, so the tenant and its
	 * services see who is acting.
	 */
	@Test
	void everyAccessTokenFromACredentialCarriesThePersonsName() throws Exception {
		opaNamespace = ACME;
		Tokenrequest.TokenMintResponse resp = mint(Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject("whatever-the-broker-says")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(idpClaims(GOOGLE_ISSUER, GOOGLE_SUB, 0, 0).toBuilder()
						.putFields("name", Value.newBuilder().setStringValue("Jody Scott").build()))
				.build());
		TokenWrapper credential = credential(resp);

		assertEquals("Jody Scott", accessToken(resp).getCustomField("name"));
		assertEquals("Jody Scott", accessToken(exchange(credential, ACME)).getCustomField("name"));
		assertEquals("Jody Scott",
				accessToken(exchange(credential, TestTenants.PEOPLE)).getCustomField("name"));
	}

	// ------------------------------------------------------------------
	// Harness
	// ------------------------------------------------------------------

	private Tokenrequest.TokenMintResponse login(String issuer, String sub) throws Exception {
		return login(issuer, sub, null, 0);
	}

	private Tokenrequest.TokenMintResponse login(String issuer, String sub, long authTime) throws Exception {
		return mint(Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject("whatever-the-broker-says")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(idpClaims(issuer, sub, authTime, 0))
				.build());
	}

	/**
	 * A login of a second identity that belongs to the SAME person as
	 * {@code sameAs}: the link is written first, as Link (step 4) will write it,
	 * so the two logins resolve to one XID.
	 */
	private Tokenrequest.TokenMintResponse login(String issuer, String sub,
			TokenWrapper sameAs) throws Exception {
		return login(issuer, sub, sameAs, 0);
	}

	private Tokenrequest.TokenMintResponse login(String issuer, String sub,
			TokenWrapper sameAs, long exp) throws Exception {
		if (sameAs != null) {
			String xid = SessionCredential.xidOf(sameAs);
			String idpId = PersonalIdentityTenant.idpId(PersonalIdentityTenant.providerForIssuer(issuer));
			String key = IdentityServiceImpl.identityLinkKey(idpId, sub);
			principalMap.putIdentityLinks(key, Kernel.IdentityLinkRow.newBuilder()
					.setLinkKey(key).setXid(xid).build());
			Kernel.Person person = principalMap.getPeople(xid);
			principalMap.putPeople(xid, person.toBuilder()
					.addLinks(Kernel.IdentityLink.newBuilder().setIdpId(idpId).setProviderSubject(sub))
					.build());
		}
		return mint(Tokenrequest.MintUserTokenRequest.newBuilder()
				.setSubject("whatever-the-broker-says")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(idpClaims(issuer, sub, 0, 0))
				.setExp(exp)
				.build());
	}

	private Tokenrequest.TokenMintResponse exchange(TokenWrapper credential, String tenant) throws Exception {
		return svc.mintToken(CALLER, Tokenrequest.TokenMintRequest.newBuilder()
				.setInputToken(credential.getBase64())
				.setTenantNamespace(tenant)
				.build());
	}

	private static TokenWrapper credential(Tokenrequest.TokenMintResponse resp) {
		TokenWrapper credential = TokenWrapper.parse(resp.getRefreshToken().getBase64());
		assertTrue(SessionCredential.isCredential(credential), "the long-lived token is the credential");
		return credential;
	}

	private static TokenWrapper accessToken(Tokenrequest.TokenMintResponse resp) {
		return TokenWrapper.parse(resp.getAccessToken().getBase64());
	}

	/** The one person these tests create through Google. */
	private Kernel.Person person() {
		return principalMap.getPeople(principalMap.getIdentityLinks(
				IdentityServiceImpl.identityLinkKey("google", GOOGLE_SUB)).getXid());
	}

	/** The C2S caller: a verified bearer of the person a credential names. */
	private static Caller callerOf(TokenWrapper credential) {
		return callerOf(credential, TestTenants.PEOPLE);
	}

	/** The C2S caller with a bearer minted in {@code tenant}. */
	private static Caller callerOf(TokenWrapper credential, String tenant) {
		return new Caller("{\"sub\":\"" + credential.getSubject() + "\",\"namespace\":\""
				+ tenant + "\"}", "test-req");
	}

	/** A relayed claim set that also asserts every name kernel synthesizes for OPA. */
	private static Struct withSynthesizedClaims(Struct relayed) {
		return relayed.toBuilder()
				.putFields("principal_id", Value.newBuilder().setStringValue("someone-else").build())
				.putFields("tenant_namespace", Value.newBuilder().setStringValue("/tenants/victim").build())
				.putFields("proof_kind", Value.newBuilder().setStringValue("MEMBERSHIP_PROOF_KIND_IDP").build())
				.putFields("customer", Value.newBuilder().setBoolValue(false).build())
				.build();
	}

	private static void assertNoSynthesizedClaim(Struct claims, String where) {
		for (String name : IdentityServiceImpl.SYNTHESIZED_CLAIMS) {
			assertFalse(claims.containsFields(name), name + " must not reach " + where);
		}
	}

	private static Struct idpClaims(String issuer, String sub, long authTime, long unused) {
		Struct.Builder claims = Struct.newBuilder()
				.putFields("origin_iss", Value.newBuilder().setStringValue(issuer).build())
				.putFields("origin_sub", Value.newBuilder().setStringValue(sub).build())
				.putFields("email", Value.newBuilder().setStringValue("jody@example.com").build())
				.putFields("azp", Value.newBuilder().setStringValue(BROKER_NAME).build());
		if (authTime > 0) {
			claims.putFields("origin_auth_time", Value.newBuilder().setNumberValue(authTime).build());
		}
		return claims.build();
	}

	private Tokenrequest.TokenMintResponse mint(Tokenrequest.MintUserTokenRequest request) throws Exception {
		io.grpc.Context ctx = io.grpc.Context.current()
				.withValue(ClusterServer.RAW_AUTH_TOKEN_KEY, brokerToken());
		io.grpc.Context previous = ctx.attach();
		try {
			return svc.mintUserToken(CALLER, request);
		} finally {
			ctx.detach(previous);
		}
	}

	private String brokerToken() {
		ImmutableKey signingKey = keyRotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519);
		long now = Instant.now().getEpochSecond();
		String subject = Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", BROKER_NAME);
		TokenWrapper t = TokenWrapper.create()
				.setIssuer(ISSUER)
				.setSubject(subject)
				.setAudience("kernel")
				.setIssuedAt(now)
				.setExpiration(now + 3600)
				.setJTI(UUID.randomUUID().toString());
		t.setNamespace(Spiffe.namespaceFromSpiffe(subject));
		t.sign(signingKey);
		return t.getBase64();
	}

	private class FakeOpaEvalGrpcClient extends OpaEvalGrpcClient {
		FakeOpaEvalGrpcClient() {
			super(UNUSABLE_CHANNEL, () -> "unused-token");
		}

		@Override
		public Userentitlements.EntitlementEvalResult evalEntitlement(
				Userentitlements.EntitlementEvalInput request) {
			opaClaims.add(request.getClaims());
			return Userentitlements.EntitlementEvalResult.newBuilder()
					.setNamespace(opaNamespace)
					.setTokenEntitlements(Entitlements.TokenEntitlements.newBuilder()
							.addGrants("KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG")
							.build())
					.build();
		}
	}

	private static final Channel UNUSABLE_CHANNEL = new Channel() {
		@Override
		public <ReqT, RespT> ClientCall<ReqT, RespT> newCall(
				MethodDescriptor<ReqT, RespT> methodDescriptor, CallOptions callOptions) {
			throw new UnsupportedOperationException("fake channel must never be used");
		}

		@Override
		public String authority() {
			throw new UnsupportedOperationException("fake channel must never be used");
		}
	};
}
