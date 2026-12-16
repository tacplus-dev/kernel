// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.authz;

import com.github.tacplusdev.kernel.cluster.KeyRotator;
import com.github.tacplusdev.kernel.fencedlock.MemberPortFixture;
import com.github.tacplusdev.kernel.graphs.IMap;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.types.generated.services_config.ServicesConfig.Services;
import com.github.tacplusdev.kernel.model.types.services.eventbus.Eventbus;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.configpush.ConfigPushGrpc;
import com.github.tacplusdev.kernel.model.types.sys.grpcconfig.ClusterServiceGrpc;
import com.github.tacplusdev.kernel.model.types.sys.grpcconfig.Grpcconfig;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.jwkview.JwkVerifyingKeysViewServiceGrpc;
import com.github.tacplusdev.kernel.model.types.sys.minter.MinterGrpc;
import com.github.tacplusdev.kernel.model.types.sys.spec.Spec;
import com.github.tacplusdev.kernel.model.types.sys.tlscert.TlsCertServiceGrpc;
import com.github.tacplusdev.kernel.model.types.sys.trace.Trace;
import com.github.tacplusdev.kernel.model.types.sys.x509.X509;
import com.github.tacplusdev.kernel.tacplusbackend.BackendServers;
import com.google.protobuf.Descriptors.*;
import com.google.protobuf.Message;
import io.grpc.CallOptions;
import io.grpc.Channel;
import io.grpc.ClientInterceptors;
import io.grpc.Context;
import io.grpc.ManagedChannelBuilder;
import io.grpc.ServerBuilder;
import io.grpc.ServerServiceDefinition;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.protobuf.ProtoServiceDescriptorSupplier;
import io.grpc.protobuf.ProtoUtils;
import io.grpc.protobuf.services.HealthStatusManager;
import io.grpc.stub.ClientCalls;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.lang.reflect.Modifier;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class ConfigReadOnlyToPlatformTest {

	/** tacplus#1261, Jody 2026-12-10: fleet config has no API update path. */
	private static final Set<String> WRITERS = Set.of();

	private static final String TENANT = "/tenants/acme";
	private static final String ANONYMOUS = "no token";

	private static Set<String> callers() {
		var paths = new TreeSet<>(Set.of("/system/services/kernel", "/tenants/acme0001/services/kernel",
				"/system/services/admiral", "/system/services/operator", "/tenants/acme0001/services/skipper",
				"/system/services/orchestrator", "/tenants/acme0001/services/orchestrator", "/users/person", ANONYMOUS));
		for (var field : Services.getDescriptor().getFields()) {
			String owner = field.getMessageType().getFile().getPackage();
			paths.add("/system/services/" + owner);
			paths.add("/tenants/acme0001/services/" + owner);
		}
		return paths;
	}

	@Test
	void effectiveConfigHasNoSetter() throws Exception {
		var type = Class.forName("com.github.tacplusdev.kernel.cluster.ConfigOverrides");
		var methods = Arrays.stream(type.getDeclaredMethods())
				.filter(m -> !Modifier.isPrivate(m.getModifiers()) && !Modifier.isStatic(m.getModifiers()))
				.map(m -> m.getName() + "/" + m.getParameterCount()).sorted().toList();
		assertEquals(List.of("bootConfigs/0", "effective/0", "peopleSignupsPaused/0", "poll/0", "start/0", "stop/0"),
				methods);
	}

	private static void walk(FileDescriptor file, Set<FileDescriptor> files) {
		if (files.add(file)) {
			file.getDependencies().forEach(dependency -> walk(dependency, files));
		}
	}

	/** The two backend groups also register gRPC reflection. Imported protos can describe services hosted elsewhere. */
	private static List<ServiceDescriptor> inventory(Collection<ServerServiceDefinition> backends,
			Set<FileDescriptor> files) {
		var kernel = Kernel.getDescriptor();
		walk(kernel, files);
		var served = new TreeMap<String, ServiceDescriptor>();
		kernel.getServices().forEach(service -> served.put(service.getFullName(), service));

		// ClusterServer also registers these imported services explicitly.
		var registrations = new ArrayList<>(List.of(MinterGrpc.getServiceDescriptor(), TlsCertServiceGrpc.getServiceDescriptor(),
				ConfigPushGrpc.getServiceDescriptor(), ClusterServiceGrpc.getServiceDescriptor(),
				JwkVerifyingKeysViewServiceGrpc.getServiceDescriptor(),
				new HealthStatusManager().getHealthService().bindService().getServiceDescriptor()));
		backends.forEach(def -> registrations.add(def.getServiceDescriptor()));
		for (var registration : registrations) {
			var service = ((ProtoServiceDescriptorSupplier) registration.getSchemaDescriptor()).getServiceDescriptor();
			assertEquals(service.getFullName(), registration.getName());
			assertEquals(service.getMethods().stream().map(MethodDescriptor::getName).sorted().toList(),
					registration.getMethods().stream().map(io.grpc.MethodDescriptor::getBareMethodName).sorted().toList(),
					service.getFullName());
			walk(service.getFile(), files);
			served.put(service.getFullName(), service);
		}
		assertTrue(served.keySet().containsAll(List.of("kernel.Mint", "kernel.TenantAdmin", "kernel.DeploymentConfigRead",
				"grpcconfig.ServiceConfigStateService")));
		for (var service : served.values()) {
			var methods = service.getMethods().stream().map(MethodDescriptor::getName).sorted().toList();
			System.out.printf("RPC inventory %s (%d): %s%n", service.getFullName(), methods.size(), String.join(", ", methods));
		}
		return List.copyOf(served.values());
	}

	/** Map entries are ordinary synthetic messages. getFields also visits every arm of a oneof. */
	private static boolean containsConfig(Descriptor type, Set<Descriptor> config, Set<Descriptor> seen) {
		return config.contains(type) || (seen.add(type) && type.getFields().stream()
				.filter(f -> f.getJavaType() == FieldDescriptor.JavaType.MESSAGE)
				.anyMatch(f -> containsConfig(f.getMessageType(), config, seen)));
	}

	private static Map<MethodDescriptor, FieldDescriptor> candidates(List<ServiceDescriptor> services, Set<FileDescriptor> files) {
		var config = new HashSet<>(Set.of(Kernel.Config.getDescriptor(), Kernel.ConfigOverride.getDescriptor(),
				Services.getDescriptor(), Grpcconfig.Config.getDescriptor(), Kernel.TrustedCa.getDescriptor(),
				Kernel.IdentityFqdn.getDescriptor()));
		var roots = new HashMap<String, Descriptor>();
		var holders = new HashSet<Descriptor>();
		for (var file : files) {
			for (var root : file.getMessageTypes()) {
				if (!root.getOptions().hasExtension(Spec.serviceState)) {
					continue;
				}
				String suffix = root.getName().endsWith("State") ? "Service" : "StateService";
				roots.put(root.getFullName() + suffix, root);
				var field = root.findFieldByName("config");
				if (root.getName().endsWith("ConfigState") && field != null) {
					config.add(field.getMessageType());
					holders.add(root);
				}
			}
		}
		var servedRoots = services.stream().map(s -> roots.get(s.getFullName())).toList();
		assertTrue(servedRoots.containsAll(holders));
		assertTrue(servedRoots.containsAll(List.of(Kernel.TrustedCa.getDescriptor(), Kernel.Identity.getDescriptor())));
		for (var field : Services.getDescriptor().getFields()) {
			assertTrue(holders.stream().anyMatch(h -> h.findFieldByName("config").getMessageType() == field.getMessageType()),
					field.getFullName());
		}

		var candidates = new LinkedHashMap<MethodDescriptor, FieldDescriptor>();
		for (var service : services) {
			var root = roots.get(service.getFullName());
			var fields = root == null ? List.<FieldDescriptor>of() : root.getFields().stream()
					.filter(f -> f.getJavaType() == FieldDescriptor.JavaType.MESSAGE).toList();
			var guarded = fields.stream().filter(f -> config.contains(root)
					|| containsConfig(f.getMessageType(), config, new HashSet<>())).toList();
			for (var rpc : service.getMethods()) {
				boolean takesConfig = containsConfig(rpc.getInputType(), config, new HashSet<>());
				if (guarded.isEmpty()) {
					assertFalse(takesConfig, () -> rpc.getFullName() + " accepts deployment config");
					continue;
				}
				// Generated state verbs precede their boundary (e.g. KeySetTrustedCas). A new verb
				// is a candidate by default. Identity.Fqdn and Identity.VerifyingKeys are distinct.
				if (!takesConfig && rpc.getName().matches("(Get|Watch|List|Size|Contains|KeySet|Keys|Values|Entries|Query)([A-Z].*)?")) {
					continue;
				}
				// Prefer the full boundary name: Cluster.reload_config is a command with its own
				// request, while Cluster.config is a private field with no generated accessor.
				var boundary = fields.stream().filter(f -> rpc.getName().endsWith(boundaryName(f)))
						.max(Comparator.comparingInt(f -> boundaryName(f).length())).orElseThrow(
								() -> new AssertionError("Unclassified state method " + rpc.getFullName()));
				if (takesConfig || guarded.contains(boundary)) {
					candidates.put(rpc, boundary);
				}
			}
		}
		return candidates;
	}

	/** Seed via the same typed maps as ClusterServer, validating every fixture even on a root the matrix cannot write. */
	private static Map<Descriptor, Message> seed(BackendServers backend, X509.X509Cert ca) throws Exception {
		var bundle = Services.newBuilder();
		bundle.getEventbusConfigBuilder().setClusterSeed("test").setNodeRole(Eventbus.KafkaNodeRole.KAFKA_ROLE_COMBINED);
		bundle.getGatewayConfigBuilder().addExternalHostnames("gateway.example");
		bundle.getOauthConfigBuilder().setEnable(true);
		bundle.getOpaConfigBuilder().getEntitlementsPolicyBuilder().setEntryPoint("test/authz").setCreated(1_770_000_000L);
		bundle.getStratumConfigBuilder().setHazelcastMemoryMb(1024);
		bundle.getLlmproxyConfigBuilder().addBlockedCallers("spiffe://test.local/system/services/test");
		// Fleet-only services are absent from standalone kernel builds.
		for (var service : Services.getDescriptor().getFields()) {
			if (bundle.hasField(service)) continue;
			var seed = bundle.newBuilderForField(service);
			String name = switch (service.getName()) {
				case "operator_config" -> "deployment";
				case "doppelganger_config" -> "model_alias";
				case "tenantecho_config" -> "greeting";
				case "coop_config" -> "mode";
				case "redo_config" -> "data_dir";
				default -> throw new AssertionError("Missing config seed for " + service.getName());
			};
			var field = service.getMessageType().findFieldByName(name);
			seed.setField(field, name.equals("mode") ? field.getEnumType().getValues().get(1) : "test");
			bundle.setField(service, seed.build());
		}
		var configs = com.github.tacplusdev.kernel.model.types.generated.services_config.Helpers
				.servicesDefaults(bundle.build()).build();
		assertEquals(Services.getDescriptor().getFields().size(), backend.services().installServices(configs));
		var runtime = com.github.tacplusdev.kernel.model.types.sys.grpcconfig.Helpers.configDefaults(
				Grpcconfig.Config.newBuilder().setSpiffeTrustDomain("fleet.example").build()).build();
		var fqdn = Kernel.IdentityFqdn.newBuilder().setFqdn("kernel.example").build();
		backend.sys().getServiceConfigStateMap().putConfig(runtime);
		backend.services().getIdentityMap().putFqdn(fqdn);
		backend.services().getTrustedCaMap().putTrustedCas(ca.getId(), ca);

		var values = new HashMap<Descriptor, Message>();
		configs.getAllFields().forEach((field, value) -> values.put(field.getMessageType(), (Message) value));
		values.put(ca.getDescriptorForType(), ca);
		values.put(runtime.getDescriptorForType(), runtime);
		values.put(fqdn.getDescriptorForType(), fqdn);
		return values;
	}

	private static Channel caller(Channel channel, String path, MemberPortFixture keys) {
		if (path.equals(ANONYMOUS)) {
			return channel;
		}
		boolean user = path.startsWith("/users/");
		String subject = "spiffe://" + MemberPortFixture.TRUST_DOMAIN + path;
		long now = Instant.now().getEpochSecond();
		var token = TokenWrapper.create().setIssuer("https://kernel.test").setSubject(subject).setAudience("kernel")
				.setIssuedAt(now).setExpiration(now + 300).setJTI(UUID.randomUUID().toString());
		token.setPrincipal(subject);
		token.setSubType(user ? "user" : "service");
		token.setTokenUse(user ? "access" : "service");
		token.setNamespace(user ? "/tenants/people" : path.startsWith("/tenants/") ? TENANT : "/system");
		token.sign(keys.keyRotator().getActiveSigningKey(KeyRotator.SigAlg.ED25519));
		return ClientInterceptors.intercept(channel, StateChrootTestBase.bearer(token.getBase64()));
	}

	private record Probe(Message request, IMap<String, Message> map, String systemKey, Message seed, boolean removes) {}

	private static String boundaryName(FieldDescriptor field) {
		String name = field.getJsonName();
		return Character.toUpperCase(name.charAt(0)) + name.substring(1);
	}

	private static Probe probe(MethodDescriptor rpc, FieldDescriptor boundary, Map<Descriptor, Message> values,
			InMemoryManager manager) {
		var value = values.get(boundary.getMessageType());
		Message request = values.get(rpc.getInputType());
		boolean removes = false;
		if (boundary.getContainingType() == Kernel.TrustedCa.getDescriptor()) {
			var ca = (X509.X509Cert) value;
			if (rpc.getInputType() == Kernel.TrustedCasPutRequest.getDescriptor()) {
				request = Kernel.TrustedCasPutRequest.newBuilder().setKey(ca.getId()).setValue(ca).build();
			} else if (rpc.getInputType() == Kernel.TrustedCasGetRequest.getDescriptor()) {
				request = Kernel.TrustedCasGetRequest.newBuilder().setKey(ca.getId()).build();
				removes = true;
			} else if (rpc.getInputType() == Kernel.TrustedCasClearRequest.getDescriptor()) {
				request = Kernel.TrustedCasClearRequest.newBuilder().setTraceId(UUID.randomUUID().toString()).build();
				removes = true;
			}
		}
		assertNotNull(request, () -> "Missing valid write fixture for " + rpc.getFullName());
		assertEquals(rpc.getInputType(), request.getDescriptorForType());
		assertNotEquals(request.getDefaultInstanceForType(), request);
		// Use the generated map naming convention. Verify the boot seed before using this map for readback.
		String group = rpc.getFile().getName().split("/")[0];
		String graph = group + "." + boundary.getContainingType().getFullName();
		IMap<String, Message> map = manager.getConvergentMap(BackendServers.class.getPackageName()
				+ "." + graph + "Map:" + graph + "." + boundaryName(boundary));
		assertTrue(map.containsValue(value), () -> "Missing boot seed for " + rpc.getFullName());
		assertEquals(1, map.size(), graph);
		String systemKey = map.keySet().iterator().next();
		assertFalse(systemKey.startsWith("/"), systemKey);
		return new Probe(request, map, systemKey, value, removes);
	}

	private static io.grpc.MethodDescriptor<Message, Message> grpcMethod(MethodDescriptor rpc, Message request,
			Message response) {
		assertEquals(rpc.getInputType(), request.getDescriptorForType());
		assertEquals(rpc.getOutputType(), response.getDescriptorForType());
		return io.grpc.MethodDescriptor.<Message, Message>newBuilder()
				.setType(rpc.isServerStreaming() ? io.grpc.MethodDescriptor.MethodType.SERVER_STREAMING
						: io.grpc.MethodDescriptor.MethodType.UNARY)
				.setFullMethodName(rpc.getService().getFullName() + "/" + rpc.getName())
				.setRequestMarshaller(ProtoUtils.marshaller(request.getDefaultInstanceForType()))
				.setResponseMarshaller(ProtoUtils.marshaller(response.getDefaultInstanceForType()))
				.build();
	}

	private static Status.Code call(MethodDescriptor rpc, Message request, Channel channel) {
		var method = grpcMethod(rpc, request, com.google.protobuf.DynamicMessage.getDefaultInstance(rpc.getOutputType()));
		try {
			ClientCalls.blockingUnaryCall(channel, method, CallOptions.DEFAULT.withDeadlineAfter(5, TimeUnit.SECONDS), request);
			return Status.Code.OK;
		} catch (StatusRuntimeException e) {
			return e.getStatus().getCode();
		}
	}

	/** Service config owners and the importers named on their generated state service. */
	private static Set<String> readers(ServiceDescriptor service) {
		if (service.getFile() == Grpcconfig.getDescriptor()) {
			// The shared bootstrap config grants ro to every service, including kernel.
			var paths = new TreeSet<>(callers());
			paths.removeIf(path -> !path.contains("/services/"));
			return paths;
		}
		var paths = new TreeSet<String>();
		paths.add("/system/services/" + service.getFile().getPackage());
		for (String name : service.getOptions().getExtension(Spec.serviceS2S).getAuthServicesList()) {
			paths.add("/system/services/" + name);
		}
		return paths;
	}

	private static void checkReads(ServiceDescriptor service, FieldDescriptor boundary, Message seed,
			Channel client) throws Exception {
		var trace = Trace.TraceRequest.getDefaultInstance();
		Message getRequest = trace;
		Message expectedGet = seed;
		Message expectedWatch = seed;
		if (boundary.getContainingType() == Kernel.TrustedCa.getDescriptor()) {
			var ca = (X509.X509Cert) seed;
			getRequest = Kernel.TrustedCasGetRequest.newBuilder().setKey(ca.getId()).build();
			expectedGet = Kernel.TrustedCasValueResponse.newBuilder().setFound(true).setValue(ca).build();
			expectedWatch = Kernel.TrustedCasEntriesResponse.newBuilder().putEntries(ca.getId(), ca).build();
		}
		String name = boundaryName(boundary);
		var get = grpcMethod(service.findMethodByName("Get" + name), getRequest, expectedGet);
		var watch = grpcMethod(service.findMethodByName("Watch" + name), trace, expectedWatch);
		assertEquals(expectedGet, ClientCalls.blockingUnaryCall(client, get,
				CallOptions.DEFAULT.withDeadlineAfter(5, TimeUnit.SECONDS), getRequest));
		try (var stream = Context.current().withCancellation()) {
			assertEquals(expectedWatch, stream.call(() -> ClientCalls.blockingServerStreamingCall(client, watch,
					CallOptions.DEFAULT.withDeadlineAfter(5, TimeUnit.SECONDS), trace).next()));
		}
	}

	private static void checkCall(String path, MethodDescriptor rpc, Channel client, Probe probe, Set<String> observed) {
		String label = path + " " + rpc.getFullName();
		String systemKey = probe.systemKey();
		String tenantKey = TENANT + "/" + systemKey;
		var map = probe.map();
		map.clear();
		if (probe.removes()) {
			map.put(systemKey, probe.seed());
			map.put(tenantKey, probe.seed());
		} else if (path.startsWith("/tenants/")) {
			// A distinct system value makes a tenant overwriting the system root observable.
			map.put(systemKey, probe.seed().getDefaultInstanceForType());
		}
		var before = map.getAll(map.keySet());
		var status = call(rpc, probe.request(), client);
		var after = map.getAll(map.keySet());
		var changed = new TreeSet<>(before.keySet());
		changed.addAll(after.keySet());
		changed.removeIf(k -> Objects.equals(before.get(k), after.get(k)));
		if (!changed.isEmpty()) {
			assertTrue(Set.of(systemKey, tenantKey).containsAll(changed), () -> label + " changed unexpected keys " + changed);
			String where = changed.contains(systemKey) ? "system" : "tenant";
			if (where.equals("tenant")) {
				assertTrue(path.startsWith("/tenants/"), label);
			}
			observed.add(label + " -> " + where);
		}
		var refused = path.equals(ANONYMOUS) ? Status.Code.UNAUTHENTICATED : Status.Code.PERMISSION_DENIED;
		assertAll(label, () -> assertEquals(refused, status),
				() -> assertEquals(before.get(systemKey), after.get(systemKey), "changed the system value"),
				() -> assertTrue(changed.isEmpty(), "changed keys " + changed));
	}

	@Test
	void noCallerCanWriteDeploymentConfig() throws Exception {
		var manager = new InMemoryManager();
		var backend = new BackendServers(manager);
		try (var services = backend.services(); var sys = backend.sys(); var keys = new MemberPortFixture()) {
			backend.getAuthenticator().setKeyProvider(() -> JwkOuterClass.Jwks.newBuilder()
					.addAllKeys(keys.keysByKid().values()).build());
			backend.setQuorumAvailable(true);
			var definitions = new TreeMap<String, ServerServiceDefinition>();
			for (var group : List.of(services.getGrpcServices(), sys.getGrpcServices())) {
				group.forEach(def -> definitions.put(def.getServiceDescriptor().getName(), def));
			}
			var files = new HashSet<FileDescriptor>();
			var served = inventory(definitions.values(), files);
			var writers = candidates(served, files);
			System.out.printf("RPC inventory total: %d services, %d RPCs, %d candidates%n", served.size(),
					served.stream().mapToInt(s -> s.getMethods().size()).sum(), writers.size());
			var ca = keys.trustedCas().getFirst();
			var values = seed(backend, ca);
			// Build all probes while their boot seeds are still present.
			var probes = new LinkedHashMap<MethodDescriptor, Probe>();
			writers.forEach((rpc, boundary) -> probes.put(rpc, probe(rpc, boundary, values, manager)));

			var builder = ServerBuilder.forPort(0);
			definitions.values().forEach(builder::addService); // already behind the production callerInterceptor
			var server = builder.build().start();
			var channel = ManagedChannelBuilder.forAddress("localhost", server.getPort()).usePlaintext().build();
			try {
				var observed = new TreeSet<String>();
				var checks = new ArrayList<Executable>();
				// Check reads against the original boot seeds before the write probes reset their maps.
				var readBoundaries = new HashSet<FieldDescriptor>();
				for (var entry : writers.entrySet()) {
					var field = entry.getValue();
					if (!readBoundaries.add(field)) {
						continue;
					}
					var service = entry.getKey().getService();
					var seed = values.get(field.getMessageType());
					for (String path : readers(service)) {
						checks.add(() -> assertAll(path + " reads " + field.getFullName(),
								() -> checkReads(service, field, seed, caller(channel, path, keys))));
					}
				}
				assertTrue(writers.size() >= 14, "missing deployment config write RPCs");
				assertTrue(callers().size() >= 21, "missing callers from the write matrix");
				for (String path : callers()) {
					var client = caller(channel, path, keys);
					probes.forEach((rpc, probe) -> checks.add(() -> checkCall(path, rpc, client, probe, observed)));
				}
				// Cluster.reload_config is documented as a reload of the Config from its file, but it is a
				// (spec.command) kernel never implements (only SetLogLevel is), so no caller reaches one.
				var reload = Kernel.Cluster.getDescriptor().getFile().findServiceByName("ClusterStateService")
						.findMethodByName("ReloadConfig");
				for (String path : callers()) {
					var expected = path.equals(ANONYMOUS) ? Set.of(Status.Code.UNAUTHENTICATED)
							: Set.of(Status.Code.UNIMPLEMENTED, Status.Code.PERMISSION_DENIED);
					checks.add(() -> assertTrue(expected.contains(call(reload,
							Kernel.AdminReloadConfigRequest.getDefaultInstance(), caller(channel, path, keys))), path));
				}
				assertAll(() -> assertAll(checks), () -> assertEquals(WRITERS, observed));
			} finally {
				channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
				server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
			}
		}
	}
}
