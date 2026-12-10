// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.fencedlock.MemberPortFixture;
import com.github.tacplusdev.kernel.model.chassis.grpcserver.Authorizer;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Auth;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.DeploymentConfigRead;
import com.github.tacplusdev.kernel.model.types.generated.services_config.ServicesConfig;
import com.github.tacplusdev.kernel.model.types.services.kernel.DeploymentConfigReadGrpc;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.oauth.Oauth;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.google.protobuf.util.JsonFormat;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Metadata;
import io.grpc.ServerBuilder;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.stub.MetadataUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SanitizedConfigReadTest {
	private static final String ADMIRAL = "/system/services/admiral";
	private static final Caller COMPACT_ADMIRAL = new Caller("{\"sub\":\"" + ADMIRAL + "\"}", "");
	private static final Kernel.GetSanitizedConfigRequest REQUEST = Kernel.GetSanitizedConfigRequest.getDefaultInstance();

	@Test
	void onlySystemAdmiralCanReadThroughTheGeneratedServer() throws Exception {
		var fixture = SanitizedConfigCoverageTest.plantedConfig();
		AtomicInteger reads = new AtomicInteger();
		AtomicInteger handlerCalls = new AtomicInteger();
		var handler = new SanitizedConfigRead(() -> {
			reads.incrementAndGet();
			return fixture.config();
		});
		try (var keys = new MemberPortFixture()) {
			var auth = new Authorizer(sink -> sink.update(keys.keysByKid()));
			DeploymentConfigRead.registerMethodAuth(auth);
			var wrapper = new DeploymentConfigRead((caller, request) -> {
				handlerCalls.incrementAndGet();
				return handler.getSanitizedConfig(caller, request);
			}, auth);
			var server = ServerBuilder.forPort(0).intercept(Authorizer.headerCaptureInterceptor())
					.intercept(Auth.requestIdInterceptor()).addService(wrapper).build().start();
			var channel = ManagedChannelBuilder.forAddress("localhost", server.getPort()).usePlaintext().build();
			try {
				var stub = DeploymentConfigReadGrpc.newBlockingStub(channel);
				var response = readAs(stub, keys, "spiffe://test.local" + ADMIRAL);
				var parsed = Kernel.Config.parseFrom(response.getConfig());
				fixture.checkRepresentations(parsed, response.getConfig().toByteArray(), false);
				assertEquals(handler.getSanitizedConfig(COMPACT_ADMIRAL, REQUEST), response);
				for (String path : List.of("/system/services/gateway", "/system/services/oauth",
						"/tenants/acme0001/services/skipper", "/users/person")) {
					var e = assertThrows(StatusRuntimeException.class,
							() -> readAs(stub, keys, "spiffe://test.local" + path), path);
					assertEquals(Status.Code.PERMISSION_DENIED, e.getStatus().getCode(), path);
				}
				assertEquals(1, handlerCalls.get(), "the authorizer refused these callers before dispatch");
				var tenantAdmiral = assertThrows(StatusRuntimeException.class,
						() -> readAs(stub, keys, "spiffe://test.local/tenants/acme0001/services/admiral"));
				assertEquals(Status.Code.PERMISSION_DENIED, tenantAdmiral.getStatus().getCode());
				assertEquals(2, handlerCalls.get(), "the service name matched, so the handler must check the subject");
				assertEquals(2, reads.get(), "only the two successful reads consulted the runtime config");
			} finally {
				channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
				server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
			}
		}
	}

	private static Kernel.SanitizedConfig readAs(DeploymentConfigReadGrpc.DeploymentConfigReadBlockingStub stub,
			MemberPortFixture keys, String subject) {
		long now = Instant.now().getEpochSecond();
		boolean user = subject.contains("/users/");
		TokenWrapper token = TokenWrapper.create().setSubject(subject).setIssuer("https://kernel.test")
				.setAudience("kernel").setIssuedAt(now).setExpiration(now + 120).setJTI(UUID.randomUUID().toString());
		token.setSubType(user ? "user" : "service");
		token.setTokenUse(user ? "access" : "service");
		token.setNamespace(subject.contains("/tenants/") ? "/tenants/acme" : user ? "/tenants/people" : "/system");
		token.sign(keys.keyRotator().getActiveSigningKey(KeyRotator.SigAlg.ED25519));
		Metadata headers = new Metadata();
		headers.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER), "Bearer " + token.getBase64());
		return stub.withInterceptors(MetadataUtils.newAttachHeadersInterceptor(headers))
				.withDeadlineAfter(5, TimeUnit.SECONDS).getSanitizedConfig(REQUEST);
	}

	@Test
	void repeatedReadsPreserveTheFullEffectiveConfigAndTheNextInstall(@TempDir Path dir) throws Exception {
		var fixture = SanitizedConfigCoverageTest.plantedConfig();
		Kernel.Config bundle = fixture.config();
		Path file = dir.resolve("override.json");
		List<ServicesConfig.Services> installs = new ArrayList<>();
		ConfigOverrides overrides = new ConfigOverrides(bundle, file, installs::add);
		assertEquals(bundle, overrides.effective());
		Kernel.ConfigOverride override = Kernel.ConfigOverride.newBuilder().setFlippedBy("operator")
				.addPaths("people_signups_paused").setPeopleSignupsPaused(true)
				.addPaths("configs.oauth_config.enable").setConfigs(ServicesConfig.Services.newBuilder()
						.setOauthConfig(Oauth.Config.newBuilder().setEnable(true))).build();
		Files.writeString(file, JsonFormat.printer().print(override));
		assertTrue(overrides.bootConfigs().getOauthConfig().getEnable());

		byte[] before = overrides.effective().toByteArray();
		Kernel.Config copy = Kernel.Config.parseFrom(before);
		var handler = new SanitizedConfigRead(overrides::effective);
		var first = handler.getSanitizedConfig(COMPACT_ADMIRAL, REQUEST);
		for (int i = 0; i < 2; i++) {
			assertArrayEquals(first.toByteArray(), handler.getSanitizedConfig(COMPACT_ADMIRAL, REQUEST).toByteArray());
		}
		Kernel.Config result = Kernel.Config.parseFrom(first.getConfig());
		fixture.checkRepresentations(result, first.getConfig().toByteArray(), false);
		assertEquals(0, result.getTenantsCount());
		assertEquals(bundle.getListener(), result.getListener());
		assertEquals(bundle.getMemberListener(), result.getMemberListener());
		assertEquals(bundle.getMembersList(), result.getMembersList());
		assertEquals(bundle.getPeopleIdpCredentials(0).getClientId(), result.getPeopleIdpCredentials(0).getClientId());
		assertTrue(result.getPeopleSignupsPaused());
		assertTrue(result.getConfigs().getOauthConfig().getEnable());
		assertTrue(result.getTls().getKey().getBase64Redacted());
		assertTrue(result.getSigningCa().getKey().getBase64Redacted());
		assertTrue(result.getPeopleIdpCredentials(0).getClientSecretRedacted());
		assertTrue(result.getConfigsRedacted());
		assertEquals("REDACTED", result.getConfigs().getOauthConfig().getProviders(0).getClientSecret());

		assertEquals(copy, overrides.effective());
		assertArrayEquals(before, overrides.effective().toByteArray());
		fixture.checkRepresentations(overrides.effective(), before, true);
		assertTrue(installs.isEmpty());
		Files.delete(file);
		overrides.poll();
		assertEquals(List.of(ServicesConfig.Services.newBuilder().setOauthConfig(bundle.getConfigs().getOauthConfig())
				.build()), installs);
		assertEquals(bundle, overrides.effective());
		var resumed = Kernel.Config.parseFrom(handler.getSanitizedConfig(COMPACT_ADMIRAL, REQUEST).getConfig());
		assertFalse(resumed.getPeopleSignupsPaused());
		assertFalse(resumed.getConfigs().getOauthConfig().getEnable());
	}

	@Test
	void mapInsertionOrderDoesNotChangeTheResponseBytes() {
		var a = Kernel.Config.newBuilder();
		a.getLoggerBuilder().putInitialFields("a", "first").putInitialFields("z", "last");
		var b = Kernel.Config.newBuilder();
		b.getLoggerBuilder().putInitialFields("z", "last").putInitialFields("a", "first");
		assertEquals(a.build(), b.build());
		assertFalse(Arrays.equals(a.build().toByteArray(), b.build().toByteArray()));
		assertArrayEquals(new SanitizedConfigRead(a::build).getSanitizedConfig(COMPACT_ADMIRAL, REQUEST).toByteArray(),
				new SanitizedConfigRead(b::build).getSanitizedConfig(COMPACT_ADMIRAL, REQUEST).toByteArray());
	}

	@Test
	void redactedTlsKeyFailsLiveConfigValidation() throws Exception {
		Kernel.Config live = SanitizedConfigCoverageTest.plantedConfig().config();
		// Isolate TLS so another redacted field cannot account for the refusal.
		Kernel.Config redacted = live.toBuilder().setTls(Helpers.redactConfig(live).getTls()).build();
		var error = assertThrows(ProtoException.class, () -> Helpers.validateConfig(redacted));
		assertEquals(ProtoException.INVALID_ARGUMENT, error.getCode());
		assertTrue(error.getMessage().contains("base64"));
		assertThrows(ProtoException.class, () -> Helpers.validateConfig(Helpers.redactConfig(live)));
	}
}
