// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.fencedlock.MemberPortFixture;
import com.github.tacplusdev.kernel.model.types.generated.services_config.ServicesConfig;
import com.github.tacplusdev.kernel.model.types.services.gateway.Gateway;
import com.github.tacplusdev.kernel.model.types.services.gateway.GatewayConfigStateServiceGrpc;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.trace.Trace;
import com.github.tacplusdev.kernel.tacplusbackend.SecurityAuthenticator;
import com.github.tacplusdev.kernel.tacplusbackend.services.BackendServers;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.ServerBuilder;
import io.grpc.stub.MetadataUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Generated state watchers observe a new bundle install without reopening the stream. */
class ConfigRefreshReachesRunningServicesTest {

	private MemberPortFixture keys;
	private BackendServers servers;
	private Server server;
	private ManagedChannel channel;

	@BeforeEach
	void startStateServer() throws Exception {
		keys = new MemberPortFixture();
		var authenticator = new SecurityAuthenticator();
		authenticator.setKeyProvider(() -> JwkOuterClass.Jwks.newBuilder()
				.addAllKeys(keys.keysByKid().values()).build());
		servers = new BackendServers(new InMemoryManager(), authenticator);
		var builder = ServerBuilder.forPort(0).intercept(authenticator.callerInterceptor());
		servers.getGrpcServices().forEach(builder::addService);
		server = builder.build().start();
		channel = ManagedChannelBuilder.forAddress("localhost", server.getPort()).usePlaintext().build();
	}

	@AfterEach
	void stopStateServer() throws Exception {
		if (channel != null) {
			channel.shutdownNow();
		}
		if (server != null) {
			server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
		}
		if (servers != null) {
			servers.close();
		}
		if (keys != null) {
			keys.close();
		}
	}

	@Test
	void gatewayReceivesTheNextBundleOnTheSameWatch() throws Exception {
		Gateway.Config v1 = Gateway.Config.newBuilder().setHealthPollIntervalSeconds(10)
				.addExternalHostnames("gateway.example.test").build();
		Gateway.Config v2 = v1.toBuilder().setHealthPollIntervalSeconds(20).build();
		Kernel.Config bundleV2 = Kernel.Config.newBuilder()
				.setConfigs(ServicesConfig.Services.newBuilder().setGatewayConfig(v2)).build();
		servers.installServices(ServicesConfig.Services.newBuilder().setGatewayConfig(v1).build());

		String gateway = SpiffeIds.build(MemberPortFixture.TRUST_DOMAIN, "gateway");
		String token = keys.tokens(gateway, "kernel", 300, false).token();
		Metadata headers = new Metadata();
		headers.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER), "Bearer " + token);
		var watch = GatewayConfigStateServiceGrpc.newBlockingV2Stub(channel)
				.withInterceptors(MetadataUtils.newAttachHeadersInterceptor(headers))
				.watchConfig(Trace.TraceRequest.getDefaultInstance());
		assertEquals(v1, watch.read(5, TimeUnit.SECONDS));

		servers.installServices(bundleV2.getConfigs());
		Gateway.Config next = watch.read(5, TimeUnit.SECONDS);
		// The first server poll can repeat the initial snapshot before the reinstall.
		if (v1.equals(next)) {
			next = watch.read(5, TimeUnit.SECONDS);
		}
		assertEquals(v2, next);
	}
}
