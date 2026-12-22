// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.fencedlock.MemberPortFixture;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.chassis.x509.ImmutableCertChain;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass.TenantConfig;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.kernel.MintGrpc;
import com.github.tacplusdev.kernel.model.types.services.kernel.TenantAdminGrpc;
import com.github.tacplusdev.kernel.model.types.sys.healthreport.Healthreport;
import com.github.tacplusdev.kernel.model.types.sys.host.HostOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.minter.MinterGrpc;
import com.github.tacplusdev.kernel.model.types.sys.servicehealth.ServiceHealthStateServiceGrpc;
import com.github.tacplusdev.kernel.model.types.sys.signin.Signin;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.google.protobuf.Struct;
import com.google.protobuf.Value;
import io.grpc.ClientInterceptor;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContextBuilder;
import io.grpc.stub.AbstractStub;
import io.grpc.stub.MetadataUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Kernel keeps a tenant's sign-in settings in its own durable state
 * (kernel#134): a kernel killed after {@code UpdateTenantConfig} answered and
 * started again on the same disk directory signs the tenant's people in and
 * refreshes their sessions, with no Stratum anywhere.
 *
 * <p>Each kernel is a real {@link ClusterServer} in its own JVM, called over
 * its own TLS listener. The only peer it has is a fake UncleOPA.
 */
class TenantSignInRestartTest {

	private static final String TENANT = "/tenants/acme";
	private static final String TRUST_DOMAIN = MemberPortFixture.TRUST_DOMAIN;

	@TempDir
	Path root;

	private MemberPortFixture fleet;
	private RecordingOpaServer opa;
	private Kernel.Config config;
	private Process kernel;
	private ManagedChannel channel;

	@BeforeEach
	void setUp() throws Exception {
		fleet = new MemberPortFixture();
		var opaCert = ImmutableCertChain.from(
				fleet.servingChain(Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", "opa")));
		opa = new RecordingOpaServer(TENANT, NettyServerBuilder.forPort(0).sslContext(GrpcSslContexts.configure(
				SslContextBuilder.forServer(opaCert.getEffectiveKey(), opaCert.leaf().getX509Certificate())).build()));
		config = TenantTypesBootTest.config(root).toBuilder()
				.setSpiffeTrustDomain(TRUST_DOMAIN)
				.setTls(fleet.servingChain(MemberPortFixture.KERNEL_ID))
				.clearTrustedCas().addAllTrustedCas(fleet.trustedCas())
				.addTenantTypes(TenantTypesTest.TEAM)
				.addTenants(TenantTypesTest.bootstrap("acme", "team"))
				.addDelegates(Kernel.Delegate.newBuilder().setName("oauth")
						.addAuthBrokerKinds(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP))
				.build();
		Files.write(root.resolve("config.bin"), Helpers.configToBinary(config));
	}

	@AfterEach
	void tearDown() throws Exception {
		killKernel();
		opa.close();
		fleet.close();
	}

	@Test
	void aRestartedKernelSignsInAndRefreshesWithNoStratum() throws Exception {
		startKernel();
		var refused = assertThrows(StatusRuntimeException.class, this::signIn);
		assertEquals(Status.Code.PERMISSION_DENIED, refused.getStatus().getCode(), refused.getMessage());
		assertTrue(refused.getMessage().contains("sign-in settings"), refused.getMessage());
		writeSettings(TestTenants.signInSettings(Signin.Provider.PROVIDER_CUSTOM).toBuilder()
				.setAccessTokenLifetimeSeconds(300).setRefreshTokenLifetimeSeconds(7_200).build());

		killKernel();
		startKernel();

		var signedIn = signIn();
		assertSession(signedIn.getAccessToken().getBase64(), 300);
		assertSession(signedIn.getRefreshToken().getBase64(), 7_200);
		var refreshed = kernel(MinterGrpc.newBlockingStub(channel)).mintToken(Tokenrequest.TokenMintRequest.newBuilder()
				.setInputToken(signedIn.getRefreshToken().getBase64()).build());
		assertSession(refreshed.getAccessToken().getBase64(), 300);
	}

	private static void assertSession(String token, long lifetime) throws Exception {
		var parsed = TokenWrapper.parse(token);
		assertEquals(TENANT, parsed.getNamespace());
		assertEquals(lifetime, parsed.getExpiration() - parsed.getIssuedAt());
	}

	private void writeSettings(Credentials.KernelTenantSettings settings) throws Exception {
		var admin = Credentials.CredPair.newBuilder().setId("cp-admin").setTenantName(TENANT)
				.setPublicKey(state().getVerifyingKeys(0)).addNamespaces("*")
				.setEntitlements(TenantAdminServiceImpl.buildFullEntitlements());
		var token = token("cred-pair:root", "/");
		token.setPrincipal("cred-pair:root");
		token.setServiceEntitlements(TenantAdminServiceImpl.buildFullEntitlements());
		kernel(TenantAdminGrpc.newBlockingStub(channel)).withInterceptors(bearer(token))
				.updateTenantConfig(Kernel.SetTenantConfigRequest.newBuilder().setTenantNamespace(TENANT)
						.setConfig(TenantConfig.newBuilder().setKernel(Credentials.KernelTenantConfig.newBuilder()
								.addCredPairs(admin).setSettings(settings))).build());
	}

	/** The fleet's oauth brokers a sign-in through the tenant's own IdP. */
	private Tokenrequest.TokenMintResponse signIn() throws Exception {
		var request = Tokenrequest.MintUserTokenRequest.newBuilder().setSubject("alice")
				.setBrokerKind(Tokenrequest.AuthBrokerKind.AUTH_BROKER_KIND_IDP)
				.setClaims(Struct.newBuilder()
						.putFields("origin_iss", string("https://login.acme.example/oidc"))
						.putFields("origin_sub", string("abc")))
				.build();
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(60);
		while (true) {
			try {
				return kernel(MintGrpc.newBlockingStub(channel)).withInterceptors(bearer(service("oauth")))
						.mintUserToken(request);
			} catch (StatusRuntimeException e) {
				// Kernel dials OPA once its health poller has seen the report.
				if (e.getStatus().getCode() != Status.Code.UNAVAILABLE || System.nanoTime() > deadline) {
					throw e;
				}
				Thread.sleep(250);
			}
		}
	}

	private static Value string(String value) {
		return Value.newBuilder().setStringValue(value).build();
	}

	private void startKernel() throws Exception {
		kernel = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
				"-cp", System.getProperty("java.class.path"), Node.class.getName())
				.directory(root.toFile())
				// Child stdout would write directly into the Surefire protocol stream.
				.redirectError(ProcessBuilder.Redirect.INHERIT)
				.redirectOutput(root.resolve("kernel.log").toFile()).start();
		channel = NettyChannelBuilder.forAddress("localhost", config.getListener().getPort())
				.sslContext(GrpcSslContexts.forClient()
						.trustManager(fleet.trustedCertificates().toArray(new X509Certificate[0])).build())
				.build();
		// The verifying keys kernel answers with are in the snapshot it wrote before it listened.
		kernel(io.grpc.health.v1.HealthGrpc.newBlockingStub(channel))
				.check(io.grpc.health.v1.HealthCheckRequest.getDefaultInstance());
		// OPA reports itself, as every service does.
		var endpoint = HostOuterClass.Host.newBuilder().setHost("localhost").setPort(opa.port());
		kernel(ServiceHealthStateServiceGrpc.newBlockingStub(channel)).withInterceptors(bearer(service("opa")))
				.setInstances(Healthreport.ServiceInstanceHealth.newBuilder().setId("opa@opa-0").setServiceId("opa")
						.setInstanceId("opa-0").setStatus(Healthreport.InstanceStatus.INSTANCE_STATUS_HEALTHY)
						.setGrpcEndpoint(endpoint).build());
	}

	/** No shutdown hook runs: what the next kernel has is what this one had already written. */
	private void killKernel() throws Exception {
		if (channel != null) {
			channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
		}
		if (kernel != null) {
			kernel.destroyForcibly().waitFor();
		}
	}

	private static <S extends AbstractStub<S>> S kernel(S stub) {
		return stub.withWaitForReady().withDeadlineAfter(90, TimeUnit.SECONDS);
	}

	private Kernel.KernelDiskState state() throws Exception {
		return DiskStores.loadKernelDiskState(Path.of(config.getDiskDir()), "/");
	}

	private static TokenWrapper service(String name) {
		String subject = Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", name);
		var token = token(subject, Spiffe.namespaceFromSpiffe(subject));
		token.setSubType("service");
		token.setTokenUse("service");
		token.setServiceName(name);
		token.setInstanceId(name + "-0");
		return token;
	}

	private static TokenWrapper token(String subject, String namespace) {
		long now = Instant.now().getEpochSecond();
		var token = TokenWrapper.create().setIssuer("https://kernel.test").setSubject(subject).setAudience("kernel")
				.setIssuedAt(now).setExpiration(now + 3600).setJTI(UUID.randomUUID().toString());
		token.setNamespace(namespace);
		return token;
	}

	/** Signs with the key the kernel holds: it is its own token authority, restarted or not. */
	private ClientInterceptor bearer(TokenWrapper token) throws Exception {
		var record = state().getSigningKeysList().stream()
				.filter(key -> key.getJwk().getAlg().equals("EdDSA")).findFirst().orElseThrow();
		token.sign(ImmutableKey.from(record.getKey()));
		var headers = new Metadata();
		headers.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER), "Bearer " + token.getBase64());
		return MetadataUtils.newAttachHeadersInterceptor(headers);
	}

	static final class Node {
		public static void main(String[] args) throws Exception {
			var config = Helpers.configFromBinary(Files.readAllBytes(Path.of("config.bin")));
			try (var owner = IdentitySnapshot.claimVolume(config.getDiskDir())) {
				new ClusterServer(config).start();
				Thread.currentThread().join();
			} catch (Throwable failure) {
				failure.printStackTrace();
				System.exit(1);
			}
		}
	}
}
