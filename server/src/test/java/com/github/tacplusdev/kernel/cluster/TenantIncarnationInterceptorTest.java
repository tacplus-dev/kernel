// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass.TenantConfig;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.GetTenantConfigRequest;
import com.github.tacplusdev.kernel.model.types.services.kernel.TenantAdminGrpc;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import io.grpc.ForwardingServerCall;
import io.grpc.Metadata;
import io.grpc.MethodDescriptor;
import io.grpc.ServerCall;
import io.grpc.Status;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class TenantIncarnationInterceptorTest {
	private static final String ACME = "/tenants/acme";
	private static final String BETA = "/tenants/beta";
	private final ConfigMap configMap = new ConfigMap(new InMemoryManager());
	private final TenantAdminServiceImpl admin = new TenantAdminServiceImpl(configMap, () -> "test.schematic.io", () -> { });

	@Test
	void aTokenWithNoTidNeedsNoTenant() throws Exception {
		TenantIds.requireCurrentTid(configMap, "/system", null);
		TenantIds.requireCurrentTid(configMap, ACME, "");
	}

	@Test
	void theCurrentTidIsValidThroughoutItsTopTenant() throws Exception {
		String tid = TestTenants.create(admin, configMap, ACME).getTid();
		TestTenants.create(admin, configMap, ACME + "/x");
		TenantIds.requireCurrentTid(configMap, ACME, tid);
		TenantIds.requireCurrentTid(configMap, ACME + "/x", tid);
	}

	@Test
	void aMissingConfigMapCannotCheckTheTid() throws Exception {
		TenantIds.requireCurrentTid(null, ACME, "acme0001");
	}

	@Test
	void aDifferentLiveTenantsTidIsRefused() throws Exception {
		TestTenants.create(admin, configMap, ACME);
		String betaTid = TestTenants.create(admin, configMap, BETA).getTid();
		assertRefused(ACME, betaTid, ACME);
	}

	@Test
	void aTidOutsideAnyTenantIsRefused() throws Exception {
		String tid = TestTenants.create(admin, configMap, ACME).getTid();
		assertRefused("/system", tid, "any tenant");
	}

	@Test
	void aTidInAnUnknownTenantIsRefused() throws Exception {
		String tid = TestTenants.create(admin, configMap, ACME).getTid();
		assertRefused(BETA, tid, BETA);
	}

	private void assertRefused(String namespace, String tid, String tenant) {
		var error = assertThrows(ProtoException.class, () -> TenantIds.requireCurrentTid(configMap, namespace, tid));
		assertEquals(ProtoException.PERMISSION_DENIED, error.getCode());
		assertEquals("stale tenant incarnation: the token's tid is not the current tid of " + tenant
				+ "; it was issued to a deleted incarnation or another tenant", error.getMessage());
	}

	@Test
	void anUnverifiableBearerReachesTheNextHandlerUntouched() {
		var interceptor = new TenantIncarnationInterceptor(List::of, configMap);
		var authorization = Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
		var headers = new Metadata();
		headers.put(authorization, "bEaReR garbage");
		var call = new ForwardingServerCall<Object, Object>() {
			@Override
			protected ServerCall<Object, Object> delegate() {
				throw new AssertionError("interceptor touched the call");
			}
		};
		var listener = new ServerCall.Listener<Object>() { };
		assertSame(listener, interceptor.interceptCall(call, headers, (actualCall, actualHeaders) -> {
			assertSame(call, actualCall);
			assertSame(headers, actualHeaders);
			assertEquals("bEaReR garbage", actualHeaders.get(authorization));
			return listener;
		}));
	}

	@ParameterizedTest
	@ValueSource(strings = {"", "bEaReR "})
	void aStaleTokenIsRefusedWithOrWithoutTheBearerPrefix(String prefix) throws Exception {
		List<JwkOuterClass.Jwk> keys = new ArrayList<>();
		var rotator = new KeyRotator(3600, 86_400, keys::add,
				kid -> keys.removeIf(j -> j.getKid().equals(kid)), () -> keys, null);
		var token = TokenWrapper.create().setIssuer("https://kernel.test/oidc")
				.setNamespace(ACME).setTid("acme0001").setExpiration(Instant.now().getEpochSecond() + 3600);
		try {
			rotator.start();
			token.sign(rotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519));
		} finally {
			rotator.stop();
		}
		var interceptor = new TenantIncarnationInterceptor(() -> keys, configMap);
		var headers = new Metadata();
		headers.put(Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER), prefix + token.getBase64());
		var call = new ForwardingServerCall<GetTenantConfigRequest, TenantConfig>() {
			Status status;

			@Override
			protected ServerCall<GetTenantConfigRequest, TenantConfig> delegate() {
				throw new AssertionError("unexpected call operation");
			}

			@Override
			public MethodDescriptor<GetTenantConfigRequest, TenantConfig> getMethodDescriptor() {
				return TenantAdminGrpc.getGetTenantConfigMethod();
			}

			@Override
			public void close(Status status, Metadata trailers) {
				this.status = status;
			}
		};
		interceptor.interceptCall(call, headers, (c, h) -> fail("stale token reached the next handler"));
		assertEquals(Status.Code.PERMISSION_DENIED, call.status.getCode());
		assertTrue(call.status.getDescription().startsWith(TenantIds.STALE_TID + ": "));
	}
}
