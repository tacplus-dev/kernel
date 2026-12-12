// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.jwk.ImmutableJwk;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;

import java.util.List;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Refuses a verified bearer from an earlier tenant incarnation. Jody on kernel#35,
 * 2026-12-11: "release blocker ... denial for read and write ... check the generated
 * authorization boundary across tenant-scoped paths".
 *
 * <p>The generated Authorizer (tacplus) checks tenant scope by namespace alone and
 * never checks the tid. This interceptor checks it at one point for every kernel
 * gRPC service, including {@code auth_disabled} methods when the caller sends a bearer.
 * It only ever refuses a call. Each service still decides admission, and a bearer
 * that does not verify passes on to the service's own authentication.
 *
 * <p>The tid claim names the top tenant (kernel#32). A sub-tenant recreated under
 * the same top tenant therefore cannot be distinguished by this claim.
 */
final class TenantIncarnationInterceptor implements ServerInterceptor {
	private static final Logger logger = LoggerFactory.getLogger(TenantIncarnationInterceptor.class);
	private static final Metadata.Key<String> AUTHORIZATION =
			Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
	private static final String BEARER = "Bearer ";

	private final Supplier<List<JwkOuterClass.Jwk>> keys;
	private final ConfigMap configMap;

	TenantIncarnationInterceptor(Supplier<List<JwkOuterClass.Jwk>> keys, ConfigMap configMap) {
		this.keys = keys;
		this.configMap = configMap;
	}

	@Override
	public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(ServerCall<ReqT, RespT> call,
			Metadata headers, ServerCallHandler<ReqT, RespT> next) {
		TokenWrapper token = verifiedBearer(headers.get(AUTHORIZATION));
		if (token != null) {
			try {
				TenantIds.requireCurrentTid(configMap, token.getNamespace(), token.getTid());
			} catch (ProtoException e) {
				logger.info("Refused {} for tenant {}", call.getMethodDescriptor().getFullMethodName(),
						TenantIds.topTenantOf(token.getNamespace()));
				call.close(Status.fromCodeValue(e.getCode()).withDescription(e.getMessage()), new Metadata());
				return new ServerCall.Listener<>() { };
			}
		}
		return next.startCall(call, headers);
	}

	/** Unverifiable credentials pass on to the service's own authentication check. */
	private TokenWrapper verifiedBearer(String header) {
		if (header == null || header.isEmpty()) {
			return null;
		}
		// The generated Authorizer accepts the raw token and strips an optional bearer prefix.
		String raw = header.regionMatches(true, 0, BEARER, 0, BEARER.length())
				? header.substring(BEARER.length()) : header;
		try {
			TokenWrapper token = TokenWrapper.parse(raw);
			String kid = token.getKid();
			if (kid == null || kid.isEmpty()) {
				return null;
			}
			for (JwkOuterClass.Jwk jwk : keys.get()) {
				if (kid.equals(jwk.getKid())) {
					token.verify(ImmutableJwk.from(jwk));
					return token;
				}
			}
			return null;
		} catch (RuntimeException e) {
			return null;
		}
	}
}
