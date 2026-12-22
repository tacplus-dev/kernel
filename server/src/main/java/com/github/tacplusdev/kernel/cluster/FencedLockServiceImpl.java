// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.fencedlock.RatisFencedLock;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.FencedLock;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.token.Helpers;
import com.github.tacplusdev.kernel.model.types.sys.token.TokenOuterClass.JwtPayloadType;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;

import java.io.IOException;

/**
 * FencedLockServiceImpl is the s2s edge of kernel's FencedLock primitive: it
 * hands the request to the embedded Ratis peer and returns what the replicated
 * state machine decided.
 *
 * <p>There is deliberately no logic here beyond one thing: <b>the holder is the
 * verified caller</b>. Who holds a lock — and therefore who may release it — is
 * taken from the token the authorizer verified for this RPC, never from the
 * request's {@code holder_id} field. The field is client-supplied, so trusting
 * it would let any authenticated service acquire or release a lock under
 * another service's identity.
 *
 * <p>Otherwise the handler is a pass-through. A "not granted" and a "release
 * refused" are ordinary replicated answers, not errors — only a failure to
 * reach consensus is an error, and that is the one case that becomes a
 * {@code ProtoException}.
 */
public class FencedLockServiceImpl implements FencedLock.FencedLockHandler {

	private final RatisFencedLock lock;

	public FencedLockServiceImpl(RatisFencedLock lock) {
		this.lock = lock;
	}

	@Override
	public Kernel.FencedLockAcquireResponse acquire(Caller caller, Kernel.FencedLockAcquireRequest request)
			throws ProtoException {
		final String holderId = verifiedHolderId(caller, request.getKey());
		try {
			return lock.acquire(holderId, request);
		} catch (IOException e) {
			throw new ProtoException(ProtoException.UNAVAILABLE,
					"FencedLock could not reach consensus on acquire: " + e.getMessage(), e);
		}
	}

	@Override
	public Kernel.FencedLockReleaseResponse release(Caller caller, Kernel.FencedLockReleaseRequest request)
			throws ProtoException {
		final String holderId = verifiedHolderId(caller, request.getKey());
		try {
			return lock.release(holderId, request);
		} catch (IOException e) {
			throw new ProtoException(ProtoException.UNAVAILABLE,
					"FencedLock could not reach consensus on release: " + e.getMessage(), e);
		}
	}

	/**
	 * A fresh service bootstrap gets a new instance_id even on a reused pod.
	 * Refresh preserves it. Prefix the subject length to keep the pair unambiguous.
	 */
	private static String verifiedHolderId(Caller caller, String key) throws ProtoException {
		if (caller == null) {
			throw ProtoException.newErrUnauthorized(null, "no verified caller");
		}
		final String subject = caller.getSubject();
		if (subject.isEmpty()) {
			throw ProtoException.newErrUnauthorized(null, "verified caller carries no subject");
		}
		if (key.startsWith(RatisFirstLoginFence.PREFIX)) {
			throw new ProtoException(ProtoException.INVALID_ARGUMENT, "reserved first-login lock namespace");
		}
		try {
			var instance = JsonParser.parseString(caller.getTokenPayload()).getAsJsonObject()
					.get(Helpers.jwtPayloadTypeToString(JwtPayloadType.JWT_PAYLOAD_TYPE_INSTANCE_ID));
			if (instance != null && instance.isJsonPrimitive() && instance.getAsJsonPrimitive().isString()
					&& !instance.getAsString().isBlank()) {
				return subject.length() + ":" + subject + instance.getAsString();
			}
		} catch (JsonParseException | IllegalStateException ignored) {
			// Refuse without exposing the payload in a parser error.
		}
		throw ProtoException.newErrUnauthorized(null, "verified caller carries no instance identity");
	}
}
