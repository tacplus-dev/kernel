// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.cluster.IdentityServiceImpl.StatusException;
import com.github.tacplusdev.kernel.fencedlock.RatisFencedLock;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import io.grpc.Status;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Kernel-internal use of the same Raft service as FencedLock RPCs. */
final class RatisFirstLoginFence implements FirstLoginFence {
	// Durable lock names must agree across versions and members of a cluster.
	static final String PREFIX = "kernel/first-login/";
	private static final Logger logger = LoggerFactory.getLogger(RatisFirstLoginFence.class);
	private final RatisFencedLock lock;
	private final String holder;

	RatisFirstLoginFence(RatisFencedLock lock, String memberId) {
		this.lock = lock;
		// The exclusive volume owner serializes local calls. A stable ID lets
		// the same member recover an outstanding grant after a restart.
		this.holder = "kernel/first-login/" + memberId;
	}

	// Frame both components without placing raw user identifiers in the Raft log.
	static String key(String idp, String subject) {
		try {
			var digest = MessageDigest.getInstance("SHA-256");
			byte[] provider = idp.getBytes(StandardCharsets.UTF_8);
			digest.update(ByteBuffer.allocate(Integer.BYTES).putInt(provider.length).array());
			digest.update(provider);
			return PREFIX + HexFormat.of().formatHex(digest.digest(subject.getBytes(StandardCharsets.UTF_8)));
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
	}

	@Override
	public <T> T run(String idp, String subject, Guarded<T> op) throws StatusException {
		String key = key(idp, subject);
		try {
			var grant = lock.acquire(holder, Kernel.FencedLockAcquireRequest.newBuilder()
					.setKey(key).setHolderId(holder).build());
			if (!grant.getGranted() || grant.getFencingToken() <= 0) {
				throw new StatusException(Status.UNAVAILABLE, "first sign-in lock unavailable");
			}
			long token = grant.getFencingToken();
			try {
				return op.apply(token);
			} finally {
				// The save may already have committed. Preserve its result or
				// original failure even if release is not acknowledged.
				try {
					var release = Kernel.FencedLockReleaseRequest.newBuilder()
							.setKey(key).setFencingToken(token).build();
					if (!lock.release(holder, release).getOk()) {
						logger.warn("First-login grant was no longer held at release");
					}
				} catch (IOException e) {
					logger.warn("First-login grant release was not confirmed", e);
				}
			}
		} catch (IOException e) {
			throw new StatusException(Status.UNAVAILABLE, "first sign-in lock consensus unavailable");
		}
	}
}
