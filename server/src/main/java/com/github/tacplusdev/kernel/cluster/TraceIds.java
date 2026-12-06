// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.utils.Validation;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.function.Supplier;
import javax.annotation.Nullable;

/**
 * Trace ids (kernel#113; tacplus-dev/tacplus#265): 22 base64url characters, 128
 * bits from a CSPRNG, the one value field 200 carries on every hop. Kernel
 * draws them for its trace tokens.
 *
 * <p>The generated validation every hop runs on field 200
 * ({@link Validation#validateTraceId}) refuses a non-empty value outside the
 * alphabet, of another length or of low entropy. An issuer draws again on the
 * rare random value the entropy check refuses, so kernel checks each draw with
 * that same generated rule: an id kernel issues is one every hop takes.
 */
final class TraceIds {

	private static final SecureRandom RANDOM = new SecureRandom();

	private TraceIds() {
	}

	/** A fresh trace id, drawn again while the entropy check refuses it. */
	static String draw() {
		return draw(() -> {
			byte[] bytes = new byte[16];
			RANDOM.nextBytes(bytes);
			return bytes;
		});
	}

	/** {@link #draw()} from {@code random}, which yields 16 bytes per call. */
	static String draw(Supplier<byte[]> random) {
		while (true) {
			String id = Base64.getUrlEncoder().withoutPadding().encodeToString(random.get());
			if (refusal(id) == null) {
				return id;
			}
		}
	}

	/**
	 * Why {@code id} is not a trace id, in the generated validation's words
	 * ({@code invalid character}, {@code wrong length}, {@code low entropy}), or
	 * null when it is one. Never the value itself. Empty is no trace id.
	 */
	@Nullable
	static String refusal(String id) {
		if (id.isEmpty()) {
			return "wrong length";
		}
		try {
			Validation.validateTraceId(id, "trace_id");
			return null;
		} catch (ProtoException e) {
			return e.getMessage().substring("field trace_id: ".length());
		}
	}
}
