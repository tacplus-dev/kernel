// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Trace ids (kernel#113; tacplus-dev/tacplus#265): 22 base64url characters, 128
 * bits from a CSPRNG, the one value field 200 carries on every hop. Kernel
 * draws them for its trace tokens.
 *
 * <p>Generated validation (tacplus, from its next minor) refuses a non-empty
 * {@code trace_id} outside the alphabet, of another length or of low entropy.
 * An issuer draws again on the rare random value the entropy check refuses, so
 * kernel's check refuses at least what tacplus's does: degenerate values (few
 * distinct characters, a run of one character, a run along the alphabet, a
 * short repeating pattern). Being stricter costs only a redraw, roughly one in
 * five thousand draws; being laxer would issue an id every hop refuses.
 */
final class TraceIds {

	/** The length of a trace id: 128 bits in unpadded base64url. */
	static final int LENGTH = 22;

	/** The base64url alphabet, in its own order (the order a sequential run follows). */
	static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

	/**
	 * Fewer distinct characters than this is low entropy (a random id has about
	 * 19). It also refuses every short repeating pattern: one with a period up
	 * to 9 has at most 9 distinct characters.
	 */
	static final int MIN_DISTINCT = 10;

	/** A run of this many equal, or successive, characters is low entropy. */
	static final int MAX_RUN = 4;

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
	 * Why {@code id} is not a trace id, in the words of the generated
	 * validation ({@code invalid character}, {@code wrong length},
	 * {@code low entropy}), or null when it is one. Never the value itself.
	 */
	static String refusal(String id) {
		for (int i = 0; i < id.length(); i++) {
			if (ALPHABET.indexOf(id.charAt(i)) < 0) {
				return "invalid character";
			}
		}
		if (id.length() != LENGTH) {
			return "wrong length";
		}
		return lowEntropy(id) ? "low entropy" : null;
	}

	private static boolean lowEntropy(String id) {
		Set<Character> distinct = new HashSet<>();
		for (int i = 0; i < id.length(); i++) {
			distinct.add(id.charAt(i));
		}
		if (distinct.size() < MIN_DISTINCT) {
			return true;
		}
		int same = 1;
		int up = 1;
		int down = 1;
		for (int i = 1; i < id.length(); i++) {
			int step = ALPHABET.indexOf(id.charAt(i)) - ALPHABET.indexOf(id.charAt(i - 1));
			same = step == 0 ? same + 1 : 1;
			up = step == 1 ? up + 1 : 1;
			down = step == -1 ? down + 1 : 1;
			if (same >= MAX_RUN || up >= MAX_RUN || down >= MAX_RUN) {
				return true;
			}
		}
		return false;
	}
}
