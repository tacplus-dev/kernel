// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.signin;

/**
 * The tenant's {@code dns_lapse_grace_seconds} supplies {@code graceSeconds}.
 * The refusal threshold and minimum span are parameters because oauth#66 Q2's
 * proposed defaults of three refusals over at least twelve hours are still open.
 */
public record SignInDomainSettings(long graceSeconds, int refusedThreshold, long refusedMinSpanSeconds,
		long maxClockSkewSeconds) {

	public SignInDomainSettings {
		if (graceSeconds <= 0 || refusedThreshold < 1 || refusedMinSpanSeconds < 0 || maxClockSkewSeconds < 0) {
			throw new IllegalArgumentException("grace and threshold must be positive, span and skew non-negative");
		}
	}

	public static SignInDomainSettings withGrace(long graceSeconds) {
		return new SignInDomainSettings(graceSeconds, 3, 43_200, 300);
	}
}
