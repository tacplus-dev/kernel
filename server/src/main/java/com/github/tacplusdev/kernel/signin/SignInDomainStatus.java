// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.signin;

import java.util.Objects;

/**
 * Remembers the issuer a tenant trusts separately from one awaiting confirmation.
 * Times are epoch seconds. Zero marks an unset time and an empty string marks
 * an absent issuer so both survive a wire round trip.
 */
public record SignInDomainStatus(State state, String issuerVerified, String issuerPending, long pendingSince,
		long verifiedAt, long graceSince, long lapsedAt, long checkedAt, int refusedStreak, long refusedSince,
		boolean conflict, long confirmedAt) {

	public enum State { PENDING, VERIFIED, GRACE, LAPSED }

	public SignInDomainStatus {
		Objects.requireNonNull(state, "state");
		Objects.requireNonNull(issuerVerified, "issuerVerified");
		Objects.requireNonNull(issuerPending, "issuerPending");
		if (pendingSince < 0 || verifiedAt < 0 || graceSince < 0 || lapsedAt < 0 || checkedAt < 0
				|| refusedSince < 0 || confirmedAt < 0 || refusedStreak < 0) {
			throw new IllegalArgumentException("times and refusal count must be non-negative");
		}
	}

	public static SignInDomainStatus pending() {
		return new SignInDomainStatus(State.PENDING, "", "", 0, 0, 0, 0, 0, 0, 0, false, 0);
	}

	SignInDomainStatus withCheck(long at, int streak, long since) {
		return new SignInDomainStatus(state, issuerVerified, issuerPending, pendingSince, verifiedAt,
				graceSince, lapsedAt, at, streak, since, conflict, confirmedAt);
	}
}
