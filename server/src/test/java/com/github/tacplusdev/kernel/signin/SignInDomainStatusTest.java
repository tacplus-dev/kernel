// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.signin;

import static com.github.tacplusdev.kernel.signin.SignInDomainStatus.State.PENDING;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** Pins the unset values and bounds that a stored status and tenant settings can represent. */
final class SignInDomainStatusTest {
	@Test
	void pendingUsesTheWireDefaults() {
		assertEquals(new SignInDomainStatus(PENDING, "", "", 0, 0, 0, 0, 0, 0, 0, false, 0),
				SignInDomainStatus.pending());
	}

	@Test
	void stateAndIssuersMustBePresent() {
		assertThrows(NullPointerException.class,
				() -> new SignInDomainStatus(null, "", "", 0, 0, 0, 0, 0, 0, 0, false, 0));
		assertThrows(NullPointerException.class,
				() -> new SignInDomainStatus(PENDING, null, "", 0, 0, 0, 0, 0, 0, 0, false, 0));
		assertThrows(NullPointerException.class,
				() -> new SignInDomainStatus(PENDING, "", null, 0, 0, 0, 0, 0, 0, 0, false, 0));
	}

	private static Stream<Arguments> negativeFields() {
		return Stream.of(
				arguments(-1, 0, 0, 0, 0, 0, 0, 0),
				arguments(0, -1, 0, 0, 0, 0, 0, 0),
				arguments(0, 0, -1, 0, 0, 0, 0, 0),
				arguments(0, 0, 0, -1, 0, 0, 0, 0),
				arguments(0, 0, 0, 0, -1, 0, 0, 0),
				arguments(0, 0, 0, 0, 0, -1, 0, 0),
				arguments(0, 0, 0, 0, 0, 0, -1, 0),
				arguments(0, 0, 0, 0, 0, 0, 0, -1));
	}

	@ParameterizedTest
	@MethodSource("negativeFields")
	void rejectsEachNegativeField(long pendingSince, long verifiedAt, long graceSince, long lapsedAt,
			long checkedAt, int refusedStreak, long refusedSince, long confirmedAt) {
		assertThrows(IllegalArgumentException.class, () -> new SignInDomainStatus(PENDING, "", "", pendingSince,
				verifiedAt, graceSince, lapsedAt, checkedAt, refusedStreak, refusedSince, false, confirmedAt));
	}

	@Test
	void passingProofRequiresAnIssuer() {
		assertThrows(IllegalArgumentException.class, () -> new CheckResult.Ok("", 1));
		assertThrows(NullPointerException.class, () -> new CheckResult.Ok(null, 1));
	}

	@Test
	void settingsHaveTheProposedDefaultsAndAllowTheSmallestBounds() {
		assertEquals(new SignInDomainSettings(900, 3, 43_200, 300), SignInDomainSettings.withGrace(900));
		new SignInDomainSettings(1, 1, 0, 0);
		assertThrows(IllegalArgumentException.class, () -> SignInDomainSettings.withGrace(0));
		assertThrows(IllegalArgumentException.class, () -> new SignInDomainSettings(1, 0, 0, 0));
		assertThrows(IllegalArgumentException.class, () -> new SignInDomainSettings(1, 1, -1, 0));
		assertThrows(IllegalArgumentException.class, () -> new SignInDomainSettings(1, 1, 0, -1));
	}
}
