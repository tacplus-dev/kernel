// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.signin;

import static com.github.tacplusdev.kernel.signin.SignInDomainStatus.State.GRACE;
import static com.github.tacplusdev.kernel.signin.SignInDomainStatus.State.LAPSED;
import static com.github.tacplusdev.kernel.signin.SignInDomainStatus.State.VERIFIED;
import static com.github.tacplusdev.kernel.signin.SignInDomainTransition.confirm;
import static com.github.tacplusdev.kernel.signin.SignInDomainTransition.next;
import static com.github.tacplusdev.kernel.signin.SignInDomainTransition.serves;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * "Persist verification status separately from tenant settings; require admin confirmation before switching issuers.
 * A persistently malformed record enters the existing grace period; a transient DNS outage preserves the last known state."
 * (oauth#66, Jody 2026-12-10 02:19Z)
 */
final class SignInDomainDecisionsTest {
	private static final SignInDomainSettings SETTINGS = new SignInDomainSettings(20, 3, 30, 5);
	private static final String A = "https://a.example";
	private static final String B = "https://b.example";
	private static final String C = "https://c.example";

	private static SignInDomainStatus check(SignInDomainStatus previous, CheckResult result, SignInDomainSettings settings) {
		return next(previous, result, result.checkedAt(), settings, false);
	}

	private static SignInDomainStatus check(SignInDomainStatus previous, CheckResult result) {
		return check(previous, result, SETTINGS);
	}

	private static SignInDomainStatus verifyA() {
		return check(SignInDomainStatus.pending(), new CheckResult.Ok(A, 100));
	}

	private static CheckResult.Refused refused(long at) {
		return new CheckResult.Refused("malformed", at);
	}

	/** D1 confirmation. Repeated and competing proposals keep the trusted issuer serving. */
	@Test
	void aNewIssuerNeverReplacesTheTrustedOneWithoutConfirmation() {
		SignInDomainStatus status = verifyA();
		assertEquals(new SignInDomainStatus(VERIFIED, A, "", 0, 100, 0, 0, 100, 0, 0, false, 0), status);
		assertTrue(serves(status, 100, SETTINGS));
		for (long at = 110; at <= 310; at += 10) {
			status = check(status, new CheckResult.Ok(B, at));
			assertEquals(new SignInDomainStatus(VERIFIED, A, B, 110, 100, 0, 0, at, 0, 0, false, 0), status);
			assertTrue(serves(status, at, SETTINGS));
		}

		status = check(status, new CheckResult.Ok(C, 320));
		assertEquals(new SignInDomainStatus(VERIFIED, A, C, 320, 100, 0, 0, 320, 0, 0, false, 0), status);
		assertTrue(serves(status, 320, SETTINGS));
		status = check(status, new CheckResult.Ok(B, 330));
		assertEquals(new SignInDomainStatus(VERIFIED, A, B, 330, 100, 0, 0, 330, 0, 0, false, 0), status);
		assertTrue(serves(status, 330, SETTINGS));
	}

	/** D1 confirmation. Switching back to a formerly trusted issuer requires a fresh confirmation. */
	@Test
	void switchingBackToTheOldIssuerAlsoNeedsConfirmation() {
		SignInDomainStatus status = check(verifyA(), new CheckResult.Ok(B, 110));
		assertEquals(new SignInDomainStatus(VERIFIED, A, B, 110, 100, 0, 0, 110, 0, 0, false, 0), status);
		status = confirm(status, B, 111).orElseThrow();
		assertEquals(new SignInDomainStatus(VERIFIED, B, "", 0, 100, 0, 0, 110, 0, 0, false, 111), status);
		status = check(status, new CheckResult.Ok(B, 120));
		assertEquals(new SignInDomainStatus(VERIFIED, B, "", 0, 100, 0, 0, 120, 0, 0, false, 111), status);

		status = check(status, new CheckResult.Ok(A, 130));
		assertEquals(new SignInDomainStatus(VERIFIED, B, A, 130, 100, 0, 0, 130, 0, 0, false, 111), status);
		status = confirm(status, A, 131).orElseThrow();
		assertEquals(new SignInDomainStatus(VERIFIED, A, "", 0, 100, 0, 0, 130, 0, 0, false, 131), status);
	}

	/**
	 * D2 malformed records enter the same grace as missing records. Dating grace from the first refusal is
	 * today's behaviour, open question for Jody: which refusal should start the grace clock (Q2)?
	 */
	@Test
	void aPersistentlyRefusedRecordEntersTheSameGraceAsAMissingOne() {
		SignInDomainStatus start = verifyA();
		SignInDomainStatus missing = check(start, new CheckResult.NoRecord(110));
		assertEquals(new SignInDomainStatus(GRACE, A, "", 0, 100, 110, 0, 110, 0, 0, false, 0), missing);

		SignInDomainStatus status = start;
		for (int count = 1; count <= 3; count++) {
			long at = 110 + (count - 1) * 10;
			status = check(status, refused(at));
			assertEquals(new SignInDomainStatus(VERIFIED, A, "", 0, 100, 0, 0, at, count, 110, false, 0), status);
			assertTrue(serves(status, at, SETTINGS));
		}
		status = check(status, refused(140));
		assertEquals(new SignInDomainStatus(GRACE, A, "", 0, 100, 110, 0, 140, 4, 110, false, 0), status);

		// The fourth refusal establishes grace retrospectively. Probe both grace records at the same seconds.
		// With a grace shorter than the refusal span, service stops at the check that enters grace (Q2).
		assertTrue(serves(missing, 129, SETTINGS));
		assertTrue(serves(status, 129, SETTINGS));
		assertFalse(serves(missing, 130, SETTINGS));
		assertFalse(serves(status, 130, SETTINGS));

		status = check(status, refused(150));
		assertEquals(new SignInDomainStatus(LAPSED, A, "", 0, 100, 110, 150, 150, 5, 110, false, 0), status);
		status = check(status, new CheckResult.Ok(A, 160));
		assertEquals(new SignInDomainStatus(VERIFIED, A, "", 0, 160, 0, 0, 160, 0, 0, false, 0), status);
		assertTrue(serves(status, 160, SETTINGS));
	}

	/** D2 malformed records enter ordinary grace. A passing proof during grace retains the original verification time. */
	@Test
	void anOkDuringARefusalGraceRecoversLikeAnyGrace() {
		// Leave time for a fresh proof after the 30-second persistence threshold and before grace expires.
		SignInDomainSettings settings = new SignInDomainSettings(40, 3, 30, 5);
		SignInDomainStatus status = check(SignInDomainStatus.pending(), new CheckResult.Ok(A, 100), settings);
		status = check(status, refused(110), settings);
		status = check(status, refused(125), settings);
		status = check(status, refused(140), settings);
		assertEquals(new SignInDomainStatus(GRACE, A, "", 0, 100, 110, 0, 140, 3, 110, false, 0), status);
		assertTrue(serves(status, 149, settings));

		status = check(status, new CheckResult.Ok(A, 149), settings);
		assertEquals(new SignInDomainStatus(VERIFIED, A, "", 0, 100, 0, 0, 149, 0, 0, false, 0), status);
		assertTrue(serves(status, 150, settings));
	}

	/** D3 transient DNS checks advance only the check time throughout a prolonged outage. */
	@Test
	void aLongOutageKeepsAVerifiedDomainServing() {
		SignInDomainStatus status = verifyA();
		for (long at = 110; at <= 300; at += 10) {
			status = check(status, new CheckResult.Transient("DNS timeout", at));
			assertEquals(new SignInDomainStatus(VERIFIED, A, "", 0, 100, 0, 0, at, 0, 0, false, 0), status);
			assertTrue(serves(status, at, SETTINGS));
		}
	}

	/**
	 * D3 transient checks preserve the refusal count and first refusal time.
	 * Resetting the streak on NoRecord is today's behaviour.
	 */
	@Test
	void transientsNeitherResetNorAdvanceARefusalStreak() {
		SignInDomainStatus first = check(verifyA(), refused(110));
		SignInDomainStatus status = first;
		for (long at = 115; at <= 125; at += 5) {
			status = check(status, new CheckResult.Transient("DNS timeout", at));
			assertEquals(new SignInDomainStatus(VERIFIED, A, "", 0, 100, 0, 0, at, 1, 110, false, 0), status);
		}
		status = check(status, refused(130));
		assertEquals(new SignInDomainStatus(VERIFIED, A, "", 0, 100, 0, 0, 130, 2, 110, false, 0), status);
		status = check(status, refused(140));
		assertEquals(new SignInDomainStatus(GRACE, A, "", 0, 100, 110, 0, 140, 3, 110, false, 0), status);

		SignInDomainStatus missing = check(first, new CheckResult.NoRecord(115));
		assertEquals(new SignInDomainStatus(GRACE, A, "", 0, 100, 115, 0, 115, 0, 0, false, 0), missing);
		missing = check(missing, refused(130));
		assertEquals(new SignInDomainStatus(GRACE, A, "", 0, 100, 115, 0, 130, 1, 130, false, 0), missing);
	}

	/**
	 * D3 transient checks preserve GRACE. today's behaviour; open question for Jody:
	 * does 'a transient DNS outage preserves the last known state' freeze the grace clock?
	 */
	@Test
	void today_aGraceKeepsRunningThroughAnOutage() {
		SignInDomainStatus status = check(verifyA(), new CheckResult.NoRecord(110));
		for (long at : new long[] {120, 129, 130, 140}) {
			status = check(status, new CheckResult.Transient("DNS timeout", at));
			assertEquals(new SignInDomainStatus(GRACE, A, "", 0, 100, 110, 0, at, 0, 0, false, 0), status);
			assertEquals(at < 130, serves(status, at, SETTINGS), "serving at second " + at);
		}
	}
}
