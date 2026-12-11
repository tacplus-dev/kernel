// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.signin;

import static com.github.tacplusdev.kernel.signin.SignInDomainStatus.State.GRACE;
import static com.github.tacplusdev.kernel.signin.SignInDomainStatus.State.LAPSED;
import static com.github.tacplusdev.kernel.signin.SignInDomainStatus.State.PENDING;
import static com.github.tacplusdev.kernel.signin.SignInDomainStatus.State.VERIFIED;
import static com.github.tacplusdev.kernel.signin.SignInDomainTransition.confirm;
import static com.github.tacplusdev.kernel.signin.SignInDomainTransition.next;
import static com.github.tacplusdev.kernel.signin.SignInDomainTransition.serves;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.stream.Stream;

import com.github.tacplusdev.kernel.signin.SignInDomainStatus.State;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** Pins both the state and its history so replaying the same checks yields the same serving decision. */
final class SignInDomainTransitionTest {
	private static final SignInDomainSettings SETTINGS = new SignInDomainSettings(20, 3, 30, 5);
	private static final String A = "https://a.example";
	private static final String B = "https://b.example";
	private static final String C = "https://c.example";
	private static final List<String> ISSUERS = List.of(A, B, C);

	private static SignInDomainStatus status(State state, String verified, String pending, long pendingSince,
			long verifiedAt, long graceSince, long lapsedAt, long checkedAt, int streak, long refusedSince,
			boolean conflict, long confirmedAt) {
		return new SignInDomainStatus(state, verified, pending, pendingSince, verifiedAt, graceSince,
				lapsedAt, checkedAt, streak, refusedSince, conflict, confirmedAt);
	}

	private static final SignInDomainStatus PENDING_STATUS = status(PENDING, "", "", 0, 0, 0, 0, 90, 2, 70, false, 0);
	private static final SignInDomainStatus VERIFIED_STATUS = status(VERIFIED, A, C, 55, 20, 0, 0, 90, 2, 70, false, 30);
	private static final SignInDomainStatus IN_GRACE = status(GRACE, A, C, 55, 20, 86, 0, 90, 2, 70, false, 30);
	private static final SignInDomainStatus PAST_GRACE = status(GRACE, A, C, 55, 20, 78, 0, 90, 2, 70, false, 30);
	private static final SignInDomainStatus LAPSED_STATUS = status(LAPSED, A, C, 55, 20, 40, 60, 90, 2, 70, false, 30);

	private static Stream<Arguments> checks() {
		CheckResult same = new CheckResult.Ok(A, 100);
		CheckResult other = new CheckResult.Ok(B, 100);
		CheckResult missing = new CheckResult.NoRecord(100);
		CheckResult refusal = new CheckResult.Refused("provider proof refused", 100);
		CheckResult timeout = new CheckResult.Transient("timeout", 100);
		CheckResult stale = new CheckResult.Ok(A, 89);
		CheckResult duplicate = new CheckResult.NoRecord(90);
		CheckResult future = new CheckResult.Ok(B, 106);

		// Each group uses the same nine columns. Start the short refusal streak at this check
		// so its timestamp also distinguishes it from the persistent streak starting at 70.
		return Stream.of(
				arguments(PENDING_STATUS, same, status(VERIFIED, A, "", 0, 100, 0, 0, 100, 0, 0, false, 0)),
				arguments(PENDING_STATUS, other, status(VERIFIED, B, "", 0, 100, 0, 0, 100, 0, 0, false, 0)),
				arguments(PENDING_STATUS, missing, status(PENDING, "", "", 0, 0, 0, 0, 100, 0, 0, false, 0)),
				arguments(PENDING_STATUS.withCheck(90, 0, 0), refusal, status(PENDING, "", "", 0, 0, 0, 0, 100, 1, 100, false, 0)),
				arguments(PENDING_STATUS, refusal, status(PENDING, "", "", 0, 0, 0, 0, 100, 3, 70, false, 0)),
				arguments(PENDING_STATUS, timeout, status(PENDING, "", "", 0, 0, 0, 0, 100, 2, 70, false, 0)),
				arguments(PENDING_STATUS, stale, PENDING_STATUS),
				arguments(PENDING_STATUS, duplicate, PENDING_STATUS),
				arguments(PENDING_STATUS, future, PENDING_STATUS),

				arguments(VERIFIED_STATUS, same, status(VERIFIED, A, "", 0, 20, 0, 0, 100, 0, 0, false, 30)),
				arguments(VERIFIED_STATUS, other, status(VERIFIED, A, B, 100, 20, 0, 0, 100, 0, 0, false, 30)),
				arguments(VERIFIED_STATUS, missing, status(GRACE, A, C, 55, 20, 100, 0, 100, 0, 0, false, 30)),
				arguments(VERIFIED_STATUS.withCheck(90, 0, 0), refusal, status(VERIFIED, A, C, 55, 20, 0, 0, 100, 1, 100, false, 30)),
				arguments(VERIFIED_STATUS, refusal, status(GRACE, A, C, 55, 20, 70, 0, 100, 3, 70, false, 30)),
				arguments(VERIFIED_STATUS, timeout, status(VERIFIED, A, C, 55, 20, 0, 0, 100, 2, 70, false, 30)),
				arguments(VERIFIED_STATUS, stale, VERIFIED_STATUS),
				arguments(VERIFIED_STATUS, duplicate, VERIFIED_STATUS),
				arguments(VERIFIED_STATUS, future, VERIFIED_STATUS),

				arguments(IN_GRACE, same, status(VERIFIED, A, "", 0, 20, 0, 0, 100, 0, 0, false, 30)),
				arguments(IN_GRACE, other, status(VERIFIED, A, B, 100, 20, 0, 0, 100, 0, 0, false, 30)),
				arguments(IN_GRACE, missing, status(GRACE, A, C, 55, 20, 86, 0, 100, 0, 0, false, 30)),
				arguments(IN_GRACE.withCheck(90, 0, 0), refusal, status(GRACE, A, C, 55, 20, 86, 0, 100, 1, 100, false, 30)),
				arguments(IN_GRACE, refusal, status(GRACE, A, C, 55, 20, 86, 0, 100, 3, 70, false, 30)),
				arguments(IN_GRACE, timeout, status(GRACE, A, C, 55, 20, 86, 0, 100, 2, 70, false, 30)),
				arguments(IN_GRACE, stale, IN_GRACE),
				arguments(IN_GRACE, duplicate, IN_GRACE),
				arguments(IN_GRACE, future, IN_GRACE),

				arguments(PAST_GRACE, same, status(VERIFIED, A, "", 0, 20, 0, 0, 100, 0, 0, false, 30)),
				arguments(PAST_GRACE, other, status(VERIFIED, A, B, 100, 20, 0, 0, 100, 0, 0, false, 30)),
				arguments(PAST_GRACE, missing, status(LAPSED, A, C, 55, 20, 78, 100, 100, 0, 0, false, 30)),
				arguments(PAST_GRACE.withCheck(90, 0, 0), refusal, status(GRACE, A, C, 55, 20, 78, 0, 100, 1, 100, false, 30)),
				arguments(PAST_GRACE, refusal, status(LAPSED, A, C, 55, 20, 78, 100, 100, 3, 70, false, 30)),
				arguments(PAST_GRACE, timeout, status(GRACE, A, C, 55, 20, 78, 0, 100, 2, 70, false, 30)),
				arguments(PAST_GRACE, stale, PAST_GRACE),
				arguments(PAST_GRACE, duplicate, PAST_GRACE),
				arguments(PAST_GRACE, future, PAST_GRACE),

				arguments(LAPSED_STATUS, same, status(VERIFIED, A, "", 0, 100, 0, 0, 100, 0, 0, false, 30)),
				arguments(LAPSED_STATUS, other, status(VERIFIED, A, B, 100, 100, 0, 0, 100, 0, 0, false, 30)),
				arguments(LAPSED_STATUS, missing, status(LAPSED, A, C, 55, 20, 40, 60, 100, 0, 0, false, 30)),
				arguments(LAPSED_STATUS.withCheck(90, 0, 0), refusal, status(LAPSED, A, C, 55, 20, 40, 60, 100, 1, 100, false, 30)),
				arguments(LAPSED_STATUS, refusal, status(LAPSED, A, C, 55, 20, 40, 60, 100, 3, 70, false, 30)),
				arguments(LAPSED_STATUS, timeout, status(LAPSED, A, C, 55, 20, 40, 60, 100, 2, 70, false, 30)),
				arguments(LAPSED_STATUS, stale, LAPSED_STATUS),
				arguments(LAPSED_STATUS, duplicate, LAPSED_STATUS),
				arguments(LAPSED_STATUS, future, LAPSED_STATUS));
	}

	@ParameterizedTest
	@MethodSource("checks")
	void checkUpdatesTheWholeStatus(SignInDomainStatus prev, CheckResult result, SignInDomainStatus expected) {
		assertEquals(expected, next(prev, result, 100, SETTINGS, false));
	}

	private static Stream<Arguments> rivals() {
		SignInDomainStatus conflicted = status(PENDING, "", "", 0, 0, 0, 0, 95, 1, 95, true, 0);
		return Stream.of(
				arguments(PENDING_STATUS, true, status(PENDING, "", "", 0, 0, 0, 0, 100, 0, 0, true, 0)),
				arguments(conflicted, false, status(PENDING, "", "", 0, 0, 0, 0, 100, 0, 0, true, 0)),
				arguments(VERIFIED_STATUS, true, status(VERIFIED, A, B, 100, 20, 0, 0, 100, 0, 0, false, 30)),
				arguments(IN_GRACE, true, status(VERIFIED, A, B, 100, 20, 0, 0, 100, 0, 0, false, 30)),
				arguments(PAST_GRACE, true, status(GRACE, A, B, 100, 20, 78, 0, 100, 0, 0, true, 30)),
				arguments(LAPSED_STATUS, true, status(LAPSED, A, B, 100, 20, 40, 60, 100, 0, 0, true, 30)));
	}

	@ParameterizedTest
	@MethodSource("rivals")
	void onlyNewServiceCompetesWithARival(SignInDomainStatus prev, boolean rival, SignInDomainStatus expected) {
		// The in-grace fixture serves at check time 100 and has expired by processing time 110.
		SignInDomainStatus actual = next(prev, new CheckResult.Ok(B, 100), 110, SETTINGS, rival);
		assertEquals(expected, actual);
		assertEquals(!expected.conflict(), serves(actual, 110, SETTINGS));
	}

	@Test
	void repeatedProposalKeepsItsFirstSighting() {
		assertEquals(status(VERIFIED, A, C, 55, 20, 0, 0, 100, 0, 0, false, 30),
				next(VERIFIED_STATUS, new CheckResult.Ok(C, 100), 100, SETTINGS, false));
	}

	@Test
	void pendingWithAnEstablishedIssuerStartsANewVerificationPeriod() {
		SignInDomainStatus st = status(PENDING, A, C, 55, 20, 40, 60, 90, 2, 70, false, 30);
		assertEquals(status(VERIFIED, A, B, 100, 100, 0, 0, 100, 0, 0, false, 30),
				next(st, new CheckResult.Ok(B, 100), 100, SETTINGS, false));
	}

	@Test
	void aPersistentRefusalNeedsBothCountAndSpan() {
		CheckResult result = new CheckResult.Refused("malformed", 100);
		assertEquals(status(VERIFIED, A, C, 55, 20, 0, 0, 100, 3, 71, false, 30),
				next(VERIFIED_STATUS.withCheck(90, 2, 71), result, 100, SETTINGS, false));
		assertEquals(status(VERIFIED, A, C, 55, 20, 0, 0, 100, 2, 69, false, 30),
				next(VERIFIED_STATUS.withCheck(90, 1, 69), result, 100, SETTINGS, false));
	}

	@Test
	void servesThroughTheLastSecondOfGrace() {
		assertFalse(serves(PENDING_STATUS, 100, SETTINGS));
		assertTrue(serves(VERIFIED_STATUS, 100, SETTINGS));
		assertTrue(serves(IN_GRACE, 105, SETTINGS));
		assertFalse(serves(IN_GRACE, 106, SETTINGS));
		assertFalse(serves(LAPSED_STATUS, 100, SETTINGS));
		assertFalse(serves(status(VERIFIED, A, "", 0, 20, 0, 0, 90, 0, 0, true, 30), 100, SETTINGS));
		assertEquals(status(LAPSED, A, C, 55, 20, 86, 106, 106, 0, 0, false, 30),
				next(IN_GRACE, new CheckResult.NoRecord(106), 106, SETTINGS, false));
	}

	@Test
	void acceptsChecksExactlyAtTheSkewLimit() {
		assertEquals(status(VERIFIED, A, "", 0, 105, 0, 0, 105, 0, 0, false, 0),
				next(PENDING_STATUS, new CheckResult.Ok(A, 105), 100, SETTINGS, false));
	}

	@Test
	void deadlinesAndRefusalCountsAtTheirLargestValuesKeepTheirMeaning() {
		long end = Long.MAX_VALUE;
		SignInDomainStatus status = status(VERIFIED, A, "", 0, 20, 0, 0, 90, Integer.MAX_VALUE, 70, false, 0);
		assertEquals(status(GRACE, A, "", 0, 20, 70, 0, end, Integer.MAX_VALUE, 70, false, 0),
				next(status, new CheckResult.Refused("malformed", end), end, SETTINGS, false));
		assertTrue(serves(status(GRACE, A, "", 0, 20, end - 1, 0, end, 0, 0, false, 0), end, SETTINGS));
	}

	@Test
	void confirmingChangesOnlyTheMatchingProposalAndItsConfirmationTime() {
		SignInDomainStatus st = status(GRACE, A, C, 55, 20, 86, 0, 90, 2, 70, true, 30);
		SignInDomainStatus switched = status(GRACE, C, "", 0, 20, 86, 0, 90, 2, 70, true, 101);
		assertEquals(Optional.of(switched), confirm(st, C, 101));
		assertTrue(confirm(st, B, 101).isEmpty());
		assertTrue(confirm(st, "", 101).isEmpty());
		assertTrue(confirm(switched, C, 102).isEmpty());
	}

	@Test
	void randomHistoriesPreserveIssuerAndServingRules() {
		for (int seed = 0; seed < 200; seed++) {
			randomHistory(seed, false);
			randomHistory(seed, true);
		}
	}

	private static void randomHistory(int seed, boolean allowConfirm) {
		Random random = new Random(seed);
		SignInDomainStatus st = SignInDomainStatus.pending();
		long now = 100;
		for (int step = 0; step < 200; step++) {
			String where = "seed " + seed + ", step " + step + ", confirm enabled " + allowConfirm;
			SignInDomainStatus prev = st;
			now += random.nextInt(1, 12);
			long at = switch (random.nextInt(10)) {
				case 0 -> Math.max(0, prev.checkedAt() - 1);
				case 1 -> prev.checkedAt();
				case 2 -> now + SETTINGS.maxClockSkewSeconds() + 1;
				default -> now;
			};
			String issuer = ISSUERS.get(random.nextInt(ISSUERS.size()));
			CheckResult result = switch (random.nextInt(4)) {
				case 0 -> new CheckResult.Ok(issuer, at);
				case 1 -> new CheckResult.NoRecord(at);
				case 2 -> new CheckResult.Refused("invalid", at);
				default -> new CheckResult.Transient("unavailable", at);
			};
			st = next(prev, result, now, SETTINGS, random.nextBoolean());
			long probe = random.nextLong(now + SETTINGS.graceSeconds() + 1);
			if (at <= prev.checkedAt() || at > now + SETTINGS.maxClockSkewSeconds()) {
				assertEquals(prev, st, where);
			} else if (result instanceof CheckResult.Transient) {
				assertEquals(status(prev.state(), prev.issuerVerified(), prev.issuerPending(), prev.pendingSince(),
						prev.verifiedAt(), prev.graceSince(), prev.lapsedAt(), at, prev.refusedStreak(),
						prev.refusedSince(), prev.conflict(), prev.confirmedAt()), st, where);
			}
			if (result instanceof CheckResult.Transient) {
				assertEquals(serves(prev, probe, SETTINGS), serves(st, probe, SETTINGS), where);
			}
			if (!prev.issuerVerified().isEmpty()) {
				assertEquals(prev.issuerVerified(), st.issuerVerified(), where);
			}
			if (prev.conflict()) {
				assertTrue(st.conflict(), where);
			}
			assertValid(st, probe, where);

			if (allowConfirm && random.nextInt(4) == 0) {
				String candidate = random.nextBoolean() ? st.issuerPending() : issuer;
				Optional<SignInDomainStatus> confirmed = confirm(st, candidate, now);
				assertEquals(!candidate.isEmpty() && candidate.equals(st.issuerPending()), confirmed.isPresent(), where);
				if (confirmed.isPresent()) {
					st = confirmed.get();
					assertEquals(candidate, st.issuerVerified(), where);
					assertValid(st, probe, where);
				}
			}
		}
	}

	private static void assertValid(SignInDomainStatus st, long probe, String where) {
		assertEquals(st, status(st.state(), st.issuerVerified(), st.issuerPending(), st.pendingSince(),
				st.verifiedAt(), st.graceSince(), st.lapsedAt(), st.checkedAt(), st.refusedStreak(),
				st.refusedSince(), st.conflict(), st.confirmedAt()), where);
		if (st.conflict()) {
			assertFalse(serves(st, probe, SETTINGS), where);
		}
	}
}
