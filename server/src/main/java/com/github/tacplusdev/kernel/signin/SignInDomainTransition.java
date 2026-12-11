// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.signin;

import java.util.Optional;

import com.github.tacplusdev.kernel.signin.SignInDomainStatus.State;

/**
 * Decides whether this tenant can serve sign-ins using the evidence from one check.
 * The caller uses {@link #serves} at its current time to supply {@code rivalServes}
 * for another tenant claiming the domain. The first tenant to verify wins (operator#17).
 *
 * <table>
 * <caption>Domain checks in precedence order, followed by the serving and confirmation rules</caption>
 * <tr><th scope="col">Rule</th><th scope="col">Effect</th></tr>
 * <tr><td>S. Old, duplicate, or beyond clock skew</td><td>Ignore the whole check.</td></tr>
 * <tr><td>T. Transient</td><td>Advance only the last check time.</td></tr>
 * <tr><td>R. Refused</td><td>Count refusals from the first. Once both count and span reach
 * their limits, apply N with grace starting at the first refusal.</td></tr>
 * <tr><td>N. Missing record</td><td>Clear the refusal streak for an actual DNS absence.
 * Move VERIFIED to GRACE, or expired GRACE to LAPSED, one step per check.</td></tr>
 * <tr><td>O. Passing proof</td><td>Clear refusals. For an established issuer, track a
 * proposed change from its first sighting or withdraw it on a match. Keep the state on
 * conflict, including when service would resume alongside a rival. Otherwise verify,
 * recording the first issuer and dating verification on first proof or after lapse.</td></tr>
 * <tr><td>Serve</td><td>Serve while VERIFIED or before grace expires. Conflict blocks
 * service and stays set across all checks.</td></tr>
 * <tr><td>Confirm</td><td>Only a match with the pending issuer switches the trusted issuer.
 * The serving state survives confirmation.</td></tr>
 * </table>
 */
public final class SignInDomainTransition {
	private SignInDomainTransition() {}

	public static SignInDomainStatus next(SignInDomainStatus prev, CheckResult r, long now,
			SignInDomainSettings s, boolean rivalServes) {
		long at = r.checkedAt();
		// Subtract skew from the fresh check time to avoid overflowing a deadline near Long.MAX_VALUE.
		if (at <= prev.checkedAt() || at - s.maxClockSkewSeconds() > now) {
			return prev;
		}
		return switch (r) {
			case CheckResult.Transient ignored -> prev.withCheck(at, prev.refusedStreak(), prev.refusedSince());
			case CheckResult.Refused ignored -> refused(prev, at, s);
			case CheckResult.NoRecord ignored -> missing(prev, at, s, 0, 0);
			case CheckResult.Ok ok -> ok(prev, ok.issuer(), at, s, rivalServes);
		};
	}

	private static SignInDomainStatus refused(SignInDomainStatus prev, long at, SignInDomainSettings s) {
		// At the largest count every possible threshold has already been reached.
		int streak = (int) Math.min(Integer.MAX_VALUE, (long) prev.refusedStreak() + 1);
		long since = prev.refusedStreak() == 0 ? at : prev.refusedSince();
		if (streak < s.refusedThreshold() || at - since < s.refusedMinSpanSeconds()) {
			return prev.withCheck(at, streak, since);
		}
		return missing(prev, at, s, streak, since);
	}

	private static SignInDomainStatus missing(SignInDomainStatus prev, long at, SignInDomainSettings s,
			int streak, long since) {
		State state = prev.state();
		long graceSince = prev.graceSince();
		long lapsedAt = prev.lapsedAt();
		if (state == State.VERIFIED) {
			state = State.GRACE;
			graceSince = streak == 0 ? at : since;
		} else if (state == State.GRACE && at - graceSince >= s.graceSeconds()) {
			state = State.LAPSED;
			lapsedAt = at;
		}
		return new SignInDomainStatus(state, prev.issuerVerified(), prev.issuerPending(), prev.pendingSince(),
				prev.verifiedAt(), graceSince, lapsedAt, at, streak, since, prev.conflict(), prev.confirmedAt());
	}

	private static SignInDomainStatus ok(SignInDomainStatus prev, String issuer, long at,
			SignInDomainSettings s, boolean rivalServes) {
		String verified = prev.issuerVerified();
		String pending = prev.issuerPending();
		long pendingSince = prev.pendingSince();
		boolean conflict = prev.conflict() || (rivalServes && !serves(prev, at, s));
		if (!verified.isEmpty()) {
			if (issuer.equals(verified)) {
				pending = "";
				pendingSince = 0;
			} else if (!issuer.equals(pending)) {
				pending = issuer;
				pendingSince = at;
			}
		}
		if (conflict) {
			return new SignInDomainStatus(prev.state(), verified, pending, pendingSince, prev.verifiedAt(),
					prev.graceSince(), prev.lapsedAt(), at, 0, 0, true, prev.confirmedAt());
		}
		if (verified.isEmpty()) {
			return new SignInDomainStatus(State.VERIFIED, issuer, "", 0, at, 0, 0, at, 0, 0, false, prev.confirmedAt());
		}
		boolean restarting = prev.state() == State.PENDING || prev.state() == State.LAPSED;
		return new SignInDomainStatus(State.VERIFIED, verified, pending, pendingSince,
				restarting ? at : prev.verifiedAt(), prev.state() == State.VERIFIED ? prev.graceSince() : 0,
				restarting ? 0 : prev.lapsedAt(), at, 0, 0, false, prev.confirmedAt());
	}

	public static boolean serves(SignInDomainStatus st, long now, SignInDomainSettings s) {
		if (st.conflict()) {
			return false;
		}
		return switch (st.state()) {
			case VERIFIED -> true;
			case GRACE -> now < st.graceSince() || now - st.graceSince() < s.graceSeconds();
			case PENDING, LAPSED -> false;
		};
	}

	public static Optional<SignInDomainStatus> confirm(SignInDomainStatus st, String issuer, long now) {
		if (st.issuerPending().isEmpty() || !st.issuerPending().equals(issuer)) {
			return Optional.empty();
		}
		return Optional.of(new SignInDomainStatus(st.state(), issuer, "", 0, st.verifiedAt(), st.graceSince(),
				st.lapsedAt(), st.checkedAt(), st.refusedStreak(), st.refusedSince(), st.conflict(), now));
	}
}
