// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.signin;

/**
 * Evidence from one oauth check. Keeping lookup failures separate from missing
 * or refused records lets the kernel retain the last known proof during an outage.
 */
public sealed interface CheckResult {
	long checkedAt();

	/** The _tacplus TXT record and the provider-side proof both passed for this issuer. */
	record Ok(String issuer, long checkedAt) implements CheckResult {
		public Ok {
			if (issuer.isEmpty()) {
				throw new IllegalArgumentException("a passing check needs an issuer");
			}
		}
	}

	/** DNS reported no record (NXDOMAIN or NODATA). */
	record NoRecord(long checkedAt) implements CheckResult {}

	/** A record was present, but its contents, discovery, or provider proof failed verification. */
	record Refused(String reason, long checkedAt) implements CheckResult {}

	/** DNS, discovery, or the proof service could not be reached or checked. */
	record Transient(String reason, long checkedAt) implements CheckResult {}
}
