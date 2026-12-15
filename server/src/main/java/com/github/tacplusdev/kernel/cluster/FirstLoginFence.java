// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.cluster.IdentityServiceImpl.StatusException;

/** Serialize creation on a missing provider link. The writer must fence the durable save. */
interface FirstLoginFence {
	interface Guarded<T> {
		T apply(long fencingToken) throws StatusException;
	}

	<T> T run(String idp, String subject, Guarded<T> op) throws StatusException;
}
