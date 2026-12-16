// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PeopleIdpRedactionTest {
	@Test
	void generatedViewRedactsEachPopulatedSecretAndPreservesTheInput() {
		var config = Kernel.Config.newBuilder()
				.addPeopleIdpCredentials(Kernel.PeopleIdpCredential.newBuilder()
						.setClientId("client-a").setClientSecret("synthetic-a"))
				.addPeopleIdpCredentials(Kernel.PeopleIdpCredential.newBuilder()
						.setClientId("client-b").setClientSecret("synthetic-b"))
				.addPeopleIdpCredentials(Kernel.PeopleIdpCredential.newBuilder().setClientId("empty"))
				.build();
		byte[] before = config.toByteArray();
		var view = Helpers.redactConfig(config);
		assertEquals(3, view.getPeopleIdpCredentialsCount());
		for (int i = 0; i < 2; i++) {
			var credential = view.getPeopleIdpCredentials(i);
			assertEquals("REDACTED", credential.getClientSecret());
			assertTrue(credential.getClientSecretRedacted());
			assertEquals(config.getPeopleIdpCredentials(i).getClientId(), credential.getClientId());
		}
		assertEquals("", view.getPeopleIdpCredentials(2).getClientSecret());
		assertFalse(view.getPeopleIdpCredentials(2).getClientSecretRedacted());
		assertArrayEquals(before, config.toByteArray());
	}
}
