// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.google.protobuf.ByteString;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PersonEntryValidationTest {
	private static final Kernel.PersonEntry PERSON = Kernel.PersonEntry.newBuilder()
			.setXid("person")
			.addLinks(Kernel.XidLink.newBuilder().setIdpId("google").setProviderSubject("subject"))
			.addMemberships(Kernel.XidMembership.newBuilder().setTenantNamespace("/tenants/company"))
			.addDevices(Kernel.XidDevice.newBuilder().setCredentialId("device").setPublicKey(ByteString.copyFromUtf8("fixture")))
			.build();

	private static void rejected(Kernel.PersonEntry.Builder entry) {
		var failure = assertThrows(ProtoException.class, () -> Helpers.validatePersonEntry(entry.build()));
		assertEquals(ProtoException.INVALID_ARGUMENT, failure.getCode());
	}

	@Test
	void acceptsCompleteIdentities() {
		Helpers.validatePersonEntry(PERSON);
	}

	@Test
	void requiresProvider() {
		rejected(PERSON.toBuilder().setLinks(0, PERSON.getLinks(0).toBuilder().clearIdpId()));
	}

	@Test
	void requiresSubject() {
		rejected(PERSON.toBuilder().setLinks(0, PERSON.getLinks(0).toBuilder().clearProviderSubject()));
	}

	@Test
	void requiresMembershipNamespace() {
		rejected(PERSON.toBuilder().setMemberships(0, PERSON.getMemberships(0).toBuilder().clearTenantNamespace()));
	}

	@Test
	void requiresCredentialId() {
		rejected(PERSON.toBuilder().setDevices(0, PERSON.getDevices(0).toBuilder().clearCredentialId()));
	}

	@Test
	void requiresCredentialPublicKey() {
		rejected(PERSON.toBuilder().setDevices(0, PERSON.getDevices(0).toBuilder().clearPublicKey()));
	}
}
