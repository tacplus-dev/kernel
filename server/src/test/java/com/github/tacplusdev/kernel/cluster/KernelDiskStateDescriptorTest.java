// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.google.protobuf.Descriptors.FieldDescriptor;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class KernelDiskStateDescriptorTest {
	@Test
	void startupBindingHasIndependentInstallationAndVolumeIds() {
		var field = Kernel.Config.getDescriptor().findFieldByNumber(50);
		assertEquals("installation", field.getName());
		assertTrue(field.hasPresence());
		var binding = field.getMessageType();
		assertEquals("KernelInstallation", binding.getName());
		assertEquals("installation_id", binding.findFieldByNumber(1).getName());
		assertEquals("volume_id", binding.findFieldByNumber(2).getName());
	}

	@Test
	void reportedPrototypeNumbersStayReserved() {
		var disk = Kernel.KernelDiskState.getDescriptor();
		assertTrue(disk.isReservedNumber(18));
		assertTrue(disk.isReservedNumber(19));
	}

	@Test
	void convertedPeopleAndFirstLoginFenceKeepTheirWireTypes() {
		var disk = Kernel.KernelDiskState.getDescriptor();
		var people = disk.findFieldByNumber(20);
		assertEquals("people_state", people.getName());
		assertFalse(people.isRepeated());
		assertEquals(Kernel.PeopleState.getDescriptor(), people.getMessageType());
		var fence = disk.findFieldByNumber(21);
		assertEquals("first_login_fence", fence.getName());
		assertFalse(fence.isRepeated());
		assertEquals(FieldDescriptor.Type.INT64, fence.getType());
	}

	@Test
	void installerIdentitiesHaveDistinctSnapshotFields() {
		var disk = Kernel.KernelDiskState.getDescriptor();
		assertEquals("installation_id", disk.findFieldByNumber(24).getName());
		assertEquals("volume_id", disk.findFieldByNumber(25).getName());
		for (int number : new int[]{24, 25}) {
			var field = disk.findFieldByNumber(number);
			assertEquals(FieldDescriptor.Type.STRING, field.getType());
			assertFalse(field.isRepeated());
		}
	}
}
