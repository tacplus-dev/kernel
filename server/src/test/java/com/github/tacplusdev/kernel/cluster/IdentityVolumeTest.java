// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IdentityVolumeTest {
	private static IdentitySnapshot snapshot(String dir) {
		var id = Kernel.TenantIdRow.newBuilder().setTid("abcd1234").setTenantNamespace("/tenants/one")
				.setTombstonedAtMs(100).build();
		var config = Kernel.ConfigState.newBuilder().addTenantIds(id).build();
		return new IdentitySnapshot(dir, null, null, null, () -> config, null, null, null);
	}

	@Test
	void secondProcessIsRefusedUntilVolumeHandoff(@TempDir Path dir) throws Exception {
		try (var owner = IdentitySnapshot.claimVolume(dir.toString())) {
			snapshot(dir.toString()).save();
			runChild(dir, "busy");
		}
		runChild(dir, "available");
	}

	@Test
	void duplicateClaimMustNotReleaseTheCurrentOwner(@TempDir Path dir) throws Exception {
		try (var owner = IdentitySnapshot.claimVolume(dir.toString())) {
			snapshot(dir.toString()).saveAfterErasure();
			runChild(dir, "busy");
			assertThrows(IOException.class, () -> IdentitySnapshot.claimVolume(dir.toString()));
			runChild(dir, "busy");
		}
		runChild(dir, "available");
	}

	private void runChild(Path dir, String expected) throws Exception {
		var child = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
				"-cp", System.getProperty("java.class.path"), getClass().getName(), dir.toString(), expected)
				// Child stdout would write directly into the Surefire protocol stream.
				.redirectError(ProcessBuilder.Redirect.INHERIT)
				.redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
		try {
			assertTrue(child.waitFor(20, TimeUnit.SECONDS));
			assertEquals(0, child.exitValue());
		} finally {
			if (child.isAlive()) child.destroyForcibly();
		}
	}

	public static void main(String[] args) throws Exception {
		try (var owner = IdentitySnapshot.claimVolume(args[0])) {
			assertEquals("available", args[1]);
			assertEquals(100, snapshot(args[0]).load().getTenantIds(0).getTombstonedAtMs());
		} catch (IOException e) {
			assertEquals("busy", args[1]);
			assertTrue(e.getMessage().contains("already in use"));
		}
	}
}
