// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Bootstrap config selection for kernel#93. */
class BootstrapConfigPathTest {

	private static final String[] NO_ARGS = {};

	@Test
	void readsTheFixedPathWhenNoConfigArgIsGiven(@TempDir Path dir) throws Exception {
		Path fixed = Files.writeString(dir.resolve("bootstrap.yaml"), "cluster_name: k\n");

		assertEquals(fixed.toString(), Bootstrap.parseConfigArg(NO_ARGS, fixed));
	}

	@Test
	void theConfigArgWinsOverTheFixedPath(@TempDir Path dir) throws Exception {
		Path fixed = Files.createFile(dir.resolve("bootstrap.yaml"));

		assertEquals("mine.yaml", Bootstrap.parseConfigArg(new String[] { "--config", "mine.yaml" }, fixed));
		assertEquals("mine.yaml", Bootstrap.parseConfigArg(new String[] { "-c", "mine.yaml" }, fixed));
	}

	@Test
	void nothingNamedLeavesTheWorkingDirectory(@TempDir Path dir) {
		assertNull(Bootstrap.parseConfigArg(NO_ARGS, dir.resolve("bootstrap.yaml")));
	}

	@Test
	void bootstrapConfigInTheEnvironmentChangesNothing(@TempDir Path dir) throws Exception {
		Path fixed = Files.createFile(dir.resolve("bootstrap.yaml"));
		Path legacy = Files.createFile(dir.resolve("old.yaml"));
		// A child JVM sees the real environment lookup without changing other tests' environment.
		var process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
				"-cp", System.getProperty("java.class.path"), getClass().getName(), fixed.toString());
		process.environment().put("BOOTSTRAP_CONFIG", legacy.toString());
		assertEquals(0, process.inheritIO().start().waitFor());
	}

	public static void main(String[] args) throws Exception {
		Path fixed = Path.of(args[0]);
		assertEquals(fixed.toString(), Bootstrap.parseConfigArg(NO_ARGS, fixed));
		Files.delete(fixed);
		assertNull(Bootstrap.parseConfigArg(NO_ARGS, fixed));
	}
}
