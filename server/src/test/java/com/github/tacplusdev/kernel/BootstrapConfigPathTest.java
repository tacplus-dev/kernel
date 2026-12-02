// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Where kernel's {@code Bootstrap} reads its config from (kernel#93): the
 * fixed path every tacplus service reads, {@code /etc/tacplus/bootstrap.yaml}
 * (tacplus#262), unless {@code --config} names another. The
 * {@code BOOTSTRAP_CONFIG} environment variable is read only when the fixed
 * path holds nothing, and only until the operator mounts kernel's config there
 * (tacplus-dev/operator#17).
 */
class BootstrapConfigPathTest {

	private static final String[] NO_ARGS = {};

	@Test
	void theFixedPathIsTacplusBootstrapYaml() {
		assertEquals(Path.of("/etc/tacplus/bootstrap.yaml"), Bootstrap.BOOTSTRAP_CONFIG_PATH);
	}

	@Test
	void readsTheFixedPathWhenNoConfigArgIsGiven(@TempDir Path dir) throws Exception {
		Path fixed = Files.writeString(dir.resolve("bootstrap.yaml"), "cluster_name: k\n");

		assertEquals(fixed.toString(), Bootstrap.configPath(NO_ARGS, Map.of(), fixed));
	}

	@Test
	void theFixedPathWinsOverBootstrapConfig(@TempDir Path dir) throws Exception {
		Path fixed = Files.writeString(dir.resolve("bootstrap.yaml"), "cluster_name: k\n");

		assertEquals(fixed.toString(), Bootstrap.configPath(NO_ARGS,
				Map.of("BOOTSTRAP_CONFIG", dir.resolve("elsewhere.yaml").toString()), fixed));
	}

	@Test
	void theConfigArgWinsOverTheFixedPath(@TempDir Path dir) throws Exception {
		Path fixed = Files.writeString(dir.resolve("bootstrap.yaml"), "cluster_name: k\n");

		assertEquals("mine.yaml", Bootstrap.configPath(new String[] { "--config", "mine.yaml" }, Map.of(), fixed));
		assertEquals("mine.yaml", Bootstrap.configPath(new String[] { "-c", "mine.yaml" }, Map.of(), fixed));
	}

	@Test
	void bootstrapConfigIsTheLastFallbackWhileTheFixedPathIsAbsent(@TempDir Path dir) {
		Path absent = dir.resolve("bootstrap.yaml");

		assertEquals("/bootstrap/bootstrap.yaml", Bootstrap.configPath(NO_ARGS,
				Map.of("BOOTSTRAP_CONFIG", "/bootstrap/bootstrap.yaml"), absent));
	}

	@Test
	void nothingNamedLeavesTheWorkingDirectory(@TempDir Path dir) {
		assertNull(Bootstrap.configPath(NO_ARGS, Map.of(), dir.resolve("bootstrap.yaml")));
	}
}
