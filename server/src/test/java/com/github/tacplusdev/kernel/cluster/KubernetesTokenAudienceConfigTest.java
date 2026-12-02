// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The audience kernel requires on a projected service-account token is
 * {@code Config.k8s_token_audience}, and nothing else (kernel#93): a pod's
 * environment carries no configuration (tacplus-dev/operator#17), so the
 * {@code KERNEL_K8S_TOKEN_AUDIENCE} kernel used to read changes nothing.
 */
class KubernetesTokenAudienceConfigTest {

	private static final Map<String, String> OLD_ENV = Map.of("KERNEL_K8S_TOKEN_AUDIENCE", "from-the-environment");

	@Test
	void theConfiguredAudienceIsTheOneTheVerifierIsAskedFor() {
		Kernel.Config cfg = Helpers.configDefaults(
				Kernel.Config.newBuilder().setK8sTokenAudience("fleet-kernel").build()).build();

		assertEquals("fleet-kernel", ClusterServer.kubernetesTokenAudience(cfg));
	}

	@Test
	void anUnsetAudienceIsSchematicKernel() {
		Kernel.Config cfg = Helpers.configDefaults(Kernel.Config.getDefaultInstance()).build();

		assertEquals("schematic-kernel", ClusterServer.kubernetesTokenAudience(cfg));
	}

	@Test
	void theConfigFileCarriesTheAudience() throws Exception {
		Kernel.Config cfg = Helpers.configDefaults(
				Helpers.configFromYaml("k8s_token_audience: fleet-kernel\n")).build();

		assertEquals("fleet-kernel", ClusterServer.kubernetesTokenAudience(cfg));
	}

	@Test
	void kernelK8sTokenAudienceInTheEnvironmentChangesNothing() {
		// The environment as Bootstrap reads it, merged over a config file that
		// names an audience, and over one that does not.
		Kernel.Config fromEnv = Helpers.configFromEnvVar(OLD_ENV).build();
		Kernel.Config file = Kernel.Config.newBuilder().setK8sTokenAudience("fleet-kernel").build();

		Kernel.Config merged = Helpers.configDefaults(Helpers.mergeConfig(fromEnv, file).build()).build();
		Kernel.Config envOnly = Helpers.configDefaults(fromEnv).build();

		assertEquals("fleet-kernel", ClusterServer.kubernetesTokenAudience(merged));
		assertEquals("schematic-kernel", ClusterServer.kubernetesTokenAudience(envOnly));
	}
}
