// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.sys.host.HostOuterClass;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The kernel's self-registered service-health endpoint is what every other
 * service's ServiceConnection("kernel") dials. A tenant service runs in its own
 * namespace, where the bare pod name {@code kernel-0} does not resolve; the
 * member's cluster FQDN does (tacplus-dev/operator#87).
 */
class SelfAdvertisedHostTest {

	private static final List<HostOuterClass.Host> STATEFULSET_MEMBERS = members(
			"kernel-0.kernel.ns.svc.cluster.local", "kernel-1.kernel.ns.svc.cluster.local");

	@Test
	void firstPodAdvertisesItsMemberFqdn() {
		assertEquals("kernel-0.kernel.ns.svc.cluster.local",
				ClusterServer.selfAdvertisedHost(STATEFULSET_MEMBERS, "kernel-0"));
	}

	@Test
	void secondPodAdvertisesItsMemberFqdn() {
		assertEquals("kernel-1.kernel.ns.svc.cluster.local",
				ClusterServer.selfAdvertisedHost(STATEFULSET_MEMBERS, "kernel-1"));
	}

	@Test
	void hostnameMatchesWholeFirstLabelOnly() {
		assertEquals("kernel-1.kernel.ns.svc.cluster.local",
				ClusterServer.selfAdvertisedHost(
						members("kernel-10.kernel.ns.svc.cluster.local", "kernel-1.kernel.ns.svc.cluster.local"),
						"kernel-1"));
	}

	@Test
	void noMatchingMemberAdvertisesTheHostname() {
		assertEquals("kernel-1",
				ClusterServer.selfAdvertisedHost(members("kernel-0.kernel.ns.svc.cluster.local"), "kernel-1"));
	}

	@Test
	void noUsableHostnameAdvertisesKernel0() {
		assertEquals("kernel-0", ClusterServer.selfAdvertisedHost(STATEFULSET_MEMBERS, ""));
		assertEquals("kernel-0", ClusterServer.selfAdvertisedHost(STATEFULSET_MEMBERS, null));
		assertEquals("kernel-0", ClusterServer.selfAdvertisedHost(STATEFULSET_MEMBERS, "0.0.0.0"));
	}

	@Test
	void bareLabelMemberAdvertisesTheHostname() {
		assertEquals("kernel-0", ClusterServer.selfAdvertisedHost(members("kernel-0", "kernel-1"), "kernel-0"));
	}

	private static List<HostOuterClass.Host> members(String... hosts) {
		return java.util.Arrays.stream(hosts)
				.map(h -> HostOuterClass.Host.newBuilder().setHost(h).build())
				.toList();
	}
}
