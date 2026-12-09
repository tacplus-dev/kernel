// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tacplusdev.kernel.fencedlock.MemberPortFixture;
import com.github.tacplusdev.kernel.model.chassis.memberport.MemberPort;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Kernel's own member port as ClusterServer builds it (kernel#42): the
 * production material ({@link KernelMemberPort}) admits a kernel whose
 * certificate the fleet CA issued and whose member:kernel token kernel minted
 * for itself, and refuses one whose certificate the fleet did not issue.
 */
class KernelMemberPortTest {

	private MemberPortFixture fleet;
	private final List<MemberPort> ports = new ArrayList<>();

	@BeforeEach
	void setUp() throws Exception {
		fleet = new MemberPortFixture();
	}

	@AfterEach
	void tearDown() {
		for (MemberPort p : ports) {
			p.close();
		}
		fleet.close();
	}

	/** A kernel's config: its serving certificate (tls) from {@code tls}, the fleet bundle. */
	private Kernel.Config config(com.github.tacplusdev.kernel.model.types.sys.x509.X509.X509CertChain tls) {
		return Kernel.Config.newBuilder()
				.setTls(tls)
				.addAllTrustedCas(fleet.trustedCas())
				.build();
	}

	/** A kernel member port built exactly as ClusterServer builds it. */
	private MemberPort kernelPort(Kernel.Config cfg) throws Exception {
		MemberPort port = KernelMemberPort.create(cfg, MemberPortFixture.TRUST_DOMAIN,
				KernelMemberPort.tokenSource(fleet.keyRotator(), "https://kernel.test", () -> MemberPortFixture.TRUST_DOMAIN),
				fleet::keysByKid);
		ports.add(port);
		return port;
	}

	@Test
	void aKernelIssuedByTheSameCaIsAdmittedAndBytesCross() throws Exception {
		MemberPort a = kernelPort(config(fleet.servingChain(MemberPortFixture.KERNEL_ID)));
		MemberPort b = kernelPort(config(fleet.servingChain(MemberPortFixture.KERNEL_ID)));
		LinkedBlockingQueue<MemberPort.ByteSession> handed = new LinkedBlockingQueue<>();
		InetSocketAddress at = b.listen(new InetSocketAddress("127.0.0.1", 0), handed::add);

		try (MemberPort.ByteSession client = a.open(at)) {
			MemberPort.ByteSession server = handed.poll(30, TimeUnit.SECONDS);
			assertNotNull(server, "the receiver admitted no session");
			byte[] ping = "raft".getBytes(StandardCharsets.UTF_8);
			OutputStream out = client.getOutputStream();
			out.write(ping);
			out.flush();
			assertArrayEquals(ping, server.getInputStream().readNBytes(ping.length), "bytes cross the admitted session");
			server.getOutputStream().write(ping);
			server.getOutputStream().flush();
			InputStream in = client.getInputStream();
			assertArrayEquals(ping, in.readNBytes(ping.length), "and back");
			server.close();
		}
	}

	@Test
	void aKernelWhoseCertificateTheFleetDidNotIssueIsRefused() throws Exception {
		MemberPort a = kernelPort(config(fleet.servingChain(MemberPortFixture.KERNEL_ID)));
		MemberPort impostor = kernelPort(config(fleet.servingChainFromAnotherCa(MemberPortFixture.KERNEL_ID)));
		InetSocketAddress at = impostor.listen(new InetSocketAddress("127.0.0.1", 0), MemberPort.ByteSession::close);
		assertThrows(IOException.class, () -> a.open(at));
	}

	@Test
	void aCertificateNamingAnotherServiceIsRefused() throws Exception {
		MemberPort a = kernelPort(config(fleet.servingChain(MemberPortFixture.KERNEL_ID)));
		MemberPort other = kernelPort(config(fleet.servingChain("spiffe://test.local/system/services/stratum")));
		InetSocketAddress at = other.listen(new InetSocketAddress("127.0.0.1", 0), MemberPort.ByteSession::close);
		assertThrows(IOException.class, () -> a.open(at));
	}

	/**
	 * The token kernel mints for its member port: member:kernel for kernel's own
	 * service identity (kernel#30's rule holds), a service token, fresh on every
	 * call (a rotation needs one that ends later), never longer-lived than
	 * MEMBER_TOKEN_MAX_TTL_SECONDS.
	 */
	@Test
	void theSelfMintedMemberTokenIsKernelsOwnAndShortLived() throws Exception {
		MemberPort.TokenSource tokens = KernelMemberPort.tokenSource(fleet.keyRotator(), "https://kernel.test",
				() -> MemberPortFixture.TRUST_DOMAIN);
		TokenWrapper t = TokenWrapper.parse(tokens.token());
		assertEquals(MemberPort.audienceFor("kernel"), t.getAudience());
		assertEquals(MemberPortFixture.KERNEL_ID, t.getSubject());
		assertEquals("service", t.getSubType());
		assertEquals("kernel", t.servicePath());
		assertDoesNotThrow(() -> IdentityServiceImpl.assertOwnMemberAudience(t.getSubject(), t.getAudience()));
		long ttl = t.getExpiration() - t.getIssuedAt();
		assertTrue(ttl > 0 && ttl <= IdentityServiceImpl.MEMBER_TOKEN_MAX_TTL_SECONDS,
				"lifetime " + ttl + " s, at most " + IdentityServiceImpl.MEMBER_TOKEN_MAX_TTL_SECONDS);
		assertTrue(!TokenWrapper.parse(tokens.token()).getJTI().equals(t.getJTI()), "a fresh token on every call");
	}
}
