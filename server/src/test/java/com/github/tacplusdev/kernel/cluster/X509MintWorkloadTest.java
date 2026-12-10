// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.x509.ImmutableCert;
import com.github.tacplusdev.kernel.model.chassis.x509.ImmutableCertChain;
import com.github.tacplusdev.kernel.model.types.sys.key.KeyOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.x509.X509;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A coop pigeon is a workload under its parent service. X509Mint keyed the intermediate CA by the
 * full workload path, so the intermediate CN {@code <service>/workloads/pigeon-<run id> Intermediate CA}
 * exceeded RFC 5280's ub-common-name limit of 64 characters. BouncyCastle refused it and X509Mint
 * answered INTERNAL "failed to build certificate" (seatrials 18832114548).
 */
class X509MintWorkloadTest {
	private static final String SERVICE_ID = "spiffe://local.dev/tenants/t1/services/tenantecho";
	private static final String WORKLOAD_ID = SERVICE_ID + "/workloads/pigeon-01jexample0runid0abcdefghi";
	private static final int DNS_SAN = 2;
	private static final int URI_SAN = 6;

	private final HashMap<String, X509.X509CertChain> state = new HashMap<>();
	private ImmutableCertChain signingCa;

	@BeforeEach
	void setUp() throws Exception {
		signingCa = signingCa("signing-ca");
	}

	@Test
	void tenantServiceGetsACertificate() throws Exception {
		X509.X509CertChain service = mint(SERVICE_ID, "tenantecho-0");
		X509Certificate leaf = ImmutableCert.from(service.getChain(0)).getX509Certificate();
		assertEquals("CN=tenantecho", leaf.getSubjectX500Principal().getName());
		assertEquals(List.of(SERVICE_ID), sanValues(leaf, URI_SAN));
		assertTrue(sanValues(leaf, DNS_SAN).containsAll(List.of("tenantecho", "*.tenantecho", "tenantecho-0")));
	}

	@Test
	void workloadGetsACertificateUnderItsServiceIntermediate() throws Exception {
		String hostname = "pigeon-01jexample0runid0abcdefghi";
		X509.X509CertChain service = mint(SERVICE_ID, "tenantecho-0");
		X509.X509CertChain workload = mint(WORKLOAD_ID, hostname);
		X509Certificate leaf = ImmutableCert.from(workload.getChain(0)).getX509Certificate();
		X509Certificate intermediate = ImmutableCert.from(workload.getChain(1)).getX509Certificate();

		assertEquals(List.of(WORKLOAD_ID), sanValues(leaf, URI_SAN));
		assertEquals(service.getChain(1).getBase64(), workload.getChain(1).getBase64());
		leaf.verify(intermediate.getPublicKey());
		assertEquals(Set.of("tenantecho"), state.keySet());
		assertFalse(sanValues(leaf, DNS_SAN).contains(hostname));
	}

	@Test
	void workloadAloneCreatesOnlyItsServiceIntermediate() throws Exception {
		X509.X509CertChain workload = mint(WORKLOAD_ID, "pigeon-01jexample0runid0abcdefghi");
		X509Certificate intermediate = ImmutableCert.from(workload.getChain(1)).getX509Certificate();
		assertEquals(Set.of("tenantecho"), state.keySet());
		assertEquals("CN=tenantecho Intermediate CA", intermediate.getSubjectX500Principal().getName());
	}

	@Test
	void anotherServicesWorkloadIsNotUnderThisServiceIntermediate() throws Exception {
		String otherId = "spiffe://local.dev/tenants/t1/services/doppelganger/workloads/pigeon-01jexample0runid0abcdefghi";
		X509.X509CertChain service = mint(SERVICE_ID, "tenantecho-0");
		X509.X509CertChain workload = mint(otherId, "pigeon-01jexample0runid0abcdefghi");
		X509Certificate leaf = ImmutableCert.from(workload.getChain(0)).getX509Certificate();

		assertNotEquals(service.getChain(1).getBase64(), workload.getChain(1).getBase64());
		assertEquals(Set.of("tenantecho", "doppelganger"), state.keySet());
		assertEquals(List.of(otherId), sanValues(leaf, URI_SAN));
	}

	private X509.X509CertChain mint(String spiffeId, String hostname) throws Exception {
		try {
			long now = Instant.now().getEpochSecond();
			X509.X509CertRequest request = X509.X509CertRequest.newBuilder()
					.setKey(publicKeyProto("pod-tls", generateEcKeyPair("secp256r1")))
					.setExp(now + 86_400)
					.addDnsNames(hostname)
					.build();
			return IdentityServiceImpl.signX509MintChain("test-trace", request, spiffeId, signingCa,
					state::get, state::put, now, 7L * 24 * 3600, 24L * 3600, System.nanoTime());
		} catch (Exception e) {
			for (Throwable t = e; t != null; t = t.getCause()) {
				System.out.println("Caused by: " + t.getClass().getName() + ": " + t.getMessage());
			}
			throw e;
		}
	}

	private static List<String> sanValues(X509Certificate leaf, int type) throws CertificateParsingException {
		return leaf.getSubjectAlternativeNames().stream()
				.filter(entry -> Integer.valueOf(type).equals(entry.get(0)))
				.map(entry -> (String) entry.get(1))
				.toList();
	}

	private static KeyOuterClass.PublicKey publicKeyProto(String id, KeyPair keyPair) {
		return KeyOuterClass.PublicKey.newBuilder()
				.setId(id)
				.setBase64(Base64.getUrlEncoder().withoutPadding()
						.encodeToString(keyPair.getPublic().getEncoded()))
				.build();
	}

	private static ImmutableCertChain signingCa(String name) throws Exception {
		ImmutableKey key = ImmutableKey.from(keyProto(name, generateEcKeyPair()));
		X509.X509Cert cert = ImmutableCertChain.forSelfSigning(key).selfSign(
				name,
				Instant.now().plusSeconds(86_400).getEpochSecond(),
				X509.X509KeyUsage.X509_KEY_USAGE_CERT_SIGN,
				List.of());
		return ImmutableCertChain.from(X509.X509CertChain.newBuilder()
				.setId(name)
				.setKey(key.getProto())
				.addChain(cert)
				.build());
	}

	private static KeyPair generateEcKeyPair() throws Exception {
		return generateEcKeyPair("secp384r1");
	}

	private static KeyPair generateEcKeyPair(String curve) throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec(curve));
		return generator.generateKeyPair();
	}

	private static KeyOuterClass.Key keyProto(String id, KeyPair keyPair) {
		String pem = "-----BEGIN PRIVATE KEY-----\n"
				+ Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(keyPair.getPrivate().getEncoded())
				+ "\n-----END PRIVATE KEY-----\n";
		return KeyOuterClass.Key.newBuilder()
				.setId(id)
				.setBase64(Base64.getUrlEncoder().withoutPadding().encodeToString(pem.getBytes()))
				.build();
	}
}
