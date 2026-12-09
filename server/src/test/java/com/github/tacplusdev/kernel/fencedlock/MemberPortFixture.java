// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.fencedlock;

import com.github.tacplusdev.kernel.cluster.KeyRotator;
import com.github.tacplusdev.kernel.model.chassis.jwk.ImmutableJwk;
import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.chassis.memberport.MemberPort;
import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.chassis.x509.ImmutableCertChain;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.key.KeyOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.x509.X509;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * MemberPortFixture is a small fleet for kernel member-port tests: a test CA
 * that issues each kernel a serving certificate naming
 * {@code spiffe://test.local/system/services/kernel}, one shared ED25519
 * signing key whose JWK every port's lookup serves (kernel's JWKS), and token
 * sources that mint {@code member:kernel} service tokens with it, or anything
 * else a refusal test needs.
 */
public final class MemberPortFixture implements AutoCloseable {

	public static final String TRUST_DOMAIN = "test.local";
	public static final String KERNEL_ID = Spiffe.serviceSpiffeId(TRUST_DOMAIN, "", "kernel");
	public static final String KERNEL_AUDIENCE = MemberPort.audienceFor("kernel");

	private final ImmutableCertChain ca;
	private final List<JwkOuterClass.Jwk> verifying = new CopyOnWriteArrayList<>();
	private final KeyRotator keys;
	/** A second signer whose key no port knows. */
	private final KeyRotator strangerKeys;
	/** Tokens minted, by every source of this fixture. */
	public final AtomicInteger mints = new AtomicInteger();

	public MemberPortFixture() throws Exception {
		this.ca = selfSignedCa("kernel-test-ca");
		this.keys = new KeyRotator(3600, 86_400, verifying::add,
				kid -> verifying.removeIf(j -> j.getKid().equals(kid)), () -> verifying, null);
		this.keys.start();
		final List<JwkOuterClass.Jwk> unknown = new CopyOnWriteArrayList<>();
		this.strangerKeys = new KeyRotator(3600, 86_400, unknown::add,
				kid -> unknown.removeIf(j -> j.getKid().equals(kid)), () -> unknown, null);
		this.strangerKeys.start();
	}

	/** The fleet trust bundle: the test CA. */
	public List<X509.X509Cert> trustedCas() {
		return List.of(ca.getProto().getChain(0));
	}

	public List<X509Certificate> trustedCertificates() throws Exception {
		return MemberPort.certificates(trustedCas());
	}

	/** The JWKS lookup every kernel's port serves: the shared signing key. */
	public MemberPort.JwkLookup jwks() {
		return kid -> {
			for (JwkOuterClass.Jwk j : verifying) {
				if (j.getKid().equals(kid)) {
					try {
						return ImmutableJwk.from(j);
					} catch (Exception e) {
						return null;
					}
				}
			}
			return null;
		};
	}

	/** The verifying keys, by kid, as kernel's JWK view serves them. */
	public java.util.Map<String, JwkOuterClass.Jwk> keysByKid() {
		final java.util.Map<String, JwkOuterClass.Jwk> m = new java.util.LinkedHashMap<>();
		for (JwkOuterClass.Jwk j : verifying) {
			m.put(j.getKid(), j);
		}
		return m;
	}

	/** The shared ED25519 signing key and its JWKS: production's KeyRotator. */
	public KeyRotator keyRotator() {
		return keys;
	}

	/** kernelTokens mints a fresh member:kernel token for kernel on every call. */
	public MemberPort.TokenSource kernelTokens(long ttlSeconds) {
		return tokens(KERNEL_ID, KERNEL_AUDIENCE, ttlSeconds, false);
	}

	/**
	 * tokens mints a fresh service token for {@code subject} and
	 * {@code audience} on every call, signed by the shared key, or by a key no
	 * port knows when {@code stranger}.
	 */
	public MemberPort.TokenSource tokens(String subject, String audience, long ttlSeconds, boolean stranger) {
		return () -> {
			mints.incrementAndGet();
			final long now = Instant.now().getEpochSecond();
			final long exp = now + ttlSeconds;
			final KeyRotator signer = stranger ? strangerKeys : keys;
			final ImmutableKey key = signer.reserve(KeyRotator.SigAlg.ED25519, exp);
			final TokenWrapper t = TokenWrapper.create()
					.setIssuer("kernel-test")
					.setSubject(subject)
					.setAudience(audience)
					.setIssuedAt(now)
					.setExpiration(exp)
					.setJTI(UUID.randomUUID().toString());
			t.setSubType("service");
			t.setTokenUse("service");
			t.setPrincipal(subject);
			t.setNamespace(Spiffe.namespaceFromSpiffe(subject));
			t.sign(key);
			return t.getBase64();
		};
	}

	/** servingChain is a leaf the test CA issues, naming {@code spiffeUri}, with its key. */
	public X509.X509CertChain servingChain(String spiffeUri) throws Exception {
		return servingChain(ca, spiffeUri);
	}

	/** servingChainFromAnotherCa is a leaf naming {@code spiffeUri} from a CA outside the bundle. */
	public X509.X509CertChain servingChainFromAnotherCa(String spiffeUri) throws Exception {
		return servingChain(selfSignedCa("stranger-ca"), spiffeUri);
	}

	/** servingCert serves {@code chain} the way kernel serves Config.tls. */
	public static MemberPort.ServingCert servingCert(X509.X509CertChain chain) throws Exception {
		final X509Certificate[] certs = MemberPort.certificates(chain.getChainList()).toArray(new X509Certificate[0]);
		final java.security.PrivateKey key = ImmutableCertChain.from(chain).getEffectiveKey();
		return () -> new MemberPort.Material(certs, key);
	}

	/** kernelPort is a kernel's member port: its own certificate, member:kernel tokens. */
	public MemberPort kernelPort(long tokenTtlSeconds) throws Exception {
		return port(servingChain(KERNEL_ID), kernelTokens(tokenTtlSeconds));
	}

	/** port is a kernel-labelled member port with the given certificate and token source. */
	public MemberPort port(X509.X509CertChain serving, MemberPort.TokenSource minter) throws Exception {
		return new MemberPort("kernel", TRUST_DOMAIN, trustedCertificates(), minter, jwks(), servingCert(serving));
	}

	@Override
	public void close() {
		keys.stop();
		strangerKeys.stop();
	}

	private static X509.X509CertChain servingChain(ImmutableCertChain issuer, String spiffeUri) throws Exception {
		final KeyPair kp = ecKeyPair();
		final X509.X509Cert leaf = issuer.sign(X509.X509CertRequest.newBuilder()
				.setKey(KeyOuterClass.PublicKey.newBuilder()
						.setId("leaf-" + UUID.randomUUID())
						.setBase64(Base64.getUrlEncoder().withoutPadding().encodeToString(kp.getPublic().getEncoded())))
				.setExp(Instant.now().plusSeconds(86_400).getEpochSecond())
				.setIssuer("kernel-test-ca")
				.setKeyUsage(X509.X509KeyUsage.X509_KEY_USAGE_DIGITAL_SIGNATURE)
				.addExtKeyUsage(X509.X509ExtKeyUsage.X509_EXT_KEY_USAGE_SERVER_AUTH)
				.addDnsNames("localhost")
				.addUriSans(spiffeUri)
				.build());
		return X509.X509CertChain.newBuilder()
				.setId("leaf")
				.setKey(keyProto("leaf", kp))
				.addChain(leaf)
				.build();
	}

	/**
	 * A test CA: a self-signed root signs an intermediate marked as a CA, which
	 * is the trust anchor and the issuer (selfSign sets no basic constraints,
	 * and PKIX refuses an anchor that is not a CA).
	 */
	private static ImmutableCertChain selfSignedCa(String name) throws Exception {
		final ImmutableKey rootKey = ImmutableKey.from(keyProto(name + "-root", ecKeyPair()));
		final X509.X509Cert rootCert = ImmutableCertChain.forSelfSigning(rootKey).selfSign(
				name + "-root",
				Instant.now().plusSeconds(86_400).getEpochSecond(),
				X509.X509KeyUsage.X509_KEY_USAGE_CERT_SIGN,
				List.of());
		final ImmutableCertChain root = ImmutableCertChain.from(X509.X509CertChain.newBuilder()
				.setId(name + "-root")
				.setKey(rootKey.getProto())
				.addChain(rootCert)
				.build());
		final KeyPair kp = ecKeyPair();
		final X509.X509Cert caCert = root.sign(X509.X509CertRequest.newBuilder()
				.setKey(KeyOuterClass.PublicKey.newBuilder()
						.setId(name)
						.setBase64(Base64.getUrlEncoder().withoutPadding().encodeToString(kp.getPublic().getEncoded())))
				.setExp(Instant.now().plusSeconds(86_400).getEpochSecond())
				.setIssuer(name)
				.setKeyUsage(X509.X509KeyUsage.X509_KEY_USAGE_CERT_SIGN)
				.setIsCa(true)
				.setPathLenConstraint(0)
				.build());
		return ImmutableCertChain.from(X509.X509CertChain.newBuilder()
				.setId(name)
				.setKey(keyProto(name, kp))
				.addChain(caCert)
				.build());
	}

	private static KeyPair ecKeyPair() throws Exception {
		final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp384r1"));
		return generator.generateKeyPair();
	}

	private static KeyOuterClass.Key keyProto(String id, KeyPair keyPair) {
		final String pem = "-----BEGIN PRIVATE KEY-----\n"
				+ Base64.getMimeEncoder(64, "\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII))
						.encodeToString(keyPair.getPrivate().getEncoded())
				+ "\n-----END PRIVATE KEY-----\n";
		return KeyOuterClass.Key.newBuilder()
				.setId(id)
				.setBase64(Base64.getUrlEncoder().withoutPadding()
						.encodeToString(pem.getBytes(java.nio.charset.StandardCharsets.US_ASCII)))
				.build();
	}
}
