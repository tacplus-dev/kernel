// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.jwk.ImmutableJwk;
import com.github.tacplusdev.kernel.model.chassis.memberport.MemberPort;
import com.github.tacplusdev.kernel.model.chassis.x509.ImmutableCertChain;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;

import java.security.cert.X509Certificate;
import java.util.Map;
import java.util.function.Supplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * KernelMemberPort builds kernel's own member port (kernel#42, tacplus#1222):
 * the generated {@link MemberPort}, which kernel's ServiceManager does not own
 * (kernel has no auto_tls: it is the certificate authority), constructed here
 * from what kernel's bootstrap already holds. The FencedLock's Raft traffic is
 * its only use today (fencedlock.MemberPortRpcType).
 *
 * <ul>
 * <li>service label {@code kernel}, the fleet's trust domain and trust bundle
 * ({@code trusted_cas}): a peer's serving certificate must chain to the bundle
 * and name {@code spiffe://<td>/system/services/kernel}, as kernel's own gRPC
 * certificate ({@code Config.tls}) does;</li>
 * <li>its token: a {@code member:kernel} service token kernel mints for itself
 * in process, fresh on every call, living
 * {@link IdentityServiceImpl#MEMBER_TOKEN_MAX_TTL_SECONDS} (the port calls
 * again when a session opens and when it rotates, at 75% of the lifetime, and
 * needs a token that ends later than the current one);</li>
 * <li>its verifying keys: kernel's own JWKS, by kid;</li>
 * <li>its serving certificate: {@code Config.tls}, read on every handshake.</li>
 * </ul>
 */
final class KernelMemberPort {
	private static final Logger logger = LoggerFactory.getLogger(KernelMemberPort.class);

	/** Kernel's service label: the member port admits only kernel members. */
	static final String SERVICE_LABEL = "kernel";

	private KernelMemberPort() {
	}

	/**
	 * create constructs the member port. Nothing listens until the FencedLock's
	 * Raft server starts it on {@code Config.member_listener}.
	 *
	 * @param cfg          kernel's config: trusted_cas and the serving certificate (tls)
	 * @param trustDomain  the fleet's SPIFFE trust domain
	 * @param minter       this kernel's member:kernel token (see {@link #tokenSource})
	 * @param keysByKid    kernel's verifying keys by kid
	 */
	static MemberPort create(Kernel.Config cfg, String trustDomain, MemberPort.TokenSource minter,
			Supplier<Map<String, JwkOuterClass.Jwk>> keysByKid) throws Exception {
		return new MemberPort(
				SERVICE_LABEL,
				trustDomain,
				MemberPort.certificates(cfg.getTrustedCasList()),
				minter,
				jwkLookup(keysByKid),
				() -> servingCert(cfg));
	}

	/** tokenSource mints this kernel's member:kernel token, fresh on every call. */
	static MemberPort.TokenSource tokenSource(KeyRotator keyRotator, String tokenIssuer, Supplier<String> trustDomain) {
		final String audience = MemberPort.audienceFor(SERVICE_LABEL);
		return () -> ClusterServer.mintSelfToken(keyRotator, tokenIssuer, audience, trustDomain,
				IdentityServiceImpl.MEMBER_TOKEN_MAX_TTL_SECONDS);
	}

	/** jwkLookup serves a verifying key by kid, or null when kernel has none by that kid. */
	static MemberPort.JwkLookup jwkLookup(Supplier<Map<String, JwkOuterClass.Jwk>> keysByKid) {
		return kid -> {
			final JwkOuterClass.Jwk jwk = keysByKid.get().get(kid);
			if (jwk == null) {
				return null;
			}
			try {
				return ImmutableJwk.from(jwk);
			} catch (Exception e) {
				logger.warn("member port: verifying key {} is not usable: {}", kid, e.getMessage());
				return null;
			}
		};
	}

	/**
	 * servingCert is kernel's gRPC certificate and key, the chain in order. A
	 * certificate that does not decode serves nothing: the handshake fails, it
	 * never falls back to plaintext.
	 */
	static MemberPort.Material servingCert(Kernel.Config cfg) {
		try {
			final X509Certificate[] chain = MemberPort.certificates(cfg.getTls().getChainList())
					.toArray(new X509Certificate[0]);
			return new MemberPort.Material(chain, ImmutableCertChain.from(cfg.getTls()).getEffectiveKey());
		} catch (Exception e) {
			logger.error("member port: kernel's serving certificate (Config.tls) does not decode: {}", e.getMessage());
			return null;
		}
	}
}
