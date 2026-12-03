// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.token.TokenWrapper;
import com.github.tacplusdev.kernel.model.types.generated.services.Services;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.tokenrequest.Tokenrequest;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.WorkloadMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The remote-site audience (kernel#112, for tacplus#204): {@code remote:<site>:<svc>}
 * is what a generated remote S2S client presents to a peer service at another
 * site. Kernel mints it with {@code MintExternalServiceToken} alone, for a
 * delegate whose {@code external_audiences} list it, as an ES256 token stamped
 * {@code sub_type: service} that the far site verifies against this site's
 * published JWKS and its {@code iss}. {@code MintToken} never mints it, not even
 * for a delegate authorized for every service.
 */
class RemoteSiteAudienceTest {

	private static final String TRUST_DOMAIN = "test.schematic.io";
	private static final String ISSUER = "https://kernel.test";
	private static final String REDO = "spiffe://" + TRUST_DOMAIN + "/system/services/redo";
	private static final String REMOTE_REDO = "remote:siteb:redo";

	private final List<JwkOuterClass.Jwk> verifyingKeys = new CopyOnWriteArrayList<>();
	private final List<Kernel.Delegate> delegates = new CopyOnWriteArrayList<>();
	private KeyRotator keyRotator;
	private IdentityServiceImpl svc;

	@BeforeEach
	void setUp() {
		keyRotator = new KeyRotator(3600, 86_400,
				verifyingKeys::add,
				kid -> verifyingKeys.removeIf(j -> j.getKid().equals(kid)),
				() -> verifyingKeys,
				null);
		keyRotator.start();
		delegates.add(Kernel.Delegate.newBuilder()
				.setName("redo")
				.addAuthorizedServices(Services.ServiceName.SERVICE_NAME_ANY)
				.addExternalAudiences(REMOTE_REDO)
				.build());

		svc = new IdentityServiceImpl(
				3600, 900, 86_400, 86_400, 86_400,
				keyRotator,
				() -> verifyingKeys,
				() -> delegates,
				List::of,        // grants
				null,            // grantsWriter
				null,            // serviceEntitlements
				null,            // signingCa
				name -> null,    // serviceCaReader
				(name, chain) -> { }, // serviceCaWriter
				() -> TRUST_DOMAIN,
				ISSUER,
				null,            // opaEvalClient: no path here calls OPA
				null,            // proxyPolicyOpaClient
				new ConfigMap(new InMemoryManager()),
				new WorkloadMap(new InMemoryManager()),
				new PrincipalMap(new InMemoryManager()),
				null,            // writeIdentitySnapshot
				null,            // kubernetesTokenVerifier
				null,            // kubernetesTokenAudience
				null);           // webauthnRelyingParty
	}

	@AfterEach
	void tearDown() {
		keyRotator.stop();
	}

	// ---- MintExternalServiceToken: listed, minted ---------------------------

	@Test
	void aListedRemoteAudienceIsMintedAsTheServicesOwnEs256Token() throws Exception {
		long now = Instant.now().getEpochSecond();

		TokenWrapper token = mintExternal(serviceAccess(REDO), REMOTE_REDO);

		assertEquals(REMOTE_REDO, token.getAudience());
		assertEquals(ISSUER, token.getIssuer());
		assertEquals(REDO, token.getSubject());
		assertEquals(IdentityServiceImpl.SUB_TYPE_SERVICE, token.getSubType());
		assertEquals("external", token.getTokenUse());
		assertEquals("/system", token.getNamespace());
		assertEquals("ES256", token.getAlg());
		assertTrue(token.getExpiration() <= now + IdentityServiceImpl.EXTERNAL_SERVICE_TOKEN_MAX_TTL_SECONDS + 5);
	}

	/**
	 * The far site verifies against this site's published JWKS: the gateway's
	 * {@code /.well-known/jwks.json} serves kernel's {@code verifying_keys}, so the
	 * key that signed the token is in that set and verifies it.
	 */
	@Test
	void theSigningKeyIsInThePublishedVerifyingKeys() throws Exception {
		TokenWrapper token = mintExternal(serviceAccess(REDO), REMOTE_REDO);

		JwkOuterClass.Jwk published = verifyingKeys.stream()
				.filter(j -> j.getKid().equals(token.getKid()))
				.findFirst()
				.orElseThrow(() -> new AssertionError("signing key " + token.getKid() + " is not published"));
		TokenWrapper.parse(token.getBase64())
				.verify(com.github.tacplusdev.kernel.model.chassis.jwk.ImmutableJwk.from(published));
	}

	// ---- MintExternalServiceToken: unlisted, refused ------------------------

	@Test
	void anUnlistedRemoteAudienceIsRefused() {
		String access = serviceAccess(REDO);

		for (String aud : List.of(
				"remote:sitec:redo",
				"remote:siteb:llmproxy",
				"remote:siteb:redo/",
				"remote:siteb",
				"remote:")) {
			assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> mintExternal(access, aud)), aud);
		}
	}

	@Test
	void anotherServiceCannotMintARemoteAudienceItDoesNotList() {
		delegates.add(Kernel.Delegate.newBuilder().setName("argus").build());

		assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> mintExternal(
				serviceAccess("spiffe://" + TRUST_DOMAIN + "/system/services/argus"), REMOTE_REDO)));
	}

	// ---- MintToken: never ---------------------------------------------------

	/** SERVICE_NAME_ANY does not reach a remote-site audience. */
	@Test
	void mintTokenRefusesARemoteAudienceEvenToADelegateAuthorizedForAny() {
		String access = serviceAccess(REDO);

		assertEquals("opa", mintToken(access, "opa").getAudience()); // the delegate mints otherwise
		assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> mintToken(access, REMOTE_REDO)));
		assertEquals(ProtoException.PERMISSION_DENIED, codeOf(() -> mintToken(access, "remote:sitec:opa")));
	}

	@Test
	void mintTokenRefusesARemoteAudienceInServiceAuds() {
		ProtoException e = assertThrows(ProtoException.class, () -> svc.mintToken(null,
				Tokenrequest.TokenMintRequest.newBuilder()
						.setInputToken(serviceAccess(REDO))
						.addServiceAuds("opa")
						.addServiceAuds(REMOTE_REDO)
						.build()));

		assertEquals(ProtoException.PERMISSION_DENIED, e.getCode());
	}

	@Test
	void mintServiceTokenRefusesARemoteAudience() {
		ProtoException e = assertThrows(ProtoException.class, () -> svc.mintServiceToken(null,
				Tokenrequest.MintServiceTokenRequest.newBuilder()
						.setInputToken(serviceAccess(REDO))
						.setAud(REMOTE_REDO)
						.build()));

		assertEquals(ProtoException.PERMISSION_DENIED, e.getCode());
	}

	// ---- fixture -----------------------------------------------------------

	private TokenWrapper mintExternal(String inputToken, String aud) throws ProtoException {
		return TokenWrapper.from(svc.mintExternalServiceToken(null,
				Tokenrequest.MintExternalServiceTokenRequest.newBuilder()
						.setInputToken(inputToken)
						.setAud(aud)
						.build()).getAccessToken());
	}

	private TokenWrapper mintToken(String inputToken, String aud) throws ProtoException {
		return TokenWrapper.from(svc.mintToken(null, Tokenrequest.TokenMintRequest.newBuilder()
				.setInputToken(inputToken)
				.setAud(aud)
				.build()).getAccessToken());
	}

	/** A kernel-signed service access token for kernel's own audience, an hour long. */
	private String serviceAccess(String subject) {
		long now = Instant.now().getEpochSecond();
		TokenWrapper t = TokenWrapper.create()
				.setIssuer(ISSUER)
				.setSubject(subject)
				.setAudience(Kernel.getDescriptor().getPackage())
				.setIssuedAt(now)
				.setExpiration(now + 3600)
				.setJTI(UUID.randomUUID().toString());
		t.setNamespace("/system");
		t.setSubType(IdentityServiceImpl.SUB_TYPE_SERVICE);
		t.setTokenUse("access");
		t.sign(keyRotator.getActiveSigningKey(KeyRotator.SigAlg.ED25519));
		return t.getBase64();
	}

	@FunctionalInterface
	private interface Call {
		Object call() throws Exception;
	}

	private static int codeOf(Call call) {
		return assertThrows(ProtoException.class, call::call).getCode();
	}
}
