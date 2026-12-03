// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.jwk.ImmutableJwk;
import com.github.tacplusdev.kernel.model.chassis.key.ImmutableKey;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import javax.annotation.Nullable;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Trace tokens and the trace roles (kernel#113; tacplus-dev/tacplus#265).
 *
 * <p>A trace token is a kernel-signed capability for one trace: a compact JWS
 * signed with kernel's EdDSA key, header {@code {alg, kid}}, payload exactly
 * {@code aud} ({@value #AUDIENCE}), {@code trace_id}, {@code scope} (a tid, or
 * {@value #PLATFORM}), {@code requester} (the compact subject), {@code iat} and
 * {@code exp} (at most {@value #LIFETIME_SECONDS} s later, no renewal). Nothing
 * else: with no {@code iss}, {@code sub} or {@code namespace} no verifier of
 * access tokens takes one for an identity, and it stays under
 * {@value #MAX_ENCODED_LENGTH} bytes. Services verify it against kernel's JWKS.
 *
 * <p>Attaching a request needs the token only. Watching needs the token and a
 * trace role covering its scope ({@code Config.trace_roles}): the tenant role
 * within the watcher's own tenant, the platform role across tenants. Every
 * watch, allowed or refused, is audited here, on this class's logger: who,
 * which trace and when. The trace is named by a fingerprint of its id, never
 * the id, which stays out of every log.
 */
final class TraceTokens {

	private static final Logger logger = LoggerFactory.getLogger(TraceTokens.class);

	/** The {@code aud} of every trace token. */
	static final String AUDIENCE = "trace";

	/** The scope of a platform trace: every tenant's hops. */
	static final String PLATFORM = "platform";

	/** A trace token's lifetime, its {@code exp} after its {@code iat}: the hard cap. */
	static final long LIFETIME_SECONDS = 3600;

	/** The target an encoded trace token stays under. */
	static final int MAX_ENCODED_LENGTH = 512;

	static final String CLAIM_AUD = "aud";
	static final String CLAIM_TRACE_ID = "trace_id";
	static final String CLAIM_SCOPE = "scope";
	static final String CLAIM_REQUESTER = "requester";
	static final String CLAIM_IAT = "iat";
	static final String CLAIM_EXP = "exp";

	/** The payload's claims: exactly these. */
	static final Set<String> CLAIMS = Set.of(CLAIM_AUD, CLAIM_TRACE_ID, CLAIM_SCOPE, CLAIM_REQUESTER,
			CLAIM_IAT, CLAIM_EXP);

	/** The header's members: exactly these. */
	static final Set<String> HEADER = Set.of("alg", "kid");

	private static final String ALG = "EdDSA";

	/** Clock skew allowed on {@code iat}, as on every kernel token. */
	private static final long CLOCK_SKEW_SECONDS = 60;

	/** The roles when {@code Config.trace_roles} is unset: the Skipper and the Admiral. */
	static final Kernel.TraceRoles DEFAULT_ROLES = Kernel.TraceRoles.newBuilder()
			.addTenantServices("skipper")
			.addPlatformServices("admiral")
			.build();

	/** A verified trace token's claims. */
	record Claims(String traceId, String scope, String requester, long iat, long exp) {
	}

	private final KeyRotator keyRotator;
	private final Supplier<List<JwkOuterClass.Jwk>> verifyingKeys;
	private final ConfigMap configMap;
	private final LongSupplier clock;
	private volatile Kernel.TraceRoles roles = DEFAULT_ROLES;

	TraceTokens(KeyRotator keyRotator, Supplier<List<JwkOuterClass.Jwk>> verifyingKeys, ConfigMap configMap,
			LongSupplier clock) {
		this.keyRotator = keyRotator;
		this.verifyingKeys = verifyingKeys;
		this.configMap = configMap;
		this.clock = clock;
	}

	/** Sets {@code Config.trace_roles}; null is unset, {@link #DEFAULT_ROLES}. */
	void setRoles(@Nullable Kernel.TraceRoles roles) {
		this.roles = roles != null ? roles : DEFAULT_ROLES;
	}

	// ---- Issuing -------------------------------------------------------------

	/**
	 * A trace token for {@code requestedScope}, asked for by the caller whose
	 * verified claims are {@code callerSubject} and {@code callerTid}: its own
	 * tenant's for anyone in one (empty or its own tid), another tenant's or
	 * {@value #PLATFORM} for the platform role only.
	 */
	Kernel.TraceTokenResponse issue(String callerSubject, String callerTid, String requestedScope)
			throws ProtoException {
		String requester = compactSubject(callerSubject);
		String scope;
		if (requestedScope.isEmpty() || requestedScope.equals(callerTid)) {
			if (callerTid.isEmpty()) {
				throw new ProtoException(ProtoException.FAILED_PRECONDITION,
						"the caller is in no tenant: a trace token's scope must be named");
			}
			scope = callerTid;
		} else {
			if (!holdsPlatformRole(requester)) {
				logger.info("audit: trace token refused: requester={} scope={}: no platform trace role",
						requester, requestedScope);
				throw new ProtoException(ProtoException.PERMISSION_DENIED,
						"a trace token for another tenant, or the platform, needs the platform trace role");
			}
			if (!PLATFORM.equals(requestedScope) && !isLiveTid(requestedScope)) {
				throw new ProtoException(ProtoException.INVALID_ARGUMENT,
						"scope names no tenant: a tid or \"" + PLATFORM + "\"");
			}
			scope = requestedScope;
		}

		long iat = clock.getAsLong();
		long exp = iat + LIFETIME_SECONDS;
		String traceId = TraceIds.draw();
		String token = sign(new Claims(traceId, scope, requester, iat, exp));
		logger.info("audit: trace token: requester={} scope={} trace={} exp={}",
				requester, scope, fingerprint(traceId), exp);
		return Kernel.TraceTokenResponse.newBuilder()
				.setTraceToken(token)
				.setTraceId(traceId)
				.setScope(scope)
				.setExp(exp)
				.build();
	}

	private String sign(Claims claims) throws ProtoException {
		ImmutableKey key = keyRotator.reserve(KeyRotator.SigAlg.ED25519, claims.exp());
		if (key == null) {
			throw new ProtoException(ProtoException.UNAVAILABLE, "no active signing key");
		}
		JsonObject header = new JsonObject();
		header.addProperty("alg", ALG);
		header.addProperty("kid", key.getProto().getId());
		JsonObject payload = new JsonObject();
		payload.addProperty(CLAIM_AUD, AUDIENCE);
		payload.addProperty(CLAIM_TRACE_ID, claims.traceId());
		payload.addProperty(CLAIM_SCOPE, claims.scope());
		payload.addProperty(CLAIM_REQUESTER, claims.requester());
		payload.addProperty(CLAIM_IAT, claims.iat());
		payload.addProperty(CLAIM_EXP, claims.exp());
		String signingInput = base64(header.toString()) + "." + base64(payload.toString());
		String token;
		try {
			Signature ed = Signature.getInstance("Ed25519", new BouncyCastleProvider());
			ed.initSign(key.getPrivateKey());
			ed.update(signingInput.getBytes(StandardCharsets.UTF_8));
			token = signingInput + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(ed.sign());
		} catch (Exception e) {
			throw new ProtoException(ProtoException.INTERNAL, "failed to sign trace token: " + e.getMessage());
		}
		if (token.length() > MAX_ENCODED_LENGTH) {
			throw new ProtoException(ProtoException.FAILED_PRECONDITION,
					"the requester's subject is too long for a trace token");
		}
		return token;
	}

	// ---- Verifying -----------------------------------------------------------

	/**
	 * The claims of {@code token} if it is a live trace token kernel signed;
	 * UNAUTHENTICATED otherwise, the reason named and the token never echoed.
	 */
	Claims verify(String token) throws ProtoException {
		String[] parts = token.split("\\.", -1);
		if (parts.length != 3) {
			throw refused("not a compact JWS");
		}
		JsonObject header = json(parts[0]);
		JsonObject payload = json(parts[1]);
		if (header == null || payload == null || !header.keySet().equals(HEADER)
				|| !payload.keySet().equals(CLAIMS)) {
			throw refused("not a trace token");
		}
		if (!ALG.equals(string(header, "alg"))) {
			throw refused("not signed with " + ALG);
		}
		String kid = string(header, "kid");
		JwkOuterClass.Jwk jwk = null;
		for (JwkOuterClass.Jwk candidate : verifyingKeys.get()) {
			if (candidate.getKid().equals(kid)) {
				jwk = candidate;
				break;
			}
		}
		if (jwk == null) {
			throw refused("signed with an unknown key");
		}
		boolean valid;
		try {
			ImmutableJwk verifying = ImmutableJwk.from(jwk);
			Signature ed = Signature.getInstance("Ed25519", new BouncyCastleProvider());
			ed.initVerify(verifying.getPublicKey());
			ed.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8));
			valid = verifying.getAcceptedAlgs().contains(ALG) && ed.verify(Base64.getUrlDecoder().decode(parts[2]));
		} catch (Exception e) {
			valid = false;
		}
		if (!valid) {
			throw refused("bad signature");
		}

		Claims claims;
		try {
			claims = new Claims(string(payload, CLAIM_TRACE_ID), string(payload, CLAIM_SCOPE),
					string(payload, CLAIM_REQUESTER), payload.get(CLAIM_IAT).getAsLong(),
					payload.get(CLAIM_EXP).getAsLong());
		} catch (RuntimeException e) {
			throw refused("malformed claims");
		}
		if (!AUDIENCE.equals(string(payload, CLAIM_AUD))) {
			throw refused("aud is not " + AUDIENCE);
		}
		if (TraceIds.refusal(claims.traceId()) != null) {
			throw refused("trace_id: " + TraceIds.refusal(claims.traceId()));
		}
		if (!PLATFORM.equals(claims.scope()) && !TenantIds.isWellFormed(claims.scope())) {
			throw refused("scope is neither a tid nor " + PLATFORM);
		}
		long now = clock.getAsLong();
		if (claims.exp() - claims.iat() > LIFETIME_SECONDS || claims.iat() > now + CLOCK_SKEW_SECONDS) {
			throw refused("lifetime exceeds " + LIFETIME_SECONDS + "s");
		}
		if (now >= claims.exp()) {
			throw refused("expired");
		}
		return claims;
	}

	// ---- Watching ------------------------------------------------------------

	/**
	 * Eventbus's check before a WatchTrace: the token verifies and
	 * {@code watcher} (a verified sub claim; {@code watcherTid} its tid claim)
	 * holds a trace role covering its scope. Audited, allowed or refused.
	 */
	Kernel.AuthorizeTraceWatchResponse authorizeWatch(String traceToken, String watcher, String watcherTid)
			throws ProtoException {
		String who = compactSubject(watcher);
		Claims claims;
		try {
			claims = verify(traceToken);
		} catch (ProtoException e) {
			logger.info("audit: trace watch refused: watcher={} tid={}: {}", who, watcherTid, e.getMessage());
			throw e;
		}
		String role = roleOf(who, watcherTid, claims);
		if (role == null) {
			logger.info("audit: trace watch refused: watcher={} tid={} scope={} requester={} trace={}: no trace role",
					who, watcherTid, claims.scope(), claims.requester(), fingerprint(claims.traceId()));
			throw new ProtoException(ProtoException.PERMISSION_DENIED,
					"watching this trace needs a trace role covering its scope");
		}
		logger.info("audit: trace watch: watcher={} tid={} role={} scope={} requester={} trace={} exp={}",
				who, watcherTid, role, claims.scope(), claims.requester(), fingerprint(claims.traceId()),
				claims.exp());
		return Kernel.AuthorizeTraceWatchResponse.newBuilder()
				.setTraceId(claims.traceId())
				.setScope(claims.scope())
				.setRequester(claims.requester())
				.setExp(claims.exp())
				.setRole(role)
				.build();
	}

	/** The role {@code watcher} watches {@code claims}' trace under, or null for none. */
	@Nullable
	private String roleOf(String watcher, String watcherTid, Claims claims) {
		if (holdsPlatformRole(watcher)) {
			return "platform";
		}
		if (PLATFORM.equals(claims.scope()) || !claims.scope().equals(watcherTid)) {
			return null;
		}
		String[] path = watcher.split("/", -1);
		if (path.length == 5 && path[0].isEmpty() && path[1].equals("tenants") && path[3].equals("services")
				&& roles.getTenantServicesList().contains(path[4])) {
			return "tenant";
		}
		if (roles.getRequesterMayWatch() && watcher.equals(claims.requester())) {
			return "requester";
		}
		return null;
	}

	/** True when {@code subject} (compact) is a /system service holding the platform role. */
	private boolean holdsPlatformRole(String subject) {
		String[] path = subject.split("/", -1);
		return path.length == 4 && path[0].isEmpty() && path[1].equals(SpiffeIds.SYSTEM_NAMESPACE.substring(1))
				&& path[2].equals("services") && roles.getPlatformServicesList().contains(path[3]);
	}

	private boolean isLiveTid(String tid) throws ProtoException {
		if (!TenantIds.isWellFormed(tid)) {
			return false;
		}
		Kernel.TenantIdRow row = configMap.getTenantIds(tid);
		return !row.getTid().isEmpty() && row.getTombstonedAtMs() == 0;
	}

	// ---- Helpers -------------------------------------------------------------

	/**
	 * The compact subject: a SPIFFE URI's path, {@code spiffe://<trust domain>}
	 * left off ({@code /users/<xid>}, {@code /tenants/<tid>/services/<svc>}).
	 * A subject already a path is itself.
	 */
	static String compactSubject(String subject) throws ProtoException {
		if (SpiffeIds.isSpiffeUri(subject)) {
			int path = subject.indexOf('/', "spiffe://".length());
			if (path > 0) {
				return subject.substring(path);
			}
		} else if (subject.startsWith("/")) {
			return subject;
		}
		throw new ProtoException(ProtoException.UNAUTHENTICATED, "the caller has no subject");
	}

	/**
	 * What the audit names a trace by: the first 16 hex characters of the
	 * SHA-256 of its id. Whoever holds the id can match it; the log cannot be
	 * read back into one.
	 */
	static String fingerprint(String traceId) {
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256").digest(traceId.getBytes(StandardCharsets.UTF_8));
			return HexFormat.of().formatHex(digest).substring(0, 16);
		} catch (Exception e) {
			throw new IllegalStateException("SHA-256 unavailable", e);
		}
	}

	private static String base64(String json) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
	}

	@Nullable
	private static JsonObject json(String part) {
		try {
			JsonElement e = JsonParser.parseString(new String(Base64.getUrlDecoder().decode(part),
					StandardCharsets.UTF_8));
			return e.isJsonObject() ? e.getAsJsonObject() : null;
		} catch (RuntimeException e) {
			return null;
		}
	}

	private static String string(JsonObject obj, String member) {
		JsonElement e = obj.get(member);
		return e != null && e.isJsonPrimitive() && e.getAsJsonPrimitive().isString() ? e.getAsString() : "";
	}

	private static ProtoException refused(String reason) {
		return new ProtoException(ProtoException.UNAUTHENTICATED, "trace token refused: " + reason);
	}
}
