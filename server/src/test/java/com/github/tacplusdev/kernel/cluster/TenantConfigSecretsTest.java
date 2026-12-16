// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.generated.tenant_config.Helpers;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass.TenantConfig;
import com.github.tacplusdev.kernel.model.types.services.oauth.Oauth.OAuthProvider;
import com.github.tacplusdev.kernel.model.types.services.oauth.Oauth.OAuthTenantConfig;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.google.protobuf.Descriptors.Descriptor;
import com.google.protobuf.Descriptors.FieldDescriptor.JavaType;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TenantConfigSecretsTest {
	private static final String MARKER = "REDACTED";
	private static final String ISSUER = "https://idp.example.com";
	private static final Pattern SECRET_NAME = Pattern.compile(
			"secret|password|passwd|token|private|credential|api_key|apikey", Pattern.CASE_INSENSITIVE);
	private static final Set<String> HANDLED = Set.of("oauth.providers[].client_secret", "oauth.signin_idp_client_secret");
	// Give each reviewed non-secret path a reason here. No other field currently matches.
	private static final Set<String> REVIEWED_NON_SECRETS = Set.of();

	private static OAuthProvider provider(String issuer, String clientId, String secret) {
		return OAuthProvider.newBuilder().setIssuerUrl(issuer).setClientId(clientId).setClientSecret(secret)
				.addAllowedScopes("openid").setName("Corporate sign-in").build();
	}

	private static TenantConfig config(String signinSecret, OAuthProvider... providers) {
		var config = TenantConfig.newBuilder().setOauth(OAuthTenantConfig.newBuilder()
				.setSigninIdpClientSecret(signinSecret).addAllProviders(List.of(providers)));
		config.getStratumBuilder().addSeedMembers("stratum:5001");
		return config.build();
	}

	@Test
	void redactChangesOnlyNonEmptySecrets() {
		var empty = provider(ISSUER, "empty", "");
		var stored = config("signin-secret", provider(ISSUER, "one", "first-secret"), empty,
				provider(ISSUER, "two", "second-secret"));
		var before = stored.toByteArray();

		var view = TenantConfigSecrets.redact(stored);
		assertEquals(Helpers.redactTenantConfig(stored), view);
		assertEquals(MARKER, view.getOauth().getSigninIdpClientSecret());
		assertEquals(MARKER, view.getOauth().getProviders(0).getClientSecret());
		assertEquals(empty, view.getOauth().getProviders(1));
		assertEquals(MARKER, view.getOauth().getProviders(2).getClientSecret());
		assertArrayEquals(before, stored.toByteArray());
		assertEquals(config("", empty), TenantConfigSecrets.redact(config("", empty)));
		assertEquals(TenantConfig.getDefaultInstance(), TenantConfigSecrets.redact(TenantConfig.getDefaultInstance()));
	}

	@Test
	void generatedMarkersAreConsumedBeforeAuthorityAndStorage() {
		var stored = config("signin-secret", provider(ISSUER, "one", "first"), provider(ISSUER, "two", "second"));
		var view = Helpers.redactTenantConfig(stored);
		var resolved = TenantConfigSecrets.resolveMarkers(view, stored);
		assertEquals(TenantConfigAuthority.between(stored, stored), TenantConfigAuthority.between(stored, resolved));
		assertEquals(stored, resolved);
	}

	@Test
	void redactedFlagsRequireTheMarkerNotAnEmptyOrReplacementValue() {
		var stored = config("signin-secret", provider(ISSUER, "one", "first"));
		var view = Helpers.redactTenantConfig(stored);
		for (String value : List.of("", "replacement")) {
			var signin = view.toBuilder();
			signin.getOauthBuilder().setSigninIdpClientSecret(value);
			assertEquals(ProtoException.INVALID_ARGUMENT, assertThrows(ProtoException.class,
					() -> TenantConfigSecrets.resolveMarkers(signin.build(), stored)).getCode());
			var provider = view.toBuilder();
			provider.getOauthBuilder().getProvidersBuilder(0).setClientSecret(value);
			assertEquals(ProtoException.INVALID_ARGUMENT, assertThrows(ProtoException.class,
					() -> TenantConfigSecrets.resolveMarkers(provider.build(), stored)).getCode());
		}
	}

	@Test
	void resolveMarkersUsesTheProviderIdentityAndKeepsRequestedEdits() {
		var stored = config("signin-secret", provider(ISSUER, "first", "old"), provider(ISSUER, "second", "kept"));
		var marked = provider(ISSUER, "second", MARKER).toBuilder().setName("Renamed").build();
		var added = provider("https://new.example.com", "new", "supplied");

		assertEquals(config("signin-secret", marked.toBuilder().setClientSecret("kept").build(), added),
				TenantConfigSecrets.resolveMarkers(config(MARKER, marked, added), stored));
		var replacement = config("new-signin", provider(ISSUER, "first", "rotated"));
		assertEquals(replacement, TenantConfigSecrets.resolveMarkers(replacement, stored));
		assertEquals(config(""), TenantConfigSecrets.resolveMarkers(config(""), stored));
		assertEquals(TenantConfig.getDefaultInstance(),
				TenantConfigSecrets.resolveMarkers(TenantConfig.getDefaultInstance(), stored));
	}

	@Test
	void aMarkerCannotChooseBetweenStoredSecretsForTheSameProvider() {
		var stored = config("", provider(ISSUER, "same", "first"), provider(ISSUER, "same", "second"));
		var requested = config("", provider(ISSUER, "same", MARKER));
		assertEquals(ProtoException.INVALID_ARGUMENT, assertThrows(ProtoException.class,
				() -> TenantConfigSecrets.resolveMarkers(requested, stored)).getCode());
	}

	@Test
	void providerMarkerRequiresAStoredSecretForBothIssuerAndClientId() {
		var stored = config("stored-signin", provider(ISSUER, "client", "stored-provider"),
				provider(ISSUER, "empty", ""));
		for (var marked : List.of(provider(ISSUER, "different", MARKER),
				provider("https://other.example.com", "client", MARKER), provider(ISSUER, "empty", MARKER))) {
			var requested = config("new-signin", provider(ISSUER, "new", "new-provider"), marked);
			var error = assertThrows(ProtoException.class, () -> TenantConfigSecrets.resolveMarkers(requested, stored));
			assertEquals(ProtoException.INVALID_ARGUMENT, error.getCode());
			assertEquals("oauth.providers[1].client_secret is the redaction marker and no stored provider"
					+ " with this issuer_url and client_id has a secret: supply the secret", error.getMessage());
		}
	}

	@Test
	void signinMarkerRequiresAStoredSigninSecret() {
		var stored = config("", provider(ISSUER, "client", "stored-provider"));
		var requested = config(MARKER, provider(ISSUER, "client", "new-provider"));
		var error = assertThrows(ProtoException.class, () -> TenantConfigSecrets.resolveMarkers(requested, stored));
		assertEquals(ProtoException.INVALID_ARGUMENT, error.getCode());
		assertEquals("oauth.signin_idp_client_secret is the redaction marker and no secret is stored: supply the secret",
				error.getMessage());
	}

	@Test
	void everySecretNamedFieldIsHandledOrReviewed() {
		Set<String> found = new TreeSet<>();
		collectFields(TenantConfig.getDescriptor(), "", new HashSet<>(), found);
		System.out.println("TenantConfig fields matching secret names: " + found);
		Set<String> reviewed = new TreeSet<>(HANDLED);
		reviewed.addAll(REVIEWED_NON_SECRETS);
		assertEquals(reviewed, found, "Review any new secret-named field before exposing it through TenantAdmin");
	}

	private static void collectFields(Descriptor message, String prefix, Set<Descriptor> ancestors, Set<String> found) {
		if (!ancestors.add(message)) {
			return;
		}
		for (var field : message.getFields()) {
			String path = prefix + field.getName() + (field.isRepeated() ? "[]" : "");
			if (field.getJavaType() == JavaType.MESSAGE) {
				collectFields(field.getMessageType(), path + ".", ancestors, found);
			} else if ((field.getJavaType() == JavaType.STRING || field.getJavaType() == JavaType.BYTE_STRING)
					&& SECRET_NAME.matcher(field.getName()).find()) {
				found.add(path);
			}
		}
		ancestors.remove(message);
	}
}
