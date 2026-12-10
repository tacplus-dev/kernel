// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements.TokenEntitlements;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass.TenantConfig;
import com.github.tacplusdev.kernel.model.types.services.oauth.Oauth;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.protobuf.Descriptors.Descriptor;
import com.google.protobuf.Descriptors.FieldDescriptor;
import com.google.protobuf.UnknownFieldSet;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TenantConfigAuthorityTest {
	private static final TenantConfigAuthority.Changes NONE = new TenantConfigAuthority.Changes(Set.of(), false);
	private static final TenantConfigAuthority.Changes PAIR = new TenantConfigAuthority.Changes(Set.of("a"), false);
	private static final TenantConfigAuthority.Changes OTHER = new TenantConfigAuthority.Changes(Set.of(), true);

	private static TenantConfig baseline() {
		var cfg = TenantConfig.newBuilder();
		cfg.getKernelBuilder().addCredPairs(Credentials.CredPair.newBuilder().setId("a"));
		cfg.getOauthBuilder().addProviders(Oauth.OAuthProvider.newBuilder().setClientId("client"));
		return cfg.build();
	}

	private static void assertChange(TenantConfigAuthority.Changes expected, Consumer<TenantConfig.Builder> edit) {
		var before = baseline();
		var after = before.toBuilder();
		edit.accept(after);
		assertEquals(expected, TenantConfigAuthority.between(before, after.build()));
		assertEquals(expected, TenantConfigAuthority.between(after.build(), before));
	}

	private static void walk(Descriptor type, Set<Descriptor> seen, Set<String> fields) {
		if (!seen.add(type)) return;
		for (var field : type.getFields()) {
			fields.add(field.getFullName());
			if (field.getJavaType() == FieldDescriptor.JavaType.MESSAGE) {
				walk(field.getMessageType(), seen, fields);
			}
		}
	}

	@Test
	void everyReviewedFieldExistsInTenantConfig() {
		Set<String> fields = new HashSet<>();
		walk(TenantConfig.getDescriptor(), new HashSet<>(), fields);
		for (String name : TenantConfigAuthority.NON_AUTHORITY_FIELDS) {
			assertTrue(fields.contains(name), name);
		}
	}

	@Test
	void reviewedSettingsAndTransportFieldsCarryNoAuthority() {
		assertChange(NONE, b -> b.getKernelBuilder().addWorkloadKeysBuilder().setId("key"));
		assertChange(NONE, b -> b.getKernelBuilder().getWorkloadKeyPolicyBuilder().setInactiveAfterSeconds(60));
		assertChange(NONE, b -> b.getKernelBuilder().getCredPairsBuilder(0).setDescription("new label"));
		assertChange(NONE, b -> b.getOauthBuilder().getProvidersBuilder(0).setClientSecret("rotation"));
		assertChange(NONE, b -> b.getOauthBuilder().setSigninIdpClientSecret("rotation"));
		assertChange(NONE, b -> b.getStratumBuilder().addSeedMembers("seed:5001"));
		assertChange(NONE, b -> b.getOauthBuilder().getProvidersBuilder(0).setTraceId("request"));
		assertChange(NONE, b -> b.getKernelBuilder().getCredPairsBuilder(0).setNoop(true));
	}

	@Test
	void credentialsAndTheirDelegatedAccessCarryAuthority() {
		assertChange(PAIR, b -> b.getKernelBuilder().getCredPairsBuilder(0).getEntitlementsBuilder().addGrants("GET"));
		assertChange(PAIR, b -> b.getKernelBuilder().getCredPairsBuilder(0).getPublicKeyBuilder().setKid("new"));
		assertChange(PAIR, b -> b.getKernelBuilder().getCredPairsBuilder(0).addNamespaces("*"));
		assertChange(PAIR, b -> b.getKernelBuilder().getCredPairsBuilder(0).getExpiresAtBuilder().setSeconds(60));
		assertChange(PAIR, b -> b.getKernelBuilder().getCredPairsBuilder(0).setTenantName("/tenants/acme"));
		assertChange(PAIR, b -> b.getKernelBuilder().clearCredPairs());
	}

	@Test
	void distinctPairOrderDoesNotMatterAndDuplicateIdsCannotHideAChange() {
		var before = baseline().toBuilder();
		before.getKernelBuilder().addCredPairsBuilder().setId("b");
		var reordered = before.clone();
		reordered.getKernelBuilder().clearCredPairs().addCredPairs(before.getKernel().getCredPairs(1))
				.addCredPairs(before.getKernel().getCredPairs(0));
		assertEquals(NONE, TenantConfigAuthority.between(before.build(), reordered.build()));
		assertChange(PAIR, b -> b.getKernelBuilder().addCredPairs(0,
				Credentials.CredPair.newBuilder().setId("a").addNamespaces("*")));
	}

	@Test
	void policiesIdentitySourcesAndUnknownFieldsCarryAuthority() {
		assertChange(OTHER, b -> b.getOpaBuilder().getEntitlementsPolicyBuilder().setEntryPoint("allow"));
		assertChange(OTHER, b -> b.getOpaBuilder().getProxyPolicyBuilder().setEntryPoint("allow"));
		assertChange(OTHER, b -> b.getOauthBuilder().getProvidersBuilder(0).setIssuerUrl("https://issuer.example"));
		assertChange(OTHER, b -> b.getOauthBuilder().getProvidersBuilder(0).setClientId("replacement"));
		assertChange(OTHER, b -> b.getOauthBuilder().addClaimMatchersBuilder().setClaimKey("team"));
		assertChange(OTHER, b -> b.getOauthBuilder().getSigninBuilder().setMaxProofAgeSeconds(60));
		assertChange(OTHER, b -> b.setUnknownFields(UnknownFieldSet.newBuilder()
				.addField(12345, UnknownFieldSet.Field.newBuilder().addVarint(1).build()).build()));
	}

	@Test
	void callerReadsStringAndObjectClaimsIncludingDataGrantsAndScope() {
		var json = "{\"grants\":[\"GET\"],\"data_grants\":[\"data\"],\"principal_scope\":\"PRINCIPAL_SCOPE_ANY\"}";
		var expected = TokenEntitlements.newBuilder().addGrants("GET").addDataGrants("data")
				.setPrincipalScope("PRINCIPAL_SCOPE_ANY").build();
		var payload = new JsonObject();
		payload.addProperty("service_entitlements", json);
		assertEquals(expected, TenantConfigAuthority.callerEntitlements(new Caller(payload.toString(), "")));
		payload.add("service_entitlements", JsonParser.parseString(json));
		assertEquals(expected, TenantConfigAuthority.callerEntitlements(new Caller(payload.toString(), "")));
	}

	@Test
	void absentAndUnparseableClaimsGrantNothing() {
		var empty = TokenEntitlements.getDefaultInstance();
		assertEquals(empty, TenantConfigAuthority.callerEntitlements(null));
		for (var payload : new String[]{null, "", "{}", "{", "{\"service_entitlements\":null}",
				"{\"service_entitlements\":\"broken\"}", "{\"service_entitlements\":{\"grants\":{}}}"}) {
			assertEquals(empty, TenantConfigAuthority.callerEntitlements(new Caller(payload, "")));
		}
	}
}
