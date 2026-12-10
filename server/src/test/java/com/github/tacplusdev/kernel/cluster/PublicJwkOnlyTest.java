// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass.Jwk;
import com.github.tacplusdev.kernel.model.types.sys.key.KeyOuterClass.KeyType;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.UnknownFieldSet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PublicJwkOnlyTest {
	private static final String TENANT = "/tenants/acme";
	private static final String TRUST_DOMAIN = "test.schematic.io";
	private static final String MARKER = "PRIVATE-SCALAR-MARKER";
	// Ed25519 public key from RFC 8037 Appendix A.2.
	private static final Jwk ED25519 = Jwk.newBuilder()
			.setKid("test-key").setKty(KeyType.KEY_TYPE_OKP).setCrv("Ed25519").setAlg("EdDSA").setCreated(1_770_000_000L)
			.setX("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo").build();

	private final ConfigMap configMap = new ConfigMap(new InMemoryManager());
	private final TenantAdminServiceImpl admin = new TenantAdminServiceImpl(configMap, () -> TRUST_DOMAIN, null);

	enum InvalidKey {
		PRIVATE_MEMBER("it carries a member outside the public JWK fields"),
		UNKNOWN_KTY("kty is not RSA, EC or OKP");

		private final String reason;

		InvalidKey(String reason) {
			this.reason = reason;
		}

		Jwk applyTo(Jwk publicKey) throws InvalidProtocolBufferException {
			if (this == UNKNOWN_KTY) {
				return publicKey.toBuilder().setKtyValue(4).build();
			}
			// The bytes a peer declaring "string d = 12" would append to its JWK.
			ByteString extra = UnknownFieldSet.newBuilder()
					.mergeLengthDelimitedField(12, ByteString.copyFromUtf8(MARKER)).build().toByteString();
			return Jwk.parseFrom(publicKey.toByteString().concat(extra));
		}

		void assertRefusal(ProtoException error, String field) {
			assertEquals(ProtoException.INVALID_ARGUMENT, error.getCode());
			assertEquals(field + " must be a public key: " + reason, error.getMessage());
		}
	}

	@Test
	void acceptsPublicKeyTypes() {
		PublicJwks.requirePublic(ED25519, "key");
		PublicJwks.requirePublic(Jwk.newBuilder().setKty(KeyType.KEY_TYPE_EC).setCrv("P-256")
				.setX("axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY")
				.setY("T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU").build(), "key");
		PublicJwks.requirePublic(Jwk.newBuilder().setKty(KeyType.KEY_TYPE_RSA)
				.setN("DKE").setE("EQ").build(), "key");
	}

	@Test
	void leavesMissingKeyTypeToTheCaller() {
		PublicJwks.requirePublic(Jwk.getDefaultInstance(), "key");
	}

	@ParameterizedTest
	@EnumSource
	void rejectsNonPublicKey(InvalidKey invalid) throws Exception {
		Jwk key = invalid.applyTo(ED25519);
		invalid.assertRefusal(assertThrows(ProtoException.class, () -> PublicJwks.requirePublic(key, "key")), "key");
	}

	@ParameterizedTest
	@EnumSource
	void refusesTenantConfigBeforeWriting(InvalidKey invalid) throws Exception {
		TestTenants.create(admin, configMap, TENANT);
		Credentials.KernelTenantConfig config = Credentials.KernelTenantConfig.newBuilder()
				.addCredPairs(pair(TENANT, "first", ED25519))
				.addCredPairs(pair(TENANT, "second", invalid.applyTo(ED25519))).build();
		Kernel.SetTenantConfigRequest request = Kernel.SetTenantConfigRequest.newBuilder()
				.setTenantNamespace(TENANT)
				.setConfig(TenantConfigOuterClass.TenantConfig.newBuilder().setKernel(config)).build();

		var before = configMap.proto();
		invalid.assertRefusal(assertThrows(ProtoException.class, () -> admin.updateTenantConfig(null, request)),
				"config.kernel.cred_pairs[1].public_key");
		assertEquals(before, configMap.proto());
	}

	@ParameterizedTest
	@EnumSource
	void refusesWorkloadKeyBeforeWriting(InvalidKey invalid) throws Exception {
		TestTenants.create(admin, configMap, TENANT);
		Kernel.CreateWorkloadKeyRequest request = Kernel.CreateWorkloadKeyRequest.newBuilder()
				.setTenantNamespace(TENANT).setSubject(TenantServiceSubjects.of(configMap, TRUST_DOMAIN, TENANT, "ingest"))
				.setPublicKey(invalid.applyTo(ED25519)).build();

		var before = configMap.proto();
		invalid.assertRefusal(assertThrows(ProtoException.class, () -> admin.createWorkloadKey(null, request)),
				"public_key");
		assertEquals(before, configMap.proto());
	}

	@ParameterizedTest
	@EnumSource
	void refusesEntireRootSeedBeforeWriting(InvalidKey invalid) throws Exception {
		List<Credentials.CredPair> seed = List.of(pair("/", "first", ED25519), pair("/", "second", invalid.applyTo(ED25519)));
		var before = configMap.proto();
		invalid.assertRefusal(assertThrows(ProtoException.class,
				() -> TenantAdminServiceImpl.seedRootCredPairs(configMap, seed, "/")), "root_cred_pairs[1].public_key");
		assertEquals(before, configMap.proto());
	}

	private static Credentials.CredPair pair(String tenant, String id, Jwk key) {
		return Credentials.CredPair.newBuilder().setTenantName(tenant).setId(id).setPublicKey(key)
				.setEntitlements(TenantAdminServiceImpl.buildFullEntitlements()).build();
	}
}
