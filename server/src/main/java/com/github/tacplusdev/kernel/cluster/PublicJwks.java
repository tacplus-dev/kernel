// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.key.KeyOuterClass;

/**
 * The JWK schema declares only public members. Protobuf preserves unknown fields,
 * so storing one could also store and later disclose private key material.
 */
final class PublicJwks {
	private PublicJwks() {
	}

	static void requirePublic(JwkOuterClass.Jwk jwk, String field) throws ProtoException {
		if (!jwk.getUnknownFields().asMap().isEmpty()) {
			throw new ProtoException(ProtoException.INVALID_ARGUMENT,
					field + " must be a public key: it carries a member outside the public JWK fields");
		}
		if (jwk.getKty() == KeyOuterClass.KeyType.UNRECOGNIZED) {
			throw new ProtoException(ProtoException.INVALID_ARGUMENT,
					field + " must be a public key: kty is not RSA, EC or OKP");
		}
	}
}
