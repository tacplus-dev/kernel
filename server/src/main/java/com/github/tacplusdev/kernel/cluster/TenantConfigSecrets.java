// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass.TenantConfig;
import com.github.tacplusdev.kernel.model.types.services.oauth.Oauth.OAuthProvider;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;

/**
 * TenantAdmin's hand-written redaction for tenant config. No field is marked
 * sensitive, and oauth owns the annotations on its secrets (kernel#71).
 * Replace {@link #redact} with the generated redactor once oauth marks them.
 * Existing UpdateTenantConfig callers keep their write semantics unless they
 * send the literal marker as a secret.
 */
final class TenantConfigSecrets {
    /** The generated sanitizer's marker for a sensitive string. */
    static final String MARKER = "REDACTED";

    private TenantConfigSecrets() {
    }

    static TenantConfig redact(TenantConfig stored) {
        if (!stored.hasOauth()) {
            return stored;
        }
        var result = stored.toBuilder();
        var oauth = result.getOauthBuilder();
        for (var provider : oauth.getProvidersBuilderList()) {
            if (!provider.getClientSecret().isEmpty()) {
                provider.setClientSecret(MARKER);
            }
        }
        if (!oauth.getSigninIdpClientSecret().isEmpty()) {
            oauth.setSigninIdpClientSecret(MARKER);
        }
        return result.build();
    }

    static TenantConfig resolveMarkers(TenantConfig requested, TenantConfig stored) throws ProtoException {
        if (!requested.hasOauth()) {
            return requested;
        }
        var result = requested.toBuilder();
        var oauth = result.getOauthBuilder();
        for (int i = 0; i < oauth.getProvidersCount(); i++) {
            var provider = oauth.getProviders(i);
            if (MARKER.equals(provider.getClientSecret())) {
                String secret = stored.getOauth().getProvidersList().stream()
                        .filter(p -> p.getIssuerUrl().equals(provider.getIssuerUrl())
                                && p.getClientId().equals(provider.getClientId()))
                        .map(OAuthProvider::getClientSecret)
                        .filter(value -> !value.isEmpty())
                        .findFirst().orElse("");
                if (secret.isEmpty()) {
                    throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                            "oauth.providers[" + i + "].client_secret is the redaction marker and no stored"
                                    + " provider with this issuer_url and client_id has a secret: supply the secret");
                }
                oauth.getProvidersBuilder(i).setClientSecret(secret);
            }
        }
        if (MARKER.equals(oauth.getSigninIdpClientSecret())) {
            String secret = stored.getOauth().getSigninIdpClientSecret();
            if (secret.isEmpty()) {
                throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                        "oauth.signin_idp_client_secret is the redaction marker and no secret is stored: supply the secret");
            }
            var previous = stored.getOauth().getSignin().getIdp();
            var next = oauth.getSignin().getIdp();
            if (!previous.getIssuer().equals(next.getIssuer()) || !previous.getClientId().equals(next.getClientId())) {
                throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                        "oauth.signin_idp_client_secret cannot retain the stored secret for a different issuer"
                                + " or client_id: supply or clear the secret");
            }
            oauth.setSigninIdpClientSecret(secret);
        }
        return result.build();
    }
}
