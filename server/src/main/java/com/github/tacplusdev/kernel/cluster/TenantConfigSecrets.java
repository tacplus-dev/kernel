// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.generated.tenant_config.Helpers;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass.TenantConfig;
import com.github.tacplusdev.kernel.model.types.services.oauth.Oauth.OAuthProvider;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;

/** TenantAdmin exposes generated views and resolves their markers before checking authority or saving. */
final class TenantConfigSecrets {
    /** The generated sanitizer's marker for a sensitive string. */
    static final String MARKER = "REDACTED";

    private TenantConfigSecrets() {
    }

    static TenantConfig redact(TenantConfig stored) {
        return Helpers.redactTenantConfig(stored);
    }

    static TenantConfig resolveMarkers(TenantConfig requested, TenantConfig stored) throws ProtoException {
        if (!requested.hasOauth()) {
            return requested;
        }
        var result = requested.toBuilder();
        var oauth = result.getOauthBuilder();
        for (int i = 0; i < oauth.getProvidersCount(); i++) {
            var provider = oauth.getProviders(i);
            if (provider.getClientSecretRedacted() && !MARKER.equals(provider.getClientSecret())) {
                throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                        "oauth.providers[" + i + "].client_secret conflicts with client_secret_redacted");
            }
            if (MARKER.equals(provider.getClientSecret())) {
                var secrets = stored.getOauth().getProvidersList().stream()
                        .filter(p -> p.getIssuerUrl().equals(provider.getIssuerUrl())
                                && p.getClientId().equals(provider.getClientId()))
                        .map(OAuthProvider::getClientSecret)
                        .filter(value -> !value.isEmpty())
                        .distinct().toList();
                if (secrets.size() > 1) {
                    throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                            "oauth.providers[" + i + "].client_secret matches multiple stored secrets: supply the secret");
                }
                if (secrets.isEmpty()) {
                    throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                            "oauth.providers[" + i + "].client_secret is the redaction marker and no stored"
                                    + " provider with this issuer_url and client_id has a secret: supply the secret");
                }
                oauth.getProvidersBuilder(i).setClientSecret(secrets.getFirst()).clearClientSecretRedacted();
            }
        }
        if (oauth.getSigninIdpClientSecretRedacted() && !MARKER.equals(oauth.getSigninIdpClientSecret())) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                    "oauth.signin_idp_client_secret conflicts with signin_idp_client_secret_redacted");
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
            oauth.setSigninIdpClientSecret(secret).clearSigninIdpClientSecretRedacted();
        }
        return result.build();
    }
}
