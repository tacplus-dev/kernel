// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.oauth.Oauth;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;

import java.util.List;
import javax.annotation.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The deployment's personal identity tenant (kernel#142): the one tenant of
 * the tenant type that carries {@code personal_identity}
 * ({@link TenantTypes#personalNamespace}), named after that type. Kernel names
 * no such tenant itself; with no type carrying the role there is none.
 *
 * <p>Every person ({@code spiffe://<td>/users/<xid>}) is a member from first
 * login, and a person's personal token is this tenant's access token. Three
 * things set the tenant apart, all following from the role, never from a name:
 *
 * <ol>
 *   <li><b>It comes from the deployment.</b> It is one of the bootstrap
 *       tenants ({@code Config.tenants}), created as it: an ordinary tenant
 *       kernel already holds under its name does not become it.
 *       {@code TenantAdmin} neither creates, configures nor deletes it.</li>
 *   <li><b>Its IdP set is fixed.</b> Apple, Google and Microsoft, and only those. A
 *       deployment supplies client credentials; the issuer URL comes from
 *       {@link #issuerUrl} here, so there is no configuration that could point
 *       the tenant at a third issuer. Kernel writes the set into the tenant's
 *       oauth slice at every boot ({@link #seed}).</li>
 *   <li><b>It has no admin.</b> Nothing seeds a cred_pair into its
 *       TenantConfig, and {@code TenantAdmin.SetTenantConfig} refuses the
 *       namespace, so no token is ever entitled to administer it.</li>
 * </ol>
 *
 * <p>Decision record: {@code identity-session-credential-2026-10-25}, which
 * replaces the provider-keyed user row of
 * {@code identity-people-tenant-devices-private-2026-09-21} §1 with the XID.
 * The {@code /people/<principal_id>} device root is retired too (tacplus#131,
 * kernel#18): a device is a credential of the XID ({@code Person.devices}), and
 * a device token is this tenant's token for that person.
 */
final class PersonalIdentityTenant {

	private static final Logger logger = LoggerFactory.getLogger(PersonalIdentityTenant.class);

	/**
	 * The fixed issuers (Microsoft's, one per directory, below). A login whose
	 * verified {@code origin_iss} is not one of these is refused at the mint, so
	 * "the IdP set is fixed" holds even if a broker is somehow configured with
	 * another provider.
	 */
	private static final String APPLE_ISSUER = "https://appleid.apple.com";
	private static final String GOOGLE_ISSUER = "https://accounts.google.com";
	/**
	 * Microsoft's issuer names the directory: one per tenant id, personal
	 * accounts included (the consumer directory's fixed id). The common
	 * endpoint is what a deployment configures; the token's own issuer is this.
	 */
	private static final java.util.regex.Pattern MICROSOFT_ISSUER = java.util.regex.Pattern.compile(
			"^https://login\\.microsoftonline\\.com/([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})/v2\\.0$");
	private static final String MICROSOFT_COMMON_ISSUER = "https://login.microsoftonline.com/common/v2.0";

	/**
	 * The scopes the tenant requests from every provider: OIDC's own minimum.
	 * {@code openid} is what makes the response an id_token at all, and
	 * {@code email} is what lets a person recognise which account they used. The
	 * {@code sub} this tenant keys people on is in every id_token regardless.
	 */
	private static final List<String> SCOPES = List.of("openid", "email");

	private PersonalIdentityTenant() {
	}

	/** The fixed issuer URL for {@code provider}, or null if the enum value names none. */
	@Nullable
	static String issuerUrl(Kernel.PeopleIdpProvider provider) {
		return switch (provider) {
			case PEOPLE_IDP_PROVIDER_APPLE -> APPLE_ISSUER;
			case PEOPLE_IDP_PROVIDER_GOOGLE -> GOOGLE_ISSUER;
			case PEOPLE_IDP_PROVIDER_MICROSOFT -> MICROSOFT_COMMON_ISSUER;
			default -> null;
		};
	}

	/** The provider whose fixed issuer is {@code issuer}, or null if it is neither. */
	@Nullable
	static Kernel.PeopleIdpProvider providerForIssuer(String issuer) {
		if (APPLE_ISSUER.equals(issuer)) {
			return Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_APPLE;
		}
		if (GOOGLE_ISSUER.equals(issuer)) {
			return Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_GOOGLE;
		}
		if (issuer != null && MICROSOFT_ISSUER.matcher(issuer).matches()) {
			return Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_MICROSOFT;
		}
		return null;
	}

	/**
	 * The Microsoft directory (tid) a verified issuer names, lowercased, or null
	 * when the issuer is not a per-directory Microsoft one.
	 */
	@Nullable
	static String microsoftDirectory(@Nullable String issuer) {
		if (issuer == null) {
			return null;
		}
		java.util.regex.Matcher m = MICROSOFT_ISSUER.matcher(issuer);
		return m.matches() ? m.group(1).toLowerCase(java.util.Locale.ROOT) : null;
	}

	/**
	 * The {@code provider_subject} half of a link, from the verified claims, or
	 * null when they carry none. Apple and Google: the IdP's own {@code sub}
	 * ({@code origin_sub}). Microsoft: {@code <tid>:<oid>} — {@code sub} is
	 * pairwise per app registration, {@code oid} is the account's id within its
	 * directory, and the directory is named by {@code tid}, which must be the
	 * one the issuer names (identity graph huddle 2026-10-21, item 23).
	 */
	@javax.annotation.Nullable
	static String providerSubject(Kernel.PeopleIdpProvider provider, String issuer,
			java.util.function.Function<String, String> claim) {
		if (provider != Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_MICROSOFT) {
			return claim.apply("origin_sub");
		}
		java.util.regex.Matcher m = MICROSOFT_ISSUER.matcher(issuer);
		String tid = claim.apply("tid");
		String oid = claim.apply("oid");
		if (!m.matches() || tid == null || oid == null || !m.group(1).equalsIgnoreCase(tid)) {
			return null;
		}
		return tid.toLowerCase(java.util.Locale.ROOT) + ":" + oid.toLowerCase(java.util.Locale.ROOT);
	}

	/**
	 * The fixed IdP record id of a provider ({@code apple}, {@code google}): the
	 * {@code idp_id} half of an {@code IdentityLink}. Pre-registered and fixed,
	 * never the issuer URL, which is a mutable attribute of the record.
	 */
	static String idpId(Kernel.PeopleIdpProvider provider) {
		return switch (provider) {
			case PEOPLE_IDP_PROVIDER_APPLE -> "apple";
			case PEOPLE_IDP_PROVIDER_GOOGLE -> "google";
			case PEOPLE_IDP_PROVIDER_MICROSOFT -> "microsoft";
			default -> throw new IllegalArgumentException("no idp id for " + provider);
		};
	}

	/**
	 * Writes the fixed provider set into the personal identity tenant's
	 * {@code oauth} config slice. Kernel runs this at every boot, after the
	 * bootstrap tenants are seeded, the same shape and for the same reason as
	 * {@code TenantAdminServiceImpl.seedRootCredPairs}: the bundle stays
	 * authoritative for the client credentials it declares, while the tenant's
	 * record and every other slice of its config survive the restart.
	 *
	 * <p>The oauth slice is REPLACED rather than merged. It is the fixed IdP set:
	 * a provider that disappears from the bundle must disappear from the tenant,
	 * or removing a provider would take a restart plus a second, manual deletion
	 * through an admin surface this tenant deliberately does not have.
	 *
	 * <p>No cred_pair is written — this tenant has no admin.
	 *
	 * @param configMap   kernel ConfigState accessor
	 * @param namespace   the personal identity tenant ({@link TenantTypes#personalNamespace})
	 * @param credentials the bundle's {@code Config.people_idp_credentials}
	 * @throws IllegalStateException when kernel holds no live record for {@code namespace}
	 *         (the deployment declared the role but neither listed nor kept its tenant),
	 *         its record lacks the personal identity mark (an ordinary tenant, which
	 *         kernel marks only when it creates the tenant as this one), or the tenant
	 *         has cred_pairs (an administered tenant)
	 */
	static void seed(ConfigMap configMap, String namespace, List<Kernel.PeopleIdpCredential> credentials)
			throws ProtoException {
		if (TenantIds.liveTid(configMap, namespace) == null) {
			throw new IllegalStateException("the personal identity tenant " + namespace
					+ " is neither held nor listed in the bootstrap tenants");
		}
		// Kernel marks it in the write that creates it (TenantTypes.isPersonal): an
		// unmarked tenant was created as an ordinary one and does not become it.
		if (!configMap.getTenants(namespace).getPersonalIdentity()) {
			throw new IllegalStateException("the personal identity tenant " + namespace
					+ " is an ordinary tenant kernel already held: it does not become the personal identity tenant");
		}
		Oauth.OAuthTenantConfig.Builder oauth = Oauth.OAuthTenantConfig.newBuilder();
		for (Kernel.PeopleIdpCredential credential : credentials) {
			String issuer = issuerUrl(credential.getProvider());
			if (issuer == null) {
				// The enum's zero value names no provider. Refusing is the point of
				// a closed enum: a typo in the bundle must not seed a tenant that
				// accepts an issuer nobody named.
				throw new ProtoException(ProtoException.INVALID_ARGUMENT,
						"people_idp_credentials entry names no provider");
			}
			oauth.addProviders(Oauth.OAuthProvider.newBuilder()
					.setIssuerUrl(issuer)
					.setClientId(credential.getClientId())
					.setClientSecret(credential.getClientSecret())
					.addAllAllowedScopes(SCOPES)
					.setEnable(true));
		}

		// Set on the entry stored at the write (kernel#115): a slice another node
		// seeded meanwhile (its bootstrap Stratum seeds) is kept.
		Oauth.OAuthTenantConfig fixed = oauth.build();
		TenantConfigWrites.update(configMap, namespace, current -> {
			// It has no admin: a tenant someone administers (one created as an
			// ordinary tenant before its type carried the role) does not become it.
			if (current.getConfig().getKernel().getCredPairsCount() != 0) {
				throw new IllegalStateException("the personal identity tenant " + namespace
						+ " has cred_pairs: it has no admin, so an administered tenant cannot become it");
			}
			return current.toBuilder()
					.setTenantName(namespace)
					.setConfig(current.getConfig().toBuilder().setOauth(fixed))
					.build();
		});
		logger.info("Personal identity tenant {}: {} fixed IdP provider(s)",
				namespace, oauth.getProvidersCount());
	}
}
