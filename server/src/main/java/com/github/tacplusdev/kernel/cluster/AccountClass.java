// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;

import java.util.Locale;
import java.util.function.Function;
import javax.annotation.Nullable;

/**
 * Who controls an account a personal identity provider login came from (kernel#26; roadmap
 * {@code decisions/login-flow-panel-2026-10-29/SYNTHESIS.md}, point 4 and
 * Jody's answer D): classified by issuer and directory, never by provider and
 * never by email alone. A company account is never a personal link: it signs
 * in to its company's tenant, and the person keeps their Scotty through a
 * personal account.
 *
 * <p>The claims are the ones oauth relays: the IdP's own ({@code hd},
 * {@code tid}, {@code email}) and its {@code email_domain}, which oauth sets
 * only for an email the IdP verified ({@code email_verified}, or Microsoft's
 * {@code xms_edov}). A missing verification is unknown, not personal (point 6).
 */
final class AccountClass {

	/** Microsoft's consumer directory: personal Microsoft accounts. */
	static final String MICROSOFT_CONSUMER_DIRECTORY = "9188040d-6c67-4c5b-b112-36a304b66dad";

	/** What a login's account is. */
	enum Kind {
		/** Controlled by the person: may be a personal link. */
		PERSONAL,
		/** Controlled by an organization: never a personal link. */
		COMPANY,
		/** Nothing shows who controls it; never treated as personal. */
		UNKNOWN;

		boolean mayBePersonalLink() {
			return this == PERSONAL;
		}
	}

	private AccountClass() {
	}

	/**
	 * Classifies a login through one of the personal identity tenant's providers.
	 *
	 * <ul>
	 *   <li>Google with {@code hd} (a Workspace account): company.</li>
	 *   <li>Microsoft in any directory but the consumer one: company. The
	 *       directory is the verified issuer's, never a relayed {@code tid}
	 *       alone, and the two must agree.</li>
	 *   <li>Otherwise personal when the email domain is verified, else unknown.
	 *       Apple's token names no organization, so a Managed Apple ID shows
	 *       only through its verified domain, which the refuse rule holds
	 *       against the registered domains ({@link #domainCovers}).</li>
	 * </ul>
	 */
	static Kind classify(Kernel.PeopleIdpProvider provider, @Nullable String issuer,
			Function<String, String> claim) {
		boolean verifiedDomain = !isEmpty(claim.apply("email_domain"));
		switch (provider) {
			case PEOPLE_IDP_PROVIDER_GOOGLE:
				if (!isEmpty(claim.apply("hd"))) {
					return Kind.COMPANY;
				}
				break;
			case PEOPLE_IDP_PROVIDER_MICROSOFT: {
				String directory = PersonalIdentityTenant.microsoftDirectory(issuer);
				String tid = claim.apply("tid");
				if (directory == null || tid == null || !directory.equalsIgnoreCase(tid)) {
					return Kind.UNKNOWN;
				}
				if (!MICROSOFT_CONSUMER_DIRECTORY.equals(directory)) {
					return Kind.COMPANY;
				}
				break;
			}
			case PEOPLE_IDP_PROVIDER_APPLE:
				break;
			default:
				return Kind.UNKNOWN;
		}
		return verifiedDomain ? Kind.PERSONAL : Kind.UNKNOWN;
	}

	/**
	 * Whether the registered domain {@code registered} covers a login's
	 * verified email domain: the same name, or, when it includes subdomains, a
	 * name under it, matched by suffix at the registered label (point 6), so
	 * {@code acme.com} covers {@code eu.acme.com} and never
	 * {@code notacme.com}. Case and a trailing root dot are ignored. A login
	 * with no verified domain is covered by nothing: whether that is refused is
	 * the caller's, since unknown is never personal.
	 */
	static boolean domainCovers(String registered, boolean includeSubdomains, @Nullable String emailDomain) {
		String reg = normalize(registered);
		String dom = normalize(emailDomain);
		if (reg.isEmpty() || dom.isEmpty()) {
			return false;
		}
		return dom.equals(reg) || (includeSubdomains && dom.endsWith("." + reg));
	}

	private static String normalize(@Nullable String domain) {
		if (domain == null) {
			return "";
		}
		String d = domain.toLowerCase(Locale.ROOT);
		return d.endsWith(".") ? d.substring(0, d.length() - 1) : d;
	}

	private static boolean isEmpty(@Nullable String s) {
		return s == null || s.isEmpty();
	}
}
