// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import java.util.Map;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Accounts are classified by who controls them, never by provider (kernel#26;
 * roadmap decisions/login-flow-panel-2026-10-29/SYNTHESIS.md, point 4 and
 * Jody's answer D): Google with {@code hd} and Microsoft with a directory
 * other than the consumer one are company accounts, and a company account is
 * never a personal link. A personal account at the same provider is fine. An
 * account whose email domain nobody verified is unknown, not personal (point
 * 6). And a verified domain is matched against a registered one by suffix at
 * the registered label (point 6), the input of the refuse rule.
 */
class AccountClassTest {

	private static final String APPLE = "https://appleid.apple.com";
	private static final String GOOGLE = "https://accounts.google.com";
	private static final String MSA_TID = "9188040d-6c67-4c5b-b112-36a304b66dad";
	private static final String ACME_TID = "4a1b2c3d-5e6f-4a7b-8c9d-0e1f2a3b4c5d";

	private static AccountClass.Kind classify(Kernel.PeopleIdpProvider provider, String issuer,
			Map<String, String> claims) {
		return AccountClass.classify(provider, issuer, claims::get);
	}

	private static String microsoft(String tid) {
		return "https://login.microsoftonline.com/" + tid + "/v2.0";
	}

	@Test
	void googleWithHostedDomainIsACompanyAccount() {
		assertEquals(AccountClass.Kind.COMPANY, classify(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_GOOGLE,
				GOOGLE, Map.of("hd", "acme.com", "email", "jody@acme.com", "email_domain", "acme.com")));
	}

	@Test
	void googleWithoutHostedDomainAndAVerifiedEmailIsPersonal() {
		assertEquals(AccountClass.Kind.PERSONAL, classify(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_GOOGLE,
				GOOGLE, Map.of("email", "jody@gmail.com", "email_domain", "gmail.com")));
	}

	@Test
	void googleWithoutAVerifiedEmailIsUnknownNotPersonal() {
		// A Google account can be made on any address; unverified, its domain
		// says nothing, so the account cannot be shown to be the person's.
		assertEquals(AccountClass.Kind.UNKNOWN, classify(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_GOOGLE,
				GOOGLE, Map.of("email", "jody@acme.com")));
	}

	@Test
	void microsoftWorkDirectoryIsACompanyAccount() {
		assertEquals(AccountClass.Kind.COMPANY, classify(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_MICROSOFT,
				microsoft(ACME_TID), Map.of("tid", ACME_TID, "email", "jody@acme.com", "email_domain", "acme.com")));
	}

	@Test
	void microsoftConsumerDirectoryWithAVerifiedEmailIsPersonal() {
		assertEquals(AccountClass.Kind.PERSONAL, classify(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_MICROSOFT,
				microsoft(MSA_TID), Map.of("tid", MSA_TID, "email", "jody@outlook.com", "email_domain", "outlook.com")));
	}

	@Test
	void microsoftConsumerDirectoryWithoutAVerifiedEmailIsUnknown() {
		assertEquals(AccountClass.Kind.UNKNOWN, classify(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_MICROSOFT,
				microsoft(MSA_TID), Map.of("tid", MSA_TID)));
	}

	@Test
	void microsoftDirectoryIsTheIssuersNotARelayedTid() {
		// The issuer is what the broker verified the token against; a relayed
		// tid that disagrees with it names nothing.
		assertEquals(AccountClass.Kind.UNKNOWN, classify(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_MICROSOFT,
				microsoft(ACME_TID), Map.of("tid", MSA_TID, "email_domain", "outlook.com")));
		assertEquals(AccountClass.Kind.UNKNOWN, classify(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_MICROSOFT,
				"https://login.microsoftonline.com/common/v2.0", Map.of("tid", MSA_TID, "email_domain", "outlook.com")));
	}

	@Test
	void appleWithAVerifiedEmailIsPersonalAndWithoutIsUnknown() {
		// Apple's token names no organization: a Managed Apple ID shows only
		// through its verified domain, which the refuse rule holds against the
		// registered domains.
		assertEquals(AccountClass.Kind.PERSONAL, classify(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_APPLE,
				APPLE, Map.of("email", "x7k2q9@privaterelay.appleid.com", "email_domain", "privaterelay.appleid.com")));
		assertEquals(AccountClass.Kind.UNKNOWN, classify(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_APPLE,
				APPLE, Map.of()));
	}

	@Test
	void anUnnamedProviderIsUnknown() {
		assertEquals(AccountClass.Kind.UNKNOWN, classify(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_UNSPECIFIED,
				GOOGLE, Map.of("email_domain", "gmail.com")));
	}

	@Test
	void onlyAPersonalAccountMayBeAPersonalLink() {
		assertTrue(AccountClass.Kind.PERSONAL.mayBePersonalLink());
		assertFalse(AccountClass.Kind.COMPANY.mayBePersonalLink());
		assertFalse(AccountClass.Kind.UNKNOWN.mayBePersonalLink());
	}

	@Test
	void aRegisteredDomainCoversItselfCaseInsensitively() {
		assertTrue(AccountClass.domainCovers("acme.com", false, "acme.com"));
		assertTrue(AccountClass.domainCovers("acme.com", false, "ACME.com"));
		assertTrue(AccountClass.domainCovers("acme.com", false, "acme.com."));
	}

	@Test
	void subdomainsMatchBySuffixAtTheRegisteredLabelOnlyWhenIncluded() {
		assertTrue(AccountClass.domainCovers("acme.com", true, "eu.acme.com"));
		assertTrue(AccountClass.domainCovers("acme.com", true, "a.b.acme.com"));
		assertFalse(AccountClass.domainCovers("acme.com", false, "eu.acme.com"));
		// A suffix that is not at a label boundary is another domain.
		assertFalse(AccountClass.domainCovers("acme.com", true, "notacme.com"));
		assertFalse(AccountClass.domainCovers("acme.com", true, "acme.com.evil.example"));
		assertFalse(AccountClass.domainCovers("eu.acme.com", true, "acme.com"));
	}

	@Test
	void anEmptyOrMissingDomainIsCoveredByNothing() {
		assertFalse(AccountClass.domainCovers("acme.com", true, null));
		assertFalse(AccountClass.domainCovers("acme.com", true, ""));
		assertFalse(AccountClass.domainCovers("", true, "acme.com"));
	}
}
