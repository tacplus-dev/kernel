// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.generated.services_config.ServicesConfig;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.llmproxy.Llmproxy;
import com.github.tacplusdev.kernel.model.types.services.oauth.Oauth;

import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.junit.FuzzTest;
import com.google.protobuf.Descriptors;
import com.google.protobuf.util.JsonFormat;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The runtime write path for a service's Config: a {@code ConfigOverride} file
 * replaces exactly the fields it names, over the bundle, on the next poll, and
 * installs only the services it touches. The kill switches
 * (platform/ops/datagate/killswitch.sh) are its writers.
 */
class ConfigOverridesTest {

	@TempDir
	Path dir;

	private Path file;
	private final List<ServicesConfig.Services> installs = new ArrayList<>();
	private final ListAppender<ILoggingEvent> log = new ListAppender<>();
	private ch.qos.logback.classic.Logger logger;

	/**
	 * The bundle: oauth on with a session timeout and one provider, llmproxy with
	 * one blocked caller. Only services every fleet of ours runs: this test is
	 * generated against whichever fleet kernel is built for. Defaulted the way the operator defaults every entry,
	 * so it is a valid holder (the merge is validated).
	 */
	private static final Kernel.Config BUNDLE = Kernel.Config.newBuilder()
			.setConfigs(ServicesConfig.Services.newBuilder()
					.setOauthConfig(com.github.tacplusdev.kernel.model.types.services.oauth.Helpers
							.configDefaults(Oauth.Config.newBuilder().setEnable(true).setSessionTimeoutSeconds(120)
									.addProviders(Oauth.ProviderConfig.newBuilder().setEnable(true).setName("google")
											.setIssuer("https://accounts.google.com").setClientId("cid")
											.addAllowedRedirectUriPrefixes("https://console.example.test/"))
									.build()))
					.setLlmproxyConfig(com.github.tacplusdev.kernel.model.types.services.llmproxy.Helpers
							.configDefaults(Llmproxy.Config.newBuilder().addBlockedCallers("spiffe://t/tenants/x").build())))
			.build();

	@BeforeEach
	void setUp() {
		file = dir.resolve("override.json");
		logger = (ch.qos.logback.classic.Logger) LoggerFactory.getLogger(ConfigOverrides.class);
		log.start();
		logger.addAppender(log);
	}

	@AfterEach
	void tearDown() {
		logger.detachAppender(log);
	}

	private ConfigOverrides overrides() {
		return new ConfigOverrides(BUNDLE, file, installs::add);
	}

	private void write(Kernel.ConfigOverride override) throws Exception {
		Files.writeString(file, JsonFormat.printer().print(override));
	}

	private static Kernel.ConfigOverride.Builder by(String who) {
		return Kernel.ConfigOverride.newBuilder().setFlippedBy(who).setReason("test").setFlippedAtMs(1L);
	}

	private boolean logged(String... parts) {
		return log.list.stream().map(ILoggingEvent::getFormattedMessage)
				.anyMatch(m -> java.util.Arrays.stream(parts).allMatch(m::contains));
	}

	@Test
	void withNoFileTheBootInstallIsTheBundle() {
		ConfigOverrides o = overrides();

		assertEquals(BUNDLE.getConfigs(), o.bootConfigs());
		assertFalse(o.peopleSignupsPaused());
	}

	/**
	 * A kernel that boots while a switch is on installs the switched value in its
	 * one boot install, and every field the override does not name keeps the
	 * bundle's value.
	 */
	@Test
	void aBootUnderAnOverrideInstallsTheMergedValue() throws Exception {
		write(by("jody").addPaths("configs.oauth_config.enable")
				.setConfigs(ServicesConfig.Services.newBuilder().setOauthConfig(Oauth.Config.newBuilder().setEnable(false)))
				.build());

		ServicesConfig.Services boot = overrides().bootConfigs();

		assertFalse(boot.getOauthConfig().getEnable(), "false replaces the bundle's true");
		assertEquals(120, boot.getOauthConfig().getSessionTimeoutSeconds(), "an unnamed field keeps the bundle's value");
		assertEquals(BUNDLE.getConfigs().getLlmproxyConfig(), boot.getLlmproxyConfig());
	}

	/**
	 * The runtime flip: the next poll installs the one service the override
	 * names, and resuming installs it back at the bundle's value. Both are logged
	 * naming who flipped.
	 */
	@Test
	void aFlipInstallsOnlyTheNamedServiceAndAResumePutsTheBundleBack() throws Exception {
		ConfigOverrides o = overrides();
		o.bootConfigs();

		write(by("claude").addPaths("configs.oauth_config.enable")
				.setConfigs(ServicesConfig.Services.newBuilder().setOauthConfig(Oauth.Config.getDefaultInstance()))
				.build());
		o.poll();

		assertEquals(1, installs.size());
		ServicesConfig.Services stop = installs.get(0);
		assertTrue(stop.hasOauthConfig());
		assertFalse(stop.getOauthConfig().getEnable());
		assertFalse(stop.hasLlmproxyConfig(), "a service no path names is not reinstalled");
		assertTrue(logged("APPLIED", "flipped_by=claude", "configs.oauth_config.enable"));

		write(by("jody").build());
		o.poll();

		assertEquals(2, installs.size());
		assertEquals(BUNDLE.getConfigs().getOauthConfig(), installs.get(1).getOauthConfig(),
				"dropping the path reinstalls the bundle's value");
		assertTrue(logged("CLEARED", "flipped_by=jody"));
	}

	@Test
	void anUnchangedFileInstallsNothing() throws Exception {
		ConfigOverrides o = overrides();
		write(by("jody").addPaths("configs.oauth_config.enable").build());
		o.bootConfigs();

		o.poll();
		o.poll();

		assertTrue(installs.isEmpty());
	}

	/** The provider switch: an unset message field clears the bundle's providers. */
	@Test
	void anUnsetMessageFieldClearsTheBundles() throws Exception {
		ConfigOverrides o = overrides();
		o.bootConfigs();

		write(by("jody").addPaths("configs.oauth_config.providers").build());
		o.poll();

		Oauth.Config oauth = installs.get(0).getOauthConfig();
		assertEquals(0, oauth.getProvidersCount());
		assertEquals(120, oauth.getSessionTimeoutSeconds());
	}

	/** The LLM switch: a repeated field replaces the bundle's list rather than appending to it. */
	@Test
	void aRepeatedFieldReplacesTheBundlesList() throws Exception {
		ConfigOverrides o = overrides();
		o.bootConfigs();

		write(by("jody").addPaths("configs.llmproxy_config.blocked_callers")
				.setConfigs(ServicesConfig.Services.newBuilder().setLlmproxyConfig(Llmproxy.Config.newBuilder()
						.addBlockedCallers("spiffe://t/tenants/x").addBlockedCallers("spiffe://")))
				.build());
		o.poll();

		assertEquals(List.of("spiffe://t/tenants/x", "spiffe://"),
				installs.get(0).getLlmproxyConfig().getBlockedCallersList());
	}

	@Test
	void theSignupsPathFlipsTheKernelFlagAndInstallsNoService() throws Exception {
		ConfigOverrides o = overrides();
		o.bootConfigs();

		write(by("jody").addPaths("people_signups_paused").setPeopleSignupsPaused(true).build());
		o.poll();

		assertTrue(o.peopleSignupsPaused());
		assertTrue(installs.isEmpty());

		Files.delete(file);
		o.poll();

		assertFalse(o.peopleSignupsPaused(), "no file is no override: the bundle's false");
	}

	/**
	 * The shape a killswitch script writes with all three switches stopped:
	 * proto field names, a numeric int64. A script and the parser must agree on
	 * this shape; the service paths are this fleet's (oauth, llmproxy).
	 */
	@Test
	void theFileKillswitchWritesIsAccepted() throws Exception {
		ConfigOverrides o = overrides();
		o.bootConfigs();

		Files.writeString(file, "{\"configs\":{\"llmproxy_config\":{\"blocked_callers\":[\"spiffe://\"]}},"
				+ "\"paths\":[\"configs.llmproxy_config.blocked_callers\",\"people_signups_paused\","
				+ "\"configs.oauth_config.providers\"],\"flipped_by\":\"jody\",\"reason\":\"kernel parse fixture\","
				+ "\"flipped_at_ms\":1792178663000,\"people_signups_paused\":true}");
		o.poll();

		assertTrue(o.peopleSignupsPaused());
		ServicesConfig.Services installed = installs.get(0);
		assertEquals(List.of("spiffe://"), installed.getLlmproxyConfig().getBlockedCallersList());
		assertEquals(0, installed.getOauthConfig().getProvidersCount());
		assertEquals(120, installed.getOauthConfig().getSessionTimeoutSeconds(), "an unnamed field keeps the bundle's value");
		assertTrue(logged("APPLIED", "flipped_by=jody", "flipped_at_ms=1792178663000"));
	}

	// ------------------------------------------------------------------ refusals

	@Test
	void anOverrideThatDoesNotSayWhoIsRefusedAndThePreviousStays() throws Exception {
		ConfigOverrides o = overrides();
		write(by("jody").addPaths("people_signups_paused").setPeopleSignupsPaused(true).build());
		o.bootConfigs();

		write(Kernel.ConfigOverride.newBuilder().addPaths("people_signups_paused").build());
		o.poll();

		assertTrue(o.peopleSignupsPaused(), "the refused resume resumed nothing");
		assertTrue(logged("REFUSED", "flippedBy is required", "flipped_by=jody stays in force"));
	}

	@Test
	void aMisspelledPathIsRefused() throws Exception {
		ConfigOverrides o = overrides();
		o.bootConfigs();

		write(by("jody").addPaths("configs.oauth_config.enabel").build());
		o.poll();

		assertTrue(installs.isEmpty());
		assertTrue(logged("REFUSED", "configs.oauth_config.enabel", "names no field"));
	}

	@Test
	void aPathOutsideConfigsAndTheSignupsFlagIsRefused() throws Exception {
		ConfigOverrides o = overrides();
		o.bootConfigs();

		write(by("jody").addPaths("flipped_by").build());
		o.poll();
		write(by("jody").addPaths("configs.oauth_config").build());
		o.poll();

		assertTrue(installs.isEmpty(), "neither a non-config path nor a whole-service replacement is a field override");
	}

	@Test
	void aFileThatIsNotAConfigOverrideIsRefused() throws Exception {
		ConfigOverrides o = overrides();
		o.bootConfigs();

		Files.writeString(file, "{\"flipped_by\": \"jody\", \"pathz\": []}");
		o.poll();

		assertTrue(installs.isEmpty());
		assertTrue(logged("REFUSED", "is not a ConfigOverride"));
	}

	// ------------------------------------------------------------------ fuzz target (just fuzz)

	/** The paths a fuzzed override picks from, beside paths of its own. */
	private static final String[] FUZZ_PATHS = {
			"configs.oauth_config.enable",
			"configs.oauth_config.session_timeout_seconds",
			"configs.oauth_config.providers",
			"configs.llmproxy_config.blocked_callers",
			"configs.oauth_config",
			"configs",
			"people_signups_paused",
			"flipped_by",
	};

	/**
	 * Whatever the file holds, a poll applies the override whole or refuses it
	 * whole, and never throws. Applied: exactly the services its paths name are
	 * installed, each a valid Config, and the sign-ups flag is the override's
	 * when a path names it. Refused: nothing is installed and the flag stays the
	 * bundle's.
	 */
	@FuzzTest(maxDuration = "30s")
	void anyOverrideFileIsAppliedWholeOrRefusedWhole(FuzzedDataProvider data) throws Exception {
		installs.clear();
		log.list.clear();
		Files.deleteIfExists(file);
		ConfigOverrides o = overrides();
		o.bootConfigs();

		byte[] bytes;
		if (data.consumeBoolean()) {
			Kernel.ConfigOverride.Builder override = Kernel.ConfigOverride.newBuilder()
					.setFlippedBy(data.consumeBoolean() ? "jody" : utf8(data.consumeString(16)))
					.setReason(utf8(data.consumeString(32)))
					.setFlippedAtMs(data.consumeLong())
					.setPeopleSignupsPaused(data.consumeBoolean());
			int paths = data.consumeInt(0, 3);
			for (int i = 0; i < paths; i++) {
				override.addPaths(data.consumeBoolean() ? data.pickValue(FUZZ_PATHS) : utf8(data.consumeString(64)));
			}
			Llmproxy.Config.Builder llmproxy = Llmproxy.Config.newBuilder();
			int callers = data.consumeInt(0, 2);
			for (int i = 0; i < callers; i++) {
				llmproxy.addBlockedCallers(utf8(data.consumeString(64)));
			}
			override.setConfigs(ServicesConfig.Services.newBuilder()
					.setOauthConfig(Oauth.Config.newBuilder()
							.setEnable(data.consumeBoolean())
							.setSessionTimeoutSeconds(data.consumeInt()))
					.setLlmproxyConfig(llmproxy));
			bytes = JsonFormat.printer().print(override.build()).getBytes(StandardCharsets.UTF_8);
		} else {
			bytes = data.consumeRemainingAsBytes();
		}
		Files.write(file, bytes);

		o.poll();

		Kernel.ConfigOverride written = parsed(bytes);
		if (written == null || logged("REFUSED")) {
			assertTrue(installs.isEmpty(), "a refused override installed " + installs);
			assertFalse(o.peopleSignupsPaused(), "a refused override flipped the sign-ups flag");
			return;
		}
		Set<String> named = new TreeSet<>();
		for (String path : written.getPathsList()) {
			if (path.startsWith("configs.")) {
				named.add(path.split("\\.")[1]);
			}
		}
		if (named.isEmpty()) {
			assertTrue(installs.isEmpty(), "an override naming no service installed " + installs);
		} else {
			assertEquals(1, installs.size(), "one poll is one install");
			ServicesConfig.Services installed = installs.get(0);
			Set<String> fields = new TreeSet<>();
			for (Descriptors.FieldDescriptor fd : installed.getAllFields().keySet()) {
				fields.add(fd.getName());
			}
			assertEquals(named, fields, "the services installed are the ones the paths name");
			com.github.tacplusdev.kernel.model.types.generated.services_config.Helpers.validateServices(installed);
		}
		assertEquals(written.getPathsList().contains("people_signups_paused") && written.getPeopleSignupsPaused(),
				o.peopleSignupsPaused());
	}

	/** The file's bytes as ConfigOverrides reads them: blank is no override; null when it is not one. */
	private static Kernel.ConfigOverride parsed(byte[] bytes) {
		String json = new String(bytes, StandardCharsets.UTF_8);
		if (json.isBlank()) {
			return Kernel.ConfigOverride.getDefaultInstance();
		}
		Kernel.ConfigOverride.Builder b = Kernel.ConfigOverride.newBuilder();
		try {
			JsonFormat.parser().merge(json, b);
		} catch (IOException e) {
			return null;
		}
		return b.build();
	}

	/** A string as a proto string field holds it: valid UTF-8, so a lone surrogate becomes '?'. */
	private static String utf8(String s) {
		return new String(s.getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8);
	}
}
