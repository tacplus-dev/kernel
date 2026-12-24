// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.common.hazelcast.Hazelcast;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.host.HostOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.logger.Logger;
import com.github.tacplusdev.kernel.model.types.sys.spec.Spec;
import com.github.tacplusdev.kernel.model.types.sys.x509.X509;
import com.google.common.primitives.Bytes;
import com.google.gson.JsonParser;
import com.google.protobuf.ByteString;
import com.google.protobuf.Descriptors.FieldDescriptor;
import com.google.protobuf.Descriptors.FieldDescriptor.JavaType;
import com.google.protobuf.Message;
import com.google.protobuf.util.JsonFormat;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SanitizedConfigCoverageTest {

	private static final Pattern SENSITIVE_NAME = Pattern.compile(
			"(?:^|_)[^_]*(?:secret|password|passwd|token|key|private|credential)s?(?:_|$)");

	record Plant(String path, String value, boolean bytes) {
		String jsonValue() {
			return bytes ? Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8)) : value;
		}
	}

	record Fixture(Kernel.Config config, List<Plant> plants) {
		void checkRepresentations(Kernel.Config message, byte[] wire, boolean planted) throws Exception {
			String text = message.toString();
			String json = JsonParser.parseString(JsonFormat.printer().print(message)).toString();
			List<String> failures = new ArrayList<>();
			for (Plant plant : plants) {
				List<String> formats = new ArrayList<>();
				if (text.contains(plant.value()) != planted) {
					formats.add("text");
				}
				if ((Bytes.indexOf(wire, plant.value().getBytes(StandardCharsets.UTF_8)) >= 0) != planted) {
					formats.add("wire");
				}
				if ((json.contains(plant.jsonValue()) || json.contains(plant.value())) != planted) {
					formats.add("JSON");
				}
				if (!formats.isEmpty()) {
					failures.add(plant.path() + " " + formats);
				}
			}
			assertTrue(failures.isEmpty(), () -> (planted ? "Missing plants" : "Leaked fields")
					+ "\n" + String.join("\n", failures));
		}
	}

	static Fixture plantedConfig() throws Exception {
		return plantedConfig(0, new int[]{1});
	}

	private static Fixture plantedConfig(int variant, int[] variants) throws Exception {
		List<Plant> plants = new ArrayList<>();
		Kernel.Config.Builder config = Kernel.Config.newBuilder();
		plantFields(config, "", false, new HashSet<>(), plants, variant, variants);
		config.setClusterName("read-test").setNodeCount(1)
				.addMembers(HostOuterClass.Host.newBuilder().setHost("127.0.0.1").setPort(5001))
				.setNetwork(com.github.tacplusdev.kernel.model.types.common.hazelcast.Helpers
						.networkConfigDefaults(Hazelcast.NetworkConfig.getDefaultInstance()))
				.setLogger(Logger.LoggerConfig.newBuilder().setFormat(Logger.Format.FORMAT_JSON)
						.setLevel(Logger.Level.LEVEL_INFO))
				.setRateLimit(Hazelcast.RateLimitConfig.getDefaultInstance())
				.setTls(chain("tls", plants)).setSigningCa(chain("signing_ca", plants))
				.addTenants(Kernel.BootstrapTenant.newBuilder().setName("acme")
						.addWorkloads(Kernel.BootstrapWorkload.newBuilder().setManifestYaml("workload-marker")));
		plants.add(new Plant("tenants[].workloads[].manifest_yaml", "workload-marker", false));
		config.getPeopleIdpCredentialsBuilder(0).setClientId("public-client-id")
				.setProvider(Kernel.PeopleIdpProvider.PEOPLE_IDP_PROVIDER_GOOGLE);
		Kernel.Config live = Helpers.configDefaults(config.build()).build();
		Helpers.validateConfig(live);
		return new Fixture(live, List.copyOf(plants));
	}

	private static X509.X509CertChain chain(String name, List<Plant> plants) throws Exception {
		var chain = KernelReadinessGatedOnListenerTest.selfSignedChain(name).toBuilder();
		chain.getKeyBuilder().setCreated(1_800_000_000L);
		plants.add(new Plant(name + ".key.base64", chain.getKey().getBase64(), false));
		return chain.build();
	}

	// Follow each field edge once per path, including one nested level of a recursive
	// Directory. A map entry's key and tacplus's injected trace_id are identifiers.
	private static void plantFields(Message.Builder builder, String prefix, boolean service,
			Set<FieldDescriptor> ancestors, List<Plant> plants, int variant, int[] variants) throws Exception {
		for (FieldDescriptor field : builder.getDescriptorForType().getFields()) {
			// One write replaces every other arm of a oneof. Exercise each arm
			// in a separate fixture so every marker actually exists on the wire.
			var oneof = field.getContainingOneof();
			if (oneof != null) {
				variants[0] = Math.max(variants[0], oneof.getFieldCount());
				if (field != oneof.getFields().get(variant % oneof.getFieldCount())) continue;
			}
			String name = field.getName();
			if ((name.equals("trace_id") && field.getNumber() == 200)
					|| (field.getContainingType().getOptions().getMapEntry() && name.equals("key"))) {
				continue;
			}
			String path = prefix + name + (field.isRepeated() ? "[]" : "");
			if (field.getJavaType() == JavaType.MESSAGE && ancestors.add(field)) {
				if (service && field.getMessageType().equals(X509.X509CertChain.getDescriptor())) {
					set(builder, field, chain(path, plants));
					ancestors.remove(field);
					continue;
				}
				Message.Builder child = builder.newBuilderForField(field);
				boolean plantAll = service || field.getFullName().equals("kernel.Config.configs")
						|| (field.isMapField() && SENSITIVE_NAME.matcher(name).find());
				plantFields(child, path + ".", plantAll, ancestors, plants, variant, variants);
				ancestors.remove(field);
				if (!child.getAllFields().isEmpty()) {
					set(builder, field, child.build());
				}
			} else if (field.getJavaType() == JavaType.STRING || field.getJavaType() == JavaType.BYTE_STRING) {
				if (service || SENSITIVE_NAME.matcher(name).find()) {
					String value = marker(field, plants.size());
					boolean bytes = field.getJavaType() == JavaType.BYTE_STRING;
					set(builder, field, bytes ? ByteString.copyFromUtf8(value) : value);
					plants.add(new Plant(path, value, bytes));
				}
			} else if (service) {
				// Supply the scalar constraints on the enclosing service fixtures too.
				if (field.getOptions().hasExtension(Spec.defaultInt)) {
					long n = field.getOptions().getExtension(Spec.defaultInt);
					if (field.getJavaType() == JavaType.INT) {
						builder.setField(field, (int) n);
					} else {
						builder.setField(field, n);
					}
				} else if (field.getOptions().getExtension(Spec.assertEnumDefined)) {
					builder.setField(field, field.getEnumType().getValues().get(1));
				} else if (field.getFullName().equals("opalib.OpaPolicy.created") || field.getFullName().equals("jwk.Jwk.created")) {
					builder.setField(field, 1_800_000_000L);
				} else if (!field.isRepeated()
						&& (field.getJavaType() == JavaType.INT || field.getJavaType() == JavaType.LONG)
						&& (field.getOptions().hasExtension(Spec.assertGe) || field.getOptions().hasExtension(Spec.assertGt))) {
					// A lower bound with no default is an opt-in's required setting: take
					// the least value it admits. Zero is left unset, so presence is unchanged.
					var options = field.getOptions();
					long n = Math.max(options.hasExtension(Spec.assertGe) ? options.getExtension(Spec.assertGe) : Long.MIN_VALUE,
							options.hasExtension(Spec.assertGt) ? options.getExtension(Spec.assertGt) + 1 : Long.MIN_VALUE);
					if (n != 0 && field.getJavaType() == JavaType.INT) {
						builder.setField(field, (int) n);
					} else if (n != 0) {
						builder.setField(field, n);
					}
				}
			}
		}
	}

	private static void set(Message.Builder builder, FieldDescriptor field, Object value) {
		if (field.isRepeated()) {
			builder.addRepeatedField(field, value);
		} else {
			builder.setField(field, value);
		}
	}

	private static String marker(FieldDescriptor field, int index) {
		String marker = "PLANTED-" + index + "-" + UUID.randomUUID();
		var options = field.getOptions();
		// A merged service may have a shorter byte bound than a UUID marker.
		if (!field.isRepeated() && options.hasExtension(Spec.assertMaxSize)) {
			int max = options.getExtension(Spec.assertMaxSize);
			if (max > 0 && max < marker.length()) {
				marker = marker.substring(marker.length() - max);
			}
		}
		if (options.hasExtension(Spec.assertUrl)) {
			return "https://example.test/" + marker;
		}
		if (options.getExtension(Spec.assertHost)) {
			return marker + ".test";
		}
		if (options.getExtension(Spec.assertBase64)) {
			return Base64.getEncoder().encodeToString(marker.getBytes(StandardCharsets.UTF_8));
		}
		if (options.getExtension(Spec.assertSemver)) {
			return "1.0.0-" + marker;
		}
		if (options.hasExtension(Spec.assertFilePath)) {
			return "/" + marker;
		}
		return marker;
	}

	@Test
	void redactsEveryPlantedLeafWithoutChangingTheInput() throws Exception {
		int[] variants = {1};
		for (int variant = 0; variant < variants[0]; variant++) {
			checkRedaction(plantedConfig(variant, variants));
		}
	}

	private void checkRedaction(Fixture fixture) throws Exception {
		Kernel.Config full = fixture.config();
		byte[] before = full.toByteArray();
		Kernel.Config copy = Kernel.Config.parseFrom(before);
		// The service configs come from other repos' heads, so pin what must be planted, not how many.
		var paths = fixture.plants().stream().map(Plant::path).toList();
		for (String service : List.of("gateway", "oauth", "llmproxy", "opa", "eventbus")) {
			assertTrue(paths.stream().anyMatch(p -> p.startsWith("configs." + service + "_config.")), service);
		}
		assertTrue(paths.stream().anyMatch(p -> p.startsWith("people_idp_credentials") && p.endsWith(".client_secret")), "idp secret");
		assertTrue(paths.stream().anyMatch(p -> p.startsWith("tenants") && p.endsWith(".manifest_yaml")), "bootstrap workload");
		fixture.checkRepresentations(full, before, true);
		Kernel.Config sanitized = SanitizedConfigRead.sanitize(full);
		assertEquals(copy, full);
		assertArrayEquals(before, full.toByteArray());
		fixture.checkRepresentations(sanitized, sanitized.toByteArray(), false);
		assertFalse(sanitized.hasConfigs());
		assertEquals(full.getPeopleIdpCredentialsCount(), sanitized.getPeopleIdpCredentialsCount());
		for (int i = 0; i < full.getPeopleIdpCredentialsCount(); i++) {
			var credential = sanitized.getPeopleIdpCredentials(i);
			assertEquals("", credential.getClientSecret());
			assertEquals(full.getPeopleIdpCredentials(i).getClientId(), credential.getClientId());
		}
		assertEquals("REDACTED", sanitized.getTls().getKey().getBase64());
		assertEquals("REDACTED", sanitized.getSigningCa().getKey().getBase64());
	}
}
