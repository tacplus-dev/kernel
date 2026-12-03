package com.github.tacplusdev.kernel.codegen;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The generated code calls protoc's Java accessors, so it must name them as
 * protoc does: a letter after a digit is capitalized too. tacplus 2.8's
 * {@code grpcconfig.Config.k8s_token_file} is {@code getK8STokenFile()}, not
 * {@code getK8sTokenFile()}, and the compact serializer kernel generates for it
 * did not compile.
 */
class ProtoAccessorNameTest {

	@Test
	void namesAccessorsAsProtocDoes() {
		assertEquals("K8STokenFile", StringUtils.protoAccessorName("k8s_token_file"));
		assertEquals("FooBar", StringUtils.protoAccessorName("foo_bar"));
		assertEquals("IpV4Addr", StringUtils.protoAccessorName("ip_v4_addr"));
		assertEquals("Field2", StringUtils.protoAccessorName("field2"));
		assertEquals("ExpiresAtMs", StringUtils.protoAccessorName("expires_at_ms"));
		assertEquals("TenantId", StringUtils.protoAccessorName("tenantId"));
	}
}
