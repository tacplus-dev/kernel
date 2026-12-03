package com.github.tacplusdev.kernel.codegen;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Generated code calls the accessors protoc's Java generator writes, so a field's
 * accessor name must be spelled as protoc spells it. protoc capitalizes a letter
 * that follows a digit, which toPascalCase does not: tacplus 2.8's
 * {@code grpcconfig.Config.k8s_token_file} has the getter
 * {@code getK8STokenFile()}, and a serializer calling {@code getK8sTokenFile()}
 * did not compile.
 */
class StringUtilsTest {

	@Test
	void anAccessorIsSpelledAsProtocSpellsIt() {
		assertEquals("K8STokenFile", StringUtils.toProtoAccessorName("k8s_token_file"));
		assertEquals("ExpiresAtMs", StringUtils.toProtoAccessorName("expires_at_ms"));
		assertEquals("Oauth2Client", StringUtils.toProtoAccessorName("oauth2_client"));
		assertEquals("S3Bucket", StringUtils.toProtoAccessorName("s3bucket"));
		assertEquals("Tid", StringUtils.toProtoAccessorName("tid"));
	}
}
