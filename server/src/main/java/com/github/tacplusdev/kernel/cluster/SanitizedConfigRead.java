// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.DeploymentConfigRead.DeploymentConfigReadHandler;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.google.protobuf.ByteString;
import com.google.protobuf.CodedOutputStream;

import java.io.IOException;
import java.util.function.Supplier;

/**
 * The Admiral's local read of the effective config. The handler makes no outgoing call.
 * The generated sanitizer redacts only annotated leaves. Service configs in other packages
 * and PeopleIdpCredential.client_secret are omitted until their owners annotate them.
 * Marking them from kernel breaks consumers' code generation (kernel#71).
 */
final class SanitizedConfigRead implements DeploymentConfigReadHandler {
	private static final String ADMIRAL = "/system/services/admiral";

	private final Supplier<Kernel.Config> effective;

	SanitizedConfigRead(Supplier<Kernel.Config> effective) {
		this.effective = effective;
	}

	@Override
	public Kernel.SanitizedConfig getSanitizedConfig(Caller caller, Kernel.GetSanitizedConfigRequest request) {
		if (!isSystemAdmiral(caller)) {
			throw new ProtoException(ProtoException.PERMISSION_DENIED, "only the system Admiral may read deployment config");
		}
		Kernel.Config sanitized = sanitize(effective.get());
		ByteString.Output bytes = ByteString.newOutput(sanitized.getSerializedSize());
		CodedOutputStream output = CodedOutputStream.newInstance(bytes);
		output.useDeterministicSerialization();
		try {
			sanitized.writeTo(output);
			output.flush();
		} catch (IOException e) {
			throw ProtoException.newErrGeneral(e, "could not encode sanitized deployment config");
		}
		return Kernel.SanitizedConfig.newBuilder().setConfig(bytes.toByteString()).build();
	}

	static Kernel.Config sanitize(Kernel.Config effective) {
		var input = effective.toBuilder().clearTenants().clearConfigs();
		for (var credential : input.getPeopleIdpCredentialsBuilderList()) {
			credential.clearClientSecret();
		}
		return Helpers.redactConfig(input.build());
	}

	private static boolean isSystemAdmiral(Caller caller) {
		if (caller == null) {
			return false;
		}
		try {
			return ADMIRAL.equals(TraceTokens.compactSubject(caller.getSubject()));
		} catch (ProtoException malformedSubject) {
			return false;
		}
	}
}
