// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements.TokenEntitlements;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass.TenantConfig;
import com.github.tacplusdev.kernel.model.types.sys.token.Helpers;
import com.github.tacplusdev.kernel.model.types.sys.token.TokenOuterClass.JwtPayloadType;
import com.google.gson.JsonElement;
import com.google.gson.JsonParser;
import com.google.protobuf.Descriptors.FieldDescriptor;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Message;
import com.google.protobuf.util.JsonFormat;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Cred pairs are credentials and their grants. OPA's entitlements policy maps people's IdP
 * claims to grants, and person tokens are not bounded by the tenant ceiling at mint. OAuth
 * providers, claim matchers and sign-in settings decide which identities become principals
 * of the tenant. OPA's proxy policy controls access. New fields therefore require grant
 * authority until reviewed. A provider secret's value carries no principal authority and
 * rotating it remains a config edit.
 */
final class TenantConfigAuthority {
    static final Set<String> NON_AUTHORITY_FIELDS = Set.of(
            "credentials.KernelTenantConfig.workload_keys",
            "credentials.KernelTenantConfig.workload_key_policy",
            "credentials.CredPair.description",
            "oauth.OAuthProvider.client_secret",
            "oauth.OAuthTenantConfig.signin_idp_client_secret",
            "tenant_config.TenantConfig.stratum");

    private TenantConfigAuthority() {
    }

    record Changes(Set<String> credPairIds, boolean other) {
    }

    static Changes between(TenantConfig stored, TenantConfig requested) {
        var before = pairsById(stored);
        var after = pairsById(requested);
        var changed = new HashSet<>(before.keySet());
        changed.addAll(after.keySet());
        changed.removeIf(id -> Objects.equals(before.get(id), after.get(id)));
        return new Changes(Set.copyOf(changed), !otherFields(stored).equals(otherFields(requested)));
    }

    private static Map<String, List<Message>> pairsById(TenantConfig config) {
        var result = new HashMap<String, List<Message>>();
        for (var pair : config.getKernel().getCredPairsList()) {
            // Keep every version, even for older data with a repeated id. Relative
            // order within that id matters when a credential lookup takes the first.
            result.computeIfAbsent(pair.getId(), ignored -> new ArrayList<>()).add(authorityFields(pair));
        }
        return result;
    }

    private static Message otherFields(TenantConfig config) {
        var builder = config.toBuilder();
        // Materialize the kernel container on both sides: installing the first
        // pair in a new tenant is a pair edit under the usual delegation scope.
        builder.getKernelBuilder().clearCredPairs();
        return authorityFields(builder.build());
    }

    static String otherFieldName(TenantConfig stored, TenantConfig requested) {
        var before = otherFields(stored);
        var after = otherFields(requested);
        for (var field : before.getDescriptorForType().getFields()) {
            if (!Objects.equals(before.getAllFields().get(field), after.getAllFields().get(field))) {
                return field.getFullName();
            }
        }
        return "TenantConfig unknown fields";
    }

    private static Message authorityFields(Message message) {
        var result = message.toBuilder();
        for (var entry : message.getAllFields().entrySet()) {
            var field = entry.getKey();
            if (NON_AUTHORITY_FIELDS.contains(field.getFullName())
                    || field.getName().equals("trace_id") || field.getName().equals("noop")) {
                result.clearField(field);
            } else if (field.getJavaType() == FieldDescriptor.JavaType.MESSAGE) {
                if (field.isRepeated()) {
                    for (int i = 0; i < message.getRepeatedFieldCount(field); i++) {
                        result.setRepeatedField(field, i, authorityFields((Message) message.getRepeatedField(field, i)));
                    }
                } else {
                    result.setField(field, authorityFields((Message) entry.getValue()));
                }
            }
        }
        return result.build();
    }

    static TokenEntitlements callerEntitlements(Caller caller) {
        if (caller == null || caller.getTokenPayload() == null || caller.getTokenPayload().isBlank()) {
            return TokenEntitlements.getDefaultInstance();
        }
        try {
            JsonElement claim = JsonParser.parseString(caller.getTokenPayload()).getAsJsonObject()
                    .get(Helpers.jwtPayloadTypeToString(JwtPayloadType.JWT_PAYLOAD_TYPE_SERVICE_ENTITLEMENTS));
            if (claim != null && claim.isJsonPrimitive() && claim.getAsJsonPrimitive().isString()) {
                claim = JsonParser.parseString(claim.getAsString());
            }
            if (claim != null && claim.isJsonObject()) {
                var entitlements = TokenEntitlements.newBuilder();
                JsonFormat.parser().ignoringUnknownFields().merge(claim.toString(), entitlements);
                return entitlements.build();
            }
        } catch (RuntimeException | InvalidProtocolBufferException ignored) {
            // A malformed claim grants nothing. Parser errors can contain token content.
        }
        return TokenEntitlements.getDefaultInstance();
    }
}
