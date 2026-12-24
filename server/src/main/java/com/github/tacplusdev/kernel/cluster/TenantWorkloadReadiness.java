// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.cluster.TenantWorkloadResources.Resource;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.regex.Pattern;

/** Evaluates one prepared tenant group against a snapshot keyed by Kubernetes object path. */
final class TenantWorkloadReadiness {
    private static final Pattern CLAIM_NAME = Pattern.compile(
            "[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*");

    private TenantWorkloadReadiness() {}

    static boolean ready(List<Resource> declared, Map<String, JsonObject> observed) {
        return ready(declared, observed, observed::get);
    }

    static boolean controller(Resource resource) {
        return resource.kind().equals("Deployment") || resource.kind().equals("StatefulSet");
    }

    static boolean ready(List<Resource> declared, Map<String, JsonObject> observed,
            Function<String, JsonObject> claimAt) {
        boolean hasController = false;
        for (var resource : declared) {
            if (!controller(resource)) {
                continue;
            }
            hasController = true;
            var desired = JsonParser.parseString(resource.json()).getAsJsonObject();
            String namespace = string(desired.getAsJsonObject("metadata"), "namespace");
            var body = observed.get(resource.objectPath());
            var spec = object(desired, "spec");
            if (!live(body, "apps/v1", resource.kind(), namespace, resource.name()) || spec == null) {
                return false;
            }
            long replicas = spec.has("replicas") ? number(spec, "replicas") : 1;
            if (replicas < 1 || replicas > Integer.MAX_VALUE || !rolledOut(body, replicas)
                    || !claimsBound(resource, namespace, spec, replicas, claimAt)) {
                return false;
            }
        }
        return hasController;
    }

    private static boolean rolledOut(JsonObject body, long replicas) {
        var status = object(body, "status");
        long generation = number(object(body, "metadata"), "generation");
        if (generation < 1 || number(status, "observedGeneration") != generation
                || number(object(body, "spec"), "replicas") != replicas
                || number(status, "replicas") != replicas
                || number(status, "updatedReplicas") != replicas
                || number(status, "readyReplicas") != replicas
                || number(status, "availableReplicas") != replicas) {
            return false;
        }
        if ("Deployment".equals(string(body, "kind"))) {
            return !status.has("unavailableReplicas") || number(status, "unavailableReplicas") == 0;
        }
        String current = string(status, "currentRevision");
        return number(status, "currentReplicas") == replicas
                && current != null && !current.isBlank() && current.equals(string(status, "updateRevision"));
    }

    private static boolean claimsBound(Resource resource, String namespace, JsonObject spec, long replicas,
            Function<String, JsonObject> claimAt) {
        var pod = object(object(spec, "template"), "spec");
        if (pod != null && pod.has("volumes")) {
            if (!pod.get("volumes").isJsonArray()) {
                return false;
            }
            for (var volume : pod.getAsJsonArray("volumes")) {
                if (!volume.isJsonObject()) {
                    return false;
                }
                var source = volume.getAsJsonObject();
                if (source.has("persistentVolumeClaim")
                        && !bound(namespace, string(object(source, "persistentVolumeClaim"), "claimName"), claimAt)) {
                    return false;
                }
            }
        }
        if (!resource.kind().equals("StatefulSet") || !spec.has("volumeClaimTemplates")) {
            return true;
        }
        var ordinals = object(spec, "ordinals");
        long start = ordinals != null && ordinals.has("start") ? number(ordinals, "start") : 0;
        if (start < 0 || start > Integer.MAX_VALUE || !spec.get("volumeClaimTemplates").isJsonArray()) {
            return false;
        }
        for (var template : spec.getAsJsonArray("volumeClaimTemplates")) {
            if (!template.isJsonObject()) {
                return false;
            }
            String name = string(object(template.getAsJsonObject(), "metadata"), "name");
            if (name == null || name.isBlank()) {
                return false;
            }
            for (long ordinal = start; ordinal < start + replicas; ordinal++) {
                if (!bound(namespace, name + "-" + resource.name() + "-" + ordinal, claimAt)) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean bound(String namespace, String name, Function<String, JsonObject> claimAt) {
        if (name == null || name.length() > 253 || !CLAIM_NAME.matcher(name).matches()) {
            return false;
        }
        var claim = claimAt.apply("/api/v1/namespaces/" + namespace + "/persistentvolumeclaims/" + name);
        String uid = string(object(claim, "metadata"), "uid");
        return live(claim, "v1", "PersistentVolumeClaim", namespace, name)
                && uid != null && !uid.isBlank()
                && "Bound".equals(string(object(claim, "status"), "phase"));
    }

    private static boolean live(JsonObject body, String version, String kind, String namespace, String name) {
        var metadata = object(body, "metadata");
        return metadata != null && !metadata.has("deletionTimestamp")
                && version.equals(string(body, "apiVersion")) && kind.equals(string(body, "kind"))
                && namespace.equals(string(metadata, "namespace")) && name.equals(string(metadata, "name"));
    }

    private static JsonObject object(JsonObject parent, String key) {
        var value = parent == null ? null : parent.get(key);
        return value != null && value.isJsonObject() ? value.getAsJsonObject() : null;
    }

    private static String string(JsonObject parent, String key) {
        var value = parent == null ? null : parent.get(key);
        return value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isString()
                ? value.getAsString() : null;
    }

    // All expected counts are nonnegative. Avoid Gson's coercion of strings and truncation of fractions.
    private static long number(JsonObject parent, String key) {
        var value = parent == null ? null : parent.get(key);
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isNumber()) {
            return -1;
        }
        try {
            return Long.parseLong(value.getAsString());
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
