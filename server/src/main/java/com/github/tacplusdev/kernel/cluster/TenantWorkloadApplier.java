// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.cluster.TenantWorkloadResources.Resource;
import com.github.tacplusdev.kernel.model.chassis.httpclient.HttpStatusException;
import com.github.tacplusdev.kernel.model.chassis.httpclient.RequestOptions;
import com.github.tacplusdev.kernel.model.chassis.httpclient.TypedClient;
import com.github.tacplusdev.kernel.model.chassis.httpclient.TypedResponse;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.Strictness;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiConsumer;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/** Create-only delivery of a ready tenant's bootstrap declarations. Readiness is checked separately. */
final class TenantWorkloadApplier implements BiConsumer<String, List<Kernel.BootstrapWorkload>> {
    private static final String OWNER = "kernel.tacplus.dev/workload-owner";
    private static final Set<String> FRESH_METADATA = Set.of("name", "namespace", "labels", "annotations");
    private static final Gson JSON = new GsonBuilder().setStrictness(Strictness.STRICT).create();

    private final URI apiServer;
    private final TypedClient client;
    private final String deployment;
    private final Map<String, Kernel.BootstrapTenant> tenants;
    private final Predicate<Kernel.BootstrapTenant> active;

    TenantWorkloadApplier(URI apiServer, Supplier<String> token, TypedClient client, String deployment,
            List<Kernel.BootstrapTenant> tenants, Predicate<Kernel.BootstrapTenant> active) {
        this.active = active;
        if (apiServer.getRawPath() != null && !apiServer.getRawPath().isEmpty() && !apiServer.getRawPath().equals("/")) {
            throw new IllegalArgumentException("apiServer must have no path");
        }
        this.apiServer = apiServer;
        this.client = client.withHeaderProvider(KubernetesApiClient.serviceAccountHeaders(token));
        this.deployment = deployment;
        this.tenants = tenants.stream().collect(Collectors.toUnmodifiableMap(Kernel.BootstrapTenant::getTid,
                tenant -> tenant, (first, second) -> {
                    throw new IllegalArgumentException("Duplicate bootstrap tid");
                }));
    }

    @Override
    public void accept(String tid, List<Kernel.BootstrapWorkload> workloads) {
        for (var object : prepare(tid, workloads)) {
            requireActive(tid);
            reconcile(tid, object);
        }
    }

    /** Read-only pass. Verify every declared controller before looking up any claims. */
    boolean ready(String tid, List<Kernel.BootstrapWorkload> workloads) {
        var desired = prepare(tid, workloads);
        var observed = new HashMap<String, JsonObject>();
        for (var object : desired) {
            if (TenantWorkloadReadiness.controller(object.resource())) {
                requireActive(tid);
                var body = read(object);
                if (body == null) {
                    return false;
                }
                observed.put(object.resource().objectPath(), body);
            }
        }
        return TenantWorkloadReadiness.ready(desired.stream().map(Desired::resource).toList(), observed,
                path -> observed.computeIfAbsent(path, this::readClaim));
    }

    private List<Desired> prepare(String tid, List<Kernel.BootstrapWorkload> workloads) {
        var tenant = tenants.get(tid);
        if (tenant == null || !tenant.getWorkloadsList().equals(workloads)) {
            throw new IllegalArgumentException("Undeclared tenant workloads");
        }
        // The default validator refuses even Coop RBAC. Finish all preparation before the first GET.
        var resources = TenantWorkloadResources.prepare(deployment, tenant.getName(), tid, tenant.getWorkloadsList());
        return resources.stream().map(resource -> prepare(tenant.getName(), resource)).toList();
    }

    private record Desired(Resource resource, JsonObject body, String owner) {
        @Override
        public String toString() {
            return resource.toString();
        }
    }

    private static Desired prepare(String tenant, Resource resource) {
        var body = JSON.fromJson(resource.json(), JsonObject.class);
        var metadata = body.getAsJsonObject("metadata");
        if (!FRESH_METADATA.containsAll(metadata.keySet())
                || body.keySet().stream().anyMatch("status"::equalsIgnoreCase)) {
            throw new IllegalArgumentException("Expected fresh workload metadata");
        }
        for (String field : List.of("labels", "annotations")) {
            if (metadata.has(field) && (!metadata.get(field).isJsonObject()
                    || metadata.getAsJsonObject(field).entrySet().stream().anyMatch(e -> !isString(e.getValue())))) {
                throw new IllegalArgumentException("Invalid workload metadata");
            }
        }
        if (!metadata.has("annotations")) {
            metadata.add("annotations", new JsonObject());
        }
        var annotations = metadata.getAsJsonObject("annotations");
        if (annotations.has(OWNER)) {
            throw new IllegalArgumentException("Reserved workload annotation");
        }
        // The declaration includes the deployment and permanent tid in metadata.namespace.
        String owner = fingerprint(tenant, body);
        annotations.addProperty(OWNER, owner);
        return new Desired(resource, body, owner);
    }

    // Ignore map ordering, retain sequence order and JSON types. Never hash API defaults on replay.
    private static JsonElement sorted(JsonElement value) {
        if (value.isJsonObject()) {
            var object = value.getAsJsonObject();
            var result = new JsonObject();
            object.keySet().stream().sorted().forEach(key -> result.add(key, sorted(object.get(key))));
            return result;
        }
        if (value.isJsonArray()) {
            var result = new JsonArray();
            value.getAsJsonArray().forEach(item -> result.add(sorted(item)));
            return result;
        }
        return value;
    }

    private static String fingerprint(String tenant, JsonObject body) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            return "v1-" + HexFormat.of().formatHex(digest.digest(
                    (tenant + "\n" + sorted(body)).getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable");
        }
    }

    private void requireActive(String tid) {
        if (!active.test(tenants.get(tid))) {
            throw new IllegalStateException("Tenant workload reconciliation no longer active");
        }
    }

    private void reconcile(String tid, Desired desired) {
        if (read(desired) != null) {
            return;
        }
        // The tenant or leadership can change while the GET is in flight.
        requireActive(tid);
        var resource = desired.resource();
        TypedResponse<String> response;
        try {
            // trace: unrelated: the Kubernetes API server takes no trace_id.
            response = client.doPostResponse(apiServer.resolve(resource.collectionPath()).toString(),
                    desired.body().toString().getBytes(StandardCharsets.UTF_8), TenantWorkloadApplier::utf8,
                    RequestOptions.NONE);
        } catch (HttpStatusException e) {
            if (e.statusCode() == 409 && read(desired) != null) {
                return;
            }
            throw failure(resource.kind(), "POST", e.statusCode());
        } catch (RuntimeException e) {
            throw failure(resource.kind(), "POST", 0);
        }
        verify(desired, response, "POST", 201);
    }

    private JsonObject read(Desired desired) {
        var resource = desired.resource();
        var response = get(resource.objectPath(), resource.kind(), desired);
        return response == null ? null : verify(desired, response, "GET", 200);
    }

    private JsonObject readClaim(String path) {
        String kind = "PersistentVolumeClaim";
        var response = get(path, kind, null);
        return response == null ? null : parse(response, kind, "GET", 200);
    }

    private TypedResponse<String> get(String path, String kind, Desired desired) {
        try {
            // trace: unrelated: the Kubernetes API server takes no trace_id.
            return client.doGetResponse(apiServer.resolve(path).toString(),
                    TenantWorkloadApplier::utf8, RequestOptions.NONE);
        } catch (HttpStatusException e) {
            // Claims are read-only. Only an exact Kubernetes NotFound permits creation.
            if (e.statusCode() == 404 && (desired == null || notFound(desired, e.body()))) {
                return null;
            }
            throw failure(kind, "GET", e.statusCode());
        } catch (RuntimeException e) {
            throw failure(kind, "GET", 0);
        }
    }

    private static boolean notFound(Desired desired, byte[] bytes) {
        try {
            var status = JSON.fromJson(utf8(bytes), JsonObject.class);
            var details = status.getAsJsonObject("details");
            String path = desired.resource().collectionPath();
            String version = string(desired.body(), "apiVersion");
            String group = version.equals("v1") ? "" : version.substring(0, version.indexOf('/'));
            return "Status".equals(string(status, "kind")) && "NotFound".equals(string(status, "reason"))
                    && (!status.has("code") || "404".equals(status.get("code").toString()))
                    && (!status.has("status") || "Failure".equals(string(status, "status")))
                    && (!status.has("apiVersion") || "v1".equals(string(status, "apiVersion")))
                    && desired.resource().name().equals(string(details, "name"))
                    && path.substring(path.lastIndexOf('/') + 1).equals(string(details, "kind"))
                    && (group.isEmpty() && !details.has("group") || group.equals(string(details, "group")));
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static JsonObject parse(TypedResponse<String> response, String kind, String method, int expected) {
        if (response.statusCode() != expected) {
            throw failure(kind, method, response.statusCode());
        }
        try {
            return JSON.fromJson(response.body(), JsonObject.class);
        } catch (RuntimeException e) {
            throw failure(kind, method, 0);
        }
    }

    private static JsonObject verify(Desired desired, TypedResponse<String> response, String method, int expected) {
        var object = parse(response, desired.resource().kind(), method, expected);
        try {
            var metadata = object.getAsJsonObject("metadata");
            var declared = desired.body();
            String uid = string(metadata, "uid");
            if (declared.get("apiVersion").equals(object.get("apiVersion"))
                    && desired.resource().kind().equals(string(object, "kind"))
                    && desired.resource().name().equals(string(metadata, "name"))
                    && declared.getAsJsonObject("metadata").get("namespace").equals(metadata.get("namespace"))
                    && uid != null && !uid.isBlank() && !metadata.has("deletionTimestamp")
                    && !metadata.has("ownerReferences")
                    && desired.owner().equals(string(metadata.getAsJsonObject("annotations"), OWNER))) {
                return object;
            }
        } catch (RuntimeException e) {
            // Parser errors and response bodies can contain sensitive data.
        }
        throw new IllegalStateException("Unverified Kubernetes " + desired.resource().kind() + " after " + method);
    }

    private static boolean isString(JsonElement value) {
        return value != null && value.isJsonPrimitive() && value.getAsJsonPrimitive().isString();
    }

    private static String string(JsonObject object, String key) {
        var value = object.get(key);
        return isString(value) ? value.getAsString() : null;
    }

    private static String utf8(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static IllegalStateException failure(String kind, String method, int code) {
        return new IllegalStateException("Kubernetes " + method + " " + kind + " failed"
                + (code == 0 ? "" : " HTTP " + code));
    }
}
