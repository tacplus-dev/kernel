// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.httpclient.HttpStatusException;
import com.github.tacplusdev.kernel.model.chassis.httpclient.RequestOptions;
import com.github.tacplusdev.kernel.model.chassis.httpclient.TypedClient;
import com.github.tacplusdev.kernel.model.chassis.httpclient.TypedResponse;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.TenantNamespacePhase;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Asks deploymentproxy for tenant namespaces (kernel#135): one TenantNamespace
 * per tid, named by the tid, in kernel's fleet namespace.
 *
 * <p>Each request is kernel's own durable desired state, a
 * {@code TenantNamespaceRequest} in the disk snapshot, written before the
 * Kubernetes call it leads to. {@link #reconcile} and {@link #resume} take a
 * request one step further from wherever it was left, including after a
 * restart:
 *
 * <ul>
 *   <li>INTENDED: a random request token is recorded, then the object is
 *       created carrying it. An object of that name without the token is never
 *       adopted, and a create whose reply was lost is recognised by it.</li>
 *   <li>REQUESTED: the object's UID is pinned. Kernel waits for deploymentproxy
 *       to report Ready for the current generation.</li>
 *   <li>READY: the child namespace's name and UID are pinned. Only a READY
 *       request whose object still reports Ready means the namespace is in
 *       place.</li>
 *   <li>FAILED: the pinned TenantNamespace was deleted or replaced, or names
 *       another child. Kernel stops and never asks again on its own: a new
 *       object would be a new, empty namespace, not the one the tenant had.</li>
 * </ul>
 *
 * <p>Kernel cannot read Namespaces, so it trusts deploymentproxy's status for
 * the child: a lost or changed child shows as Ready False
 * (NamespaceIdentityMismatch), which leaves the request READY but not ready.
 *
 * <p>Every read is an authoritative GET, and only the API server's NotFound
 * for this very object counts as absence; nothing is inferred from a cache or
 * a missing watch event. A failed call changes nothing durable. A request is
 * only acted on by a requester with the fleet namespace and deployment it was
 * recorded under. Kernel's account may only get, list, watch and create
 * TenantNamespaces (deploymentproxy config/deployment-namespace/kernel.yaml),
 * so this class never updates or deletes one. One requester must own a
 * volume's requests. It calls the API server through the generated typed HTTP
 * client, which trusts only the in-cluster CA ({@link KubernetesApiClient}).
 */
final class TenantNamespaceRequester {

    static final String TOKEN_ANNOTATION = "kernel.tacplus.dev/request-token";

    private static final String API = "/apis/deploymentproxy.tacplus.dev/v1/namespaces/";
    // deploymentproxy's deployment name check (controller.go deploymentPattern).
    private static final Pattern DEPLOYMENT = Pattern.compile("^[a-z][a-z0-9-]{0,15}$");
    private static final Pattern NAMESPACE = Pattern.compile("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$");
    private static final int MAX_UID = 64;

    /** Where a request stands after a step. Only {@code ready} means the namespace is in place. */
    record Outcome(Kernel.TenantNamespaceRequest request, boolean ready, String detail) {}

    private final IdentitySnapshot snapshot;
    private final URI collection;
    private final TypedClient client;
    private final String fleetNamespace;
    private final String deployment;

    /**
     * @param snapshot       the loaded kernel snapshot that holds the requests
     * @param apiServer      the Kubernetes API server
     * @param token          kernel's service-account token, read per call (it rotates)
     * @param client         the client for the API server, trusting only its CA
     *                       ({@link KubernetesApiClient#trustingOnly})
     * @param fleetNamespace kernel's own (deployment) namespace
     * @param deployment     the deployment name deploymentproxy derives child names from
     */
    TenantNamespaceRequester(IdentitySnapshot snapshot, URI apiServer, Supplier<String> token, TypedClient client,
            String fleetNamespace, String deployment) {
        if (snapshot == null || apiServer == null || token == null || client == null) {
            throw new IllegalArgumentException("snapshot, apiServer, token and client are required");
        }
        if (apiServer.getRawPath() != null && !apiServer.getRawPath().isEmpty() && !apiServer.getRawPath().equals("/")) {
            throw new IllegalArgumentException("apiServer must have no path");
        }
        if (fleetNamespace == null || !NAMESPACE.matcher(fleetNamespace).matches()) {
            throw new IllegalArgumentException("fleet namespace is not a Kubernetes namespace name");
        }
        if (deployment == null || !DEPLOYMENT.matcher(deployment).matches()) {
            throw new IllegalArgumentException("deployment is not 1-16 characters of [a-z0-9-] starting with a letter");
        }
        this.snapshot = snapshot;
        this.collection = apiServer.resolve(API + fleetNamespace + "/tenantnamespaces");
        this.client = client.withHeaderProvider(KubernetesApiClient.serviceAccountHeaders(token));
        this.fleetNamespace = fleetNamespace;
        this.deployment = deployment;
    }

    /** Asks for tid's namespace if it was never asked for, then takes its request one step further. */
    synchronized Outcome reconcile(String tid) {
        if (!TenantIds.isWellFormed(tid)) {
            throw new IllegalArgumentException("tid is not 8 characters of [0-9a-z]");
        }
        var row = snapshot.tenantNamespaceRequests().get(tid);
        if (row == null) {
            row = Kernel.TenantNamespaceRequest.newBuilder().setTid(tid)
                    .setRequestToken(UUID.randomUUID().toString())
                    .setFleetNamespace(fleetNamespace).setDeployment(deployment)
                    .setPhase(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_INTENDED).build();
            snapshot.putTenantNamespaceRequest(row);
        }
        return step(row);
    }

    /** Takes every persisted request one step further, as after a restart. */
    synchronized Map<String, Outcome> resume() {
        var out = new LinkedHashMap<String, Outcome>();
        for (var row : snapshot.tenantNamespaceRequests().values()) {
            try {
                out.put(row.getTid(), step(row));
            } catch (RuntimeException e) {
                // One request that cannot advance must not hold up the others.
                out.put(row.getTid(), new Outcome(row, false, "cannot advance: " + e.getMessage()));
            }
        }
        return out;
    }

    String expectedNamespace(String tid) {
        return "tac-" + deployment + "-" + tid;
    }

    private Outcome step(Kernel.TenantNamespaceRequest row) {
        if (row.getPhase() != TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED
                && (!row.getFleetNamespace().equals(fleetNamespace) || !row.getDeployment().equals(deployment))) {
            return new Outcome(row, false, "TenantNamespace " + row.getTid() + " was requested in "
                    + row.getFleetNamespace() + " for deployment " + row.getDeployment());
        }
        try {
            switch (row.getPhase()) {
                case TENANT_NAMESPACE_PHASE_INTENDED:
                    return request(row);
                case TENANT_NAMESPACE_PHASE_REQUESTED:
                case TENANT_NAMESPACE_PHASE_READY:
                    return check(row, get(row.getTid()));
                case TENANT_NAMESPACE_PHASE_FAILED:
                    return new Outcome(row, false, row.getFailure());
                default:
                    throw new IllegalStateException("tenant namespace request for " + row.getTid() + " has no phase");
            }
        } catch (Unavailable e) {
            return new Outcome(row, false, e.getMessage());
        }
    }

    private Outcome request(Kernel.TenantNamespaceRequest row) throws Unavailable {
        String tid = row.getTid();
        JsonObject obj = get(tid);
        if (obj == null) {
            obj = create(row);
            if (obj == null) {
                obj = get(tid); // AlreadyExists: whoever made it, read it
            }
            if (obj == null) {
                return new Outcome(row, false, "TenantNamespace " + tid + " was created and deleted meanwhile");
            }
        }
        JsonObject metadata = object(obj, "metadata");
        String uid = string(metadata, "uid");
        if (!row.getRequestToken().equals(annotation(obj)) || !identityMatches(obj, tid)
                || uid.isEmpty() || uid.length() > MAX_UID) {
            return new Outcome(row, false, "TenantNamespace " + fleetNamespace + "/" + tid
                    + " exists and was not created by this request");
        }
        if (metadata.has("deletionTimestamp")) {
            return new Outcome(row, false, "TenantNamespace " + tid + " is being deleted");
        }
        row = row.toBuilder().setPhase(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_REQUESTED).setRequestUid(uid).build();
        snapshot.putTenantNamespaceRequest(row);
        return check(row, obj);
    }

    private Outcome check(Kernel.TenantNamespaceRequest row, JsonObject obj) {
        String tid = row.getTid();
        if (obj == null) {
            return fail(row, "TenantNamespace " + tid + " is gone");
        }
        JsonObject metadata = object(obj, "metadata");
        if (!row.getRequestUid().equals(string(metadata, "uid")) || !identityMatches(obj, tid)) {
            return fail(row, "TenantNamespace " + tid + " was replaced");
        }
        if (metadata.has("deletionTimestamp")) {
            return fail(row, "TenantNamespace " + tid + " is being deleted");
        }
        JsonObject status = object(obj, "status");
        String namespace = string(status, "namespace");
        String namespaceUid = string(status, "namespaceUID");
        boolean pinned = row.getPhase() == TenantNamespacePhase.TENANT_NAMESPACE_PHASE_READY;
        if (pinned && (!namespace.isEmpty() && !namespace.equals(row.getChildNamespace())
                || !namespaceUid.isEmpty() && !namespaceUid.equals(row.getChildNamespaceUid()))) {
            return fail(row, "TenantNamespace " + tid + " now names another namespace");
        }
        JsonObject ready = readyCondition(status);
        long generation = number(metadata, "generation");
        if (ready == null || !"True".equals(string(ready, "status")) || generation < 1
                || number(ready, "observedGeneration") != generation) {
            String why = ready == null ? "no Ready condition"
                    : string(ready, "reason") + ": " + string(ready, "message");
            return new Outcome(row, false, "waiting for TenantNamespace " + tid + " to be Ready (" + why + ")");
        }
        if (!namespace.equals(expectedNamespace(tid))) {
            // Not echoed: the status value is unbounded and the failure must stay writable.
            return fail(row, "TenantNamespace " + tid + " is Ready for another namespace than " + expectedNamespace(tid));
        }
        if (namespaceUid.isEmpty() || namespaceUid.length() > MAX_UID) {
            // Empty: served as a legacy (Operator) request, the deployment is not in kernelDeployments.
            return new Outcome(row, false, "TenantNamespace " + tid + " is Ready without a valid namespace UID");
        }
        if (!pinned) {
            row = row.toBuilder().setPhase(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_READY)
                    .setChildNamespace(namespace).setChildNamespaceUid(namespaceUid).build();
            snapshot.putTenantNamespaceRequest(row);
        }
        return new Outcome(row, true, "namespace " + namespace + " is in place");
    }

    private Outcome fail(Kernel.TenantNamespaceRequest row, String why) {
        row = row.toBuilder().setPhase(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED).setFailure(why).build();
        snapshot.putTenantNamespaceRequest(row);
        return new Outcome(row, false, why);
    }

    private boolean identityMatches(JsonObject obj, String tid) {
        JsonObject metadata = object(obj, "metadata");
        return tid.equals(string(metadata, "name")) && fleetNamespace.equals(string(metadata, "namespace"))
                && tid.equals(string(object(obj, "spec"), "tid"));
    }

    private static String annotation(JsonObject obj) {
        return string(object(object(obj, "metadata"), "annotations"), TOKEN_ANNOTATION);
    }

    private static JsonObject readyCondition(JsonObject status) {
        JsonElement conditions = status == null ? null : status.get("conditions");
        if (conditions == null || !conditions.isJsonArray()) {
            return null;
        }
        for (JsonElement c : conditions.getAsJsonArray()) {
            if (c.isJsonObject() && "Ready".equals(string(c.getAsJsonObject(), "type"))) {
                return c.getAsJsonObject();
            }
        }
        return null;
    }

    /**
     * The TenantNamespace named tid, or null if there is none. Only a NotFound
     * Status naming this object is absence: a 404 for an unserved resource or
     * a wrong path is not.
     */
    private JsonObject get(String tid) throws Unavailable {
        TypedResponse<String> response;
        try {
            // trace: unrelated: the Kubernetes API server takes no trace_id.
            response = client.doGetResponse(collection + "/" + tid, TenantNamespaceRequester::utf8, RequestOptions.NONE);
        } catch (HttpStatusException e) {
            String body = utf8(e.body());
            if (e.statusCode() == 404 && notFound(body, tid)) {
                return null;
            }
            throw httpError(e.statusCode(), body);
        } catch (ProtoException e) {
            throw unavailable(e);
        }
        return parse(response, 200, tid);
    }

    private static boolean notFound(String body, String tid) {
        try {
            JsonElement parsed = JsonParser.parseString(body);
            if (!parsed.isJsonObject()) {
                return false;
            }
            JsonObject status = parsed.getAsJsonObject();
            JsonObject details = object(status, "details");
            return "Status".equals(string(status, "kind")) && "NotFound".equals(string(status, "reason"))
                    && tid.equals(string(details, "name")) && "tenantnamespaces".equals(string(details, "kind"))
                    && "deploymentproxy.tacplus.dev".equals(string(details, "group"));
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** Creates row's TenantNamespace; null if one of that name already exists. */
    private JsonObject create(Kernel.TenantNamespaceRequest row) throws Unavailable {
        var metadata = new JsonObject();
        metadata.addProperty("name", row.getTid());
        metadata.addProperty("namespace", fleetNamespace);
        var annotations = new JsonObject();
        annotations.addProperty(TOKEN_ANNOTATION, row.getRequestToken());
        metadata.add("annotations", annotations);
        var spec = new JsonObject();
        spec.addProperty("tid", row.getTid());
        var body = new JsonObject();
        body.addProperty("apiVersion", "deploymentproxy.tacplus.dev/v1");
        body.addProperty("kind", "TenantNamespace");
        body.add("metadata", metadata);
        body.add("spec", spec);
        TypedResponse<String> response;
        try {
            // trace: unrelated: the Kubernetes API server takes no trace_id.
            response = client.doPostResponse(collection.toString(), body.toString().getBytes(StandardCharsets.UTF_8),
                    TenantNamespaceRequester::utf8, RequestOptions.NONE);
        } catch (HttpStatusException e) {
            if (e.statusCode() == 409) {
                return null;
            }
            throw httpError(e.statusCode(), utf8(e.body()));
        } catch (ProtoException e) {
            throw unavailable(e);
        }
        return parse(response, 201, row.getTid());
    }

    private static String utf8(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static Unavailable httpError(int code, String body) {
        String trimmed = body.strip();
        return new Unavailable("Kubernetes API HTTP " + code + ": "
                + (trimmed.length() <= 512 ? trimmed : trimmed.substring(0, 512)));
    }

    private static Unavailable unavailable(ProtoException e) {
        return new Unavailable(KubernetesApiClient.describe(e,
                "unable to read kernel service-account token", "Kubernetes API request failed"));
    }

    /**
     * The TenantNamespace in a successful response. Anything that is not this
     * very object, with a UID, is no answer: only an authoritative object may
     * move a request to FAILED.
     */
    private JsonObject parse(TypedResponse<String> response, int created, String tid) throws Unavailable {
        int code = response.statusCode();
        if (code != 200 && code != created) {
            throw httpError(code, response.body());
        }
        try {
            JsonElement parsed = JsonParser.parseString(response.body());
            JsonObject obj = parsed.isJsonObject() ? parsed.getAsJsonObject() : null;
            JsonObject metadata = object(obj, "metadata");
            if (metadata != null && "TenantNamespace".equals(string(obj, "kind"))
                    && "deploymentproxy.tacplus.dev/v1".equals(string(obj, "apiVersion"))
                    && tid.equals(string(metadata, "name")) && fleetNamespace.equals(string(metadata, "namespace"))
                    && !string(metadata, "uid").isEmpty()) {
                return obj;
            }
        } catch (RuntimeException e) {
            // reported below
        }
        throw new Unavailable("Kubernetes API returned no TenantNamespace");
    }

    private static JsonObject object(JsonObject obj, String key) {
        JsonElement el = obj == null ? null : obj.get(key);
        return el != null && el.isJsonObject() ? el.getAsJsonObject() : null;
    }

    private static String string(JsonObject obj, String key) {
        JsonElement el = obj == null ? null : obj.get(key);
        return el != null && el.isJsonPrimitive() ? el.getAsString() : "";
    }

    private static long number(JsonObject obj, String key) {
        JsonElement el = obj == null ? null : obj.get(key);
        try {
            return el != null && el.isJsonPrimitive() ? el.getAsLong() : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** A Kubernetes call that did not give an answer. Nothing durable changes. */
    private static final class Unavailable extends Exception {
        Unavailable(String message) {
            super(message);
        }
    }
}
