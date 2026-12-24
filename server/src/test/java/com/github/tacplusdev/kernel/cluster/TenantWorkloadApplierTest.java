// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.httpclient.TypedClient;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class TenantWorkloadApplierTest {
    private static final String TID = "abcd1234";
    private static final String NS = "tac-prod-" + TID;
    private static final String CONFIGS = "/api/v1/namespaces/" + NS + "/configmaps";
    private static final String APPS = "/apis/apps/v1/namespaces/" + NS + "/deployments";
    private static final String OWNER = "kernel.tacplus.dev/workload-owner";
    private static final String CONFIG = """
            apiVersion: v1
            kind: ConfigMap
            metadata:
              name: settings
              namespace: tac-prod-abcd1234
              annotations: {note: private-marker}
            data: {mode: test}
            """;
    private static final String APP = """
            apiVersion: apps/v1
            kind: Deployment
            metadata: {name: api, namespace: tac-prod-abcd1234}
            """;
    private static final String MISSING = """
            {"kind":"Status","reason":"NotFound","details":{"kind":"configmaps","name":"settings"}}
            """;
    private static final String APP_MISSING = """
            {"kind":"Status","reason":"NotFound","details":{"kind":"deployments","name":"api","group":"apps"}}
            """;

    private final List<String> calls = new CopyOnWriteArrayList<>();
    private final ConcurrentLinkedQueue<Reply> replies = new ConcurrentLinkedQueue<>();
    private HttpServer server;
    private URI uri;
    private TypedClient client;
    private volatile JsonObject created;

    private record Reply(int code, Function<String, String> body) {}

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.start();
        uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
        client = new TypedClient(KubernetesApiClient.config(
                TestPki.Ca.create("unused-ca").pem().getBytes(StandardCharsets.US_ASCII)));
    }

    @AfterEach
    void stop() {
        server.stop(0);
        assertTrue(replies.isEmpty());
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            if (!exchange.getRequestHeaders().containsKey("Authorization")) {
                exchange.sendResponseHeaders(401, -1);
                return;
            }
            if ("POST".equals(exchange.getRequestMethod())
                    && !"application/json".equals(exchange.getRequestHeaders().getFirst("Content-Type"))) {
                exchange.sendResponseHeaders(415, -1);
                return;
            }
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            String request = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            Reply reply = replies.poll();
            if (reply == null) {
                exchange.sendResponseHeaders(500, -1);
                return;
            }
            byte[] body = reply.body().apply(request).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(reply.code(), body.length);
            exchange.getResponseBody().write(body);
        }
    }

    private void reply(int code, String body) {
        replies.add(new Reply(code, ignored -> body));
    }

    private void create(int code) {
        replies.add(new Reply(code, request -> {
            var object = JsonParser.parseString(request).getAsJsonObject();
            object.getAsJsonObject("metadata").addProperty("uid", "uid-1");
            created = object;
            return code == 409 ? "private-marker" : object.toString();
        }));
    }

    private static Kernel.BootstrapTenant tenant(String... manifests) {
        var tenant = Kernel.BootstrapTenant.newBuilder().setTid(TID).setName("acme");
        for (String manifest : manifests) {
            tenant.addWorkloads(Kernel.BootstrapWorkload.newBuilder().setManifestYaml(manifest));
        }
        return tenant.build();
    }

    private TenantWorkloadApplier applier(Kernel.BootstrapTenant tenant) {
        return new TenantWorkloadApplier(uri, () -> "fake-token", client, "prod", List.of(tenant), ignored -> true);
    }

    private void apply(String... manifests) {
        var tenant = tenant(manifests);
        applier(tenant).accept(TID, tenant.getWorkloadsList());
    }

    private static void failsSafely(Runnable action) {
        var failure = assertThrows(IllegalStateException.class, action::run);
        assertFalse(failure.getMessage().contains("private-marker"));
        assertNull(failure.getCause());
    }

    private static ConfigMap activeTenant() throws Exception {
        var config = new ConfigMap(new InMemoryManager());
        TenantIds.claim(config, TID, "/tenants/acme");
        config.putTenants("/tenants/acme", Kernel.Tenant.newBuilder().setName("acme").setTid(TID)
                .setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE).build());
        return config;
    }

    private static Kernel.Config deployment() {
        return Kernel.Config.newBuilder().setTenantNamespaceDeployment("prod").addTenants(tenant(APP)).build();
    }

    @Test
    void suspensionDuringNamespaceCheckPreventsWorkloadAccess() throws Exception {
        var config = activeTenant();
        var row = Kernel.TenantNamespaceRequest.newBuilder().setTid(TID).build();
        var reconcile = ClusterServer.tenantReconciliation(config, deployment(), tid -> {
            config.putTenants("/tenants/acme", config.getTenants("/tenants/acme").toBuilder()
                    .setStatus(Kernel.TenantStatus.TENANT_STATUS_SUSPENDED).build());
            return new TenantNamespaceRequester.Outcome(row, true, "");
        }, uri, () -> "fake-token", client, () -> true);
        TenantNamespaceScheduler.runPass(config, reconcile, () -> false);
        assertNull(TenantIds.liveTid(config, "/tenants/acme"));
        assertTrue(calls.isEmpty());
    }

    @Test
    void startupAppliesThenObservesOnlyWhileLeaderAndNamespaceReady() throws Exception {
        var config = activeTenant();
        var leader = new AtomicBoolean();
        var requests = new ArrayList<String>();
        var row = Kernel.TenantNamespaceRequest.newBuilder().setTid(TID).build();
        var reconcile = ClusterServer.tenantReconciliation(config, deployment(), tid -> {
            requests.add(tid);
            return new TenantNamespaceRequester.Outcome(row, requests.size() > 1, "");
        }, uri, () -> "fake-token", client, leader::get);

        TenantNamespaceScheduler.runPass(config, reconcile, () -> false);
        assertTrue(requests.isEmpty());
        leader.set(true);
        TenantNamespaceScheduler.runPass(config, reconcile, () -> false);
        assertTrue(calls.isEmpty());
        reply(404, APP_MISSING);
        create(201);
        reply(404, APP_MISSING);
        TenantNamespaceScheduler.runPass(config, reconcile, () -> false);
        String get = "GET " + APPS + "/api";
        assertEquals(List.of(get, "POST " + APPS, get), calls);

        // The next pass must check the namespace and observe the still-pending rollout again.
        reply(200, created.toString());
        reply(200, created.toString());
        TenantNamespaceScheduler.runPass(config, reconcile, () -> false);
        assertEquals(List.of(TID, TID, TID), requests);
        assertEquals(List.of(get, "POST " + APPS, get, get, get), calls);
    }

    @Test
    void lostLeadershipAfterNotFoundPreventsCreate() throws Exception {
        var config = activeTenant();
        var leader = new AtomicBoolean(true);
        var row = Kernel.TenantNamespaceRequest.newBuilder().setTid(TID).build();
        var reconcile = ClusterServer.tenantReconciliation(config, deployment(),
                tid -> new TenantNamespaceRequester.Outcome(row, true, ""),
                uri, () -> "fake-token", client, leader::get);
        replies.add(new Reply(404, ignored -> {
            leader.set(false);
            return APP_MISSING;
        }));
        TenantNamespaceScheduler.runPass(config, reconcile, () -> false);
        assertEquals(List.of("GET " + APPS + "/api"), calls);
    }

    @Test
    void observesOnlyVerifiedControllersAndTheirExactClaimsOnEachPass() {
        String store = APP.replace("Deployment", "StatefulSet") + """
                spec:
                  replicas: 2
                  ordinals: {start: 3}
                  volumeClaimTemplates: [{metadata: {name: data}}]
                """;
        var tenant = tenant(CONFIG, store);
        var reader = applier(tenant);
        var workloads = tenant.getWorkloadsList();
        reply(404, APP_MISSING.replace("deployments", "statefulsets"));
        create(201);
        apply(store);
        calls.clear();
        created.getAsJsonObject("metadata").addProperty("generation", 1);
        created.add("status", JsonParser.parseString("""
                {"observedGeneration":1,"replicas":2,"updatedReplicas":2,"readyReplicas":2,
                 "availableReplicas":2,"currentReplicas":2,"currentRevision":"a","updateRevision":"a"}
                """));
        String controller = created.toString();
        String claim = """
                {"apiVersion":"v1","kind":"PersistentVolumeClaim",
                 "metadata":{"namespace":"%s","name":"data-api-3","uid":"pvc-3"},"status":{"phase":"Bound"}}
                """.formatted(NS);
        reply(200, controller);
        reply(200, claim);
        reply(200, claim.replace("api-3", "api-4").replace("pvc-3", "pvc-4"));
        assertTrue(reader.ready(TID, workloads));
        String get = "GET " + APPS.replace("deployments", "statefulsets") + "/api";
        String pvc = "GET /api/v1/namespaces/" + NS + "/persistentvolumeclaims/data-api-";
        assertEquals(List.of(get, pvc + "3", pvc + "4"), calls);

        reply(200, controller);
        reply(200, claim);
        reply(200, claim);
        assertFalse(reader.ready(TID, workloads));
        reply(200, controller);
        reply(404, "private-marker");
        assertFalse(reader.ready(TID, workloads));
        for (int code : List.of(403, 200)) {
            reply(200, controller);
            reply(code, "private-marker");
            failsSafely(() -> reader.ready(TID, workloads));
        }
        assertTrue(calls.stream().allMatch(call -> call.startsWith("GET ")));
    }

    @Test
    void missingOrUnverifiedDeploymentCannotAdvanceOrTriggerClaimReads() {
        String app = APP + "spec: {replicas: 1, template: {spec: {volumes: [{persistentVolumeClaim: {claimName: data}}]}}}";
        var tenant = tenant(app);
        var reader = applier(tenant);
        var workloads = tenant.getWorkloadsList();
        assertThrows(IllegalArgumentException.class, () -> reader.ready(TID, tenant(CONFIG).getWorkloadsList()));
        assertTrue(calls.isEmpty());
        reply(404, APP_MISSING);
        assertFalse(reader.ready(TID, workloads));
        assertEquals(List.of("GET " + APPS + "/api"), calls);
        reply(404, APP_MISSING);
        create(201);
        apply(app);
        calls.clear();
        created.getAsJsonObject("metadata").addProperty("generation", 1);
        created.add("status", JsonParser.parseString("""
                {"observedGeneration":1,"replicas":1,"updatedReplicas":1,"readyReplicas":1,"availableReplicas":1}
                """));
        String controller = created.toString();
        for (String body : List.of(controller.replace(OWNER, "other"), controller.replace("uid-1", ""),
                controller.replace("\"uid\"", "\"ownerReferences\":[],\"uid\""))) {
            reply(200, body);
            failsSafely(() -> reader.ready(TID, workloads));
        }
        assertEquals(java.util.Collections.nCopies(3, "GET " + APPS + "/api"), calls);
        calls.clear();
        reply(200, controller);
        reply(200, """
                {"apiVersion":"v1","kind":"PersistentVolumeClaim",
                 "metadata":{"namespace":"%s","name":"data","uid":"pvc-1"},"status":{"phase":"Bound"}}
                """.formatted(NS));
        assertTrue(reader.ready(TID, workloads));
        assertEquals(List.of("GET " + APPS + "/api",
                "GET /api/v1/namespaces/" + NS + "/persistentvolumeclaims/data"), calls);
    }

    @Test
    void rejectsWholeGroupBeforeAnyCall() {
        assertThrows(IllegalArgumentException.class, () -> apply(CONFIG, CONFIG));
        for (String invalid : List.of(APP.replace(NS, "other"), APP.replace("apps/v1", "apps/v2"),
                CONFIG.replace("ConfigMap", "Secret"), CONFIG.replace("  name:", "  uid: old\n  name:"),
                CONFIG.replace("note", OWNER), CONFIG.replace("annotations", "Annotations"),
                """
                apiVersion: rbac.authorization.k8s.io/v1
                kind: RoleBinding
                metadata: {namespace: tac-prod-abcd1234, name: coop-pigeons}
                roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: coop-pigeons}
                subjects: [{kind: ServiceAccount, name: coop, namespace: tac-prod}]
                """)) {
            var error = assertThrows(IllegalArgumentException.class, () -> apply(
                    CONFIG, invalid.replace("settings", "second")));
            assertFalse(error.getMessage().contains("private-marker"));
            assertNull(error.getCause());
        }
        var writer = applier(tenant(CONFIG));
        assertThrows(IllegalArgumentException.class, () -> writer.accept(TID, tenant(APP).getWorkloadsList()));
        assertThrows(IllegalArgumentException.class, () -> writer.accept("abcd5678", tenant(CONFIG).getWorkloadsList()));
        assertTrue(calls.isEmpty());
    }

    @Test
    void createsAllSupportedKindsOnTheirNamespacedRoutes() {
        String core = "/api/v1/namespaces/" + NS + "/";
        String apps = "/apis/apps/v1/namespaces/" + NS + "/";
        String policy = "/apis/policy/v1/namespaces/" + NS + "/";
        reply(404, MISSING);
        create(201);
        for (String kind : List.of("serviceaccounts", "services", "poddisruptionbudgets", "deployments", "statefulsets")) {
            String group = switch (kind) {
                case "serviceaccounts", "services" -> "";
                case "poddisruptionbudgets" -> "policy";
                default -> "apps";
            };
            reply(404, APP_MISSING.replace("deployments", kind).replace("apps", group));
            create(201);
        }
        apply(APP.replace("Deployment", "StatefulSet"), APP, APP.replace("apps/v1", "v1").replace("Deployment", "Service"),
                APP.replace("apps/v1", "policy/v1").replace("Deployment", "PodDisruptionBudget"),
                APP.replace("apps/v1", "v1").replace("Deployment", "ServiceAccount"), CONFIG);
        assertEquals(List.of("POST " + CONFIGS, "POST " + core + "serviceaccounts", "POST " + core + "services",
                "POST " + policy + "poddisruptionbudgets", "POST " + APPS, "POST " + apps + "statefulsets"),
                calls.stream().filter(call -> call.startsWith("POST ")).toList());
    }

    @Test
    void resumesInDependencyOrderAfterPartialFailureAndReplaysAcrossRestart() {
        reply(404, MISSING);
        create(201);
        reply(403, "private-marker");
        failsSafely(() -> apply(APP, CONFIG));
        var annotations = created.getAsJsonObject("metadata").getAsJsonObject("annotations");
        assertEquals("private-marker", annotations.get("note").getAsString());
        assertFalse(annotations.get(OWNER).getAsString().isBlank());
        String config = created.toString();
        reply(200, config);
        reply(404, APP_MISSING);
        create(201);
        apply(APP, CONFIG);
        created.getAsJsonObject("metadata").addProperty("resourceVersion", "123");
        reply(200, config);
        reply(200, created.toString());
        apply(CONFIG.replace("data: {mode: test}\n", "").replace("kind:", "data: {mode: test}\nkind:"), APP);
        assertEquals(List.of("GET " + CONFIGS + "/settings", "POST " + CONFIGS, "GET " + APPS + "/api",
                "GET " + CONFIGS + "/settings", "GET " + APPS + "/api", "POST " + APPS,
                "GET " + CONFIGS + "/settings", "GET " + APPS + "/api"), calls);
    }

    @Test
    void conflictRequiresOneAuthoritativeMatchingRead() {
        reply(404, MISSING);
        create(409);
        replies.add(new Reply(200, ignored -> created.toString()));
        apply(CONFIG);
        for (String body : List.of(MISSING, created.toString().replace(OWNER, "other"))) {
            reply(404, MISSING);
            create(409);
            reply(body.equals(MISSING) ? 404 : 200, body);
            failsSafely(() -> apply(CONFIG));
        }
        assertEquals(9, calls.size());
        assertEquals(3, calls.stream().filter(c -> c.startsWith("POST ")).count());
    }

    @Test
    void refusesForeignChangedTerminatingAndAmbiguousObjects() {
        reply(404, MISSING);
        create(201);
        apply(CONFIG);
        String saved = created.toString();
        for (String body : List.of(saved.replace(OWNER, "other"), saved.replace("uid-1", ""),
                saved.replace(NS, "other"), saved.replace("settings", "other"), saved.replace("ConfigMap", "Service"),
                saved.replace("\"uid\"", "\"deletionTimestamp\":\"now\",\"uid\""), "private-marker")) {
            reply(200, body);
            failsSafely(() -> apply(CONFIG));
        }
        reply(200, saved);
        failsSafely(() -> apply(CONFIG.replace("mode: test", "mode: changed")));
        assertEquals(1, calls.stream().filter(c -> c.startsWith("POST ")).count());
    }

    @Test
    void refusesUnverifiedAbsenceAndInvalidCreateReplies() {
        for (String body : List.of("private-marker", MISSING.replace("settings", "other"),
                MISSING.replace("configmaps", "namespaces"), MISSING.replace("\"details\"", "\"code\":403,\"details\""),
                MISSING.replace("\"details\":{",
                        "\"details\":{\"group\":\"apps\","))) {
            reply(404, body);
            failsSafely(() -> apply(CONFIG));
        }
        reply(404, APP_MISSING.replace("apps", "other"));
        failsSafely(() -> apply(APP));
        assertTrue(calls.stream().allMatch(c -> c.startsWith("GET ")));
        reply(404, MISSING);
        create(200);
        failsSafely(() -> apply(CONFIG));
        reply(404, MISSING);
        reply(201, "{\"kind\":\"private-marker\"}");
        failsSafely(() -> apply(CONFIG));
    }

    @Test
    void redactsCredentialFailure() {
        var tenant = tenant(CONFIG);
        var writer = new TenantWorkloadApplier(uri, () -> {
            throw new IllegalStateException("private-marker");
        }, client, "prod", List.of(tenant), ignored -> true);
        failsSafely(() -> writer.accept(TID, tenant.getWorkloadsList()));
        assertTrue(calls.isEmpty());
    }
}
