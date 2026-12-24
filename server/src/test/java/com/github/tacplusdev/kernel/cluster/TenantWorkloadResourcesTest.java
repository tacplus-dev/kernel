// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.google.gson.JsonParser;
import java.util.List;
import org.junit.jupiter.api.Test;

class TenantWorkloadResourcesTest {
    private static final String TID = "a1b2c3d4";
    private static final String NS = "tac-prod-" + TID;
    private static final String RBAC = "rbac.authorization.k8s.io/v1";

    private static String doc(String version, String kind, String name) {
        return "apiVersion: " + version + "\nkind: " + kind + "\nmetadata:\n  namespace: " + NS
                + "\n  name: " + name + "\n  annotations: {note: manifest-marker}\n";
    }

    private static Kernel.BootstrapWorkload workload(String yaml) {
        return Kernel.BootstrapWorkload.newBuilder().setManifestYaml(yaml).build();
    }

    private static String role(String name) {
        return doc(RBAC, "Role", name) + """
                rules:
                - {apiGroups: [batch], resources: [jobs], verbs: [create, get, list, watch, delete]}
                - {apiGroups: [""], resources: [secrets], verbs: [create, get, delete]}
                - {apiGroups: [""], resources: [pods], verbs: [get, list, watch]}
                """;
    }

    private static String binding(String name, String account, String namespace) {
        return doc(RBAC, "RoleBinding", name) + """
                roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: %s}
                subjects:
                - {kind: ServiceAccount, name: %s, namespace: %s}
                """.formatted(name, account, namespace);
    }

    @Test
    void preparesImmutableDependencyOrderAndNamespacedRoutes() {
        var group = List.of(
                workload(doc("apps/v1", "Deployment", "api")),
                workload(doc("apps/v1", "StatefulSet", "store")),
                workload(doc("v1", "Service", "web")),
                workload(binding("coop-pigeons", "coop", "tac-prod")),
                workload(doc("policy/v1", "PodDisruptionBudget", "api")),
                workload(doc("v1", "Service", "api")),
                workload(role("coop-pigeons")),
                workload(doc("v1", "ServiceAccount", "api")),
                workload(doc("v1", "ConfigMap", "settings") + "data: {mode: 'true'}\n"));
        var resources = TenantWorkloadResources.prepare("prod", "acme", TID, group, true);
        assertEquals(resources, TenantWorkloadResources.prepare("prod", "acme", TID, group.reversed(), true));
        assertThrows(UnsupportedOperationException.class, resources::clear);
        String ns = "/namespaces/" + NS + "/";
        assertEquals(List.of(
                "/api/v1" + ns + "configmaps/settings",
                "/api/v1" + ns + "serviceaccounts/api",
                "/apis/" + RBAC + ns + "roles/coop-pigeons",
                "/apis/" + RBAC + ns + "rolebindings/coop-pigeons",
                "/api/v1" + ns + "services/api",
                "/api/v1" + ns + "services/web",
                "/apis/policy/v1" + ns + "poddisruptionbudgets/api",
                "/apis/apps/v1" + ns + "deployments/api",
                "/apis/apps/v1" + ns + "statefulsets/store"),
                resources.stream().map(r -> r.objectPath()).toList());
        for (var resource : resources) {
            assertEquals(resource.collectionPath() + "/" + resource.name(), resource.objectPath());
            assertFalse(resource.toString().contains("manifest-marker"));
        }
        var body = JsonParser.parseString(resources.getFirst().json()).getAsJsonObject();
        assertTrue(body.getAsJsonObject("data").get("mode").getAsJsonPrimitive().isString());
        assertEquals("manifest-marker", body.getAsJsonObject("metadata").getAsJsonObject("annotations")
                .get("note").getAsString());
    }

    @Test
    void preservesNestedJsonValuesWithoutCoop() {
        var deployment = workload(doc("apps/v1", "Deployment", "api") + """
                spec:
                  replicas: 2
                  paused: false
                  template:
                    spec:
                      containers:
                      - {name: api, args: ["01", "true"]}
                """);
        var resources = TenantWorkloadResources.prepare("prod", "acme", TID, List.of(deployment));
        var body = JsonParser.parseString(resources.getFirst().json()).getAsJsonObject();
        assertEquals(JsonParser.parseString("""
                {"replicas":2,"paused":false,"template":{"spec":{"containers":[{"name":"api","args":["01","true"]}]}}}
                """), body.get("spec"));
    }

    @Test
    void rejectsInvalidDeclarationsEvenWithNoDocuments() {
        assertEquals(List.of(), TenantWorkloadResources.prepare("prod", "acme", TID, List.of()));
        for (String deployment : List.of("", "prod-", "prod/other", "a".repeat(17))) {
            assertThrows(IllegalArgumentException.class,
                    () -> TenantWorkloadResources.prepare(deployment, "acme", TID, List.of()));
        }
        for (String tenant : List.of("", "restore", "acme/beta", TID)) {
            assertThrows(IllegalArgumentException.class,
                    () -> TenantWorkloadResources.prepare("prod", tenant, TID, List.of()));
        }
        for (String tid : List.of("", "00000002", "a1b2c3D4", "short")) {
            assertThrows(IllegalArgumentException.class,
                    () -> TenantWorkloadResources.prepare("prod", "acme", tid, List.of()));
        }
    }

    @Test
    void rejectsWholeGroupWithoutExposingParserDiagnostics() {
        String cm = doc("v1", "ConfigMap", "settings");
        String service = doc("v1", "Service", "api");
        for (String invalid : List.of("", "[]", "null", "!!java.lang.String manifest-marker",
                cm + "data: {mode: changed}", service + "---\n" + cm, service + "spec: [manifest-marker",
                service + "kind: Service", service + "spec: {ports: [], ports: []}",
                service + "spec: {1: value}", service + "spec: &loop [*loop]",
                service + "spec: {<<: {type: ClusterIP}}", service + "spec: .nan",
                service.replace(NS, "tac-prod-b2c3d4e5"), service.replace("namespace:", "other:"),
                service.replace("name: api", "generateName: api-"), service.replace("name: api", "name: true"),
                service.replace("name: api", "name: api\n  generateName: api-"),
                service.replace("name: api", "name: ../api"), service.replace("kind:", "Kind:"),
                service + "Metadata: {}", doc("v1", "Secret", "key"), doc("v1", "Namespace", "other"),
                doc("v1", "PersistentVolumeClaim", "disk"), doc("apps/v1beta1", "Deployment", "api"),
                doc("batch/v1", "Job", "task"), doc("v1", "List", "objects"))) {
            var error = assertThrows(IllegalArgumentException.class, () -> TenantWorkloadResources.prepare(
                    "prod", "acme", TID, List.of(workload(cm), workload(invalid))));
            assertFalse(error.getMessage().contains("manifest-marker"));
            assertNull(error.getCause());
        }
    }

    @Test
    void requiresDeclaredCoopAndExactPigeonPermissions() {
        String name = "coop-acme-pigeons";
        String role = role(name);
        String binding = binding(name, "coop-acme", NS);
        var group = List.of(workload(binding), workload(role));
        assertThrows(IllegalArgumentException.class,
                () -> TenantWorkloadResources.prepare("prod", "acme", TID, group));
        assertEquals(2, TenantWorkloadResources.prepare("prod", "acme", TID, group, true).size());
        for (String invalid : List.of(role("coop-beta-pigeons"), role("extra"), role.replace("jobs", "'*'"),
                role + "Rules: []", binding.replace("kind: Role,", "kind: ClusterRole,"),
                binding.replace("namespace: " + NS + "}", "namespace: elsewhere}"),
                binding + "- {kind: User, name: other}", binding + "Subjects: []")) {
            assertThrows(IllegalArgumentException.class, () -> TenantWorkloadResources.prepare(
                    "prod", "acme", TID, List.of(workload(invalid)), true));
        }
    }
}
