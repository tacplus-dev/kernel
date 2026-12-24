// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tacplusdev.kernel.cluster.TenantWorkloadResources.Resource;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class TenantWorkloadReadinessTest {
    private static final String NS = "tac-prod-a1b2c3d4";
    private static final String CLAIMS = "/api/v1/namespaces/" + NS + "/persistentvolumeclaims/";

    private static Resource declare(String kind, String spec) {
        String yaml = """
                apiVersion: %s
                kind: %s
                metadata: {namespace: %s, name: app}
                spec: %s
                """.formatted(kind.equals("Service") ? "v1" : "apps/v1", kind, NS, spec);
        return TenantWorkloadResources.prepare("prod", "acme", "a1b2c3d4",
                List.of(Kernel.BootstrapWorkload.newBuilder().setManifestYaml(yaml).build())).getFirst();
    }

    private static JsonObject rolledOut(Resource resource, int replicas) {
        var body = JsonParser.parseString(resource.json()).getAsJsonObject();
        body.getAsJsonObject("metadata").addProperty("generation", 7);
        body.getAsJsonObject("spec").addProperty("replicas", replicas);
        var status = new JsonObject();
        status.addProperty("observedGeneration", 7);
        for (String field : List.of("replicas", "readyReplicas", "updatedReplicas", "availableReplicas")) {
            status.addProperty(field, replicas);
        }
        if (resource.kind().equals("StatefulSet")) {
            status.addProperty("currentReplicas", replicas);
            status.addProperty("currentRevision", "app-v2");
            status.addProperty("updateRevision", "app-v2");
        }
        body.add("status", status);
        return body;
    }

    private static JsonObject bound(String name) {
        return JsonParser.parseString("""
                {"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"namespace":"%s","name":"%s","uid":"pvc-1"},
                 "status":{"phase":"Bound"}}
                """.formatted(NS, name)).getAsJsonObject();
    }

    private static boolean ready(Resource resource, JsonObject body) {
        return TenantWorkloadReadiness.ready(List.of(resource), Map.of(resource.objectPath(), body));
    }

    @Test
    void requiresEveryDeclaredControllerAndIgnoresSupportingResources() {
        var service = declare("Service", "{}");
        var api = declare("Deployment", "{}");
        var store = declare("StatefulSet", "{replicas: 2}");
        var group = List.of(service, api, store);
        var observed = new HashMap<String, JsonObject>();
        observed.put(api.objectPath(), rolledOut(api, 1));
        assertFalse(TenantWorkloadReadiness.ready(List.of(), observed));
        assertFalse(TenantWorkloadReadiness.ready(List.of(service), observed));
        assertFalse(TenantWorkloadReadiness.ready(group, observed));
        observed.put(store.objectPath(), rolledOut(store, 2));
        assertTrue(TenantWorkloadReadiness.ready(group, observed));
        assertFalse(ready(api, JsonParser.parseString(api.json()).getAsJsonObject()));
        assertFalse(ready(api, rolledOut(api, 2)));
        var stopped = declare("Deployment", "{replicas: 0}");
        assertFalse(ready(stopped, rolledOut(stopped, 0)));
    }

    @Test
    void rejectsWrongIdentityDeletionStaleGenerationAndIncompleteRollout() {
        for (String kind : List.of("Deployment", "StatefulSet")) {
            var resource = declare(kind, "{replicas: 2}");
            var body = rolledOut(resource, 2);
            for (String field : List.of("kind", "apiVersion")) {
                var wrong = body.deepCopy();
                wrong.addProperty(field, "other");
                assertFalse(ready(resource, wrong), field);
            }
            for (String field : List.of("name", "namespace", "deletionTimestamp", "generation")) {
                var wrong = body.deepCopy();
                wrong.getAsJsonObject("metadata").addProperty(field, "other");
                assertFalse(ready(resource, wrong), field);
            }
            for (String field : List.of("observedGeneration", "replicas", "updatedReplicas",
                    "readyReplicas", "availableReplicas")) {
                var wrong = body.deepCopy();
                var status = wrong.getAsJsonObject("status");
                status.addProperty(field, 1);
                assertFalse(ready(resource, wrong), field);
                status.remove(field);
                assertFalse(ready(resource, wrong), field);
            }
            body.getAsJsonObject("status").addProperty("replicas", 3);
            assertFalse(ready(resource, body));
            body.getAsJsonObject("status").addProperty("replicas", "2");
            assertFalse(ready(resource, body));
            body.getAsJsonObject("status").addProperty("replicas", 2.5);
            assertFalse(ready(resource, body));
            body.addProperty("status", false);
            assertFalse(ready(resource, body));
            var scaled = rolledOut(resource, 2);
            scaled.getAsJsonObject("spec").addProperty("replicas", 1);
            assertFalse(ready(resource, scaled));
        }
    }

    @Test
    void deploymentCannotHaveUnavailableReplicas() {
        var api = declare("Deployment", "{}");
        var body = rolledOut(api, 1);
        body.getAsJsonObject("status").addProperty("unavailableReplicas", 1);
        assertFalse(ready(api, body));
    }

    @Test
    void statefulSetRequiresCurrentReplicasAndMatchingNonblankRevisions() {
        var store = declare("StatefulSet", "{}");
        var body = rolledOut(store, 1);
        var status = body.getAsJsonObject("status");
        status.addProperty("currentReplicas", 0);
        assertFalse(ready(store, body));
        status.addProperty("currentReplicas", 1);
        status.addProperty("currentRevision", "app-v1");
        assertFalse(ready(store, body));
        status.addProperty("currentRevision", " ");
        status.addProperty("updateRevision", " ");
        assertFalse(ready(store, body));
        status.remove("currentRevision");
        status.remove("updateRevision");
        assertFalse(ready(store, body));
    }

    @Test
    void checksEveryDeclaredTemplateAndOrdinalEvenIfAbsentFromObservedSpec() {
        var store = declare("StatefulSet", """
                {replicas: 2, ordinals: {start: 3}, volumeClaimTemplates: [
                  {metadata: {name: data}}, {metadata: {name: logs}}]}""");
        var observed = new HashMap<String, JsonObject>();
        var body = rolledOut(store, 2);
        body.getAsJsonObject("spec").remove("volumeClaimTemplates");
        observed.put(store.objectPath(), body);
        for (String name : List.of("data-app-3", "data-app-4", "logs-app-3", "logs-app-4")) {
            assertFalse(TenantWorkloadReadiness.ready(List.of(store), observed));
            observed.put(CLAIMS + name, bound(name));
        }
        assertTrue(TenantWorkloadReadiness.ready(List.of(store), observed));
    }

    @Test
    void rejectsUnsafeClaimPathsAndMismatchedGeneratedClaimIdentity() {
        for (String name : List.of("../other", "data?watch=true", "data%2fother", "a#b", "..")) {
            var api = declare("Deployment",
                    "{template: {spec: {volumes: [{persistentVolumeClaim: {claimName: '" + name + "'}}]}}}");
            assertFalse(TenantWorkloadReadiness.ready(List.of(api),
                    Map.of(api.objectPath(), rolledOut(api, 1), CLAIMS + name, bound(name))));
        }
        var store = declare("StatefulSet", "{volumeClaimTemplates: [{metadata: {name: data}}]}");
        var claim = bound("data-app-0");
        var observed = Map.of(store.objectPath(), rolledOut(store, 1), CLAIMS + "data-app-0", claim);
        var metadata = claim.getAsJsonObject("metadata");
        metadata.remove("uid");
        assertFalse(TenantWorkloadReadiness.ready(List.of(store), observed));
        metadata.addProperty("uid", " ");
        assertFalse(TenantWorkloadReadiness.ready(List.of(store), observed));
        metadata.addProperty("uid", "pvc-1");
        for (String field : List.of("apiVersion", "kind")) {
            var previous = claim.get(field);
            claim.addProperty(field, "other");
            assertFalse(TenantWorkloadReadiness.ready(List.of(store), observed));
            claim.add(field, previous);
        }
    }

    @Test
    void directClaimMustBeBoundLiveAndInTheTenantNamespace() {
        var api = declare("Deployment", "{template: {spec: {volumes: [{persistentVolumeClaim: {claimName: data}}]}}}");
        var pvc = bound("data");
        var observed = Map.of(api.objectPath(), rolledOut(api, 1), CLAIMS + "data", pvc);
        assertFalse(ready(api, rolledOut(api, 1)));
        assertTrue(TenantWorkloadReadiness.ready(List.of(api), observed));
        pvc.getAsJsonObject("status").addProperty("phase", "Pending");
        assertFalse(TenantWorkloadReadiness.ready(List.of(api), observed));
        pvc.getAsJsonObject("status").addProperty("phase", "Bound");
        for (String field : List.of("name", "namespace", "deletionTimestamp")) {
            var metadata = pvc.getAsJsonObject("metadata");
            var previous = metadata.get(field);
            metadata.addProperty(field, "other");
            assertFalse(TenantWorkloadReadiness.ready(List.of(api), observed));
            metadata.add(field, previous);
        }
    }
}
