// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.nodes.MappingNode;
import org.yaml.snakeyaml.nodes.Node;
import org.yaml.snakeyaml.nodes.Tag;

/** Validates a complete bootstrap group before handing any resource to a caller. */
final class TenantWorkloadResources {
    private static final Pattern LABEL = Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?");
    private static final Gson JSON = new GsonBuilder().serializeNulls().create();
    private static final String RBAC = "rbac.authorization.k8s.io/v1";

    // Declaration order is creation order. Names break ties within each kind.
    private enum Kind {
        ConfigMap("v1", "configmaps"),
        ServiceAccount("v1", "serviceaccounts"),
        Role(RBAC, "roles"),
        RoleBinding(RBAC, "rolebindings"),
        Service("v1", "services"),
        PodDisruptionBudget("policy/v1", "poddisruptionbudgets"),
        Deployment("apps/v1", "deployments"),
        StatefulSet("apps/v1", "statefulsets");

        final String version;
        final String plural;

        Kind(String version, String plural) {
            this.version = version;
            this.plural = plural;
        }
    }

    record Resource(String kind, String name, String collectionPath, String json) {
        String objectPath() {
            return collectionPath + "/" + name;
        }

        @Override
        public String toString() {
            return "Resource[" + kind + "]";
        }
    }

    private TenantWorkloadResources() {}

    static List<Resource> prepare(String deployment, String tenant, String tid,
            List<Kernel.BootstrapWorkload> workloads) {
        return prepare(deployment, tenant, tid, workloads, false);
    }

    // Only trusted fleet topology can establish app_services["coop"], never the documents themselves.
    static List<Resource> prepare(String deployment, String tenant, String tid,
            List<Kernel.BootstrapWorkload> workloads, boolean coopDeclared) {
        if (deployment == null || !deployment.matches("[a-z](?:[a-z0-9-]{0,14}[a-z0-9])?")
                || tenant == null || !LABEL.matcher(tenant).matches() || tenant.equals("restore")
                || TenantIds.isWellFormed(tenant) || !TenantIds.isWellFormed(tid) || TenantIds.isReserved(tid)
                || workloads == null || workloads.size() > 16384) {
            throw new IllegalArgumentException("Invalid tenant workload declaration");
        }
        String fleet = "tac-" + deployment;
        String namespace = fleet + "-" + tid;
        var resources = new ArrayList<Resource>();
        var paths = new HashSet<String>();
        var options = new LoaderOptions();
        options.setAllowDuplicateKeys(false);
        options.setMaxAliasesForCollections(0);
        options.setCodePointLimit(262144);
        var yaml = new Yaml(new ManifestConstructor(options));
        for (var workload : workloads) {
            try {
                Map<?, ?> object = yaml.load(workload.getManifestYaml());
                Kind kind = Kind.valueOf((String) object.get("kind"));
                var metadata = (Map<?, ?>) object.get("metadata");
                String name = (String) metadata.get("name");
                if (!kind.version.equals(object.get("apiVersion")) || !namespace.equals(metadata.get("namespace"))
                        || !validName(kind, name) || metadata.containsKey("generateName")
                        || ambiguous(object, "apiVersion", "kind", "metadata")
                        || ambiguous(metadata, "name", "namespace", "generateName")) {
                    throw new IllegalArgumentException();
                }
                if (kind == Kind.Role || kind == Kind.RoleBinding) {
                    if (!coopDeclared || !pigeonResource(object, kind, name, tenant, fleet, namespace)) {
                        throw new IllegalArgumentException();
                    }
                }
                String api = kind.version.equals("v1") ? "/api/v1" : "/apis/" + kind.version;
                String collection = api + "/namespaces/" + namespace + "/" + kind.plural;
                var resource = new Resource(kind.name(), name, collection, JSON.toJson(object));
                if (!paths.add(resource.objectPath())) {
                    throw new IllegalArgumentException();
                }
                resources.add(resource);
            } catch (RuntimeException e) {
                // YAML diagnostics and conversion failures can contain sensitive source text.
                throw new IllegalArgumentException("Invalid tenant workload at index " + resources.size());
            }
        }
        resources.sort(Comparator.comparing((Resource r) -> Kind.valueOf(r.kind())).thenComparing(Resource::name));
        return List.copyOf(resources);
    }

    private static boolean validName(Kind kind, String name) {
        if (name == null || name.length() > 253) {
            return false;
        }
        if (kind == Kind.Service) {
            return LABEL.matcher(name).matches() && Character.isLetter(name.charAt(0));
        }
        for (String label : name.split("\\.", -1)) {
            if (!LABEL.matcher(label).matches()) {
                return false;
            }
        }
        return true;
    }

    private static boolean ambiguous(Map<?, ?> map, String... fields) {
        for (var key : map.keySet()) {
            for (String field : fields) {
                if (field.equalsIgnoreCase((String) key) && !field.equals(key)) {
                    return true;
                }
            }
        }
        return false;
    }

    // Match the operator's pigeonsRBACYAML, including the account's home namespace.
    private static boolean pigeonResource(Map<?, ?> object, Kind kind, String name, String tenant,
            String fleet, String namespace) {
        boolean shared = name.equals("coop-pigeons");
        if (!shared && !name.equals("coop-" + tenant + "-pigeons")) {
            return false;
        }
        if (kind == Kind.Role) {
            return object.keySet().equals(Set.of("apiVersion", "kind", "metadata", "rules"))
                    && List.of(
                            Map.of("apiGroups", List.of("batch"), "resources", List.of("jobs"),
                                    "verbs", List.of("create", "get", "list", "watch", "delete")),
                            Map.of("apiGroups", List.of(""), "resources", List.of("secrets"),
                                    "verbs", List.of("create", "get", "delete")),
                            Map.of("apiGroups", List.of(""), "resources", List.of("pods"),
                                    "verbs", List.of("get", "list", "watch")))
                            .equals(object.get("rules"));
        }
        return object.keySet().equals(Set.of("apiVersion", "kind", "metadata", "roleRef", "subjects"))
                && Map.of("apiGroup", "rbac.authorization.k8s.io", "kind", "Role", "name", name)
                        .equals(object.get("roleRef"))
                && List.of(Map.of("kind", "ServiceAccount", "name", shared ? "coop" : "coop-" + tenant,
                        "namespace", shared ? fleet : namespace)).equals(object.get("subjects"));
    }

    // Reject YAML-only values and merge keys before SafeConstructor can coerce or flatten them.
    private static final class ManifestConstructor extends SafeConstructor {
        private static final Set<Tag> JSON_TAGS = Set.of(
                Tag.MAP, Tag.SEQ, Tag.STR, Tag.INT, Tag.FLOAT, Tag.BOOL, Tag.NULL);

        ManifestConstructor(LoaderOptions options) {
            super(options);
        }

        @Override
        protected Object constructObject(Node node) {
            if (node.getAnchor() != null || !JSON_TAGS.contains(node.getTag())) {
                throw new IllegalArgumentException();
            }
            if (node instanceof MappingNode mapping) {
                for (var entry : mapping.getValue()) {
                    if (!Tag.STR.equals(entry.getKeyNode().getTag())) {
                        throw new IllegalArgumentException();
                    }
                }
            }
            return super.constructObject(node);
        }
    }
}
