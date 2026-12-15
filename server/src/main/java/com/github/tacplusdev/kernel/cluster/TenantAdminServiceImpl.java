// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.collection.CollectionRuntime;
import com.github.tacplusdev.kernel.model.chassis.grpcserver.Authorizer;
import com.github.tacplusdev.kernel.model.chassis.servicemanager.Caller;
import com.github.tacplusdev.kernel.model.grants.Grants;
import com.github.tacplusdev.kernel.model.s2sm.internal.grpc.servers.services.kernel.TenantAdmin;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.generated.entitlements.Entitlements;
import com.github.tacplusdev.kernel.model.types.generated.tenant_config.TenantConfigOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;
import com.github.tacplusdev.kernel.model.types.sys.spec.Spec;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.kernel.TenantAdminGrpc;
import com.github.tacplusdev.kernel.model.types.services.stratum.Stratum;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.google.protobuf.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * TenantAdminServiceImpl is kernel's single tenant/project control plane
 * (the {@code TenantAdmin} C2S service). It implements the
 * RPCs over the uniform namespace tree (ROOT "/" + tenants + projects).
 *
 * <p>Tenants/projects live in the kernel {@link ConfigMap} keyed by their full
 * namespace path. Tenants are canonically rooted at {@code /tenants}
 * (e.g. {@code "/tenants/acme"}, {@code "/tenants/acme/sub"},
 * {@code "/tenants/acme/prod"}).
 * The flat-map-keyed-by-full-path representation IS the tree: a parent's
 * immediate children are exactly the keys with {@code parentNs + "/"} as prefix
 * and no further {@code '/'}.
 *
 * <p>The generated C2S authorizer already enforces the level-or-below rule on
 * each method's {@code target_namespace_field} (caller must be at-or-above the
 * target), so the handler TRUSTS the inbound namespace strings and does not
 * re-derive or re-check the caller's namespace for authorization. The
 * handler uses the verified {@link Caller} for grant delegation and the self-lockout guard.
 *
 * <p>GetTenantConfig and UpdateTenantConfig return a copy with tenant secrets
 * redacted. The stored config retains the values oauth reads.
 *
 * <p>After every mutating RPC the handler invokes {@code writeIdentitySnapshot}
 * so the kernel writes a fresh identity snapshot (see {@link IdentitySnapshot}).
 */
public class TenantAdminServiceImpl implements TenantAdmin.TenantAdminHandler {
    private static final Logger logger = LoggerFactory.getLogger(TenantAdminServiceImpl.class);

    static final String GRANT_MANAGEMENT = "KERNEL_TENANT_ADMIN_UPDATE_TENANT_GRANTS";
    private static final Set<String> EXACT_ONLY_GRANTS = exactOnlyGrants();

    /** Canonical root of the tenant subtree; every tenant namespace lives under it. */
    private static final String TENANTS_ROOT = "/tenants";
    private static final String TENANTS_PREFIX = TENANTS_ROOT + "/";

    /**
     * Page size applied when the caller asks for none. A caller that omits
     * {@code page.limit} sends 0, which is the ordinary "just give me the default
     * page" wiring — it must not read back as "give me nothing, but here is the
     * real total", which is a page the caller cannot act on and cannot resume
     * from.
     *
     * <p>These two match the generated wrapper's own
     * {@code CollectionRuntime.effectivePageSize(page_size, 100, 10000)}, which
     * defaults and clamps every limit that arrives over gRPC. They are the same
     * rule applied where the paging actually happens, so a handler reached any
     * other way (in-process, tests) pages the same as one reached over the wire.
     */
    private static final int DEFAULT_PAGE_LIMIT = 100;

    /** Ceiling on a page limit; matches the generated wrapper's ceiling. */
    private static final int MAX_PAGE_LIMIT = 10000;

    /** Cap on a tenant's workload keys; matches {@code KernelTenantConfig.workload_keys}' max size. */
    private static final int MAX_WORKLOAD_KEYS = 256;

    /**
     * Removes what kernel holds for a deleted tenant outside ConfigState: its
     * memberships, grants, workload localities and the like (kernel#19). Runs
     * after the tenant's records are gone and its tid is tombstoned, so nothing
     * can mint into it meanwhile; it is idempotent.
     */
    @FunctionalInterface
    interface DeletedTenantPurge {
        /** Returns one line per kind of state found, saying what was removed. */
        List<String> purge(String tenantNamespace) throws ProtoException;
    }

    /**
     * Records the tids kernel has tombstoned in the fleet's
     * {@code tenantdeletion.TenantDeletions} ({@link TenantIds#recordDeletions},
     * kernel#75), so a product service deletes what it holds for the tenant.
     * Runs after the tid is tombstoned; it is idempotent, and a failure of it
     * fails no deletion.
     */
    @FunctionalInterface
    interface DeletionRecord {
        void record() throws ProtoException;
    }

    private final ConfigMap configMap;
    private final Supplier<String> trustDomainReader;
    private final SnapshotWriter writeIdentitySnapshot;
    private final DeletedTenantPurge deletedTenantPurge;
    private final DeletionRecord deletionRecord;

    /**
     * @param configMap              kernel ConfigState accessor (tenants / tenant_configs / project_configs)
     * @param trustDomainReader      SPIFFE trust domain supplier (authorization root namespace is "/")
     * @param writeIdentitySnapshot  invoked after every mutating RPC so the kernel writes a new identity snapshot
     */
    public TenantAdminServiceImpl(
            ConfigMap configMap,
            Supplier<String> trustDomainReader,
            SnapshotWriter writeIdentitySnapshot) {
        this(configMap, trustDomainReader, writeIdentitySnapshot, ns -> List.of());
    }

    /**
     * @param deletedTenantPurge     removes the rest of a deleted tenant's state; see {@link DeletedTenantPurge}
     */
    public TenantAdminServiceImpl(
            ConfigMap configMap,
            Supplier<String> trustDomainReader,
            SnapshotWriter writeIdentitySnapshot,
            DeletedTenantPurge deletedTenantPurge) {
        this(configMap, trustDomainReader, writeIdentitySnapshot, deletedTenantPurge, () -> { });
    }

    /**
     * @param deletionRecord         records a deleted tenant's tid for the fleet; see {@link DeletionRecord}
     */
    public TenantAdminServiceImpl(
            ConfigMap configMap,
            Supplier<String> trustDomainReader,
            SnapshotWriter writeIdentitySnapshot,
            DeletedTenantPurge deletedTenantPurge,
            DeletionRecord deletionRecord) {
        this.configMap = configMap;
        this.trustDomainReader = trustDomainReader;
        this.writeIdentitySnapshot = writeIdentitySnapshot != null ? writeIdentitySnapshot : () -> {};
        this.deletedTenantPurge = deletedTenantPurge;
        this.deletionRecord = deletionRecord;
        logger.info("TenantAdminServiceImpl initialised");
    }

    // ========================================================================
    // Tenant lifecycle
    // ========================================================================

    @Override
    public Kernel.Tenant createTenant(Caller caller, Kernel.CreateTenantRequest request)
            throws ProtoException {
        String ns = require(request.getTenantNamespace(), "tenant_namespace");
        if (!ns.startsWith(TENANTS_PREFIX)) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                    "tenant_namespace must be under \"" + TENANTS_PREFIX + "\"");
        }
        rejectReserved(ns);
        if (!configMap.getTenants(ns).getName().isEmpty()) {
            throw new ProtoException(ProtoException.ALREADY_EXISTS, "tenant already exists at " + ns);
        }
        String leaf = leafOf(ns);
        if (leaf.isEmpty()) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT, "tenant_namespace must have a leaf segment");
        }
        TenantIds.rejectTidShapedName(leaf);
        // A top-level tenant exists because the operator approved it: the
        // tenant registry is the only source of those (kernel#69).
        if (ns.indexOf('/', TENANTS_PREFIX.length()) < 0) {
            throw new ProtoException(ProtoException.FAILED_PRECONDITION,
                    "a top-level tenant (" + ns + ") comes from the tenant registry, not CreateTenant;"
                            + " CreateTenant creates sub-tenants");
        }

        // Validate the new tenant's ceiling against the parent's ceiling. The
        // parent is the namespace one level up and must already exist (only
        // TENANTS_ROOT, and a top-level tenant with no ceiling, are unbounded).
        Kernel.Constraints constraints = request.hasConstraints()
                ? request.getConstraints() : Kernel.Constraints.getDefaultInstance();
        Entitlements.TokenEntitlements parentCeiling = parentCeiling(ns);
        if (parentCeiling != null
                && !entitlementsSubsetOf(constraints.getEntitlementsCeiling(), parentCeiling)) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                    "constraints.entitlements_ceiling exceeds the parent tenant's ceiling");
        }

        Timestamp now = nowTs();
        Kernel.Tenant tenant = Kernel.Tenant.newBuilder()
                .setName(leaf)
                .setTid(TenantIds.mint(configMap, ns))
                .setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE)
                .setConstraints(constraints)
                .setCreatedAt(now)
                .setUpdatedAt(now)
                .build();
        configMap.putTenants(ns, tenant);

        // Auto-create an empty "/{tenant}/default" project (existence only). No
        // config or key material is produced — bootstrap cred_pairs via
        // SetTenantConfig.
        putEmptyProject(ns + "/default");

        writeIdentitySnapshot.save();
        logger.info("CreateTenant ns={} leaf={} tid={}", ns, leaf, tenant.getTid());
        return tenant;
    }

    @Override
    public Kernel.DeleteTenantResponse deleteTenant(Caller caller, Kernel.DeleteTenantRequest request)
            throws ProtoException {
        String ns = require(request.getTenantNamespace(), "tenant_namespace");
        rejectReserved(ns);
        Kernel.Tenant tenant = configMap.getTenants(ns);
        if (tenant.getName().isEmpty()) {
            throw new ProtoException(ProtoException.NOT_FOUND, "no tenant at " + ns);
        }
        // Refuse to orphan a subtree. Deleting only this level left every nested
        // tenant's record and tenant_config in place, so its cred_pairs kept
        // minting tokens under a parent that no longer exists — and no ceiling
        // above them could ever be tightened again. DeleteTenantRequest carries
        // no cascade flag, so the caller must delete the subtree leaf-first.
        List<String> nested = descendantTenantKeys(ns);
        if (!nested.isEmpty()) {
            throw new ProtoException(ProtoException.FAILED_PRECONDITION,
                    "tenant at " + ns + " still has nested tenants: " + String.join(", ", nested));
        }
        // Remove the tenant + its tenant_config + child project_configs. Its
        // tid is tombstoned, not freed: it is never issued again.
        if (!tenant.getTid().isEmpty()) {
            TenantIds.tombstone(configMap, tenant.getTid());
            // The deletion goes on if the record fails: the tombstone is its
            // source of truth, and the next DeleteTenant or start records it.
            try {
                deletionRecord.record();
            } catch (RuntimeException e) {
                logger.error("DeleteTenant ns={}: tid {} not yet recorded in tenantdeletion.TenantDeletions: {}",
                        ns, tenant.getTid(), e.getMessage());
            }
        }
        configMap.deleteTenants(ns);
        configMap.deleteTenantConfigs(ns);
        for (String projectNs : childProjectKeys(ns)) {
            configMap.deleteProjectConfigs(projectNs);
        }
        // From here the tenant mints nothing (TenantIds.deletedTenantOf). The
        // rest of what kernel holds for it goes next; the people stay.
        List<String> purged = deletedTenantPurge.purge(ns);
        writeIdentitySnapshot.saveAfterErasure();
        logger.info("DeleteTenant ns={} tid={}", ns, tenant.getTid());
        for (String line : purged) {
            logger.info("DeleteTenant ns={}: {}", ns, line);
        }
        return Kernel.DeleteTenantResponse.getDefaultInstance();
    }

    @Override
    public CollectionRuntime.Page<Kernel.Tenant> listTenants(
            Caller caller, Kernel.ListTenantsRequest request, CollectionRuntime.PageParams page)
            throws ProtoException {
        String parentNs = require(request.getParentNamespace(), "parent_namespace");
        Kernel.ConfigState state = configMap.proto();
        // tenants are keyed by full namespace path, but proto() loses the map
        // keys. Recover candidate immediate-child tenant namespaces from the
        // keyed sibling collections: tenant_configs (configured tenants) and
        // project_configs (every tenant has an auto-created "/{tenant}/default"
        // project at creation, so a brand-new tenant with no config yet is still
        // discoverable). Verify each candidate against the tenants map.
        java.util.Set<String> candidates = new java.util.LinkedHashSet<>();
        for (Kernel.TenantConfigEntry e : state.getTenantConfigsList()) {
            String key = e.getTenantName();
            if (isImmediateChild(key, parentNs)) {
                candidates.add(key);
            }
        }
        String prefix = parentNs.endsWith("/") ? parentNs : parentNs + "/";
        for (Kernel.ProjectConfigEntry e : state.getProjectConfigsList()) {
            String pk = e.getProjectNamespace();
            if (pk.startsWith(prefix)) {
                String rest = pk.substring(prefix.length());
                int slash = rest.indexOf('/');
                // A project key is "/parent/<tenant>/<project>"; its first
                // segment under parentNs is an immediate child tenant.
                if (slash > 0) {
                    candidates.add(prefix + rest.substring(0, slash));
                }
            }
        }
        List<Kernel.Tenant> tenants = new ArrayList<>();
        for (String key : candidates) {
            Kernel.Tenant t = configMap.getTenants(key);
            if (!t.getName().isEmpty()) {
                tenants.add(t);
            }
        }
        tenants.sort(java.util.Comparator.comparing(Kernel.Tenant::getName));
        return pageByStringKey(tenants, page, Kernel.Tenant::getName);
    }

    // ========================================================================
    // Tenant config (atomic whole-config replace, secrets redacted in both responses)
    // ========================================================================

    @Override
    public TenantConfigOuterClass.TenantConfig getTenantConfig(
            Caller caller, Kernel.GetTenantConfigRequest request) throws ProtoException {
        String ns = require(request.getTenantNamespace(), "tenant_namespace");
        Kernel.TenantConfigEntry entry = configMap.getTenantConfigs(ns);
        if (entry.getTenantName().isEmpty()) {
            throw new ProtoException(ProtoException.NOT_FOUND, "no tenant config at " + ns);
        }
        return TenantConfigSecrets.redact(entry.getConfig());
    }

    @Override
    public TenantConfigOuterClass.TenantConfig updateTenantConfig(
            Caller caller, Kernel.SetTenantConfigRequest request) throws ProtoException {
        String ns = require(request.getTenantNamespace(), "tenant_namespace");
        rejectReserved(ns);
        if (!request.hasConfig()) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT, "config is required");
        }
        Credentials.KernelTenantConfig kernel = request.getConfig().getKernel();
        for (int i = 0; i < kernel.getCredPairsCount(); i++) {
            PublicJwks.requirePublic(kernel.getCredPairs(i).getPublicKey(),
                    "config.kernel.cred_pairs[" + i + "].public_key");
        }
        Kernel.Tenant tenant = configMap.getTenants(ns);
        if (tenant.getName().isEmpty()) {
            throw new ProtoException(ProtoException.NOT_FOUND, "no tenant at " + ns);
        }
        // The workload keys are kernel's to write (CreateWorkloadKey,
        // RevokeWorkloadKey, and the mint's last_used_at): keep the stored list,
        // so a config read before a mint or a revocation cannot write it back.
        Credentials.WorkloadKeyPolicy policy = kernel.getWorkloadKeyPolicy();
        if (policy.getInactiveAfterSeconds() < 0 || policy.getMaxLifetimeSeconds() < 0) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                    "workload_key_policy durations must not be negative");
        }
        Entitlements.TokenEntitlements ceiling = ceilingOf(ns, tenant);
        TenantConfigWrites.Change change = current -> {
            var merged = keepStoredSlices(request.getConfig(), current.getConfig());
            boolean bootstrapped = isBootstrapped(current);
            checkConfigWrite(caller, ns, ceiling, current.getConfig(), merged, false, bootstrapped);
            return current.toBuilder().setTenantName(ns).setConfig(merged)
                    .setFirstAdminBootstrapped(bootstrapped || hasGrantManager(merged)).build();
        };
        // Preflight against the stored config, then repeat the same checks on every CAS attempt.
        change.apply(configMap.getTenantConfigs(ns));
        var written = TenantConfigWrites.update(configMap, ns, change).entry().getConfig();
        writeIdentitySnapshot.save();
        logger.info("UpdateTenantConfig ns={} cred_pairs={}", ns, written.getKernel().getCredPairsCount());
        return TenantConfigSecrets.redact(written);
    }

    @Override
    public Kernel.UpdateTenantGrantsResponse updateTenantGrants(Caller caller, Kernel.UpdateTenantGrantsRequest request)
            throws ProtoException {
        String ns = require(request.getTenantNamespace(), "tenant_namespace");
        rejectReserved(ns);
        Kernel.Tenant tenant = configMap.getTenants(ns);
        if (tenant.getName().isEmpty()) {
            throw new ProtoException(ProtoException.NOT_FOUND, "no tenant at " + ns);
        }
        var ceiling = ceilingOf(ns, tenant);
        // Each attempt replaces the previous attempt's ID. Log only after a successful write.
        var bootstrapPairId = new AtomicReference<String>();
        var written = TenantConfigWrites.update(configMap, ns, current -> {
            var merged = current.getConfig().toBuilder();
            merged.getKernelBuilder().clearCredPairs().addAllCredPairs(request.getCredPairsList());
            var config = merged.build();
            boolean bootstrapped = isBootstrapped(current);
            bootstrapPairId.set(checkConfigWrite(caller, ns, ceiling, current.getConfig(), config, true, bootstrapped));
            return current.toBuilder().setTenantName(ns).setConfig(config)
                    .setFirstAdminBootstrapped(bootstrapped || hasGrantManager(config)).build();
        }).entry().getConfig();
        if (bootstrapPairId.get() != null) {
            logger.info("Bootstrapped first admin pair ns={} cred_pair={}", ns, bootstrapPairId.get());
        } else {
            logger.info("UpdateTenantGrants ns={} cred_pairs={}", ns, written.getKernel().getCredPairsCount());
        }
        writeIdentitySnapshot.save();
        return Kernel.UpdateTenantGrantsResponse.newBuilder().addAllCredPairs(written.getKernel().getCredPairsList())
                .build();
    }

    /** Checks the complete write and returns the pair ID if it used the first-admin exception. */
    private String checkConfigWrite(Caller caller, String ns, Entitlements.TokenEntitlements ceiling,
            TenantConfigOuterClass.TenantConfig stored, TenantConfigOuterClass.TenantConfig requested,
            boolean grantsRpc, boolean bootstrapped) throws ProtoException {
        String callerCredPairId = callerCredPairId(caller, ns);
        String bootstrapPairId = null;
        var changes = TenantConfigAuthority.between(stored, requested);
        if (grantsRpc || changes.other() || !changes.credPairIds().isEmpty()) {
            var own = TenantConfigAuthority.callerEntitlements(caller);
            if (!canManageGrants(own)) {
                String field = changes.other() ? TenantConfigAuthority.otherFieldName(stored, requested)
                        : "kernel.cred_pairs " + changes.credPairIds();
                throw new ProtoException(ProtoException.PERMISSION_DENIED, field + " requires " + GRANT_MANAGEMENT);
            }
            boolean ancestorGrantsWrite = grantsRpc && callerCredPairId == null;
            var bootstrapLimit = ancestorGrantsWrite && !bootstrapped ? allowedBootstrapGrants(own, ceiling) : null;
            bootstrapPairId = checkPairScope(stored.getKernel().getCredPairsList(),
                    requested.getKernel().getCredPairsList(), changes.credPairIds(), own, bootstrapLimit,
                    ancestorGrantsWrite && bootstrapped);
            if (changes.other() && !entitlementsSubsetOf(ceiling == null ? buildFullEntitlements() : ceiling, own)) {
                throw new ProtoException(ProtoException.PERMISSION_DENIED,
                        TenantConfigAuthority.otherFieldName(stored, requested) + " requires the full tenant ceiling");
            }
        }
        List<Credentials.CredPair> credPairs = requested.getKernel().getCredPairsList();

        // Invariant 1: every cred_pair's entitlements ⊆ the tenant's ceiling.
        for (Credentials.CredPair cp : credPairs) {
            if (ceiling != null && !entitlementsSubsetOf(cp.getEntitlements(), ceiling)) {
                throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                        "cred_pair '" + cp.getId() + "' entitlements exceed the tenant's ceiling");
            }
        }

        // Invariant 2 (min-admin-credential): the resulting config must contain
        // >=1 cred_pair entitled to administer this tenant (i.e. holding a
        // TenantAdmin-capable entitlement).
        boolean hasAdmin = false;
        for (Credentials.CredPair cp : credPairs) {
            if (isTenantAdminCapable(cp.getEntitlements())) {
                hasAdmin = true;
                break;
            }
        }
        if (!hasAdmin) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                    "config must contain at least one cred_pair entitled to administer the tenant");
        }

        // Invariant 3 (self-lockout guard): if the caller is acting on its OWN
        // tenant, the new config must still contain the authenticating
        // cred_pair, so a lockout requires a deliberate two-step rotation.
        if (callerCredPairId != null) {
            boolean stillPresent = false;
            for (Credentials.CredPair cp : credPairs) {
                if (cp.getId().equals(callerCredPairId)) {
                    stillPresent = true;
                    break;
                }
            }
            if (!stillPresent) {
                throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                        "config must retain the authenticating cred_pair '" + callerCredPairId
                                + "' (self-lockout guard); rotate in two steps");
            }
        }
        return bootstrapPairId;
    }

    /** A grant manager can call UpdateTenantGrants, including through a catalog wildcard. */
    private static boolean canManageGrants(Entitlements.TokenEntitlements entitlements) {
        return Authorizer.serviceEntitlementsGrantRPC(entitlements, Kernel.getDescriptor().getPackage(),
                TenantAdminGrpc.getUpdateTenantGrantsMethod().getFullMethodName());
    }

    private static boolean hasGrantManager(TenantConfigOuterClass.TenantConfig config) {
        return config.getKernel().getCredPairsList().stream().anyMatch(pair -> canManageGrants(pair.getEntitlements()));
    }

    /** Pre-flag entries already holding a grant manager have consumed their bootstrap too. */
    private static boolean isBootstrapped(Kernel.TenantConfigEntry entry) {
        return entry.getFirstAdminBootstrapped() || hasGrantManager(entry.getConfig());
    }

    /** Exact catalog grants that no wildcard delegates. */
    private static Set<String> exactOnlyGrants() {
        var tokens = Grants.tokens();
        var exact = new HashSet<>(tokens);
        for (String token : tokens) {
            if (Grants.isWildcard(token)) {
                exact.remove(token);
                exact.removeAll(Grants.expand(token));
            }
        }
        return Set.copyOf(exact);
    }

    /** A bounded tenant uses its ceiling. An unbounded tenant adds only exact-only grants to the caller's scope. */
    private static Entitlements.TokenEntitlements allowedBootstrapGrants(Entitlements.TokenEntitlements own,
            Entitlements.TokenEntitlements ceiling) {
        return ceiling != null ? ceiling : own.toBuilder().addAllGrants(EXACT_ONLY_GRANTS).build();
    }

    private static String checkPairScope(List<Credentials.CredPair> stored, List<Credentials.CredPair> requested,
            Set<String> changedIds, Entitlements.TokenEntitlements own, Entitlements.TokenEntitlements bootstrapLimit,
            boolean alreadyBootstrapped) throws ProtoException {
        for (var pair : stored) {
            if (changedIds.contains(pair.getId()) && !entitlementsSubsetOf(pair.getEntitlements(), own)) {
                throw outsidePairScope(pair, alreadyBootstrapped);
            }
        }
        String bootstrapPairId = null;
        for (var pair : requested) {
            if (!changedIds.contains(pair.getId()) || entitlementsSubsetOf(pair.getEntitlements(), own)) {
                continue;
            }
            if (bootstrapLimit == null || bootstrapPairId != null || indexOfCredPair(stored, pair.getId()) >= 0
                    || !canManageGrants(pair.getEntitlements())
                    || !entitlementsSubsetOf(pair.getEntitlements(), bootstrapLimit)) {
                throw outsidePairScope(pair, alreadyBootstrapped);
            }
            bootstrapPairId = pair.getId();
        }
        return bootstrapPairId;
    }

    private static ProtoException outsidePairScope(Credentials.CredPair pair, boolean alreadyBootstrapped) {
        return new ProtoException(ProtoException.PERMISSION_DENIED,
                "cred_pair '" + pair.getId() + "' requires entitlements outside the caller's delegation scope"
                        + (alreadyBootstrapped ? "; the tenant's first admin pair was already bootstrapped" : ""));
    }

    /**
     * {@code requested} with redaction markers resolved and the slices kernel
     * writes itself taken from {@code stored}: the workload keys (CreateWorkloadKey,
     * RevokeWorkloadKey, and the mint's last_used_at), so a config read before a mint or a
     * revocation cannot write it back, and the Stratum slice, the bootstrap's
     * to write at boot (kernel#34).
     */
    private static TenantConfigOuterClass.TenantConfig keepStoredSlices(
            TenantConfigOuterClass.TenantConfig requested, TenantConfigOuterClass.TenantConfig stored)
            throws ProtoException {
        TenantConfigOuterClass.TenantConfig.Builder merged = requested.toBuilder();
        merged.getKernelBuilder().clearWorkloadKeys().addAllWorkloadKeys(stored.getKernel().getWorkloadKeysList());
        if (stored.hasStratum()) {
            merged.setStratum(stored.getStratum());
        } else {
            merged.clearStratum();
        }
        return TenantConfigSecrets.resolveMarkers(merged.build(), stored);
    }

    // ========================================================================
    // Workload keys (kernel#28)
    // ========================================================================

    @Override
    public Credentials.WorkloadKey createWorkloadKey(
            Caller caller, Kernel.CreateWorkloadKeyRequest request) throws ProtoException {
        String ns = require(request.getTenantNamespace(), "tenant_namespace");
        rejectReserved(ns);
        if (configMap.getTenants(ns).getName().isEmpty()) {
            throw new ProtoException(ProtoException.NOT_FOUND, "no tenant at " + ns);
        }
        PublicJwks.requirePublic(request.getPublicKey(), "public_key");
        long now = Instant.now().getEpochSecond();
        String id = WorkloadKeys.newId();
        while (!WorkloadKeys.findById(configMap, id).isEmpty()) {
            id = WorkloadKeys.newId();
        }
        JwkOuterClass.Jwk publicKey = WorkloadKeys.storedPublicKey(request.getPublicKey(), id, now);
        WorkloadKeys.requireSupportedPublicKey(publicKey);
        WorkloadKeys.requireSubjectOfTenant(configMap, trustDomainReader.get(), ns, request.getSubject());
        for (String audience : request.getAudiencesList()) {
            if (audience.isEmpty()) {
                throw new ProtoException(ProtoException.INVALID_ARGUMENT, "audiences entries must be non-empty");
            }
        }
        // One key, one holder: a public key registered twice (here or in another
        // tenant) would let one private key speak for two identities.
        for (Kernel.TenantConfigEntry e : configMap.proto().getTenantConfigsList()) {
            for (Credentials.WorkloadKey k : e.getConfig().getKernel().getWorkloadKeysList()) {
                if (WorkloadKeys.samePublicKey(k.getPublicKey(), request.getPublicKey())) {
                    throw new ProtoException(ProtoException.ALREADY_EXISTS,
                            "this public key is already registered as a workload key");
                }
            }
        }

        Credentials.WorkloadKey key = Credentials.WorkloadKey.newBuilder()
                .setId(id)
                .setPublicKey(publicKey)
                .setSubject(request.getSubject())
                .addAllAudiences(request.getAudiencesList())
                .setDescription(request.getDescription())
                .setCreatedAt(Timestamp.newBuilder().setSeconds(now))
                .build();
        // Added to the entry stored at the write (kernel#115): a key revoked or
        // registered meanwhile on another node is kept.
        TenantConfigWrites.update(configMap, ns, current -> {
            Kernel.TenantConfigEntry entry = current.getTenantName().isEmpty()
                    ? Kernel.TenantConfigEntry.newBuilder().setTenantName(ns).build()
                    : current;
            Credentials.KernelTenantConfig kernel = entry.getConfig().getKernel();
            if (kernel.getWorkloadKeysCount() >= MAX_WORKLOAD_KEYS) {
                throw new ProtoException(ProtoException.RESOURCE_EXHAUSTED,
                        ns + " already holds " + MAX_WORKLOAD_KEYS + " workload keys; revoked ones count too");
            }
            for (Credentials.WorkloadKey k : kernel.getWorkloadKeysList()) {
                if (WorkloadKeys.samePublicKey(k.getPublicKey(), key.getPublicKey())) {
                    throw new ProtoException(ProtoException.ALREADY_EXISTS,
                            "this public key is already registered as a workload key");
                }
            }
            return WorkloadKeys.withKernel(entry, kernel.toBuilder().addWorkloadKeys(key).build());
        });
        writeIdentitySnapshot.save();
        logger.info("audit: workload key registered: tenant={} key={} sub={} audiences={}",
                ns, id, key.getSubject(), key.getAudiencesList());
        return key;
    }

    @Override
    public CollectionRuntime.Page<Kernel.WorkloadKeyListing> listWorkloadKeys(
            Caller caller, Kernel.ListWorkloadKeysRequest request, CollectionRuntime.PageParams page)
            throws ProtoException {
        String ns = require(request.getTenantNamespace(), "tenant_namespace");
        if (configMap.getTenants(ns).getName().isEmpty()) {
            throw new ProtoException(ProtoException.NOT_FOUND, "no tenant at " + ns);
        }
        Credentials.KernelTenantConfig kernel = configMap.getTenantConfigs(ns).getConfig().getKernel();
        long now = Instant.now().getEpochSecond();
        List<Kernel.WorkloadKeyListing> listings = new ArrayList<>();
        for (Credentials.WorkloadKey key : kernel.getWorkloadKeysList()) {
            listings.add(Kernel.WorkloadKeyListing.newBuilder()
                    .setId(key.getId())
                    .setKey(key)
                    .setState(WorkloadKeys.state(key, kernel.getWorkloadKeyPolicy(), now))
                    .build());
        }
        listings.sort(java.util.Comparator.comparing(Kernel.WorkloadKeyListing::getId));
        return pageByStringKey(listings, page, Kernel.WorkloadKeyListing::getId);
    }

    @Override
    public Credentials.WorkloadKey revokeWorkloadKey(
            Caller caller, Kernel.RevokeWorkloadKeyRequest request) throws ProtoException {
        String ns = require(request.getTenantNamespace(), "tenant_namespace");
        String id = require(request.getId(), "id");
        Timestamp revokedAt = Timestamp.newBuilder().setSeconds(Instant.now().getEpochSecond()).build();
        // Set on the entry stored at the write (kernel#115): a key registered or
        // used meanwhile on another node is kept.
        TenantConfigWrites.Written written = TenantConfigWrites.update(configMap, ns, current -> {
            Credentials.KernelTenantConfig kernel = current.getConfig().getKernel();
            for (int i = 0; i < kernel.getWorkloadKeysCount(); i++) {
                Credentials.WorkloadKey key = kernel.getWorkloadKeys(i);
                if (id.equals(key.getId()) && !key.hasRevokedAt()) {
                    return WorkloadKeys.withKernel(current, kernel.toBuilder()
                            .setWorkloadKeys(i, key.toBuilder().setRevokedAt(revokedAt).build())
                            .build());
                }
            }
            return null;
        });
        for (Credentials.WorkloadKey key : written.entry().getConfig().getKernel().getWorkloadKeysList()) {
            if (id.equals(key.getId())) {
                if (written.wrote()) {
                    writeIdentitySnapshot.save();
                    logger.info("audit: workload key revoked: tenant={} key={} sub={}", ns, id, key.getSubject());
                }
                return key;
            }
        }
        throw new ProtoException(ProtoException.NOT_FOUND, "no workload key " + id + " in " + ns);
    }

    // ========================================================================
    // Project config (existence only)
    // ========================================================================

    @Override
    public Kernel.ProjectConfig getProjectConfig(
            Caller caller, Kernel.GetProjectConfigRequest request) throws ProtoException {
        String ns = require(request.getProjectNamespace(), "project_namespace");
        Kernel.ProjectConfigEntry entry = configMap.getProjectConfigs(ns);
        if (entry.getProjectNamespace().isEmpty()) {
            throw new ProtoException(ProtoException.NOT_FOUND, "no project at " + ns);
        }
        return entry.getConfig();
    }

    @Override
    public Kernel.ProjectConfig updateProjectConfig(
            Caller caller, Kernel.SetProjectConfigRequest request) throws ProtoException {
        String ns = require(request.getProjectNamespace(), "project_namespace");
        if (!request.hasConfig()) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT, "config is required");
        }
        requireActiveParentTenant(ns);
        Kernel.ProjectConfigEntry entry = Kernel.ProjectConfigEntry.newBuilder()
                .setProjectNamespace(ns)
                .setConfig(request.getConfig())
                .build();
        configMap.putProjectConfigs(ns, entry);
        writeIdentitySnapshot.save();
        logger.info("SetProjectConfig ns={}", ns);
        return request.getConfig();
    }

    @Override
    public CollectionRuntime.Page<Kernel.ProjectNamespace> listProjects(
            Caller caller, Kernel.ListProjectsRequest request, CollectionRuntime.PageParams page)
            throws ProtoException {
        String tenantNs = require(request.getTenantNamespace(), "tenant_namespace");
        List<Kernel.ProjectNamespace> projects = new ArrayList<>();
        for (Kernel.ProjectConfigEntry e : configMap.proto().getProjectConfigsList()) {
            if (isImmediateChild(e.getProjectNamespace(), tenantNs)) {
                projects.add(Kernel.ProjectNamespace.newBuilder()
                        .setProjectNamespace(e.getProjectNamespace())
                        .build());
            }
        }
        projects.sort(java.util.Comparator.comparing(Kernel.ProjectNamespace::getProjectNamespace));
        return pageByStringKey(projects, page, Kernel.ProjectNamespace::getProjectNamespace);
    }

    @Override
    public Kernel.DeleteProjectResponse deleteProject(
            Caller caller, Kernel.DeleteProjectRequest request) throws ProtoException {
        String ns = require(request.getProjectNamespace(), "project_namespace");
        if (configMap.getProjectConfigs(ns).getProjectNamespace().isEmpty()) {
            throw new ProtoException(ProtoException.NOT_FOUND, "no project at " + ns);
        }
        configMap.deleteProjectConfigs(ns);
        writeIdentitySnapshot.save();
        logger.info("DeleteProject ns={}", ns);
        return Kernel.DeleteProjectResponse.getDefaultInstance();
    }

    // ========================================================================
    // Helpers
    // ========================================================================

    /** Stores an empty ProjectConfig at the given full project namespace. */
    private void putEmptyProject(String projectNs) throws ProtoException {
        configMap.putProjectConfigs(projectNs, Kernel.ProjectConfigEntry.newBuilder()
                .setProjectNamespace(projectNs)
                .setConfig(Kernel.ProjectConfig.getDefaultInstance())
                .build());
    }

    /** Leaf segment of a full namespace path ("/acme/sub" -> "sub"). */
    private static String leafOf(String ns) {
        int slash = ns.lastIndexOf('/');
        return slash < 0 ? ns : ns.substring(slash + 1);
    }

    /**
     * Returns the parent tenant's entitlements ceiling, or {@code null} when the
     * parent is {@link #TENANTS_ROOT}, or a top-level tenant with no ceiling of
     * its own ({@link #ceilingOf}): unbounded, no validation needed.
     *
     * <p>Every other parent MUST already hold a tenant record: a tenant is only
     * ever created one level below an existing tenant, so a namespace whose
     * immediate parent segment does not exist is rejected rather than treated as
     * unbounded. Treating it as unbounded let a tenant admin skip a level
     * ({@code /tenants/acme/ghost/evil} with no {@code /tenants/acme/ghost}) and
     * escape its own ceiling entirely.
     *
     * <p>Because every existing tenant was itself validated against its parent
     * at creation, the immediate parent's ceiling is already a subset of every
     * ceiling above it — so it IS the tightest ceiling on the ancestor chain and
     * no walk is needed.
     */
    private Entitlements.TokenEntitlements parentCeiling(String ns) throws ProtoException {
        String parentNs = ns.substring(0, ns.lastIndexOf('/'));
        if (TENANTS_ROOT.equals(parentNs)) {
            // Parent is the tenants root — a top-level tenant, unbounded ceiling.
            return null;
        }
        Kernel.Tenant parent = configMap.getTenants(parentNs);
        if (parent.getName().isEmpty()) {
            throw new ProtoException(ProtoException.NOT_FOUND,
                    "no parent tenant at " + parentNs);
        }
        return ceilingOf(parentNs, parent);
    }

    /**
     * The ceiling bounding tenant {@code ns}, or null when it is unbounded. A
     * top-level tenant comes from the tenant registry or the boot seed, which
     * write no ceiling, and no RPC sets one (kernel#81): unset, its ceiling is
     * the tenants root's, unbounded (decisions/2026-09-21-people-tenant-bootstrap.md
     * §3). A sub-tenant's ceiling is the one CreateTenant gave it, bounded by its
     * parent's, and unset there means nothing granted.
     */
    private static Entitlements.TokenEntitlements ceilingOf(String ns, Kernel.Tenant tenant) {
        Kernel.Constraints constraints = tenant.getConstraints();
        if (!constraints.hasEntitlementsCeiling() && TENANTS_ROOT.equals(ns.substring(0, ns.lastIndexOf('/')))) {
            return null;
        }
        return constraints.getEntitlementsCeiling();
    }

    /**
     * Requires the tenant that owns {@code projectNs} to exist and be ACTIVE.
     *
     * <p>The tenant path got this check at {@code 636378e}; the project path
     * never did, so a project config row could be written under a namespace with
     * no tenant record at all. That orphan is returned by ListProjects (which
     * filters on {@link #isImmediateChild}, not on tenant existence) and survives
     * DeleteTenant, which refuses on nested tenants but says nothing about
     * nested projects. A SUSPENDED tenant is refused for the same reason a
     * missing one is: neither is a tenant new config should be attached to.
     */
    private void requireActiveParentTenant(String projectNs) throws ProtoException {
        int slash = projectNs.lastIndexOf('/');
        if (slash <= 0) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                    "project_namespace must be a project under a tenant namespace");
        }
        String tenantNs = projectNs.substring(0, slash);
        Kernel.Tenant tenant = configMap.getTenants(tenantNs);
        if (tenant.getName().isEmpty()) {
            throw new ProtoException(ProtoException.NOT_FOUND, "no tenant at " + tenantNs);
        }
        if (tenant.getStatus() != Kernel.TenantStatus.TENANT_STATUS_ACTIVE) {
            throw new ProtoException(ProtoException.NOT_FOUND,
                    "tenant at " + tenantNs + " is not active");
        }
    }

    /** Returns true if {@code key} is an immediate child of {@code parentNs}. */
    private static boolean isImmediateChild(String key, String parentNs) {
        String prefix = parentNs.endsWith("/") ? parentNs : parentNs + "/";
        if (!key.startsWith(prefix)) {
            return false;
        }
        String rest = key.substring(prefix.length());
        return !rest.isEmpty() && rest.indexOf('/') < 0;
    }

    /** Full project-namespace keys at or below {@code tenantNs}. */
    private List<String> childProjectKeys(String tenantNs) throws ProtoException {
        List<String> out = new ArrayList<>();
        String prefix = tenantNs + "/";
        for (Kernel.ProjectConfigEntry e : configMap.proto().getProjectConfigsList()) {
            String k = e.getProjectNamespace();
            if (k.equals(tenantNs) || k.startsWith(prefix)) {
                out.add(k);
            }
        }
        return out;
    }

    /**
     * Full namespaces of live tenants strictly below {@code tenantNs}, sorted.
     *
     * <p>The tenants map's keys are not recoverable from {@code proto()}, so —
     * exactly as ListTenants does — candidates come from the keyed sibling
     * collections and are then verified against the tenants map: tenant_configs
     * keys (configured tenants) and the owning namespace of every project key
     * (every tenant gets an auto-created "/{tenant}/default" project at
     * creation, so a tenant with no config yet is still discoverable).
     */
    private List<String> descendantTenantKeys(String tenantNs) throws ProtoException {
        String prefix = tenantNs + "/";
        java.util.Set<String> candidates = new java.util.LinkedHashSet<>();
        Kernel.ConfigState state = configMap.proto();
        for (Kernel.TenantConfigEntry e : state.getTenantConfigsList()) {
            if (e.getTenantName().startsWith(prefix)) {
                candidates.add(e.getTenantName());
            }
        }
        for (Kernel.ProjectConfigEntry e : state.getProjectConfigsList()) {
            String pk = e.getProjectNamespace();
            if (pk.startsWith(prefix)) {
                String owner = pk.substring(0, pk.lastIndexOf('/'));
                if (!owner.equals(tenantNs)) {
                    candidates.add(owner);
                }
            }
        }
        List<String> out = new ArrayList<>();
        for (String key : candidates) {
            if (!configMap.getTenants(key).getName().isEmpty()) {
                out.add(key);
            }
        }
        java.util.Collections.sort(out);
        return out;
    }

    private static <T> CollectionRuntime.Page<T> pageByStringKey(
            List<T> orderedItems, CollectionRuntime.PageParams page, java.util.function.Function<T, String> keyFn)
            throws ProtoException {
        String after = pageCursorKey(page);
        long requested = page == null ? 0 : page.limit;
        long limit = requested <= 0 ? DEFAULT_PAGE_LIMIT : Math.min(requested, MAX_PAGE_LIMIT);

        List<T> items = new ArrayList<>();
        CollectionRuntime.Cursor nextAfter = null;
        for (T item : orderedItems) {
            String key = keyFn.apply(item);
            if (after != null && key.compareTo(after) <= 0) {
                continue;
            }
            if (items.size() >= limit) {
                nextAfter = cursorFor(keyFn.apply(items.get(items.size() - 1)));
                break;
            }
            items.add(item);
        }
        return new CollectionRuntime.Page<>(items, nextAfter, orderedItems.size());
    }

    private static String pageCursorKey(CollectionRuntime.PageParams page) throws ProtoException {
        if (page == null || page.after == null) {
            return null;
        }
        if (page.after.keys == null || page.after.keys.size() != 1) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                    "page_token cursor does not match the collection order");
        }
        return page.after.keys.get(0);
    }

    private static CollectionRuntime.Cursor cursorFor(String key) {
        return new CollectionRuntime.Cursor(java.util.Collections.singletonList(key));
    }

    /**
     * Subset check across EVERY authority-bearing field of TokenEntitlements —
     * {@code grants}, {@code data_grants} and {@code principal_scope}. Checking
     * only {@code grants} left the other two unbounded: a tenant could hand a
     * sub-tenant (or a cred_pair) data grants it does not hold itself, or widen
     * {@code principal_scope} to ANY, escaping the ceiling on the two dimensions
     * the ceiling never compared.
     *
     * <p>A null/empty ceiling means "nothing granted" (only an equally empty
     * candidate is a subset). An unbounded ceiling (the tenants ROOT, and a
     * top-level tenant with none: {@link #ceilingOf}) is handled by the caller
     * skipping the check.
     */
    static boolean entitlementsSubsetOf(
            Entitlements.TokenEntitlements candidate, Entitlements.TokenEntitlements ceiling) {
        if (candidate == null) {
            return true;
        }
        if (ceiling == null) {
            ceiling = Entitlements.TokenEntitlements.getDefaultInstance();
        }
        // grants: wildcards are expanded through the generated Grants catalog
        // before comparison.
        if (!Grants.containsAll(candidate.getGrantsList(), ceiling.getGrantsList())) {
            return false;
        }
        // A grant outside the catalog (another service's, such as
        // DOPPELGANGER_*) normalizes to nothing on both sides, so containsAll
        // never bounds it (kernel#81): compare it as its literal token.
        if (!new java.util.HashSet<>(Grants.unknownTokens(ceiling.getGrantsList()))
                .containsAll(Grants.unknownTokens(candidate.getGrantsList()))) {
            return false;
        }
        // data_grants have no wildcard catalog entries — Grants.normalize would
        // silently DROP any token it doesn't recognise — so compare the flat
        // lists directly rather than normalizing.
        if (!new java.util.HashSet<>(ceiling.getDataGrantsList())
                .containsAll(candidate.getDataGrantsList())) {
            return false;
        }
        // principal_scope is a single widening dial rather than a set: the
        // candidate may not out-rank the ceiling.
        return principalScopeRank(candidate.getPrincipalScope())
                <= principalScopeRank(ceiling.getPrincipalScope());
    }

    /**
     * Parses a principal_scope value (an enum VALUE NAME, e.g.
     * "PRINCIPAL_SCOPE_ANY") into its ordinal rank. Absent/empty/unrecognized
     * values are treated as SELF_ONLY, the enum's own documented default for
     * "says nothing about principal scope", so both sides fail closed.
     */
    private static int principalScopeRank(String value) {
        if (value != null && !value.isEmpty()) {
            try {
                Spec.PrincipalScope parsed = Spec.PrincipalScope.valueOf(value);
                if (parsed.getNumber() > 0) {
                    return parsed.getNumber();
                }
            } catch (IllegalArgumentException ignored) {
                // Unrecognized value — fall through to the SELF_ONLY default.
            }
        }
        return Spec.PrincipalScope.PRINCIPAL_SCOPE_SELF_ONLY.getNumber();
    }

    /**
     * Returns true if these entitlements grant any kernel TenantAdmin RPC.
     * Wildcards are expanded through the generated Grants catalog first, so
     * KERNEL_ANY / KERNEL_PAGE_ANY / KERNEL_READ_ANY work as intended.
     */
    static boolean isTenantAdminCapable(Entitlements.TokenEntitlements entitlements) {
        if (entitlements == null) {
            return false;
        }
        for (String token : Grants.normalize(entitlements.getGrantsList())) {
            var grantInfo = Grants.lookup(token);
            if (grantInfo.isPresent()
                    && "kernel".equals(grantInfo.get().pkg)
                    && "TenantAdmin".equals(grantInfo.get().service)) {
                return true;
            }
        }
        return false;
    }

    /**
     * If the caller's cred_pair belongs to {@code tenantNs}, returns its
     * cred_pair id; otherwise null (caller is an ancestor acting from above).
     *
     * <p>The caller's verified token payload carries the cred_pair id in its
     * {@code sub} claim. Two subject shapes reach this handler: the cred_pair
     * tokens {@code MintClientToken} issues, whose subject is a bare
     * {@code cred-pair:<id>} and whose tree position is the {@code namespace}
     * claim; and the SPIFFE-URI form {@code
     * spiffe://<prefix>/<tenant>/users/cred-pair:<id>}, which carries the tree
     * position in its path. We read {@code namespace}/{@code sub} off the
     * verified JSON payload, parsed properly: this guard decides whether a
     * lockout is refused, so a claim VALUE that itself carries JSON (the shape
     * {@code buildClaimsStruct} in {@code IdentityServiceImpl} produces) must not
     * be able to pass itself off as the top-level subject.
     */
    private String callerCredPairId(Caller caller, String tenantNs) {
        if (caller == null) {
            return null;
        }
        String payload = caller.getTokenPayload();
        if (payload == null || payload.isEmpty()) {
            return null;
        }
        JsonObject claims;
        try {
            JsonElement parsed = JsonParser.parseString(payload);
            if (!parsed.isJsonObject()) {
                return null;
            }
            claims = parsed.getAsJsonObject();
        } catch (JsonParseException e) {
            logger.warn("SetTenantConfig self-lockout guard: token payload is not parseable JSON");
            return null;
        }
        String sub = stringClaim(claims, "sub");
        if (sub == null) {
            return null;
        }
        String callerNs = sub.startsWith("spiffe://")
                ? SpiffeIds.namespaceFromSpiffe(sub)
                : stringClaim(claims, "namespace");
        if (callerNs == null) {
            return null;
        }
        // Only the tenant's own cred_pair (namespace == tenantNs) triggers the
        // self-lockout guard; ancestors acting from above are exempt.
        if (!tenantNs.equals(callerNs)) {
            // The cred_pair subject embeds "/users/cred-pair:<id>"; its tenant
            // namespace is the portion before "/users/". Compare that too.
            int usersIdx = callerNs.indexOf("/users/");
            if (usersIdx < 0 || !tenantNs.equals(callerNs.substring(0, usersIdx))) {
                return null;
            }
        }
        int marker = sub.indexOf("cred-pair:");
        if (marker < 0) {
            return null;
        }
        String id = sub.substring(marker + "cred-pair:".length());
        int slash = id.indexOf('/');
        if (slash >= 0) {
            id = id.substring(0, slash);
        }
        return id.isEmpty() ? null : id;
    }

    /** Top-level string claim, or null when absent or not a JSON string. */
    private static String stringClaim(JsonObject claims, String name) {
        JsonElement value = claims.get(name);
        if (value == null || !value.isJsonPrimitive() || !value.getAsJsonPrimitive().isString()) {
            return null;
        }
        return value.getAsString();
    }

    /**
     * Builds a "full entitlements" {@link Entitlements.TokenEntitlements} using
     * every package-level ANY wildcard from the generated grant catalog.
     */
    static Entitlements.TokenEntitlements buildFullEntitlements() {
        Entitlements.TokenEntitlements.Builder builder = Entitlements.TokenEntitlements.newBuilder();
        for (String token : Grants.tokens()) {
            var grantInfo = Grants.lookup(token);
            if (grantInfo.isPresent() && "ANY".equals(grantInfo.get().capability)) {
                builder.addGrants(token);
            }
        }
        return builder.build();
    }

    /**
     * Seeds the root-admin cred_pairs (from {@code kernel.Config.root_cred_pairs})
     * into the root namespace's {@code TenantConfig}, so the standard
     * {@code MintClientToken} resolution path can authenticate them.
     *
     * <p>Each input {@link Credentials.CredPair} (whose {@code public_key} is
     * ALREADY a {@code jwk.Jwk} — no PEM conversion) is re-emitted owned by the
     * root namespace, holding full entitlements (every service's {@code _RPCS_ANY})
     * and {@code namespaces=["*"]}. The minted token therefore carries
     * {@code namespace=}root, which is at-or-above any tenant/project for the
     * generated level-or-below check (TenantAdmin). No-op when the list is empty.
     *
     * <p>Kernel runs this on every start, after the disk snapshot has been
     * rehydrated, so the seed MERGES into the root entry rather than replacing
     * it: a bootstrap cred_pair is upserted by id (the bundle stays authoritative
     * for the ids it declares, so rotating a root key there still takes effect,
     * and an already-seeded id keeps its original {@code created_at}), while
     * every other cred_pair and every other field of the root
     * {@link TenantConfigOuterClass.TenantConfig} is left untouched. A blind
     * replace here discarded whatever the running cluster held for the root
     * namespace on each restart. The per-service config roots solve the same
     * class of problem differently — the bundle simply overwrites them on every
     * start — which never covered this path.
     */
    static void seedRootCredPairs(
            ConfigMap configMap,
            List<Credentials.CredPair> rootCredPairs,
            String rootNamespace) throws ProtoException {
        if (rootCredPairs == null || rootCredPairs.isEmpty()) {
            return;
        }
        for (int i = 0; i < rootCredPairs.size(); i++) {
            PublicJwks.requirePublic(rootCredPairs.get(i).getPublicKey(), "root_cred_pairs[" + i + "].public_key");
        }
        Entitlements.TokenEntitlements fullEntitlements = buildFullEntitlements();
        Timestamp now = nowTs();
        // Merged into the entry stored at the write (kernel#115), so a change
        // another node made meanwhile (its own boot seed, a revocation) is kept.
        Kernel.TenantConfigEntry written = TenantConfigWrites.update(configMap, rootNamespace,
                current -> mergeRootCredPairs(current, rootCredPairs, rootNamespace, fullEntitlements, now))
                .entry();
        logger.info("Seeded {} root cred_pair(s) into root namespace {} ({} cred_pair(s) total)",
                rootCredPairs.size(), rootNamespace, written.getConfig().getKernel().getCredPairsCount());
    }

    /** {@code current} with {@code rootCredPairs} upserted by id, as {@link #seedRootCredPairs} describes. */
    private static Kernel.TenantConfigEntry mergeRootCredPairs(Kernel.TenantConfigEntry current,
            List<Credentials.CredPair> rootCredPairs, String rootNamespace,
            Entitlements.TokenEntitlements fullEntitlements, Timestamp now) {
        TenantConfigOuterClass.TenantConfig.Builder cfg = current.getConfig().toBuilder();
        Credentials.KernelTenantConfig.Builder kernelCfg = cfg.getKernelBuilder();
        for (Credentials.CredPair in : rootCredPairs) {
            int at = indexOfCredPair(kernelCfg.getCredPairsList(), in.getId());
            Credentials.CredPair.Builder cp = Credentials.CredPair.newBuilder()
                    .setId(in.getId())
                    .setTenantName(rootNamespace)
                    .setPublicKey(in.getPublicKey())
                    .setEntitlements(fullEntitlements)
                    .addNamespaces("*")
                    .setCreatedAt(at < 0 ? now : kernelCfg.getCredPairs(at).getCreatedAt());
            if (!in.getDescription().isEmpty()) {
                cp.setDescription(in.getDescription());
            }
            if (at < 0) {
                kernelCfg.addCredPairs(cp.build());
            } else {
                kernelCfg.setCredPairs(at, cp.build());
            }
        }
        return current.toBuilder()
                .setTenantName(rootNamespace)
                .setConfig(cfg.build())
                .build();
    }

    /**
     * Seeds the tenants the deployment's bootstrap config lists
     * ({@code kernel.Config.tenants}) at every boot, after the disk snapshot is
     * rehydrated.
     *
     * <p>A listed tenant that does not exist is created active, unconstrained,
     * with its empty {@code default} project, under the tid the entry carries or, without
     * one, a freshly minted tid. One that exists keeps its record: a tid is
     * immutable, so an entry whose tid differs from the record's is refused,
     * and a record from before tids existed takes the listed tid. Each entry is
     * seeded on its own; the ones refused are reported together at the end.
     *
     * <p>Each seeded entry's {@code stratum_seed_members}, its tenant's Stratum
     * seed members, then replace the tenant's {@code TenantConfig.stratum} (kernel#34): derived
     * state, so the bootstrap value wins on every boot, and none clears it. The
     * reserved {@code people} tenant may be listed for its slice alone: its record
     * is {@link PeopleTenant}'s, so the entry only names it, under no tid or its own.
     */
    static void seedBootstrapTenants(ConfigMap configMap, List<Kernel.BootstrapTenant> tenants)
            throws ProtoException {
        List<String> refused = new ArrayList<>();
        for (Kernel.BootstrapTenant t : tenants) {
            String ns = TENANTS_PREFIX + t.getName();
            try {
                if (PeopleTenant.NAMESPACE.equals(ns)) {
                    requirePeopleSliceOnly(configMap, t);
                } else {
                    seedBootstrapTenant(configMap, ns, t);
                }
                seedStratumSlice(configMap, ns, Stratum.StratumTenantConfig.newBuilder()
                        .addAllSeedMembers(t.getStratumSeedMembersList())
                        .build());
            } catch (ProtoException e) {
                refused.add(ns + ": " + e.getMessage());
            }
        }
        if (!refused.isEmpty()) {
            throw new ProtoException(ProtoException.FAILED_PRECONDITION,
                    "bootstrap tenant(s) not seeded: " + String.join("; ", refused));
        }
    }

    /**
     * Refuses a bootstrap entry for the reserved {@code people} tenant that names
     * any tid but its own, or comes before {@link PeopleTenant#seed} created it.
     */
    private static void requirePeopleSliceOnly(ConfigMap configMap, Kernel.BootstrapTenant t)
            throws ProtoException {
        if (!t.getTid().isEmpty() && !TenantIds.PEOPLE.equals(t.getTid())) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                    "the reserved people tenant has tid " + TenantIds.PEOPLE + ", not " + t.getTid());
        }
        if (configMap.getTenants(PeopleTenant.NAMESPACE).getName().isEmpty()) {
            throw new ProtoException(ProtoException.FAILED_PRECONDITION,
                    "the reserved people tenant is not seeded");
        }
    }

    /**
     * Replaces tenant {@code ns}'s {@code TenantConfig.stratum} with {@code stratum},
     * keeping every other slice of its config; unset clears it. A tenant with no
     * config entry and no slice gets no entry.
     */
    private static void seedStratumSlice(ConfigMap configMap, String ns, Stratum.StratumTenantConfig stratum)
            throws ProtoException {
        // Set on the entry stored at the write (kernel#115): a revocation or any
        // other change another node made meanwhile is kept.
        TenantConfigWrites.Written written = TenantConfigWrites.update(configMap, ns, stored -> {
            TenantConfigOuterClass.TenantConfig.Builder cfg = stored.getConfig().toBuilder();
            if (stratum.equals(Stratum.StratumTenantConfig.getDefaultInstance())) {
                cfg.clearStratum();
            } else {
                cfg.setStratum(stratum);
            }
            TenantConfigOuterClass.TenantConfig next = cfg.build();
            if (next.equals(stored.getConfig())) {
                return null;
            }
            return stored.toBuilder().setTenantName(ns).setConfig(next).build();
        });
        if (!written.wrote()) {
            return;
        }
        logger.info("Bootstrap tenant {}: {} Stratum seed member(s)", ns, stratum.getSeedMembersCount());
    }

    /**
     * Seeds one tenant, {@code ns} = /tenants/&lt;name&gt;, under the tid {@code t}
     * gives (minted when it gives none). The tenant registry applies its entries
     * through it too ({@link TenantRegistry}).
     */
    static void seedBootstrapTenant(ConfigMap configMap, String ns, Kernel.BootstrapTenant t)
            throws ProtoException {
        if (t.getName().isEmpty() || t.getName().indexOf('/') >= 0) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT, "name must be one bare segment");
        }
        TenantIds.rejectTidShapedName(t.getName());
        rejectReserved(ns);
        String given = t.getTid();
        if (!given.isEmpty() && (!TenantIds.isWellFormed(given) || TenantIds.isReserved(given))) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT,
                    "tid \"" + given + "\" must be 8 of [0-9a-z] and not all digits");
        }
        Kernel.Tenant existing = configMap.getTenants(ns);
        if (!existing.getName().isEmpty()) {
            if (!existing.getTid().isEmpty()) {
                if (!given.isEmpty() && !given.equals(existing.getTid())) {
                    throw new ProtoException(ProtoException.FAILED_PRECONDITION,
                            "tenant has tid " + existing.getTid() + "; a tid is immutable");
                }
                return;
            }
            if (given.isEmpty()) {
                return; // TenantIds.backfill mints it
            }
            TenantIds.claim(configMap, given, ns);
            configMap.putTenants(ns, existing.toBuilder().setTid(given).build());
            logger.info("Bootstrap tenant {} takes tid {}", ns, given);
            return;
        }
        String tid;
        if (given.isEmpty()) {
            tid = TenantIds.mint(configMap, ns);
        } else {
            TenantIds.claim(configMap, given, ns);
            tid = given;
        }
        Timestamp now = nowTs();
        configMap.putTenants(ns, Kernel.Tenant.newBuilder()
                .setName(t.getName())
                .setTid(tid)
                .setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE)
                .setConstraints(Kernel.Constraints.getDefaultInstance())
                .setCreatedAt(now)
                .setUpdatedAt(now)
                .build());
        configMap.putIfAbsentProjectConfigs(ns + "/default", Kernel.ProjectConfigEntry.newBuilder()
                .setProjectNamespace(ns + "/default")
                .setConfig(Kernel.ProjectConfig.getDefaultInstance())
                .build());
        logger.info("Seeded bootstrap tenant {} with tid {}", ns, tid);
    }

    /**
     * Refuses any write to a RESERVED tenant namespace.
     *
     * <p>{@code /tenants/people} and {@code /tenants/restore} are the reserved
     * names (see {@link PeopleTenant}, {@link RestoreTenant}). Kernel creates
     * them at boot under their fixed tids, so there is nothing here for an
     * admin to create, reconfigure or delete — and these tenants deliberately
     * have no admin, so the refusal is what makes that true rather than merely
     * intended. A root-entitled caller passes the
     * generated level-or-below check like any other namespace, which is exactly
     * why the check cannot live in the authorizer.
     */
    private static void rejectReserved(String ns) throws ProtoException {
        if (PeopleTenant.NAMESPACE.equals(ns) || RestoreTenant.NAMESPACE.equals(ns)) {
            throw new ProtoException(ProtoException.PERMISSION_DENIED,
                    ns + " is a reserved tenant and is not administrable");
        }
    }

    /** Index of the cred_pair with {@code id} in {@code credPairs}, or -1. */
    private static int indexOfCredPair(List<Credentials.CredPair> credPairs, String id) {
        for (int i = 0; i < credPairs.size(); i++) {
            if (credPairs.get(i).getId().equals(id)) {
                return i;
            }
        }
        return -1;
    }

    private static Timestamp nowTs() {
        Instant n = Instant.now();
        return Timestamp.newBuilder().setSeconds(n.getEpochSecond()).setNanos(n.getNano()).build();
    }

    private static String require(String v, String name) throws ProtoException {
        if (v == null || v.isEmpty()) {
            throw new ProtoException(ProtoException.INVALID_ARGUMENT, name + " is required");
        }
        return v;
    }
}
