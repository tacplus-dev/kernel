// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.fencedlock.RatisFencedLock;
import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.FsUtil;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.StorePath;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;

import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.TenantDirectoryMap;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * IdentitySnapshot wraps the tacplus-generated diskstore UC1 helpers for
 * kernel's OWN whole-state snapshot ({@code KernelDiskState}) — signing keys,
 * the public verifying set, the cluster CA + per-service intermediate CAs, the
 * tenant/project tree, workload revocations, standing grant revocations, and
 * the people registry (people, their devices, the link index and the tenant
 * user links), and the tenant namespace requests kernel makes of
 * deploymentproxy (kernel#135) — written as one atomic object on the
 * kernel's local volume. Ephemeral, rebuilt-at-runtime state (cluster
 * membership, service health, localities, FQDN, trusted CAs from Config) is
 * deliberately NOT snapshotted.
 *
 * <p>This is the ONLY thing kernel writes to disk. Kernel does no durability
 * for service state and holds no user data: every other boundary is in-memory
 * coordination, rebuilt from config seeding and from peers on every start, and
 * durable data belongs in stratum records.
 *
 * <p>{@link #load()} is called once at boot to rehydrate Hazelcast-backed state;
 * {@link #save()} is invoked after every state mutation that must survive a
 * restart — via the {@link KeyRotator} {@code onKeysChanged} hook and after each
 * mutating TenantAdmin write. {@code save()} is {@code synchronized} so the two
 * call sites never corrupt the snapshot by racing.
 *
 * <p>Neither method swallows a failure. A write that does not land throws, so
 * the mutating RPC that triggered it fails instead of acking a revocation or a
 * registration that only exists in memory; a snapshot that exists but cannot be
 * read throws, so the kernel refuses to boot instead of coming up as a cold
 * start with every revocation and grant silently dropped.
 */
public final class IdentitySnapshot implements PeopleIdentityGraph.Store {

    private static final Logger logger = LoggerFactory.getLogger(IdentitySnapshot.class);

    /** UC1 diskstore namespace for the singleton kernel snapshot. */
    private static final String NS = "/";

    // Keep the process claim reachable until JVM exit. Reject duplicate opens
    // before opening another descriptor: closing it can release our POSIX lock.
    private static FileChannel volumeOwner;
    private static Path ownedVolume;
    private static boolean graphBound;
    private final FileChannel claim;

    private static synchronized FileChannel currentClaim(Path path) {
        return path.toAbsolutePath().normalize().equals(ownedVolume) && volumeOwner.isOpen() ? volumeOwner : null;
    }

    private volatile PeopleIdentityGraph graph;
    private long firstLoginFence;
    private String clusterId = "";
    private InstallationMarker installation;

    @Override
    public synchronized boolean acceptFirstLogin(long token) {
        requireClaim();
        if (peopleReader == null || durableTenantIds == null || token <= firstLoginFence) return false;
        firstLoginFence = token;
        return true;
    }

    @Override
    public boolean ownsPeople(PeopleIdentityGraph caller) {
        return caller == graph && claim != null && claim.isOpen();
    }

    // One graph (including the failed-write latch and clock) per live process volume claim.
    /**
     * The volume's one people writer, created on first call. {@code personalNamespace}
     * is the personal identity tenant every new person joins (null: none, kernel#142);
     * a later call must name the same map, clock and namespace.
     */
    synchronized PeopleIdentityGraph peopleGraph(PeopleMap people, FlockClock clock,
            @javax.annotation.Nullable String personalNamespace) {
        requireClaim();
        synchronized (IdentitySnapshot.class) {
            if (peopleReader == null || claim == null || claim != volumeOwner || !claim.isOpen()) {
                throw DiskStoreException.invalidData("Missing or expired people volume claim");
            }
            if (companyPeople != null && companyPeople != people) {
                throw DiskStoreException.invalidData("Company registry belongs to a different people table");
            }
            if (graph != null) {
                if (!graph.boundTo(people, clock, personalNamespace)) {
                    throw DiskStoreException.invalidData("People writer already bound to a different map or clock");
                }
                return graph;
            }
            if (graphBound) throw DiskStoreException.invalidData("Volume already has a people writer");
            graph = new PeopleIdentityGraph(people, clock, this, companies);
            graph.setPersonalNamespace(personalNamespace);
            graphBound = true;
            return graph;
        }
    }

    private void requireClaim() {
        if (convertedStateInvalid) {
            throw DiskStoreException.invalidData("Converted state incomplete; discard the partially updated store");
        }
        if (claim == null ? peopleReader != null : !claim.isOpen()) {
            throw DiskStoreException.invalidData("Missing or expired kernel volume claim");
        }
    }

    private final Path base;
    private final Path pendingErasure;
    private boolean erasureOwed;
    // One synchronized writer owns this volume. Restore only while stopped.
    // Null means the outcome of any previous write must be read from disk.
    private List<Kernel.TenantIdRow> durableTenantIds;
    // Tenant namespace requests by tid (kernel#135), as last loaded or saved.
    // Until load(), and after a failed write, they are read back from disk.
    private final Map<String, Kernel.TenantNamespaceRequest> namespaceRequests = new java.util.TreeMap<>();
    private boolean namespaceRequestsCurrent;
    private List<Kernel.GrantRevocation> durableGrantRevocations;
    private final KeyRotator keyRotator;
    private final Supplier<List<JwkOuterClass.Jwk>> verifyingKeysReader;
    private final Supplier<Kernel.Ca> caReader;
    private TenantDirectoryMap directory;
    private long committedWrites;
    private final Supplier<Kernel.ConfigState> configStateReader;
    private final Supplier<List<Kernel.WorkloadRevocation>> revocationsReader;
    private final Supplier<List<Kernel.Grant>> grantsReader;
    private final Supplier<Kernel.PrincipalState> principalStateReader;
    private final Supplier<Kernel.PeopleState> peopleReader;
    private final Supplier<List<Kernel.TenantRegistryEntry>> tenantRegistryReader;

    private static Path volumePath(String diskDir) {
        return Paths.get((diskDir != null && !diskDir.isEmpty()) ? diskDir : "/var/lib/kernel");
    }

    /**
     * Claim the volume before boot reads any state. The channel holds the advisory
     * lock until close or process exit. Never unlink the lock file during handoff.
     */
    public static synchronized FileChannel claimVolume(String diskDir) throws IOException {
        if (volumeOwner != null && volumeOwner.isOpen()) {
            throw new IOException("This process already owns a kernel volume");
        }
        Path dir = Files.createDirectories(volumePath(diskDir));
        var channel = FileChannel.open(dir.resolve("identity.lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        try {
            if (channel.tryLock() == null) {
                throw new IOException("Kernel identity volume already in use");
            }
            ownedVolume = dir.toAbsolutePath().normalize();
            volumeOwner = channel;
            graphBound = false;
            return channel;
        } catch (IOException | RuntimeException e) {
            channel.close();
            throw e;
        }
    }

    /**
     * @param diskDir              the kernel disk directory (Config.disk_dir — kernel's
     *                             one on-disk artifact is this snapshot); the diskstore base path
     * @param keyRotator           source of the active signing-key records
     * @param verifyingKeysReader  current public verifying keys (Identity.verifying_keys)
     * @param caReader             current Ca state (ca_certs + service_cas)
     * @param configStateReader    current ConfigState (tenants + tenant_configs + project_configs)
     * @param revocationsReader    current workload revocations (WorkloadState.revocations)
     * @param grantsReader         current standing delegation grants
     * @param principalStateReader current PrincipalState: people, their devices and links
     */
    public IdentitySnapshot(
            String diskDir,
            KeyRotator keyRotator,
            Supplier<List<JwkOuterClass.Jwk>> verifyingKeysReader,
            Supplier<Kernel.Ca> caReader,
            Supplier<Kernel.ConfigState> configStateReader,
            Supplier<List<Kernel.WorkloadRevocation>> revocationsReader,
            Supplier<List<Kernel.Grant>> grantsReader,
            Supplier<Kernel.PrincipalState> principalStateReader) {
        this(diskDir, keyRotator, verifyingKeysReader, caReader, configStateReader, revocationsReader,
                grantsReader, principalStateReader, List::of);
    }

    /**
     * As above, and with the tenant registry as kernel holds it.
     *
     * @param tenantRegistryReader the held tenant registry entries (kernel#69)
     */
    public IdentitySnapshot(
            String diskDir,
            KeyRotator keyRotator,
            Supplier<List<JwkOuterClass.Jwk>> verifyingKeysReader,
            Supplier<Kernel.Ca> caReader,
            Supplier<Kernel.ConfigState> configStateReader,
            Supplier<List<Kernel.WorkloadRevocation>> revocationsReader,
            Supplier<List<Kernel.Grant>> grantsReader,
            Supplier<Kernel.PrincipalState> principalStateReader,
            Supplier<List<Kernel.TenantRegistryEntry>> tenantRegistryReader) {
        this(diskDir, keyRotator, verifyingKeysReader, caReader, configStateReader, revocationsReader,
                grantsReader, principalStateReader, tenantRegistryReader, null);
    }

    // Only injected in the stopped-volume rehearsal. No runtime selector.
    IdentitySnapshot(
            String diskDir,
            KeyRotator keyRotator,
            Supplier<List<JwkOuterClass.Jwk>> verifyingKeysReader,
            Supplier<Kernel.Ca> caReader,
            Supplier<Kernel.ConfigState> configStateReader,
            Supplier<List<Kernel.WorkloadRevocation>> revocationsReader,
            Supplier<List<Kernel.Grant>> grantsReader,
            Supplier<Kernel.PrincipalState> principalStateReader,
            Supplier<List<Kernel.TenantRegistryEntry>> tenantRegistryReader,
            Supplier<Kernel.PeopleState> peopleReader) {
        this.base = volumePath(diskDir);
        this.claim = currentClaim(base);
        this.pendingErasure = base.resolve("identity-erasure.pending");
        this.keyRotator = keyRotator;
        this.verifyingKeysReader = verifyingKeysReader;
        this.caReader = caReader;
        this.configStateReader = configStateReader;
        this.revocationsReader = revocationsReader;
        this.grantsReader = grantsReader;
        this.principalStateReader = principalStateReader;
        this.tenantRegistryReader = tenantRegistryReader;
        this.peopleReader = peopleReader;
    }

    // Use the same empty generated registry for
    // restoration, lookups and snapshot writes, with no competing reader.
    private PrincipalMap companies;
    private PeopleMap companyPeople;
    private boolean convertedStateInvalid;

    synchronized void invalidateConvertedState() {
        convertedStateInvalid = true;
    }

    synchronized Kernel.KernelDiskState loadWithCompanies(PeopleMap people, PrincipalMap registry) {
        return loadWithCompanies(people, registry, "");
    }

    synchronized Kernel.KernelDiskState loadWithCompanies(PeopleMap people, PrincipalMap registry, String expectedClusterId) {
        return restoreCompanies(people, registry, expectedClusterId, null);
    }

    // The installer must verify both IDs independently before handing us the marker.
    synchronized Kernel.KernelDiskState loadWithCompanies(PeopleMap people, PrincipalMap registry,
                                                         String expectedClusterId, InstallationMarker marker) {
        if (expectedClusterId.isBlank()) {
            throw DiskStoreException.invalidData("A bound kernel snapshot requires a cluster ID");
        }
        return restoreCompanies(people, registry, expectedClusterId, java.util.Objects.requireNonNull(marker));
    }

    private Kernel.KernelDiskState restoreCompanies(PeopleMap people, PrincipalMap registry,
                                                     String expectedClusterId, InstallationMarker marker) {
        requireClaim();
        if (peopleReader == null || principalStateReader != null || companies != null || graph != null
                || people.proto().getEntriesCount() != 0 || !registry.proto().equals(Kernel.PrincipalState.getDefaultInstance())) {
            throw DiskStoreException.invalidData("Expected an empty principal registry for converted restore");
        }
        clusterId = expectedClusterId;
        installation = marker;
        companies = registry;
        companyPeople = people;
        try {
            var state = load(marker != null && marker.initializing);
            PeopleIdentityGraph.validateTable(state.getPeopleState());
            for (var row : state.getPeopleState().getEntriesList()) {
                if (!people.putIfAbsentEntries(row.getXid(), row).equals(row)) {
                    throw DiskStoreException.invalidData("Conflicting converted entry");
                }
            }
            ClusterServer.restorePeople(state, registry);
            return state;
        } catch (RuntimeException failure) {
            // The generated maps may already contain a prefix of the snapshot.
            // Never resume in the mode that omits company rows on save.
            convertedStateInvalid = true;
            throw failure;
        }
    }

    /** An initializing installer runs without listeners and exits for offline establishment. */
    public static boolean initializeInstallation(Kernel.Config config) {
        return initializeInstallation(config, InstallationMarker.PATH);
    }

    static boolean initializeInstallation(Kernel.Config config, Path path) {
        var marker = InstallationMarker.forStartup(path, config.hasInstallation() ? config.getInstallation() : null);
        if (marker == null || !marker.initializing) {
            return false;
        }
        var disk = installationDisk(config, marker);
        disk.requireClaim();
        if (Files.notExists(disk.activeSnapshot(), LinkOption.NOFOLLOW_LINKS)) {
            disk.initializePeople();
        } else {
            disk.requirePristine(disk.readSnapshot());
        }
        return true;
    }

    private static IdentitySnapshot installationDisk(Kernel.Config config, InstallationMarker marker) {
        ClusterServer.requireSingleNode(config);
        var disk = new IdentitySnapshot(config.getDiskDir(), null, null, null, null, null, null, null,
                List::of, Kernel.PeopleState::getDefaultInstance);
        disk.clusterId = config.getClusterId();
        disk.installation = marker;
        return disk;
    }

    // Only a pristine installation can be retried or promoted. In particular,
    // do not admit an old fencedlock tree beside a first-generation snapshot.
    private void requirePristine(Kernel.KernelDiskState state) {
        Path active = activeSnapshot();
        try (var entries = Files.list(base); var snapshots = Files.list(active.getParent())) {
            if (entries.anyMatch(p -> !p.equals(base.resolve("identity.lock")) && !p.equals(active.getParent()))
                    || snapshots.anyMatch(p -> !p.equals(active))
                    || !initialState().equals(state)) {
                throw new IllegalStateException("Kernel initialization found unexpected volume contents");
            }
        } catch (IOException e) {
            throw DiskStoreException.io(e.getMessage(), e);
        }
    }

    /** Installer holds the stopped volume read-only. Never claim, initialize, migrate or finish erasure. */
    static Kernel.KernelInstallation verifyStoppedInstallation(Kernel.Config config, Path path) {
        if (!config.hasInstallation()) {
            throw new IllegalStateException("Missing installation receipt");
        }
        var marker = InstallationMarker.forStartup(path, config.getInstallation());
        var disk = installationDisk(config, marker);
        if (!Files.isDirectory(disk.base, LinkOption.NOFOLLOW_LINKS)
                || !Files.isDirectory(disk.activeSnapshot().getParent(), LinkOption.NOFOLLOW_LINKS)
                || !Files.notExists(disk.pendingErasure, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalStateException("Kernel volume unavailable or erasure pending");
        }
        var state = disk.readSnapshot();
        if (marker.initializing) {
            disk.requirePristine(state);
        } else {
            // Bound ClusterServer always restores with the company registry.
            disk.requireFormat(state, true);
            PeopleIdentityGraph.validateTable(state.getPeopleState());
            indexTenantIds(state);
            indexNamespaceRequests(state);
            if (state.getFirstLoginFence() != 0
                    && !RatisFencedLock.hasExistingLog(
                            disk.base.resolve("fencedlock").toFile(),
                            RatisFencedLock.GROUP_ID)) {
                throw new IllegalStateException("Missing first sign-in log");
            }
        }
        return Kernel.KernelInstallation.newBuilder().setInstallationId(state.getInstallationId())
                .setVolumeId(state.getVolumeId()).build();
    }

    private Kernel.KernelDiskState initialState() {
        return newSnapshot().setClusterId(clusterId)
                .setPeopleState(Kernel.PeopleState.getDefaultInstance()).build();
    }

    // The volume claim is already held. Absence of the active snapshot alone
    // does not distinguish a new installation from an incomplete restore.
    private Kernel.KernelDiskState initializePeople() {
        try (var entries = Files.list(base)) {
            if (entries.anyMatch(path -> !path.getFileName().toString().equals("identity.lock"))) {
                throw DiskStoreException.invalidData("Refusing to initialize PeopleState on a nonempty kernel volume");
            }
        } catch (IOException e) {
            throw DiskStoreException.io(e.getMessage(), e);
        }
        var initial = initialState();
        try {
            Helpers.validateKernelDiskStateAtRest(initial);
        } catch (ProtoException e) {
            throw DiskStoreException.validationFailed(e.getMessage(), e);
        }
        if (installation != null) {
            try {
                Files.createDirectory(activeSnapshot().getParent());
                FsUtil.syncDirStrict(base);
            } catch (IOException e) {
                throw DiskStoreException.io(e.getMessage(), e);
            }
        }
        DiskStores.saveKernelDiskState(base, NS, initial, snapshotOptions());
        return initial;
    }

    private Kernel.KernelDiskState.Builder newSnapshot() {
        var builder = Kernel.KernelDiskState.newBuilder();
        if (installation != null) {
            builder.setInstallationId(installation.installationId).setVolumeId(installation.volumeId);
        }
        return builder;
    }

    private Snapshot.Opts snapshotOptions() {
        return installation == null ? Snapshot.Opts.defaults() : Snapshot.Opts.strict();
    }

    private Path activeSnapshot() {
        return StorePath.storePath(base, NS, "kernel_disk_state", ".snapshot");
    }

    // The generated reader falls back to an archive when the active file is
    // absent. That archive can predate a revocation or a first-login fence.
    private Kernel.KernelDiskState readSnapshot() {
        if (installation != null && !Files.isRegularFile(activeSnapshot(), LinkOption.NOFOLLOW_LINKS)) {
            throw DiskStoreException.invalidData("Missing established kernel snapshot");
        }
        var state = DiskStores.loadKernelDiskState(base, NS);
        if (installation != null && (state == null || !Files.isRegularFile(activeSnapshot(), LinkOption.NOFOLLOW_LINKS))) {
            throw DiskStoreException.invalidData("Lost active kernel snapshot during read");
        }
        return state;
    }

    private void requireFormat(Kernel.KernelDiskState state) {
        requireFormat(state, companies != null);
    }

    private void requireFormat(Kernel.KernelDiskState state, boolean withCompanies) {
        if (state != null && (!state.getInstallationId().equals(installation == null ? "" : installation.installationId)
                || !state.getVolumeId().equals(installation == null ? "" : installation.volumeId))) {
            throw DiskStoreException.invalidData("Kernel snapshot installation or volume mismatch");
        }
        if (state != null && !clusterId.isEmpty() && !state.hasPeopleState()) {
            throw DiskStoreException.invalidData("Legacy kernel snapshot is incompatible with PeopleState; a fresh volume is required");
        }
        if (state != null && !clusterId.equals(state.getClusterId())) {
            throw DiskStoreException.invalidData("Kernel snapshot cluster_id is missing or differs from the configured cluster_id");
        }
        if (peopleReader == null) {
            if (state != null && (state.hasPeopleState() || state.getFirstLoginFence() != 0)) {
                throw DiskStoreException.invalidData("Converted store requires a converted writer");
            }
        } else if (state == null || !state.hasPeopleState() || state.getPeopleCount() != 0
                || state.getIdentityLinksCount() != 0 || state.getPersonalPrincipalsCount() != 0
                || state.getTenantUserLinksCount() != 0
                || (!withCompanies && (state.getCompanyMappingsCount() != 0 || state.getPairwiseIdsCount() != 0))) {
            throw DiskStoreException.invalidData("Expected exclusively converted store");
        } else if (withCompanies) {
            try {
                PeopleIdentityGraph.validateCompanies(state, state.getPeopleState());
            } catch (IllegalArgumentException failure) {
                throw DiskStoreException.invalidData(failure.getMessage());
            }
        }
    }

    /**
     * Loads the kernel identity snapshot from disk, or {@code null} if none exists yet
     * (first boot).
     *
     * <p>Only a genuinely absent snapshot is a cold start: {@code
     * DiskStores.loadKernelDiskState} returns {@code null} when neither the
     * active file nor its {@code .bak.1} archive exists, and throws for
     * everything else (unreadable, truncated, unparseable, failing validation).
     * A present-but-unusable snapshot is an unrecoverable startup condition and
     * propagates, so the kernel refuses to boot rather than rehydrating nothing
     * and un-revoking every workload revocation and standing grant it held.
     *
     * <p>A bound installation requires the active file. Only its first
     * initializing load may create a snapshot on an empty volume.
     *
     * <p>Boot recovery can rewrite the active snapshot and retire archives
     * to finish erasure or scrub legacy redirects. Offline inspection must
     * use the generated DiskStores reader on a stopped copy instead.
     *
     * @throws DiskStoreException if a snapshot exists but cannot be read
     */
    public synchronized Kernel.KernelDiskState load() {
        return load(false);
    }

    private Kernel.KernelDiskState load(boolean allowInitialization) {
        requireClaim();
        durableTenantIds = null;
        Kernel.KernelDiskState state;
        try {
            state = allowInitialization
                    && Files.notExists(activeSnapshot(), LinkOption.NOFOLLOW_LINKS)
                    ? null : readSnapshot();
        } catch (RuntimeException e) {
            logger.error("Kernel disk snapshot at {} exists but could not be read — refusing to "
                    + "start as a cold start: {}", base, e.getMessage(), e);
            throw e;
        }
        if (!clusterId.isEmpty() && state == null) {
            state = initializePeople();
        }
        requireFormat(state);
        if (state == null) {
            finishErasure(null, false);
            rememberReservations(null);
            namespaceRequests.clear();
            namespaceRequestsCurrent = true;
            logger.info("No kernel disk snapshot at {} — cold start", base);
            return null;
        }
        logger.info(
                "Loaded kernel disk snapshot from {}: signing_keys={}, verifying_keys={}, "
                        + "ca_certs={}, service_cas={}, tenants={}, tenant_configs={}, "
                        + "project_configs={}, revocations={}, grant_revocations={}, "
                        + "personal_principals={}, people={}, tenant_registry={}",
                base,
                state.getSigningKeysCount(),
                state.getVerifyingKeysCount(),
                state.getCaCertsCount(),
                state.getServiceCasCount(),
                state.getTenantsCount(),
                state.getTenantConfigsCount(),
                state.getProjectConfigsCount(),
                state.getWorkloadRevocationsCount(),
                state.getGrantRevocationsCount(),
                state.getPersonalPrincipalsCount(),
                state.getPeopleCount(),
                state.getTenantRegistryCount());
        // Rehydration indexes by tid. Reject duplicate rows before one can
        // hide another or any recovery write can replace the original file.
        indexTenantIds(state);
        var requests = indexNamespaceRequests(state);
        // Migrate the validated disk object itself. The live maps have not been
        // rehydrated yet, so taking a new snapshot here would lose other state.
        if (state.getPeopleList().stream().anyMatch(IdentitySnapshot::legacyRedirect)) {
            var clean = state.toBuilder();
            for (var person : clean.getPeopleBuilderList()) {
                if (legacyRedirect(person)) {
                    person.clearLinks();
                }
            }
            state = beginErasure(clean.build());
            finishErasure(state, true);
        } else {
            finishErasure(state, false);
        }
        // A committed erasure must reach every managed copy even if a
        // different historical membership prevents serving this store.
        if (state.hasPeopleState()) {
            PeopleIdentityGraph.validateMemberships(state.getPeopleState());
        }
        firstLoginFence = state.getFirstLoginFence();
        rememberReservations(state);
        namespaceRequests.clear();
        namespaceRequests.putAll(requests);
        namespaceRequestsCurrent = true;
        return state;
    }

    // Refuse a row no requester could have written before anything acts on it.
    private static Map<String, Kernel.TenantNamespaceRequest> indexNamespaceRequests(Kernel.KernelDiskStateOrBuilder state) {
        var byTid = new java.util.TreeMap<String, Kernel.TenantNamespaceRequest>();
        for (var row : state.getTenantNamespaceRequestsList()) {
            requireValidRequest(row);
            if (byTid.put(row.getTid(), row) != null) {
                throw DiskStoreException.invalidData("Duplicate tenant namespace request");
            }
        }
        return byTid;
    }

    private static void requireValidRequest(Kernel.TenantNamespaceRequestOrBuilder row) {
        boolean pinned = !row.getRequestUid().isEmpty();
        boolean child = !row.getChildNamespace().isEmpty() && !row.getChildNamespaceUid().isEmpty();
        boolean valid = TenantIds.isWellFormed(row.getTid()) && !row.getRequestToken().isEmpty()
                && !row.getFleetNamespace().isEmpty() && !row.getDeployment().isEmpty()
                && switch (row.getPhase()) {
                    case TENANT_NAMESPACE_PHASE_INTENDED -> !pinned && !child && row.getFailure().isEmpty();
                    case TENANT_NAMESPACE_PHASE_REQUESTED -> pinned && !child && row.getFailure().isEmpty();
                    case TENANT_NAMESPACE_PHASE_READY -> pinned && child && row.getFailure().isEmpty();
                    case TENANT_NAMESPACE_PHASE_FAILED -> !row.getFailure().isEmpty();
                    default -> false;
                };
        if (!valid) {
            throw DiskStoreException.invalidData("Malformed tenant namespace request");
        }
    }

    // A request only moves forward, and what it pinned stays pinned.
    private static void requireTransition(Kernel.TenantNamespaceRequest prior, Kernel.TenantNamespaceRequest next) {
        boolean kept = prior.getRequestToken().equals(next.getRequestToken())
                && prior.getFleetNamespace().equals(next.getFleetNamespace())
                && prior.getDeployment().equals(next.getDeployment())
                && prior.getPhase() != Kernel.TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED
                && next.getPhase().getNumber() >= prior.getPhase().getNumber()
                && (prior.getRequestUid().isEmpty() || prior.getRequestUid().equals(next.getRequestUid()))
                && (prior.getChildNamespaceUid().isEmpty()
                        || prior.getChildNamespace().equals(next.getChildNamespace())
                        && prior.getChildNamespaceUid().equals(next.getChildNamespaceUid()));
        if (!kept) {
            throw DiskStoreException.invalidData("Tenant namespace request may not move back or change what it pinned");
        }
    }

    // The requests as committed: read back from disk unless memory is known to match it.
    private Map<String, Kernel.TenantNamespaceRequest> currentNamespaceRequests() {
        if (!namespaceRequestsCurrent) {
            var prior = readSnapshot();
            if (installation != null) {
                requireFormat(prior);
            }
            namespaceRequests.clear();
            if (prior != null) {
                namespaceRequests.putAll(indexNamespaceRequests(prior));
            }
            namespaceRequestsCurrent = true;
        }
        return namespaceRequests;
    }

    /** The committed tenant namespace requests, by tid (kernel#135). */
    synchronized Map<String, Kernel.TenantNamespaceRequest> tenantNamespaceRequests() {
        requireClaim();
        return java.util.Collections.unmodifiableMap(new java.util.TreeMap<>(currentNamespaceRequests()));
    }

    /**
     * Records {@code row} as its tid's request and writes the snapshot. Throws
     * if the write fails, so no caller acts on a step that may not be durable;
     * the requests are then read back from disk before they are used again.
     */
    synchronized void putTenantNamespaceRequest(Kernel.TenantNamespaceRequest row) {
        requireClaim();
        requireValidRequest(row);
        var prior = currentNamespaceRequests().get(row.getTid());
        if (prior != null && !prior.equals(row)) {
            requireTransition(prior, row);
        }
        currentNamespaceRequests().put(row.getTid(), row);
        try {
            save();
        } catch (RuntimeException e) {
            namespaceRequestsCurrent = false;
            throw e;
        }
    }

    private static boolean legacyRedirect(Kernel.PersonOrBuilder person) {
        return !person.getMergedIntoXid().isEmpty() && person.getLinksCount() != 0;
    }

    // Bind the intent to this exact replacement. A crash before the active
    // write, a missing row or an operator restore is not evidence of erasure.
    private static byte[] fingerprint(Kernel.KernelDiskState state) {
        return sha256(state.toByteArray());
    }

    static byte[] sha256(byte[] bytes) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    synchronized Kernel.KernelDiskState beginErasure(Kernel.KernelDiskState state) {
        requireClaim();
        requireFormat(state);
        // The generated writer validates on read. Check now before retiring
        // every usable recovery copy in favor of this replacement.
        try {
            // Fingerprint what the generated JSON store will actually restore.
            // A newer peer's unknown protobuf fields do not survive that codec.
            state = Helpers.kernelDiskStateFromJson(
                    Helpers.kernelDiskStateToJson(state.toBuilder().clearTraceId().build()));
            Helpers.validateKernelDiskStateAtRest(state);
        } catch (ProtoException e) {
            throw DiskStoreException.validationFailed(e.getMessage(), e);
        }
        durableTenantIds = null;
        // A retry may fail before replacing the active snapshot. Keep the
        // earlier fingerprint until the last recovery copy has been retired.
        try {
            byte[] digest = fingerprint(state);
            byte[] pending = Files.notExists(pendingErasure) ? new byte[0] : Files.readAllBytes(pendingErasure);
            if (!containsFingerprint(pending, digest)) {
                byte[] updated = Arrays.copyOf(pending, pending.length + digest.length);
                System.arraycopy(digest, 0, updated, pending.length, digest.length);
                FsUtil.atomicWrite(pendingErasure, updated, Snapshot.Opts.defaults().mode);
            }
        } catch (IOException e) {
            throw DiskStoreException.io(e.getMessage(), e);
        }
        DiskStores.saveKernelDiskState(base, NS, state, snapshotOptions());
        committedWrites++;
        return state;
    }

    private static boolean containsFingerprint(byte[] pending, byte[] digest) {
        if (pending.length % digest.length != 0) {
            throw DiskStoreException.invalidData("Incomplete pending erasure fingerprint");
        }
        for (int i = 0; i < pending.length; i += digest.length) {
            if (Arrays.equals(pending, i, i + digest.length, digest, 0, digest.length)) {
                return true;
            }
        }
        return false;
    }

    private void finishErasure(Kernel.KernelDiskState state, boolean justWritten) {
        if (!justWritten && Files.notExists(pendingErasure)) {
            return;
        }
        try {
            if (state != null && containsFingerprint(Files.readAllBytes(pendingErasure), fingerprint(state))) {
                var options = snapshotOptions();
                for (int i = 0; i < options.archiveCount; i++) {
                    DiskStores.saveKernelDiskState(base, NS, state, options);
                }
            } else if (justWritten) {
                throw DiskStoreException.invalidData("Pending erasure does not match the replacement snapshot");
            } else {
                // Preserve an unmatched intent when this snapshot cannot be served.
                if (state != null && state.hasPeopleState()) {
                    PeopleIdentityGraph.validateMemberships(state.getPeopleState());
                }
                logger.warn("Pending erasure does not match the current snapshot, preserving recovery copies");
            }
            Files.delete(pendingErasure);
        } catch (IOException e) {
            throw DiskStoreException.io(e.getMessage(), e);
        }
    }

    private static Map<String, Kernel.TenantIdRow> indexTenantIds(Kernel.KernelDiskStateOrBuilder state) {
        var rows = new HashMap<String, Kernel.TenantIdRow>();
        for (var row : state.getTenantIdsList()) {
            if (row.getTenantNamespace().isEmpty() != (row.getTombstonedAtMs() > 0)) {
                throw DiskStoreException.invalidData("Only live tenant IDs must carry a namespace");
            }
            if (rows.put(row.getTid(), row) != null) {
                throw DiskStoreException.invalidData("Duplicate tenant ID in snapshot");
            }
        }
        return rows;
    }

    // Include suspended tenants too. A backup cannot use the active-only routing directory.
    static java.util.Set<String> recoveryTenantIds(Kernel.KernelDiskState state) {
        var ids = indexTenantIds(state);
        ids.values().removeIf(row -> row.getTombstonedAtMs() > 0);
        var names = new java.util.HashSet<String>();
        var live = new java.util.HashSet<String>();
        for (var tenant : state.getTenantsList()) {
            String ns = tenant.getName();
            String tid = tenant.getTid();
            var row = ids.get(tid);
            if (!directoryTenant(ns) || !TenantIds.isWellFormed(tid) || TenantIds.isReserved(tid)
                    || row == null || !ns.equals(row.getTenantNamespace()) || !live.add(tid) || !names.add(ns)) {
                throw DiskStoreException.invalidData("Inconsistent backup tenant registry");
            }
        }
        if (live.size() != ids.size()) {
            throw DiskStoreException.invalidData("Missing tenant for live backup ID");
        }
        return live;
    }

    private void rememberReservations(Kernel.KernelDiskState state) {
        durableTenantIds = state == null ? List.of() : state.getTenantIdsList();
        durableGrantRevocations = state == null ? List.of() : state.getGrantRevocationsList();
    }

    // Tenant IDs are permanent even after deletion. A successful but partial
    // live read must not displace the last durable reservation. Registry
    // entries, unlike these rows, can legitimately be removed.
    private void requirePermanentTenantIds(Kernel.KernelDiskStateOrBuilder next) {
        // A bound writer must not recreate a missing snapshot or overwrite
        // another installation after a volume replacement.
        if (durableTenantIds == null || installation != null) {
            var prior = readSnapshot();
            requireFormat(prior);
            if (prior != null && prior.getFirstLoginFence() > next.getFirstLoginFence()) {
                throw DiskStoreException.invalidData("Snapshot would regress first sign-in fence");
            }
            if (prior != null) {
                indexTenantIds(prior);
            }
            if (durableTenantIds == null) {
                rememberReservations(prior);
            }
        }
        var rows = indexTenantIds(next);
        for (var old : durableTenantIds) {
            var row = rows.get(old.getTid());
            if (row == null || row.getCreatedAtMs() != old.getCreatedAtMs()
                    || (row.getTombstonedAtMs() == 0 && !old.getTenantNamespace().equals(row.getTenantNamespace()))
                    || (old.getTombstonedAtMs() != 0 && row.getTombstonedAtMs() != old.getTombstonedAtMs())) {
                throw DiskStoreException.invalidData("Snapshot would lose a permanent tenant ID reservation");
            }
        }
    }

    // Fleet config owns the catalog. Removing a grant from config must not
    // undo a revocation if the same ID appears in a later deployment.
    private void addGrantRevocations(Kernel.KernelDiskState.Builder next) {
        var revoked = new java.util.TreeMap<String, Kernel.GrantRevocation>();
        for (var row : durableGrantRevocations) {
            revoked.put(row.getGrantIdSha256(), row);
        }
        if (grantsReader != null) {
            for (var grant : grantsReader.get()) {
                if (grant.getRevokedAtMs() == 0) continue;
                String id = grantKey(grant.getId());
                revoked.putIfAbsent(id, Kernel.GrantRevocation.newBuilder()
                        .setGrantIdSha256(id).setRevokedAtMs(grant.getRevokedAtMs()).build());
            }
        }
        next.addAllGrantRevocations(revoked.values());
    }

    static String grantKey(String id) {
        return java.util.HexFormat.of().formatHex(sha256(id.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    }

    @Override
    public void saveAfterErasure() {
        save(true);
    }

    @Override
    public void save() {
        save(false);
    }

    // Only compared while the same owner holds this monitor across a write.
    synchronized long committedWrites() {
        return committedWrites;
    }

    /** Called after boot restoration. Only a committed snapshot can become ready. */
    synchronized void startDirectory(TenantDirectoryMap directory) {
        this.directory = directory;
        directory.putDirectory(Kernel.TenantDirectorySnapshot.getDefaultInstance());
        save();
    }

    private static boolean directoryTenant(String ns) {
        return ns.equals(TenantIds.topTenantOf(ns));
    }

    private static Kernel.TenantDirectorySnapshot directoryOf(Kernel.KernelDiskState state) {
        var active = new java.util.TreeMap<String, Kernel.TenantDirectoryEntry>();
        var ids = new java.util.HashMap<String, String>();
        for (var id : state.getTenantIdsList()) {
            if (id.getTombstonedAtMs() == 0 && directoryTenant(id.getTenantNamespace())) {
                ids.put(id.getTid(), id.getTenantNamespace());
            }
        }
        for (var tenant : state.getTenantsList()) {
            String ns = tenant.getName();
            if (!directoryTenant(ns)) {
                continue;
            }
            String tid = tenant.getTid();
            if (!TenantIds.isWellFormed(tid) || TenantIds.isReserved(tid) || !ns.equals(ids.remove(tid))) {
                logger.error("Tenant directory unavailable: tenant has no matching live ID");
                return Kernel.TenantDirectorySnapshot.getDefaultInstance();
            }
            if (tenant.getStatus() == Kernel.TenantStatus.TENANT_STATUS_ACTIVE) {
                active.put(tid, Kernel.TenantDirectoryEntry.newBuilder()
                        .setName(ns.substring("/tenants/".length())).setTid(tid).setStatus(tenant.getStatus()).build());
            }
        }
        // A live ID without a matching record is incomplete inventory, not a deletion.
        if (!ids.isEmpty()) {
            logger.error("Tenant directory unavailable: live ID has no matching tenant");
            return Kernel.TenantDirectorySnapshot.getDefaultInstance();
        }
        return Kernel.TenantDirectorySnapshot.newBuilder().setReady(true).addAllTenants(active.values()).build();
    }

    /**
     * Builds the current {@code KernelDiskState} from live state and writes it
     * atomically. Synchronized so the KeyRotator hook and TenantAdmin writes do
     * not race.
     *
     * <p>Throws on any failure to build or write the snapshot. Callers invoke
     * this on the mutating-RPC path (RevokeWorkload, RevokeGrant,
     * device enrolment, TenantAdmin writes), where the exception becomes
     * a non-OK status: a caller must never be told its write is durable when
     * the snapshot it depends on did not land.
     *
     * @throws DiskStoreException if the snapshot could not be built or written
     */
    private synchronized void save(boolean erasure) {
        requireClaim();
        // The live mutation precedes this save. Keep its erasure intent even
        // if a reader, validation, or the first disk write fails. Only boot
        // reconciles the marker with an older or restored active snapshot.
        erasureOwed |= erasure || !Files.notExists(pendingErasure);
        try {
            Kernel.KernelDiskState.Builder b = newSnapshot();

            if (keyRotator != null) {
                b.addAllSigningKeys(keyRotator.getSigningKeyRecords());
            }
            if (verifyingKeysReader != null) {
                b.addAllVerifyingKeys(verifyingKeysReader.get());
            }
            if (caReader != null) {
                Kernel.Ca ca = caReader.get();
                b.addAllCaCerts(ca.getCaCertsList());
                b.addAllServiceCas(ca.getServiceCasList());
            }
            if (configStateReader != null) {
                Kernel.ConfigState cfg = configStateReader.get();
                b.addAllTenants(cfg.getTenantsList());
                b.addAllTenantConfigs(cfg.getTenantConfigsList());
                b.addAllProjectConfigs(cfg.getProjectConfigsList());
                b.addAllTenantIds(cfg.getTenantIdsList());
            }
            if (revocationsReader != null) {
                b.addAllWorkloadRevocations(revocationsReader.get());
            }
            if (principalStateReader != null || companies != null) {
                Kernel.PrincipalState principals = companies == null ? principalStateReader.get() : companies.proto();
                // personal_principals and tenant_user_links are never written:
                // the retired /people/<pid> rows are read once at boot and
                // migrated (kernel#18), and the link rows only feed that
                // migration (kernel#4).
                b.addAllPeople(principals.getPeopleList());
                b.addAllIdentityLinks(principals.getIdentityLinksList());
                b.addAllCompanyMappings(principals.getCompanyMappingsList());
                b.addAllPairwiseIds(principals.getPairwiseIdsList());
            }
            if (tenantRegistryReader != null) {
                b.addAllTenantRegistry(tenantRegistryReader.get());
            }

            if (peopleReader != null) {
                b.setClusterId(clusterId).setPeopleState(companyPeople == null ? peopleReader.get() : companyPeople.proto())
                        .setFirstLoginFence(firstLoginFence);
            }
            b.addAllTenantNamespaceRequests(currentNamespaceRequests().values());
            requirePermanentTenantIds(b);
            addGrantRevocations(b);
            var state = b.build();
            requireFormat(state);
            if (erasureOwed) {
                finishErasure(beginErasure(state), true);
                erasureOwed = false;
            } else {
                // The generated writer validates only on read. Refuse an
                // invalid row before it can make the next boot unreadable.
                try {
                    Helpers.validateKernelDiskStateAtRest(state);
                } catch (ProtoException e) {
                    throw DiskStoreException.validationFailed(e.getMessage(), e);
                }
                durableTenantIds = null;
                DiskStores.saveKernelDiskState(base, NS, state, snapshotOptions());
                committedWrites++;
            }
            rememberReservations(state);
            if (directory != null) {
                var view = directoryOf(state);
                if (!view.equals(directory.getDirectory())) {
                    directory.putDirectory(view);
                }
            }
            logger.debug("Wrote kernel identity snapshot to {}", base);
        } catch (RuntimeException e) {
            logger.error("Failed to write kernel identity snapshot to {}: {}", base, e.getMessage(), e);
            throw e;
        }
    }
}
