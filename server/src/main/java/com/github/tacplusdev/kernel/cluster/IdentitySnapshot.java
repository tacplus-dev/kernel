// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.FsUtil;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.jwk.JwkOuterClass;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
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
 * tenant/project tree, workload revocations, standing delegation grants, and
 * the people registry (people, their devices, the link index and the tenant
 * user links) — written as one atomic object on the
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
public final class IdentitySnapshot implements SnapshotWriter {

    private static final Logger logger = LoggerFactory.getLogger(IdentitySnapshot.class);

    /** UC1 diskstore namespace for the singleton kernel snapshot. */
    private static final String NS = "/";

    // Keep the process claim reachable until JVM exit. Reject duplicate opens
    // before opening another descriptor: closing it can release our POSIX lock.
    private static FileChannel volumeOwner;

    private final Path base;
    private final Path pendingErasure;
    private boolean erasureOwed;
    // One synchronized writer owns this volume. Restore only while stopped.
    // Null means the outcome of any previous write must be read from disk.
    private List<Kernel.TenantIdRow> durableTenantIds;
    private final KeyRotator keyRotator;
    private final Supplier<List<JwkOuterClass.Jwk>> verifyingKeysReader;
    private final Supplier<Kernel.Ca> caReader;
    private final Supplier<Kernel.ConfigState> configStateReader;
    private final Supplier<List<Kernel.WorkloadRevocation>> revocationsReader;
    private final Supplier<List<Kernel.Grant>> grantsReader;
    private final Supplier<Kernel.PrincipalState> principalStateReader;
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
            volumeOwner = channel;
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
        this.base = volumePath(diskDir);
        this.pendingErasure = base.resolve("identity-erasure.pending");
        this.keyRotator = keyRotator;
        this.verifyingKeysReader = verifyingKeysReader;
        this.caReader = caReader;
        this.configStateReader = configStateReader;
        this.revocationsReader = revocationsReader;
        this.grantsReader = grantsReader;
        this.principalStateReader = principalStateReader;
        this.tenantRegistryReader = tenantRegistryReader;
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
     * <p>Boot recovery can rewrite the active snapshot and retire archives
     * to finish erasure or scrub legacy redirects. Offline inspection must
     * use the generated DiskStores reader on a stopped copy instead.
     *
     * @throws DiskStoreException if a snapshot exists but cannot be read
     */
    public synchronized Kernel.KernelDiskState load() {
        durableTenantIds = null;
        Kernel.KernelDiskState state;
        try {
            state = DiskStores.loadKernelDiskState(base, NS);
        } catch (RuntimeException e) {
            logger.error("Kernel disk snapshot at {} exists but could not be read — refusing to "
                    + "start as a cold start: {}", base, e.getMessage(), e);
            throw e;
        }
        if (state == null) {
            finishErasure(null, false);
            durableTenantIds = List.of();
            logger.info("No kernel disk snapshot at {} — cold start", base);
            return null;
        }
        logger.info(
                "Loaded kernel disk snapshot from {}: signing_keys={}, verifying_keys={}, "
                        + "ca_certs={}, service_cas={}, tenants={}, tenant_configs={}, "
                        + "project_configs={}, revocations={}, grants={}, "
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
                state.getGrantsCount(),
                state.getPersonalPrincipalsCount(),
                state.getPeopleCount(),
                state.getTenantRegistryCount());
        // Rehydration indexes by tid. Reject duplicate rows before one can
        // hide another or any recovery write can replace the original file.
        indexTenantIds(state);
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
        durableTenantIds = state.getTenantIdsList();
        return state;
    }

    private static boolean legacyRedirect(Kernel.PersonOrBuilder person) {
        return !person.getMergedIntoXid().isEmpty() && person.getLinksCount() != 0;
    }

    // Bind the intent to this exact replacement. A crash before the active
    // write, a missing row or an operator restore is not evidence of erasure.
    private static byte[] fingerprint(Kernel.KernelDiskState state) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(state.toByteArray());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    synchronized Kernel.KernelDiskState beginErasure(Kernel.KernelDiskState state) {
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
        DiskStores.saveKernelDiskState(base, NS, state, Snapshot.Opts.defaults());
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
                for (int i = 0; i < Snapshot.Opts.defaults().archiveCount; i++) {
                    DiskStores.saveKernelDiskState(base, NS, state, Snapshot.Opts.defaults());
                }
            } else if (justWritten) {
                throw DiskStoreException.invalidData("Pending erasure does not match the replacement snapshot");
            } else {
                logger.warn("Pending erasure does not match the current snapshot, preserving recovery copies");
            }
            Files.delete(pendingErasure);
        } catch (IOException e) {
            throw DiskStoreException.io(e.getMessage(), e);
        }
    }

    private static Map<String, Kernel.TenantIdRow> indexTenantIds(Kernel.KernelDiskState state) {
        var rows = new HashMap<String, Kernel.TenantIdRow>();
        for (var row : state.getTenantIdsList()) {
            if (rows.put(row.getTid(), row) != null) {
                throw DiskStoreException.invalidData("Duplicate tenant ID in snapshot");
            }
        }
        return rows;
    }

    // Tenant IDs are permanent even after deletion. A successful but partial
    // live read must not displace the last durable reservation. Registry
    // entries, unlike these rows, can legitimately be removed.
    private void requirePermanentTenantIds(Kernel.KernelDiskState next) {
        if (durableTenantIds == null) {
            var prior = DiskStores.loadKernelDiskState(base, NS);
            if (prior != null) {
                indexTenantIds(prior);
            }
            durableTenantIds = prior == null ? List.of() : prior.getTenantIdsList();
        }
        var rows = indexTenantIds(next);
        for (var old : durableTenantIds) {
            var row = rows.get(old.getTid());
            if (row == null || !old.getTenantNamespace().equals(row.getTenantNamespace())
                    || (old.getTombstonedAtMs() != 0 && row.getTombstonedAtMs() == 0)) {
                throw DiskStoreException.invalidData("Snapshot would lose a permanent tenant ID reservation");
            }
        }
    }

    @Override
    public void saveAfterErasure() {
        save(true);
    }

    @Override
    public void save() {
        save(false);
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
        // The live mutation precedes this save. Keep its erasure intent even
        // if a reader, validation, or the first disk write fails. Only boot
        // reconciles the marker with an older or restored active snapshot.
        erasureOwed |= erasure || !Files.notExists(pendingErasure);
        try {
            Kernel.KernelDiskState.Builder b = Kernel.KernelDiskState.newBuilder();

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
            if (grantsReader != null) {
                b.addAllGrants(grantsReader.get());
            }
            if (principalStateReader != null) {
                Kernel.PrincipalState principals = principalStateReader.get();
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

            var state = b.build();
            requirePermanentTenantIds(state);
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
                DiskStores.saveKernelDiskState(base, NS, state, Snapshot.Opts.defaults());
            }
            durableTenantIds = state.getTenantIdsList();
            logger.debug("Wrote kernel identity snapshot to {}", base);
        } catch (RuntimeException e) {
            logger.error("Failed to write kernel identity snapshot to {}: {}", base, e.getMessage(), e);
            throw e;
        }
    }
}
