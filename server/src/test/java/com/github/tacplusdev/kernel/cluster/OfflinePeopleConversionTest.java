// Synthetic offline rehearsal only. No CLI, no access to existing volumes.
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.graphs.hazelcast.HazelcastManager;
import com.hazelcast.core.Hazelcast;
import com.hazelcast.core.HazelcastInstance;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.FlockHelpers.FlockClock;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.*;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PrincipalMap;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.PeopleMap;
import com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException;
import com.github.tacplusdev.kernel.model.types.sys.flock.Flock.DeleteReason;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.*;
import com.github.tacplusdev.kernel.model.chassis.diskstore.FsUtil;
import com.github.tacplusdev.kernel.model.chassis.diskstore.StorePath;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class OfflinePeopleConversionTest {
    // Monotonic grants for storage-only fixtures. Real lock cases use RatisFirstLoginFence.
    static FirstLoginFence grantsAfter(long last) {
        return new FirstLoginFence() {
            private long token = last;
            @Override public <T> T run(String idp, String subject, Guarded<T> operation)
                    throws IdentityServiceImpl.StatusException {
                return operation.apply(++token);
            }
        };
    }

    static PeopleIdentityGraph.Store noErasure(Runnable save) {
        return new PeopleIdentityGraph.Store() {
            @Override public boolean acceptFirstLogin(long token) { return token > 0; }
            @Override public boolean ownsPeople(PeopleIdentityGraph caller) { return true; }
            @Override public void save() { save.run(); }
            @Override public void saveAfterErasure() { fail("unexpected erasure"); }
        };
    }

    private static final IdentityLink LINK = IdentityLink.newBuilder().setIdpId("apple")
            .setProviderSubject("fixture-person-subject").setCreatedAtMs(2).build();
    private static final Person LIVE = Person.newBuilder().setXid("winner").setCreatedAtMs(2)
            .addLinks(LINK).setGeneration(5).setLastSignedInAtMs(9).build();
    private static final IdentityLinkRow ROW = IdentityLinkRow.newBuilder().setXid("winner")
            .setLinkKey(KernelIdentityGraph.linkKey(LINK.getIdpId(), LINK.getProviderSubject())).build();
    private static final KernelDiskState GOOD = KernelDiskState.newBuilder().addPeople(LIVE)
            .addIdentityLinks(ROW).build();
    record Result(PeopleState people, KernelDiskState residual) {}

    // A stopped, explicitly selected source only. Never guess which divergent
    // volume is newer and never reconcile one into a serving cluster.
    private static Result convert(KernelDiskState source, KernelDiskState... others) {
        for (var other : others) if (!source.equals(other)) throw new IllegalArgumentException("divergent volumes");
        Helpers.validateKernelDiskStateAtRest(source);
        // The legacy tombstone does not distinguish voluntary deletion from expiry.
        if (source.getPeopleList().stream().anyMatch(p -> p.getDeletedAtMs() != 0
                || p.getMergedIntoXid().isEmpty() != (p.getMergedAtMs() == 0)))
            throw new IllegalArgumentException("unsupported by serving rehearsal");
        var entries = new PeopleMap(new InMemoryManager());
        var links = new HashMap<String,String>();
        var clock = new FlockClock("offline", () -> 100L);
        var old = new TreeMap<String,Person>();
        for (var p : source.getPeopleList()) {
            if (old.put(p.getXid(), p) != null) throw new IllegalArgumentException("duplicate xid");
        }
        var ordered = new ArrayList<>(old.values());
        ordered.sort(Comparator.comparingLong(Person::getCreatedAtMs));
        for (var p : ordered) {
            var created = clock.now();
            var e = FlockHelpers.flockNewPersonEntry(p.getXid(), created).toBuilder();
            FlockHelpers.flockSetPersonEntryCreatedAtMs(e, p.getCreatedAtMs(), created);
            FlockHelpers.flockSetPersonEntryDisabledAtMs(e, p.getDisabledAtMs(), created);
            FlockHelpers.flockSetPersonEntryGeneration(e, p.getGeneration(), created);
            FlockHelpers.flockSetPersonEntryLastSignedInAtMs(e, p.getLastSignedInAtMs(), created);
            for (var m : p.getMembershipsList()) {
                FlockHelpers.flockAddPersonEntryMemberships(e, XidMembership.newBuilder()
                    .setTenantNamespace(m.getTenantNamespace()).setCreatedAtMs(m.getCreatedAtMs())
                    .setRevokedAtMs(m.getRevokedAtMs()).build(), clock.now());
            }
            for (var link : p.getLinksList()) {
                String k = KernelIdentityGraph.linkKey(link.getIdpId(), link.getProviderSubject());
                if (links.put(k,p.getXid()) != null) throw new IllegalArgumentException("duplicate link");
                FlockHelpers.flockAddPersonEntryLinks(e, XidLink.newBuilder().setIdpId(link.getIdpId())
                    .setProviderSubject(link.getProviderSubject()).setCreatedAtMs(link.getCreatedAtMs()).build(), clock.now());
            }
            for (var device : p.getDevicesList()) {
                FlockHelpers.flockAddPersonEntryDevices(e, PeopleIdentityGraph.storedDevice(device), clock.now());
            }
            var row = e.build();
            if (!p.getMergedIntoXid().isEmpty()) {
                // Only an unambiguous, credential-free redirect to an earlier live person.
                // Never replay the loser's edits onto the already authoritative survivor.
                var target = old.get(p.getMergedIntoXid());
                if (target == null || !target.getMergedIntoXid().isEmpty() || target.getDisabledAtMs() != 0
                        || target.getCreatedAtMs() >= p.getCreatedAtMs() || p.getDisabledAtMs() != 0
                        || p.getLinksCount() != 0 || p.getDevicesCount() != 0
                        || p.getMergedAtMs() < p.getCreatedAtMs() || p.getMergedAtMs() > System.currentTimeMillis())
                    throw new IllegalArgumentException("ambiguous legacy redirect");
                var at = new FlockClock("offline-merge", p::getMergedAtMs).now();
                if (FlockHelpers.flockHlcCompare(at, row.getWritten()) <= 0)
                    throw new IllegalArgumentException("redirect precedes converted row");
                row = FlockHelpers.flockMergeEntriesPersonEntry(entries.getEntries(target.getXid()), row, at).loser();
            }
            entries.putEntries(p.getXid(), row);
        }
        for (var row : source.getIdentityLinksList()) {
            if (!row.getXid().equals(links.remove(row.getLinkKey()))) throw new IllegalArgumentException("wrong link owner");
        }
        if (!links.isEmpty()) throw new IllegalArgumentException("unindexed link");
        var restored = Helpers.peopleStateFromJson(Helpers.peopleStateToJson(entries.proto()));
        PeopleIdentityGraph.validateTable(restored);
        var residual = source.toBuilder().clearPeople().clearIdentityLinks().build();
        PeopleIdentityGraph.validateCompanies(residual,restored);
        return new Result(restored,residual);
    }

    // In stopped fixtures a missing active snapshot is an error even when
    // ordinary recovery would silently load an older .bak.1 generation.
    private static KernelDiskState readSource(Path volume) {
        var active = StorePath.storePath(volume,"/","kernel_disk_state",".snapshot");
        if (!Files.isRegularFile(active,LinkOption.NOFOLLOW_LINKS))
            throw new IllegalArgumentException("missing active kernel snapshot");
        if (!Files.notExists(volume.resolve("identity-erasure.pending"),LinkOption.NOFOLLOW_LINKS))
            throw new IllegalArgumentException("unresolved source erasure");
        var people = StorePath.storePath(volume,"/","people_state",".snapshot");
        for (int i=0; i<=Snapshot.Opts.defaults().archiveCount; i++) {
            var path = i == 0 ? people : FsUtil.archiveName(people,i);
            if (!Files.notExists(path,LinkOption.NOFOLLOW_LINKS))
                throw new IllegalArgumentException("already converted volume");
        }
        var state = Objects.requireNonNull(DiskStores.loadKernelDiskState(volume,"/"));
        if (state.hasPeopleState()) throw new IllegalArgumentException("already converted volume");
        // Accept only this generator's exact representation. Its reader can
        // silently omit rows or fields belonging to a different schema.
        var canonical = Helpers.kernelDiskStateToJson(state).getBytes(StandardCharsets.UTF_8);
        if (!Arrays.equals(canonical,Snapshot.readSnapshot(active)))
            throw new IllegalArgumentException("source cannot round trip");
        if (state.getPersonalPrincipalsCount() != 0 || state.getTenantUserLinksCount() != 0)
            throw new IllegalArgumentException("legacy credential migration unfinished");
        return state;
    }

    static Result dryRun(Path source, Path peer) {
        var result = convert(readSource(source),readSource(peer));
        Helpers.validatePeopleStateAtRest(result.people());
        Helpers.validateKernelDiskStateAtRest(result.residual());
        return result;
    }

    static Map<Path,byte[]> capture(Path dir) throws Exception {
        var files = new HashMap<Path,byte[]>();
        try (var all = Files.walk(dir)) {
            for (var path : all.toList()) files.put(path,Files.isDirectory(path) ? null : Files.readAllBytes(path));
        }
        return files;
    }

    static void assertUnchanged(Path dir, Map<Path,byte[]> files) throws Exception {
        var after = capture(dir);
        assertEquals(files.keySet(),after.keySet());
        for (var file : files.entrySet()) assertArrayEquals(file.getValue(),after.get(file.getKey()));
    }

    static KernelDiskState converted(KernelDiskState saved) {
        if (!saved.hasPeopleState() || saved.getPeopleCount() != 0 || saved.getIdentityLinksCount() != 0
                || saved.getPersonalPrincipalsCount() != 0 || saved.getTenantUserLinksCount() != 0)
            throw new IllegalArgumentException("not exclusively converted");
        Helpers.validatePeopleStateAtRest(saved.getPeopleState());
        return saved;
    }

    @Test void rejectMismatchedWriter(@TempDir Path root) throws Exception {
        var legacy = GOOD.toBuilder().clearPeople().clearIdentityLinks().build();
        var migrated = legacy.toBuilder().setPeopleState(PeopleState.getDefaultInstance()).build();
        var mixed = migrated.toBuilder().addPeople(LIVE).build();
        int index = 0;
        for (var content : List.of(legacy, migrated, mixed)) {
            var dir = Files.createDirectory(root.resolve("v" + index++));
            try (var claim = IdentitySnapshot.claimVolume(dir.toString())) {
                DiskStores.saveKernelDiskState(dir, "/", content, Snapshot.Opts.defaults());
                var before = capture(dir);
                var wrong = new IdentitySnapshot(dir.toString(), null, null, null, null, null, null, null,
                        List::of, content == migrated ? null : PeopleState::getDefaultInstance);
                assertThrows(DiskStoreException.class, wrong::load);
                assertThrows(DiskStoreException.class, wrong::save);
                assertUnchanged(dir, before);
                if (content == migrated) {
                    var principals = new PrincipalState[]{PrincipalState.getDefaultInstance()};
                    var owner = new IdentitySnapshot(dir.toString(), null, null, null, null, null, null,
                            () -> principals[0], List::of, PeopleState::getDefaultInstance);
                    assertEquals(migrated, owner.load());
                    principals[0] = PrincipalState.newBuilder().addPeople(LIVE).build();
                    assertThrows(DiskStoreException.class, owner::save);
                    assertUnchanged(dir, before);
                }
            }
        }
    }

    @Test void rejectAmbiguousLink() {
        var map = new PeopleMap(new InMemoryManager());
        var clock = new FlockClock("fixture", () -> 100L);
        for (String id : List.of("first","second")) {
            var entry = FlockHelpers.flockNewPersonEntry(id, clock.now()).toBuilder();
            FlockHelpers.flockAddPersonEntryLinks(entry, XidLink.newBuilder()
                    .setIdpId("apple").setProviderSubject("synthetic").build(), clock.now());
            map.putEntries(id,entry.build());
        }
        var graph = new PeopleIdentityGraph(map,clock, noErasure(() -> fail("unexpected save")));
        graph.setPersonalNamespace(TestTenants.PEOPLE);
        assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class,
                () -> graph.xidForLink("apple", "synthetic")).getCode());
    }

    @Test void checksAgainUnderFirstLoginGrant() throws Exception {
        var people = new PeopleMap(new InMemoryManager());
        var graph = new PeopleIdentityGraph(people, new FlockClock("caller", () -> 1000L),
                noErasure(() -> fail("the winning person must not be written twice")));
        graph.setPersonalNamespace(TestTenants.PEOPLE);
        var winner = bornOn("winner");
        graph.setSignupsPaused(() -> false);
        graph.setFirstLoginFence(new FirstLoginFence() {
            @Override public <T> T run(String idp, String subject, Guarded<T> operation)
                    throws IdentityServiceImpl.StatusException {
                assertEquals("google", idp);
                assertEquals("fixture", subject);
                assertEquals(0, people.proto().getEntriesCount());
                people.putEntries(winner.getXid(), winner);
                return operation.apply(7L);
            }
        });
        for (int attempt = 0; attempt < 2; attempt++) {
            var result = graph.resolveOrCreate("google", "fixture");
            assertFalse(result.created());
            assertEquals(winner.getXid(), result.person().getXid());
            assertEquals(1, people.proto().getEntriesCount());
        }
    }

    @Test void staleFirstLoginGrantAfterRecovery(@TempDir Path disk) throws Exception {
        String xid;
        try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
            assertTrue(claim.isOpen());
            DiskStores.saveKernelDiskState(disk, "/", KernelDiskState.newBuilder()
                    .setPeopleState(PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
            var people = new PeopleMap(new InMemoryManager());
            var writer = new IdentitySnapshot(disk.toString(), null, null, null, null,
                    null, null, null, List::of, people::proto);
            writer.load();
            var graph = writer.peopleGraph(people, new FlockClock("original", System::currentTimeMillis), TestTenants.PEOPLE);
            graph.setSignupsPaused(() -> false);
            graph.setFirstLoginFence(grantsAfter(49));
            xid = graph.resolveOrCreate("google", "original").person().getXid();
            assertEquals(50, DiskStores.loadKernelDiskState(disk, "/").getFirstLoginFence());
            graph.bumpGeneration(xid);
            writer.saveAfterErasure();
        }
        try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
            assertTrue(claim.isOpen());
            var people = new PeopleMap(new InMemoryManager());
            var writer = new IdentitySnapshot(disk.toString(), null, null, null, null,
                    null, null, null, List::of, people::proto);
            var persisted = writer.load();
            assertEquals(50, persisted.getFirstLoginFence());
            var row = persisted.getPeopleState().getEntries(0);
            assertEquals(xid, row.getXid());
            people.putEntries(xid, row);
            var graph = writer.peopleGraph(people, new FlockClock("recovered", System::currentTimeMillis), TestTenants.PEOPLE);
            graph.setSignupsPaused(() -> false);
            assertEquals(xid, graph.resolveOrCreate("google", "original").person().getXid());
            var before = capture(disk);
            graph.setFirstLoginFence(grantsAfter(48));
            for (int i = 0; i < 2; i++) {
                var refused = assertThrows(IdentityServiceImpl.StatusException.class,
                        () -> graph.resolveOrCreate("google", "new"));
                assertEquals(io.grpc.Status.Code.ABORTED, refused.toGrpcStatus().getCode());
                assertEquals(persisted.getPeopleState(), people.proto());
                assertUnchanged(disk, before);
            }
            assertTrue(graph.resolveOrCreate("google", "new").created());
            var next = DiskStores.loadKernelDiskState(disk, "/");
            assertEquals(51, next.getFirstLoginFence());
            assertEquals(2, next.getPeopleState().getEntriesCount());
        }
    }

    @Test void noGrantDoesNotCreateAnAccount() {
        var people = new PeopleMap(new InMemoryManager());
        var graph = new PeopleIdentityGraph(people, new FlockClock("owner", System::currentTimeMillis),
                noErasure(() -> {}));
        graph.setPersonalNamespace(TestTenants.PEOPLE);
        graph.setSignupsPaused(() -> false);
        var denied = assertThrows(IdentityServiceImpl.StatusException.class,
                () -> graph.resolveOrCreate("google", "unseen"));
        assertEquals(io.grpc.Status.Code.UNAVAILABLE, denied.toGrpcStatus().getCode());
        assertEquals(0, people.proto().getEntriesCount());
    }

    @Test void firstLoginIsBornWithTheVerifiedLink() throws Exception {
        var a = bornOn("a");
        var b = bornOn("b");
        var keys = FlockHelpers.flockUniqueKeysPersonEntry(a);
        assertEquals(1, keys.size());
        var key = keys.iterator().next();
        // Both clocks read exactly the same wall time. No positive merge window is assumed.
        assertEquals(FlockHelpers.FlockOverlap.AUTO_MERGE, FlockHelpers.flockOverlapPersonEntry(a, b, key, 0));
        var late = FlockHelpers.flockNewPersonEntry("late", a.getCreated()).toBuilder();
        FlockHelpers.flockAddPersonEntryLinks(late, a.getLinks(0), a.getCreated().toBuilder().setCounter(a.getCreated().getCounter() + 1).build());
        assertEquals(FlockHelpers.FlockOverlap.QUARANTINE,
                FlockHelpers.flockOverlapPersonEntry(a, late.build(), key, 0));
        var stamp = a.getCreated().toBuilder().setWallMs(2000).build();
        var ab = FlockHelpers.flockMergeEntriesPersonEntry(a, b, stamp);
        var ba = FlockHelpers.flockMergeEntriesPersonEntry(b, a, stamp);
        assertEquals(ab.survivor(), ba.survivor());
        assertEquals(ab.loser(), ba.loser());
        assertEquals(1, ab.survivor().getLinksCount());
        assertEquals(ab.survivor().getXid(), ab.loser().getDeleted().getMergedInto());
    }

    private static PersonEntry bornOn(String node) throws Exception {
        var map = new PeopleMap(new InMemoryManager());
        var graph = new PeopleIdentityGraph(map, new FlockClock(node, () -> 1000L), noErasure(() -> {}));
        graph.setPersonalNamespace(TestTenants.PEOPLE);
        graph.setFirstLoginFence(grantsAfter(0));
        graph.setSignupsPaused(() -> false);
        var login = graph.resolveOrCreate("google", "fixture");
        return map.getEntries(login.person().getXid());
    }

    @Test void restartClockAdvancesBeyondTheLatestRestoredRow() {
        var previous = new FlockClock("local", () -> 200L);
        var older = FlockHelpers.flockNewPersonEntry("first", previous.now());
        var latest = FlockHelpers.flockNewPersonEntry("second", previous.now());
        var table = PeopleState.newBuilder().addEntries(latest).addEntries(older).build();
        var clock = ClusterServer.restorePeopleClock("local", table, () -> 100L);
        assertTrue(FlockHelpers.flockHlcCompare(clock.now(), latest.getWritten()) > 0);
        var ahead = new FlockClock("local", () -> 101L + FlockHelpers.FLOCK_MAX_SKEW_MS);
        var invalid = table.toBuilder().addEntries(FlockHelpers.flockNewPersonEntry("future", ahead.now())).build();
        assertThrows(DiskStoreException.class, () -> ClusterServer.restorePeopleClock("local", invalid, () -> 100L));
    }

    @Test void convertedServerRejectsSecondWriter() {
        var config = Config.newBuilder().setNodeCount(2).build();
        var refused = assertThrows(IllegalArgumentException.class,
                () -> new ClusterServer(config));
        assertEquals("PeopleState requires a single node", refused.getMessage());
    }

    @Test void convertedServerRejectsSingleNodeWithMultipleRaftPeers() {
        var host = com.github.tacplusdev.kernel.model.types.sys.host.HostOuterClass.Host.newBuilder();
        var peers = Config.newBuilder().setNodeCount(1).addMembers(host.setHost("127.0.0.1"))
                .addMembers(host.setHost("127.0.0.2")).build();
        var refused = assertThrows(IllegalArgumentException.class,
                () -> new ClusterServer(peers));
        assertEquals("PeopleState requires a single node", refused.getMessage());
    }

    @Test void tenantErasurePurgesPreviouslyRemovedHistory() throws Exception {
        var clock = new FlockClock("history", System::currentTimeMillis);
        var table = new PeopleMap(new InMemoryManager());
        String retired = "/tenants/retired";
        var prior = XidMembership.newBuilder().setTenantNamespace(retired).build();
        var person = FlockHelpers.flockNewPersonEntry("former", clock.now()).toBuilder();
        FlockHelpers.flockAddPersonEntryMemberships(person, prior, clock.now());
        FlockHelpers.flockRemovePersonEntryMemberships(person, prior, clock.now());
        var child = XidMembership.newBuilder().setTenantNamespace(retired + "/child").build();
        var neighbor = XidMembership.newBuilder().setTenantNamespace("/tenants/retirement").build();
        FlockHelpers.flockRemovePersonEntryMemberships(person, child, clock.now());
        FlockHelpers.flockRemovePersonEntryMemberships(person, neighbor, clock.now());
        table.putEntries("former", person.build());
        assertEquals(0, person.getMembershipsCount());
        assertTrue(new String(person.build().toByteArray(), StandardCharsets.ISO_8859_1).contains(retired));
        var calls = new java.util.concurrent.atomic.AtomicInteger();
        var graph = new PeopleIdentityGraph(table, clock, new PeopleIdentityGraph.Store() {
            @Override public boolean acceptFirstLogin(long token) { return token > 0; }
            @Override public boolean ownsPeople(PeopleIdentityGraph caller) { return true; }
            @Override public void save() { fail("ordinary write"); }
            @Override public void saveAfterErasure() { calls.incrementAndGet(); }
        });
        graph.setPersonalNamespace(TestTenants.PEOPLE);
        assertEquals(0, graph.removeTenantMemberships(retired));
        assertFalse(new String(table.proto().toByteArray(), StandardCharsets.ISO_8859_1).contains(retired));
        assertTrue(new String(table.proto().toByteArray(), StandardCharsets.ISO_8859_1)
                .contains(neighbor.getTenantNamespace()));
        assertEquals(0, graph.removeTenantMemberships(retired));
        assertEquals(1, calls.get());
    }

    @Test void committedTenantErasureFinishesBeforeMembershipRefusal(@TempDir Path root) throws Exception {
        var clock = new FlockClock("fixture", System::currentTimeMillis);
        var row = FlockHelpers.flockNewPersonEntry("winner", clock.now()).toBuilder();
        var retired = XidMembership.newBuilder().setTenantNamespace("/tenants/retired").build();
        var descendant = XidMembership.newBuilder().setTenantNamespace("/tenants/other/project").build();
        FlockHelpers.flockAddPersonEntryMemberships(row, retired, clock.now());
        FlockHelpers.flockAddPersonEntryMemberships(row, descendant, clock.now());
        var original = KernelDiskState.newBuilder().setPeopleState(PeopleState.newBuilder().addEntries(row)).build();
        FlockHelpers.flockRemovePersonEntryMemberships(row, retired, clock.now());
        FlockHelpers.flockPurgePersonEntryMemberships(row, retired, clock.now());
        var replacement = KernelDiskState.newBuilder().setPeopleState(PeopleState.newBuilder().addEntries(row)).build();
        var active = StorePath.storePath(root, "/", "kernel_disk_state", ".snapshot");
        var pending = root.resolve("identity-erasure.pending");
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            assertTrue(claim.isOpen());
            for (int i = 0; i <= Snapshot.Opts.defaults().archiveCount; i++)
                DiskStores.saveKernelDiskState(root, "/", original, Snapshot.Opts.defaults());
            var disk = new IdentitySnapshot(root.toString(), null, null, null, null, null, null, null,
                    List::of, PeopleState::getDefaultInstance);
            disk.beginErasure(replacement);
            assertTrue(Files.isRegularFile(pending));
            assertFalse(Arrays.equals(Snapshot.readSnapshot(active), Snapshot.readSnapshot(FsUtil.archiveName(active, 1))));
        }
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            assertTrue(claim.isOpen());
            var disk = new IdentitySnapshot(root.toString(), null, null, null, null, null, null, null,
                    List::of, PeopleState::getDefaultInstance);
            assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class, disk::load).getCode());
            assertFalse(Files.exists(pending));
            for (int i = 0; i <= Snapshot.Opts.defaults().archiveCount; i++) {
                var bytes = Snapshot.readSnapshot(i == 0 ? active : FsUtil.archiveName(active, i));
                assertEquals(replacement, Helpers.kernelDiskStateFromJson(new String(bytes, StandardCharsets.UTF_8)));
                assertFalse(new String(bytes, StandardCharsets.UTF_8).contains(retired.getTenantNamespace()));
            }
            var after = capture(root);
            assertThrows(ProtoException.class, disk::load);
            assertUnchanged(root, after);

            // A different replacement was never committed. Neither its intent
            // nor any recovery copy may be discarded on a refused reopen.
            Files.write(pending, new byte[32]);
            var unmatched = capture(root);
            assertThrows(ProtoException.class, disk::load);
            assertUnchanged(root, unmatched);
        }
    }

    @Test void malformedMembershipCannotBeRestored(@TempDir Path root) throws Exception {
        var clock = new FlockClock("fixture", System::currentTimeMillis);
        var row = FlockHelpers.flockNewPersonEntry("winner", clock.now()).toBuilder();
        FlockHelpers.flockAddPersonEntryMemberships(row,
                XidMembership.newBuilder().setTenantNamespace("bare").build(), clock.now());
        var malformed = KernelDiskState.newBuilder()
                .setPeopleState(PeopleState.newBuilder().addEntries(row)).build();
        DiskStores.saveKernelDiskState(root, "/", malformed, Snapshot.Opts.defaults());
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            assertTrue(claim.isOpen());
            var files = capture(root);
            var disk = new IdentitySnapshot(root.toString(), null, null, null, null, null, null, null,
                    List::of, PeopleState::getDefaultInstance);
            assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class,
                    disk::load).getCode());
            assertUnchanged(root, files);
        }
    }

    @Test void noncanonicalMembershipCannotEnterAConvertedTable() {
        for (String ns : List.of("bare", "tenants/alpha", "/system", "/tenants/", "/tenants/alpha/",
                "/tenants//alpha", "/tenants/../alpha", "/tenants/alpha//project", "/tenants/alpha/project", "/tenants/alpha/workspaces/test")) {
            var bad = LIVE.toBuilder().addMemberships(PersonMembership.newBuilder().setTenantNamespace(ns));
            var source = GOOD.toBuilder().setPeople(0, bad).build();
            assertEquals(ProtoException.FAILED_PRECONDITION, assertThrows(ProtoException.class,
                    () -> convert(source), ns).getCode());
        }
    }

    @Test void rejectedMembershipLeavesOriginalRowsUntouched(@TempDir Path root) throws Exception {
        var result = convert(companies());
        var before = result.residual().toBuilder().setPeopleState(result.people()).build();
        DiskStores.saveKernelDiskState(root, "/", before, Snapshot.Opts.defaults());
        var table = new PeopleMap(new InMemoryManager());
        var registry = new PrincipalMap(new InMemoryManager());
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            assertTrue(claim.isOpen());
            var disk = new IdentitySnapshot(root.toString(), null, null, null, null, null, null, null,
                    List::of, table::proto);
            disk.loadWithCompanies(table, registry);
            var graph = disk.peopleGraph(table, new FlockClock("fixture", System::currentTimeMillis), TestTenants.PEOPLE);
            var people = table.proto();
            var companies = registry.proto();
            var files = capture(root);
            assertEquals(io.grpc.Status.Code.INVALID_ARGUMENT, assertThrows(IdentityServiceImpl.StatusException.class,
                    () -> graph.bindCompanySubject("bare", "other", "apple", LINK.getProviderSubject(),
                            true, p -> false)).toGrpcStatus().getCode());
            assertEquals(io.grpc.Status.Code.INVALID_ARGUMENT, assertThrows(IdentityServiceImpl.StatusException.class,
                    () -> graph.addMembership("winner", "bare")).toGrpcStatus().getCode());
            assertEquals(people, table.proto());
            assertEquals(companies, registry.proto());
            assertUnchanged(root, files);
        }
    }

    @Test void tenantErasureCannotAcknowledgeFailedSave() throws Exception {
        var table = new PeopleMap(new InMemoryManager());
        var clock = new FlockClock("failure", System::currentTimeMillis);
        var graph = new PeopleIdentityGraph(table, clock, new PeopleIdentityGraph.Store() {
            @Override public boolean acceptFirstLogin(long token) { return token > 0; }
            @Override public boolean ownsPeople(PeopleIdentityGraph caller) { return true; }
            @Override public void save() {}
            @Override public void saveAfterErasure() { throw new IllegalStateException("simulated failure"); }
        });
        graph.setPersonalNamespace(TestTenants.PEOPLE);
        graph.setFirstLoginFence(grantsAfter(0));
        graph.setSignupsPaused(() -> false);
        for (var name : List.of("one", "two")) {
            graph.addMembership(graph.resolveOrCreate("google", name).person().getXid(), "/tenants/retired");
        }
        for (int i = 0; i < 2; i++) {
            var failure = assertThrows(IdentityServiceImpl.StatusException.class,
                    () -> graph.removeTenantMemberships("/tenants/retired"));
            assertEquals(io.grpc.Status.Code.UNAVAILABLE, failure.toGrpcStatus().getCode());
        }
    }

    @Test void tenantErasureRestoresEveryCopy(@TempDir Path disk) throws Exception {
        String retired = "/tenants/retired";
        String kept = "/tenants/retirement";
        var table = new PeopleMap(new InMemoryManager());
        String live;
        String deleted;
        var clock = new FlockClock("tenant", System::currentTimeMillis);
        try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
            assertTrue(claim.isOpen());
            DiskStores.saveKernelDiskState(disk, "/", KernelDiskState.newBuilder()
                    .setPeopleState(PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
            var writer = new IdentitySnapshot(disk.toString(), null, null, null, null,
                    null, null, null, List::of, table::proto);
            writer.load();
            var graph = writer.peopleGraph(table, clock, TestTenants.PEOPLE);
            graph.setFirstLoginFence(grantsAfter(0));
            graph.setSignupsPaused(() -> false);
            live = graph.resolveOrCreate("google", "active-person").person().getXid();
            deleted = graph.resolveOrCreate("google", "deleted-person").person().getXid();
            for (String xid : List.of(live, deleted)) {
                graph.addMembership(xid, retired);
                // Seed the historical descendant directly. New memberships must name a tenant.
                var child = XidMembership.newBuilder().setTenantNamespace(retired + "/project").build();
                var former = XidMembership.newBuilder().setTenantNamespace(retired + "/old/child").build();
                var row = table.getEntries(xid).toBuilder();
                FlockHelpers.flockAddPersonEntryMemberships(row, child, clock.now());
                FlockHelpers.flockAddPersonEntryMemberships(row, former, clock.now());
                FlockHelpers.flockRemovePersonEntryMemberships(row, former, clock.now());
                table.putEntries(xid, row.build());
                graph.addMembership(xid, kept);
            }
            graph.deleteAccount(deleted);
            var prior = table.proto();
            var active = StorePath.storePath(disk, "/", "kernel_disk_state", ".snapshot");
            for (int i = 0; i <= Snapshot.Opts.defaults().archiveCount; i++) {
                var data = Snapshot.readSnapshot(i == 0 ? active : FsUtil.archiveName(active, i));
                assertTrue(new String(data, StandardCharsets.UTF_8).contains(retired));
            }
            assertEquals(2, graph.removeTenantMemberships(retired));
            var after = capture(disk);
            assertEquals(0, graph.removeTenantMemberships(retired));
            assertUnchanged(disk, after);
            for (var old : prior.getEntriesList()) {
                var clean = table.getEntries(old.getXid());
                assertEquals(old.getGeneration(), clean.getGeneration());
                assertEquals(old.getDeleted(), clean.getDeleted());
                assertEquals(old.getLinksList(), clean.getLinksList());
                assertEquals(2, clean.getMembershipsCount());
                assertTrue(clean.getMembershipsList().stream().anyMatch(m -> kept.equals(m.getTenantNamespace())));
                assertTrue(clean.getMembershipsList().stream().anyMatch(m -> TestTenants.PEOPLE.equals(m.getTenantNamespace())));
                for (var row : List.of(clean, FlockHelpers.flockMergePersonEntry(old, clean),
                        FlockHelpers.flockMergePersonEntry(clean, old))) {
                    assertFalse(new String(row.toByteArray(), StandardCharsets.ISO_8859_1).contains(retired));
                    assertEquals(clean.getMembershipsList(), row.getMembershipsList());
                }
            }
            assertFalse(Files.exists(disk.resolve("identity-erasure.pending")));
            for (int i = 0; i <= Snapshot.Opts.defaults().archiveCount; i++) {
                var file = i == 0 ? active : FsUtil.archiveName(active, i);
                assertArrayEquals(Snapshot.readSnapshot(active), Snapshot.readSnapshot(file));
                var target = StorePath.storePath(disk.resolve("restore-" + i), "/", "kernel_disk_state", ".snapshot");
                Files.createDirectories(target.getParent());
                Files.copy(file, target);
            }
        }
        var child = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"), TenantRestores.class.getName(), live, deleted, retired, kept)
                .directory(disk.toFile())
                // Child stdout would write directly into the Surefire protocol stream.
                .redirectError(ProcessBuilder.Redirect.INHERIT)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        if (!child.waitFor(45, java.util.concurrent.TimeUnit.SECONDS)) {
            child.destroyForcibly().waitFor();
            fail("tenant membership restore timed out");
        }
        assertEquals(0, child.exitValue());
    }

    static final class TenantRestores {
        public static void main(String[] args) throws Exception {
            String retired = args[2];
            String kept = args[3];
            for (int i = 0; i <= Snapshot.Opts.defaults().archiveCount; i++) {
                var path = Path.of("restore-" + i);
                try (var claim = IdentitySnapshot.claimVolume(path.toString())) {
                    assertTrue(claim.isOpen());
                    var restored = new PeopleMap(new InMemoryManager());
                    var writer = new IdentitySnapshot(path.toString(), null, null, null, null,
                            null, null, null, List::of, restored::proto);
                    var state = writer.load().getPeopleState();
                    PeopleIdentityGraph.validateTable(state);
                    for (var row : state.getEntriesList()) {
                        assertFalse(new String(row.toByteArray(), StandardCharsets.ISO_8859_1).contains(retired));
                        assertEquals(2, row.getMembershipsCount());
                        assertTrue(row.getMembershipsList().stream().anyMatch(m -> kept.equals(m.getTenantNamespace())));
                        restored.putEntries(row.getXid(), row);
                    }
                    var graph = writer.peopleGraph(restored, new FlockClock("restored", System::currentTimeMillis), TestTenants.PEOPLE);
                    assertEquals(2, state.getEntriesCount());
                    assertEquals(args[0], graph.xidForLink("google", "active-person"));
                    assertTrue(restored.getEntries(args[1]).hasDeleted());
                    assertEquals(0, graph.removeTenantMemberships(retired));
                    System.out.println("Tenant membership restore passed copy " + i);
                }
            }
        }
    }

    @Test void ageOutConvertedAccount(@TempDir Path disk) throws Exception {
        var now = new java.util.concurrent.atomic.AtomicLong(1800000000000L);
        var people = new PeopleMap(new InMemoryManager());
        String xid;
        try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
            assertTrue(claim.isOpen());
            DiskStores.saveKernelDiskState(disk, "/", KernelDiskState.newBuilder()
                    .setPeopleState(PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
            var writer = new IdentitySnapshot(disk.toString(), null, null, null, null,
                    null, null, null, List::of, people::proto);
            writer.load();
            var graph = writer.peopleGraph(people, new FlockClock("owner", now::get), TestTenants.PEOPLE);
            graph.setFirstLoginFence(grantsAfter(0));
            graph.setSignupsPaused(() -> false);
            var ageing = new XidAgeing(graph, XidAgeing.MIN_PERIOD_SECONDS, now::get);
            xid = graph.resolveOrCreate("google", "expired-subject").person().getXid();
            var device = DevicePrincipalTest.DeviceKey.generate("expired-test-key");
            graph.addDevice(xid, PersonalCredential.newBuilder().setCredentialId(device.credentialId)
                    .setPublicKey(device.publicJwk).setCreatedAtMs(now.get()).setLabel("expired-label").build());
            graph.revokeDevice(xid, device.credentialId);
            var active = StorePath.storePath(disk, "/", "kernel_disk_state", ".snapshot");
            assertTrue(new String(Snapshot.readSnapshot(active), StandardCharsets.UTF_8).contains("expired-subject"));
            now.addAndGet(XidAgeing.MIN_PERIOD_SECONDS * 1000L);
            assertTrue(ageing.sweep().isEmpty());
            now.incrementAndGet();
            assertEquals(List.of(xid), ageing.sweep());
            assertTrue(ageing.sweep().isEmpty());
            assertEquals("", graph.xidForLink("google", "expired-subject"));
            var expected = Snapshot.readSnapshot(active);
            for (int i = 0; i <= Snapshot.Opts.defaults().archiveCount; i++) {
                var data = Snapshot.readSnapshot(i == 0 ? active : FsUtil.archiveName(active, i));
                assertArrayEquals(expected, data);
                var text = new String(data, StandardCharsets.UTF_8);
                for (var marker : List.of("expired-subject", device.credentialId, "expired-label", device.publicJwk.getX()))
                    assertFalse(text.contains(marker));
            }
        }
        try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
            assertTrue(claim.isOpen());
            var restored = new PeopleMap(new InMemoryManager());
            var writer = new IdentitySnapshot(disk.toString(), null, null, null, null,
                    null, null, null, List::of, restored::proto);
            var row = writer.load().getPeopleState().getEntries(0);
            assertEquals(xid, row.getXid());
            assertEquals(com.github.tacplusdev.kernel.model.types.sys.flock.Flock.DeleteReason.DELETE_REASON_EXPIRED,
                    row.getDeleted().getReason());
            assertEquals(1, row.getGeneration());
            assertEquals(0, row.getLinksCount());
            assertEquals(0, row.getDevicesCount());
            assertFalse(new String(row.toByteArray(), StandardCharsets.ISO_8859_1).contains("expired-subject"));
            restored.putEntries(xid, row);
            var graph = writer.peopleGraph(restored, new FlockClock("restart", now::get), TestTenants.PEOPLE);
            graph.setFirstLoginFence(grantsAfter(1));
            graph.setSignupsPaused(() -> false);
            assertNotEquals(xid, graph.resolveOrCreate("google", "expired-subject").person().getXid());
        }
    }

    @Test void ageOutRechecksSignIn() throws Exception {
        var clock = new FlockClock("owner", () -> 10000L);
        var people = new PeopleMap(new InMemoryManager()) {
            boolean refresh = true;
            @Override public PeopleState proto() {
                var listed = super.proto();
                if (refresh) {
                    refresh = false;
                    var row = getEntries("recent").toBuilder();
                    FlockHelpers.flockSetPersonEntryLastSignedInAtMs(row, 10000L, clock.now());
                    putEntries("recent", row.build());
                }
                return listed;
            }
        };
        var recent = FlockHelpers.flockNewPersonEntry("recent", clock.now()).toBuilder();
        FlockHelpers.flockSetPersonEntryLastSignedInAtMs(recent, 5L, clock.now());
        people.putEntries("recent", recent.build());
        people.putEntries("unknown", FlockHelpers.flockNewPersonEntry("unknown", clock.now()));
        var disabled = FlockHelpers.flockNewPersonEntry("disabled", clock.now()).toBuilder();
        FlockHelpers.flockSetPersonEntryDisabledAtMs(disabled, 3L, clock.now());
        people.putEntries("disabled", disabled.build());
        var graph = new PeopleIdentityGraph(people, clock, noErasure(() -> {}));
        graph.setPersonalNamespace(TestTenants.PEOPLE);
        assertTrue(graph.ageOut(9000L).isEmpty());
        assertEquals(10000L, people.getEntries("recent").getLastSignedInAtMs());
        assertEquals(10000L, people.getEntries("unknown").getLastSignedInAtMs());
        assertEquals(disabled.build(), people.getEntries("disabled"));
    }

    @Test void convertedOwnerRejectsStaleLogin(@TempDir Path disk) throws Exception {
        var people = new PeopleMap(new InMemoryManager());
        PeopleIdentityGraph graph;
        try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
            DiskStores.saveKernelDiskState(disk, "/", KernelDiskState.newBuilder()
                    .setPeopleState(PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
            var writer = new IdentitySnapshot(disk.toString(), null, null, null, null,
                    null, null, null, List::of, people::proto);
            writer.load();
            var clock = new FlockClock("original", System::currentTimeMillis);
            graph = writer.peopleGraph(people, clock, TestTenants.PEOPLE);
            assertThrows(DiskStoreException.class, () -> writer.peopleGraph(new PeopleMap(new InMemoryManager()), clock, TestTenants.PEOPLE));
            assertThrows(DiskStoreException.class,
                    () -> writer.peopleGraph(people, new FlockClock("other", System::currentTimeMillis), TestTenants.PEOPLE));
            assertSame(graph, writer.peopleGraph(people, clock, TestTenants.PEOPLE));
            graph.setFirstLoginFence(grantsAfter(0));
            graph.setSignupsPaused(() -> false);
            assertTrue(graph.resolveOrCreate("google", "live").created());
            var other = new IdentitySnapshot(disk.toString(), null, null, null, null,
                    null, null, null, List::of, people::proto);
            assertThrows(DiskStoreException.class,
                    () -> other.peopleGraph(people, new FlockClock("duplicate", System::currentTimeMillis), TestTenants.PEOPLE));
            var initial = people.proto();
            graph.setSignupsPaused(() -> {
                try { claim.close(); } catch (java.io.IOException e) { throw new AssertionError(e); }
                return false;
            });
            var interrupted = assertThrows(IdentityServiceImpl.StatusException.class,
                    () -> graph.resolveOrCreate("google", "during-handoff"));
            assertEquals(io.grpc.Status.Code.UNAVAILABLE, interrupted.toGrpcStatus().getCode());
            assertEquals(initial, people.proto());
        }
        var before = people.proto();
        try (var next = IdentitySnapshot.claimVolume(disk.toString())) {
            assertTrue(next.isOpen());
            var files = capture(disk);
            for (String subject : List.of("live", "new")) {
                var denied = assertThrows(IdentityServiceImpl.StatusException.class,
                        () -> graph.resolveOrCreate("google", subject));
                assertEquals(io.grpc.Status.Code.UNAVAILABLE, denied.toGrpcStatus().getCode());
                assertEquals(before, people.proto());
            }
            assertUnchanged(disk, files);
        }
    }

    @Test void singleOwnerRestoresWithSecondMember(@TempDir Path disk) throws Exception {
        String xid;
        try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
            assertTrue(claim.isOpen());
            DiskStores.saveKernelDiskState(disk, "/", KernelDiskState.newBuilder()
                    .setPeopleState(PeopleState.getDefaultInstance()).build(), Snapshot.Opts.defaults());
            xid = exercisePair(disk, null);
        }
        try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
            assertTrue(claim.isOpen());
            assertEquals(xid, exercisePair(disk, xid));
        }
    }

    private static String exercisePair(Path disk, String expected) throws Exception {
        var members = new ArrayList<HazelcastInstance>();
        int[] ports = {HazelcastTestMembers.freePort(), HazelcastTestMembers.freePort()};
        var cluster = "converted-test-" + UUID.randomUUID();
        try {
            for (int port : ports) members.add(Hazelcast.newHazelcastInstance(
                    HazelcastTestMembers.hazelcastConfig(cluster, port, ports)));
            HazelcastTestMembers.awaitPartitionsOnEveryMember(members);
            var owner = new PeopleMap(new HazelcastManager(members.get(0)));
            var reader = new PeopleMap(new HazelcastManager(members.get(1)));
            var writer = new IdentitySnapshot(disk.toString(), null, null, null, null,
                    null, null, null, List::of, owner::proto);
            var restored = writer.load().getPeopleState();
            PeopleIdentityGraph.validateTable(restored);
            for (var row : restored.getEntriesList()) assertEquals(row, owner.putIfAbsentEntries(row.getXid(), row));
            var clock = new FlockClock("owner", System::currentTimeMillis);
            var graph = writer.peopleGraph(owner, clock, TestTenants.PEOPLE);
            graph.setFirstLoginFence(grantsAfter(0));
            graph.setSignupsPaused(() -> expected != null);
            var second = writer.peopleGraph(owner, clock, TestTenants.PEOPLE);
            assertSame(graph, second);
            String xid;
            var barrier = new java.util.concurrent.CyclicBarrier(2);
            try (var pool = java.util.concurrent.Executors.newFixedThreadPool(2)) {
                var calls = new ArrayList<java.util.concurrent.Future<IdentityGraph.Resolved>>();
                for (var caller : List.of(graph, second)) {
                    calls.add(pool.submit(() -> {
                        barrier.await(5, java.util.concurrent.TimeUnit.SECONDS);
                        return caller.resolveOrCreate("google", "fixture");
                    }));
                }
                var a = calls.get(0).get(15, java.util.concurrent.TimeUnit.SECONDS);
                var b = calls.get(1).get(15, java.util.concurrent.TimeUnit.SECONDS);
                assertEquals(expected == null ? 1 : 0, (a.created() ? 1 : 0) + (b.created() ? 1 : 0));
                xid = a.person().getXid();
                assertEquals(xid, b.person().getXid());
                assertEquals(1, reader.proto().getEntriesCount());
                assertEquals(1, reader.getEntries(xid).getLinksCount());
                assertEquals(1, reader.getEntries(xid).getMembershipsCount());
            }
            if (expected == null) {
                graph.bumpGeneration(xid);
            } else {
                assertEquals(expected, xid);
            }
            var saved = converted(DiskStores.loadKernelDiskState(disk, "/")).getPeopleState();
            assertEquals(1, saved.getEntriesCount());
            assertEquals(1, saved.getEntries(0).getGeneration());
            assertEquals(saved, reader.proto());
            assertEquals(owner.getEntries(xid), reader.getEntries(xid));

            members.get(1).getLifecycleService().shutdown();
            members.set(1, Hazelcast.newHazelcastInstance(
                    HazelcastTestMembers.hazelcastConfig(cluster, ports[1], ports)));
            HazelcastTestMembers.awaitPartitionsOnEveryMember(members);
            var replacement = new PeopleMap(new HazelcastManager(members.get(1)));
            assertEquals(saved, replacement.proto());
            assertEquals(owner.getEntries(xid), replacement.getEntries(xid));
            return xid;
        } finally {
            for (var member : members) member.getLifecycleService().terminate();
        }
    }

    @Test void concurrentFirstLoginCreatesOnePerson() throws Exception {
        var map = new PeopleMap(new InMemoryManager());
        var saves = new java.util.concurrent.atomic.AtomicInteger();
        var graph = new PeopleIdentityGraph(map, new FlockClock("fixture", () -> 123456789L),
                noErasure(saves::incrementAndGet));
        graph.setPersonalNamespace(TestTenants.PEOPLE);
        graph.setFirstLoginFence(grantsAfter(0));
        graph.setSignupsPaused(() -> false);
        var ready = new java.util.concurrent.CyclicBarrier(2);
        try (var workers = java.util.concurrent.Executors.newFixedThreadPool(2)) {
            java.util.concurrent.Callable<IdentityGraph.Resolved> login = () -> {
                ready.await(5, java.util.concurrent.TimeUnit.SECONDS);
                return graph.resolveOrCreate("google", "first");
            };
            var one = workers.submit(login);
            var two = workers.submit(login);
            assertEquals(one.get().person().getXid(), two.get().person().getXid());
            assertNotEquals(one.get().created(), two.get().created());
        }
        assertEquals(1, saves.get());
        assertEquals(1, map.proto().getEntriesCount());
    }

    @Test void failedFirstLoginDoesNotAcknowledgeRetry() {
        var map = new PeopleMap(new InMemoryManager());
        var graph = new PeopleIdentityGraph(map, new FlockClock("fixture", System::currentTimeMillis),
                noErasure(() -> { throw new IllegalStateException("fixture"); }));
        graph.setPersonalNamespace(TestTenants.PEOPLE);
        graph.setFirstLoginFence(grantsAfter(0));
        graph.setSignupsPaused(() -> false);
        for (int attempt = 0; attempt < 2; attempt++) {
            assertEquals(io.grpc.Status.Code.UNAVAILABLE, assertThrows(IdentityServiceImpl.StatusException.class,
                    () -> graph.resolveOrCreate("google", "first")).toGrpcStatus().getCode());
            assertEquals(1, map.proto().getEntriesCount());
        }
    }

    @Test void failedSaveBlocksUnsupportedWrites() {
        var map = new PeopleMap(new InMemoryManager());
        var clock = new FlockClock("fixture", () -> 100L);
        map.putEntries("first", FlockHelpers.flockNewPersonEntry("first", clock.now()));
        var graph = new PeopleIdentityGraph(map, clock, noErasure(() -> { throw new IllegalStateException("fixture"); }));
        graph.setPersonalNamespace(TestTenants.PEOPLE);
        assertEquals(io.grpc.Status.Code.UNAVAILABLE, assertThrows(IdentityServiceImpl.StatusException.class,
                () -> graph.bumpGeneration("first")).toGrpcStatus().getCode());
        assertEquals(io.grpc.Status.Code.UNAVAILABLE, assertThrows(IdentityServiceImpl.StatusException.class,
                () -> graph.removeTenantMemberships("/tenants/acme")).toGrpcStatus().getCode());
    }
    @Test void rejectUnclaimedVolume(@TempDir Path root) throws Exception {
        var state = KernelDiskState.newBuilder().setPeopleState(PeopleState.getDefaultInstance()).build();
        DiskStores.saveKernelDiskState(root, "/", state, Snapshot.Opts.defaults());
        try (var wrong = IdentitySnapshot.claimVolume(root.resolve("other").toString())) {
            var owner = new IdentitySnapshot(root.toString(), null, null, null, null, null, null, null,
                    List::of, PeopleState::getDefaultInstance);
            assertThrows(DiskStoreException.class, owner::load);
            assertThrows(DiskStoreException.class, owner::save);
        }
    }

    @Test void rejectStaleWriter(@TempDir Path root) throws Exception {
        IdentitySnapshot old;
        try (var lock = IdentitySnapshot.claimVolume(root.toString())) {
            old = new IdentitySnapshot(root.toString(), null, null, null, null, null, null, null);
            old.save();
            assertFalse(old.load().hasPeopleState());
        }
        try (var lock = IdentitySnapshot.claimVolume(root.toString())) {
            var state = KernelDiskState.newBuilder().setPeopleState(PeopleState.getDefaultInstance()).build();
            DiskStores.saveKernelDiskState(root, "/", state, Snapshot.Opts.defaults());
            var before = capture(root);
            assertThrows(DiskStoreException.class, old::save);
            assertUnchanged(root, before);
        }
    }

    @Test void rejectUnsupportedTables(@TempDir Path root) throws Exception {
        var migrated = KernelDiskState.newBuilder().setPeopleState(PeopleState.getDefaultInstance())
                .addPairwiseIds(PairwiseIdRow.newBuilder().setPairwiseId("tenant-view").setXid("winner")
                        .setTenantNamespace("/tenants/company"))
                .addCompanyMappings(CompanyMapping.newBuilder().setMappingKey("/tenants/company|subject")
                        .setTenantNamespace("/tenants/company").setSubject("subject").setPairwiseId("tenant-view"))
                .build();
        try (var lock = IdentitySnapshot.claimVolume(root.toString())) {
            var empty = migrated.toBuilder().clearCompanyMappings().clearPairwiseIds().build();
            DiskStores.saveKernelDiskState(root, "/", empty, Snapshot.Opts.defaults());
            var before = capture(root);
            var supplier = new IdentitySnapshot(root.toString(), null, null, null, null, null, null,
                    () -> PrincipalState.newBuilder().addAllCompanyMappings(migrated.getCompanyMappingsList())
                            .addAllPairwiseIds(migrated.getPairwiseIdsList()).build(),
                    List::of, PeopleState::getDefaultInstance);
            assertEquals(empty, supplier.load());
            assertThrows(DiskStoreException.class, supplier::save);
            assertUnchanged(root, before);
            DiskStores.saveKernelDiskState(root, "/", migrated, Snapshot.Opts.defaults());
            var owner = new IdentitySnapshot(root.toString(), null, null, null, null, null, null, null,
                    List::of, PeopleState::getDefaultInstance);
            assertThrows(DiskStoreException.class, owner::load);
            assertThrows(DiskStoreException.class, owner::save);
        }
    }
    @Test void recoverInterruptedPurge(@TempDir Path root) throws Exception {
        var clock = new FlockClock("fixture", System::currentTimeMillis);
        var original = FlockHelpers.flockNewPersonEntry("fixture", clock.now()).toBuilder();
        FlockHelpers.flockAddPersonEntryLinks(original, XidLink.newBuilder()
                .setIdpId("apple").setProviderSubject("removed-subject").build(), clock.now());
        var key = com.google.protobuf.ByteString.copyFromUtf8("removed-device-key");
        FlockHelpers.flockAddPersonEntryDevices(original, XidDevice.newBuilder().setCredentialId("removed-device")
                .setLabel("removed-label").setPublicKey(key).build(), clock.now());
        var live = KernelDiskState.newBuilder().setPeopleState(PeopleState.newBuilder()
                .addEntries(original)).build();
        var active = StorePath.storePath(root,"/","kernel_disk_state",".snapshot");
        var pending = root.resolve("identity-erasure.pending");
        var table = new PeopleMap(new InMemoryManager());
        table.putEntries("fixture",original.build());
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            for (int i = 0; i <= Snapshot.Opts.defaults().archiveCount; i++)
                DiskStores.saveKernelDiskState(root, "/", live, Snapshot.Opts.defaults());
            var disk = new IdentitySnapshot(root.toString(), null, null, null, null, null, null, null,
                    List::of, table::proto);
            assertEquals(live,disk.load());
            var interrupted = new PeopleIdentityGraph(table, clock, new PeopleIdentityGraph.Store() {
                @Override public boolean acceptFirstLogin(long token) { return token > 0; }
                @Override public boolean ownsPeople(PeopleIdentityGraph caller) { return true; }
                @Override public void save() { fail("ordinary save would leave prior copies"); }
                @Override public void saveAfterErasure() {
                    disk.beginErasure(live.toBuilder().setPeopleState(table.proto()).build());
                    throw new IllegalStateException("interrupted before archive rotation");
                }
            });
            interrupted.setPersonalNamespace(TestTenants.PEOPLE);
            assertEquals(io.grpc.Status.Code.UNAVAILABLE, assertThrows(IdentityServiceImpl.StatusException.class,
                    () -> interrupted.deleteAccount("fixture")).toGrpcStatus().getCode());
            assertEquals(ProtoException.UNAVAILABLE, assertThrows(ProtoException.class,
                    () -> interrupted.person("fixture")).getCode());
            assertTrue(Files.isRegularFile(pending));
            var old = Helpers.kernelDiskStateFromJson(new String(
                    Snapshot.readSnapshot(FsUtil.archiveName(active,1)), StandardCharsets.UTF_8));
            assertEquals(live,old);
        }
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            var recovered = new IdentitySnapshot(root.toString(), null, null, null, null, null, null, null,
                    List::of, PeopleState::getDefaultInstance).load();
            assertTrue(Files.notExists(pending));
            assertEquals(table.proto(),recovered.getPeopleState());
            var row = recovered.getPeopleState().getEntries(0);
            assertTrue(row.hasDeleted());
            assertEquals(0,row.getLinksCount());
            assertEquals(0,row.getDevicesCount());
            assertFalse(new String(row.toByteArray(),StandardCharsets.ISO_8859_1).contains("removed-"));
            assertEquals(row,PersonEntryErasure.mergeCopies(row,original.build(),clock));
            for (int i = 0; i <= Snapshot.Opts.defaults().archiveCount; i++) {
                var bytes = Snapshot.readSnapshot(i == 0 ? active : FsUtil.archiveName(active,i));
                assertEquals(recovered,Helpers.kernelDiskStateFromJson(new String(bytes,StandardCharsets.UTF_8)));
            }
        }
    }
    private static KernelDiskState companies() {
        var person = LIVE.toBuilder();
        var disk = GOOD.toBuilder();
        for (var company : List.of("alpha", "beta")) {
            var ns = "/tenants/" + company;
            person.addMemberships(PersonMembership.newBuilder().setTenantNamespace(ns).setCreatedAtMs(3));
            var id = "pair-" + company;
            disk.addCompanyMappings(CompanyMapping.newBuilder().setMappingKey(KernelIdentityGraph.mappingKey(ns,"same"))
                    .setTenantNamespace(ns).setSubject("same").setPairwiseId(id));
            disk.addPairwiseIds(PairwiseIdRow.newBuilder().setTenantNamespace(ns).setPairwiseId(id).setXid(LIVE.getXid()));
        }
        return disk.setPeople(0,person).build();
    }

    static KernelDiskState convertedCompanies() {
        var converted = convert(companies());
        return converted.residual().toBuilder().setPeopleState(converted.people()).build();
    }

    @Test void stoppedConversionRetainsCompanyRows(@TempDir Path root) throws Exception {
        var source = companies();
        Path one = root.resolve("one"), two = root.resolve("two");
        for (var dir : List.of(one,two)) DiskStores.saveKernelDiskState(dir,"/",source,Snapshot.Opts.defaults());
        var before = capture(root);
        var result = dryRun(one,two);
        assertUnchanged(root,before);
        assertEquals(source.toBuilder().clearPeople().clearIdentityLinks().build(),result.residual());
        var principals = new PrincipalMap(new InMemoryManager());
        ClusterServer.restorePeople(result.residual(),principals);
        for (var mapping : source.getCompanyMappingsList()) {
            assertEquals(mapping,principals.getCompanyMappings(mapping.getMappingKey()));
            var pair = principals.getPairwiseIds(mapping.getPairwiseId());
            assertEquals(mapping.getTenantNamespace(),pair.getTenantNamespace());
            assertEquals(result.people().getEntries(0).getXid(),pair.getXid());
        }
        assertEquals(2,principals.proto().getPairwiseIdsCount());
        assertEquals(0,principals.proto().getPeopleCount());
    }

    @Test void stoppedConversionRejectsAmbiguousCompanyRows() {
        var source = companies();
        var first = source.getPairwiseIds(0);
        var mapping = source.getCompanyMappings(0);
        for (var bad : List.of(
                source.toBuilder().clearPairwiseIds(),
                source.toBuilder().clearCompanyMappings(),
                source.toBuilder().setPairwiseIds(0,first.toBuilder().setXid("absent")),
                source.toBuilder().setPairwiseIds(0,first.toBuilder().setTenantNamespace("/tenants/missing")),
                source.toBuilder().addPairwiseIds(first),
                source.toBuilder().addPairwiseIds(first.toBuilder().setPairwiseId("duplicate-owner")),
                source.toBuilder().setCompanyMappings(0,mapping.toBuilder().setMappingKey("incorrect")),
                source.toBuilder().setCompanyMappings(0,mapping.toBuilder().setPairwiseId("pair-beta")),
                source.toBuilder().addCompanyMappings(mapping),
                source.toBuilder().setPeople(0,source.getPeople(0).toBuilder().clearMemberships()))) {
            assertThrows(IllegalArgumentException.class, () -> convert(bad.build()));
        }
        // Two subjects may point to the same person's one identifier in a tenant.
        var valid = source.toBuilder().addCompanyMappings(mapping.toBuilder().setSubject("another")
                .setMappingKey(KernelIdentityGraph.mappingKey(mapping.getTenantNamespace(),"another"))).build();
        assertEquals(3,convert(valid).residual().getCompanyMappingsCount());
    }

    @Test void stoppedCompanyResidualPurgesOnlyTheDeletedTenant(@TempDir Path root) throws Exception {
        var result = convert(companies());
        var residual = result.residual();
        var principals = new PrincipalMap(new InMemoryManager());
        ClusterServer.restorePeople(residual,principals);
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            assertTrue(claim.isOpen());
            var disk = new IdentitySnapshot(root.toString(),null,null,null,null,null,null,principals::proto,List::of);
            for (int i=0; i<=Snapshot.Opts.defaults().archiveCount; i++) disk.save();
            assertEquals(2,disk.load().getCompanyMappingsCount());
            var graph = new KernelIdentityGraph(principals,disk,() -> true);
            graph.setPersonalNamespace(TestTenants.PEOPLE);
            // The people are already in the separate conversion result. This
            // exercises just the principal-owned records, never a serving graph.
            assertEquals(0,graph.removeTenantMemberships("/tenants/alpha"));
            assertEquals(0,graph.removeTenantMemberships("/tenants/alpha"));
            assertTrue(graph.companyMapping("/tenants/alpha","same").getMappingKey().isEmpty());
            assertTrue(graph.pairwiseId("pair-alpha").getXid().isEmpty());
            var active = StorePath.storePath(root,"/","kernel_disk_state",".snapshot");
            for (int i=0; i<=Snapshot.Opts.defaults().archiveCount; i++) {
                var bytes = Snapshot.readSnapshot(i==0 ? active : FsUtil.archiveName(active,i));
                var restored = Helpers.kernelDiskStateFromJson(new String(bytes,StandardCharsets.UTF_8));
                assertEquals(List.of(residual.getCompanyMappings(1)),restored.getCompanyMappingsList());
                assertEquals(List.of(residual.getPairwiseIds(1)),restored.getPairwiseIdsList());
            }
        }
    }

    @Test void convertedCompanyReplay(@TempDir Path root) throws Exception {
        var result = convert(companies());
        var full = result.residual().toBuilder().setPeopleState(result.people()).build();
        for (int i=0; i<=Snapshot.Opts.defaults().archiveCount; i++)
            DiskStores.saveKernelDiskState(root,"/",full,Snapshot.Opts.defaults());
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            assertTrue(claim.isOpen());
            var people = new PeopleMap(new InMemoryManager());
            var disk = new IdentitySnapshot(root.toString(),null,null,null,null,null,null,
                    null,List::of,people::proto);
            var save = new java.util.concurrent.FutureTask<Void>(disk::save, null);
            var principals = new PrincipalMap(new InMemoryManager()) {
                @Override public void deleteCompanyMappings(String key) {
                    // Memberships have changed but pairs have not. A key rotation may save here.
                    assertTrue(Thread.holdsLock(disk), "unrelated snapshot can see a partial tenant deletion");
                    Thread.startVirtualThread(save);
                    super.deleteCompanyMappings(key);
                }
            };
            assertEquals(full,disk.loadWithCompanies(people,principals));
            var graph = disk.peopleGraph(people,new FlockClock("fixture",System::currentTimeMillis), TestTenants.PEOPLE);
            assertEquals("pair-alpha",graph.companyMapping("/tenants/alpha","same").getPairwiseId());
            assertEquals("pair-beta",graph.companyMapping("/tenants/beta","same").getPairwiseId());
            assertEquals("winner",graph.pairwiseId("pair-alpha").getXid());
            assertEquals(1,graph.removeTenantMemberships("/tenants/alpha"));
            save.get(10, java.util.concurrent.TimeUnit.SECONDS);
            assertEquals(0,graph.removeTenantMemberships("/tenants/alpha"));
            assertTrue(graph.pairwiseId("pair-alpha").getXid().isEmpty());
            assertTrue(graph.companyMapping("/tenants/alpha","same").getMappingKey().isEmpty());
            assertEquals("winner",graph.pairwiseId("pair-beta").getXid());
            var active = StorePath.storePath(root,"/","kernel_disk_state",".snapshot");
            for (int i=0; i<=Snapshot.Opts.defaults().archiveCount; i++) {
                var bytes = Snapshot.readSnapshot(i==0 ? active : FsUtil.archiveName(active,i));
                var state = Helpers.kernelDiskStateFromJson(new String(bytes,StandardCharsets.UTF_8));
                var raw = new String(bytes,StandardCharsets.UTF_8);
                assertFalse(raw.contains("/tenants/alpha"));
                assertFalse(raw.contains("pair-alpha"));
                assertTrue(raw.contains("pair-beta"));
                assertEquals(List.of(full.getCompanyMappings(1)),state.getCompanyMappingsList());
                assertEquals(List.of(full.getPairwiseIds(1)),state.getPairwiseIdsList());
                assertFalse(new String(state.toByteArray(),StandardCharsets.ISO_8859_1).contains("/tenants/alpha"));
                assertEquals(1,state.getPeopleState().getEntries(0).getMembershipsCount());
            }
        }
    }

    @Test void companyRestoreRefusesUnownedRows(@TempDir Path root) throws Exception {
        var result = convert(companies());
        var full = result.residual().toBuilder().setPeopleState(result.people()).build();
        var cross = full.toBuilder().setCompanyMappings(0,full.getCompanyMappings(0).toBuilder()
                .setPairwiseId("pair-beta")).build();
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            assertTrue(claim.isOpen());
            var registry = new PrincipalMap(new InMemoryManager());
            var table = new PeopleMap(new InMemoryManager());
            DiskStores.saveKernelDiskState(root,"/",cross,Snapshot.Opts.defaults());
            var disk = new IdentitySnapshot(root.toString(),null,null,null,null,null,null,null,List::of,table::proto);
            var before = capture(root);
            assertThrows(DiskStoreException.class,() -> disk.loadWithCompanies(table,registry));
            assertTrue(registry.proto().getPairwiseIdsList().isEmpty());
            assertTrue(registry.proto().getCompanyMappingsList().isEmpty());
            assertUnchanged(root,before);
            DiskStores.saveKernelDiskState(root,"/",full,Snapshot.Opts.defaults());
            assertThrows(DiskStoreException.class,disk::load);
            registry.putPairwiseIds("pair-alpha",full.getPairwiseIds(0));
            var fresh = new IdentitySnapshot(root.toString(),null,null,null,null,null,null,null,List::of,table::proto);
            var refusal = assertThrows(DiskStoreException.class,() -> fresh.loadWithCompanies(table,registry));
            assertTrue(refusal.getMessage().contains("empty principal registry"));
        }
    }

    @Test void companyWriterMustMatchRestoredTable(@TempDir Path root) throws Exception {
        var result = convert(companies());
        var full = result.residual().toBuilder().setPeopleState(result.people()).build();
        DiskStores.saveKernelDiskState(root,"/",full,Snapshot.Opts.defaults());
        var table = new PeopleMap(new InMemoryManager());
        var registry = new PrincipalMap(new InMemoryManager());
        var clock = new FlockClock("fixture",System::currentTimeMillis);
        PeopleIdentityGraph graph;
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            assertTrue(claim.isOpen());
            var disk = new IdentitySnapshot(root.toString(),null,null,null,null,null,null,null,List::of,table::proto);
            disk.loadWithCompanies(table,registry);
            assertThrows(DiskStoreException.class,() -> disk.peopleGraph(new PeopleMap(new InMemoryManager()),clock, TestTenants.PEOPLE));
            graph = disk.peopleGraph(table,clock, TestTenants.PEOPLE);
            assertEquals("winner",graph.pairwiseId("pair-alpha").getXid());
        }
        assertThrows(PeopleIdentityGraph.ReadFailure.class,() -> graph.companyMapping("/tenants/alpha","same"));
        assertThrows(PeopleIdentityGraph.ReadFailure.class,() -> graph.pairwiseId("pair-alpha"));
    }

    @Test void incompleteCompanyRestoreCannotServeOrOverwrite(@TempDir Path root) throws Exception {
        var result = convert(companies());
        var full = result.residual().toBuilder().setPeopleState(result.people()).build();
        try (var claim = IdentitySnapshot.claimVolume(root.toString())) {
            assertTrue(claim.isOpen());
            var table = new PeopleMap(new InMemoryManager());
            var registry = new PrincipalMap(new InMemoryManager()) {
                @Override public void putPairwiseIds(String id, PairwiseIdRow row) {
                    throw new IllegalStateException("interrupted pairwise restore");
                }
            };
            for (int i=0; i<=Snapshot.Opts.defaults().archiveCount; i++)
                DiskStores.saveKernelDiskState(root,"/",full,Snapshot.Opts.defaults());
            var before = capture(root);
            var disk = new IdentitySnapshot(root.toString(),null,null,null,null,null,null,null,List::of,table::proto);
            assertThrows(IllegalStateException.class,() -> disk.loadWithCompanies(table,registry));
            assertEquals(1,table.proto().getEntriesCount());
            assertEquals(2,registry.proto().getCompanyMappingsCount());
            assertEquals(0,registry.proto().getPairwiseIdsCount());
            assertAll(
                    () -> assertThrows(DiskStoreException.class,() -> disk.peopleGraph(table,
                            new FlockClock("fixture",System::currentTimeMillis), TestTenants.PEOPLE)),
                    () -> assertThrows(DiskStoreException.class,disk::save),
                    () -> assertThrows(DiskStoreException.class,disk::saveAfterErasure),
                    () -> assertThrows(DiskStoreException.class,disk::load),
                    () -> assertUnchanged(root,before));
        }
    }

    @Test void mappedAccountTombstoneRetainsMembershipUntilTenantErasure(@TempDir Path root) throws Exception {
        var result = convert(companies());
        var full = result.residual().toBuilder().setPeopleState(result.people()).build();
        for (boolean expiry : List.of(false,true)) {
            var dir = Files.createDirectory(root.resolve(expiry ? "expired" : "deleted"));
            try (var claim = IdentitySnapshot.claimVolume(dir.toString())) {
                assertTrue(claim.isOpen());
                DiskStores.saveKernelDiskState(dir,"/",full,Snapshot.Opts.defaults());
                var people = new PeopleMap(new InMemoryManager());
                var registry = new PrincipalMap(new InMemoryManager());
                var disk = new IdentitySnapshot(dir.toString(),null,null,null,null,null,null,null,List::of,people::proto);
                disk.loadWithCompanies(people,registry);
                var graph = disk.peopleGraph(people,new FlockClock("fixture",System::currentTimeMillis), TestTenants.PEOPLE);
                if (expiry) assertEquals(List.of("winner"),graph.ageOut(Long.MAX_VALUE));
                else graph.deleteAccount("winner");
                disk.save();
                var saved = disk.load();
                var row = saved.getPeopleState().getEntries(0);
                assertTrue(row.hasDeleted());
                assertEquals(2,row.getMembershipsCount());
                assertEquals(2,saved.getCompanyMappingsCount());
                assertEquals(2,saved.getPairwiseIdsCount());
                assertEquals(1,graph.removeTenantMemberships("/tenants/alpha"));
                disk.save();
                assertEquals(1,disk.load().getPairwiseIdsCount());
            }
        }
    }

    @Test void disabledPersonKeepsLinkWithoutAllowingSignIn(@TempDir Path root) throws Exception {
        var disabled = LIVE.toBuilder().setDisabledAtMs(12).build();
        var source = GOOD.toBuilder().setPeople(0, disabled).build();
        Path left = root.resolve("left"), right = root.resolve("right"), target = root.resolve("converted");
        for (var volume : List.of(left, right))
            DiskStores.saveKernelDiskState(volume, "/", source, Snapshot.Opts.defaults());
        var before = capture(root);
        var result = dryRun(left, right);
        assertUnchanged(root, before);
        assertEquals(1, result.people().getEntriesCount());
        var converted = result.residual().toBuilder().setPeopleState(result.people()).build();
        DiskStores.saveKernelDiskState(target, "/", converted, Snapshot.Opts.defaults());
        try (var claim = IdentitySnapshot.claimVolume(target.toString())) {
            assertTrue(claim.isOpen());
            var people = new PeopleMap(new InMemoryManager());
            var writer = new IdentitySnapshot(target.toString(), null, null, null, null,
                    null, null, null, List::of, people::proto);
            var restored = writer.load();
            assertEquals(converted, restored);
            people.putEntries(disabled.getXid(), restored.getPeopleState().getEntries(0));
            var graph = writer.peopleGraph(people, new FlockClock("restored", System::currentTimeMillis), TestTenants.PEOPLE);
            graph.setSignupsPaused(() -> false);
            graph.setFirstLoginFence(grantsAfter(0));
            assertEquals(disabled, graph.person(disabled.getXid()));
            assertEquals(disabled.getXid(), graph.xidForLink(LINK.getIdpId(), LINK.getProviderSubject()));
            var refused = assertThrows(IdentityServiceImpl.StatusException.class,
                    () -> graph.resolveOrCreate(LINK.getIdpId(), LINK.getProviderSubject()));
            assertEquals(io.grpc.Status.Code.PERMISSION_DENIED, refused.toGrpcStatus().getCode());
            assertEquals(converted, DiskStores.loadKernelDiskState(target, "/"));
            var active = graph.resolveOrCreate("apple", "active-control").person();
            assertEquals(List.of(active.getXid()), graph.ageOut(Long.MAX_VALUE));
            assertEquals(disabled, graph.person(disabled.getXid()));
            var saved = DiskStores.loadKernelDiskState(target, "/").getPeopleState();
            assertEquals(restored.getPeopleState().getEntries(0), saved.getEntriesList().stream()
                    .filter(person -> person.getXid().equals(disabled.getXid())).findFirst().orElseThrow());
        }
    }

    @Test void disabledFlagCannotMaskUnsupportedLifecycleState() {
        var disabled = LIVE.toBuilder().setDisabledAtMs(12).build();
        for (var row : List.of(disabled.toBuilder().setDeletedAtMs(13).build(),
                disabled.toBuilder().setMergedAtMs(13).build())) {
            var state = GOOD.toBuilder().setPeople(0, row).build();
            assertThrows(IllegalArgumentException.class, () -> convert(state, state));
        }
    }

    @Test void cleanRedirectRetainsOriginalCompanyOwnerAndExpiry(@TempDir Path root) throws Exception {
        var base = companies();
        var target = base.getPeople(0);
        var original = Person.newBuilder().setXid("original").setCreatedAtMs(4)
                .setMergedIntoXid(target.getXid()).setMergedAtMs(12345)
                .addAllMemberships(target.getMembershipsList()).build();
        var source = base.toBuilder().addPeople(original)
                .setPairwiseIds(0, base.getPairwiseIds(0).toBuilder().setXid(original.getXid())).build();
        Path left = root.resolve("left"), right = root.resolve("right"), output = root.resolve("converted");
        for (var volume : List.of(left, right))
            DiskStores.saveKernelDiskState(volume, "/", source, Snapshot.Opts.defaults());
        var before = capture(root);
        var result = dryRun(left, right);
        assertUnchanged(root, before);
        assertEquals(source.toBuilder().clearPeople().clearIdentityLinks().build(), result.residual());
        var saved = result.residual().toBuilder().setPeopleState(result.people()).build();
        DiskStores.saveKernelDiskState(output, "/", saved, Snapshot.Opts.defaults());
        try (var claim = IdentitySnapshot.claimVolume(output.toString())) {
            assertTrue(claim.isOpen());
            var people = new PeopleMap(new InMemoryManager());
            var companies = new PrincipalMap(new InMemoryManager());
            var writer = new IdentitySnapshot(output.toString(), null, null, null, null,
                    null, null, null, List::of, people::proto);
            assertEquals(saved, writer.loadWithCompanies(people, companies));
            var graph = writer.peopleGraph(people, new FlockClock("restored", System::currentTimeMillis), TestTenants.PEOPLE);
            assertEquals(original.getXid(), graph.pairwiseId(base.getPairwiseIds(0).getPairwiseId()).getXid());
            var redirect = graph.person(original.getXid());
            assertEquals(target.getXid(), redirect.getMergedIntoXid());
            assertEquals(original.getMergedAtMs(), redirect.getMergedAtMs());
            assertEquals(target.getXid(), graph.xidForLink(LINK.getIdpId(), LINK.getProviderSubject()));
            assertEquals(convert(base).people().getEntries(0), people.getEntries(target.getXid()));
            var refused = assertThrows(IdentityServiceImpl.StatusException.class, () -> graph.bumpGeneration(original.getXid()));
            assertEquals(io.grpc.Status.Code.PERMISSION_DENIED, refused.toGrpcStatus().getCode());
        }
    }

    @Test void rejectAmbiguousLegacyRedirects() throws Exception {
        var clean = Person.newBuilder().setXid("original").setCreatedAtMs(4)
                .setMergedAtMs(12345).setMergedIntoXid(LIVE.getXid()).build();
        var forward = GOOD.toBuilder().addPeople(clean).build();
        var reversed = GOOD.toBuilder().clearPeople().addPeople(clean).addPeople(LIVE).build();
        var accepted = convert(forward);
        assertEquals(2, accepted.people().getEntriesCount());
        assertEquals(accepted, convert(reversed));
        var device = DevicePrincipalTest.DeviceKey.generate("redirect-device");
        var credential = PersonalCredential.newBuilder().setCredentialId(device.credentialId)
                .setPublicKey(device.publicJwk).setCreatedAtMs(10).build();
        for (var bad : List.of(clean.toBuilder().clearMergedAtMs().build(),
                clean.toBuilder().addDevices(credential).build(),
                clean.toBuilder().clearMergedIntoXid().build(),
                clean.toBuilder().setMergedIntoXid("missing").build(),
                clean.toBuilder().setMergedIntoXid(clean.getXid()).build(),
                clean.toBuilder().setMergedAtMs(3).build(),
                clean.toBuilder().setMergedAtMs(Long.MAX_VALUE).build(),
                clean.toBuilder().setCreatedAtMs(LIVE.getCreatedAtMs()).build(),
                clean.toBuilder().setDisabledAtMs(5).build(),
                clean.toBuilder().setDeletedAtMs(6).build(),
                clean.toBuilder().addLinks(LINK.toBuilder().setProviderSubject("still-present")).build())) {
            var badSource = GOOD.toBuilder().addPeople(bad).build();
            assertThrows(IllegalArgumentException.class, () -> convert(badSource));
        }
        var chain = GOOD.toBuilder().addPeople(clean).addPeople(clean.toBuilder()
                .setXid("earlier").setCreatedAtMs(5).setMergedIntoXid(clean.getXid())).build();
        assertThrows(IllegalArgumentException.class, () -> convert(chain));
        var disabled = GOOD.toBuilder().setPeople(0, LIVE.toBuilder().setDisabledAtMs(20000)).addPeople(clean).build();
        assertThrows(IllegalArgumentException.class, () -> convert(disabled));
    }

    @Test void stoppedEmptyLegacySnapshotsNeedNoDeletionDisposition(@TempDir Path root) throws Exception {
        Path left = root.resolve("left"), right = root.resolve("right");
        var empty = KernelDiskState.getDefaultInstance();
        for (var volume : List.of(left, right))
            DiskStores.saveKernelDiskState(volume, "/", empty, Snapshot.Opts.defaults());
        var before = capture(root);
        var result = dryRun(left, right);
        assertUnchanged(root, before);
        assertEquals(0, result.people().getEntriesCount());
        assertEquals(empty, result.residual());
    }

    @Test void deletedPersonWithUnknownReasonRequiresExplicitDecision() throws Exception {
        var requested = legacyTombstone(false);
        var expired = legacyTombstone(true);
        // The old writer emitted identical input for two different histories.
        assertEquals(Helpers.kernelDiskStateToJson(requested), Helpers.kernelDiskStateToJson(expired));
        assertThrows(IllegalArgumentException.class, () -> convert(requested, expired));
    }

    private static KernelDiskState legacyTombstone(boolean expire) throws Exception {
        var principals = new PrincipalMap(new InMemoryManager());
        ClusterServer.restorePeople(GOOD, principals);
        var legacy = new KernelIdentityGraph(principals, () -> {}, () -> false, () -> 12345L);
        legacy.setPersonalNamespace(TestTenants.PEOPLE);
        if (expire) assertEquals(List.of(LIVE.getXid()), legacy.ageOut(100));
        else legacy.deleteAccount(LIVE.getXid());
        var row = legacy.person(LIVE.getXid());
        assertEquals(12345L, row.getDeletedAtMs());
        assertEquals(LIVE.getGeneration() + 1, row.getGeneration());
        assertEquals(0, row.getLinksCount());
        assertEquals(0, principals.proto().getIdentityLinksCount());
        return KernelDiskState.newBuilder().addPeople(row).build();
    }

    @Test void retryDeferredErasureAfterReopen(@TempDir Path root) throws Exception {
        for (var reason : List.of(DeleteReason.DELETE_REASON_USER, DeleteReason.DELETE_REASON_EXPIRED)) {
            Path disk = root.resolve(reason.name());
            var now = new java.util.concurrent.atomic.AtomicLong(100);
            var clock = new FlockClock("local", now::get);
            var birth = FlockHelpers.flockNewPersonEntry("winner", clock.now());
            var late = birth.toBuilder();
            FlockHelpers.flockAddPersonEntryLinks(late, XidLink.newBuilder().setIdpId("apple")
                    .setProviderSubject("late-subject").build(), clock.now());
            var key = DevicePrincipalTest.DeviceKey.generate("late-device");
            var device = PersonalCredential.newBuilder().setCredentialId(key.credentialId).setPublicKey(key.publicJwk)
                    .setCreatedAtMs(now.get()).setLabel("late-label").build();
            FlockHelpers.flockAddPersonEntryDevices(late, PeopleIdentityGraph.storedDevice(device), clock.now());
            // Expiry also covers credentials retained solely in removed-set history.
            boolean historyOnly = reason == DeleteReason.DELETE_REASON_EXPIRED;
            if (historyOnly) {
                FlockHelpers.flockRemovePersonEntryLinks(late, late.getLinks(0), clock.now());
                FlockHelpers.flockRemovePersonEntryDevices(late, late.getDevices(0), clock.now());
            }
            var deleted = PersonEntryErasure.delete(birth, reason, new FlockClock("ahead", () -> 86_400_000L));
            var deferred = PersonEntryErasure.mergeCopies(late.build(), deleted, clock);
            assertEquals(historyOnly ? 0 : 1, deferred.getLinksCount());
            assertEquals(historyOnly ? 0 : 1, deferred.getDevicesCount());
            var bytes = new String(deferred.toByteArray(), StandardCharsets.ISO_8859_1);
            assertTrue(bytes.contains("late-subject"));
            assertTrue(bytes.contains(key.credentialId));
            var state = KernelDiskState.newBuilder().setPeopleState(PeopleState.newBuilder().addEntries(deferred)).build();
            DiskStores.saveKernelDiskState(disk, "/", state, Snapshot.Opts.defaults());
            try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
                assertTrue(claim.isOpen());
                var people = new PeopleMap(new InMemoryManager());
                var writer = new IdentitySnapshot(disk.toString(), null, null, null, null,
                        null, null, null, List::of, people::proto);
                writer.loadWithCompanies(people, new PrincipalMap(new InMemoryManager()));
                var graph = writer.peopleGraph(people, clock, TestTenants.PEOPLE);
                var ageing = new XidAgeing(graph, 0, now::get);
                assertEquals("", graph.xidForLink("apple", "late-subject"));
                assertEquals("", graph.deviceOwner(key.credentialId).getXid());
                assertTrue(ageing.sweep().isEmpty());
                assertEquals(state, DiskStores.loadKernelDiskState(disk, "/"));
            }
            now.set(86_400_010L);
            try (var claim = IdentitySnapshot.claimVolume(disk.toString())) {
                assertTrue(claim.isOpen());
                var people = new PeopleMap(new InMemoryManager());
                var writer = new IdentitySnapshot(disk.toString(), null, null, null, null,
                        null, null, null, List::of, people::proto);
                writer.loadWithCompanies(people, new PrincipalMap(new InMemoryManager()));
                var graph = writer.peopleGraph(people, new FlockClock("restored", now::get), TestTenants.PEOPLE);
                var ageing = new XidAgeing(graph, 0, now::get);
                assertTrue(ageing.sweep().isEmpty());
                var clean = people.getEntries("winner");
                assertEquals(deleted.getDeleted(), clean.getDeleted());
                assertEquals(deleted.getGeneration(), clean.getGeneration());
                assertEquals(0, clean.getLinksCount());
                assertEquals(0, clean.getDevicesCount());
                var active = StorePath.storePath(disk, "/", "kernel_disk_state", ".snapshot");
                var saved = Snapshot.readSnapshot(active);
                assertEquals(clean, DiskStores.loadKernelDiskState(disk, "/").getPeopleState().getEntries(0));
                for (int i = 1; i <= Snapshot.Opts.defaults().archiveCount; i++)
                    assertArrayEquals(saved, Snapshot.readSnapshot(FsUtil.archiveName(active, i)));
                for (var marker : List.of("late-subject", key.credentialId, "late-label", key.publicJwk.getX())) {
                    assertFalse(new String(saved, StandardCharsets.UTF_8).contains(marker));
                    assertFalse(new String(clean.toByteArray(), StandardCharsets.ISO_8859_1).contains(marker));
                }
                var before = capture(disk);
                assertTrue(ageing.sweep().isEmpty());
                assertUnchanged(disk, before);
            }
        }
    }
}
