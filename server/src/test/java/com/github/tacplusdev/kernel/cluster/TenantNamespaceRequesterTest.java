// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.chassis.diskstore.DiskStoreException;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.stores.DiskStores;
import com.github.tacplusdev.kernel.model.chassis.httpclient.TypedClient;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel.TenantNamespacePhase;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * kernel#135: the requester's durable steps against a fake Kubernetes API that
 * holds TenantNamespaces the way deploymentproxy's CRD does. A restart is a new
 * snapshot and requester on the same volume.
 */
class TenantNamespaceRequesterTest {

    private static final String FLEET = "fleet-a";
    private static final String DEPLOYMENT = "prod";
    private static final String TID = "abcd1234";
    private static final String CHILD = "tac-prod-abcd1234";

    @TempDir
    Path dir;

    private FakeApi api;

    @BeforeEach
    void start() throws IOException {
        api = new FakeApi();
    }

    @AfterEach
    void stop() {
        api.close();
    }

    private IdentitySnapshot open() {
        var snapshot = new IdentitySnapshot(dir.toString(), null, null, null, null, null, null, null);
        snapshot.load();
        return snapshot;
    }

    private TenantNamespaceRequester requester(IdentitySnapshot snapshot) {
        return requester(snapshot, FLEET, DEPLOYMENT);
    }

    private TenantNamespaceRequester requester(IdentitySnapshot snapshot, String fleet, String deployment) {
        return new TenantNamespaceRequester(snapshot, api.uri(), () -> "kernel-sa-token", client(), fleet, deployment);
    }

    /** A client for the plain-HTTP fake API: the typed client needs some root even then. */
    private static TypedClient client() {
        return new TypedClient(KubernetesApiClient.config(
                TestPki.Ca.create("unused-ca").pem().getBytes(StandardCharsets.US_ASCII)));
    }

    /** A restart: everything in memory is gone, the volume is reopened. */
    private TenantNamespaceRequester restart() {
        return requester(open());
    }

    private Kernel.TenantNamespaceRequest onDisk() {
        return open().tenantNamespaceRequests().get(TID);
    }

    @Test
    void createsWaitsForReadyAndPinsTheChild() {
        var requester = requester(open());

        var first = requester.reconcile(TID);
        assertFalse(first.ready());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_REQUESTED, first.request().getPhase());
        JsonObject created = api.posts.get(0);
        assertEquals(TID, created.getAsJsonObject("metadata").get("name").getAsString());
        assertEquals(FLEET, created.getAsJsonObject("metadata").get("namespace").getAsString());
        assertEquals(TID, created.getAsJsonObject("spec").get("tid").getAsString());
        assertEquals(first.request().getRequestToken(), created.getAsJsonObject("metadata")
                .getAsJsonObject("annotations").get(TenantNamespaceRequester.TOKEN_ANNOTATION).getAsString());
        assertEquals(List.of("Bearer kernel-sa-token"), api.authorizations.stream().distinct().toList());
        assertEquals(api.uid(TID), onDisk().getRequestUid());

        api.ready(TID, CHILD, "child-uid-1");
        var second = requester.reconcile(TID);
        assertTrue(second.ready(), second.detail());
        var pinned = onDisk();
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_READY, pinned.getPhase());
        assertEquals(CHILD, pinned.getChildNamespace());
        assertEquals("child-uid-1", pinned.getChildNamespaceUid());
        assertEquals(1, api.posts.size());
    }

    @Test
    void generatedViewRedactsTheOwnershipTokenWithoutChangingTheRequest() {
        var request = requester(open()).reconcile(TID).request();
        var token = request.getRequestToken();
        assertFalse(token.isEmpty());
        var view = Helpers.redactTenantNamespaceRequest(request);
        assertEquals("REDACTED", view.getRequestToken());
        assertTrue(view.getRequestTokenRedacted());
        assertEquals(TID, view.getTid());
        assertEquals(token, request.getRequestToken());
        assertFalse(request.getRequestTokenRedacted());
    }

    @Test
    void intentIsDurableBeforeTheCreateAndResumesAfterRestart() {
        api.createStatus = 403;
        var refused = requester(open()).reconcile(TID);
        assertFalse(refused.ready());
        assertTrue(refused.detail().contains("HTTP 403"), refused.detail());
        var intent = onDisk();
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_INTENDED, intent.getPhase());
        assertFalse(intent.getRequestToken().isEmpty());
        assertTrue(api.objects.isEmpty());

        api.createStatus = 0;
        var resumed = restart().resume().get(TID);
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_REQUESTED, resumed.request().getPhase());
        assertEquals(intent.getRequestToken(), api.token(TID));
    }

    @Test
    void createWhoseReplyWasLostIsRecognisedAfterRestart() {
        api.loseCreateReply = true;
        var lost = requester(open()).reconcile(TID);
        assertFalse(lost.ready());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_INTENDED, onDisk().getPhase());
        String uid = api.uid(TID);

        api.loseCreateReply = false;
        var resumed = restart().resume().get(TID);
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_REQUESTED, resumed.request().getPhase());
        assertEquals(uid, onDisk().getRequestUid());
        assertEquals(1, api.posts.size());
    }

    @Test
    void anotherObjectOfTheSameNameIsNeverAdopted() {
        api.put(TID, "someone-else", "foreign-uid");
        api.ready(TID, CHILD, "foreign-child");
        var requester = requester(open());

        var refused = requester.reconcile(TID);
        assertFalse(refused.ready());
        assertTrue(refused.detail().contains("not created by this request"), refused.detail());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_INTENDED, onDisk().getPhase());
        assertEquals(0, api.posts.size());

        api.objects.remove(TID);
        var created = restart().resume().get(TID);
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_REQUESTED, created.request().getPhase());
        assertNotEquals("foreign-uid", created.request().getRequestUid());
    }

    @Test
    void startupAdvancesPendingRequestWithoutAnotherCreate() throws Exception {
        requester(open()).reconcile(TID);
        api.ready(TID, CHILD, "child-uid-1");
        var config = new ConfigMap(new InMemoryManager());
        TenantIds.claim(config, TID, "/tenants/acme");
        config.putTenants("/tenants/acme", Kernel.Tenant.newBuilder().setName("acme").setTid(TID)
                .setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE).build());

        TenantNamespaceScheduler.runPass(config, restart()::reconcile, () -> false);
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_READY, onDisk().getPhase());
        assertEquals(1, api.posts.size());
    }

    @Test
    void resumesFromRequestedAfterRestart() {
        requester(open()).reconcile(TID);
        api.ready(TID, CHILD, "child-uid-1");

        var resumed = restart().resume().get(TID);
        assertTrue(resumed.ready(), resumed.detail());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_READY, onDisk().getPhase());
        assertEquals(1, api.posts.size());
    }

    @Test
    void resumesFromReadyAfterRestartWithoutWriting() {
        requester(open()).reconcile(TID);
        api.ready(TID, CHILD, "child-uid-1");
        requester(open()).reconcile(TID);

        var snapshot = open();
        var resumed = requester(snapshot).resume().get(TID);
        assertTrue(resumed.ready(), resumed.detail());
        assertEquals(0, snapshot.committedWrites());
        assertEquals(1, api.posts.size());
    }

    @Test
    void readyThatDropsIsNotReadyButKeepsThePin() {
        var requester = requester(open());
        requester.reconcile(TID);
        api.ready(TID, CHILD, "child-uid-1");
        requester.reconcile(TID);

        api.notReady(TID, "ProvisionerMismatch");
        var dropped = requester.reconcile(TID);
        assertFalse(dropped.ready());
        assertTrue(dropped.detail().contains("ProvisionerMismatch"), dropped.detail());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_READY, onDisk().getPhase());
        assertEquals("child-uid-1", onDisk().getChildNamespaceUid());
    }

    @Test
    void deletedRequestFailsAndIsNeverAskedForAgain() {
        var requester = requester(open());
        requester.reconcile(TID);
        api.objects.remove(TID);

        var gone = requester.reconcile(TID);
        assertFalse(gone.ready());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED, onDisk().getPhase());

        var again = restart().reconcile(TID);
        assertFalse(again.ready());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED, again.request().getPhase());
        assertEquals(1, api.posts.size());
        assertTrue(api.objects.isEmpty());
    }

    @Test
    void replacedRequestFailsEvenWithTheSameToken() {
        var requester = requester(open());
        requester.reconcile(TID);
        api.ready(TID, CHILD, "child-uid-1");
        requester.reconcile(TID);

        api.put(TID, api.token(TID), "replacement-uid");
        api.ready(TID, CHILD, "child-uid-2");
        assertFalse(requester.reconcile(TID).ready());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED, onDisk().getPhase());
    }

    @Test
    void readyChildWithAnotherUidFails() {
        var requester = requester(open());
        requester.reconcile(TID);
        api.ready(TID, CHILD, "child-uid-1");
        requester.reconcile(TID);

        api.ready(TID, CHILD, "child-uid-2");
        assertFalse(requester.reconcile(TID).ready());
        var failed = onDisk();
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED, failed.getPhase());
        assertEquals("child-uid-1", failed.getChildNamespaceUid());
    }

    @Test
    void readyForAnotherNamespaceFails() {
        var requester = requester(open());
        requester.reconcile(TID);
        api.ready(TID, "tac-other-abcd1234", "child-uid-1");

        assertFalse(requester.reconcile(TID).ready());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED, onDisk().getPhase());
    }

    @Test
    void readyWithoutNamespaceUidOrForAnOldGenerationIsNotReady() {
        var requester = requester(open());
        requester.reconcile(TID);

        api.ready(TID, CHILD, "");
        assertFalse(requester.reconcile(TID).ready());
        api.ready(TID, CHILD, "child-uid-1");
        api.objects.get(TID).getAsJsonObject("metadata").addProperty("generation", 2);
        assertFalse(requester.reconcile(TID).ready());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_REQUESTED, onDisk().getPhase());
    }

    @Test
    void unavailableApiChangesNothingDurable() {
        var requester = requester(open());
        requester.reconcile(TID);
        var before = onDisk();

        api.getStatus = 503;
        var unavailable = requester.reconcile(TID);
        assertFalse(unavailable.ready());
        assertTrue(unavailable.detail().contains("HTTP 503"), unavailable.detail());
        assertEquals(before, onDisk());
    }

    @Test
    void noKubernetesCallWhenTheIntentDoesNotLand() throws IOException {
        var snapshot = open();
        var requester = requester(snapshot);
        // A regular file where the namespace directory has to go: the write fails.
        Files.writeString(dir.resolve("_root"), "not a directory");

        assertThrows(DiskStoreException.class, () -> requester.reconcile(TID));
        assertEquals(0, api.calls.size());
        assertTrue(snapshot.tenantNamespaceRequests().isEmpty());
    }

    @Test
    void saveBeforeLoadKeepsPersistedRequests() {
        requester(open()).reconcile(TID);
        var before = onDisk();
        new IdentitySnapshot(dir.toString(), null, null, null, null, null, null, null).save();
        assertEquals(before, onDisk());
    }

    @Test
    void erasureWriteCarriesRequests() {
        requester(open()).reconcile(TID);
        var before = onDisk();
        open().saveAfterErasure();
        assertEquals(before, onDisk());
    }

    @Test
    void notFoundForAnUnservedResourceIsNotAbsence() {
        var requester = requester(open());
        requester.reconcile(TID);
        var pinned = onDisk();

        api.unserved = true;
        var unserved = requester.reconcile(TID);
        assertFalse(unserved.ready());
        assertTrue(unserved.detail().contains("HTTP 404"), unserved.detail());
        assertEquals(pinned, onDisk());

        api.objects.clear();
        api.posts.clear();
        var other = "efgh5678";
        requester.reconcile(other);
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_INTENDED, open().tenantNamespaceRequests().get(other).getPhase());
        assertEquals(0, api.posts.size());
    }

    @Test
    void anotherFleetOrDeploymentLeavesRecordedRequestsAlone() {
        requester(open()).reconcile(TID);
        var recorded = onDisk();
        api.calls.clear();

        var otherDeployment = requester(open(), FLEET, "staging").resume().get(TID);
        var otherFleet = requester(open(), "fleet-b", DEPLOYMENT).reconcile(TID);
        assertFalse(otherDeployment.ready());
        assertFalse(otherFleet.ready());
        assertEquals(recorded, onDisk());
        assertEquals(0, api.calls.size());
    }

    @Test
    void apiServerWithAPathIsRefused() {
        var snapshot = open();
        assertThrows(IllegalArgumentException.class, () -> new TenantNamespaceRequester(snapshot,
                URI.create("https://proxy.example/k8s"), () -> "t", client(), FLEET, DEPLOYMENT));
    }

    @Test
    void objectMadeBetweenReadAndCreateIsNeverAdopted() {
        api.foreignOnCreate = true;
        var raced = requester(open()).reconcile(TID);
        assertFalse(raced.ready());
        assertTrue(raced.detail().contains("not created by this request"), raced.detail());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_INTENDED, onDisk().getPhase());
    }

    @Test
    void objectBeingDeletedIsAwaitedBeforeItIsPinnedAndFailsAfter() {
        api.loseCreateReply = true;
        var requester = requester(open());
        requester.reconcile(TID);
        api.loseCreateReply = false;
        api.objects.get(TID).getAsJsonObject("metadata").addProperty("deletionTimestamp", "2026-12-17T00:00:00Z");
        assertFalse(requester.reconcile(TID).ready());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_INTENDED, onDisk().getPhase());

        api.objects.get(TID).getAsJsonObject("metadata").remove("deletionTimestamp");
        requester.reconcile(TID);
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_REQUESTED, onDisk().getPhase());
        api.objects.get(TID).getAsJsonObject("metadata").addProperty("deletionTimestamp", "2026-12-17T00:00:00Z");
        assertFalse(requester.reconcile(TID).ready());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED, onDisk().getPhase());
    }

    @Test
    void readyRequestThatNamesAnotherNamespaceFails() {
        var requester = requester(open());
        requester.reconcile(TID);
        api.ready(TID, CHILD, "child-uid-1");
        requester.reconcile(TID);

        api.ready(TID, "tac-prod-other123", "child-uid-1");
        assertFalse(requester.reconcile(TID).ready());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED, onDisk().getPhase());
    }

    @Test
    void failureFromAnOversizedStatusIsStillDurable() {
        var requester = requester(open());
        requester.reconcile(TID);
        api.ready(TID, "x".repeat(600), "child-uid-1");

        assertFalse(requester.reconcile(TID).ready());
        var failed = onDisk();
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED, failed.getPhase());
        assertFalse(failed.getFailure().contains("xxx"), failed.getFailure());
    }

    @Test
    void answerThatIsNotTheTenantNamespaceChangesNothingDurable() {
        var requester = requester(open());
        requester.reconcile(TID);
        var pinned = onDisk();

        api.bogusBody = "{\"kind\":\"Status\",\"metadata\":{}}";
        var bogus = requester.reconcile(TID);
        assertFalse(bogus.ready());
        assertTrue(bogus.detail().contains("no TenantNamespace"), bogus.detail());
        assertEquals(pinned, onDisk());
    }

    @Test
    void conflictWhoseObjectIsGoneStaysIntended() {
        api.conflictWithoutObject = true;
        var gone = requester(open()).reconcile(TID);
        assertFalse(gone.ready());
        assertTrue(gone.detail().contains("created and deleted meanwhile"), gone.detail());
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_INTENDED, onDisk().getPhase());
    }

    @Test
    void writesThatMoveBackOrChangeAPinAreRefused() {
        var requester = requester(open());
        requester.reconcile(TID);
        api.ready(TID, CHILD, "child-uid-1");
        requester.reconcile(TID);
        var ready = onDisk();
        var snapshot = open();

        var back = ready.toBuilder().setPhase(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_REQUESTED)
                .clearChildNamespace().clearChildNamespaceUid().build();
        assertThrows(DiskStoreException.class, () -> snapshot.putTenantNamespaceRequest(back));
        var otherToken = ready.toBuilder().setRequestToken("other").build();
        assertThrows(DiskStoreException.class, () -> snapshot.putTenantNamespaceRequest(otherToken));
        var otherChild = ready.toBuilder().setChildNamespaceUid("child-uid-2").build();
        assertThrows(DiskStoreException.class, () -> snapshot.putTenantNamespaceRequest(otherChild));
        var malformed = ready.toBuilder().setPhase(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED).build();
        assertThrows(DiskStoreException.class, () -> snapshot.putTenantNamespaceRequest(malformed));
        assertEquals(ready, onDisk());
    }

    @Test
    void unreadableTokenChangesNothingDurable() {
        var requester = requester(open());
        requester.reconcile(TID);
        var before = onDisk();
        api.calls.clear();

        var noToken = new TenantNamespaceRequester(open(), api.uri(), () -> {
            throw new IllegalStateException("token file missing");
        }, client(), FLEET, DEPLOYMENT).resume().get(TID);
        assertFalse(noToken.ready());
        assertTrue(noToken.detail().contains("token file missing"), noToken.detail());
        assertEquals(before, onDisk());
        assertEquals(0, api.calls.size());
    }

    @Test
    void bareNotFoundIsNotAbsence() {
        // A 404 without a Status body (a proxy, or an API server path that is not served).
        var requester = requester(open());
        requester.reconcile(TID);
        var pinned = onDisk();

        api.bareNotFound = true;
        var bare = requester.reconcile(TID);
        assertFalse(bare.ready());
        assertTrue(bare.detail().contains("HTTP 404"), bare.detail());
        assertEquals(pinned, onDisk());
    }

    @Test
    void eachStepAsksOnce() {
        // No retry inside a step: the caller's next step is the retry, and a step holds the lock.
        var requester = requester(open());
        requester.reconcile(TID);
        api.calls.clear();

        api.getStatus = 503;
        assertFalse(requester.reconcile(TID).ready());
        assertEquals(1, api.calls.size(), api.calls.toString());
    }

    @Test
    void duplicateOrMalformedRequestsRefuseToLoad() {
        var row = Kernel.TenantNamespaceRequest.newBuilder().setTid(TID).setRequestToken("token")
                .setFleetNamespace(FLEET).setDeployment(DEPLOYMENT)
                .setPhase(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_INTENDED).build();
        var duplicate = Kernel.KernelDiskState.newBuilder().addTenantNamespaceRequests(row)
                .addTenantNamespaceRequests(row).build();
        DiskStores.saveKernelDiskState(dir, "/", duplicate, Snapshot.Opts.defaults());
        assertThrows(DiskStoreException.class, this::open);

        var readyWithoutChild = row.toBuilder().setPhase(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_READY)
                .setRequestUid("uid").build();
        var failedWithoutWhy = row.toBuilder().setPhase(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_FAILED).build();
        var noPhase = row.toBuilder().setPhase(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_UNSPECIFIED).build();
        var intendedWithUid = row.toBuilder().setRequestUid("uid").build();
        var badTid = row.toBuilder().setTid("ABCD1234").build();
        for (var bad : List.of(readyWithoutChild, failedWithoutWhy, noPhase, intendedWithUid, badTid)) {
            DiskStores.saveKernelDiskState(dir, "/", Kernel.KernelDiskState.newBuilder()
                    .addTenantNamespaceRequests(bad).build(), Snapshot.Opts.defaults());
            assertThrows(DiskStoreException.class, this::open, bad.toString());
        }
    }

    @Test
    void requestsSurviveOtherSnapshotWrites() {
        requester(open()).reconcile(TID);
        var snapshot = open();
        snapshot.save();
        assertEquals(TenantNamespacePhase.TENANT_NAMESPACE_PHASE_REQUESTED, onDisk().getPhase());
    }

    /** The TenantNamespace collection of one fleet namespace, as the API server serves it. */
    private static final class FakeApi implements AutoCloseable {
        private static final String PATH = "/apis/deploymentproxy.tacplus.dev/v1/namespaces/" + FLEET + "/tenantnamespaces";

        final Map<String, JsonObject> objects = new ConcurrentHashMap<>();
        final List<JsonObject> posts = new CopyOnWriteArrayList<>();
        final List<String> calls = new CopyOnWriteArrayList<>();
        final List<String> authorizations = new CopyOnWriteArrayList<>();
        volatile int createStatus;
        volatile int getStatus;
        volatile boolean loseCreateReply;
        volatile boolean unserved;
        volatile boolean bareNotFound;
        volatile boolean foreignOnCreate;
        volatile boolean conflictWithoutObject;
        volatile String bogusBody;
        private final HttpServer server;

        FakeApi() throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", this::handle);
            server.start();
        }

        URI uri() {
            return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
        }

        String uid(String name) {
            return objects.get(name).getAsJsonObject("metadata").get("uid").getAsString();
        }

        String token(String name) {
            return objects.get(name).getAsJsonObject("metadata").getAsJsonObject("annotations")
                    .get(TenantNamespaceRequester.TOKEN_ANNOTATION).getAsString();
        }

        void put(String name, String token, String uid) {
            var obj = JsonParser.parseString("""
                    {"apiVersion": "deploymentproxy.tacplus.dev/v1", "kind": "TenantNamespace",
                     "metadata": {"annotations": {}}, "spec": {}}
                    """).getAsJsonObject();
            var metadata = obj.getAsJsonObject("metadata");
            metadata.addProperty("name", name);
            metadata.addProperty("namespace", FLEET);
            metadata.addProperty("uid", uid);
            metadata.addProperty("generation", 1);
            metadata.getAsJsonObject("annotations").addProperty(TenantNamespaceRequester.TOKEN_ANNOTATION, token);
            obj.getAsJsonObject("spec").addProperty("tid", name);
            objects.put(name, obj);
        }

        void ready(String name, String child, String childUid) {
            setStatus(name, "True", "Ready", child, childUid);
        }

        void notReady(String name, String reason) {
            var status = objects.get(name).getAsJsonObject("status");
            setStatus(name, "False", reason, status.get("namespace").getAsString(),
                    status.get("namespaceUID").getAsString());
        }

        private void setStatus(String name, String state, String reason, String child, String childUid) {
            var obj = objects.get(name);
            var condition = new JsonObject();
            condition.addProperty("type", "Ready");
            condition.addProperty("status", state);
            condition.addProperty("reason", reason);
            condition.addProperty("message", reason);
            condition.addProperty("observedGeneration", 1);
            var conditions = new JsonArray();
            conditions.add(condition);
            var status = new JsonObject();
            status.addProperty("namespace", child);
            if (!childUid.isEmpty()) {
                status.addProperty("namespaceUID", childUid);
            }
            status.add("conditions", conditions);
            obj.add("status", status);
        }

        private void handle(HttpExchange exchange) throws IOException {
            try (exchange) {
                String path = exchange.getRequestURI().getPath();
                calls.add(exchange.getRequestMethod() + " " + path);
                authorizations.add(exchange.getRequestHeaders().getFirst("Authorization"));
                if (exchange.getRequestMethod().equals("POST") && path.equals(PATH)) {
                    var body = JsonParser.parseString(new String(exchange.getRequestBody().readAllBytes(),
                            StandardCharsets.UTF_8)).getAsJsonObject();
                    posts.add(body);
                    if (createStatus != 0) {
                        send(exchange, createStatus, "{\"kind\":\"Status\",\"code\":" + createStatus + "}");
                        return;
                    }
                    var metadata = body.getAsJsonObject("metadata");
                    String name = metadata.get("name").getAsString();
                    if (conflictWithoutObject) {
                        send(exchange, 409, "{\"kind\":\"Status\",\"reason\":\"AlreadyExists\"}");
                        return;
                    }
                    if (foreignOnCreate) {
                        put(name, "someone-else", "foreign-uid");
                    }
                    if (objects.containsKey(name)) {
                        send(exchange, 409, "{\"kind\":\"Status\",\"reason\":\"AlreadyExists\"}");
                        return;
                    }
                    metadata.addProperty("uid", UUID.randomUUID().toString());
                    metadata.addProperty("generation", 1);
                    objects.put(name, body);
                    if (loseCreateReply) {
                        send(exchange, 504, "{\"kind\":\"Status\",\"reason\":\"Timeout\"}");
                        return;
                    }
                    send(exchange, 201, body.toString());
                } else if (exchange.getRequestMethod().equals("GET") && path.startsWith(PATH + "/")) {
                    if (getStatus != 0) {
                        send(exchange, getStatus, "{\"kind\":\"Status\",\"code\":" + getStatus + "}");
                        return;
                    }
                    if (bogusBody != null) {
                        send(exchange, 200, bogusBody);
                        return;
                    }
                    if (bareNotFound) {
                        byte[] bytes = "404 page not found\n".getBytes(StandardCharsets.UTF_8);
                        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
                        exchange.sendResponseHeaders(404, bytes.length);
                        exchange.getResponseBody().write(bytes);
                        return;
                    }
                    if (unserved) {
                        send(exchange, 404, "{\"kind\":\"Status\",\"status\":\"Failure\",\"message\":"
                                + "\"the server could not find the requested resource\",\"reason\":\"NotFound\","
                                + "\"details\":{},\"code\":404}");
                        return;
                    }
                    String name = path.substring(PATH.length() + 1);
                    var obj = objects.get(name);
                    if (obj == null) {
                        send(exchange, 404, "{\"kind\":\"Status\",\"status\":\"Failure\",\"reason\":\"NotFound\","
                                + "\"details\":{\"name\":\"" + name + "\",\"group\":\"deploymentproxy.tacplus.dev\","
                                + "\"kind\":\"tenantnamespaces\"},\"code\":404}");
                    } else {
                        send(exchange, 200, obj.toString());
                    }
                } else {
                    send(exchange, 405, "{}");
                }
            }
        }

        private static void send(HttpExchange exchange, int code, String body) throws IOException {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(code, bytes.length);
            exchange.getResponseBody().write(bytes);
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}
