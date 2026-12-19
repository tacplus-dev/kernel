// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.github.tacplusdev.kernel.authz.InMemoryManager;
import com.github.tacplusdev.kernel.model.types.common.credentials.Credentials;
import com.github.tacplusdev.kernel.model.types.generated.services.Services;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.github.tacplusdev.kernel.model.types.sys.configpush.Configpush.ConfigPushAck;
import com.github.tacplusdev.kernel.model.types.sys.configpush.Configpush.ConfigPushFrame;
import com.github.tacplusdev.kernel.model.types.sys.configpush.Configpush.ConfigPushOutcome;
import com.github.tacplusdev.kernel.model.types.sys.configpush.Configpush.ConfigPushSlice;
import com.github.tacplusdev.kernel.model.types.sys.configpush.Configpush.ConfigPushSnapshot;
import com.github.tacplusdev.kernel.model.types.sys.configpush.Configpush.ConfigPushVersion;
import com.github.tacplusdev.kernel.model.types.sys.signin.Signin;
import com.github.tacplusdev.kernel.tacplusbackend.services.kernel.ConfigMap;
import com.google.protobuf.ByteString;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A tenant's sign-in settings reach kernel by push (kernel#70): the tenant's
 * own Stratum, and nobody else, pushes its {@code KernelTenantSettings} over
 * {@code configpush.ConfigPush}; kernel holds a version only above the one it
 * holds, and holds them in memory only, so a restarted kernel holds none until
 * the tenant pushes again.
 */
class TenantSettingsPushTest {

	private static final String TRUST_DOMAIN = "test.schematic.io";
	private static final String TID = "acmetid1";
	private static final String NS = "/tenants/acme";
	private static final String OTHER_TID = "betatid1";
	private static final String OTHER_NS = "/tenants/beta";
	private static final String UNREGISTERED_TID = "nobody01";
	private static final Kernel.BootstrapTenant GAMMA = Kernel.BootstrapTenant.newBuilder()
			.setName("gamma").setTid("gammatd1").build();

	private final ConfigMap configMap = new ConfigMap(new InMemoryManager());
	private final TenantRegistry registry = new TenantRegistry(configMap, () -> { });
	/** The subject the current stream authenticates as. */
	private String caller;
	private TenantSettings settings;

	@BeforeEach
	void setUp() throws Exception {
		registry.apply(entry(TID, "acme"));
		registry.apply(entry(OTHER_TID, "beta"));
		TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(GAMMA));
		settings = newKernel(true, GAMMA);
	}

	/** Kernel's TenantSettings as ClusterServer builds them: a fresh one is a kernel just started. */
	private TenantSettings newKernel(boolean registryFollowed, Kernel.BootstrapTenant... configured) {
		return new TenantSettings(configMap, registry.pushers(registryFollowed, List.of(configured)),
				TRUST_DOMAIN, () -> caller);
	}

	@Test
	void withoutARegistryTheConfiguredTenantsStratumCanPush() {
		settings = newKernel(false, GAMMA);
		assertPushAccepted(GAMMA.getTid());
		assertEquals(settings.byTid(GAMMA.getTid()), settings.byNamespace("/tenants/gamma"));
	}

	@Test
	void aConfiguredTenantCanPushUnderItsBackfilledTid() throws Exception {
		var legacy = Kernel.BootstrapTenant.newBuilder().setName("legacy").build();
		String ns = "/tenants/legacy";
		configMap.putTenants(ns, Kernel.Tenant.newBuilder().setName("legacy").build());
		configMap.putTenantConfigs(ns, Kernel.TenantConfigEntry.newBuilder().setTenantName(ns).build());
		org.junit.jupiter.api.Assertions.assertThrows(com.github.tacplusdev.kernel.model.types.sys.errors.ProtoException.class,
				() -> TenantAdminServiceImpl.seedBootstrapTenants(configMap, List.of(legacy)));
		settings = newKernel(false, GAMMA, legacy);
		assertEquals("", configMap.getTenants(ns).getTid());

		TenantIds.backfill(configMap);
		String tid = configMap.getTenants(ns).getTid();
		assertTrue(TenantIds.isWellFormed(tid));
		assertPushAccepted(tid);
		assertEquals(settings.byTid(tid), settings.byNamespace(ns));
	}

	@Test
	void withoutARegistryAnUnknownTenantCannotPush() {
		settings = newKernel(false, GAMMA);
		assertPushDenied(stratumOf(UNREGISTERED_TID));
		assertNull(settings.byTid(UNREGISTERED_TID));
	}

	@Test
	void followingARegistryAdmitsOnlyHeldTenants() {
		assertPushDenied(stratumOf(GAMMA.getTid()));
		assertNull(settings.byTid(GAMMA.getTid()));
		assertPushAccepted(TID);
	}

	@Test
	void withoutARegistryOnlyTheConfiguredTenantsOwnStratumCanPush() {
		settings = newKernel(false, GAMMA);
		assertPushDenied("spiffe://other.example/tenants/" + GAMMA.getTid() + "/services/stratum");
		assertPushDenied("spiffe://" + TRUST_DOMAIN + "/tenants/" + GAMMA.getTid() + "/services/oauth");
		assertPushDenied(stratumOf(GAMMA.getName()));
		assertNull(settings.byTid(GAMMA.getTid()));
	}

	@Test
	void deletedTidCannotPushUnderAnOldRegistryEntry() throws Exception {
		TenantIds.claim(configMap, TID, "/tenants/acme");
		TenantIds.tombstone(configMap, TID);
		settings = newKernel(false, GAMMA);
		assertPushDenied(stratumOf(TID));
		assertNull(settings.byTid(TID));
	}

	@Test
	void withoutARegistryARestoredTenantsStratumCanStillPush() {
		String tid = "restored";
		registry.restore(List.of(entry(tid, "delta")));
		settings = newKernel(false, GAMMA);
		assertPushAccepted(tid);
	}

	@Test
	void theTenantsOwnStratumPushesItsSettings() {
		Stream s = open(stratumOf(TID));
		s.send(snapshot(slice(1, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE))));

		assertNull(s.error, "the stream stays open");
		assertEquals(List.of(ack(1, ConfigPushOutcome.CONFIG_PUSH_OUTCOME_ACCEPTED)), s.acks);
		assertEquals(List.of(Signin.Provider.PROVIDER_GOOGLE),
				settings.byTid(TID).getSignin().getProvidersList());
		assertEquals(settings.byTid(TID), settings.byNamespace(NS), "the tenant's namespace reads its tid's settings");
		assertEquals(settings.byTid(TID), settings.byNamespace(NS + "/team"),
				"a sub-tenant reads its top tenant's, as its token carries that tid");
		assertNull(settings.byNamespace(OTHER_NS), "another tenant holds none of it");
	}

	@Test
	void aVersionNotAboveTheOneHeldIsStaleAndChangesNothing() {
		Stream s = open(stratumOf(TID));
		s.send(snapshot(slice(5, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE))));
		s.send(version(slice(5, TestTenants.signInSettings(Signin.Provider.PROVIDER_APPLE))));
		s.send(version(slice(3, TestTenants.signInSettings(Signin.Provider.PROVIDER_APPLE))));
		// A later snapshot replaying an older version takes nothing back either.
		s.send(snapshot(slice(4, TestTenants.signInSettings(Signin.Provider.PROVIDER_APPLE))));

		assertNull(s.error, "a stale slice leaves the stream open");
		assertEquals(List.of(
				ack(5, ConfigPushOutcome.CONFIG_PUSH_OUTCOME_ACCEPTED),
				ack(5, ConfigPushOutcome.CONFIG_PUSH_OUTCOME_STALE),
				ack(3, ConfigPushOutcome.CONFIG_PUSH_OUTCOME_STALE),
				ack(4, ConfigPushOutcome.CONFIG_PUSH_OUTCOME_STALE)), s.acks);
		assertEquals(List.of(Signin.Provider.PROVIDER_GOOGLE), settings.byTid(TID).getSignin().getProvidersList(),
				"the held version 5 stands");

		s.send(version(slice(6, TestTenants.signInSettings(Signin.Provider.PROVIDER_APPLE))));
		assertEquals(ack(6, ConfigPushOutcome.CONFIG_PUSH_OUTCOME_ACCEPTED), s.acks.get(4));
		assertEquals(List.of(Signin.Provider.PROVIDER_APPLE), settings.byTid(TID).getSignin().getProvidersList(),
				"a higher version replaces it");
	}

	@Test
	void aStaleVersionOnANewStreamChangesNothingEither() {
		open(stratumOf(TID)).send(snapshot(slice(7, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE))));

		Stream replay = open(stratumOf(TID));
		replay.send(snapshot(slice(7, TestTenants.signInSettings(Signin.Provider.PROVIDER_APPLE))));

		assertEquals(List.of(ack(7, ConfigPushOutcome.CONFIG_PUSH_OUTCOME_STALE)), replay.acks);
		assertEquals(List.of(Signin.Provider.PROVIDER_GOOGLE), settings.byTid(TID).getSignin().getProvidersList());
	}

	@Test
	void noOneButTheTenantsOwnStratumIsAdmitted() {
		for (String subject : List.of(
				// another of the tenant's own services
				"spiffe://" + TRUST_DOMAIN + "/tenants/" + TID + "/services/oauth",
				// a Stratum of a tenant the registry does not hold
				stratumOf(UNREGISTERED_TID),
				// the tenant's Stratum, in another trust domain
				"spiffe://other.example/tenants/" + TID + "/services/stratum",
				// a /system Stratum
				"spiffe://" + TRUST_DOMAIN + "/system/services/stratum",
				// a tenant named by its name, not its tid
				"spiffe://" + TRUST_DOMAIN + "/tenants/acme/services/stratum")) {
			assertPushDenied(subject);
		}
		assertNull(settings.byTid(TID), "nothing is held for the tenant");
		assertNull(settings.byTid(UNREGISTERED_TID));
	}

	@Test
	void anotherTenantsStratumSetsOnlyItsOwnSettings() {
		open(stratumOf(OTHER_TID)).send(snapshot(slice(9, TestTenants.signInSettings(Signin.Provider.PROVIDER_APPLE))));

		assertNull(settings.byNamespace(NS), "the tenant is the caller's, never a field: beta's push is beta's");
		assertNotNull(settings.byNamespace(OTHER_NS));
	}

	@Test
	void aTenantThatLeftTheRegistryIsRefused() {
		registry.remove(TID);

		Stream s = open(stratumOf(TID));
		s.send(snapshot(slice(1, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE))));

		assertEquals(Status.Code.PERMISSION_DENIED, Status.fromThrowable(s.error).getCode());
		assertNull(settings.byTid(TID));
	}

	@Test
	void aStreamOpensWithASnapshot() {
		Stream s = open(stratumOf(TID));
		s.send(version(slice(1, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE))));

		assertEquals(Status.Code.FAILED_PRECONDITION, Status.fromThrowable(s.error).getCode());
		assertNull(settings.byTid(TID));
	}

	@Test
	void settingsThatFailValidationAreRefused() {
		Stream s = open(stratumOf(TID));
		// No provider at all: signin.Tenant requires one.
		s.send(snapshot(slice(1, TestTenants.signInSettings())));

		assertEquals(Status.Code.INVALID_ARGUMENT, Status.fromThrowable(s.error).getCode());
		assertNull(settings.byTid(TID));
	}

	@Test
	void observerReportsOnlyValidatedHeldRevisionsAfterRestart() {
		Logger logger = (Logger) LoggerFactory.getLogger(TenantSettings.class);
		Level prior = logger.getLevel();
		ListAppender<ILoggingEvent> events = new ListAppender<>();
		events.start();
		logger.setLevel(Level.INFO);
		logger.addAppender(events);
		try {
			settings = newKernel(true);
			Stream stream = open(stratumOf(TID));
			assertTrue(events.list.isEmpty(), "an open stream has not delivered the snapshot");
			var pushed = slice(3, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE));
			Stream otherField = open(stratumOf(TID));
			otherField.send(snapshot(pushed.toBuilder().setSliceField(TenantSettings.SLICE_FIELD + 1).build()));
			assertEquals(Status.Code.INVALID_ARGUMENT, Status.fromThrowable(otherField.error).getCode());
			assertTrue(events.list.isEmpty(), "an unregistered slice must not signal delivery");
			assertNull(settings.byTid(TID));

			stream.send(snapshot(pushed));
			assertEquals(List.of("Sign-in settings applied tenant=" + TID + " version=3"),
					events.list.stream().map(ILoggingEvent::getFormattedMessage).toList());
			assertEquals(TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE), settings.byTid(TID));
			stream.send(version(pushed));
			stream.in.onCompleted();
			Stream resumed = open(stratumOf(TID));
			resumed.send(snapshot(pushed));
			assertEquals(1, events.list.size(), "stream closure and stale replays leave held settings unchanged");
			resumed.send(version(ConfigPushSlice.newBuilder()
					.setSliceField(TenantSettings.SLICE_FIELD).setVersion(4).setAbsent(true).build()));
			assertEquals(List.of(
					"Sign-in settings applied tenant=" + TID + " version=3",
					"Sign-in settings removed tenant=" + TID),
					events.list.stream().map(ILoggingEvent::getFormattedMessage).toList());
		} finally {
			logger.detachAppender(events);
			logger.setLevel(prior);
			events.stop();
		}
	}

	@Test
	void aRestartedKernelHoldsNoneUntilTheTenantPushesAgain() {
		open(stratumOf(TID)).send(snapshot(slice(3, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE))));
		assertNotNull(settings.byTid(TID));

		// Kernel restarts: nothing of the pushed settings is persisted.
		settings = newKernel(true, GAMMA);
		assertNull(settings.byTid(TID), "none until the tenant's snapshot arrives");
		assertNull(settings.byNamespace(NS));

		// The tenant's Stratum reconnects and sends its snapshot again, at the
		// version it holds: the new kernel takes it.
		Stream again = open(stratumOf(TID));
		again.send(snapshot(slice(3, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE))));
		assertEquals(List.of(ack(3, ConfigPushOutcome.CONFIG_PUSH_OUTCOME_ACCEPTED)), again.acks);
		assertNotNull(settings.byTid(TID));
	}

	@Test
	void anAbsentSliceDropsTheSettings() {
		Stream s = open(stratumOf(TID));
		s.send(snapshot(slice(1, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE))));
		s.send(version(ConfigPushSlice.newBuilder()
				.setSliceField(TenantSettings.SLICE_FIELD).setVersion(2).setAbsent(true).build()));

		assertEquals(ack(2, ConfigPushOutcome.CONFIG_PUSH_OUTCOME_ACCEPTED), s.acks.get(1));
		assertNull(settings.byTid(TID), "the tenant no longer holds settings: kernel holds none");
	}

	// ------------------------------------------------------------------
	// Harness
	// ------------------------------------------------------------------

	private void assertPushAccepted(String tid) {
		var value = TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE);
		Stream s = open(stratumOf(tid));
		s.send(snapshot(slice(1, value)));
		assertNull(s.error);
		assertEquals(List.of(ack(1, ConfigPushOutcome.CONFIG_PUSH_OUTCOME_ACCEPTED)), s.acks);
		assertEquals(value, settings.byTid(tid));
	}

	private void assertPushDenied(String subject) {
		Stream s = open(subject);
		s.send(snapshot(slice(1, TestTenants.signInSettings(Signin.Provider.PROVIDER_GOOGLE))));
		assertNotNull(s.error, subject);
		assertEquals(Status.Code.PERMISSION_DENIED, Status.fromThrowable(s.error).getCode(), subject);
		assertTrue(s.acks.isEmpty(), subject);
	}

	private static String stratumOf(String tid) {
		return "spiffe://" + TRUST_DOMAIN + "/tenants/" + tid + "/services/stratum";
	}

	private static Kernel.TenantRegistryEntry entry(String tid, String name) {
		return Kernel.TenantRegistryEntry.newBuilder()
				.setTid(tid)
				.setName(name)
				.setKubernetesNamespace("tac-dev-" + tid)
				.addServices(Kernel.TenantRegistryService.newBuilder()
						.setName("stratum")
						.setKubernetesServiceAccount("stratum")
						.addAuthorizedServices(Services.ServiceName.SERVICE_NAME_OPA))
				.setVersion(1)
				.setStatus(Kernel.TenantStatus.TENANT_STATUS_ACTIVE)
				.build();
	}

	private static ConfigPushSlice slice(long version, Credentials.KernelTenantSettings value) {
		return ConfigPushSlice.newBuilder()
				.setSliceField(TenantSettings.SLICE_FIELD)
				.setVersion(version)
				.setValue(ByteString.copyFrom(value.toByteArray()))
				.build();
	}

	private static ConfigPushFrame snapshot(ConfigPushSlice slice) {
		return ConfigPushFrame.newBuilder().setSnapshot(ConfigPushSnapshot.newBuilder().addSlices(slice)).build();
	}

	private static ConfigPushFrame version(ConfigPushSlice slice) {
		return ConfigPushFrame.newBuilder().setVersion(ConfigPushVersion.newBuilder().setSlice(slice)).build();
	}

	private static ConfigPushAck ack(long version, ConfigPushOutcome outcome) {
		return ConfigPushAck.newBuilder()
				.setSliceField(TenantSettings.SLICE_FIELD).setVersion(version).setOutcome(outcome).build();
	}

	/** Opens a push stream as {@code subject}. */
	private Stream open(String subject) {
		caller = subject;
		Stream s = new Stream();
		s.in = settings.receiver().push(s);
		return s;
	}

	/** One push stream: what the publisher sends in, and what kernel answers. */
	private static final class Stream implements StreamObserver<ConfigPushAck> {
		final List<ConfigPushAck> acks = new ArrayList<>();
		final AtomicInteger completed = new AtomicInteger();
		Throwable error;
		StreamObserver<ConfigPushFrame> in;

		void send(ConfigPushFrame frame) {
			in.onNext(frame);
		}

		@Override
		public void onNext(ConfigPushAck ack) {
			acks.add(ack);
		}

		@Override
		public void onError(Throwable t) {
			error = t;
		}

		@Override
		public void onCompleted() {
			completed.incrementAndGet();
		}
	}

	@Test
	void createdTenantAcceptsOnlyItsOwnStratumAndRetiresItsId() {
		var admin = new TenantAdminServiceImpl(configMap, () -> TRUST_DOMAIN, () -> {}, TestTenants.TYPES);
		String ns = "/tenants/delta";
		var request = Kernel.CreateTenantRequest.newBuilder().setTenantType(TestTenants.TYPE).setTenantNamespace(ns).build();
		var first = admin.createTenant(TestTenants.provisioner(), request);
		settings = newKernel(false);
		assertPushAccepted(first.getTid());
		assertPushDenied(stratumOf("delta"));
		admin.deleteTenant(TestTenants.rootCaller(), Kernel.DeleteTenantRequest.newBuilder().setTenantNamespace(ns).build());
		settings = newKernel(false);
		assertPushDenied(stratumOf(first.getTid()));
		var next = admin.createTenant(TestTenants.provisioner(), request);
		assertPushDenied(stratumOf(first.getTid()));
		assertPushAccepted(next.getTid());
	}
}
