package com.github.tacplusdev.kernel.codegen;

import com.github.tacplusdev.kernel.codegen.model.AccessPolicy;
import com.github.tacplusdev.kernel.codegen.model.FileDescriptor;
import com.github.tacplusdev.kernel.codegen.model.MessageDescriptor;
import com.github.tacplusdev.kernel.codegen.model.ServiceDescriptor;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Access policies for state roots declared in tacplus's own infra protos.
 *
 * <p>tacplus computes a policy for every {@code (spec.service_state)} message it
 * finds, but {@code ComputeSecurityPolicies} skips any file for which
 * {@code IsInfraProto} is true (tacplus {@code pkg/internal/proto/libs_protos.go}).
 * A state root declared in {@code sys/} therefore never appears in
 * codegen-config.json's {@code securityPolicies}, no matter how it is annotated —
 * it is a structural property of where the message lives, not a missing
 * annotation. Kernel still generates a backend state server for such a root, and
 * that server needs a policy like any other, so the policy is declared here.
 *
 * <p>These entries are merged into the policy list before generation, so they
 * reach both the graph key each generated server carries and the
 * {@code GRAPH_POLICIES} map the generated SecurityAuthenticator enforces against.
 * Declaring one here is the narrow alternative to the old fallback, which emitted
 * {@code NO_POLICY_GRAPH} and left every RPC on the root unauthenticated.
 */
public final class InfraStatePolicies {

	/**
	 * Every service reads {@code grpcconfig.ServiceConfigState} at boot. Kernel
	 * installs it in-process. Marking its config field with
	 * {@code (spec.deployment_config) = true} removes kernel's network write grant.
	 */
	private static AccessPolicy serviceConfigPolicy(MessageDescriptor state) {
		var config = state.getFields().stream().filter(field -> "config".equals(field.getName()))
				.findFirst().orElseThrow(() -> new IllegalStateException("Missing grpcconfig.ServiceConfigState.config"));
		var deploymentConfig = config.getAnnotations().get("deployment_config");
		List<String> writers = deploymentConfig != null && deploymentConfig.getBoolValue()
				? List.of() : List.of("service:kernel");
		return new AccessPolicy(state.getName(), "grpcconfig", writers, List.of("*"), List.of(),
				Map.of(), List.of(), false, false);
	}

	// ServiceHealth is the sys contract's health root (sys/servicehealth.proto,
	// routing label kernel): every service writes its own instances into it
	// (the generated server keys writes by the caller's instance, so one
	// service cannot write another's entry) and every service may read it.
	// It used to be kernel.ServiceHealth, declared in kernel.proto, where
	// tacplus computed this same policy; as a sys root it is declared here.
	private static final AccessPolicy SERVICE_HEALTH = new AccessPolicy(
			"ServiceHealth", "servicehealth",
			List.of("*"), List.of("*"), List.of(),
			Map.of(), List.of(), false, false);

	/** The fleet's record of deleted tenants (sys/tenantdeletion.proto, kernel#75). */
	private static final String TENANT_DELETIONS_PACKAGE = "tenantdeletion";
	private static final String TENANT_DELETIONS = "TenantDeletions";
	private static final String TENANT_DELETIONS_GRAPH = TENANT_DELETIONS_PACKAGE + "." + TENANT_DELETIONS;
	/** The state service tacplus generates for it, carrying the callers it resolved. */
	private static final String TENANT_DELETIONS_STATE_SERVICE = TENANT_DELETIONS + "StateService";

	private InfraStatePolicies() {
	}

	/**
	 * Returns {@code computed} plus every infra-proto policy it does not already
	 * carry. A computed policy always wins: if tacplus ever starts emitting one of
	 * these, the declaration here goes quietly unused rather than overriding it.
	 *
	 * <p>{@code tenantdeletion.TenantDeletions} is written by kernel alone, which
	 * tombstones the tids it records, and read by the services {@link #tenantDeletionReaders} found.
	 */
	static List<AccessPolicy> merge(List<AccessPolicy> computed, ProtoDescriptorParser parser) {
		AccessPolicy tenantDeletions = new AccessPolicy(
				TENANT_DELETIONS, TENANT_DELETIONS_PACKAGE,
				List.of("service:kernel"), tenantDeletionReaders(parser), List.of(),
				Map.of(), List.of(), false, false);
		List<AccessPolicy> merged = new ArrayList<>(computed);
		List<AccessPolicy> infraPolicies = new ArrayList<>();
		var serviceConfig = parser.findMessage("grpcconfig", "ServiceConfigState");
		if (serviceConfig != null) {
			infraPolicies.add(serviceConfigPolicy(serviceConfig));
		}
		infraPolicies.add(SERVICE_HEALTH);
		infraPolicies.add(tenantDeletions);
		for (AccessPolicy infra : infraPolicies) {
			boolean present = computed.stream()
					.anyMatch(p -> infra.graphKey().equals(p.graphKey()));
			if (!present) {
				merged.add(infra);
			}
		}
		return List.copyOf(merged);
	}

	/**
	 * The readers of {@code tenantdeletion.TenantDeletions}, as policy subjects:
	 * the services tacplus names on the root's generated state service in the
	 * annotated tree, the product services binding {@code (spec.caller_tid)} of
	 * the merged tree (tacplus {@code stateImportersByRoot}). Its first entry is
	 * the owning package, which is no service, and is dropped. Empty when the tree
	 * holds no such service, as kernel's own build does: kernel alone reads it then.
	 *
	 * @throws IllegalStateException when the list grants every service: every
	 *         tenant's service would read it, which the root never allows
	 */
	static List<String> tenantDeletionReaders(ProtoDescriptorParser parser) {
		List<String> readers = new ArrayList<>();
		for (FileDescriptor fd : parser.getAllFiles().values()) {
			if (!TENANT_DELETIONS_PACKAGE.equals(fd.getPackageName())) {
				continue;
			}
			for (ServiceDescriptor svc : fd.getServices()) {
				if (!TENANT_DELETIONS_STATE_SERVICE.equals(svc.getName())) {
					continue;
				}
				for (String name : svc.getAuthServices()) {
					if ("*".equals(name)) {
						throw new IllegalStateException("[tacplus-backend] " + TENANT_DELETIONS_GRAPH
								+ " may not be read by every service: it is never served to a tenant's");
					}
					if (!name.equals(TENANT_DELETIONS_PACKAGE) && !readers.contains("service:" + name)) {
						readers.add("service:" + name);
					}
				}
			}
		}
		return List.copyOf(readers);
	}

	/**
	 * Whether a confined caller the policy grants reads the root's system entries
	 * (the generated server's {@code FLEET_WIDE_READ}) though the policy grants no
	 * {@code *}: {@code tenantdeletion.TenantDeletions}, whose every row kernel
	 * wrote and whose readers, product services, are confined to
	 * {@code /products/<name>}.
	 */
	public static boolean readsSystemEntries(String graphKey) {
		return TENANT_DELETIONS_GRAPH.equals(graphKey);
	}
}
