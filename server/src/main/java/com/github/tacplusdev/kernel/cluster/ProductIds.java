// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.chassis.spiffe.Spiffe;
import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.annotation.Nullable;

/**
 * Fleet products (kernel#63; tacplus-dev/roadmap
 * decisions/products-layer-2026-11-08.md). A product's code runs at
 * {@code /products/<name>}, between {@code /system} and the tenants, once per
 * fleet, in a Kubernetes namespace of its own, {@code tac-<deployment>-<name>}.
 *
 * <p>The delegate is the declaration: a product's service is a delegate whose
 * {@code tenant_namespace} is {@code /products/<name>}. Its minted subject is
 * {@code spiffe://<td>/products/<name>/services/<svc>}, its namespace claim is
 * {@code /products/<name>}, read off the path (a product has no rename, so no
 * record), and it carries no {@code tid}: a product is not a tenant.
 *
 * <p>The name rule is the generated {@link Spiffe#normalizeProductName}: the
 * grammar {@code [a-z][a-z0-9-]{0,30}[a-z0-9]}, never a tid's shape (kernel#31)
 * and never a reserved name. On top of it, kernel binds a product to its
 * Kubernetes namespace, so a product's identity goes to a workload in that
 * namespace and to nothing else:
 *
 * <ul>
 *   <li>Every matcher of a product delegate names {@code tac-<deployment>-<name>}
 *       for its own name. Kernel does not hold the deployment's name, so this
 *       is {@code tac-*-<name>}; and a namespace whose last {@code -} segment
 *       has a tid's shape is a tenant's ({@code tac-<deployment>-<tid>}), never
 *       a product's. A product delegate names no cloud identity.</li>
 *   <li>A {@code /system} or tenant-owned delegate whose matcher names a
 *       Kubernetes namespace a product's delegate names is refused.</li>
 * </ul>
 *
 * A refused delegate mints nothing, and boot logs it.
 */
final class ProductIds {

	/** Every product namespace lies under it. */
	static final String PREFIX = "/" + Spiffe.PRODUCTS_SEGMENT + "/";

	private static final String KUBERNETES_NAMESPACE_PREFIX = "tac-";

	private ProductIds() {
	}

	/** True when {@code tenantNamespace} is in the products layer, well-formed or not. */
	static boolean isProductNamespace(String tenantNamespace) {
		return tenantNamespace.equals("/" + Spiffe.PRODUCTS_SEGMENT) || tenantNamespace.startsWith(PREFIX);
	}

	/**
	 * The product {@code delegate} declares, or null when it declares none (a
	 * {@code /system} or tenant-owned delegate).
	 *
	 * @throws IllegalArgumentException when it is in the products layer and its
	 *     namespace is not exactly {@code /products/<name>} for a legal name
	 */
	@Nullable
	static String productOf(Kernel.Delegate delegate) {
		String namespace = delegate.getTenantNamespace();
		if (!isProductNamespace(namespace)) {
			return null;
		}
		String name = namespace.startsWith(PREFIX) ? namespace.substring(PREFIX.length()) : "";
		if (name.contains("/")) {
			throw new IllegalArgumentException("a product namespace is exactly " + PREFIX + "<name>, got "
					+ namespace);
		}
		return Spiffe.normalizeProductName(name);
	}

	/**
	 * Why {@code delegate} may mint nothing, or null when it may. {@code all} is
	 * every delegate kernel holds, {@code delegate} among them: a product's
	 * Kubernetes namespaces are the ones its delegates name.
	 */
	@Nullable
	static String refusal(Kernel.Delegate delegate, List<Kernel.Delegate> all) {
		String product;
		try {
			product = productOf(delegate);
		} catch (IllegalArgumentException e) {
			return "delegate " + delegate.getName() + " names product namespace " + delegate.getTenantNamespace()
					+ ", which is not a product's: " + e.getMessage();
		}
		if (product != null) {
			if (delegate.getCloudIdentitiesCount() > 0) {
				return "delegate " + delegate.getName() + " of product " + product
						+ " names a cloud identity: a product's identity is attested by its Kubernetes namespace only";
			}
			for (Kernel.KubernetesServiceAccountMatcher matcher : delegate.getKubernetesServiceAccountsList()) {
				if (!isProductsKubernetesNamespace(matcher.getKubernetesNamespace(), product)) {
					return "delegate " + delegate.getName() + " of product " + product + " names Kubernetes namespace "
							+ matcher.getKubernetesNamespace() + ", which is not the product's own, "
							+ KUBERNETES_NAMESPACE_PREFIX + "<deployment>-" + product;
				}
			}
			return null;
		}
		Set<String> productNamespaces = productKubernetesNamespaces(all);
		for (Kernel.KubernetesServiceAccountMatcher matcher : delegate.getKubernetesServiceAccountsList()) {
			if (productNamespaces.contains(matcher.getKubernetesNamespace())) {
				return "delegate " + delegate.getName() + " names Kubernetes namespace "
						+ matcher.getKubernetesNamespace() + ", a product's: only that product's delegates may";
			}
		}
		return null;
	}

	/**
	 * True when {@code kubernetesNamespace} has the shape of {@code product}'s,
	 * {@code tac-<deployment>-<product>}, and is no tenant's.
	 */
	static boolean isProductsKubernetesNamespace(String kubernetesNamespace, String product) {
		String suffix = "-" + product;
		if (!kubernetesNamespace.startsWith(KUBERNETES_NAMESPACE_PREFIX)
				|| !kubernetesNamespace.endsWith(suffix)
				|| kubernetesNamespace.length() <= KUBERNETES_NAMESPACE_PREFIX.length() + suffix.length()) {
			return false;
		}
		return !TenantIds.isWellFormed(kubernetesNamespace.substring(kubernetesNamespace.lastIndexOf('-') + 1));
	}

	/** The Kubernetes namespaces product delegates name, in their product's shape. */
	private static Set<String> productKubernetesNamespaces(List<Kernel.Delegate> all) {
		Set<String> namespaces = new HashSet<>();
		for (Kernel.Delegate d : all) {
			String product;
			try {
				product = productOf(d);
			} catch (IllegalArgumentException e) {
				continue;
			}
			if (product == null) {
				continue;
			}
			for (Kernel.KubernetesServiceAccountMatcher matcher : d.getKubernetesServiceAccountsList()) {
				if (isProductsKubernetesNamespace(matcher.getKubernetesNamespace(), product)) {
					namespaces.add(matcher.getKubernetesNamespace());
				}
			}
		}
		return namespaces;
	}
}
