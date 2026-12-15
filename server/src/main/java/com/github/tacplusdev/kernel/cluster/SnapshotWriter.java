// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

/** A store with recovery copies must also retire them after an explicit erasure. */
@FunctionalInterface
public interface SnapshotWriter {
    void save();

    default void saveAfterErasure() {
        save();
    }
}
