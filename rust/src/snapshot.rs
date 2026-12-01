// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

//! Kernel's one snapshot, `KernelDiskState`, through the generated diskstore helpers: the same file the Java
//! kernel's `IdentitySnapshot` reads and writes (`<disk_dir>/_root/kernel_disk_state.snapshot`), so either kernel
//! boots from what the other wrote.

use std::path::Path;

use kernel_model::s2sm::diskstore_stores::{load_kernel_disk_state, save_kernel_disk_state};
use kernel_model::types::services::kernel::KernelDiskState;

/// The diskstore namespace of the snapshot, the Java kernel's `IdentitySnapshot.NS`.
pub const NS: &str = "/";

/// Loads the snapshot under `disk_dir`: `None` on a cold start (neither the file nor its first archive exists),
/// an error for a snapshot that exists but cannot be read or fails validation.
pub fn load(disk_dir: &Path) -> diskstore::Result<Option<KernelDiskState>> {
    load_kernel_disk_state(disk_dir, NS)
}

/// Writes the snapshot under `disk_dir` atomically, keeping the archives the Java kernel keeps.
pub fn save(disk_dir: &Path, state: &KernelDiskState) -> diskstore::Result<()> {
    save_kernel_disk_state(disk_dir, NS, state, &diskstore::SnapshotOpts::default())
}
