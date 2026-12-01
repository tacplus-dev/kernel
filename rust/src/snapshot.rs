// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

//! Kernel's one snapshot, `KernelDiskState`, through the generated diskstore helpers: the same file the Java
//! kernel's `IdentitySnapshot` reads and writes (`<disk_dir>/_root/kernel_disk_state.snapshot`), so either kernel
//! boots from what the other wrote.

use std::path::Path;

use diskstore::DiskStoreError;
use kernel_model::s2sm::diskstore_stores::save_kernel_disk_state;
use kernel_model::types::services::kernel::{kernel_disk_state_from_json, KernelDiskState};
use kernel_model::types::sys::jwk::normalize_jwk_enums;

/// The diskstore namespace of the snapshot, the Java kernel's `IdentitySnapshot.NS`.
pub const NS: &str = "/";

/// Loads the snapshot under `disk_dir`: `None` on a cold start (neither the file nor its first archive exists),
/// an error for a snapshot that exists but cannot be read or fails validation.
///
/// This is the generated `diskstore_stores::load_kernel_disk_state`, step for step, with one step more: the
/// generated reader does not normalize `verifying_keys`' enums (tacplus-dev/tacplus#1059), so a snapshot whose
/// keys say `"kty": "OKP"`, as the Java kernel writes them, would not read. Back to the generated load once
/// kernel pins a tacplus with that fixed: rust_reads_java_written_fixture holds it.
pub fn load(disk_dir: &Path) -> diskstore::Result<Option<KernelDiskState>> {
    let path = diskstore::store_path(disk_dir, NS, "kernel_disk_state", ".snapshot");
    let Some(bytes) = diskstore::read_snapshot(&path)? else {
        return Ok(None);
    };
    let mut v: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| DiskStoreError::codec(e.to_string()))?;
    for key in ["verifyingKeys", "verifying_keys"] {
        if let Some(keys) = v.get_mut(key).and_then(|k| k.as_array_mut()) {
            keys.iter_mut().for_each(normalize_jwk_enums);
        }
    }
    let bytes = serde_json::to_vec(&v).map_err(|e| DiskStoreError::codec(e.to_string()))?;
    let state = kernel_disk_state_from_json(&bytes).map_err(DiskStoreError::codec)?;
    state
        .validate_at_rest()
        .map_err(DiskStoreError::validation_failed)?;
    Ok(Some(state))
}

/// Writes the snapshot under `disk_dir` atomically, keeping the archives the Java kernel keeps.
pub fn save(disk_dir: &Path, state: &KernelDiskState) -> diskstore::Result<()> {
    save_kernel_disk_state(disk_dir, NS, state, &diskstore::SnapshotOpts::default())
}
