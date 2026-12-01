// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

//! The Rust half of the kernel snapshot's cross-language round trip (docs/rust-rewrite.md): the Rust kernel takes
//! over the Java kernel's `<disk_dir>` as it is, and the Java kernel takes it back.
//!
//! testdata/kernel_disk_state holds two diskstore bases with the same state: java-written, which the Java test
//! (server/.../KernelDiskStateCrossLanguageTest.java) proves is what the Java kernel writes, and rust-written, which
//! these tests prove is what the Rust kernel writes. Each language loads the other's.

mod common;

use std::path::Path;

fn snapshot(base: &Path) -> String {
    std::fs::read_to_string(base.join("_root/kernel_disk_state.snapshot")).unwrap()
}

/// rust-written is what the Rust kernel writes today: if this fails, the message is the file to commit.
#[test]
fn rust_written_fixture_is_what_rust_writes() {
    let dir = tempfile::tempdir().unwrap();
    kernel::snapshot::save(dir.path(), &common::state()).unwrap();
    let written = snapshot(dir.path());

    let want: serde_json::Value =
        serde_json::from_str(&snapshot(&common::fixture("rust-written"))).unwrap();
    let got: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(
        got, want,
        "testdata/kernel_disk_state/rust-written/_root/kernel_disk_state.snapshot is not what Rust writes; Rust writes:\n{written}"
    );
}

/// The Rust kernel reads its own fixture back.
#[test]
fn rust_reads_rust_written_fixture() {
    assert_eq!(
        kernel::snapshot::load(&common::fixture("rust-written")).unwrap(),
        Some(common::state())
    );
}

/// The takeover: the Rust kernel boots from a snapshot the Java kernel wrote.
#[test]
fn rust_reads_java_written_fixture() {
    assert_eq!(
        kernel::snapshot::load(&common::fixture("java-written")).unwrap(),
        Some(common::state())
    );
}

/// No snapshot is a cold start, not an error.
#[test]
fn an_empty_disk_dir_is_a_cold_start() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(kernel::snapshot::load(dir.path()).unwrap(), None);
}

/// A snapshot that exists but cannot be read is an error, never a cold start (the Java kernel's
/// SnapshotRehydrationFailClosedTest).
#[test]
fn an_unreadable_snapshot_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("_root")).unwrap();
    std::fs::write(
        dir.path().join("_root/kernel_disk_state.snapshot"),
        b"{not json",
    )
    .unwrap();
    assert!(kernel::snapshot::load(dir.path()).is_err());
}
