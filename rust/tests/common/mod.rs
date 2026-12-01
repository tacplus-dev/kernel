// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

#![allow(dead_code)]

use std::path::PathBuf;

use kernel_model::types::common::credentials::{KernelTenantConfig, WorkloadKeyPolicy};
use kernel_model::types::generated::tenant_config::TenantConfig;
use kernel_model::types::services::kernel::{
    KernelDiskState, Tenant, TenantConfigEntry, TenantRegistryEntry, TenantStatus,
    WorkloadRevocation,
};
use kernel_model::types::sys::jwk::jwk::{Jwk, JwkUseType};
use kernel_model::types::sys::key::key::KeyType;

/// A diskstore base under testdata/kernel_disk_state.
pub fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/kernel_disk_state")
        .join(name)
}

/// The state both kernels write, field for field as KernelDiskStateCrossLanguageTest.state() builds it.
pub fn state() -> KernelDiskState {
    KernelDiskState {
        verifying_keys: vec![Jwk {
            kty: KeyType::Okp as i32,
            alg: "EdDSA".into(),
            kid: "kernel-rs-roundtrip-1".into(),
            r#use: JwkUseType::Sig as i32,
            crv: "Ed25519".into(),
            x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".into(),
            created: 1_764_547_200,
            exp: 1_767_139_200,
            ..Default::default()
        }],
        tenants: vec![Tenant {
            name: "acme".into(),
            status: TenantStatus::Active as i32,
            created_at: Some(prost_wkt_types::Timestamp {
                seconds: 1_764_547_200,
                nanos: 0,
            }),
            tid: "t1a2b3c4".into(),
            ..Default::default()
        }],
        tenant_configs: vec![TenantConfigEntry {
            tenant_name: "/tenants/acme".into(),
            config: Some(acme_config()),
            ..Default::default()
        }],
        workload_revocations: vec![WorkloadRevocation {
            spiffe_id: "spiffe://tacplus.dev/ns/t1a2b3c4/sa/worker".into(),
            revoked_by: "admin@acme.example".into(),
            revoked_at_ms: 1_764_547_200_123,
            ..Default::default()
        }],
        tenant_registry: vec![TenantRegistryEntry {
            tid: "t1a2b3c4".into(),
            name: "acme".into(),
            kubernetes_namespace: "tac-dev-t1a2b3c4".into(),
            version: 3,
            status: TenantStatus::Active as i32,
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// /tenants/acme's config in [`state`].
pub fn acme_config() -> TenantConfig {
    TenantConfig {
        kernel: Some(KernelTenantConfig {
            workload_key_policy: Some(WorkloadKeyPolicy {
                inactive_after_seconds: 7_776_000,
                max_lifetime_seconds: 31_536_000,
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}
