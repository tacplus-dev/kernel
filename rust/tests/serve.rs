// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

//! The walking skeleton over the wire: the Rust kernel serves gRPC health and `TenantAdmin.GetTenantConfig` from
//! the snapshot the Java kernel wrote, through the generated wrapper and its authorization.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use kernel_model::types::services::kernel::tenant_admin_client::TenantAdminClient;
use kernel_model::types::services::kernel::{GetTenantConfigRequest, KernelDiskState};
use kernel_model::types::sys::jwk::jwk::{Jwk, JwkUseType};
use kernel_model::types::sys::key::key::KeyType;
use tonic::transport::Channel;
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;
use tonic_health::pb::HealthCheckRequest;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// The verifying JWK of `key`, as the snapshot holds kernel's own.
fn verifying_jwk(key: &key::keys::ImmutableKey) -> Jwk {
    let x = match key.public_key() {
        key::keys::PublicKey::Ed25519(ed) => {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ed.as_bytes())
        }
        _ => panic!("expected an Ed25519 key"),
    };
    Jwk {
        kty: KeyType::Okp as i32,
        alg: "EdDSA".into(),
        kid: key.id().into(),
        r#use: JwkUseType::Sig as i32,
        crv: "Ed25519".into(),
        x,
        created: now(),
        ..Default::default()
    }
}

struct Kernel {
    channel: Channel,
    key: key::keys::ImmutableKey,
}

impl Kernel {
    /// The Rust kernel serving the Java-written snapshot, plus one verifying key of the test's own: the fixture
    /// holds no private key to sign a caller's bearer with.
    async fn start() -> Kernel {
        let key = key::keys::generate_ed25519_key().unwrap();
        let mut state: KernelDiskState = kernel::snapshot::load(&common::fixture("java-written"))
            .unwrap()
            .unwrap();
        state.verifying_keys.push(verifying_jwk(&key));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(kernel::serve(listener, state));
        let channel = Channel::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        Kernel { channel, key }
    }

    /// A user's bearer, signed by a key the kernel holds, at `namespace` with the grants `grants`.
    fn bearer(&self, namespace: &str, grants: &[&str]) -> String {
        let mut t = token::Token::new();
        t.set_issuer("kernel").unwrap();
        t.set_subject("user:root-admin").unwrap();
        t.set_audience("kernel").unwrap();
        t.set_namespace(namespace).unwrap();
        t.set_issued_at(now()).unwrap();
        t.set_expiration(now() + 300).unwrap();
        t.set_service_entitlements(serde_json::json!({ "grants": grants }))
            .unwrap();
        t.sign(&self.key).unwrap();
        t.base64().unwrap().to_string()
    }

    async fn get_tenant_config(
        &self,
        tenant_namespace: &str,
        bearer: Option<String>,
    ) -> Result<kernel_model::types::generated::tenant_config::TenantConfig, tonic::Status> {
        let mut req = tonic::Request::new(GetTenantConfigRequest {
            tenant_namespace: tenant_namespace.into(),
            ..Default::default()
        });
        if let Some(b) = bearer {
            req.metadata_mut()
                .insert("authorization", format!("Bearer {b}").parse().unwrap());
        }
        TenantAdminClient::new(self.channel.clone())
            .get_tenant_config(req)
            .await
            .map(|r| r.into_inner())
    }
}

const GRANT: &str = "KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG";

#[tokio::test]
async fn health_says_serving() {
    let kernel = Kernel::start().await;
    let mut health = HealthClient::new(kernel.channel.clone());
    for service in ["", "kernel.TenantAdmin"] {
        let status = health
            .check(HealthCheckRequest {
                service: service.into(),
            })
            .await
            .unwrap()
            .into_inner()
            .status;
        assert_eq!(
            status,
            ServingStatus::Serving as i32,
            "health of {service:?}"
        );
    }
}

#[tokio::test]
async fn get_tenant_config_serves_the_java_written_snapshot() {
    let kernel = Kernel::start().await;
    let got = kernel
        .get_tenant_config("/tenants/acme", Some(kernel.bearer("/", &[GRANT])))
        .await
        .unwrap();
    assert_eq!(got, common::acme_config());
}

#[tokio::test]
async fn a_tenant_with_no_config_is_not_found() {
    let kernel = Kernel::start().await;
    let err = kernel
        .get_tenant_config("/tenants/nobody", Some(kernel.bearer("/", &[GRANT])))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::NotFound, "{err}");
}

#[tokio::test]
async fn a_call_without_a_bearer_is_unauthenticated() {
    let kernel = Kernel::start().await;
    let err = kernel
        .get_tenant_config("/tenants/acme", None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated, "{err}");
}

#[tokio::test]
async fn a_bearer_the_kernel_did_not_sign_is_unauthenticated() {
    let kernel = Kernel::start().await;
    let stranger = Kernel {
        channel: kernel.channel.clone(),
        key: key::keys::generate_ed25519_key().unwrap(),
    };
    let err = kernel
        .get_tenant_config("/tenants/acme", Some(stranger.bearer("/", &[GRANT])))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated, "{err}");
}

#[tokio::test]
async fn a_caller_without_the_grant_is_denied() {
    let kernel = Kernel::start().await;
    let err = kernel
        .get_tenant_config("/tenants/acme", Some(kernel.bearer("/", &[])))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err}");
}

#[tokio::test]
async fn a_caller_below_the_tenant_is_denied() {
    let kernel = Kernel::start().await;
    let err = kernel
        .get_tenant_config(
            "/tenants/acme",
            Some(kernel.bearer("/tenants/other", &[GRANT])),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied, "{err}");
}

#[tokio::test]
async fn the_rest_of_tenant_admin_is_unimplemented() {
    let kernel = Kernel::start().await;
    let mut req = tonic::Request::new(
        kernel_model::types::services::kernel::GetProjectConfigRequest {
            project_namespace: "/tenants/acme/default".into(),
            ..Default::default()
        },
    );
    req.metadata_mut().insert(
        "authorization",
        format!(
            "Bearer {}",
            kernel.bearer("/", &["KERNEL_TENANT_ADMIN_GET_PROJECT_CONFIG"])
        )
        .parse()
        .unwrap(),
    );
    let err = TenantAdminClient::new(kernel.channel.clone())
        .get_project_config(req)
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unimplemented, "{err}");
}
