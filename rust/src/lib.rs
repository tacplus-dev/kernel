// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

//! The kernel in Rust (#90, docs/rust-rewrite.md): the Java kernel's contracts through tacplus's generated Rust,
//! on the Java kernel's own state. Slice 1, the walking skeleton: it loads `Config` and the `KernelDiskState`
//! snapshot the Java kernel writes, and serves gRPC health and `TenantAdmin.GetTenantConfig` from it.

pub mod auth;
pub mod config;
pub mod snapshot;
pub mod tenant_admin;

use std::sync::Arc;

use kernel_model::s2sm::internal::grpc::servers::services::kernel::tenant_admin::ValidationWrapper;
use kernel_model::types::services::kernel::tenant_admin_server::TenantAdminServer;
use kernel_model::types::services::kernel::KernelDiskState;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;

/// Serves gRPC health and `TenantAdmin` on `listener` from `state` until the server stops. Every call goes in
/// through the generated `ValidationWrapper`, authorized against `state`'s verifying keys.
pub async fn serve(
    listener: TcpListener,
    state: KernelDiskState,
) -> Result<(), tonic::transport::Error> {
    let tenant_admin =
        ValidationWrapper::new(Arc::new(tenant_admin::TenantAdminService::new(&state)));
    tenant_admin
        .set_authorize_func(Some(Arc::new(auth::KernelAuthorizer::new(
            &state.verifying_keys,
        ))))
        .await;

    let (reporter, health) = tonic_health::server::health_reporter();
    reporter
        .set_serving::<TenantAdminServer<ValidationWrapper>>()
        .await;

    tonic::transport::Server::builder()
        .add_service(health)
        .add_service(TenantAdminServer::new(tenant_admin))
        .serve_with_incoming(TcpListenerStream::new(listener))
        .await
}
