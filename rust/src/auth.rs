// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

//! The kernel's own authorizer. Every other service watches kernel's verifying keys; the kernel holds them, so it
//! seeds the chassis `Authorizer` with them directly, as the Java kernel's `LocalJwkSource` does, and bridges it to
//! the generated wrappers' `Authorizer` trait as the generated ServiceManager's `AuthorizerAdapter` does.

use std::collections::HashMap;

use grpcserver::authorizer::{Authorizer, AuthorizerError};
use kernel_model::s2sm::internal::grpc::servers::services::kernel::tenant_admin;
use kernel_model::types::sys::jwk::jwk::Jwk;

pub struct KernelAuthorizer {
    authorizer: Authorizer,
}

impl KernelAuthorizer {
    /// An authorizer that accepts bearers signed by `verifying_keys` (`KernelDiskState.verifying_keys`). A key the
    /// chassis cannot read is skipped and logged, as the chassis's own key watch skips one.
    pub fn new(verifying_keys: &[Jwk]) -> Self {
        let seed = verifying_keys
            .iter()
            .filter_map(|proto| match jwk::ImmutableJwk::new(servicemanager::auth::proto_jwk_to_lib(proto)) {
                Ok(key) => Some(key),
                Err(e) => {
                    tracing::warn!(kid = %proto.kid, error = %e, "skipping a verifying key the chassis cannot read");
                    None
                }
            })
            .collect();
        Self {
            authorizer: Authorizer::with_seeded_jwks(seed),
        }
    }
}

fn status(e: AuthorizerError) -> tonic::Status {
    match e.code {
        16 => tonic::Status::unauthenticated(e.message),
        _ => tonic::Status::permission_denied(e.message),
    }
}

#[tonic::async_trait]
impl tenant_admin::Authorizer for KernelAuthorizer {
    async fn authorize(
        &self,
        full_method: &str,
        authorization: Option<&str>,
    ) -> Result<HashMap<String, String>, tonic::Status> {
        let method = full_method.rsplit('/').next().unwrap_or(full_method);
        self.authorizer
            .authorize_grpc(full_method, method, authorization, &HashMap::new())
            .await
            .map(|tw| Authorizer::identity_claims(&tw))
            .map_err(status)
    }

    async fn check_at_or_below(
        &self,
        full_method: &str,
        authorization: Option<&str>,
        target_namespace: &str,
    ) -> Result<HashMap<String, String>, tonic::Status> {
        self.authorizer
            .check_caller_at_or_below_method(full_method, authorization, target_namespace)
            .map(|tw| Authorizer::identity_claims(&tw))
            .map_err(status)
    }

    async fn authenticate(
        &self,
        full_method: &str,
        authorization: Option<&str>,
    ) -> Result<HashMap<String, String>, tonic::Status> {
        self.authorizer
            .authenticate_caller_method(full_method, authorization)
            .map(|tw| Authorizer::identity_claims(&tw))
            .map_err(status)
    }
}
