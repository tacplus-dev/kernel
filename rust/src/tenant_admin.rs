// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0

//! `kernel.TenantAdmin`, as the Java kernel's `TenantAdminServiceImpl` serves it. Slice 1 serves
//! `GetTenantConfig` from the snapshot; every other RPC is the generated stub's UNIMPLEMENTED until its slice
//! (docs/rust-rewrite.md, slice 5).

use std::collections::HashMap;

use collection::{Page, PageParams};
use kernel_model::s2sm::internal::grpc::servers::services::kernel::tenant_admin::{
    TenantAdminHandler, TenantAdminHandlerStub,
};
use kernel_model::types::common::credentials::WorkloadKey;
use kernel_model::types::generated::tenant_config::TenantConfig;
use kernel_model::types::services::kernel as k;
use servicemanager::auth::Caller;
use tonic::Status;

pub struct TenantAdminService {
    /// Each tenant's config, keyed by its namespace (`TenantConfigEntry.tenant_name`), as ConfigState holds them.
    tenant_configs: HashMap<String, TenantConfig>,
}

impl TenantAdminService {
    pub fn new(state: &k::KernelDiskState) -> Self {
        let tenant_configs = state
            .tenant_configs
            .iter()
            .map(|e| (e.tenant_name.clone(), e.config.clone().unwrap_or_default()))
            .collect();
        Self { tenant_configs }
    }
}

#[tonic::async_trait]
impl TenantAdminHandler for TenantAdminService {
    /// The config of the tenant at `tenant_namespace`, NOT_FOUND when it has none. The wrapper has already held
    /// the caller to at-or-above that namespace.
    async fn get_tenant_config(
        &self,
        _caller: Option<&Caller>,
        req: k::GetTenantConfigRequest,
    ) -> Result<TenantConfig, Status> {
        self.tenant_configs
            .get(&req.tenant_namespace)
            .cloned()
            .ok_or_else(|| {
                Status::not_found(format!("no tenant config at {}", req.tenant_namespace))
            })
    }

    async fn create_tenant(
        &self,
        caller: Option<&Caller>,
        req: k::CreateTenantRequest,
    ) -> Result<k::Tenant, Status> {
        TenantAdminHandlerStub.create_tenant(caller, req).await
    }

    async fn delete_tenant(
        &self,
        caller: Option<&Caller>,
        req: k::DeleteTenantRequest,
    ) -> Result<k::DeleteTenantResponse, Status> {
        TenantAdminHandlerStub.delete_tenant(caller, req).await
    }

    async fn list_tenants(
        &self,
        caller: Option<&Caller>,
        req: k::ListTenantsRequest,
        page: PageParams,
    ) -> Result<Page<k::Tenant>, Status> {
        TenantAdminHandlerStub.list_tenants(caller, req, page).await
    }

    async fn update_tenant_config(
        &self,
        caller: Option<&Caller>,
        req: k::SetTenantConfigRequest,
    ) -> Result<TenantConfig, Status> {
        TenantAdminHandlerStub
            .update_tenant_config(caller, req)
            .await
    }

    async fn create_workload_key(
        &self,
        caller: Option<&Caller>,
        req: k::CreateWorkloadKeyRequest,
    ) -> Result<WorkloadKey, Status> {
        TenantAdminHandlerStub
            .create_workload_key(caller, req)
            .await
    }

    async fn list_workload_keys(
        &self,
        caller: Option<&Caller>,
        req: k::ListWorkloadKeysRequest,
        page: PageParams,
    ) -> Result<Page<k::WorkloadKeyListing>, Status> {
        TenantAdminHandlerStub
            .list_workload_keys(caller, req, page)
            .await
    }

    async fn revoke_workload_key(
        &self,
        caller: Option<&Caller>,
        req: k::RevokeWorkloadKeyRequest,
    ) -> Result<WorkloadKey, Status> {
        TenantAdminHandlerStub
            .revoke_workload_key(caller, req)
            .await
    }

    async fn get_project_config(
        &self,
        caller: Option<&Caller>,
        req: k::GetProjectConfigRequest,
    ) -> Result<k::ProjectConfig, Status> {
        TenantAdminHandlerStub.get_project_config(caller, req).await
    }

    async fn update_project_config(
        &self,
        caller: Option<&Caller>,
        req: k::SetProjectConfigRequest,
    ) -> Result<k::ProjectConfig, Status> {
        TenantAdminHandlerStub
            .update_project_config(caller, req)
            .await
    }

    async fn list_projects(
        &self,
        caller: Option<&Caller>,
        req: k::ListProjectsRequest,
        page: PageParams,
    ) -> Result<Page<k::ProjectNamespace>, Status> {
        TenantAdminHandlerStub
            .list_projects(caller, req, page)
            .await
    }

    async fn delete_project(
        &self,
        caller: Option<&Caller>,
        req: k::DeleteProjectRequest,
    ) -> Result<k::DeleteProjectResponse, Status> {
        TenantAdminHandlerStub.delete_project(caller, req).await
    }
}
