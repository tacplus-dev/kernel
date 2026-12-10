# Tenant UniConfig: reads, replacement, partial updates (kernel#35)

Status 2026-12-10: the write-only secret part is built; SetConfig, UpdateConfig, granular setters, history and the
migration of UpdateTenantConfig are designed here, not built. Decisions: tacplus-dev/roadmap
`decisions/deterministic-deployments-2026-11-02.md` (2026-12-10 section, commits 2e201f1d and a797fe03) and
`decisions/tenant-settings-writer-2026-12-08.md` (c6b86e0a). Acceptance tests:
`server/src/test/java/.../cluster/TenantUniConfigAcceptanceTest.java`.

## Today's API and its entitlements

All TenantAdmin RPCs are C2S, `auth_entitled_users`, authorized by the generated authorizer against the target
namespace (`tenant_namespace`): the caller's namespace must be at or above it, and its token's `service_entitlements`
must hold the RPC's grant.

| RPC | Grant | What it does |
|---|---|---|
| `TenantAdmin.GetTenantConfig` | `KERNEL_TENANT_ADMIN_GET_TENANT_CONFIG` | Returns the tenant's config, secrets as `REDACTED`. |
| `TenantAdmin.UpdateTenantConfig` | `KERNEL_TENANT_ADMIN_UPDATE_TENANT_CONFIG` | Replaces the whole config; returns it, secrets as `REDACTED`. Changes no one's authority on this grant alone (below). |
| `TenantAdmin.UpdateTenantGrants` | `KERNEL_TENANT_ADMIN_UPDATE_TENANT_GRANTS` | Replaces only `kernel.cred_pairs`. Its grant is the tenant's grant-management authority. |

A grant for `/tenants/a` does not reach `/tenants/b`, and the update grant alone does not read (tested). A person's
access token works the same as a cred-pair token.

### Grant-management authority (built 2026-12-10)

Jody's decision (tacplus#1169, 2026-12-10): a config edit entitlement alone cannot grant or elevate privileges for any
principal. A separately authorized grant administrator may, within its own delegation scope.

- **Authority-bearing fields** (`TenantConfigAuthority`, fail closed): every TenantConfig field except a reviewed list
  of non-authority ones: `kernel.workload_keys` and the `stratum` slice (kernel keeps the stored ones anyway),
  `kernel.workload_key_policy`, `CredPair.description`, `OAuthProvider.client_secret`,
  `OAuthTenantConfig.signin_idp_client_secret`, and the tacplus-injected `trace_id`/`noop`. So `kernel.cred_pairs`
  (credentials and their grants), `opa.entitlements_policy` (maps people's claims to their entitlements),
  `opa.proxy_policy` (access policy), oauth's providers, claim matchers and sign-in (who becomes a principal), and any
  field added later, product slices included, are authority-bearing until someone reviews them.
- **UpdateTenantConfig** with only `KERNEL_TENANT_ADMIN_UPDATE_TENANT_CONFIG`: non-authority edits succeed (workload
  key policy, a pair's description, secret rotation); any authority-bearing change is PERMISSION_DENIED and the
  config is unchanged.
- **Grant administrator** = a caller whose own token also holds `KERNEL_TENANT_ADMIN_UPDATE_TENANT_GRANTS` (checked
  with the generated authorizer's own grant check). Its scope is its own token's entitlements:
  - a cred_pair added, removed, or changed in an authority-bearing field must hold, before and after, entitlements
    within the caller's own (`entitlementsSubsetOf`: grants, data_grants, principal_scope); so it can neither give
    more than it holds nor remove or rewrite a principal that holds more than it does;
  - any other authority-bearing change (policy, identity sources, unreviewed fields) needs the caller to hold the
    tenant's whole ceiling (full entitlements when the tenant is unbounded): their effect cannot be bounded field by
    field, and person tokens are not bounded by the tenant ceiling at mint.
- The tenant ceiling, min-admin and self-lockout invariants apply to both RPCs as before. The checks run against the
  stored entry inside the compare-and-set, so a concurrent write cannot make a checked diff stale.
- Root and ancestors: their tokens hold `KERNEL_ANY`, which the generated catalog expands to include the new grant;
  their writes are unchanged (tested). A verified token is required: a handler call with no Caller changes no
  authority.

Secrets are write-only. These are `oauth.providers[].client_secret` and `oauth.signin_idp_client_secret`. To keep a
stored secret, send back the `REDACTED` value you read. Kernel keeps the stored value when the provider's
`issuer_url` and `client_id` match the stored ones. Otherwise the write is refused with INVALID_ARGUMENT naming the
field. A restore onto a new tenant therefore needs each secret supplied separately. Leaving a secret empty is refused
by the generated validation, because the fields are required. Runtime readers (oauth's tenant-pinned read of
`ConfigState.tenant_configs`) still get the full value.

The redaction is written by hand in `TenantConfigSecrets`. oauth has not marked these fields sensitive, so tacplus
generates no redactor for TenantConfig. Kernel cannot mark another package's fields (kernel#71). Once oauth marks them,
the generated `redactTenantConfig` replaces it. `TenantConfigSecretsTest` fails on any new secret-named field in
TenantConfig that is not handled.

## Gaps the tests show (not fixed)

- **No history.** There are no versions, author, time or trace id; a write replaces in place.
- **No partial write and no granular setters.**

## Design (not built)

### RPCs (kernel.proto, TenantAdmin)

```proto
// GetConfig: the sanitized export (the generated redactor once oauth marks its secrets), plus lifecycle metadata.
rpc GetConfig(GetConfigRequest) returns (TenantConfigView);              // KERNEL_TENANT_ADMIN_GET_CONFIG
// SetConfig: full replacement. Omission deletes. Markers resolve as above.
rpc SetConfig(SetConfigRequest) returns (SetConfigResponse);             // KERNEL_TENANT_ADMIN_SET_CONFIG
// UpdateConfig: only the listed changes; omitted fields, entries and secrets are kept.
rpc UpdateConfig(UpdateConfigRequest) returns (SetConfigResponse);       // KERNEL_TENANT_ADMIN_UPDATE_CONFIG

message TenantConfigView   { tenant_config.TenantConfig config = 1; int64 revision = 2; Timestamp updated_at = 3; string updated_by = 4; }
message SetConfigRequest   { string tenant_namespace = 1; tenant_config.TenantConfig config = 2;
                             int64 expected_revision = 3;           // 0 = unconditional
                             repeated string acknowledged_deletions = 4;   // see the deletion warning
                             bool dry_run = 5; }
message SetConfigResponse  { TenantConfigView view = 1; repeated string deleted = 2; repeated string missing_secrets = 3; }
message UpdateConfigRequest { string tenant_namespace = 1; int64 expected_revision = 2; repeated ConfigChange changes = 3; bool dry_run = 4; }
// One typed change per keyed entry, so every change has a path that can be authorized on its own.
message ConfigChange { oneof change {
  oauth.OAuthProvider     put_oauth_provider    = 1;   // keyed by issuer_url; client_secret empty or REDACTED keeps the stored one
  string                  remove_oauth_provider = 2;   // issuer_url
  oauth.ClaimMatcher      put_claim_matcher     = 3;
  oauth.ClaimMatcher      remove_claim_matcher  = 4;
  opa.OpaTenantConfig     set_opa               = 5;
  credentials.CredPair    put_cred_pair         = 6;   // keyed by id
  string                  remove_cred_pair      = 7;
  credentials.WorkloadKeyPolicy set_workload_key_policy = 8;
  /* product slices: one put/remove per product-declared keyed entry */ } }
```

- **Deletion warning:** SetConfig computes the entries the replacement would delete (keyed paths such as
  `oauth.providers[https://idp]`). If any are missing from `acknowledged_deletions`, it refuses FAILED_PRECONDITION,
  lists them, and writes nothing. `dry_run` returns the same list without the refusal.
- **Secrets:** under SetConfig, an empty secret for a kept entry is a missing input. It is listed in
  `missing_secrets` and the call is refused. Under UpdateConfig, an empty or `REDACTED` secret keeps the stored one.
  Neither ever returns a value.
- **Authority over the changes:** each ConfigChange maps to the slice it touches. Credential changes
  (`put_cred_pair`/`remove_cred_pair`, and SetConfig's diff of `kernel.cred_pairs`) need
  `KERNEL_TENANT_ADMIN_UPDATE_TENANT_GRANTS` and the delegation scope above (built for UpdateTenantConfig and
  UpdateTenantGrants). Product slices need the product's grant. A broad SetConfig must pass the check for every
  entry its diff changes.
- **Granular setters** are the product's RPCs (the dog's rules). Each is one typed ConfigChange, sent through the
  same write path with the product's entitlement. It writes the same document, so GetConfig shows it.
- **Concurrency:** every path writes through `TenantConfigWrites.update` (compare-and-set). `expected_revision`
  makes a stale whole-document write fail instead of reverting a concurrent granular edit.
- **History:** each write appends a revision record holding the sanitized config, revision, author, time and
  trace_id. Secrets appear only as `REDACTED`. Where it lives follows #70/#69 (the tenant's Stratum); see the
  questions below.
- **Equivalence:** GetConfig's `config` is a canonical form: keyed lists sorted by key, defaults explicit. Every path
  to the same state then gives byte-equal exports. Lifecycle metadata (revision, tid, times) stays outside `config`.

### Migration of UpdateTenantConfig (replacement today)

1. Add GetConfig/SetConfig/UpdateConfig next to the existing RPCs. UpdateTenantConfig keeps its replacement semantics
   unchanged (marker resolution is already in). It is not reinterpreted as a partial write.
2. Mark GetTenantConfig/UpdateTenantConfig deprecated in kernel.proto comments. Accounting
   (`KERNEL_RPCS_UPDATE_TENANT_CONFIG`) shows who still calls them.
3. Move the callers. fleet-seatrials `tenantConfigForPair` (client/cmd/seatrials/main.go) becomes UpdateConfig
   `put_cred_pair`. Others are found from accounting and a grep of the services.
4. Remove them one release line later, under a Jody decision. A consumer generate check (tenantecho, coop, operator)
   runs with every kernel.proto step.

## Questions for Jody

1. Should **SetConfig's deletion warning** refuse until the caller acknowledges the deletions (designed above), or
   succeed and report what it deleted?
2. Should **UpdateTenantConfig** become an alias of SetConfig, with the deletion warning, or stay as it is until it
   is removed?
3. ~~Self-granting~~: decided 2026-12-10 and built (above). Open: which oauth `signin` sub-fields and whether
   `opa.proxy_policy` may be reviewed as non-authority (both fail closed today); and should mint bound a person's
   OPA-evaluated entitlements by the tenant ceiling, as cred_pairs are?
4. **Provider identity**: is `issuer_url` + `client_id` the right key for keeping a secret? If a tenant re-points
   `client_id`, it must then resupply the secret.
5. **History storage**: should the revisions live in the tenant's Stratum (re-scope of 2026-11-19), with kernel
   holding only the current copy, or in kernel's ConfigState until #70's store exists?
