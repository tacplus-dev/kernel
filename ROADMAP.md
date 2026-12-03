# Roadmap: kernel

Owned by Jody; changed only by an agent at Jody's request. Loopers propose in PROPOSALS.md.

## Now
The fleet's state host and token authority (Java, tacplus service). Unreleased; tacplus floor 2.4.
Built inside the fleet build from a manifest, not standalone. Ported from SeaBeam through `1672d4d4`; the private schematic kernel is not kept in sync.

## Next
- Tenant registry in the system tenant's Stratum (#69); tenant config pushed to the kernel from each tenant's Stratum, memory only, fail closed (#70); the deployment config's redacted copy as kernel state readable by the Admiral (#71). Hub, at Jody's request (Skipper/Admiral huddles), 2026-11-19.
- Mint the member-port audience `member:<svc>` for a service's own label (#30; for tacplus#212)
- Sign-in and linking: binding step, kernel-owned pairwise mappings, account classification, proof age (#26)
- Tenant-owned service identity carries the tid: `spiffe://<td>/tenants/<tid>/services/<svc>` (#23; for tacplus-dev/gateway#3)
- Age out XIDs that have not signed in for about a year (#20)
- DeleteTenant is complete: no new AT/ST, memberships removed, XIDs kept, nothing tenant-scoped left (#19)
- Base image distroless/java21-debian12 to the latest line, java25-debian13 (#17)
- Jetty 11.0.25 (via Javalin 6.7.0) HIGH advisories (#16)
- Hazelcast 5.5.0 CRITICAL advisory, fixed in 5.7.0 (#15)
- Logback 1.5.29 to 1.5.38 (#14)
- Jackson HIGH advisories: pin jackson-bom 2.21.8 and 3.1.8 (#13)
- Bouncy Castle 1.80 to 1.86 (#12)
- `just verify`: the 66 generated proof harnesses fail to compile (#11)
- Work without SeaBeam: no gitlab.com/seabeam module paths, sources or registries (#10)
- Retire the `linked` claim (#4; landed in 5199fea, issue still open)
- Configs in kernel state: the system config read-only to the platform (only the operator's apply path); tenant configs in each tenant's kernel state, versioned, persisted in the tenant's Stratum behind a storage interface; GetConfig for a Skipper, own tenant, redacted (#35). Agent, at Jody's request, 2026-11-02 (`tacplus-dev/roadmap:decisions/deterministic-deployments-2026-11-02.md`).
- FencedLock's Raft traffic over the gRPC member port, in code; no separate unauthenticated Ratis port (#42). Agent, at Jody's request, 2026-11-03 (`tacplus-dev/roadmap:items/fenced-lock-consensus.md`).
- Bootstrap tenants carry each tenant's Stratum seed members into TenantConfig.stratum (operator#2, option B) (#34). Agent, at Jody's request, 2026-11-06.
- Hazelcast: a member endpoint only, no client endpoint (#47). Agent, at Jody's request, 2026-11-10.
- Product layer: mint the `/products/<name>/services/<svc>` identity with the namespace claim `/products/<name>`, no tid (#63; for tacplus#475). Agent, at Jody's request, 2026-11-15; starts after the tacplus landing backlog clears.
- Kernel holds `tenantdeletion.TenantDeletions`, one row per tombstoned tid, read-only to the product services (#75; tacplus-dev/tacplus#475, the product layer). Hub, on its recommendation with Jody's standing agreement (tp-act-on-recommendations), 2026-11-27.
- Keep the IdP's Entra tid as origin_tid, so a tid-routed tenant also matches on oauth's re-auth path (#79; oauth PROPOSALS.md #40). Hub, on its recommendation with Jody's standing agreement (tp-act-on-recommendations), 2026-11-29.
- Workload tokens for VMs outside the cluster: a GCE instance identity token from an allow-listed project and service account → a 1 h workload token (#80; tacplus-dev/roadmap:decisions/offcluster-tokens-2026-11-28.md; Jody 2026-11-28)
- The kernel in Rust: a parallel rewrite with a looper on it; the Java kernel stays in production until parity (#90). Jody, 2026-11-30: "We need to rewrite kernel in rust. Maybe we put a looper on that and see where it gets."
- Token audience from Config, not KERNEL_K8S_TOKEN_AUDIENCE; Bootstrap reads the fixed config path (uni-config, operator#17) ([#93](https://github.com/tacplus-dev/kernel/issues/93)). Part of operator#17 (the uni-config defines a deployment entirely), approved and in the first release's scope; hub, 2026-12-01, under Jody's "I think we need all of this. And we should do it in parallel".
- Inherited (looper#264): MintExternalServiceToken for remote S2S audiences (remote:<site>:<svc>): stamp sub_type service, test the audience, a stable issuer (#112), the other half of tacplus-dev/tacplus#204, which is approved; its approval came with it (looper#342). The looper, 2026-12-03.

## Later
- Investigate and retire kmaker once kernel uses the member port (#29)
- Key-pair credentials for workloads that can't federate: tenant-managed CredPair keys, disabled after 90 days unused, configurable per tenant (#28)
- External workload identity: deployments as OIDC issuers trusted by GCP, Azure and AWS, for workloads only; users later (#27)
- Release: tag from v0.1.0 and publish the image (#7; blocked on tacplus-dev/looper#12)
- Move the identity graph to the people service (#2; blocked on tacplus-dev/people#1, tacplus-dev/tacplus#170)
- Stratum as identity's durable record; nothing new in kernel depends on Hazelcast (tacplus-dev/roadmap:decisions/platform-direction-2026-10-23.md, tacplus-dev/roadmap:decisions/stratum-per-tenant-2026-10-25.md)
- Remove Hazelcast from kernel; the Rust rewrite (README, tacplus-dev/roadmap:decisions/platform-direction-2026-10-23.md)
- Version-aware endpoint pools for canary, design needed (tacplus-dev/roadmap:decisions/fleets-and-canary-huddle-2026-10-22.md)

## Not doing
- The `linked` claim and tenant-user links: replaced by XIDs and request-named routing (#4, tacplus-dev/roadmap:decisions/identity-session-credential-2026-10-25.md, tacplus-dev/roadmap:decisions/tenant-routing-2026-10-26.md)
- SeaBeam's Accounts model (Account root, Accounts.CreateOrganization/GetMyAccount): SeaBeam's product surface; the XID-keyed Person replaces it (marked not applicable in the port, #9)
- `/people/<pid>` principals: devices belong to the XID (#18, tacplus-dev/tacplus#131)
