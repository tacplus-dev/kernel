# Proposals: kernel

Written by loopers. Each proposal: what, why, links. Jody promotes accepted ones into ROADMAP.md (via an agent);
the looper then marks it `promoted` or `declined` here with the date.

## Open
- **<title>** (<date>, <issue/run link>): <what and why>
- **A stale tenant incarnation outside kernel: tacplus's generated Authorizer** (2026-12-11, #35): kernel now refuses a token whose `tid` is not its tenant's current tid (`TenantIncarnationInterceptor`), but kernel cannot reach the products' doors. The generated Authorizer's `checkHostTenant` admits a caller at-or-below the instance's tenant by NAMESPACE (`/tenants/<name>`), and `checkRouteTenant` compares the request's route tid with the instance's own, never the caller's `tid` claim; so a recreated tenant's new instances admit the old incarnation's unexpired tokens. Proposed for tacplus (not kernel; generated code): in `verifyBearer`, on a tenant-owned instance (`hostTid` set from its subject `/tenants/<tid>/services/<svc>`), refuse PERMISSION_DENIED a token whose `tid` claim is set and differs from `hostTid`; no lookup needed. A shared (`/system`) instance serving tenants knows no current tid and would need kernel's tenant registry (TenantRegistryWatch) or a short token lifetime; and a recreated SUB-tenant is not told apart by `tid` at all (the claim names the top tenant, #32).
- **Tenant SetConfig / UpdateConfig and history** (2026-12-10, #35): designed in docs/tenant-uniconfig.md, not built: GetConfig/SetConfig (replacement with a deletion warning)/UpdateConfig (typed keyed changes, secrets kept), per-change authority (built for UpdateTenantConfig as the grant-management authority; the typed changes reuse it), revisions holding only sanitized copies, and the migration of UpdateTenantConfig (kept as replacement, deprecated, callers moved, then removed). Five questions for Jody are in the doc. Also: oauth marking `OAuthProvider.client_secret` and `OAuthTenantConfig.signin_idp_client_secret` sensitive would let the generated redactor replace `TenantConfigSecrets`.
- **Grant-management authority follow-ups** (2026-12-10, #35): (1) fleet-seatrials: a tenant's own pair that installs or rotates pairs (`tenantAdminGrants`, `tenant settings-writer --as` a tenant pair) needs `KERNEL_TENANT_ADMIN_UPDATE_TENANT_GRANTS` once this kernel is pinned; root (`KERNEL_ANY`) is unaffected; the ceiling `tenant create` gives must include it where a tenant manages its own pairs. (2) Review which oauth `signin` sub-fields and whether `opa.proxy_policy` are non-authority (fail closed today). (3) No mint path compares a person's OPA-evaluated entitlements with the tenant ceiling (cred_pairs are bounded when written). (4) CreateWorkloadKey registers a workload credential on its own grant, outside this rule.
- **Who may delegate a grant no wildcard covers** (2026-12-11, fleet-seatrials#142; DECIDED: Jody chose option (c), built as
  the one-time first-admin bootstrap, STATE.md; still open below: off-catalog literals such as `DOPPELGANGER_*`, which no
  token carries, so no caller can delegate them and fleet-seatrials' ci-T rotation stays refused): #35's
  delegation scope (a changed pair's old and new grants within the caller's own) and tacplus#1256's exact-only
  `STRATUM_SLICE_WRITER_*` grants combine so that only a token that already holds an exact grant can delegate it.
  `seedRootCredPairs` gives root only `buildFullEntitlements()` (`KERNEL_ANY`, `OAUTH_ANY`). So nobody holds the
  slice-writer grants, and no pair holding them can be installed. The same goes for any grant outside the catalog
  (`DOPPELGANGER_*`, compared as a literal, #81): root cannot rotate a tenant admin pair that holds one. The
  Grant-management follow-up (1) above therefore does not hold for those grants: "root is unaffected" is true of
  kernel grants only. `SettingsWriterDelegationTest` proves it. Options, with their consequences:
  (a) Root's seed also holds every exact-only grant, so it can delegate them. This gives root authority it does not
  have today. Stratum admits the slice grants only at or below the tenant, so root could not use them itself.
  (b) An ancestor may grant within the tenant's ceiling, not its own scope. This reopens what #35 closed for every
  ancestor: an unbounded tenant's ceiling is everything.
  (c) A distinct first-pair bootstrap: a tenant with no admin pair may receive its first pair, bounded by its
  ceiling, from an ancestor holding `KERNEL_TENANT_ADMIN_UPDATE_TENANT_GRANTS`. After that, #35's scope applies,
  and the tenant's own admin (holding the slice grants) installs its writer. Authority is given once, when the
  tenant is born, as a ceiling is. The min-admin invariant prevents re-entering that state.
  (d) The tenant's admin pair comes through the registry onboarding (#69), written by kernel, not TenantAdmin.
  This needs the operator's writer and must fit Jody's Dec 9 rule that the fleet pipeline supplies no tenant
  config.
  Recommended: (c). It keeps #35 for every later edit and gives root no new standing authority. It matches Jody's
  "a tenant-side test client may exercise the same authorized API as a real tenant", and seatrials' client-steps
  is already the distinct bootstrap path. Not built: the rule is Jody's.
- **Return `configs` and the people IdP client secrets to the Admiral's sanitized read** (2026-12-10, #71): the read omits them
  because the generated sanitizer cannot redact them yet without breaking consumers' generate. Either (a) the owners mark their
  secrets so Redact<Config> recurses into configs (the name gate's unanswered fields today: admiral.Config.github_app_key,
  triage_token_secret; coop.NodeSelectorRequirement.key, Toleration.key; gateway.Config.external_key_pem; kmaker.Config.token_audience;
  llmproxy.Config.llm_credential, oauth_token_path, openai_token_url; oauth.AppleSignIn.key_id, ClaimMatcher.claim_key,
  ClusterOAuthProvider.client_secret, OAuthProvider.client_secret, OAuthTenantConfig.signin_idp_client_secret,
  ProviderConfig.client_secret, token_endpoint; operator.Config.gitlab_registry_token, llm_credential, llm_credential_services),
  then kernel marks `PeopleIdpCredential.client_secret` and its three identifiers and drops the omissions; or (b) tacplus lets a
  sensitive path cover a oneof's message member (coop's pigeon.FromPigeon) and a well-known type without leaves (operator's
  credentials.CredPair timestamps), and kernel marks `configs` sensitive as d5de0fd did. Check with a consumer build (tenantecho,
  coop, operator) before landing either.
- **The operator admits `member_listener`, not `ratis_listener`** (2026-12-09, #42): kernel's Raft now rides the
  member port on `Config.member_listener` (kernel.proto field 46, default `0.0.0.0:5003`); nothing listens on
  `ratis_listener` (field 37, 5002) any more. The operator's `kernelRaftNetworkPolicy` (pkg/helm/generator.go,
  `KernelRaftPort`) default-denies kernel: it must drop 5002 from its kernel-pods-only ports (Hazelcast's 5001 stays
  there until kernel#47) and admit the member port from every source, as gRPC is (the token is the door), and the
  chart must expose the container port; its pinned generated Go must carry field 46 to read or set it. Until the
  operator and kernel move together, a kernel on this change behind the old NetworkPolicy cannot form its Raft
  group. tacplus-dev/operator, then the fleet's pins.
- **Hazelcast's member traffic onto the same member port** (2026-12-09, #42; kernel#47; roadmap
  `items/fenced-lock-consensus.md`, "Still open"): Hazelcast's members still talk on `hazelcast_listener` (5001)
  with their own transport. The same pattern applies: Hazelcast's `NodeContext`/`Server` swap, its bytes on
  `MemberPort` byte sessions in code (the port `cluster.KernelMemberPort` already builds), then `hazelcast_listener`
  retired the way `ratis_listener` was.
- **Remove `ratis_listener` from kernel.proto** (2026-12-09, #42): retired, kept only so older readers parse it;
  remove (reserve 37) once the operator no longer sets or reads it.
- **A rejoining pod's snapshot can still roll back the tenants map** (2026-12-06, #115): `rehydrateFromSnapshot` now
  restores a tenant config only where the live cluster holds none, but it still puts each snapshot `Tenant` row
  (status, constraints) and project config over the live one, and re-adds a tenant config the cluster deleted while
  the pod was down. A pod whose last snapshot predates a tenant status or ceiling change would undo it on
  rejoin. Proposed: the same live-wins rule (`putIfAbsent`) for the tenants and project maps, and skip entries of a
  tombstoned tid. Not done here: outside the map #115 names, and the boot order of seeds and backfill needs a look.
- **A workload key's public key is unique across tenants only by a read** (2026-12-06, #115): CreateWorkloadKey
  refuses a public key any tenant holds by scanning every tenant's config, then writes one tenant's entry. The
  compare-and-set re-checks the key's own tenant, but two registrations of one public key in two tenants at the
  same moment can both land. Proposed: a `workload_key_by_thumbprint` claim map written with `putIfAbsent` first.
- **Per-caller Mint limits behind a proxy, and the proto's wording** (2026-12-06, #117): a Mint RPC that
  authenticates in its request (MintClientToken, and the bootstrap mints) is bucketed by the peer's address; behind
  an L4/L7 proxy every client shares the proxy's address and one bucket. A per-client bound there needs an
  address the proxy vouches for (PROXY protocol or a forwarded header from a trusted hop), which kernel has no
  config for. `hazelcast.RateLimitConfig`'s comments still say "per peer per method"; they should say "per
  caller (authenticated identity, else address) per method" (a proto comment change, left to a proto change).
- **Enforce the rest of a tenant's pushed sign-in settings** (2026-12-01, #70; the login flow is #26): kernel now
  holds each tenant's `KernelTenantSettings`. It refuses a sign-in into a tenant with none, refuses a people provider
  the settings do not offer, and applies the tenant's token lifetimes. It does not yet act on `signin.Tenant`'s
  `idp` (a tenant-IdP login's `origin_iss` and, for a multi-tenant IdP, `origin_tid` against the authorized IdP),
  `domains`, `join_mode` (ADMIN_APPROVAL for a first membership), `max_proof_age_seconds` or the merge and grace
  durations. Those are #26's binding step, mappings, refuse rule and proof age. #26 should read them from
  `IdentityServiceImpl`'s `tenantSettings` rather than add a second source.
- **A tenant's sign-in settings across a kernel restart** (2026-12-01, #70): as the addendum decided, kernel holds
  the pushed settings in memory only. After a restart, every sign-in into a tenant is refused until its Stratum
  reconnects (0.5 s doubling to 30 s, jittered). Exchanges of an existing session are not sign-ins and keep
  working, on the deployment's lifetimes until the settings arrive. If that window shows in practice, the fix is on
  the publisher's side (reconnect on kernel's readiness), not a kernel-side cache.
- **Stratum pushes the settings** (2026-12-01, #70, tacplus-dev/stratum#62): until a tenant's Stratum is on tacplus
  2.8 with `(spec.record_store).config_push`, and something writes its `TenantSliceRecord` field 1 (Skipper, the
  per-field config write of #35), no one can sign in to a tenant on a kernel with #70. No deployment runs kernel
  from main yet. Before the next minor is deployed, the operator's render must give each tenant's Stratum its
  settings, or the release notes must say tenant sign-in waits on it.
- **Proven merges (#26 K4, 2026-12-10).** Define and enforce the proof rules for both sides of a merge,
  publish the re-resolve event, and revoke affected tokens. A company-born person reaches a personal XID by
  signing in to a personal XID and proving the merge. K3 requires an existing personal link on the survivor.
- **Retire the claim-matcher route into a company tenant once oauth's `signin_tenant` is live** (2026-12-02, #26):
  a people-provider login that OPA's claim matchers route into an org still records a personal link and mints the
  org's token as the XID (`mintPersonToken`). Under the accepted sign-in design a company account is never a personal
  link (Jody's answer D) and a company tenant's tokens carry its pairwise identifier (answer A), so that route should
  go, or refuse a company-classified account, when the account-model switch (tacplus `signin.proto`, through #85)
  says the personal/company split is on. Not done in #26's first part, because it changes what working deployments
  (seatrials' Google sign-in) do before oauth's half ships.
- **A company token's user is not a person for `PersonalIdentity`** (2026-12-02, #26): a company tenant's access
  token carries `/users/<pairwise_id>`, so `CreatePendingApproval` and `GetLinkedAccounts`, which read the caller's
  sub as an XID, do not resolve it to the person. A person proposes an approval with their people-tenant token. Whether a company token
  should resolve its pairwise identifier there is a design question for the approvals record.
- **A company access token's `parent_jti` is the session's, shared across tenants** (2026-12-09, #26): every access
  token a session credential mints carries `parent_jti` = the credential's `jti`. A credential holding two company
  tenants' proofs (MergeCredentials joins them) hands both tenants tokens with the same `parent_jti`, which they could
  compare to correlate one person, against Jody's answer A. kernel reads `parent_jti` for revocation lineage, so it is
  not dropped here. Proposed: a per-tenant parent reference for company tokens (a kernel-side lookup to the credential),
  or refusing to merge credentials whose proofs vouch two company tenants.
- **The token audience from `Config`, and `Bootstrap` reads the fixed config path** (2026-12-01, #93; design in
  #93's comment; parent tacplus-dev/operator#17, whose approval it does not inherit): a new
  `Kernel.Config.k8s_token_audience` (default `schematic-kernel`) replaces the `KERNEL_K8S_TOKEN_AUDIENCE` that
  `ClusterServer` reads. `Bootstrap` stops reading `BOOTSTRAP_CONFIG` and takes `--config`, then tacplus's fixed
  `BOOTSTRAP_CONFIG_PATH` (`/etc/tacplus/bootstrap.yaml`, tacplus#262). A test shows that a different env value
  changes nothing. Why: the uni-config rule (tacplus-dev/roadmap decisions/deterministic-deployments-2026-11-02.md)
  allows no configuration in a pod's environment, and the operator can drop both env vars only once kernel reads
  them elsewhere. The audience is the one kernel requires as the verifier, so it goes on kernel's `Config`, not
  the chassis' grpcconfig. One small merge request. Open questions:
  - re-pin tacplus for the constant, or hard-code the path;
  - land after the operator mounts the fixed path, or keep `BOOTSTRAP_CONFIG` one release as a fallback;
  - whether `KERNEL_KUBE_*` and `KERNEL_WEBAUTHN_*` move in the same change.
- **The kernel in Rust, a parallel rewrite in `rust/`** (2026-12-01, #90; plan in #90's comment): **promoted**
  2026-12-01 (ROADMAP Next, #90; the plan is `docs/rust-rewrite.md`). A Rust kernel
  beside the Java one. It serves the same protos through tacplus's generated Rust and keeps the same state: it
  reads the `KernelDiskState` snapshot through the Rust diskstore, rebuilds the boundaries on start, puts FencedLock
  on openraft and replicates over the member port. It is proven by the existing tests carried over and the fleet's
  checks, and the Java kernel stays in production until Jody calls parity. Why: Rust is the platform's default,
  and kernel is its largest Java service. The rewrite is also where Hazelcast leaves kernel (ROADMAP Later). The
  plan has ten slices (a walking skeleton serving health and the JWKS view first; then keys, the single-node state
  host, service minting, tenants, sign-in, X.509, clustering, the parity run and the switch), roughly 30 to 45
  merge requests. The open questions: the state host is generated by kernel's own Java codegen, not tacplus, so
  who generates it in Rust; replication (one Raft group or Raft plus gossip); proving parity when the JUnit
  tests are white-box; fence continuity at the switch; a whole-cluster cut-over (Java and Rust nodes cannot share
  Hazelcast); and Java changes drifting from Rust until parity.
- **Another service's wildcard in a ceiling covers nothing** (2026-11-29, #81): kernel's generated `Grants`
  catalog holds kernel's grants only, so `TenantAdminServiceImpl.entitlementsSubsetOf` compares a grant from
  outside it (`DOPPELGANGER_DOPPELGANGER_UPDATE_TENANT_CONTEXT`) as its literal token. That bounds it, but a
  sub-tenant ceiling holding that service's wildcard (`DOPPELGANGER_ANY`) does not cover its exact grants: the
  ceiling has to list each one. Generating kernel's `Grants` from the platform's whole grant registry (every
  service's `EntitlementGrant`s, not kernel's alone) would let wildcards compare across services.
- **A ceiling for a top-level tenant from the registry** (2026-11-29, #81): a top-level tenant has no
  `entitlements_ceiling` (the registry and the boot seed write none, and no RPC sets one), so it is unbounded,
  like the tenants root above it. If an operator should bound what one tenant's pairs may hold, the place is a
  ceiling on its `TenantRegistryEntry`, applied by `TenantRegistry.apply` (and to existing tenants, which
  `seedBootstrapTenant` leaves as they are today).
- **The fleet renders the GCE allow-list, and lets kernel reach Google** (2026-11-29, #80; tacplus-dev/roadmap
  decisions/offcluster-tokens-2026-11-28.md): kernel takes a GCE instance identity token once
  `Config.gce_identity_audience` is set, for the delegates whose `cloud_identities` list a `CLOUD_VENDOR_GCP`
  `(gcp_project_id, expected_identity)` pair (README.md, Workload tokens for VMs outside the cluster). Nothing
  sets them yet: the fleet's pipeline should render the audience and one delegate per looper VM service account
  from what cloud's pipeline creates (the issue leaves that to the fleet). Kernel's pods also need egress to
  `www.googleapis.com:443` for Google's JWKS, and the VM a route to `minter.Minter/MintServiceToken` from outside
  the cluster. Until all three exist, looper#283 has nothing to call.
- **Taking an account off the GCE allow-list needs a kernel roll** (2026-11-29, #80): kernel reads
  `Config.delegates` once at boot (ClusterServer), so a delegate the fleet drops keeps minting on every kernel
  that has not restarted on the new config. `Config` says delegates are hot-reloadable, but nothing re-reads
  them. Reloading the delegates with the config (or carrying the allow-list in the ConfigOverride path) would make
  a removal take effect without a roll; until then, `RevokeWorkload` on the identity is the immediate stop.
- **Move the base images' digests when the base publishes fixes, not by hand** (2026-11-17, #67): the Dockerfile
  now pins `busybox` and `gcr.io/distroless/java25-debian13` by index digest (Jody's decision on #67), so the
  base's Debian fixes (#66's HIGH, #67's 79 MEDIUM/LOW) reach kernel's image only when someone moves the digest.
  Nothing tells anyone to: the nightly report keeps listing the fixed advisories until a person resolves the tag
  again. A nightly step (looper-scan, or Renovate's `docker` manager with `pinDigests`) that resolves each
  FROM's tag, compares it with the pinned digest and opens one bump commit or issue when they differ would make
  the fix land in the next patch without anyone watching distroless.
- **One launcher pin for the release images and the fleets** (2026-11-13, #7; 2026-11-15, #22): the release image
  takes the launcher release the Dockerfile pins (tacplus-dev/launcher v0.1.0, its sha256 verified, #22).
  fleet-seatrials' `images/pins.yaml` pins c575e14 and puts that build beside the Dockerfile, which the
  Dockerfile no longer reads, so the fleet's build of kernel now runs v0.1.0 as well; eventbus, stratum and
  llmproxy still copy `launcher-linux-<arch>` from their build context. Each taking the launcher release by
  version and sha256, as kernel does, and the fleets dropping their launcher build, would keep them the same.
  Here, `.github/workflows/release.yml` still builds the launcher at `LAUNCHER_COMMIT` and passes it to
  `ci/release-image.sh`, which no longer reads it: its checkout, setup-go and launcher steps, `LAUNCHER_COMMIT` and
  the `target/launcher` argument (with `LAUNCHERS` in the script) can go, by a person (the looper's credential may
  not change `.github/workflows/`).
- **Pin the Dockerfile's `busybox` setup stage by digest too** (2026-11-17, #66): #66 pins the distroless base
  by its index digest, so a base change is a commit. The `setup` stage (`FROM busybox`, only `mkdir` of `/data` and
  `/app/data`) is still unpinned: nothing of it ships but two empty directories, so it is no security finding, but
  the build is not reproducible while it floats. Pin it by digest, or drop the stage for `COPY --chown` of an
  empty directory from the build context.
- **Run SpotBugs in `just gates`, as the security job runs it** (2026-11-14, #62): the security job's SpotBugs
  (USO_UNSAFE_OBJECT_SYNCHRONIZATION, HIGH) is the first thing that read kernel's synchronized blocks, two
  builds after the code landed, and its report is private, so a looper reproduces each finding by hand
  (`spotbugs -textui -effort:max` on a fixture, #62). The `spotbugs-maven-plugin` in `mvn verify`, with the
  job's effort and threshold (or the job's own invocation on `server/target/classes`), would fail the change
  locally and in the land, with the line and the pattern in the output anyone can read. Same story as the
  advisory check above: the gate that catches it is the one that runs on every change.
- **Refuse a reserved `extra_claims` key when the proxy policy is loaded** (2026-11-03, #41): kernel refuses one at
  every mint, which is where it sees the result; it never loads the Rego. A policy is loaded by opa from what the
  deployment (operator) hands it, and `extra_claims` is computed per request, so a load-time check could only be a
  lint of the policy's literal keys (or a test evaluation) in whichever of those owns the policy. That is an opa or
  operator issue, once one of them is named its owner.
- **Decide `tid` on external tokens with kernel#32** (2026-11-03, #40): #32 stamps `tid` on user, session, service
  and device tokens. It does not mention the external token. #40 makes sure no policy can set `tid` there. Once
  `tid` is a `JwtPayloadType` name, `EXCLUDED_CLAIM_KEYS` stops it being forwarded from the user token, so an external
  token will carry no `tid` unless #32 derives one at mint, the way it derives the others. *Resolved by #32
  (2026-11-15): the signature stamps every token whose namespace is in a tenant, the external token included; the
  tenant's name is already in its `namespace`, so the tid adds nothing secret (IDENTITY.md, #32, "Decided here").*
- **A `TokenWrapper` method to drop a claim, in tacplus** (2026-11-15, #32): the Java `TokenWrapper` can set a payload
  claim but not remove one (`setCustomField("", ...)` leaves an empty value, and the generated readers call an empty
  `tid` malformed). Kernel drops a cloned token's `tid` on the proto builder (`removePayload`) at each of its three
  clone sites and refuses, at the signature, a token carrying a tid it did not resolve, where a `removeCustomField`
  would let the signature simply strip it. A tacplus issue, once the chassis API is the place to ask.
- **A tenant namespace with no kernel record mints without a `tid`** (2026-11-15, #32): #19 keeps a mint into
  `/tenants/<x>` allowed when kernel holds no tenant record for `<x>` (a deployment naming it in delegates or policy).
  Such a token now carries no `tid`, and the generated readers refuse its tenant-scoped calls. Once every deployment's
  tenants are kernel records (the operator renders `Config.tenants`, #3), refusing the mint itself would fail closed
  one hop earlier; that is a change to #19's rule for Jody to decide, not something #32 did.
- **Should a sub-tenant's token name its own tid?** (2026-11-15, #32): the contract (tacplus#284, #32) says the tid of
  the tenant at the *top* of the namespace, so `/tenants/acme/prod`'s tokens carry acme's tid while its service
  subjects are rooted at prod's own tid (#23). Generated routing matches the request's target-tenant tid to the
  instance; if sub-tenants are ever routed as tenants of their own, the claim and the subject would have to agree,
  and the contract would change in tacplus first.
- **A grammar for tenant names** (2026-11-02, #31): `CreateTenant` checks only that the leaf is non-empty and not
  tid-shaped (the boot seed adds "no `/`"), so upper case, dots or spaces pass, and the name becomes a SPIFFE path
  segment and a delegate key. One rule (say `^[a-z0-9][a-z0-9-]{0,62}$`, minus the tid shape), checked in
  `TenantIds` beside `rejectTidShapedName`, would keep create and seed from drifting apart.
- **Gates for a contract change before tacplus#205** (2026-11-02, #31): a dependency depends back on kernel, so
  `just gates` merges kernel's *published* proto beside the checkout's and refuses any `kernel.proto` change
  until it is on main. #28 and #31 got past it with a private tacplus home whose `.gitconfig` points
  `https://github.com/tacplus-dev/kernel.git` at a bare clone of the checkout's HEAD (`LOOPER_WORK` set to it, so
  the shared home is untouched). A `just gates-contract` recipe doing that would make it one command until
  tacplus#205 is fixed.
- **Refuse a foreign member-port audience when a workload key is registered** (2026-10-30, #30): `CreateWorkloadKey`
  accepts any `member:<x>` in `audiences`; the exchange refuses every one but `member:<the subject's own svc>`
  (and all of them for a workload subject). Refusing at registration would surface the mistake to the admin
  instead of to the workload at its first exchange.
- **Carry the member-port audience rule into the kernel rewrite** (2026-10-30, #30): the rewrite without Hazelcast
  must keep `member:<svc>` own-label-only and at most 5 minutes (`IdentityServiceImpl.assertOwnMemberAudience`,
  `MEMBER_TOKEN_MAX_TTL_SECONDS`); `MemberPortAudienceTest` is the contract to port with it. tacplus#212 and
  stratum#17 depend on it.
- **One source for Java dependency versions** (2026-10-27, #12): `proto/dependencies.yaml` `lang.java.dependencies`
  and the poms (root `pom.xml`, `tacplus/pom.xml`) both state versions, and `tacplus build` on 2.4 writes
  neither pom, so the two drift unless every bump edits both by hand (#12 did). Either drop the Java list
  from `dependencies.yaml`, or have the poms take every version from it (or check in `just gates` that
  they agree).
- **An advisory check in the gates or CI** (2026-10-27, #12): Bouncy Castle 1.80 carried two CRITICAL
  advisories until a nightly scan found them. An OSV check of the resolved `mvn dependency:list` (or the
  OWASP dependency-check plugin) in CI would fail the build when it happens, not the next scan.
  #13 is the same story for transitive Jackson (2.17.0 via opa, 3.1.4 via mcp), now pinned by BOM in the
  root pom: a pin only holds until the next advisory, so the check is what keeps it honest.
  #21 is the third: Guava 33.5.0-android via gRPC 1.79.0 (GHSA-xxph-c9ww-hj94), now pinned at 33.7.2-android.
  The check has to scan the built `kernel.jar`, not only the resolved tree (2026-11-04, nightly scan, #43, #44):
  Netty 4.1.127 shaded inside ratis-thirdparty (1 CRITICAL) and Jackson 2.21.2 shaded inside Hazelcast 5.7.0
  (8 HIGH) never appear in `mvn dependency:list`, so an OSV check of it passes. `trivy rootfs --scanners vuln
  server/target/kernel.jar` reads the bundled `META-INF/maven/*/pom.properties` and finds both. Hazelcast 5.7.0
  also shades Jackson 3.1.2 (`tools.jackson`, the same 8 HIGH), which a `kernel.jar` scan cannot see: the uber
  jar keeps one `pom.properties` per artifact, and kernel's own 3.1.8 overwrites Hazelcast's (and Hazelcast's
  2.21.2 overwrites kernel's 2.21.8). The check must scan each dependency jar before shading (or read each copy's
  `PackageVersion`), not the merged `pom.properties` (decisions/2026-11-04-hazelcast-shaded-jackson.md).
- **The build's security checks cover none of kernel's Java dependencies or bytecode yet** (2026-11-12, nightly
  scan; tacplus-dev/looper#49): the latest `security-kernel` report (eb21f7aa) lists OSV-Scanner as "Not analyzed"
  (`failed resolution for .../codegen/pom.xml: ... version Maven:com.github.tacplusdev.kernel:kern...`: it cannot
  resolve the reactor's own SNAPSHOT `kernel-model`, which is in no registry) and SpotBugs too ("the gates compiled no
  target/classes", although `mvn verify` writes `server/target/classes` and the other modules' classes). So the
  build's floor checks no Maven advisory and no Java bytecode for kernel, and only this nightly scan does (#57, #58).
  The fix is in looper-scan (resolve the reactor as `mvn dependency:list` does, or scan its output, and keep each
  module's `target/classes` in the gates job's `built/` artifact), not in this repository: a tacplus-dev/looper issue.
- **Refuse the Hazelcast client protocol on kernel's member port** (2026-11-04, #44): kernel uses no Hazelcast
  client, but with the advanced network config off, open-source Hazelcast accepts clients on 5001 beside members,
  so anything reaching the port can put a `HazelcastJsonValue` and drive the shaded jackson-core 3.1.2. An
  advanced network config with a member endpoint and no client endpoint would close that surface (not the
  member one, #24). Needs a test that a `HazelcastClient` is refused, and a check that nothing (tooling,
  debugging) connects as a client today.
- **Keep a "stays open" issue's number away from closing keywords** (2026-11-13, #59): #44 was to stay open until a
  patched Hazelcast, but GitHub closed it when a93f085 reached main: its message wraps "the check that" / "closes
  #44" across a line, and "closes #44" is a closing keyword. Landed commits that only record a wait should say
  "(#N)" or "for #N", never "closes/fixes/resolves #N". A check in the manager's land (a tacplus-dev/looper issue)
  could refuse a closing keyword naming an issue its run leaves open.
- **The shaded-Jackson exception expires 2026-12-14** (2026-11-13, #59; expiry from the batch on #48, 2026-11-14):
  `security-exceptions.yaml` accepts Hazelcast 5.7.0's 8 shaded-Jackson HIGH until then (Jody, #59). When it expires the security gate goes red and
  the decision is revisited; when a Hazelcast with Jackson 2 >= 2.21.7 and 3 >= 3.1.7 ships, bump
  `hazelcast.version`, remove the eight entries and close #59 (decisions/2026-11-04-hazelcast-shaded-jackson.md).
- **Scope a security exception to where it applies** (2026-11-14, #48): looper-scan matches an exception by finding
  id or alias only, and a trivy finding's id is the bare CVE, a spotbugs one the bare rule. So #59's entries accept
  their CVEs in kernel's own Jackson too, and an exception for one generated spotbugs hit (CollectionRuntime's
  USO_UNSAFE_OBJECT_SYNCHRONIZATION) would accept the rule everywhere. An optional `where` (a path or package
  pattern matched against the finding's `where`) would let an entry name only the copy decided on; a
  tacplus-dev/looper change. Update (nightly scan, 2026-11-21): looper-scan now reads an entry's `where` (README:
  Security checks), and the build's report of 1259efb warns once for each of the 10 entries without one ("has no where: it
  accepts <id> in every file (scope it: where)"). What remains is kernel's: give #59's eight entries a `where` naming the jars
  that shade Hazelcast, so a downgrade of kernel's own Jackson is reported again (the USO entry is gone: #62 removed
  it once tacplus 2.6.14 was pinned). The scope of an accepted risk is Jody's decision, recorded on #59.
- **Drop the ratis-thirdparty pin with the next Ratis bump** (2026-11-04, #43): `ratis-thirdparty.version` (1.1.1)
  in the root pom overrides the 1.1.0 Ratis 3.3.1 asks for, for its shaded Netty. Once a Ratis release asks for
  `>= 1.1.1`, remove the property and its `dependencyManagement` entry, or the pin will later hold thirdparty
  *below* what Ratis needs. `ShadedNettyVersionTest` keeps the shaded Netty at 4.1.137.Final or later either way.
  #42 (Raft over the member port) starts its Ratis pin from this one.
- **Rolling Ratis upgrades, before production** (2026-11-04, #43): #43 moved Ratis 3.2.1 to 3.3.1, and whether a
  mixed 3.2/3.3 group works was not tested: a deploy of it restarts the whole FencedLock group at once, accepted
  only because nothing is in production (Jody, #43). Before production, a Ratis bump needs a mixed-version group
  test (or a documented whole-group restart in the deploy). For tacplus-dev/roadmap's PRODUCTION.md, which the hub
  keeps.
- **Drop the Guava pin with the next gRPC bump** (2026-10-28, #21): `guava.version` in the root pom overrides
  what gRPC asks for. Once a gRPC release depends on Guava `>= 33.7.2` and kernel moves to it, remove the
  property and its `dependencyManagement` entry, or the pin will later hold Guava *below* what gRPC needs.
- **Drop the plexus-utils override on maven-shade-plugin** (2026-11-02, #33): the root `pluginManagement` gives shade
  plexus-utils 3.6.1 (GHSA-6fmv-xxpf-w3cw); shade 3.6.1 asks for 3.5.1 and 3.6.2 for 3.6.0. Once a shade release asks
  for `>= 3.6.1` and fleet-dev pins it, remove the override, or it will later hold plexus-utils *below* what shade
  needs. An advisory check of plugins has to read the plugin realm (`mvn -X package`, `Populating class realm
  plugin>...`): `dependency:resolve-plugins` reports the plugin pom's version, not the override. Not covered by #33:
  `codegen` (a Maven plugin) compiles against plexus-utils 3.5.1, `provided` through maven-plugin-api 3.9.9; at run time
  it gets whatever the running Maven core ships, so that one moves with the Maven version, not with a pin here.
- **Drop the other build-plugin plexus-utils and commons-io overrides** (2026-11-03, #36): the root `pluginManagement`
  also gives plexus-utils 4.0.3 to compiler 3.15.0, clean 3.5.0, plugin-plugin 3.15.1 and antrun 3.2.0, plexus-utils
  3.6.1 to resources 3.5.0 (#68; jar 3.5.1 needs none, and its override came out),
  plexus-utils 3.6.1 to protobuf-maven-plugin 0.6.1 and os-maven-plugin 1.7.1 (GHSA-6fmv-xxpf-w3cw), and commons-io
  2.21.0 to compiler (GHSA-78wr-2p64-hpwj). Same rule as shade's: remove each once a release of that plugin asks for
  a fixed version and fleet-dev pins it. protobuf-maven-plugin and os-maven-plugin have no newer release, so theirs
  stay. os-maven-plugin is now a plugin with `<extensions>true</extensions>` rather than a build `<extension>`,
  because only a plugin takes `<dependencies>`; server declares it but nothing there reads `os.detected.*`, so it
  could go from server altogether. build-helper (3.6.2) and exec (3.6.4) moved to fleet-dev's pins and need none.
- **Drop the plexus-archiver override** (2026-11-03, #37): the root `pluginManagement` gives plexus-archiver 4.15.0
  to plugin-plugin 3.15.1 (which asks for 4.10.0; jar's came out with jar 3.5.1, #68), because it loads aircompressor 0.27
  (GHSA-vx9q-rhv9-3jvg, HIGH) and 4.15.0 no longer depends on aircompressor. Remove each once a release of that
  plugin asks for plexus-archiver 4.15.0 or later (the fixed lines are 4.0.0-beta-2 today) and fleet-dev pins it.
  With the override, `kernel.jar` and the other module jars have the same entries with the same CRCs as without.
- **Drop the plugin-plugin guava and jsoup overrides** (2026-11-16, #64): the root `pluginManagement` gives
  plugin-plugin 3.15.1 guava 33.7.2-jre (it asks for 33.2.1-jre through maven-core 3.9.9: GHSA-xxph-c9ww-hj94, HIGH)
  and jsoup 1.23.2 (it asks for 1.18.1 through maven-plugin-tools-generators: GHSA-65r4-943x-97jj, HIGH, and
  GHSA-pmhh-3w7g-xqp8). The jsoup one comes out on a move to plugin-plugin 3.16.0 (jsoup 1.23.2); the guava one only
  once a plugin-plugin release asks for guava >= 33.7.2 (3.16.0's maven-core 3.9.16 still asks for 33.6.0-jre).
  The build's security checks scan the built jars, not plugin realms, so a plugin realm's advisories are found only
  by reading `mvn -X` (see shade's entry above) and querying OSV for its jars.
- **Drop the commons-beanutils override on maven-dependency-plugin** (2026-11-16, #65): the root `pluginManagement`
  pins maven-dependency-plugin 3.11.0 (the justfile's `mvn dependency:copy` otherwise ran whatever the running Maven
  defaults to, 3.7.0 under 3.9.16, with dom4j 1.1, velocity 1.7 and commons-beanutils 1.7.0) and gives it
  commons-beanutils 1.11.0, because 3.11.0 asks for 1.9.4 (GHSA-wxr5-93ph-8wr9, HIGH). Remove the override once a
  dependency-plugin release asks for `>= 1.11.0`.
- **Drop Javalin from the generated Java chassis, in tacplus** (2026-10-27, #16): kernel moved Javalin
  6.7.0 -> 7.2.4 because Jetty 11 has HIGH advisories and no fixed 11.x on Maven Central. But nothing
  serves HTTP through it: the tacplus-generated `GrpcServer` declares a `Javalin httpServer` that is never
  assigned (only `stop()`ped if non-null), and `ServiceImplementation.registerRESTEndpoints(Javalin, …)` is
  a no-op in kernel's `ServiceManager`. Javalin and Jetty are dead weight on every Java service's
  classpath and its advisory surface. tacplus could drop them from the Java generator (or, while REST
  endpoints are still planned, at least emit Javalin 7 for every Java service, not just kernel).
- **A start check for the release image** (2026-10-27, #17): this repository has no workflow that builds
  `Dockerfile` (the issue's `package-arm64` job is not here, only `planning-files.yml`), so a base image
  move is checked only by hand. #17 did it with a stand-in launcher and a generated config baked into a
  derived image; booting the kernel to "Kernel node ready" in CI would catch a base that breaks it.
- **Ratis JMX bean fails to register** (2026-10-27, #17): on boot Ratis logs
  `ERROR JmxRegister ... MalformedObjectNameException: Invalid character ':'`, because the Raft peer id is
  `host:port`. Harmless (the node still becomes leader and ready) and the same on java21-debian12 and
  java25-debian13, but an ERROR on every boot is noise: quote the id, or a peer id without `:`.
- **Raise `maven.compiler.release` to 25, platform-wide** (2026-10-27, #17): the image now runs Java 25;
  the compile target stays 21 because tacplus may set the Java line for every service. Decide it there.
- **A deleted tenant's old tokens must not reach a new tenant of the same name** (2026-10-27, #19): DeleteTenant
  now refuses every mint into the deleted tenant, but the refusal ends when a tenant of the same name is created:
  tokens, grants and delegates name the tenant by name, not by tid (#3 left SPIFFE paths and grants on the name).
  A refresh token (24h) or offline token (90 days) issued in the old tenant would then mint in the new one. Either
  name the tid in token namespaces and SPIFFE paths, or refuse a token whose `iat` predates the latest tombstone
  of its namespace (the `TenantIdRow.tombstoned_at_ms` is already there).
  #23 closed the service-token half: a tenant-owned service's subject names its tid, and a tombstoned tid is refused.
  User and session tokens still name the tenant only by its name.
- **The operator drops a deleted tenant's delegates and grants** (2026-10-27, #19): kernel refuses every mint
  through a deleted tenant's `Config.delegates` (and their Kubernetes service-account matchers) and revokes its
  `Config.grants`, but both are the deployment's config and stay in it. The decision's flow (kernel, then
  operator, then nsproxy) should end with the operator no longer rendering them. That is an operator issue.
- **Index tombstoned tids by namespace if the mint check shows up in profiles** (2026-10-27, #19):
  `TenantIds.deletedTenantOf` costs one keyed read per namespace segment when the tenant and project records exist,
  but reads every `TenantIdRow` (`ConfigMap.proto()`) on each mint for a namespace kernel has no record of. Those
  are deleted tenants, and tenants the deployment names only in its delegates. A namespace-keyed view of the
  tombstones would make that one read too.
- **`just gates` fails on any change to `proto/services/kernel.proto`** (2026-10-27, #19): `tacplus build`
  resolves kernel's proto again as a dependency of a dependency (`tacplus-dev/kernel` at `latest`, which is
  origin/main) and refuses the merge: `proto file "services/kernel.proto" conflicts between sources
  ".../checkout/proto" and "/tmp/tacplus-dep-…": same path, different contents`. A comment-only edit is enough.
  So no kernel contract change can pass the gates before it is pushed, which rule 5 forbids. #19 took its two
  proto comment edits back out (PersonMembership's no-delete rule and DeleteTenant's scope; IDENTITY.md says
  both). tacplus could let the local `src` win over a dependency's copy of the same repository, or skip a
  dependency whose repository is the one being built.
  #20 needed two new fields (`Person.last_signed_in_at_ms`, `Config.xid_ageing_period_seconds`), so it could not
  take them out. It ran the gates before the push with a private tacplus HOME whose `.gitconfig` points
  `https://github.com/tacplus-dev/kernel.git` at a local clone holding the change (`url.<clone>.insteadOf`;
  `LOOPER_WORK=<dir> just gates`), and ran them plain on main after it. That works for any contract change until
  tacplus handles it.
- **The people service takes over XID ageing** (2026-10-27, #20): `IdentityGraph.ageOut` and the sign-in time that
  `resolveOrCreate` and `mergePeople` record are part of the graph's contract now. tacplus-dev/people#1 should carry
  both, and `Person.last_signed_in_at_ms` with them, so the sweep (`XidAgeing`) keeps working when the graph moves.
- **Check that no generated service reads the caller's tenant from the SAN** (2026-10-28, #23): a tenant-owned
  instance's SPIFFE ID now names its tenant's tid (`/tenants/<tid>/services/<svc>`), while its token's `namespace`
  claim keeps the name. Kernel's own generated `SecurityAuthenticator` took a service caller's namespace from the
  subject and had to be changed (codegen `callerNamespace`); the Java chassis `Authorizer` reads the claim, and
  `ServiceConnection` matches peers on the service path only. The Go and Rust chassis, the generated policy
  (`target_namespace_field`, tacplus-dev/tacplus#170) and any hand-written service were not checked here. A tacplus
  issue should check that each takes the caller's tenant from the `namespace` claim, never from
  `Spiffe.namespaceFromSpiffe` of the peer's SAN or `sub`.
- **Carry the tid subject into `kernel.proto`'s comments** (2026-10-28, #23): the `Delegate` and `tenant_namespace`
  comments still say a tenant-owned instance is `spiffe://<td>/tenants/<tenant>/services/<name>` and takes its
  namespace claim from it. #23 left `kernel.proto` alone because any edit fails the gates before the push (the #19
  proposal above); IDENTITY.md records the change. The next contract change should carry the comment fix.
  Done in #28 (the `Delegate` and `tenant_namespace` comments name the tid).
- **Kernel's Hazelcast members admit any peer: give them the member admission Stratum gets** (2026-10-29, #24):
  kernel's member traffic is plain, unauthenticated Hazelcast (`KernelMemberTransportTest`). Anything that reaches
  the member port (5001) and knows the cluster name joins, and reads and writes every map, signing keys and
  identity state included. Open-source Hazelcast has no member TLS. Until #24, the SeaBeam
  `hazelcast.internal.override.enterprise` flag hid this: it got an `SSLConfig` past the Enterprise check, and the
  open-source pipeline then ignored it. The `SSLConfig` was also only in the unused `HazelcastFactory`. The
  admission design being settled for Stratum (tacplus-dev/stratum#17: member mTLS with a root of trust per tenant
  on Jody's direction, falling back to option A, an in-process TLS forwarder, because open source can't do it)
  should cover kernel's members too. Until then, a NetworkPolicy on kernel's member port (operator) would admit
  only kernel pods. ROADMAP Later removes Hazelcast from kernel; this is the exposure until then.
  Settled 2026-10-29 (Jody, on #24): the generated member port (tacplus-dev/tacplus#212: server TLS plus
  `member:<svc>` tokens, which kernel mints since #30). It is on tacplus main but in no release yet (2.5.x lacks
  `option (spec.member_port)`), so #24 adopts it once the floor can move to 2.6 (tacplus-dev/tacplus#213). The
  port may move onto gRPC first (tacplus-dev/tacplus#259); the adoption is the same.
  Superseded 2026-11-06 (Jody, on #24, closed as done): kernel's Hazelcast is not wired onto the 2.6 loopback member
  port, which is planned to go away. Its real protection is #42 on tacplus-dev/tacplus#259's gRPC member port, or
  Hazelcast leaving kernel. Meanwhile there are no public IPs, and the interim NetworkPolicy (tacplus-dev/operator#20)
  selects kernel. That policy limits the Raft port to kernel pods but leaves 5001 open to the deployment's own
  namespaces. Restricting 5001 too is the one-line change operator#20 held back until it is verified on a live
  kernel cluster. PRODUCTION.md's security review (tacplus-dev/roadmap) should list this traffic.
- **`kernel.proto` claims Hazelcast mTLS that does not exist** (2026-10-29, #24): the `tls` and `cluster_ca`
  comments say they are used for "Hazelcast mTLS" and its trust, and the `option (spec.smb)` comment says kernel
  uses its SMB member cert "for Hazelcast peer mTLS". Kernel has never configured member TLS that works, and
  nothing implements `Handler.newSmbCert`. Fix the comments with the next contract change (the #19 proposal), or
  with the admission work above. Done in #28 (`tls`, `cluster_ca` and `option (spec.smb)` say member traffic is plain).
- **A cluster-wide replay set for client-minted proofs** (2026-10-30, #28): `seenProofJtis` is per kernel node, so a
  captured assertion can be replayed once per other node inside its window. Workload keys widen that window from 60s
  to 300s (the issue's cap). A cluster-wide TTL map (or the FencedLock) would make "a `jti` is refused on reuse" hold
  across nodes, for cred_pair, device and workload-key proofs alike.
- **`aud` on `MintClientTokenRequest`, in tacplus** (2026-10-30, #28): the request (tacplus's `sys/tokenrequest.proto`)
  has no audience, so a workload key gets a kernel access token from `MintClientToken` and then exchanges it via
  `MintToken` for each service token: two calls where one would do. An `aud` / `service_auds` on the request would let
  `MintClientToken` return the service tokens directly, as `MintToken` batches them.
- **Workload-key use is a config write** (2026-10-30, #28): `last_used_at` lives in the tenant's config, as the issue
  asks, so recording it replaces the tenant's whole config entry (at most once an hour per key). A mint racing an
  `UpdateTenantConfig` on another node can lose one write. If that ever matters, compare-and-set on the entry, or
  keep `last_used_at` in its own row keyed by key id.
- **Workload keys in the CLI and the gateway** (2026-10-30, #28): `CreateWorkloadKey`, `ListWorkloadKeys` and
  `RevokeWorkloadKey` are new external `TenantAdmin` RPCs. Whatever fronts `TenantAdmin` and `MintClientToken` for
  external clients (the gateway's C2S routes, an admin CLI) should carry them; docs/workload-keys.md uses `grpcurl`.
- **Kernel issues its own serving certificate** (2026-10-30, #29): `Kernel.Config.tls` (field 11, `assert_required`)
  is signed by the operator with the cluster CA key at deploy time (`Pki.NodeTls`, operator `deploycrypto.go`). Kernel
  could issue it to itself from its node intermediate (`signing_ca`), the way it issues every service's certificate,
  which removes one more deploy-time use of the cluster CA key. It changes a public config contract (`tls` optional or
  gone) and the operator must stop minting `NodeTls`, so it needs its own roadmap entry. Kept out of #29 (Jody's answer
  on the issue): kmaker's retirement does not need it.
- **Pin the default-lifecycle Maven plugins** (2026-11-02, nightly scan): the root pom pins compiler, shade, exec,
  antrun and build-helper, and clean, resources, jar, install and deploy at fleet-dev's pins (#68), but surefire (3.2.5)
  and site (3.12.1) come
  from whichever Maven runs the build (3.9.16 on the scanner). So their versions, and their advisory surface, change with
  the runner, not with a commit here. An OSV check of `mvn dependency:resolve-plugins` finds advisories only on those
  build-time classpaths, none on what ships in `kernel.jar`: surefire 3.2.5 brings guava 16.0.1 (GHSA-xxph-c9ww-hj94) and
  maven-core 3.2.5, and site 3.12.1 brings Jetty 9.4.46, velocity 1.7, dom4j 1.1 and jsoup 1.10.2 (site is not
  part of `verify`). Pinning current releases in `pluginManagement` makes the build reproducible and lets the advisory check
  above cover plugins too. The justfile's `mvn dependency:copy` was the same case outside the lifecycle: unpinned, it ran
  maven-dependency-plugin 3.7.0 under Maven 3.9.16, with dom4j 1.1, velocity 1.7, ...; #65 pinned it to 3.11.0.
- **maven-compiler-plugin is behind fleet-dev's pin** (2026-11-17, #68): fleet-dev `dependencies.yaml` (11548b3) pins
  compiler 3.16.0; the root pom has 3.15.0, with plexus-utils 4.0.3 and commons-io 2.21.0 overrides (#36). Move to
  3.16.0 and drop whichever override it no longer needs (read its realm under Maven 3.9.16 with `mvn -X`). Not part of
  #68, which covers the default-lifecycle plugins only.
- **ROADMAP "Now" names floor 2.4; the floor in force is 2.6** (2026-11-06, #46): Jody's decision on #46 asks for
  "Now" to name the floor in force, but a looper may not push a commit touching ROADMAP.md. The line to change:
  "Unreleased; tacplus floor 2.4." becomes "Unreleased; tacplus floor 2.6 (2.6.1 pinned in tacplus.lock)."
- **Make `just verify` a gate again, in the pinned build image** (2026-11-06, #46): the justfile says `verify` is
  not a gate because "the compiler image has no mvn". Since #46 tacplus runs in the build image tacplus.lock pins
  (tools/tacplus.sh), which carries every toolchain; whether it resolves the proofs' classpath there is untried. 2.6
  also made formal verification no gate in tacplus itself (tacplus#275), so this is a choice, not a fix.
- **X509Mint logs under its own random id, not the request's `trace_id`** (2026-11-15, nightly scan; tacplus-dev/looper#51):
  `IdentityServiceImpl.doX509Mint` mints `traceId = UUID.randomUUID()` and stamps every `X509Mint[...]` log line and
  `ServiceIntermediateCa`'s timing logs with it, while `X509MintRequest.trace_id` (field 200, tacplus
  `pkg/proto/sys/tokenrequest.proto`) is never read. Not a trace-propagation finding: the handler makes no downstream
  call (the intermediate CA lives in kernel's own CaMap state), so nothing drops the trace. But a certificate mint cannot
  be joined to the request's trace tail from kernel's logs. Use the inbound `trace_id` when set and fall back to the
  random id only when empty; one log assertion in a test. Reading of 2026-11-15: every other handler path that reaches a
  generated client (the two OPA clients) carries `request.getTraceId()`, and `OpaTracePropagationTest` covers each
  (`looper-trace check` reads no Java: "198 Java files: read their handlers yourself"). The Kubernetes TokenReview call
  (`TokenReviewKubernetesTokenVerifier.verify`, caused by a MintToken with a projected SA token) is HTTP to the API
  server, not a generated client, and has no field for tacplus's `trace_id`; it carries none and needs no marker under
  the README's definition.
- **The tenant registry needs its writer and its Stratum** (2026-11-20, #69): kernel follows
  `kernel.TenantRegistryEntry` in the Stratum `Config.tenant_registry_tid` names, but nothing writes the registry
  yet and no deployment renders that Stratum. Needed in tacplus-dev/operator: render a Stratum instance for the
  system tenant (operator#2 renders none yet) and put its tid in kernel's config; write a tenant's entry, a new
  `version` each time, through the record write surface when it approves the tenant (as its `/system` delegate
  `operator`, which it already has), with each tenant-owned service's service account and authorized services; then
  stop rendering `Config.tenants` and the per-tenant `Config.delegates`. A /system Stratum (an instance outside
  `/tenants/<tid>`) is not routable today (tacplus `TenantConnections`); if the platform wants one, that is a
  tacplus and stratum change, and kernel's config field goes.
- **Reserve `Config.tenants` after one minor release** (2026-11-20, #69): deprecated by the registry, still seeded
  so deployments move over without a gap. Once the operator writes the registry, reserve field 41 and drop
  `TenantAdminServiceImpl.seedBootstrapTenants` from boot (the registry applies entries through
  `seedBootstrapTenant`).
- **The tenant's Stratum slice needs a home before `Config.tenants` is reserved** (2026-11-28, #34): each tenant's
  Stratum seed members ride `BootstrapTenant.stratum` (#34), on the deprecated field, and the reserved `people`
  tenant is listed there for its slice alone. Reserving field 41 (above) would drop them. Before that, the
  operator's derived per-tenant state needs another carrier: `TenantRegistryEntry` gaining the slice (people has no
  registry entry), or a list of its own in `Config`. The choice is Jody's.
- **Kernel's backend pin and tacplus's generated pin read one key two ways** (2026-11-28, #34; tacplus-dev/tacplus#1009):
  kernel's ConfigState server, generated by kernel's own codegen
  (`authenticator_tenant_pinned_reads.java.template`), admits a `/tenants/<t>` caller to the entry keyed
  `/tenants/<t>`. tacplus's generated Java pin admits it to the entry keyed `<t>`. tacplus#1009 makes tacplus's admit
  both forms. Once it ships, `TenantPinnedReadTest`'s "bare leaf is denied" assertion and the kernel template
  should be checked against the contract USER.md then states, so that both pins say the same thing.
- **A tenant leaving the registry is not deleted** (2026-11-20, #69): a registry Delete drops the tenant's derived
  delegates and keeps its record, since deletion purges what kernel holds (#19). Whether a registry Delete should
  run that purge, or only suspend the tenant, is a decision for when the operator un-approves tenants.
- **Registry status is per kernel node** (2026-11-20, #69): every kernel node follows the registry on its own and
  holds the entries in its own disk snapshot; the tenant records they make are the shared ConfigState. Two nodes
  agree once each has the same entries, by version. A node whose Watch cannot connect keeps serving its last
  snapshot's entries; nothing reports how far behind it is. A `Cluster` status of the registry's revision per node
  would show it.
- **`Config.trace_roles` on reload** (2026-12-03, #113): the roles are read at boot (`ClusterServer`), like
  `gce_identity_audience`; taking a service off the list takes effect at kernel's next start. Wiring it to the config
  reload (as delegates are) would make a revocation immediate.
- **A durable trace-watch audit** (2026-12-03, #113): every watch is audited on kernel's log (`audit: trace watch`),
  as every other kernel audit is. When accounting is stored in the tenant's own Stratum (tacplus#273), the platform
  role's watches, which cross tenants, could also be recorded where the watched tenant can read them (whether the
  other user is told was an open question on tacplus#265).
- **Trace the token exchange with the tid of the identity it proves** (2026-12-07, #113; fleet-seatrials#132;
  tacplus): a tenant client's traced call reaches kernel as `minter.Minter/MintToken` (the generated client_im's
  exchange, field 200 set) and, signing in, `Mint/MintClientToken`. Neither is traced: tacplus's Go and Java
  generators never trace an rpc whose request is a sys type (`javaTypeHasTraceFields`/`typeHasTraceFields`:
  `!strings.HasPrefix(dir, "sys")`, unchanged since the initial commit, though sys messages carry field 200 now), and
  both self-authenticate, so their wrappers verify no caller to take a tid from. Proposed, in tacplus: trace sys
  request types that carry field 200, and give a self-authenticating handler a way to hand its wrapper the
  identity it verified (the input token, the proof), from which the response event takes tid and peer; the
  request event, before the handler, carries none. Until then seatrials' `trace/two-terminal` finds no kernel hop
  with the caller's tid for a traced ping. `TraceHopTidTest.mintToken_isNotTracedYet_aTacplusGap` fails when a
  re-pin starts tracing it.
- **A person's trace peer is empty** (2026-12-07, #113; tacplus): the chassis's `TraceTokens.caller` derives a
  person's peer from a bare `sub` (`subjectSpiffeId`: `userSpiffeId(td, namespace, sub)`), and kernel signs a
  person's `sub` as `spiffe://<td>/users/<xid>`, which it refuses, so the peer is `""`. Proposed, in tacplus: a
  `sub` that is a SPIFFE id gives its path (`/users/<xid>`, kernel's own compact subject), with a vector for it in
  `cross-test/fixtures/trace_token_vectors.json`. `TraceHopTidTest`'s `ALPHA_USER_PEER` fails when it lands.
- **Trace the rest of UserMint** (2026-12-07, #113): eight more UserMint requests (GetLinkedAccounts,
  MergeCredentials, MergePeople, DeleteIdentityLink, DeleteAccount, RevokeSessions, RevokeDeviceCredential,
  RevokeCredentialProof) declare `trace_id = 200` themselves, so tacplus skips them and their wrappers trace
  nothing, as MintTraceToken's did. Dropping the declaration also injects `noop` (field 201), which skips the
  handler after auth; left for a change that looks at each.
- **Eventbus must admit trace publishers** (2026-12-07, #113; eventbus, tacplus): `PublishToTraceEvents`'s
  `auth_services` is `["eventbus"]` (eventbus's `TopicAuthorizationTest.publishToTraceTopic_withoutEntitlement_isDenied`
  pins it), so eventbus refuses every other service's trace events, kernel's included: no hop but eventbus's own
  reaches a watch. Kernel declares `event_publish` on the topic with `auth_services: ["kernel"]`, which nothing reads
  for the broker's auth yet. Admitting publishers is the same decision as eventbus's open "only trace-topic
  publishers' events are trusted": whoever may publish there can write any `tid`, and a tenant watch shows a hop
  whole by its `tid`. Proposed: eventbus admits the services that declare `event_publish` on its trace topic, or
  stamps each event's `tid`/`peer` from the publisher's own verified token where the event carries none.
- **The trace state wrappers** (2026-12-07, #113): `ClusterServer` wires the trace publisher into the wrappers it
  builds (Mint, Minter, UserMint, TenantAdmin, PersonalIdentity, FencedLock, CliTokenBroker), not into the state
  services the generated `BackendServers` builds; their hops are not published.

## Promoted / declined
- **Hold the sys root `tenantdeletion.TenantDeletions`, one row per tombstoned tid** (2026-11-28, #75; for
  tacplus-dev/tacplus#475): promoted 2026-11-30 (Jody: the kernel half of the product layer, first production
  release), built in #75 on tacplus 2.8 (pinned 2.8.1) as proposed, with the readers settled by tacplus: kernel's codegen takes
  them from the `auth_services` tacplus writes on the root's generated state service (the product services of the
  merged tree binding `caller_tid`), refuses `*`, and serves them the rows as system entries (they are confined to
  `/products/<name>`). Rows are written by `TenantIds.recordDeletions` at every start and after every DeleteTenant,
  for every tombstone (a backfill race's loser too); a registry removal records nothing. Left: a product service
  reads it only once kernel mints `/products` identities (#63) and the operator deploys a product (operator#33).
- **Tenant-owned service identity carries the tid** (2026-10-28, #23): promoted 2026-10-28 (kernel ROADMAP.md, Next),
  built in #23 as proposed: the subject names the tid, and the namespace claim, delegate keys and grants stay on
  the name through `TenantIds.namespaceOfSubject`.
