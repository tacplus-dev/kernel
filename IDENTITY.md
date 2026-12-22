# Identity and Token Architecture

## Authority Boundaries

The identity system has a small number of distinct authorities. Keeping them
separate is what makes the trust model auditable.

1. **The operator deploys.** It provisions clusters and workloads and is the
   only component that wires environment-specific verifiers (e.g. the live
   Kubernetes token verifier — see below). Apart from kernel's own serving
   certificate (item 2), the operator does not mint identity.
2. **Kernel's own certificate comes from the deploy.** The operator provisions
   each kernel node's serving certificate (`Kernel.Config.tls`,
   `spiffe://<td>/kernel`), signed by the cluster CA at deploy time. Nothing
   signs kernel certificates at runtime, and no separate kernel certificate
   authority exists in this design: kmaker, which once held that role and is
   called by nothing, is being retired (kernel#29; tacplus-dev/operator#16
   stops rendering it).
3. **Kernel mints Schematic tokens and ordinary service certs.** Kernel is the
   signing authority for all S2S/C2S tokens and for ordinary service TLS
   certificates (the SPIFFE-keyed leaf+intermediate chain issued from
   `TokenMint` when the caller's `sub` is a SPIFFE URI).
4. **Kubernetes tokens, `cloud_proof`, and kernel-signed `input_token`s are
   layered delegate proofs.** They are *inputs* a service presents to the
   kernel to prove which delegate it is. They are never themselves Schematic
   identity; the kernel resolves them to a registered delegate and then mints
   its own tokens. A presented credential's facts (e.g. a verified pod's SA)
   are cross-checked, never trusted verbatim.

> Field names/numbers settled in Phase 2 are authoritative:
> `MintServiceTokenRequest` accepts flat credential fields:
> `input_token = 1`, `cloud_proof = 2`, `kubernetes_token = 8`, and
> `Delegate.kubernetes_service_accounts = 5` (repeated
> `KubernetesServiceAccountMatcher`).

## S2S (Service-to-Service) Tokens

### Bootstrap

Schematic configures a **delegate** for each service. In Kubernetes, each delegate
is matched to one or more service accounts through
`Delegate.kubernetes_service_accounts`. Each delegate entry specifies which
services the delegate may mint tokens for. Currently each service can only mint
for itself.

### Service Startup

1. The service reads its projected Kubernetes service-account token.
2. The service sends this JWT as `kubernetes_token` to kernel's `TokenMint` RPC.
3. Kernel verifies the token, maps the verified `(namespace, service_account)`
   to a registered delegate, and mints a **refresh token** and **access token**:
   - `sub: "<service_name>"`
   - `aud: "kernel"`
   - `sub_type: "service"`
   - `token_use: "refresh"` / `"access"`

### Ongoing Token Lifecycle

- The service holds the **refresh token** in memory and uses it only to obtain new access tokens.
- The **access token** (`aud: "kernel"`) is used for kernel RPCs.
- When the service needs to call another service, it exchanges its refresh token with kernel for a new access token with `aud: "<target_service>"`.
- Kernel checks that the delegate is authorized to mint for the requested `aud` (based on the delegate's `authorized_services` list).
- **Member-port audience** (kernel#30, for tacplus#212): a service may also mint `aud: "member:<svc>"`, where
  `<svc>` is its **own** service label, for the generated member port (opaque member-to-member traffic). Kernel
  mints it only for the caller's own label, never for a delegate's `authorized_services` (not even
  `SERVICE_NAME_ANY`), never for a user or a workload, and for at most 5 minutes (an explicit `exp` beyond that is
  refused); the port refreshes it at half-life, in-band. The token carries the caller's own namespace, so it is
  its own tenant's. A service label has no colon, so a gRPC token (`aud: "<svc>"`) is never a member-port token,
  nor the reverse: a token one tenant's service received over gRPC cannot be replayed into another tenant's member
  port. `MintExternalServiceToken` never mints a `member:` audience.

### Destination Service Validation

The **destination service** (not kernel) is responsible for validating inbound S2S requests. It must check:

1. The token is an S2S token (`sub_type: "service"`).
2. The `aud` matches the destination service's own name.
3. The `sub` (principal) is authorized to call the destination service.

Kernel does not decide whether a service may talk to another service at request time. That policy is enforced by the destination service.

### Signing Authority

All S2S tokens are signed by kernel and kernel only. There is no fallthrough to
external IdP resolution for S2S flows. A service bootstrap request must resolve
to a configured delegate through `kubernetes_token` or `cloud_proof`.

### Credential Layering (Phase 2)

`MintServiceTokenRequest` carries **exactly one** credential proof:

- **`input_token` (= 1)** — a kernel-signed refresh/access token used for
  exchange. It is no longer a service bootstrap credential.
- **`cloud_proof` (= 2)** — a cloud-native identity proof (AWS STS / GCP /
  Azure). **GCP only** (kernel#80): a GCE instance identity token
  (`format=full`, for `Config.gce_identity_audience`), verified against
  Google's JWKS, its age capped at 5 minutes, and mapped by its
  `(google.compute_engine.project_id, email)` to the delegate whose
  `cloud_identities` hold a `CLOUD_VENDOR_GCP` matcher with that
  `gcp_project_id` and `expected_identity`. The token minted lives one hour,
  with no refresh token, and the deny list (`WorkloadState.revocations`) is
  checked at the mint. Every other vendor is an explicit `UNIMPLEMENTED`
  rather than a silently accepted proof. README.md, Workload tokens for VMs
  outside the cluster.
- **`kubernetes_token` (= 8)** — a projected Kubernetes service-account JWT.
  The kernel structurally checks the token, hands it to a swappable
  `KubernetesTokenVerifier` seam, then maps the verified `(namespace,
  service_account)` to a delegate via that delegate's
  `kubernetes_service_accounts` matchers (`Delegate.kubernetes_service_accounts
  = 5`).

The mint path counts the flat fields and rejects any request that sets more
than one proof, so raw clients cannot smuggle multiple proofs.

Whichever credential is used, if the request also carries a `continuity_token`
the kernel cross-checks it against the **resolved delegate's canonical SPIFFE
id** — i.e. the identity the prior refresh token actually carries — not against
anything derived from the presented credential. This binds continuity to the
delegate the kernel resolved, not to attacker-controlled token contents.

**Kubernetes path is live for Kubernetes deployments.** Operator projects the
kernel-audience service-account token, kernel verifies it through its
`KubernetesTokenVerifier`, and delegate matchers bind the verified pod identity
to a Schematic service identity.

## C2S (Client-to-Service) Tokens

Every service is declared as either `service_s2s` or `service_c2s`. C2S services accept tokens from end users (humans, agents). S2S services only accept tokens from other services.

### OAuth Authentication (Current Model)

The only client authentication method currently supported is OAuth via an external Identity Provider (e.g., Google, Okta).

1. The user obtains an **OAuth token** from an external IdP (via browser-based OIDC flow through fleetwood).
2. The **OAuth service** validates this token using the IdP's **publicly accessible JWKs**. OAuth is the one and only service that validates tokens not issued by kernel.
3. OAuth maps the public IdP claims (email, name, etc.) into the new token request.
4. OAuth executes an **OPA policy** to assign zero or more **profiles** (comma-separated) to the token. Profiles determine what the user is authorized to do.
5. OAuth sends a **delegation mint request** to kernel, authenticating with its own S2S bearer token. The request includes:
   - The user's subject
   - The mapped claims
   - The assigned profiles
   - The token is marked as `sub_type: "user"`
6. Kernel validates the OAuth service's S2S bearer token and extracts the caller's identity.
7. Kernel mints a **refresh token** and **access token** for the user:
   - `sub: "<user_subject>"`
   - `aud: "kernel"`
   - `sub_type: "user"`
   - `azp: "oauth"` (the identity of the on-behalf-of service; could also be `"fleetwood"` or others in the future)
   - `profiles: "<assigned_profiles>"`
8. The refresh and access tokens are returned to the client.

### Client Token Lifecycle

- The client holds the **refresh token** and uses it only to obtain new refresh tokens.
- When the client wants to call a service, it exchanges its token for a **service token** with `aud: "<target_service>"`.

### Client-facing mint RPCs

A mint RPC whose caller is a person is declared `(spec.service_c2s)` on kernel and reached through the gateway's ordinary generic routing. There is no hand-written proxy code for it: the route exists because kernel declares the surface.

The shape, as `kernel.UserMint` implements it (token-management decision item 7):

- The RPC lives on a C2S service block of its own. A service declares exactly one caller surface — tacplus refuses `(spec.service_c2s)` and `(spec.service_s2s)` on the same service — so the S2S `kernel.Mint` keeps the service-called mints and the C2S block carries the client-called ones. Both are served by the same `IdentityServiceImpl`.
- It is marked `RPC_FLAG_AUTH_ANY_USER`, so the gateway verifies the caller's token (signature, expiry, `aud: kernel`, `sub_type: user`) and proxies the call straight to kernel.
- Kernel extracts the user's identity from that bearer token, validates it, and mints against the caller's own authority.
- tacplus emits the gateway route — gRPC `/kernel.UserMint/<Rpc>` and REST `/kernel/UserMint/<Rpc>` — from the annotation alone.

**Still on the old shape:** the C2S *token exchange* (`gateway.Mint/MintToken`, and `MintX509Cert` beside it) is still hand-written proxy code in `platform/services/gateway/src/mint.rs`. It is not a leftover that can simply be deleted: gateway's OIDC discovery document advertises `<issuer>/gateway/TokenMint` as the `token_endpoint`, and kernel's own `kernel.Mint/MintToken` is proxy-routable over gRPC but carries no REST path (it is a self-authenticating S2S method, so tacplus emits an auth-only proxy entry with no HTTP route). Moving the exchange onto the shape above means declaring it C2S on kernel first; until then the front stays.

### Destination Service Validation (C2S)

The destination service must check:

1. The token is a C2S token (`sub_type: "user"`).
2. The `aud` matches the destination service's own name.
3. The user's **profiles** authorize the requested operation (entitlement check).

## Token Hierarchy Summary

```
S2S Bootstrap:
  kubernetes_token → kernel.TokenMint → refresh(aud:kernel) + access(aud:kernel)
  refresh(aud:kernel) → kernel.TokenMint(aud:X) → service(aud:X)

C2S Bootstrap:
  IdP OAuth token → oauth.validate → kernel.MintUserToken(S2S bearer, claims)
    → OPA EvalEntitlement → refresh(aud:kernel, sub_type:user, azp:oauth) + access(aud:kernel)

C2S Token Exchange:
  access(aud:kernel) → kernel.TokenExchange(aud:X) → service(aud:X, sub_type:user)
```

## Key Invariants

1. **All Schematic tokens in the system are signed by kernel.** The exceptions are the *layered delegate proofs* a service presents to bootstrap or exchange an S2S token — a `kubernetes_token`, a `cloud_proof`, or a kernel-signed `input_token` — which kernel verifies, resolves to a delegate, and discards. They are never re-emitted as Schematic identity.
2. **Only OAuth (and fleetwood) validate external IdP tokens.** No other service ever sees or validates non-kernel tokens.
3. **Destination services enforce access policy**, not kernel. Kernel mints tokens; destinations decide who may call them.
4. **`azp` records who brokered the token.** For S2S: the delegate name. For C2S: the on-behalf-of service (oauth, fleetwood, etc.).
5. **`sub_type` is the trust boundary.** Services declared `service_s2s` must reject `sub_type: "user"` tokens. Services declared `service_c2s` accept user tokens and enforce profile-based entitlements.

## 2026-10-25 — Identity decision record, step 1: the XID-keyed person

Implements step 1 of `identity-session-credential-2026-10-25` (schematic roadmap). Log kept
here so the parent session can follow without asking.

### What changed

- **A human is `spiffe://<td>/users/<xid>`.** `Person` is keyed by a kernel-minted XID (128
  random bits, lower-case hex, a legal SPIFFE segment as minted). The provider-keyed
  `/tenants/people/users/<provider>.<sub>` row is gone: `Person.provider`/`provider_subject`
  are reserved field numbers, replaced by `Person.links` (`IdentityLink{idp_id,
  provider_subject}`) and `Person.memberships` (`PersonMembership{tenant_namespace}`).
  `Person.generation` is declared for step 2's sign-out-everywhere.
- **The link index.** `PrincipalState.identity_links` (`IdentityLinkRow{link_key =
  "<idp_id>|<sub>", xid}`) is one keyed read from a verified `(idp_id, sub)` to the XID. It is
  written with the Person at first login and is what every login reads; step 2's "the link
  still exists" check reads the same row. Both collections ride the disk snapshot
  (`KernelDiskState.identity_links = 13`) and are restored together, fail-closed, because a
  person whose row or link does not come back is minted a NEW XID on their next login.
- **First login.** `IdentityServiceImpl.resolveOrCreatePerson(idpId, sub)` (replaces
  `findOrCreatePerson`): index hit → the Person (refused if disabled); miss → mint XID, write
  the Person with that link and its `people` membership, write the index row, snapshot. The
  sign-ups kill switch still refuses only the create half.
- **Which logins are people.** The IdP mint arm now forks on the verified `origin_iss`, not on
  the broker's `tenant_namespace`: an issuer in `PeopleTenant`'s fixed table (Google, Apple)
  is a person; anything else is the untouched ordinary tenant login (`request.subject`,
  namespace from OPA). The same holds for a `people` side of `CreateTenantUserLink`. The old
  gate "only a `/tenants/people`-rooted broker may attest a people login" is removed: the
  fleet runs ONE oauth instance, rooted at `/system`, and it brokers every login. This is
  the shape that lets seatrials' Google sign-in mint without a second oauth.
- **Org + people.** The people arm asks OPA once. If the claim matchers route the login to a
  tenant, the token minted is that tenant's (`sub=/users/<xid>`, `namespace=/tenants/<t>`)
  and the org membership is recorded on the Person the FIRST time (a write at first org
  login; later logins read it and write nothing). A revoked org membership refuses the org
  token. If nothing routes the login, the token is `people`'s. Subject is the XID either way.
- `PeopleTenant.idpId(provider)` (`apple`, `google`) replaces the derived `userId`.
  `SpiffeIds.userSubject(td, xid)` builds the subject.

### What the record left open and what was decided here

- **`idp_id` for tenant IdPs.** The record defines links as `(idp_id, provider_subject)`
  and the 10-21 huddle (item 24) wants registered IdP records with immutable ids; none exist.
  Decided: only the fixed people providers carry an `idp_id` today, so only Google/Apple
  logins become XIDs; a tenant-IdP login stays on the legacy path until IdP records exist.
  Seatrials has only Google, so nothing is lost on the proof fleet.
- **Org membership is a record, written once.** The record says "a login … writes nothing"
  and also "the membership still exists" is read at mint. Reconciled as: the first login
  into each tenant writes its membership; every later login reads. Nothing revokes one yet
  (no surface); the flag is honoured so the surface can be added without touching the mint.
- **No `/users` root in tacplus's Spiffe helper.** The record says tacplus v2.2.0 carries
  `/users/<xid>`; the generated `Spiffe` (pinned 03fccf6 and the registry-and-floor
  template) does not — `parseSpiffeId("spiffe://td/users/x")` throws. Not needed: the
  generated authenticator and the gateway read a user token's `namespace` claim and treat
  its `sub` as opaque, and kernel builds the subject with `Spiffe.userSpiffeId(td, "/",
  xid)`. Flagged, not fixed, in tacplus.
- **The token returned at login** is still refresh + access (`TokenMintResponse`), with the
  new subject. Step 2 puts the session credential in the long-lived slot.
- Device links (`PersonalPrincipal`, `/people/<pid>`) and `TenantUserLink` are untouched
  except that their people side now resolves to the XID; they move in step 4.

### Proof

- Kernel: `PeopleTenantMintTest` (XID minted once, resolved on repeat, distinct links are
  distinct people, `/system` broker mints the `people` token for a Google login no tenant
  routes, org routing mints the org token and records the membership once, revoked
  membership refuses, restart round trip of Person + link). `TenantUserLinkTest`,
  `DeviceWebauthnLinkTest`, `PendingApprovalTest` updated to find the person through the
  link index.
- Seatrials: see the next dated entry once the kernel image is rolled.

## 2026-10-25 — Identity decision record, step 2: the session credential

### What changed

- **Mint (login) returns a session credential plus the first access token.** The people arm
  now mints a kernel-signed credential into `TokenMintResponse.refresh_token` and the first AT
  into `access_token`, so oauth, the gateway and the webapp see the same wire shape as before.
  The credential is refresh-class (offline-class when the broker asked for `offline_access`),
  `sub=/users/<xid>`, `namespace=/tenants/people` (the default tenant; a signed user token must
  carry one, and it never selects what the credential mints), and the two claims that make it a
  credential: `xid_gen` (the per-XID generation) and `proofs` (JSON array of
  `{idp_id, sub, auth_time, exp, tenants, claims}`). `SessionCredential.java` holds the shape.
- **A proof's `tenants` is fixed at login.** An org login the claim matchers routed vouches
  `[org, people]`; a personal login vouches `[people]`. Never re-derived at the exchange, so a
  later matcher change cannot widen a session already out. `claims` are the IdP claims the
  broker relayed, replayed into OPA for entitlements at every mint from that proof.
- **The per-tenant exchange is `Mint.MintToken` with `input_token=<credential>` and
  `tenant_namespace=/tenants/<t>`** (no tenant means `people`). Kernel: signature → the person
  exists, is not disabled, and the credential's generation is theirs → a live proof vouches
  `<t>` whose link row still maps to this XID → the membership of `<t>` exists and is not
  revoked → AT (`sub=/users/<xid>`, `namespace=/tenants/<t>`, exp ≤ min(request, access
  lifetime, proof exp, credential exp), entitlements from OPA on the proof's claims,
  `parent_jti` the credential's, `linked` as the legacy mint stamped it). Otherwise
  `PERMISSION_DENIED` — the step-up ("no live proof vouches for <t>: sign in with that tenant's
  identity provider") for a missing proof or membership, one indistinct refusal for a dead
  person/generation. `service_auds` works as on every other exchange; `offline_access` hands
  the same credential back (a credential is not renewed: a proof lives on its IdP's policy, a
  new login is what extends a session).
- **Merge and Unmerge are kernel.proto RPCs on the C2S `UserMint` service**, callable with any
  live AT of the same person as bearer; the credentials travel in the body and are verified by
  signature, never looked up. `MergeCredentials(credentials[])`: same XID required (two people
  is Link, a write), current generation required, proofs unioned and deduplicated by
  `(idp_id, sub)` keeping the fresher `auth_time`, re-signed with exp = the latest proof's.
  `RevokeCredentialProof(credential, idp_id, sub)` is the record's Unmerge under a registered
  verb ("Unmerge" is not in tacplus's closed verb registry; adding it would have meant a
  tacplus change AND a new tacplus image pin): drops the proof, re-signs, returns no
  credential when the last proof is dropped, `NOT_FOUND` for a proof the credential does not
  carry. Both stateless.
- **Shape, not `token_use`, selects the arm.** `SessionCredential.isCredential` requires both
  `xid_gen` and `proofs`. A legacy single-namespace refresh token never enters the credential
  arm (with a tenant named it is refused as it always was, INVALID_ARGUMENT; without one it
  exchanges the legacy way); a credential never reaches the legacy clone path (its AT carries
  none of the credential's claims and the generation check is made). One test per direction.
- No sys-proto change was needed: the credential rides the existing `refresh_token` slot and
  `TokenMintRequest.tenant_namespace`; Merge/Unmerge are kernel's own policy RPCs.

### Decided here (record silent)

- Proof `exp` = the login's requested `exp` if given, else kernel's refresh lifetime (offline
  lifetime with `offline_access`), under the same ceilings the legacy refresh token had. No
  tenant configures a max proof age yet. `auth_time` = `origin_auth_time`, else `origin_iat`,
  else now.
- The first AT at login is the routed org's when there is one, else `people`'s.
- Sign-out-everywhere, Link, Unlink and Delete account are later surfaces; step 2 only
  checks `Person.generation`.
- Project scoping (`authorized_projects`/`default_project`, v3) and `Delegate.custom_claims` are
  not stamped on credential-minted ATs; they were IdP-session features of the legacy refresh
  token and nothing on seatrials uses them.

### Proof

- Kernel: `SessionCredentialTest` — personal proof yields people only; org proof yields
  org + people and not a second org; tenants fixed at login; Merge unions, dedupes keeping
  the fresher, refuses two people and another person's bearer; Unmerge drops a proof, the last
  one signs out, unknown proof NOT_FOUND, the link remains; expired proof no longer mints
  while the personal one still does; link removed → no mint; membership revoked → no org
  token, people untouched; generation bump fails every outstanding credential and Merge;
  disabled person mints nothing; legacy refresh is never a proof set; a credential never takes
  the legacy path. Step 1 tests updated for the credential in the refresh slot.
- Seatrials: see the next dated entry once the kernel image is rolled.

### Seatrials proof (2026-10-25 23:53 UTC, kernel 28ae372)

One Google sign-in by Jody at https://seatrials.tacplus.dev through the fleet's single
`/system` oauth, with no claim matcher routing it, produced in kernel-0's log:

- `Created person: xid=f6ce7fb592d3bb13ae34639b1cc9e35c idp_id=google` (step 1: XID minted,
  link and `people` membership written);
- `Mint: credential for xid=f6ce7fb5… vouching [/tenants/people] via google, first AT in
  /tenants/people` (step 2: the login is a credential with one personal proof plus the first AT);
- `MintToken (session credential): xid=f6ce7fb5…, tenant=/tenants/people, via=google` (the
  webapp's own exchange of the credential took the credential arm and minted the people AT).

Before this change the same sign-in failed at MintUserToken with "entitlements policy returned
no namespace for this caller".

## 2026-10-26 — Microsoft is a people provider; adding a sign-in (Link)

Jody, directly: Microsoft logins get an XID, a signed-in person can add the other providers'
sign-ins to the same account (to test multi-login), and the sign-in buttons carry the
providers' logos. This settles the record's open "Microsoft" item and pulls in the part of
step 4 multi-login needs.

- **Microsoft.** `PeopleIdpProvider.MICROSOFT`; issuer `https://login.microsoftonline.com/<tid>/v2.0`
  (one per directory, the consumer directory included). Link key `microsoft|<tid>:<oid>`, per
  the 10-21 huddle's claim table (item 23): `sub` is pairwise per app registration and is not
  the key; `tid` must be the directory the issuer names. A Microsoft login without `oid`
  (oauth relays `tid`/`oid` verbatim; the seatrials scopes include `profile`) mints nothing.
  An Entra work account follows the same trust rule as Google Workspace: routed by a claim
  matcher it is an org proof, otherwise a personal one.
- **Adding a sign-in = the record's Link, as `UserMint.MergePeople`** (tacplus's closed verb
  registry has no "Link"). The console runs the provider flow again; that login mints its own
  credential (a fresh XID if the identity is new); the console presents both credentials. The
  older XID survives (huddle item 13); the other's links and memberships move to it, its index
  rows are repointed, and it is tombstoned (`Person.merged_into_xid`), after which its own
  credentials mint nothing. The response is the survivor's credential with both proofs. Two
  credentials of one person are just merged (no write).
- **Warning path.** A proof now records `first` when its login created the XID. The absorbed
  person may be folded in without `confirm` only when it is exactly that: one link, its proof
  `first`, no membership beyond `people`. Otherwise FAILED_PRECONDITION until `confirm`; the
  console shows "Merge the accounts / Cancel".
- Not done: device links (`TenantUserLink`/`PersonalPrincipal`) of an absorbed person are not
  moved; Unlink and Delete account are still open.

## 2026-10-26 — Step 4's kernel surface; the identity graph behind the people service's contract

Jody approved steps 3 and 4 (relayed by the hub, 2026-10-25 evening) and, in the Stratum huddle
(`schematic/roadmap/stratum-per-tenant-2026-10-25.md`), moved the identity graph to a people service
in the `people` tenant, on that tenant's Stratum.

- **`IdentityGraph`** is that service's contract: resolve-or-create a login's person, add a
  membership, read a person and a link, Link (merge), Unlink, delete account, bump the generation.
  **`KernelIdentityGraph`** implements it on kernel's `PrincipalState` as the interim backend (the
  10-23 rule "behind an interface shaped like the Stratum operations, so the switch is a backend
  swap"). IdentityServiceImpl no longer touches people or link rows directly; switching to the
  people service is replacing that one class.
- **Step 4 RPCs on `UserMint`**, all authenticated by the caller's own access token and, for the
  writes, the caller's own session credential:
  - `GetLinkedAccounts` — the caller's links and memberships (the linked-accounts screen).
  - `DeleteIdentityLink` — the record's Unlink; refused for a sign-in whose proof the presenting
    credential carries, so the last link can never be unlinked. The next login with an unlinked
    sign-in starts a new person.
  - `DeleteAccount` — warned and two-step: without `confirm`, FAILED_PRECONDITION saying what goes;
    with it, every link revoked, the generation bumped, the person tombstoned (`deleted_at_ms`), the
    XID never reused.
  - `RevokeSessions` — sign out everywhere: one generation bump; every outstanding credential,
    the caller's own included, fails at its next mint.
  Names follow tacplus's closed verb registry (no "Unlink"; List requires paging).
- Tests: `SessionCredentialTest` (30), including Unlink of the in-use sign-in refused, delete
  account warned then tombstoned, sign-out-everywhere killing two credentials, and another
  person's bearer refused for every write.
- Not yet on seatrials; the console screens for these (gateway) and step 3's claim matchers
  (fleet-seatrials) go to their repos' loopers as issues.

### Seatrials (2026-10-26)

Kernel 77f7c24 and the gateway rebuilt against it are live on seatrials (fleet 3d2ec3a; only kernel and the
gateway restarted, letsencrypt untouched). Kernel registers `UserMint/GetLinkedAccounts`,
`DeleteIdentityLink`, `DeleteAccount`, `RevokeSessions`; through the gateway an anonymous call is refused
(401) and an unknown method is not found (404). The gateway kept its Let's Encrypt certificate across the
kernel restart (letsencrypt 2c60a0d re-mirrors it when the kernel Watch reconnects). The console screens for
these RPCs are gateway#2.

## 2026-10-27 — Sign out of one provider (#6)

Jody, testing seatrials (2026-10-26): the sign-in page lists the session's sign-ins and each offers
"Sign out" for that provider. That is the record's Unmerge, which kernel already had as
`UserMint.RevokeCredentialProof`; it is extended rather than joined by a second RPC doing the same thing.

- **Named by provider.** `provider_subject` is no longer required: `idp_id` alone drops every proof of
  that provider the credential carries (two Google sign-ins in one session both go); with
  `provider_subject` set it drops that one sign-in, as before. A provider the credential carries no proof
  of — unknown, or simply not signed in — is `NOT_FOUND`.
- **Credential and access token back.** The response now carries `access_token` beside the re-signed
  credential, minted by the same exchange as `Mint.MintToken`: in the bearer's tenant when a remaining
  proof still activates it (live, vouches it, link still this person's, membership not revoked), else
  `people`. Tenants only the dropped proof vouched are no longer active; reaching them again is the
  ordinary step-up. Dropping the last proof ends the session: neither field is set.
- **Still stateless.** Nothing on the person changes, so the credential the client held before the call
  still carries the dropped proof until it expires; the client discards it, as it discards a credential
  on a full sign-out. Killing every outstanding credential is `RevokeSessions`; removing the link is
  `DeleteIdentityLink`.
- Tests (`SessionCredentialTest`): one of two providers dropped (the other's tenants only; the AT stays
  in acme when the remaining proof vouches it, falls to `people` when it does not, and acme is a step-up
  again), the last dropped (no credential, no AT), an unknown or absent provider refused, a provider's
  every proof dropped by `idp_id` alone.

## 2026-10-27 — Relayed claims never carry the names kernel synthesizes (#9)

Ported from SeaBeam a19d59a ("kernel owns the synthesized claim names"), in this repo's shape. Kernel hands OPA
claim sets it builds itself on two paths (the device arm and the personal-principal tenant exchange):
`principal_id`, `tenant_namespace`, `proof_kind`, `customer`. oauth relays any non-well-known IdP claim under its
own name, so a tenant IdP could put one of those names in its id_token and have it read as kernel's.

- Every relayed claim set loses those four names before OPA sees it: the people arm (so the proof, and every
  access token minted from it, never carries them either), the ordinary tenant login, a link's tenant side, and
  the CLI token broker. `IdentityServiceImpl.SYNTHESIZED_CLAIMS` is the list.
- Not ported from that commit: `owner` (kernel does not synthesize it here) and handing OPA `principal_id = <xid>`
  at login (the per-tenant exchange here replays the proof's claims and synthesizes nothing).
- Tests: `SessionCredentialTest` (people login: OPA at login and exchange, the proof, both access tokens; tenant
  login; CLI broker), `TenantUserLinkTest` (link side). Each failed before the change.

## 2026-10-27 — Devices belong to the XID; the `/people/<pid>` principal is retired (#18)

tacplus 2.4 retired the `/people/<pid>` SPIFFE root (tacplus#131): a person is `spiffe://<td>/users/<xid>`. Kernel's
device principal moves onto the person, which is step 4's device half and answers #4's open question for approvals.

### What changed

- **A device is a credential of the XID.** `Person.devices` (repeated `PersonalCredential`, at most 16) holds a
  person's device keys. One key belongs to at most one person. `PrincipalState.personal_principals` is gone.
- **Enrolment** is `Mint.CreateTenantUserLink` with a device side beside a people-provider login, bound exactly as
  §3 bound it: the id_token's `nonce` is the key's thumbprint, and the WebAuthn assertion's challenge names that
  login. The credential goes onto the XID the login resolves to (created on first sight, as any login creates
  one). No link edge is written; the response's two keys are both the person's. A key already on another
  person's XID is refused before anything is written, the login's person included (moving a key between people is
  a merge). Re-enrolling the same key on the same person changes nothing, and a revoked key cannot be re-enrolled.
- **The device token (the cred_pair mint)** is `MintUserToken` with `AUTH_BROKER_KIND_DEVICE`, a JWT signed by an
  enrolled key: `sub = /users/<xid>`, `namespace = /tenants/people` (the people tenant's token, like every personal
  token), `device = <credential_id>`, and `xid_gen` (the person's generation). `device` joins the synthesized claim
  names stripped from every relayed claim set, so no IdP login can pass for a device token. The exchange re-checks
  a device token on every use: the credential must still be enrolled and unrevoked on the live person its `sub`
  names, at that generation. So removing the device, deleting the account and signing out everywhere all reach a
  device token that is already out.
- **Approvals check the XID directly.** The person is the caller's `sub` when it is an XID, in whichever tenant
  (`personUserKey` is `/tenants/people|<sub>` as before). The approving credential must be on that XID's
  `devices`. No `TenantUserLink` is read. `BrokerPendingApprovalResponse.device_namespace` (3) becomes
  `device_credential_id` (3).
- **Removing a device** is the new `UserMint.RevokeDeviceCredential(credential, credential_id)`: the caller's own
  session credential, no proof from the device (a device is most often removed because it is lost). The credential
  is marked revoked, never deleted. `GetLinkedAccounts` now lists `devices`. MergePeople moves the absorbed person's
  devices to the survivor. DeleteAccount clears them.
- **Retired with the principal:** `Mint.CreatePersonalPrincipal` (device-first registration);
  `PersonalIdentity.GetMyIdentity`; the personal-principal tenant exchange (`MintToken` with `tenant_namespace` on a
  `/people` token) together with `TenantMembership` and `MembershipProofKind`. `PersonalPrincipal` survives only as
  the shape of `KernelDiskState.personal_principals` (10), so that an old snapshot can be read once.

### Decided here

- **No device-first XID.** Only a personal IdP login mints an XID. A self-asserted key alone may not (identity graph
  huddle 2026-10-21, items 3 and 17), and device attestation, the one other anchor, is deferred (platform
  direction 2026-10-23). So enrolment needs the person's login, and `CreatePersonalPrincipal` has no XID to
  register onto. Nothing in the fleet called it.
- **A device token is the people tenant's token**, `namespace = /tenants/people`, not a `/users/<xid>` namespace:
  the authorizer's single-namespace model is unchanged (step 1). A tenant token needs a live proof from that
  tenant's IdP (step 2). The `/people` exchange that minted one from a membership record alone does not survive.

### Migration (one-time, at boot)

`ClusterServer.migratePersonalPrincipals` runs after the people and the links are restored. A device principal
whose live link edges into `/tenants/people` name exactly one live person (following a merge redirect) moves onto
that XID: every credential, with its key, label and revocation mark. A credential some person already holds is not
copied. Every other principal is dropped: no live link, links to two people, a deleted person, or a disabled
principal. Its memberships are dropped either way. Every `TenantUserLinks` edge naming `/people/...` is removed,
both directions. The boot log line counts what moved and what was dropped: `Migrated N /people device principal(s)
(C credential(s)) onto their XIDs; dropped K with no live link to exactly one person; removed E device link
edge(s)`. Nothing is written back by the migration itself. Until the next identity write, the old snapshot still
holds the rows, and replaying it gives the same result. The next snapshot carries no `personal_principals`. It
fails closed, like the restores around it.

How many are dropped on seatrials is that log line's to say once the image rolls (no deploy here). The expected
count is zero rows of either kind: the fleet runs no device broker, and nothing there ever called
`CreatePersonalPrincipal` or linked a device.

### Proof

- Kernel: `DevicePrincipalTest` (the device token is the person's with the `device` claim; two devices, one
  subject; only a device broker relays a proof; revoked, unknown and deleted-person keys get one refusal; a key
  cannot mint for another person; a device token already out stops when its device is revoked, the person signs
  out everywhere, or the account is deleted; a device token cannot name a tenant; a relayed `device` claim never
  reaches a token). `DeviceWebauthnLinkTest` (enrolment onto the XID and every binding refusal writing nothing;
  another person's device refused; the linked-accounts view; RevokeDeviceCredential end to end).
  `PendingApprovalTest` (approval by a device of the XID; another person's device and a revoked device refused;
  the person's token in any tenant proposes as them; a tenant user, including `/tenants/t/users/<xid>`, cannot).
  `PersonalPrincipalMigrationTest` (linked principal migrated with its marks and edges removed; the five drop
  cases counted; merge redirect followed; no double copy; restart round trip with no `personal_principals`
  written; fail-closed). Mutation-checked: disabling the approval ownership check, the cross-person enrolment
  refusal, the `device` strip or the exchange re-check fails exactly the test written for it.
- Gates on tacplus 2.4 (kernel#1's floor). See the issue for how they were run before that floor is on main.

## 2026-10-27 — Tenant ids (#3)

A tenant's Kubernetes namespace cannot be renamed, so it is named by an immutable, fixed-size id rather than the
tenant's name: `tac-<deployment>` for the platform services, `tac-<deployment>-<tid>` for each tenant (Jody,
2026-10-26). SPIFFE paths and grants still name the tenant; moving them to the tid is not part of this.

### What changed

- **`Tenant.tid`**: exactly 8 of `[0-9a-z]`, minted once, immutable, never reused. `CreateTenant` mints it and
  returns it on the `Tenant`; `ListTenants` and the record carry it.
- **Unique by insert-if-absent.** `ConfigState.tenant_ids` (`TenantIdRow`, keyed by tid) holds every tid ever
  issued. Minting draws a random tid and inserts its row only if absent (`TenantIds.mint`); a taken one is just
  another draw. `DeleteTenant` tombstones the row (`tombstoned_at_ms`) and never deletes it, so a deleted tenant's
  tid is never issued again. The rows ride the disk snapshot (`KernelDiskState.tenant_ids`).
- **Reserved range.** Every all-digit tid is the platform's. `people` is `00000001` and `restore` is `00000002`, the
  same in every deployment. A minted tid is a letter then 7 of `[0-9a-z]` (about 41 bits), so it never falls in
  that range.
- **A tenant's name never has a tid's shape** (8 of `[0-9a-z]`), since #31: `CreateTenant` and the boot seed refuse
  one. See "Tenant names may not have the shape of a tid (#31)" below.
- **The `restore` tenant** (`RestoreTenant`) hosts redo (tacplus-dev/redo#1) and has no human members. It is seeded
  at every boot as `people` is, and `TenantAdmin` refuses to create, reconfigure or delete it.
- **Bootstrap tenants.** `Config.tenants` (`BootstrapTenant{name, tid}`) lists the tenants the deployment renders
  before kernel starts. Kernel seeds each at every boot as `/tenants/<name>`: under the listed tid as given, or a
  minted one when it lists none (kept from then on through the snapshot). A tenant that already exists keeps its
  record; a listed tid that differs from the record's is refused, and so is one that is malformed, all digits,
  tombstoned or another tenant's. Each entry is seeded on its own; the boot log names every refused one.
- **Backfill.** A tenant record written before tids gets one minted at boot (`TenantIds.backfill`), with a
  compare-and-set on the record, so of two kernels booting at once one tid lands and the other is tombstoned.
- Kubernetes service-account matchers are unchanged: they already name a namespace. A test shows a tenant-owned
  instance matched in its tenant's own `tac-<deployment>-<tid>`.

### Decided here (issue silent)

- **The bootstrap list is a new `kernel.Config.tenants`.** Kernel's Config had no tenant list. operator.yaml's
  `tenants` (bare names) are rendered into per-tenant pods and delegates but were never kernel records. The
  operator rendering `Config.tenants`, with the tids it names namespaces by, is the operator's side and is not
  done here.
- **A bootstrap tid may not be all digits.** The reserved range is the platform's, and kernel seeds the platform's
  tenants itself.
- **A refused bootstrap entry does not stop kernel.** It is logged at error with the reason, like the other boot
  seeds, and the remaining entries are still seeded.

### Proof

- `TenantIdTest`: format (10 000 mints match `^[a-z][0-9a-z]{7}$`, none in the reserved range); uniqueness (a taken
  draw is skipped, a held tid cannot be claimed, 200 tenants get 200 tids); immutability (a bootstrap entry cannot
  change a tid; tid and tombstones survive a restart; delete-then-recreate gets a new tid, and the old one cannot be
  drawn or claimed); reserved (`people` is `00000001`, `restore` is `00000002`, both survive a restart, `restore`
  cannot be deleted, created or reconfigured); the seeded case (a listed tid is seeded as given and kept on every
  boot, a missing one is minted once, reserved/malformed/another tenant's/reserved-name entries are refused while
  the rest are seeded, a record from before tids takes the listed tid); backfill.
  `MintServiceTokenKubernetesTest.aTenantOwnedInstanceIsMatchedInItsTenantsOwnNamespace`.

## 2026-10-27 — The `linked` claim is retired (#4)

Jody, 2026-10-26: retire the `linked` claim. XIDs (one person, `spiffe://<td>/users/<xid>`) and
request-named routing (tacplus#170) replace it. Who the caller is comes from the person, which tenant a
call is for comes from the request, and whether it is allowed is policy at the target. A token that widens
its own namespaces is the thing being removed. The tacplus side, the generated backstop that accepts
`linked` namespaces, is tacplus-dev/tacplus#171.

### What changed

- **No token kernel mints carries `linked`.** The session credential's access tokens
  (`accessTokenFromProof`) and the legacy user mint (`mintUserTokenInternal`, the device token included)
  no longer stamp it, and `linkedNamespaces` is gone. A relayed `linked` claim was already dropped,
  because `linked` is a platform claim name (`JWT_PAYLOAD_TYPE_LINKED`). A test now covers that.
- **The tenant-user link registry is retired.** `PrincipalState.tenant_user_links` (3) is reserved and
  is no longer restored (`ClusterServer.restoreTenantUserLinks` is gone) or written to the snapshot.
  `PersonalIdentity.RevokeTenantUserLink` and its messages are gone. `CreateTenantUserLink` now only enrols
  a device. A request with no device side is refused with `INVALID_ARGUMENT` before either side is
  resolved, so it writes nothing, not even a person. The nonce-pair proof, the OPA-named tenant side and
  the per-user link cap went with it.
- **An old snapshot still boots.** `TenantUserLink`/`TenantUserLinks` survive only as the shape of
  `KernelDiskState.tenant_user_links` (12), the same way `PersonalPrincipal` survives for field 10.
  `migratePersonalPrincipals` reads the device edges straight from the snapshot to find each pre-#18
  principal's person. It no longer reads them from live state. Every other edge is ignored. The boot log
  counts the ignored rows (`Ignored N retired tenant-user link row(s) in the disk snapshot (kernel#4)`).
  The next snapshot written carries none.

### Decided here

- **#4's open question was already answered by #18.** Device approvals check the approving credential
  against `Person.devices` of the XID the approval names. `personUserKey` reads no link, and the
  `/people/<pid>` principal is gone. Nothing but the `linked` claim and the #18 migration read the link
  records, so they go.
- **The RPC keeps its name.** `CreateTenantUserLink` is the device broker's enrolment call. Renaming it
  would break that caller's contract for no behavioural gain. `TenantUserLinkSide.subject` and
  `CreateTenantUserLinkRequest.trace_id` are now ignored but not reserved, so a broker that still sets
  them keeps compiling.
- **Field 12 stays readable rather than reserved.** Reserving it would make the #18 migration drop every
  pre-#18 device principal, because their edges are the only record of whose devices they were. The
  expected count on seatrials is zero rows either way (see #18), but keeping the field readable costs
  nothing.

### Proof

- `TenantUserLinkTest`: a person with an enrolled device and tenant links in both directions, booted
  from a pre-#4 snapshot, mints tenant refresh and access tokens and the people session credential and
  access token. None of them carries `linked`. A relayed `linked` claim never reaches a token. Two IdP
  logins are refused and write nothing. The next snapshot holds no link rows and the same person with the
  same device. The first and third of these failed before the change.
- `PersonalPrincipalMigrationTest`: the migration finds the person through the snapshot's edges, counts
  them as ignored, and writes none back. `DeviceWebauthnLinkTest`, `DevicePrincipalTest` and
  `PendingApprovalTest` (enrolment, device tokens, approvals) pass unchanged apart from the removed
  registry assertions.
- Gates on tacplus 2.4.

## 2026-10-27 — Deleting a tenant is complete for what kernel owns (#19)

Jody, 2026-10-27 (tacplus-dev/roadmap decisions/tenant-deletion-2026-10-27.md): deleting a tenant is destructive
and complete. Nothing it owned is left orphaned, the people stay, and the tenant can no longer mint access or
service tokens. Tokens already issued are not chased. This entry covers kernel's part; Stratum data and the
Kubernetes namespace belong to the restore tenant, the operator and nsproxy.

### What changed

- **A deleted tenant mints nothing.** A tenant is deleted when its tid is tombstoned and no live tenant record holds
  its namespace (`TenantIds.deletedTenantOf`). Every token kernel signs carries the namespace it is for, so the check
  sits at the signature (`IdentityServiceImpl.signLive`): every mint path is refused with `PERMISSION_DENIED`
  ("tenant /tenants/<t> was deleted: it mints no tokens"), and so is any path added later. That covers the
  session-credential exchange, a people login routed into the tenant, a tenant IdP login, the refresh-to-access and
  access-to-service exchanges, the Kubernetes and cloud-proof service mints, delegated (grant) and delegate offline
  tokens, workloads, cred-pair client tokens and external service tokens. Three paths sign without going through it
  and check on their own: `MintExternalToken` (the user token's namespace), `X509Mint` (the subject's) and
  ManageCert, which checks on every CSR so a stream that is already open stops renewing.
- **A login routed into a deleted tenant writes nothing.** A claim matcher left behind in policy creates no person
  and no membership: the check runs before `IdentityGraph.resolveOrCreate`.
- **Memberships are removed; the people stay.** `IdentityGraph.removeTenantMemberships` removes the tenant's
  membership from every person, tombstoned people included, and keeps the person, their XID, links, devices and
  other memberships. It is part of the people service's contract, so it carries over when the graph moves.
- **The rest of the tenant goes.** `DeleteTenant` first removes the records and tombstones the tid, so nothing mints
  into the tenant from then on. It then runs the purge (`IdentityServiceImpl.purgeDeletedTenant`) and logs one line
  for each kind of state:

  | Found | Done |
  |---|---|
  | Tenant record, `tenant_config`, project configs | Deleted (as before) |
  | The tid's `TenantIdRow` | Kept, tombstoned (#3): the one row left that names the tenant |
  | `Person.memberships` of the tenant | Removed from every person |
  | `PendingApproval`s naming it | Deleted. An approval is keyed to the person (`/tenants/people\|<sub>`), so there are none |
  | Grants whose delegate is the tenant's | Revoked. They come from `Config.grants`; the revocation rides the snapshot, so they stay revoked when the boot reseeds them |
  | Workload localities of the tenant's services | Deleted |
  | Workload revocations of the tenant's workloads | Kept. They are a deny list, and dropping one would un-revoke the workload if a tenant of the same name came back |
  | Withheld delegate offline tokens for it | Dropped, so no code redeems one |
  | Delegates and their Kubernetes service-account matchers for it | Counted only. They are `Config.delegates`, the deployment's; every mint through one is refused |

### Decided here (issue silent)

- **"Removed" means removed.** `PersonMembership.revoked_at_ms` marks and never deletes, but the issue asks for no
  trace of the tenant in kernel state, so the membership row goes. The tid tombstone is the record that the tenant
  existed.
- **A tenant created again under the same name mints.** It is a new tenant with a new tid. The refusal belongs to the
  deleted tenant, not to the name. Kernel cannot tell the two tenants' tokens apart until SPIFFE paths and grants
  name the tid (#3 left that out); see PROPOSALS.md.
- **A namespace kernel has no record of is not deleted.** Delegates may name a tenant kernel never recorded (the
  operator's tenants, before it renders `Config.tenants`). Only a tombstone makes a tenant deleted, so those still
  mint.
- **The session exchange's refusal keeps its one shape.** With the membership gone, it answers "no live proof
  vouches for ..." as for any other miss, so the exchange cannot be used to probe which tenants a person belonged to.

### Proof

- `TenantDeletionTest`: for a person routed into acme, acme's Kubernetes-matched `docmanager` and two grants, every
  mint path into acme that worked before `DeleteTenant` is refused after it, and people and beta still mint. The
  paths are the exchange, a people login, a tenant IdP login, RT to AT, the Kubernetes mint, AT to ST, both grants
  and X509Mint. The person keeps their XID and links, and loses only the acme membership. A login routed into acme
  writes no membership back. A walk of `PrincipalState` and `ConfigState` finds acme only in its tombstoned tid, and
  beta's rows are unchanged. Localities are deleted, revocations kept, acme's grant is revoked and the /system one
  is not. Withheld offline tokens for acme are dropped. Acme created again mints under a new tid. A record-less
  tenant still mints. All six fail with the check and the purge taken out.
- `TlsCertRevocationTest.aDeletedTenantsServiceCannotRenewItsCert`: an open ManageCert stream is refused its next
  renewal once its tenant is deleted.
- Gates on tacplus 2.4.

## 2026-10-27 — XIDs that have not signed in for about a year are aged out (#20)

Jody, 2026-10-27 (tacplus-dev/roadmap decisions/tenant-deletion-2026-10-27.md, "XID ageing"): XIDs are not deleted
with a tenant. An XID that has not signed in for about a year is aged out: deleted as DeleteAccount deletes it.

### What changed

- **The last sign-in is recorded.** `Person.last_signed_in_at_ms` is written by `IdentityGraph.resolveOrCreate` (a
  people login, and a device enrolment's login side: every call presents a verified IdP proof) and by
  `IdentityGraph.mergePeople` (the survivor). A token refresh, the session-credential exchange and a device token do
  not go through either, so they do not count. A sign-in rewrites the time only when the recorded one is an hour old
  or more (`KernelIdentityGraph.SIGN_IN_RECORD_GRANULARITY_MS`), so a login is not one identity-snapshot write.
- **The period is config.** `Config.xid_ageing_period_seconds`, default 31536000 (365 days). A period below one day
  is taken as one day (logged), since the time is recorded to the hour.
- **A periodic sweep ages people out.** `XidAgeing` runs on every node, hourly, the first an hour after boot, and
  calls `IdentityGraph.ageOut(now - period)`. That deletes each live person last signed in before the cutoff, as
  `deleteAccount` does: links and devices removed and the link index rows deleted, the generation bumped (every
  session credential stops minting), the row kept with `deleted_at_ms`, so the XID is never reused. The same sign-in
  later starts a new XID. Each person is read again under the graph's lock before the write, so a sign-in during the
  sweep keeps them and a person is aged out once.
- **Behind `IdentityGraph`.** `ageOut` is part of the people service's contract (tacplus-dev/people#1); the sweep
  only computes the cutoff, so it carries over unchanged when the graph moves.

### Decided here (issue silent)

- **Fail closed.** A sweep that cannot read the people ages out nobody. A person with no recorded sign-in (every
  person from before this change) is not aged out on a time kernel never read: the sweep starts their clock at that
  sweep, so they age out a period after it unless they sign in.
- **Disabled, deleted and merged people are left as they are.** A deleted or merged person is already a tombstone; a
  disabled one carries an operator's mark that ageing should not overwrite.
- **Every node sweeps.** Kernel has no leader for this, and the graph's re-read makes concurrent sweeps safe. The
  graph's lock is node-local, like every other graph write today.

### Proof

- `XidAgeingTest`: a person past the period is aged out with links, index row and generation as DeleteAccount
  leaves them; one exactly at the period is kept; a sign-in, and a merge for the survivor, reset the clock, and a
  sign-in within the hour writes nothing; a 30-day period ages out at 30 days while the default keeps the person, and a
  one-minute period is a day; the same sign-in after ageing gets a new XID while the aged-out row stays; a person with
  no recorded time is kept and their clock started; disabled, deleted and merged people are untouched.
- Not covered by a test: a sweep failing to read the registry (`InMemoryManager` cannot be made to fail); `ageOut`
  throws before writing anything.
- Gates on tacplus 2.4. The `kernel.proto` change cannot pass `just generate` before it is on origin/main (PROPOSALS.md,
  #19). Before the push the gates ran with the kernel dependency redirected to a local clone holding this commit,
  and after it they ran plain on main.

## 2026-10-28 — A tenant-owned service identity carries the tid (#23)

Jody, deciding tacplus-dev/gateway#3 (tacplus-dev/roadmap decisions/tenant-routing-2026-10-26.md, addendum
2026-10-28): a tenant-owned service instance is identified by its tenant's tid, not its name, so the gateway matches
a request's target-tenant tid to the instance with no lookup, and the identity survives a rename. Jody approved the
design on #23 (2026-10-28).

### What changed

- **The subject names the tid.** Kernel mints a tenant-owned instance as
  `spiffe://<td>/tenants/<tid>/services/<svc>` (`IdentityServiceImpl.serviceSubject`). That is the service token's
  `sub`, the X509Mint leaf's URI SAN (copied from `sub`), and every workload child under it. `Delegate.tenant_namespace`
  is unchanged (`/tenants/<name>`): kernel reads the tid from that tenant's record at mint. A delegate whose tenant
  kernel holds no record of, with a tid, mints nothing. `/system` services, users and sessions are unchanged.
- **The namespace stays the name.** A tenant-owned instance acts in `/tenants/<name>`, as its tenant's users do.
  One resolver, `TenantIds.namespaceOfSubject`, reads the tid's `TenantIdRow` (one keyed read) and gives its
  `tenant_namespace`. Every place that took a namespace from a service subject uses it
  (`IdentityServiceImpl.namespaceOfSubject`): the namespace claim of the Kubernetes mint, the S2S exchange and the
  workload broker; the delegate key `(name, namespace)` (`findDelegateBySubject`) and with it the grant match and
  `RevokeGrant`; X509Mint and ManageCert. Grants, `MintDelegateOfflineToken.delegate_namespace` and the
  authorization tree stay name-based.
- **Kernel's state chroot follows.** The generated `SecurityAuthenticator` (`codegen`, `callerNamespace`) took a
  service caller's namespace from its subject's path. For a subject under `/tenants/` it now takes the namespace
  claim kernel stamped, which must itself lie under `/tenants/` (otherwise `UNAUTHENTICATED`). So a tenant instance's
  state and its discovery keys (`/tenants/<name>/<svc>@<instance>`) stay where they were. The generated
  `Authorizer` every other service runs already reads the claim, not the subject.
- **A tid that names no live tenant is refused.** A tombstoned tid is refused as a deleted tenant is ("tenant
  /tenants/<t> was deleted"). A tenant created again under the same name has a new tid, so the deleted tenant's
  service tokens no longer reach it (the service-token half of the #19 proposal). A subject spelled by name, as
  kernel minted before this, names no tid and is refused (`PERMISSION_DENIED`, "names no live tenant by its tid").
- **The DeleteTenant sweep** finds a tenant's workload localities by the tid, tombstoned included
  (`TenantIds.mintedNamespaceOfSubject`), and by the name for localities registered before this.

### Decided here (the design on #23, approved)

- **Sub-tenants are flat.** `/tenants/acme/prod` has its own tid, so its instances are
  `/tenants/<prod-tid>/services/<svc>`. The hierarchy is in the namespace claim, not the subject.
- **Name-form subjects after the deploy.** Accepted only as a continuity token on the Kubernetes mint, and logged, so
  an instance keeps its `instance_id` across the deploy; refused everywhere else. A Kubernetes-path instance
  re-mints on its own when its old token is refused.
- **Discovery keys stay name-based**, resolved like the namespace.
- **`kernel.proto` is not edited.** The `Delegate` comment still describes the name-form subject. Any `kernel.proto`
  edit fails `just gates` until it is on origin/main (PROPOSALS.md, #19), so this entry is the record until the
  next contract change carries the comment.

### Proof

- `TenantServiceSubjectTest`: a tid subject, and a workload under it, act in the tenant's name; a sub-tenant's
  instance hangs flat from its own tid; `people`'s reserved tid (`00000001`) is legal in the generated grammar and
  resolves; `/system` and user subjects keep the namespace their path spells; a tombstoned tid, a tid nobody was
  issued and a name-form subject name no live tenant, also once a tenant of the same name is created again.
- `MintServiceTokenKubernetesTest`: the tenant mint's subject is `/tenants/<tid>/services/docmanager` with
  `namespace=/tenants/acme`; two tenants' same-named delegates, and #3's per-tenant Kubernetes namespaces, still
  mint apart; a name-form continuity token of the same delegate keeps its `instance_id` and one of another tenant is
  refused; a delegate whose tenant has no record mints nothing; a sub-tenant's instance is rooted at its own tid.
- `TenantDeletionTest`: every path is still refused after DeleteTenant, the grant held by a tid-rooted instance still
  matches before it, localities of both subject forms are swept, and the deleted tenant's service token does not
  reach a new tenant of the same name, which mints under its new tid.
- `WorkloadBrokerTest`: a pigeon minted under a tid-rooted dog acts in the dog's tenant, by name.
- `FleetWideDiscoveryTest`, `CallerNamespaceContextTest`: a tid-rooted instance is chrooted, and discovered, under
  its tenant's name; a tenant subject whose claim is no tenant's is refused.
- The new tests fail with the change taken out.
- Gates on tacplus 2.4.

## 2026-10-30 — Workload keys: key-pair credentials for workloads that can't federate (#28)

Jody, 2026-10-29: an entity that can't federate gets a key-pair credential, by keeping and generalizing the
`CredPair` + `MintClientToken` mechanism (RFC 7523 / `private_key_jwt`: only the public key is held). For workloads
only, never people. How a tenant uses it: docs/workload-keys.md.

### What changed

- **Tenant-managed keys.** `KernelTenantConfig.workload_keys` holds `credentials.WorkloadKey`s: a kernel-assigned
  `id` (the assertion's `kid`, `wk-` and 130 random bits), the public JWK (Ed25519 or EC P-256), one `subject`, its
  `audiences`, `created_at`, `last_used_at`, `revoked_at`. `TenantAdmin.CreateWorkloadKey`, `ListWorkloadKeys` and
  `RevokeWorkloadKey` manage them, authorized like `UpdateTenantConfig`. They are deleted with the tenant config.
  `UpdateTenantConfig` keeps the stored list whatever its request carries; it writes `workload_key_policy`.
- **Scoped.** The subject must be a SPIFFE service or workload ID rooted at the tenant's own live tid (#23), checked
  at registration and again at every mint (`TenantIds.namespaceOfSubject` must give the tenant holding the key).
  The same public key cannot be registered twice, in any tenant.
- **The mint.** `MintClientToken` resolves the `kid` among cred_pairs first, as before, then among workload keys
  (`IdentityServiceImpl.mintFromWorkloadKey`). The assertion must verify against the key, carry `iat` with `exp` at
  most 300s after it, `aud` kernel, and a fresh `jti`; the replay set (`seenProofJtis`) remembers it until the
  latest `exp` the cap admits. The key must be active. Kernel mints an identity-only S2S access token: `sub` and
  principal the key's subject, `sub_type` service, the tenant's namespace, `aud` kernel, at most
  `access_token_lifetime` and never past the key's maximum lifetime, with the key's id in a kernel-only `wkid` claim.
- **Audiences on exchange.** `MintClientTokenRequest` is tacplus's and has no `aud`, so the audience is chosen where
  every other service token's is: `MintToken` with `aud` (or `service_auds`). The exchange choke point re-checks a
  `wkid` token's key (`assertWorkloadKeyStillLive`: active, one holder, same subject) and mints a service token only
  for an audience the key lists. So revoking a key also stops its live tokens buying service tokens.
- **Expiry.** A key's state is computed (`WorkloadKeys.state`): revoked; expired, when the tenant sets
  `max_lifetime_seconds` and the key is older; disabled, when unused (`last_used_at`, else `created_at`) for longer
  than `inactive_after_seconds` (0 means 90 days); else active. No forced expiry by default.
- **Audit.** Each registration, revocation, mint, exchange and refusal is an `audit:` log line naming tenant, key,
  subject (and audience, jtis, exp). `last_used_at` is written at most once an hour per key.
- **Root bootstrap is unchanged.** `Config.root_cred_pairs` are seeded into the root namespace's `cred_pairs` and
  mint `cred-pair:<id>` C2S tokens as before: root's own keys are cred_pairs.

### Decided here (issue silent)

- **Names.** `CreateWorkloadKey` (tacplus folds `Register` into the canonical verb `Create`), `ListWorkloadKeys`,
  `RevokeWorkloadKey`; `WorkloadKeyPolicy.inactive_after_seconds` and `max_lifetime_seconds`, 0 meaning the default.
- **The token endpoint audience is `kernel`**, as for every client-minted proof kernel accepts.
- **The 5-minute cap is iat to exp**, so `iat` is required; `exp` is also bounded against kernel's clock with the
  usual 60s skew.
- **A disabled key is not re-enabled.** Register a new one. Revocation marks, never deletes, so the record stays.
- **The policy is the tenant's own** (`UpdateTenantConfig`), not an ancestor constraint.
- **`kernel.proto` comments** describing the name-form `Delegate` subject (#23) and Hazelcast mTLS (#24) are fixed
  in this contract change.

### Proof

- `WorkloadKeyCredentialTest`: a valid assertion (Ed25519, ES256, and one built by hand as the docs build it) mints
  a token for exactly the key's subject, in its tenant's namespace, exchanged for a service token to a listed
  audience; another tenant's subject and a `/system` one are refused at registration; a wrong `aud`, an assertion
  over 5 minutes, a replayed `jti`, a revoked key (and its live token's exchange), an unlisted audience and a deleted
  tenant's key are refused; a key unused past 90 days is refused and one used 89 days ago is not; a tenant's own
  inactivity window and maximum lifetime take effect (and bound the token) while another tenant keeps the defaults;
  several keys per identity each mint and record `last_used_at`; UpdateTenantConfig keeps the stored keys; RSA keys
  do not register; root bootstrap still mints.
- The refusal tests fail with the audience, state and lifetime checks taken out.

## 2026-11-02 — Tenant names may not have the shape of a tid (#31)

Generated MCP-session and c2s record-reader code takes a caller's tid from the namespace claim, which holds the
tenant's *name* (tacplus-dev/tacplus#284). A tenant named like a tid was routed as that tid: another tenant's, or
`people`'s (`00000001`) or `restore`'s (`00000002`). Jody decided on 2026-11-02 to take tacplus#284 option 1 (#32,
a kernel-stamped `tid` claim) plus this name guard. The guard stays after #32 lands, because a name that reads as a
tid misleads people too.

### What changed

- **The rule.** A tenant's name, the leaf segment of its namespace, must not match the tid shape `^[0-9a-z]{8}$`.
  It is refused with `INVALID_ARGUMENT`, "a tenant name must not have the shape of a tid (8 of [0-9a-z])"
  (`TenantIds.rejectTidShapedName`). So `acmecorp`, `contoso1`, `00000001` and `abcdefgh` are refused, and `acme`,
  `acme-corp`, `acmecorp9` and `Acmecorp` are accepted (a tid has no upper case).
- **Where.** `CreateTenant` checks the leaf of every tenant it creates, a sub-tenant's included. The boot seed
  (`Config.tenants`) checks each entry's name; a refused entry is logged with the others, and the remaining entries
  are still seeded. A tenant's name is set only there: kernel has no rename.
- **Backstop at boot.** After the seeds and the tid backfill, boot logs one error for every existing tenant whose
  name has the tid shape (`TenantIds.tidShapedTenants`) and reports them, sorted, in the cluster status:
  `Cluster.tenant_name_health.tid_shaped_tenants`. It changes nothing. No live deployment holds tenants yet, so this is
  a backstop, not a migration.

### Decided here (issue silent)

- **"Status" is a new `Cluster.tenant_name_health` singleton** (`TenantNameHealth`), not a field of
  `cluster_health`: `AdminClusterHealth` lives in `common/hazelcast.proto`, which a dependency shares and which must
  stay identical to its copy. It lists tenant namespaces, so a nested tenant is named exactly. Every node computes
  the list at boot from the same replicated config, so the last writer agrees with the others.
- **The reserved tenants' names are not tid-shaped** (`people`, `restore`) and need no exception.

### Proof

- `TenantNameShapeTest`: the four tid-shaped names are refused on create (top-level and sub-tenant) and on seed,
  and no record or tid is written; the four other names are accepted on both; one refused seed entry leaves the
  others seeded; boot finds pre-guard records (top-level and nested) and not the reserved tenants; the cluster
  status carries what boot found.

## 2026-11-20 — The tenant registry in the system tenant's Stratum (#69)

Tenant existence is system data; a tenant's settings are tenant data (tacplus-dev/roadmap
`decisions/skipper-and-admiral-2026-11-01.md`, 2026-11-19), except its sign-in settings, which are kernel's own
since #134 (README, "A tenant's sign-in settings"). The operator writes a tenant into the registry, one
versioned record, when it approves the tenant; kernel reads it at boot and on change. A tenant's workloads get their
identity from the registry, so kernel serves a tenant before it has any of the tenant's settings. Jody accepted the
five recommendations on #69 (2026-11-20).

### What changed

- **The record.** `kernel.TenantRegistryEntry{tid, name, kubernetes_namespace, services, version, status,
  namespace}`, a `(spec.record)` keyed by `tid` and held to `/system` in the store (`namespace`, its
  `(spec.store_namespace)`, which tacplus requires of every record). The operator alone writes it (`s2s`, `s2s_write`), as its `/system` delegate
  (`spiffe://<td>/system/services/operator`, the delegate it already has); kernel alone reads (`s2s_read`, with the
  file-level `(spec.record_read)`) and watches it (`s2s_subscribe`, beside `stratum`). Not the Admiral, not a tenant.
- **The trust** is `services`: the tenant-owned services its Kubernetes namespace may run, each
  `TenantRegistryService{name, kubernetes_service_account, authorized_services}`. Kernel derives one delegate per
  service: `name`, `tenant_namespace` `/tenants/<name>`, the one service account in the entry's Kubernetes namespace,
  and its `authorized_services`. Its subject is `spiffe://<td>/tenants/<tid>/services/<name>`, as a configured
  tenant delegate's is (#23). `Config.delegates` still come first, so a deployment that renders both is unchanged.
- **Applying an entry** (`TenantRegistry.apply`): only at a higher `version` than the one held (a lower or equal one
  is ignored); it makes `/tenants/<name>` under the entry's tid, taken as given, as the boot seed does (the same
  checks: a reserved or tid-shaped name, a reserved or malformed tid, a tid another tenant holds). The tid and the
  name are immutable: an entry naming a tenant kernel holds under another tid, or a tid kernel holds under another
  name, is refused. `SUSPENDED` keeps the tenant, marks it suspended and derives no delegates; an entry deleted from
  the registry derives none either, and the tenant's record is left for `DeleteTenant`.
- **Where the registry is.** `Config.tenant_registry_tid` names the Stratum instance that holds it: the plane is
  routed by tid (tacplus#207), and Stratum is one instance per tenant. Empty, the default, means no registry.
- **Boot order.** The applied entries ride the disk snapshot (`KernelDiskState.tenant_registry`), so kernel serves
  them at once. Stratum takes its tokens from kernel, so the registry's Watch (`TenantRegistryWatch`, on
  `WatchTenantRegistryEntryChanges`) retries until it connects. Its first stream is the snapshot: an entry kernel
  held that the snapshot no longer lists is dropped. Then come the changes, and a stream that ends resumes after the
  last revision (from 0 again on `OUT_OF_RANGE`). An entry that is refused is logged and skipped. A tenant that is
  neither in the registry nor in the snapshot is not served.
- **The only source of top-level tenants.** `TenantAdmin.CreateTenant` refuses `/tenants/<name>` with
  `FAILED_PRECONDITION`; sub-tenants and projects stay with TenantAdmin. `Config.tenants` is deprecated: still seeded
  for one minor release, so a deployment moves its tenants over without a gap, then reserved.

### Decided here (issue silent)

- **The trust carries each service's service account and authorized services**, not only its name: the operator
  names a tenant instance's service account `<svc>-<tenant>` and gives its delegate the services it calls
  (operator `newServiceDelegate`), and kernel cannot derive either.
- **`Config.tenant_registry_tid`** rather than a fixed tid: there is no `/system` Stratum instance yet, and a
  Stratum instance outside `/tenants/<tid>` is not routable (`TenantConnections`). Which tenant hosts it is for the
  operator that renders it.
- **A registry delete does not delete the tenant**: deleting a tenant purges what kernel holds for it (#19), which
  is `DeleteTenant`'s and its caller's decision. PROPOSALS.md.

### Proof

- `TenantRegistryTest`: an entry makes its tenant under its tid with no settings, and its workload mints
  `spiffe://<td>/tenants/<tid>/services/docmanager` through a projected service-account token; the derived delegate is
  the entry's trust; another service account or namespace mints nothing; a configured delegate matches first; a lower
  or equal version changes nothing; a higher one replaces the trust; a changed tid or name is refused; a bootstrap
  tenant keeps its tid; malformed entries are refused; a suspended or removed tenant's workloads mint nothing;
  restored entries serve at once; the operator mints its `/system` identity; `CreateTenant` refuses a top-level tenant
  and makes a registered tenant's sub-tenant.
- `TenantRegistryWatchTest`: the snapshot then the changes; resuming after the last revision; dropping what the
  snapshot no longer lists; a refused entry does not stop the feed; `OUT_OF_RANGE` restarts from 0, another failure
  keeps the revision; the plane's events and the routed request map as they should.

## 2026-11-28 — Every tenant token carries its tenant's tid (#32)

Generated code needs the *caller's* tid (MCP sessions, tacplus#170; the c2s record reader, tacplus#207), and the
namespace claim holds the tenant's *name*. Jody decided on 2026-11-02 (tacplus-dev/tacplus#284 option 1, "plus the
name guard" of #31): kernel stamps a `tid` claim on every token whose namespace is in a tenant. tacplus#284 defines
the claim, `JWT_PAYLOAD_TYPE_TID = 30` (`"tid"`) in `pkg/proto/sys/token.proto`, and its generated Go, Java and Rust
read a caller's tid from that claim alone, refusing a tenant-scoped call without one (`PERMISSION_DENIED`, no fallback
to the namespace).

### What changed

- **The claim.** `tid`, named by the generated `JwtPayloadType` like every claim kernel stamps
  (`IdentityServiceImpl.TID`). Its value is the tid of the tenant at the top of the token's namespace:
  `/tenants/<name>` and anything below it (`/tenants/<name>/default`, a sub-tenant) name `<name>`'s tid
  (`TenantIds.topTenantOf`, `TenantIds.tidOfNamespace`). It is read from that tenant's record (`Tenant.tid`) at the
  signature, from config state, never from a request.
- **One place: the signature.** `signLive`, which every mint path signs through (the deleted-tenant check of #19 lives
  there for the same reason), stamps it (`stampTid`). So user, session (the credential's access tokens and the
  credential itself, in `people`), service (tenant-owned and the Kubernetes mint), workload, device, grant-minted,
  offline, cred-pair, workload-key and external tokens all carry it when their namespace is in a tenant, and a path
  added later cannot miss it.
- **Absent outside a tenant.** A token whose namespace is root or `/system` carries no `tid` key at all (not an
  empty one). Kernel's own self-minted token (`ClusterServer.mintSelfToken`) is `/system`'s and is unchanged.
- **Re-derived on refresh and exchange.** The three paths that clone a presented token (the U2S exchange, the
  refresh→access mint, the offline-token renewal) drop the input's `tid` before the signature stamps the current
  one, so a token never carries a tid over. A tenant deleted and created again under the same name has a new tid,
  and a refresh of a token from before carries the new one.
- **Never from a request.** A relayed IdP claim named `tid` (Microsoft relays its directory id under that name) is a
  platform claim name now, so `setClaimsFromStruct` drops it (`STANDARD_JWT_CLAIMS`; since #79 it is kept as
  `origin_tid`, below). A delegate's `custom_claims` entry
  named `tid` is skipped like every platform claim name, and a proxy policy's `extra_claims` entry is refused (#40,
  #41; `POLICY_REFUSED_CLAIM_KEYS` is `EXCLUDED_CLAIM_KEYS`, which names `tid` through the enum, so the literal
  is gone). Should a token reach the signature with a `tid` kernel did not resolve, the mint is refused
  (`INTERNAL`): no path of kernel's puts one there.
- **The name guard stays** (#31): a tenant's name may still not have a tid's shape.

### Decided here (issue silent)

- **A sub-tenant's token names the top tenant.** The contract says "the tid of the tenant at the top of the token's
  namespace". `/tenants/acme/prod` has a tid of its own (#3, #23), and its service subjects are rooted at it, but its
  tokens' `tid` is acme's: the tenant a request is routed by. The hierarchy stays in the namespace claim.
- **The external token carries it too.** The issue lists user, session, service and device tokens; the proto comment
  says "every token whose namespace is in a tenant". The proxy's external token already carries the tenant's name in
  `namespace`, so the tid adds nothing secret, and the one rule at the signature is simpler than an exception.
  (Resolves the PROPOSALS.md entry "Decide `tid` on external tokens with kernel#32".)
- **A namespace with no kernel record mints without a tid.** A deployment may name `/tenants/<x>` in its delegates
  or policy with no kernel tenant record (#19 keeps such a mint allowed; `TenantDeletionTest`). There is no tid to
  stamp, so the token carries no claim and kernel logs a warning; the generated readers refuse a tenant-scoped call
  without one, so the token fails closed exactly where the tid would be used. Refusing the mint instead would be a
  behaviour change to #19's rule that this issue does not ask for.
- **A rename.** Kernel has no tenant rename (#31: "a tenant's name is set only there"), so "after a rename, the tid is
  unchanged" is proven as the record's property: the claim is read from `Tenant.tid`, never derived from the name, and
  a bootstrap tenant seeded under a given tid stamps that tid boot after boot.
- **The pin.** The claim is on tacplus main (e9c72c90) and in the backports to release/2.6 (tacplus#326) and
  release/2.5 (tacplus#316). The first 2.6 patch that carries it is `v2.6.16` (2.6.13 to 2.6.15 were cut before
  #326 merged), so tacplus.lock moves to 2.6.16, and kernel's patch ships with it.

### Proof

- `TenantTidClaimTest`: a person's credential carries `people`'s `00000001` and each exchanged access token its
  tenant's tid; a tenant IdP login's refresh and access tokens and every refresh after; a namespace below the tenant
  names the top tenant; the Kubernetes mint, its S2S exchange and a workload under it (bootstrap, refresh, access,
  refreshed); a grant-minted token; two tenants, two tids; a bootstrap tenant's seeded tid; a `/system` service's S2S
  token and a `/system` workload's tokens carry no `tid` key; a relayed `tid` is dropped; a
  delegate's `custom_claims` `tid` is ignored; a refresh after delete-and-recreate carries the new tid while the old
  token keeps its own; a namespace without a record mints with no claim.
- `TenantIdTest`: `topTenantOf` and `tidOfNamespace` (the tenant, a project, a sub-tenant; root, `/system`,
  `/tenants`, no record, a pre-tid record, no state; delete-and-recreate; a seeded tid across a restart).
- `DevicePrincipalTest.deviceProofMintsThePersonsTokenNamingTheDevice`: a device token carries `people`'s tid.
- `MintExternalTokenTest`: a policy naming `tid` is still refused (unchanged).

## 2026-11-29 — The IdP's tid is kept as `origin_tid` (#79)

Since #32, `tid` is kernel's claim, and a relayed IdP claim of that name was dropped at mint. Microsoft relays its
directory's GUID as `tid`, and a tenant routed by an Entra directory (an oauth `ClaimMatcher` on `tid`) resolved on a
fresh sign-in, where OPA reads the relayed claims, and not on oauth's CLI re-auth, which reads the claims back off the
Schematic token (oauth `reauth_claims`, Schematic's own names left out): the directory was gone. Jody's issue takes the
proposal of tacplus-dev/oauth PROPOSALS.md (2026-11-28): kernel keeps the IdP's `tid` as `origin_tid`, as it keeps the
IdP's `iss` and `sub`.

### What changed

- **At intake.** `IdentityServiceImpl.relayedClaims` (formerly `withoutSynthesizedClaims`), which every relayed claim
  set passes through (the IdP mint's tenant and people arms, and the CLI broker's CompleteNonce), copies a relayed
  `tid` to `origin_tid`. OPA sees both names on a fresh login, and `origin_tid` alone on a re-auth, so a claim matcher
  on `origin_tid` routes both. The proof of a session credential records it, so every exchange replays it.
- **On the tokens.** `setClaimsFromStruct` still drops the relayed `tid` (a platform claim name) and keeps
  `origin_tid`, which is no `JwtPayloadType`: the user and access tokens carry the directory as
  `origin_tid` next to their own tenant's `tid`, and refresh and exchange clone it like any relayed claim.
- **The verified tid wins.** A relayed `tid` replaces any `origin_tid` relayed beside it: oauth verifies Entra's `tid`
  against the issuer, so an id_token cannot name another directory under `origin_tid` while carrying its own `tid`.
  A relayed `origin_tid` with no `tid` is kept as relayed (that is oauth's re-auth, from a token kernel stamped);
  like every relayed claim, it is the word of the issuer `origin_iss` names, and a matcher is scoped to its issuer.

### Proof

- `TenantTidClaimTest`: an Entra sign-in hands OPA the directory as `tid` and `origin_tid`, records it in the
  credential's proof, and its access tokens (the login's and an exchange's) carry it next to acme's `tid`; a re-auth
  from that access token through the CLI broker, with oauth's `reauth_claims` shape, hands OPA `origin_tid` and no
  `tid`, and the delivered token and its refresh carry it; a relayed `origin_tid` beside a `tid` is the `tid`'s; a
  login with no relayed `tid` carries no `origin_tid`; a forged relayed `tid` still never sets the token's `tid`.

### Left to oauth

oauth's matcher docs name `origin_tid` for Entra, and a matcher on `tid` is refused or warned about
(tacplus-dev/oauth, the issue this one files there). fleet-seatrials' beta then matches `claim_key: origin_tid`.

## 2026-12-03 — Trace tokens and the trace roles (#113)

tacplus-dev/tacplus#265 (approved by Jody 2026-12-02) makes a trace a kernel-signed capability: a trace token, which
attaches requests to a trace on possession alone, and which a trace role must cover to watch. README.md, Trace
tokens, is the contract; this is the record of what kernel decided.

### What changed

- **`TraceTokens`** issues the token (`UserMint.MintTraceToken` for a person, `Mint.MintTraceToken` for a service),
  verifies it with the generated chassis verifier, and answers eventbus's `Mint.AuthorizeTraceWatch`; **`TraceIds`**
  draws the 22-character base64url id and redraws while the generated validation calls it low entropy.
- **`Config.trace_roles`** holds the two roles. Unset, each tenant's `skipper` holds its tenant's role and `/system`'s
  `admiral` the platform's.

### Decided here (issue silent)

- **Signed with the EdDSA key, outside `TokenWrapper`.** The design allows ES256 or EdDSA "if the kernel signs with
  Ed25519", and kernel's internal tokens are EdDSA. `TokenWrapper.sign` requires a `namespace` and its `verify` an
  `iss`, neither of which the minimal set has, so `TraceTokens` writes the JWS itself, with the key
  `KeyRotator.reserve` hands out (so the JWKS keeps the key published for the token's hour). That an access-token
  verifier refuses a trace token is kept as a property: it cannot be taken for an identity.
- **Claim names.** `trace_id`, `scope` and `requester`, not `sub` or `tid`: `sub` would make the token look like an
  identity to a lax verifier, and `tid` is the caller's tenant on every other kernel token, while here the scope may
  be `platform`.
- **The compact subject** is the SPIFFE path, `spiffe://<trust domain>` left off: the trust domain is the verifier's
  own, and leaving it off keeps a person's token at 379 bytes.
- **Roles are held by services, by name.** The Skipper and the Admiral are services
  (`decisions/skipper-and-admiral-2026-11-01.md`: "the tenant trace role is the Skipper's, the platform trace role is
  the Admiral's"), so a role is a list of service names in kernel's own config, which no tenant writes. An OPA grant
  was set aside: a wildcard (`KERNEL_ANY`) in a tenant's policy would carry the platform role with it.
- **The tenant role reads the watcher's `tid` claim**, the tenant a request is routed by, not the tid in its subject:
  a sub-tenant's Skipper hangs from the sub-tenant's own tid and still watches its top tenant's traces.
- **The audit names a trace by a fingerprint** (16 hex characters of the SHA-256 of its id), so "which trace" is
  answerable by whoever holds the id, and no log line holds the id.
- **Eventbus passes the watcher's verified claims, not its token.** `AuthorizeTraceWatch` is callable by eventbus
  alone, which has already verified the caller's token; kernel decides and audits.
- **`MintTraceToken` on UserMint, not `RequestTraceToken`.** tacplus's closed verb registry has no `Request`, and
  `Mint` is kernel's verb for every credential it issues. The person's and the service's rpc share the name and the
  handler; they differ in principal (and the person's is external).
- **One rule for trace ids, one verifier for trace tokens: tacplus's generated ones.** `TraceIds` checks each draw
  with `Validation.validateTraceId`, the rule every hop runs on field 200, and `TraceTokens.verify` is the chassis's
  `TraceTokens.verify`, the one the gateway and eventbus run. The first draft's own entropy rule (fewer than 10
  distinct characters, runs of 4) let through ids of period 10 or 11 and ids of 11 near-adjacent pairs, which every
  hop refuses; it is gone.

### Proof

- `TraceTokenTest`: the header is `{alg, kid}` and the claims exactly the six; the encoded length is 379 bytes for a
  person and 359 for the Admiral's platform token, under 512; the signature verifies against the JWKS key and the
  access-token verifier refuses the token; a caller gets its own tenant's token, a person, a Skipper or a `/system`
  service without the role cannot get another tenant's or the platform's, and the Admiral can; the tenant's Skipper
  watches its tenant's trace and another tenant's Skipper, another service and (by default) the requester cannot;
  `requester_may_watch` lets the requester, and no other person, watch; the Admiral watches any; a forged or
  malformed token is UNAUTHENTICATED; every watch is audited and no log line carries the id or the token.
- `TraceIdsTest`: drawn ids are 22 base64url characters; a low-entropy draw is drawn again; the refusals
  (`invalid character`, `wrong length`, `low entropy`) on wrong lengths and a UUID, one character, periods of 2, 9
  and 10, and 11 near-adjacent pairs.
- `TraceTokenTest` also runs the generated verifier on kernel's token: it takes it, and refuses it once expired.

## 2026-12-02 — The binding step and kernel-owned company mappings (#26, first part; rebased 2026-12-09)

The accepted sign-in design (tacplus-dev/roadmap `items/login-flow-design-2026-10-29.md` and
`decisions/login-flow-panel-2026-10-29/SYNTHESIS.md`, which takes precedence) moves a company's subject → person
mapping into kernel. This part builds the binding step (point 1), the mappings and their pairwise identifiers (point 2,
Jody's answer A) and the fail-closed rule for an unknown XID (point 8, Jody's answer C). oauth's half (oauth#15) sets
the claims it reads.

### What changed

- **Company sign-in.** A `MintUserToken` whose claims carry `signin_tenant` (oauth sets it only for a sign-in through
  that tenant's authorized IdP) signs in through the tenant's company mapping of `origin_sub`, whatever the issuer is,
  never through a personal link. A mapped subject mints at once: the credential is the person's (`/users/<xid>`), and
  its company proof (`idp_id` `company:<tenant>`) vouches that tenant only. A disabled mapping is refused. The
  `signin_tenant` must name a live tenant kernel holds, never `people`, and one kernel holds sign-in settings for
  (kernel#70's gate, checked before any write, a binding opened included, and again at the completion).
- **The binding step.** An unmapped subject is a first sign-in: its leg opens a `SignInBinding` under its
  `signin_transaction_id` (32 to 128 URL-safe characters) and mints nothing (an empty response). The personal leg is
  a people-provider sign-in with `signin_leg: "binding"` and the same transaction, through the same broker; it is
  refused unless its `auth_time` is no older than the company leg (60 s of skew), so no earlier proof, a session left
  on a shared browser included, is reused; and unless `AccountClass` finds an account the person controls (Google with
  `hd`, a non-consumer Entra directory, or no verified email is never personal). It is recorded once and mints
  nothing either. `Mint.MintBoundSignIn` then names both identities (the tenant, both emails, whether the
  personal account has a person) and writes nothing; with `confirm` it spends the binding and binds the subject to
  that person, made with that link if it has none, or with `skip_personal` to a new person with no link (a
  company-born XID), and mints the session: the company proof and the personal one (vouching `people`). A binding
  lives 10 minutes, is the opening broker's alone, and is not persisted (a lost one fails closed).
- **Only kernel writes a mapping.** `IdentityGraph.bindCompanySubject` is the only write that sets what a mapping
  points at, under the graph's lock, so concurrent first sign-ins are serialized: a subject mapped already (bound by
  another sign-in, or disabled) is refused with ALREADY_EXISTS and nothing is written. A mapping stores `first_seen_ms`.
- **Pairwise identifiers.** A mapping points at the tenant's `PairwiseIdRow`, a random 128-bit identifier per
  (tenant, XID), shaped as an XID, and only kernel resolves it. A company tenant's access token (the login's and every
  exchange's) carries `/users/<pairwise_id>`; the people tenant's carries the XID. Two tenants holding one person hold
  two unrelated identifiers. Random rather than HMAC(tenant, XID): there is no fleet key to keep, lose or rotate, and
  the row kernel holds anyway is the lookup.
- **An unknown XID fails closed.** A mapping whose person kernel no longer holds as live (merged past its redirect,
  aged out, deleted, anything) never mints and never makes a new XID: the sign-in is refused (FAILED_PRECONDITION)
  and opens a re-bind, which completes only with a personal leg whose account kernel already holds a person for
  (FAILED_PRECONDITION otherwise: the re-bind's personal leg makes no XID either). Only a re-bind replaces a mapping,
  and only one that still fails closed at the moment of the write; a first sign-in's binding never does. A merged person's redirect is followed for 30 days
  (`Person.merged_at_ms`, set by MergePeople).
- **The admin kick reaches a session.** A company proof is resolved through its mapping at every exchange, as a
  personal proof is through its link, so a mapping disabled stops the next tenant token, and the personal side is
  untouched.
- **Durable and deleted with the tenant.** `company_mappings` and `pairwise_ids` ride the identity snapshot
  (`KernelDiskState` 16 and 17) and are restored with the people; deleting a tenant removes its mappings and
  identifiers with its memberships.

### Proof

- `CompanySignInBindingTest` (27): the ceremony onto an existing personal account (the view, then the bind and the
  pairwise subject), a bound subject signing in directly, two tenants' unrelated identifiers, the skip, confirming with
  neither, a binding used once, concurrent first sign-ins bound once; point 12's attacks: kiosk binding (a stale or
  missing `auth_time`), login CSRF (a transaction not opened, or opened by another broker), a second personal leg, a
  company-controlled or unverified account as the personal leg, a company leg naming a person, a recycled (disabled)
  subject, an unknown XID failing closed and re-bound, an expired redirect; the admin kick, a company-only session
  holding no people token, the tenant check, deletion, the snapshot, and the `trace_id` on each OPA call; and
  (2026-12-09) a company sign-in or a completion into a tenant without sign-in settings, a re-bind onto a personal
  account with no person, and a first binding over a mapping that fails closed.
- `AccountClassTest` (13): the classification and the registered-domain match.

### Rebased onto main (2026-12-09)

- **The rpc is `Mint.MintBoundSignIn`,** not `CompleteSignInBinding`: tacplus's verb registry refuses `Complete` (a
  folded synonym of `Generate`), and the rpc issues the session credential, which is `Mint`'s.
- kernel#70's `requireSignInSettings` now guards the company leg and the completion (above); the branch predated it.

### Left

Driven by the tenant's `signin.Tenant` config, which kernel now pins (K2): the join mode (admin approval),
the maximum company proof age (`auth_time`), the redirect's and the grace window's durations, the account-model
switch, and the registered-domain refuse rule; registration (DNS and IdP proof, one IdP per tenant, lapse and transfer,
suspension); personal links from a fresh proof of an existing one, and merges on fresh personal proofs, with the
re-resolve event and revocation; the tenant's own disable and delete of its subjects.

## 2026-12-10 — Adding a personal sign-in (#26, K3)

### What changed

- `UserMint.BrokerPersonalLink` opens a ten-minute transaction for the caller's own session credential.
  The person needs an existing personal link and a live proof that still resolves to that XID. Kernel uses the
  newest such proof's IdP authentication time, with a ten-minute age limit and 60 seconds of clock skew.
  The same check applies to the survivor when `MergePeople` joins two different XIDs.
- The new account signs in through a people provider with `signin_leg: "link"` and the same transaction id.
  Its authentication must be fresh for the step and `AccountClass` must classify it as personal. The broker
  receives an empty mint response. This leg records the proof without creating a person or attaching a link.
- The caller reads `OPENED` before the new leg and `AWAITING_CONFIRM` afterwards, with the two provider ids and
  emails for display. Confirmation checks the presented anchor again and re-reads ownership under the graph lock.
  On success it spends the step, writes the personal link and its index row, and returns `LINKED` with the
  re-signed credential. The new proof carries the leg's authentication time and vouches for `/tenants/people`.
  Open steps share transaction ids with company sign-in bindings and are excluded from the identity snapshot.
- A proof's `auth_time` is now the relayed `origin_auth_time`, else the IdP's `auth_time` (which oauth passes
  through), and only then `origin_iat`. Before, a sign-in relaying `auth_time` alone got the id_token's issue
  time, which a re-issued id_token makes look fresh; the anchor's age has to be the IdP's authentication.

### Reading a refusal

The gRPC status message starts with the exact `PersonalLinkRefusal` enum name followed by
`": "`. A client reads through the first colon (exclusive) and looks up that prefix with
`Kernel.PersonalLinkRefusal.valueOf(prefix)`. The table gives the suffix after `PERSONAL_LINK_REFUSAL_`.
The text after the colon is for display. Ordinary credential and caller errors retain their existing statuses.

| gRPC code | Reason suffix | When |
| --- | --- | --- |
| FAILED_PRECONDITION | COMPANY_BORN_PERSON | The person has no existing personal link. |
| PERMISSION_DENIED | NO_PERSONAL_PROOF | No live personal proof still resolves to this person. |
| PERMISSION_DENIED | ANCHOR_PROOF_STALE | The newest matching proof is too old. |
| PERMISSION_DENIED | COMPANY_LEG | The leg came through a company tenant or outside the people providers. |
| PERMISSION_DENIED | NOT_PERSONAL_ACCOUNT | The new account does not qualify as personal. |
| NOT_FOUND | NO_OPEN_LINK | The step is missing, expired, spent or unavailable to this caller. |
| PERMISSION_DENIED | LEG_ALREADY_RECORDED | The broker already recorded a leg. |
| PERMISSION_DENIED | LEG_NOT_FRESH | The new sign-in predates this step beyond clock skew. |
| FAILED_PRECONDITION | NO_LEG_YET | Confirmation needs the new sign-in first. |
| ALREADY_EXISTS | LINKED_TO_ANOTHER_PERSON | Another XID owns the new account. |
| ALREADY_EXISTS | ALREADY_LINKED | This XID already owns the new account. |
| PERMISSION_DENIED | TRANSACTION_IN_USE | A binding or another person's link step holds the requested id. |

A company sign-in's re-bind refusals (an unknown XID fails closed, above) use `SignInRefusal` the same way
(`Kernel.SignInRefusal.valueOf(prefix)`; suffix after `SIGN_IN_REFUSAL_`; tacplus-dev/gateway#19 case C). A
sign-in domain registered to another tenant has no reason yet: kernel does not refuse it (K2 is unbuilt).

| gRPC code | Reason suffix | When |
| --- | --- | --- |
| FAILED_PRECONDITION | RELINK_NEEDED | The company account's mapping fails closed; this sign-in opened a re-bind (MintUserToken). |
| FAILED_PRECONDITION | RELINK_NEEDS_PERSONAL | A re-bind was confirmed with the personal leg skipped (MintBoundSignIn). |
| FAILED_PRECONDITION | RELINK_UNKNOWN_PERSONAL | The re-bind's personal account has no person kernel holds (MintBoundSignIn). |

### Proof

`PersonalLinkTest` covers opening, recording a leg, preview, confirmation, and single use. It checks the
refusal codes and message prefixes, the principal state after a refusal, ownership changing before confirmation,
and the survivor's authorization on a merge. K4's proven merge for a company-born person is tracked in PROPOSALS.md.

## 2026-12-19 — Tenant types are the deployment's declaration; `restore` is gone (tacplus#1273, kernel#142 in part)

Owner decision D1 (2026-12-17): People and other singleton tenants are a downstream concern. The design panel's
unanimous ruling on tacplus#1273 (2026-12-19) put the declaration in kernel's startup config, enforced by kernel.

### What changed

- **`Config.tenant_types`** (`TenantType { name; singleton; protected; services; selection FIXED | SUBSET }`) lists
  the tenant types a deployment allows. `TenantType` is in `common/tenanttypes.proto`, apart from the service
  schema, so the operator's config names the same type: the operator renders it from the fleet's `operator.yaml`
  (`tenant_types`, each tenant's type in `tenant_typing`). None declared, the default, means no tenant can be created.
- **Every top-level tenant has a type.** `CreateTenantRequest.tenant_type` and `BootstrapTenant.tenant_type` name
  it, and the record keeps it (`Tenant.tenant_type`, immutable). A SUBSET type's tenant names one or more of the
  type's services (`services`, kept on the record); a FIXED type's tenant names none and runs the type's own.
- **Kernel enforces it** (`TenantTypes`):
  - CreateTenant refuses no type (INVALID_ARGUMENT), an undeclared type (FAILED_PRECONDITION), a second tenant of a
    singleton type (ALREADY_EXISTS) and a selection the type does not allow (INVALID_ARGUMENT).
  - DeleteTenant refuses a tenant of a protected type (FAILED_PRECONDITION).
  - Kernel refuses to start on a malformed declaration, on bootstrap entries that do not match it, and on a
    declaration that would invalidate a tenant it holds: a type in use removed, a type with two tenants made a
    singleton, a selected service dropped, or a selection mode changed while in use.
- **`restore` is deleted.** It hosted redo, which left it for `/system` (2026-11-07), and no Stratum calls redo
  since stratum#87. Kernel no longer seeds it, pins its tid `00000002` or refuses its name.

### Decided here (issue silent)

- **Bootstrap tenants are typed too**, checked against the declarations before any is seeded, so a bad entry never
  reaches the snapshot. An entry for a tenant kernel already holds may name no type: it only pins the tid and carries
  the Stratum seeds (the operator renders kernel's own records back that way). An untyped entry for a new tenant is
  refused at start by the held-tenant check, before any snapshot is written.
- **Only top-level tenants are typed.** CreateTenant makes only top-level tenants; legacy nested records are not
  checked.
- **Service names are checked for shape here; the operator checks them against the fleet's tenant-owned services**
  at assembly, since kernel's own registry is the fleet's only in a fleet build.
- **`people` stays untyped and hardwired for now.** Removing it moves personal sign-in, credential namespaces, link
  keys and the tacplus SPIFFE carve-out, which needs its own decision (kernel#142).

### Proof

`TenantTypesTest` (declarations; zero types; one protected singleton type; several repeatable types; selections;
declarations that invalidate held tenants; bootstrap checks; `restore` as an ordinary name; no kernel source naming
it) and `TenantTypesBootTest` (a kernel boots with zero types, and refuses to start once a type in use is removed or
narrowed to a singleton, then boots again once it is declared back).

## 2026-12-19 — People is a declared identity role (kernel#142)

Panel ruling (Astra + Fable, unanimous, 2026-12-19), option (b): a tenant type may carry the personal identity role,
and every People behaviour keys off that role, never off a tenant's name, path or tid.

### What changed

- **`TenantType.personal_identity`.** At most one declared type carries it, and that type must be a protected
  singleton; kernel refuses to start otherwise. Its tenant is `/tenants/<type name>`.
- **The tenant comes from the deployment's bootstrap tenants**, with the tid the deployment gives it. Kernel no
  longer seeds `/tenants/people`, pins tid `00000001` or reserves the name. CreateTenant of the personal type is
  refused (FAILED_PRECONDITION), and TenantAdmin refuses to configure or delete the tenant (PERMISSION_DENIED).
  Kernel refuses to start when the role is declared and its tenant is neither held nor listed, and when
  `people_idp_credentials` is set without the role. At start kernel replaces only the tenant's IdP oauth slice.
- **Only a tenant of the personal type is the personal tenant**, and never an administered one: kernel refuses to
  start when `/tenants/<type name>` is listed or held as another type, or holds cred_pairs. Kernel marks the tenant
  record (`Tenant.personal_identity`) in the write that creates it from the bootstrap tenants, and refuses to start
  when an ordinary tenant it already holds under that name lacks the mark: declaring the role on an existing
  tenant's type does not convert that tenant (its IdP set and records stay as they were). Kernel also refuses to
  start once the role moves off a marked tenant or is removed, because persons belong to it.
  The mark never clears and the tenant cannot be deleted, so once
  seeded the role cannot be dropped, even with no persons: undoing it is migration work, not configuration. The type's name must be a valid SPIFFE tenant segment (not a
  reserved tag such as `users`).
- **Behaviours keyed off the role**: the personal credential namespace, account-link keys
  (`<personal ns>|<subject>`), the unrouted sign-in default, a new person's personal membership, the
  personal leg of a binding, device enrolment and device tokens, and the session credential namespace.
- **No type carries the role** (the default): there is no personal tenant. An unrouted sign-in is refused
  (FAILED_PRECONDITION) before anything is written; a routed sign-in works and its person has only that tenant's
  membership; personal links, the binding personal leg and device enrolment are refused; a session exchange must
  name its tenant; a session credential's namespace is `/users/<xid>`.
- **The chassis carve-out** (a tacplus change, in its own PR). The carve-out let exactly one reserved tag, `people`,
  be a tenant name. The tacplus change stops reserving `people` in every language, so the personal tenant, whatever
  the deployment names it, is an ordinary `/tenants/<name>` to SPIFFE parsing, and kernel refuses a personal type
  the grammar would reject. Nothing personal-specific is lost: the carve-out granted nothing but that one name. The
  retired `/people/...` device root stays invalid. Reading "keys off the declared role" as "needs no name" is the
  implementer's interpretation of the ruling, pending owner confirmation; the alternative, a chassis that reads the
  role from config to exempt one reserved tag, would exempt a name the grammar no longer reserves.

### Implementation choices within the ruling
- **Config field names stay** (`people_idp_credentials`, `people_signups_paused`, `PeopleIdpProvider`): renaming
  them is a wire change the ruling did not ask for.

### Proof

`TenantTypesTest` (role on one protected singleton; no role, no personal tenant; tenant only from bootstrap;
no admin; held tenant must be named after the type and be of it; the role stays on the tenant it marked; no
administered tenant becomes it; no reserved-tag type name; seed needs its tenant; no kernel source naming a built-in
tenant), `TenantTypesBootTest` (role-only config refused, listed tenant boots and gets the oauth slice; credentials
without the role refused) and `PeopleTenantMintTest` (no role: unrouted refused and nobody created, routed is the
org's only; a personal type under another name carries every personal behaviour).
