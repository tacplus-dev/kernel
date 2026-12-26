# kernel

The fleet's state host and token authority. A tacplus service (Java).

## Provenance and the rule

Copied **wholesale** on 2026-10-23 from `gitlab.com/seabeam/schematic`
(`platform/services/kernel` at commit `674733ad`; `proto/services/kernel.proto`,
`proto/common/hazelcast.proto`, `proto/common/credentials.proto` and `proto/dependencies.yaml`
from `platform/proto` at `ca7c322` on branch `big8-p1-messaging`). Build outputs, logs and the launcher binary
were not copied. `platform/services/kernel` was its own git repository inside schematic, so its
full history (405 commits, origin `gitlab.com/seabeam/schematic/platform/services/kernel`) came with
it; this repo's history is that history plus the copy commit.

Jody, 2026-10-23: *"We will copy kernel over to its github home and only make changes to it. we will
keep these as ships in the night for now. For the new stuff we want to do it the right way."*

So: the private schematic kernel keeps running the launch fleet and is not changed for this work.
All kernel changes for the new design (sys-contract messages imported from tacplus, composition,
the Rust rewrite with Hazelcast removed) happen here. The two are not kept in sync.

## Divergences from the private copy (2026-10-23)

1. Headers in `tacplus.yaml`: `Copyright (c) 2026 Jody Scott`, Apache-2.0 (LICENSE added).
   `pkg` was unchanged at first; since 2026-10-27 (#10) it is `com.github.tacplusdev.kernel`, as are
   the Java packages and the Maven groupId (see PROVENANCE.md).
2. `src: proto` (this repo) instead of the private platform proto repo. This repo holds only kernel's
   own proto and the two common protos it imports.
3. `proto/registry.yaml` is a lock of github.com/tacplus-dev/registry (kernel = 8).

## Does not build standalone yet

kernel.proto imports `generated/*.proto`, which the fleet build synthesizes from every service in
the deployment. Kernel is the centre of the fleet build (roadmap item `tacplus-registry-and-floor`),
so it is built there, from a manifest, not alone.

## A tenant's sign-in settings

Kernel owns the settings it needs to sign people in to a tenant (#70, #134). They are
`credentials.KernelTenantSettings`, in the tenant's own config at `TenantConfig.kernel.settings`:
the tenant's `signin.Tenant` (the providers its sign-in page offers, its OIDC IdP, its registered domains, its join
mode, the flow's durations) and its user token lifetimes (`access_token_lifetime_seconds`,
`refresh_token_lifetime_seconds`; 0 is the deployment's `Config` value, and both are capped at
`max_token_lifetime_seconds`).

**Writing them.** `kernel.TenantAdmin.UpdateTenantConfig` replaces the whole tenant config: read it with
`GetTenantConfig`, set `kernel.settings`, write it back. The settings decide who becomes a principal of the tenant, so
changing them takes the same authority as any other authority-bearing field: `UPDATE_TENANT_CONFIG`,
`UPDATE_TENANT_GRANTS` and entitlements that cover the tenant's ceiling (#35).

**Durable.** The write is answered once kernel's disk snapshot holds it. A restarted kernel restores the settings with
the rest of the tenant's config before it serves, so signing in never waits for the tenant's Stratum.
A write answered with an error may already be live, as for any tenant config write: read the config back and write it
again.

**Fail closed.** A sign-in into a tenant with no settings is refused PERMISSION_DENIED before anything is
written. This covers a people provider's login that the claim matchers route to the tenant, a login through the
tenant's own IdP, and the CLI broker's. A people-provider login is also refused when the settings do not offer
that provider. The reserved `people` tenant, the root and `/system` need no settings. A sub-tenant signs in under
its top tenant's. The settings' IdP, domains, join mode and proof age are not enforced by kernel yet: that is the
login flow of #26.

## Workload tokens for VMs outside the cluster

A VM outside the cluster (a looper VM first) gets a kernel workload token by presenting its GCE instance identity
token, and holds no static credential (#80; tacplus-dev/roadmap `decisions/offcluster-tokens-2026-11-28.md`).

**The exchange.** The VM asks its metadata server for an identity token for kernel's audience, in full format:

    curl -s -H 'Metadata-Flavor: Google' \
      'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=<audience>&format=full'

and calls `minter.Minter/MintServiceToken` with it as the `cloud_proof`:
`{"cloud_proof": {"vendor": "CLOUD_VENDOR_GCP", "identity_token": "<token>"}}`. Kernel answers with an access token
(`aud` `kernel`, `sub_type` `service`) that lives **one hour**; a shorter `exp` may be asked for, a longer one is
refused. There is no refresh token: the VM mints again, with a fresh identity token, before the hour is out. It
exchanges the access token for a service's token with `MintToken` (`aud` one of the delegate's
`authorized_services`), as every service does.

**What kernel checks.** Google's RS256 signature, against Google's JWKS (`https://www.googleapis.com/oauth2/v3/certs`,
cached for its `max-age`); `iss` is `https://accounts.google.com`; `aud` is the configured audience, exactly; `exp`
and `iat` are within 60 seconds of kernel's clock, and `iat` is no more than 5 minutes old; the token names a
service account (`email`, not unverified) and a project (`google.compute_engine.project_id`, which only
`format=full` carries). A token that fails any of these is refused UNAUTHENTICATED. Then the token's project and
service account must be on the **allow-list**, or the token is refused PERMISSION_DENIED. Both are logged
(`audit: gce identity refused: …`), as is every mint (`audit: gce identity mint: …`).

**The config.** Two parts of kernel's `Config`:

- `gce_identity_audience`: the audience. Empty, the default, takes no GCE identity token (FAILED_PRECONDITION) and
  reads nothing from Google. Kernel needs egress to `www.googleapis.com:443` once it is set.
- The allow-list is the delegates' `cloud_identities`: a `CLOUD_VENDOR_GCP` matcher names the VM's service account
  (`expected_identity`) and its project (`gcp_project_id`), and the pair mints for that delegate's identity,
  `spiffe://<trust-domain>/system/services/<delegate name>` (or the tenant's, with `tenant_namespace`). A GCP
  matcher without a project matches nothing.

```yaml
gce_identity_audience: "https://kernel.<fqdn>"
delegates:
  - name: looper-vm-tacplus-looper-kernel        # spiffe://<td>/system/services/looper-vm-tacplus-looper-kernel
    authorized_services: [SERVICE_NAME_LLMPROXY]  # for example: what its token may be exchanged for
    cloud_identities:
      - vendor: CLOUD_VENDOR_GCP
        gcp_project_id: tacplus-looper-kernel
        expected_identity: looper-vm@tacplus-looper-kernel.iam.gserviceaccount.com
```

The fleet's pipeline renders the allow-list from the service accounts its cloud pipeline creates; it is never edited
by hand. Taking an entry off it stops new tokens being minted for that account from the kernel that runs the new config on.

**Revocation.** Kernel's deny list (`WorkloadState.revocations`, written by `RevokeWorkload`) applies: a revoked
identity, or one below a revoked ancestor, mints nothing from an identity token, and a token it already holds buys
no service token.

## Trace tokens

Event trace (#113; tacplus-dev/tacplus#265, approved 2026-12-02): kernel issues the **trace token**, the capability
for one trace, and decides and audits who may **watch** one. Eventbus streams the events (WatchTrace,
tacplus-dev/eventbus#63); the gateway takes the token at `?trace_id=` (tacplus-dev/gateway#101).

**The token.** A compact JWS signed with kernel's EdDSA key, verified against kernel's JWKS like every token, with
header `{"alg":"EdDSA","kid":…}` and exactly these claims:

| Claim | Value |
|---|---|
| `aud` | `trace` |
| `trace_id` | the trace id: 22 base64url characters, 128 bits from a CSPRNG (redrawn on the rare value the generated entropy check, `Validation.validateTraceId`, refuses) |
| `scope` | the tid of the tenant it traces, or `platform` |
| `requester` | the requester's compact SPIFFE path, such as `/users/<xid>` or `/tenants/<tid>/services/<svc>`. For a tenant's credential pair (`cred_pair`), kernel maps the bare token subject `cred-pair:<id>` to `/tenants/<tid>/credentials/cred-pair/<id>` using the verified tid claim. |
| `iat`, `exp` | `exp` is `iat` + 1 hour, the hard cap; there is no renewal |

Nothing else: no `iss`, `sub`, `jti` or `namespace`, so no verifier of access tokens (the generated `TokenWrapper`
refuses a token without `iss`) takes one for an identity. A person's token is 379 bytes, under the 512-byte target
(`TraceTokenTest` holds both, and fails when a claim is added), so it fits a query parameter, `TACPLUS_TRACE_ID` and
a pasted command. A reader verifies it with the generated chassis's `TraceTokens.verify` (Go `token.VerifyTraceToken`,
Rust `token::verify_trace_token`; tacplus#265), which checks the signature, `aud`, `exp`, and that the header and
claims are exactly these; kernel verifies with the same one.

**Requesting one.** `kernel.UserMint/MintTraceToken` for a person (any signed-in user, through the gateway; the
issue's `RequestTraceToken`: tacplus's closed verb registry has no `Request`), and `kernel.Mint/MintTraceToken` for
a service (a Skipper asking for one to hand a user, say). `scope` empty is the
caller's own tenant, its `tid` claim; another tenant's tid, or `platform`, needs the platform trace role
(PERMISSION_DENIED otherwise). A caller in no tenant must name the scope.

**Attaching and watching.** Attaching a request to the trace needs the token only: the gateway puts its `trace_id`
into field 200, and every hop carries just the id. Watching needs the token **and** a trace role covering its scope:
eventbus calls `kernel.Mint/AuthorizeTraceWatch` (eventbus alone may) with the token and its WatchTrace caller's
verified `sub` and `tid`, and kernel answers with the token's claims and the role, or UNAUTHENTICATED (the token does
not verify) or PERMISSION_DENIED (no role).

**Kernel's own hops.** Kernel publishes its hops of a traced call to eventbus's trace topic
(`eventbus.TraceEventBus.trace_events`, `KernelTracePublisher`: a bounded queue the call never waits on, dropped when
full). Each event's `tid` and `peer` are the verified caller's, filled by the generated wrapper (tacplus#265): a
tenant's person or service calling `MintTraceToken` carries its tenant's tid; `AuthorizeTraceWatch` carries none,
its caller being eventbus (`TraceHopTidTest`). Not traced yet: the token exchange (`minter.Minter/MintToken`,
`Mint/MintClientToken`), whose sys request types tacplus's generators do not trace; and a person's `peer` is empty
(PROPOSALS.md). Eventbus's trace topic takes eventbus's own publishes only today, so it refuses kernel's
(PERMISSION_DENIED): kernel drops a refused event, and its hops reach a watch once eventbus admits trace publishers.

**The roles** (`Config.trace_roles`, kernel policy; tacplus-dev/roadmap `decisions/skipper-and-admiral-2026-11-01.md`):

- the **tenant trace role**: a tenant-owned instance of a service in `tenant_services`
  (`spiffe://<td>/tenants/<tid>/services/<svc>`) watches the traces scoped to its own `tid` claim;
- the **platform trace role**: a `/system` service in `platform_services` (`spiffe://<td>/system/services/<svc>`)
  watches any trace, across tenants, and requests tokens of any scope;
- `requester_may_watch`: the token's requester may watch it, within its own tenant. End users watching their own
  traces is a policy a fleet may turn on; it is off by default.

Unset, `trace_roles` is the Skipper and the Admiral: `tenant_services: [skipper]`, `platform_services: [admiral]`.
Set, it is exactly what it lists.

**The audit.** Every token issued and every watch, allowed or refused, is logged on `TraceTokens`' logger:
`audit: trace watch: watcher=<compact subject> tid=<its tid> role=<tenant|platform|requester> scope=<…>
requester=<…> trace=<fingerprint> exp=<…>` (`audit: trace watch refused: …` with the reason;
`audit: trace token: …` for an issue). A trace is named by its fingerprint, the first 16 hex characters of the
SHA-256 of its id: whoever holds the id can match the record, and no log line carries the id or the token.

## FencedLock's Raft traffic

Kernel's FencedLock Raft group talks only over kernel's member port, `Config.member_listener` (default 5003):
server TLS with kernel's certificate plus a kernel-signed `member:kernel` token, attached to Ratis in code, with
no loopback (#42). `ratis_listener` (5002) is retired: nothing listens on it. See
[docs/fenced-lock-transport.md](docs/fenced-lock-transport.md).

| Port (default) | Config field | Carries |
|---|---|---|
| 5000 | `listener` | gRPC (TLS, bearer tokens) |
| 5001 | `hazelcast_listener` | Hazelcast members (kernel#47 moves it onto the member port) |
| 5003 | `member_listener` | the member port: FencedLock's Raft |
| 5002 | `ratis_listener` | retired since #42: nothing listens |
| 8444 | `health_probe_port` | plaintext health probe |

## Offline Kernel restore (#134)

Only the installation owner can authorize this one-shot write for a planned stop at the latest
published cut. Keep traffic and writers excluded throughout. Hold the stopped original and immutable
copy read-only, reserve a fresh empty replacement exclusively, and protect the config, retained
marker and both evidence stores against changes. Verify the physical volumes independently.
Path checks cannot establish ownership or detect every mount alias.

Pin the latest publication independently of the copy. Have the store owners remeasure the cut,
including Stratum member identities and journal histories and the fenced log. Check the actual
replacement receipt against the complete approved target mapping. Immediately before dispatch,
recheck ownership, approval, publication freshness and the retained marker's UID, resource version
and exact contents. Abort on any change. Supply the retained v1 `restoring` marker read-only at
`/etc/tacplus/installation/marker.json`.

Run once with these flags in order, using absolute paths and five separate, non-nested store roots.

```sh
java -cp /app/kernel.jar com.github.tacplusdev.kernel.cluster.RestoreInstallation \
  --config /restore/config.json \
  --stopped /restore/stopped \
  --copy /restore/copy \
  --replacement /restore/replacement \
  --pinned /restore/published \
  --measured /restore/remeasured \
  --manifest-sha256 "${MANIFEST_SHA256}" \
  --targets-sha256 "${TARGETS_SHA256}" \
  --max-bytes "${MAX_BYTES}"
```

- Use the same single-node config format as `VerifyInstallation`. Set `disk_dir` to the exact
  replacement path, `cluster_id` to the pinned cluster and `installation` to the authorized
  installation ID and new volume ID. Keep this file outside the store roots.
- Supply existing DiskStores primaries in namespace `/`. The stopped root holds `kernel_disk_state`.
  The copy holds that state and `kernel_backup_manifest`. The pinned and remeasured roots each
  hold their own `kernel_backup_manifest` snapshot. Archives cannot substitute for primaries.
- Pass both independently approved SHA-256 values as 64 lowercase hex digits each, excluding all
  zeros. The first covers the exact published manifest payload returned by `Snapshot.readStrict`.
  The second covers the complete approved target mapping. Never take either value from the marker
  or copy. Set `MAX_BYTES` to the owner's positive decimal per-snapshot byte bound (Java `int`),
  used for both manifests, the copied and stopped primaries and replacement readback.

Exit 0 is silent and means only that Kernel rebound the volume ID and verified the written state.
On validation or I/O failure the command exits 1 with `Kernel installation restore failed`. If a write may have begun,
discard the replacement and obtain a fresh authorized target. Preserve the original and the marker.
The command does no remote work, restores no member journals or Raft log, and leaves startup blocked.
Serving requires separate current evidence and an owner-controlled transition.

## Releasing

Releases are tags `vMAJOR.MINOR.PATCH` on main (on a `release/MAJOR.MINOR` branch for a patch to an older
line). Fleets pin a release line, `MAJOR.MINOR` (tacplus-dev/tacplus#180). The line is `0.x` until
SeaBeam's launch, when `1.0.0` is cut. On `0.x` a minor may break; a patch never does. A looper change merged
to main is released as a patch (a fix) or a minor (a feature).

To cut one, tag the commit and push the tag:

    git tag -a v0.1.2 -m v0.1.2 <commit> && git push origin v0.1.2

The tag starts `.github/workflows/release.yml`. It runs the gates on the tag in the build image its
`tacplus.lock` pins (`ci/release-gates.sh`) and builds the Dockerfile for the workflow's `PLATFORMS`
(`arm64`; `amd64 arm64` builds both into one image). It pushes `ghcr.io/tacplus-dev/kernel:X.Y.Z`, and
`:X.Y` when this is the line's highest release, so the line tag never moves backwards and a patch never
moves another line (`ci/release-tags.sh`). It then creates the GitHub release with the commits since the
previous release (`ci/release-notes.sh`). The release is marked Latest only when it is the highest
(`ci/release-latest.sh`). The image is labelled with the version and the commit. It runs under the launcher
release the Dockerfile pins (`LAUNCHER_VERSION`, tacplus-dev/launcher), downloaded and verified against the
sha256 of each binary in that release's `checksums.txt`, and the workflow starts it before it is published
(`ci/release-image.sh`). `ci/release_test.sh` tests
the scripts, and the workflow runs it first. Never move or delete a tag once it is pushed.

Run by hand (Actions, release, Run workflow, or `gh workflow run release.yml -f tag=vX.Y.Z`), the workflow is
a dry run: it builds the given tag, or HEAD when that tag does not exist yet, and prints the image tags and
notes that release would get. It publishes nothing. With `-f publish=true` it publishes a tag that already
exists, for a tag on a commit without the workflow (v0.1.0 and v0.1.1, tagged by hand before it).
