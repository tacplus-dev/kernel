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

## Tokens for a peer service at another site

A generated remote S2S client (tacplus-dev/tacplus#204) calls a peer service at another site, another cluster of
the fleet or another deployment with its own kernel. It carries its own identity in a token kernel mints with
`Mint.MintExternalServiceToken` for the audience `remote:<site>:<service label>` (#112).

**The mint.** The caller presents its kernel-signed service token, and its delegate's `external_audiences` lists the
audience exactly: `external_audiences: ["remote:siteb:redo"]` mints for site B's redo and nothing else. An audience
the delegate does not list is refused PERMISSION_DENIED. The token is ES256, lives at most 600 seconds and never
outlives the token presented for it, and carries `iss` (below), `sub` (the caller's SPIFFE ID, from its verified
token), `aud`, `token_use: external`, the caller's `namespace` and `sub_type: service`. A user's `MintExternalToken`
token shares `token_use` and `iss` but never `sub_type: service`, so the far site's verifier admits a service by the
claim alone. `MintToken` and `MintServiceToken` refuse a `remote:` audience, as `aud` or in `service_auds`, even to
a delegate authorized for `SERVICE_NAME_ANY`, and `MintExternalToken` refuses one from the proxy policy: a `remote:`
token is only ever a service's own external token. A local verifier refuses it too, as every `token_use: external`
token.

**The issuer is stable per deployment.** Kernel signs every token with `iss` = `https://<Config.fqdn>` (a bare
project name when `fqdn` is unset, in development only), so it changes only when the deployment's FQDN does. The
gateway's OIDC discovery advertises the same origin (`https://<external_hostnames[0]>`); the deployment sets the
two alike. `Config.issuer` is not read. The far site configures this value as the site's `issuer`
(`grpcconfig.RemoteSite.issuer`) and matches a token to its site by it, so moving the FQDN means updating every peer
site's config with it.

**The keys.** The far site verifies against this site's public JWKS, the gateway's `/.well-known/jwks.json`, which
serves kernel's `Identity.verifying_keys` (the `JwkVerifyingKeysView`). Every active signing key is published there,
the ES256 key these tokens are signed with beside the Ed25519 one, and a key stays published until the last token
it signed has expired.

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
