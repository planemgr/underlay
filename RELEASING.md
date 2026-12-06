# Releasing

The daemon, the CLI and the Terraform provider are released together, at one version: the
`version` in `[workspace.package]` in `Cargo.toml`. A release is a `v<version>` tag; the
release workflow refuses a tag that isn't the crates' version.

```sh
# bump [workspace.package] version in Cargo.toml, then
cargo check --workspace            # updates Cargo.lock; the release builds with --locked
git commit -am "release: v0.2.0"
git tag v0.2.0 && git push origin main v0.2.0
```

The workflow (`.github/workflows/release.yml`) then:

1. builds the daemon and the CLI for Linux (tarballs and deb, rpm and apk packages), and the
   CLI and the provider for Linux, macOS and Windows;
2. creates the GitHub release here with all of it, the provider's zips with a GPG-signed
   `SHA256SUMS`;
3. adds the rpms to the dnf/zypper repository on GitHub Pages;
4. mirrors the provider's release to
   [planemgr/terraform-provider-underlay](https://github.com/planemgr/terraform-provider-underlay)
   at the same tag, after syncing that repository's README and docs from
   `crates/terraform-provider-underlay/registry/`. The Terraform and OpenTofu registries pick
   it up from there.

Registry docs are written here, in `crates/terraform-provider-underlay/registry/docs/`, next to
the code they describe; never in the mirror, where the next release overwrites them.

## Secrets

| Secret                  | Where                         | What                                                  |
| ----------------------- | ----------------------------- | ----------------------------------------------------- |
| `GPG_PRIVATE_KEY`       | repository                    | signs the provider's checksums and the rpm repository |
| `GPG_PASSPHRASE`        | repository                    | its passphrase                                        |
| `PROVIDER_MIRROR_TOKEN` | the `release` environment     | pushes to and releases in the mirror repository       |

### `PROVIDER_MIRROR_TOKEN`

A fine-grained personal access token that can write to the mirror repository and nothing else.
The workflow's own `GITHUB_TOKEN` only reaches this repository.

1. **Let the organization accept it** (once, an owner of `planemgr`): organization Settings →
   Personal access tokens → Settings → allow access via fine-grained personal access tokens.
   If approval is required, approve the request under Pending requests after step 2.
2. **Create it**: your Settings → Developer settings → Personal access tokens → Fine-grained
   tokens → Generate new token.
   - Resource owner: `planemgr`
   - Expiration: as long as the organization allows (a year at most); note the date
   - Repository access: Only select repositories → `planemgr/terraform-provider-underlay`
   - Repository permissions: **Contents: Read and write**. Metadata: Read-only is added by
     itself. Nothing else: Contents covers pushing the docs, creating the release and its tag,
     and uploading the assets.
3. **Store it** where only release jobs can read it: this repository's Settings → Environments
   → New environment `release`; under Deployment branches and tags choose Selected branches and
   tags and add the tag rule `v*`; add the environment secret `PROVIDER_MIRROR_TOKEN`. Or:

   ```sh
   gh secret set PROVIDER_MIRROR_TOKEN --env release --repo planemgr/underlay
   ```

When it expires, the `provider-mirror` job fails and nothing else does: renew the token, update
the secret and re-run the failed job. The job is safe to re-run: it skips a release the mirror
already has.

A GitHub App installed on the mirror repository alone (Contents: Read and write) works too and
doesn't expire or depend on a person; the job would mint its token with
`actions/create-github-app-token` instead of reading the secret.

## Setting up the mirror and the registries (once)

1. The mirror repository must be **public**, named `terraform-provider-underlay` (the registries
   find providers by that pattern), with at least one commit on `main`. Its `main` must accept
   pushes from the token: no rule requiring pull requests.
2. Cut a release as above, so the mirror has a version with signed assets.
3. **Terraform Registry**: sign in to [registry.terraform.io](https://registry.terraform.io) with
   GitHub (an owner of `planemgr` authorizes it for the organization). Under User Settings →
   Signing Keys, add the public half of `GPG_PRIVATE_KEY` for the `planemgr` namespace
   (`gpg --armor --export <key id>`). Then Publish → Provider → `planemgr/terraform-provider-underlay`.
   The registry installs a webhook and publishes every later release by itself. A published
   version can't be unpublished.
4. **OpenTofu Registry**: in [opentofu/registry](https://github.com/opentofu/registry), open a
   "Submit new Provider" issue for `planemgr/terraform-provider-underlay` and a "Submit new
   Provider Signing Key" issue with the same public key. It picks up later releases by itself.

Users then write `source = "planemgr/underlay"` and `terraform init` finds the provider, with no
local mirror.
