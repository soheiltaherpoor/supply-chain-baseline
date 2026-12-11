# supply-chain-baseline

A GitHub Actions pipeline that builds a container image, writes its SBOM, scans it, signs it without a long-lived key, attests where it came from, and then verifies all of that before it finishes. The sample app is deliberately boring; the pipeline is the point.

Tests read the workflow and fail if a control quietly stops working: a scan that no longer blocks, a signature made over a tag instead of a digest, a job that gained a token it does not need.

## What a published image carries

| Evidence | Made by | Stored | Checked by |
| --- | --- | --- | --- |
| Signature over the image digest, tied to this workflow's identity | `cosign sign` (keyless) | the registry, next to the image | `cosign verify` |
| Build provenance: repository, commit, workflow, runner | `actions/attest` | the registry and GitHub | `gh attestation verify` |
| SBOM (CycloneDX) of the pushed digest | `anchore/sbom-action`, then `actions/attest` | the registry and GitHub | `gh attestation verify --predicate-type` |
| A clean scan: nothing fixable at or above `SCAN_CUTOFF` | `anchore/scan-action` (Grype) | the run log | the pipeline stops before signing |

## How a change flows

```text
pull request ─► build-scan:  build (not pushed) ─► SBOM ─► SBOM gate ─► scan
push to main / v* tag ─► build-scan ─► publish:  push ─► SBOM ─► SBOM gate ─► scan ─► sign ─► attest ─► verify
```

`publish` is the only job that can push, request an identity token or write attestations. It scans the pushed digest again, because a scan of a local build is not a scan of what the registry holds.

## Verify an image yourself

You need `cosign` and the GitHub CLI.

```bash
bash scripts/verify.sh \
  ghcr.io/soheiltaherpoor/supply-chain-baseline@sha256:<digest> \
  https://github.com/soheiltaherpoor/supply-chain-baseline/.github/workflows/supply-chain.yml@refs/heads/main \
  soheiltaherpoor
```

The script refuses a tag, because a tag can be moved. [docs/verify.md](docs/verify.md) explains each check and what a failure means.

## Rules the tests enforce

- No `${{ }}` expression inside a `run:` step; values reach shell through `env:`.
- Actions outside `actions/` and `docker/` are pinned to an exact version or a commit.
- Every job has a timeout and a pinned `ubuntu-NN.NN` runner.
- Workflow permissions default to `contents: read`; only `publish` gets `packages`, `id-token` and `attestations` write.
- `publish` never runs for a pull request and waits for `build-scan`.
- The SBOM gate and the scan come before signing, and signing and scanning use the pushed digest.
- The scan blocks (`fail-build: true`) and has a severity cutoff.
- The last step of `publish` verifies with the signer identity and issuer, never with wildcards or skipped checks.
- `tools/sbomcheck.py` rejects an SBOM that is empty, has packages without a version, has fewer than 80% of its packages identified by a purl, or uses a denied licence.

## Layout

```text
app/                 the sample service and its Dockerfile
tools/sbomcheck.py   the SBOM gate (CycloneDX JSON, standard library only)
scripts/verify.sh    consumer-side verification
.github/workflows/   supply-chain.yml (the pipeline), ci.yml (this repo's own tests and lint)
.grype.yaml          scan exceptions, empty on purpose
tests/               pipeline rules, SBOM gate, app
docs/decisions/      why it is built this way
```

Run the tests with `make test` (needs PyYAML) and the linters with `make lint`.

## What it does not do

- **Enforce at admission.** Nothing in a cluster refuses an unsigned image. `scripts/verify.sh` is the check; wiring the same identity into an admission controller is the next step and depends on your controller's support for the bundle format cosign 3 writes.
- **Pin the base image by digest.** The Dockerfile uses a tag and Dependabot moves it. A digest pin is stronger and costs a bot-managed update per base image release.
- **Claim a SLSA level.** It produces provenance from GitHub's hosted builder; reading the SLSA requirements against your own setup is your call.
- **Handle exceptions with expiry.** `.grype.yaml` ignores are permanent until someone deletes them; the file asks for a dated comment, and nothing checks it.

## Decisions

1. [Keyless signing, by digest](docs/decisions/0001-keyless-signing-by-digest.md)
2. [Gate before sign, attest what was pushed](docs/decisions/0002-gate-before-sign-and-attest-the-pushed-digest.md)
3. [Verify inside the pipeline](docs/decisions/0003-verify-inside-the-pipeline.md)

See [SECURITY.md](SECURITY.md) to report a problem.
