# 2. Gate before sign, attest what was pushed

## Context

A signature means "this pipeline vouches for this image". If the scan runs after signing, or on a different artifact than the one signed, the vouching is empty.

## Decision

- `build-scan` builds without pushing and runs the SBOM gate and the scan, so a pull request gets the answer before anything is published.
- `publish` pushes, then generates the SBOM from the pushed digest, runs the SBOM gate and the scan on that digest, and only then signs and attests it.
- BuildKit's own provenance and SBOM are turned off. The pipeline attests both itself, from the digest it scanned, so there is one set of evidence and not two that could disagree.

## Consequences

- The image is scanned twice. The second scan is cheap and is the one that counts.
- A vulnerability published after the push does not unsign an image. The scan is a gate at release time, not a monitor; run it on a schedule if you need that.
- The scan ignores findings that have no fix (`only-fixed`). A gate that fails on things nobody can fix gets switched off.
- A new finding in the base image can stop a release. The fix is a new base image; `.grype.yaml` is for false positives, with a dated reason.
