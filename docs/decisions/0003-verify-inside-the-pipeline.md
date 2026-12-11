# 3. Verify inside the pipeline

## Context

Signing can succeed and still produce something nobody can verify: a wrong identity, a missing attestation, evidence written to the wrong subject. The first person to find out would be a consumer.

## Decision

The last step of `publish` runs `scripts/verify.sh`, the same script a consumer runs, against the digest it just published. The identity it checks is built from `github.workflow_ref`, so it is the one the signing step really used.

## Consequences

- A pipeline that cannot verify its own output goes red before anyone depends on it.
- The check proves the evidence exists and matches; it cannot prove the pipeline's rules are the right ones. That is what the tests in `tests/test_pipeline.py` are for.
- The script is shell and needs `cosign` and `gh`; both are present on the pipeline's runner and are the only consumer prerequisites.
- Signing and each attestation are tried up to five times, with waits of 30 seconds growing to 3 minutes. The public Sigstore log sometimes answers HTTP 500, and a release should not fail for that alone. A failure on the last try still fails the job.
