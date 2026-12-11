# 1. Keyless signing, by digest

## Context

An image signature is only as good as the secret behind it, and a secret stored in CI is a secret that leaks through CI. A signature over a tag says nothing once the tag moves.

## Decision

Sign with cosign's keyless mode: the job asks GitHub for an OIDC token, Sigstore issues a short-lived certificate for that workflow identity, and the signing event goes to a public transparency log. Sign `IMAGE@sha256:...`, using the digest that the build step returned, never a tag.

Verification pins the signer to a workflow file and a ref (`--certificate-identity`) and to GitHub's issuer.

## Consequences

- There is no signing key to rotate, store or lose.
- The trust anchor is the repository and workflow path. Whoever can change `supply-chain.yml` on `main` can sign; protect that branch and file.
- Verification needs network access to Sigstore's public infrastructure, so air-gapped consumers need a mirror of the trust root.
- Renaming the workflow file changes the identity, and every consumer's verify command with it.
