# Verifying an image

`scripts/verify.sh IMAGE@sha256:DIGEST SIGNER_IDENTITY OWNER` runs three checks. All three must pass; any failure means do not run the image.

## 1. Signature

```bash
cosign verify "$IMAGE" \
  --certificate-identity "$SIGNER_IDENTITY" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

This proves the digest was signed by a certificate issued to this exact workflow file on this exact ref, and logged in the public transparency log. Keyless means there is no private key to steal: the certificate lives for minutes and the identity is the proof.

- **No matching signatures:** the image was never signed, or was signed by a different workflow. Do not widen the identity to make it pass.
- **Identity mismatch:** the ref differs. A tag build is signed as `.../supply-chain.yml@refs/tags/v0.1.0`, not `@refs/heads/main`.

## 2. Provenance

```bash
gh attestation verify "oci://$IMAGE" --owner "$OWNER"
```

This proves where the image was built: which repository, which commit and which workflow, signed with the workflow's identity.

## 3. SBOM

```bash
gh attestation verify "oci://$IMAGE" --owner "$OWNER" \
  --predicate-type https://cyclonedx.org/bom
```

This proves the SBOM you download is the one the pipeline generated for that digest. To read it:

```bash
gh attestation verify "oci://$IMAGE" --owner "$OWNER" \
  --predicate-type https://cyclonedx.org/bom --format json
```

## Why the digest and not a tag

A tag is a pointer that the registry owner can move. A digest is the content. The script refuses anything else, and the pipeline signs, scans and attests the digest that `docker/build-push-action` reports.
