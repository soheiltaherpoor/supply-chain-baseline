#!/usr/bin/env bash
# Verify an image the way a consumer should, before it runs anywhere.
#
#   scripts/verify.sh IMAGE@sha256:DIGEST SIGNER_IDENTITY OWNER
#
# SIGNER_IDENTITY is the workflow that signed it, as a URL, for example
#   https://github.com/OWNER/REPO/.github/workflows/supply-chain.yml@refs/heads/main
# Needs cosign and gh (logged in, or GH_TOKEN set).
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 IMAGE@sha256:DIGEST SIGNER_IDENTITY OWNER" >&2
  exit 2
fi
image=$1
identity=$2
owner=$3

case "$image" in
  *@sha256:*) ;;
  *) echo "refusing a tag: pass IMAGE@sha256:DIGEST, a tag can be moved" >&2; exit 2 ;;
esac

issuer=https://token.actions.githubusercontent.com

echo "== signature"
cosign verify "$image" \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" > /dev/null

echo "== provenance"
gh attestation verify "oci://$image" --owner "$owner" > /dev/null

echo "== SBOM"
gh attestation verify "oci://$image" --owner "$owner" \
  --predicate-type https://cyclonedx.org/bom > /dev/null

echo "verified: $image"
