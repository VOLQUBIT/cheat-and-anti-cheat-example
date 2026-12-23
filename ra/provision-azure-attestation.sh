#!/usr/bin/env bash
# Copyright VOLQUBIT Inc.
# For educational use only. Do not misuse.
# VOLQUBIT Inc. assumes no responsibility for any damages arising from the use of this code.

set -euo pipefail

PROVIDER_NAME="${1:-acdemo-ra-lo-2026}"
LOCATION="${2:-westeurope}"
RESOURCE_GROUP="${3:-rg-acdemo-ra}"
SERVICE_PRINCIPAL_NAME="${4:-acdemo-ra-server}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POLICY_FILE="${5:-$SCRIPT_DIR/azure-tpm-policy.txt}"
ENV_OUT="${6:-$PWD/.env.azure-attestation}"

az extension add --name attestation --only-show-errors
az provider register --namespace Microsoft.Attestation --only-show-errors
az group create \
  --name "$RESOURCE_GROUP" \
  --location "$LOCATION" \
  --only-show-errors >/dev/null

if ! az attestation show \
    --name "$PROVIDER_NAME" \
    --resource-group "$RESOURCE_GROUP" \
    --only-show-errors >/dev/null 2>&1; then
  az attestation create \
    --name "$PROVIDER_NAME" \
    --resource-group "$RESOURCE_GROUP" \
    --location "$LOCATION" \
    --only-show-errors >/dev/null
fi

PROVIDER_JSON="$(az attestation show \
  --name "$PROVIDER_NAME" \
  --resource-group "$RESOURCE_GROUP" \
  --only-show-errors)"
PROVIDER_ID="$(jq -r '.id' <<<"$PROVIDER_JSON")"
ATTEST_URI="$(jq -r '.attestUri' <<<"$PROVIDER_JSON")"

az resource update \
  --resource-group "$RESOURCE_GROUP" \
  --resource-type Microsoft.Attestation/attestationProviders \
  --name "$PROVIDER_NAME" \
  --set properties.tpmAttestationAuthentication=Enabled \
  --only-show-errors >/dev/null

az attestation policy set \
  --name "$PROVIDER_NAME" \
  --resource-group "$RESOURCE_GROUP" \
  --attestation-type Tpm \
  --new-attestation-policy-file "$POLICY_FILE" \
  --only-show-errors >/dev/null

ROLE_ID="$(az role definition list \
  --name "Attestation Contributor" \
  --query '[0].name' -o tsv)"
if [[ -z "$ROLE_ID" ]]; then
  echo "Attestation Contributor role was not found" >&2
  exit 1
fi

CREDENTIALS="$(az ad sp create-for-rbac \
  --name "$SERVICE_PRINCIPAL_NAME" \
  --role "$ROLE_ID" \
  --scopes "$PROVIDER_ID" \
  --only-show-errors -o json)"

umask 077
{
  echo "RA_AZURE_ATTESTATION_URL=$ATTEST_URI"
  echo "RA_AZURE_TENANT_ID=$(jq -r '.tenant' <<<"$CREDENTIALS")"
  echo "RA_AZURE_CLIENT_ID=$(jq -r '.appId' <<<"$CREDENTIALS")"
  echo "RA_AZURE_CLIENT_SECRET=$(jq -r '.password' <<<"$CREDENTIALS")"
  echo "RA_AZURE_ATTESTATION_POLICY_PATH=$POLICY_FILE"
} >"$ENV_OUT"
chmod 600 "$ENV_OUT"

echo "Azure Attestation provider: $ATTEST_URI"
echo "Service principal: $(jq -r '.appId' <<<"$CREDENTIALS")"
echo "Client secret written to: $ENV_OUT"
