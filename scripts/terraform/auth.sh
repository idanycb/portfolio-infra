#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

source "$(dirname "${BASH_SOURCE[0]}")/lib/oci.sh"

auth_oci() {
  require_cmd oci

  case "$OCI_CLI_AUTH" in
    api_key)
      oci_profile_exists || die "Profile [$OCI_PROFILE] not found in $OCI_CONFIG_FILE."
      ok "Profile [$OCI_PROFILE] uses an API key."
      return 0
      ;;
    security_token) ;;
    *) die "Unsupported OCI auth '$OCI_CLI_AUTH' (use security_token or api_key)." ;;
  esac

  local region="${OCI_REGION:-}"
  if oci_profile_exists; then
    region="${region:-$(oci_config_get region)}"
    # Prevent a hidden reauthentication prompt on expired tokens.
    if oci_cli session validate </dev/null >/dev/null 2>&1; then
      ok "Session for [$OCI_PROFILE] is valid."
      return 0
    fi
    log "Session for [$OCI_PROFILE] expired; trying to refresh."
    if oci_cli session refresh >/dev/null 2>&1; then
      ok "Session for [$OCI_PROFILE] refreshed."
      return 0
    fi
    warn "Refresh failed (sessions can only be refreshed for 24h)."
  fi

  [[ -t 0 ]] || die "No terminal for browser sign-in. Rerun from an interactive terminal."
  [[ -n "$region" ]] || die "Region unknown for new profile [$OCI_PROFILE]. Pass r=<region>."

  log "Opening browser sign-in for [$OCI_PROFILE] in $region."
  oci session authenticate --config-location "$OCI_CONFIG_FILE" \
    --profile-name "$OCI_PROFILE" --region "$region"
  ok "Signed in as [$OCI_PROFILE]."
}

case "$CLOUD" in
  oci) auth_oci ;;
  aws|gcp) die "Authentication for '$CLOUD' is not implemented yet." ;;
  *) die "Unknown cloud '$CLOUD'." ;;
esac
