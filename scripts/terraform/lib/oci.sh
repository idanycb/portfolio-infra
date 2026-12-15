OCI_PROFILE="${PROFILE:?Missing OCI profile}"
OCI_REGION="${REGION:-}"
: "${OCI_CLI_AUTH:?Missing OCI authentication method}"
OCI_CONFIG_FILE="${OCI_CLI_CONFIG_FILE:-$HOME/.oci/config}"

oci_config_get() {
  [[ -f "$OCI_CONFIG_FILE" ]] || die "OCI config not found: $OCI_CONFIG_FILE"
  awk -v section="[$OCI_PROFILE]" -v key="$1" '
    { sub(/\r$/, "") }
    $0 == section { in_section = 1; next }
    /^\[/         { in_section = 0 }
    in_section {
      split($0, kv, "=")
      k = kv[1]; gsub(/[[:space:]]/, "", k)
      if (k == key) {
        v = substr($0, index($0, "=") + 1); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v)
        print v; exit
      }
    }
  ' "$OCI_CONFIG_FILE"
}

oci_profile_exists() {
  [[ -f "$OCI_CONFIG_FILE" ]] && grep -qxF "[$OCI_PROFILE]" "$OCI_CONFIG_FILE"
}

oci_cli() {
  oci --config-file "$OCI_CONFIG_FILE" --profile "$OCI_PROFILE" --auth "$OCI_CLI_AUTH" \
    ${OCI_REGION:+--region "$OCI_REGION"} "$@"
}

oci_load_profile() {
  oci_profile_exists || die "Profile [$OCI_PROFILE] not found in $OCI_CONFIG_FILE."
  OCI_TENANCY="$(oci_config_get tenancy)"
  [[ -n "$OCI_TENANCY" ]] || die "No tenancy set for profile [$OCI_PROFILE]."
  OCI_REGION="${OCI_REGION:-$(oci_config_get region)}"
  [[ -n "$OCI_REGION" ]] || die "No region set for profile [$OCI_PROFILE]. Pass r=<region>."
}

# List results arrive either as a plain array or wrapped in .items, depending on the API.
JQ_ITEMS='(.data.items? // .data // [])'
