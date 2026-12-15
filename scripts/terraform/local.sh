#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

ACTION="${1:?Missing action}"
shift
[[ "$CLOUD" == oci ]] || die "Local runs for '$CLOUD' are not implemented yet."
: "${STACK_DIR:?}" "${STATE_BUCKET:?}" "${STATE_KEY:?}" "${RUNS_BUCKET:?}"
source "$(dirname "${BASH_SOURCE[0]}")/lib/oci.sh"

PLAN_FILE=".terraform/make.tfplan"
PLAN_METADATA="$STACK_DIR/$PLAN_FILE.json"

clear_plan() {
  rm -f -- "$PLAN_METADATA" "$STACK_DIR/$PLAN_FILE"
}

require_cmd flock
mkdir -p "$STACK_DIR/.terraform"
exec 9>"$STACK_DIR/.terraform/make.lock"
flock -n 9 || die "Another Terraform command is running in $STACK_DIR."
if [[ "$ACTION" == plan ]]; then
  clear_plan
fi
require_cmd terraform oci jq
oci_load_profile

tf() { terraform -chdir="$STACK_DIR" "$@"; }

tf_logged() {
  if [[ "${CI:-}" != true ]]; then
    tf "$@"
    return
  fi
  local action="$1" rc=0
  make_tmpdir
  tf "$action" -json "${@:2}" | tee "$TMP_DIR/stream.jsonl" | jq -rR '
    fromjson? | select(.type | IN("planned_change", "resource_drift", "change_summary", "diagnostic"))
    | if .type == "diagnostic" then
        .diagnostic as $d
        | "\($d.severity): \($d.summary)"
          + (if ($d.address // "") != "" then " (\($d.address))" else "" end)
      else ."@message" end' || rc=$?
  save_run_log "$action" "$rc"
  return "$rc"
}

save_run_log() {
  local action="$1" rc="$2" body="$TMP_DIR/$1.txt" object
  object="${STATE_KEY%/*}/${GITHUB_RUN_ID:-unknown}-${GITHUB_RUN_ATTEMPT:-1}/$action.txt"
  {
    printf 'Run:    %s/%s/actions/runs/%s (attempt %s)\n' "${GITHUB_SERVER_URL:-}" \
      "${GITHUB_REPOSITORY:-}" "${GITHUB_RUN_ID:-}" "${GITHUB_RUN_ATTEMPT:-}"
    printf 'Commit: %s\nAction: %s (exit %s)\n\n' "${GITHUB_SHA:-}" "$action" "$rc"
    jq -rR '
      fromjson? | ."@message",
        (select(.type == "diagnostic") | .diagnostic.detail // empty | "  " + .),
        (select(.type == "outputs") | .outputs
           | map_values(if .sensitive then "(sensitive)" else .value end) | tojson)' \
      "$TMP_DIR/stream.jsonl"
    if [[ "$action" == plan && "$rc" == 0 ]]; then
      printf '\n'
      tf show -no-color "$PLAN_FILE"
    fi
  } > "$body" 2>&1 || warn "The full $action output may be incomplete."

  if oci_cli os object put --namespace "$STATE_NAMESPACE" --bucket-name "$RUNS_BUCKET" \
       --name "$object" --file "$body" --content-type 'text/plain; charset=utf-8' \
       --no-multipart --force >/dev/null; then
    info "Full $action output (private): oci os object get --bucket-name $RUNS_BUCKET --name $object --file -"
  else
    warn "Could not save the full $action output to bucket $RUNS_BUCKET; only the summary above exists."
  fi
}

grep -qsE '^[[:space:]]*backend[[:space:]]+"oci"' "$STACK_DIR"/*.tf ||
  die "$STACK_DIR has no 'backend \"oci\" {}' block; state would stay on this machine."

export TF_VAR_oci_profile="$OCI_PROFILE"
export TF_VAR_region="$OCI_REGION"
export TF_VAR_tenancy_ocid="$OCI_TENANCY"
export TF_IN_AUTOMATION=1

backend_init() {
  local out
  STATE_NAMESPACE="$(oci_cli os ns get --query data --raw-output)" ||
    die "Could not read the Object Storage namespace with profile [$OCI_PROFILE]."

  local -a config=(
    "bucket=$STATE_BUCKET"
    "namespace=$STATE_NAMESPACE"
    "key=$STATE_KEY"
    "region=$OCI_REGION"
    "config_file_profile=$OCI_PROFILE"
  )
  [[ "$OCI_CLI_AUTH" == security_token ]] && config+=("auth=SecurityToken")

  log "Initialising $STACK_DIR (state: $STATE_BUCKET/$STATE_KEY)"
  if ! out="$(tf init -input=false -reconfigure "${config[@]/#/-backend-config=}" 2>&1)"; then
    printf '%s\n' "$out" >&2
    die "terraform init failed."
  fi
}

plan_metadata() {
  local digest
  digest="$(sha256sum < "$STACK_DIR/$PLAN_FILE")" || die "Cannot checksum saved plan."
  jq -cn --arg tenancy "$OCI_TENANCY" --arg profile "$OCI_PROFILE" --arg auth "$OCI_CLI_AUTH" \
    --arg region "$OCI_REGION" --arg bucket "$STATE_BUCKET" --arg namespace "$STATE_NAMESPACE" \
    --arg key "$STATE_KEY" --arg sha256 "${digest%% *}" \
    '{$tenancy, $profile, $auth, $region, $bucket, $namespace, $key, $sha256}'
}

action_plan() {
  require_cmd sha256sum
  backend_init
  log "Planning"
  tf_logged plan -input=false -out="$PLAN_FILE"
  plan_metadata > "$PLAN_METADATA"
  ok "Review the plan above, then run: make apply s=${STATE_KEY%/*/*}"
}

action_apply() {
  require_cmd sha256sum
  [[ -s "$STACK_DIR/$PLAN_FILE" && -s "$PLAN_METADATA" ]] || die "No plan saved in this checkout. Run: make plan"
  backend_init
  local current
  current="$(plan_metadata)"
  [[ "$current" == "$(<"$PLAN_METADATA")" ]] ||
    die "Saved plan or OCI execution context changed. Run: make plan s=${STATE_KEY%/*/*}"
  confirm apply "Apply the saved plan to $STACK_DIR?" "$APPROVE"
  log "Applying"
  tf_logged apply -input=false "$PLAN_FILE"
  clear_plan
  ok "Applied."
}

action_output() {
  backend_init
  tf output -json | jq "$JQ_PUBLIC_OUTPUTS"
}

action_tf() {
  (( $# > 0 )) || die "Nothing to run. Example: make tf s=network a='state list'"
  backend_init
  tf "$@"
}

case "$ACTION" in
  init)   backend_init; ok "Initialised." ;;
  plan)   action_plan ;;
  apply)  action_apply ;;
  output) action_output ;;
  tf)     action_tf "$@" ;;
  *) die "Unknown action '$ACTION'." ;;
esac
