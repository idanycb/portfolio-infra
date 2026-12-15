#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
source "$(dirname "${BASH_SOURCE[0]}")/lib/oci.sh"

ACTION="${1:?Missing action}"
: "${STACK_DIR:?}" "${ORM_STACK_NAME:?}"
require_cmd oci jq
oci_load_profile

PLAN_FILE="$STACK_DIR/.terraform/orm-plan-id"

require_home_region() {
  local home
  home="$(oci_cli iam region-subscription list --tenancy-id "$OCI_TENANCY" --all |
    jq -er '.data[] | select(."is-home-region" == true) | ."region-name" // empty')" ||
    die "Could not determine the tenancy home region."
  [[ "$OCI_REGION" == "$home" ]] ||
    die "Bootstrap requires the home region $home. Retry with r=$home."
}

find_stack_id() {
  local ids count
  ids="$(oci_cli resource-manager stack list --all \
          --compartment-id "$OCI_TENANCY" --display-name "$ORM_STACK_NAME" --lifecycle-state ACTIVE \
        | jq -r "$JQ_ITEMS | .[].id")" || die "Could not list Resource Manager stacks."
  count="$(grep -c . <<<"$ids" || true)"
  (( count <= 1 )) || die "Found $count stacks named '$ORM_STACK_NAME'. Remove the duplicates in the console."
  printf '%s' "$ids"
}

require_stack_id() {
  STACK_ID="$(find_stack_id)"
  [[ -n "$STACK_ID" ]] || die "Stack '$ORM_STACK_NAME' does not exist yet. Run: make plan"
}

# OCI waits for any terminal state. Check the result after printing the log.
run_job() {
  local job state
  log "Starting $ACTION job"
  job="$(oci_cli resource-manager job "create-$ACTION-job" \
    --stack-id "$STACK_ID" --display-name "$ACTION-$(date -u +%Y%m%dT%H%M%SZ)" \
    --wait-for-state SUCCEEDED --wait-for-state FAILED --wait-for-state CANCELED \
    --max-wait-seconds 1800 --wait-interval-seconds 5 "$@")" ||
    die "Could not start or finish waiting for $ACTION. Check Resource Manager before retrying."
  JOB_ID="$(jq -er '.data.id' <<<"$job")" || die "Missing job ID."
  state="$(jq -er '.data."lifecycle-state"' <<<"$job")" || die "Missing job state."

  log "Job log"
  local logs
  if logs="$(oci_cli resource-manager job get-job-logs-content --job-id "$JOB_ID" --query data --raw-output)" &&
      [[ "$logs" =~ [^[:space:]] && "$logs" != null ]]; then
    printf '%s\n' "$logs"
  elif [[ "$ACTION" == plan && "$state" == SUCCEEDED ]]; then
    die "Plan log unavailable. No plan saved. Run: make plan"
  else
    warn "Could not fetch the job log."
  fi

  [[ "$state" == SUCCEEDED ]] || die "Job $JOB_ID ended as $state."
  ok "Job $JOB_ID succeeded."
}

action_plan() {
  : "${ORM_TF_VERSION:?}"
  [[ -d "$STACK_DIR" ]] || die "Stack directory not found: $STACK_DIR"
  require_home_region
  require_cmd zip
  mkdir -p "$STACK_DIR/.terraform"
  : > "$PLAN_FILE"
  make_tmpdir

  log "Packaging $STACK_DIR"
  local zip_file="$TMP_DIR/stack.zip"
  (cd "$STACK_DIR" && zip -qr "$zip_file" . \
     -x '.terraform/*' '*.tfstate' '*.tfstate.*' '*.tfvars' '*.tfvars.json' '*.tfplan' 'crash*.log' \
        'override.tf' 'override.tf.json' '*_override.tf' '*_override.tf.json')

  local variables vars_file="$STACK_DIR/terraform.tfvars.json" user_vars='{}'
  if [[ -f "$vars_file" ]]; then
    user_vars="$(jq -ce 'if type == "object" and all(.[]; type == "string") then . else error end' \
                   "$vars_file" 2>/dev/null)" ||
      die "$vars_file must be a JSON object of string values."
    info "Variables from $vars_file: $(jq -r 'keys | join(", ")' <<<"$user_vars")"
  fi
  variables="$(jq -cn --argjson u "$user_vars" --arg t "$OCI_TENANCY" --arg r "$OCI_REGION" \
                 '$u + {tenancy_ocid: $t, region: $r}')"

  STACK_ID="$(find_stack_id)"
  if [[ -z "$STACK_ID" ]]; then
    log "Creating stack '$ORM_STACK_NAME' (Terraform $ORM_TF_VERSION)"
    STACK_ID="$(oci_cli resource-manager stack create \
                  --compartment-id "$OCI_TENANCY" \
                  --display-name "$ORM_STACK_NAME" \
                  --description "Managed from the repository Makefile." \
                  --config-source "$zip_file" \
                  --terraform-version "$ORM_TF_VERSION" \
                  --variables "$variables" \
                  --query data.id --raw-output)" || die "Stack creation failed."
  else
    log "Updating stack '$ORM_STACK_NAME'"
    oci_cli resource-manager stack update \
      --stack-id "$STACK_ID" \
      --config-source "$zip_file" \
      --terraform-version "$ORM_TF_VERSION" \
      --variables "$variables" \
      --force >/dev/null || die "Stack update failed."
  fi
  info "Stack: $STACK_ID"

  run_job --job-operation-details-is-provider-upgrade-required true
  printf '%s\n' "$JOB_ID" > "$PLAN_FILE"
  ok "Review plan $JOB_ID above, then run: make apply"
}

action_apply() {
  require_home_region
  local saved_id
  [[ -s "$PLAN_FILE" ]] && read -r saved_id < "$PLAN_FILE" && [[ -n "$saved_id" ]] ||
    die "No plan saved in this checkout. Run: make plan"
  require_stack_id

  local latest operation state job_id created
  latest="$(oci_cli resource-manager job list --stack-id "$STACK_ID" \
              --sort-by TIMECREATED --sort-order DESC --limit 1 \
            | jq -c "$JQ_ITEMS | .[0] // empty")" || die "Could not list jobs."
  [[ -n "$latest" ]] || die "The stack has no jobs yet. Run: make plan"

  operation="$(jq -r '.operation' <<<"$latest")"
  state="$(jq -r '."lifecycle-state"' <<<"$latest")"
  job_id="$(jq -r '.id' <<<"$latest")"
  created="$(jq -r '."time-created"' <<<"$latest")"

  [[ "$operation" == PLAN ]] || die "The latest job is a $operation, not a plan. Run: make plan"
  [[ "$state" == SUCCEEDED ]] || die "The latest plan job ended as $state. Fix it and run: make plan"

  [[ "$job_id" == "$saved_id" ]] || die "Latest plan differs from the saved plan. Run: make plan"
  info "Plan job: $job_id"
  info "Created:  $created"
  confirm apply "Apply this plan to stack '$ORM_STACK_NAME'?" "$APPROVE"

  run_job --execution-plan-strategy FROM_PLAN_JOB_ID --execution-plan-job-id "$job_id"
}

action_output() {
  require_stack_id
  make_tmpdir
  local state_file="$TMP_DIR/state.json"
  (umask 077 && oci_cli resource-manager stack get-stack-tf-state \
     --stack-id "$STACK_ID" --file "$state_file" >/dev/null) || die "Could not download the stack state."
  jq ".outputs // {} | $JQ_PUBLIC_OUTPUTS" "$state_file"
}

case "$ACTION" in
  plan)   action_plan ;;
  apply)  action_apply ;;
  output) action_output ;;
  *) die "Unknown action '$ACTION'." ;;
esac
