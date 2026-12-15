#!/usr/bin/env bash

source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"
source "$(dirname "${BASH_SOURCE[0]}")/lib/oci.sh"
require_cmd gh jq oci
gh auth status >/dev/null 2>&1 || die "gh is not signed in. Run: gh auth login"

REPO="$(gh repo view --json nameWithOwner --jq .nameWithOwner)" || die "Could not resolve the GitHub repository."
REPO_ID="$(gh api "repos/$REPO" --jq .id)" || die "Could not read $REPO."

log "Reading bootstrap outputs"
ci="$(bash "$(dirname "${BASH_SOURCE[0]}")/orm.sh" output | jq -ce '.github_ci // empty')" ||
  die "The bootstrap has no github_ci output yet. Run: make plan && make apply"
ci_get() { jq -r --arg k "$1" '.[$k]' <<<"$ci"; }

[[ "$(ci_get repository_id)" == "$REPO_ID" ]] ||
  die "The bootstrap trusts repository ID $(ci_get repository_id), but $REPO is $REPO_ID. Fix github_repository_id."

DOMAIN="$(ci_get domain_url)"
TRUST_ID="$(ci_get trust_id)"
ENVIRONMENT="$(ci_get environment)"
BRANCH="$(ci_get branch)"

[[ "$REPO_ID" =~ ^[0-9]+$ ]] || die "Invalid GitHub repository ID."
APP_PREFIX="github-actions-ci-$REPO_ID-"
APP_DESCRIPTION="GitHub Actions token exchange for repository $REPO_ID. Rotate with: make rotate-secret"
ENV_PATH="repos/$REPO/environments/$ENVIRONMENT"
LOCK_PATH="repos/$REPO/actions/variables"
LOCK_NAME="OCI_CREDENTIAL_ROTATION_LOCK"

acquire_lock() {
  gh api --method POST "$LOCK_PATH" -f name="$LOCK_NAME" -f value="$(date -u +%FT%TZ)" --silent ||
    die "Cannot acquire $LOCK_NAME. Check repository variable permissions and active setup or rotation jobs before clearing a stale lock."
  trap finish EXIT
}

ensure_environment() {
  local environments exists reviewer policies
  environments="$(gh api --paginate --slurp "repos/$REPO/environments?per_page=100")" ||
    die "Cannot list GitHub environments."
  exists="$(jq -r --arg env "$ENVIRONMENT" '
    [.[].environments[].name | ascii_downcase] as $names
    | if ($names | unique | length) == .[0].total_count
      then ($names | index($env | ascii_downcase)) != null
      else error("Incomplete environment list") end
  ' <<<"$environments")" || die "Cannot verify existing environments."
  if [[ "$exists" == false ]]; then
    [[ "$1" == setup-ci ]] || die "Missing environment '$ENVIRONMENT'. Run: make setup-ci"
    reviewer="$(gh api user --jq .id)"
    log "Creating environment '$ENVIRONMENT' with the signed-in user as reviewer"
    jq -n --argjson id "$reviewer" '{
      reviewers: [{type: "User", id: $id}],
      deployment_branch_policy: {protected_branches: false, custom_branch_policies: true}
    }' | gh api --method PUT "$ENV_PATH" --silent --input - ||
      die "Could not create environment '$ENVIRONMENT'."
    gh api --method POST "$ENV_PATH/deployment-branch-policies" -f name="$BRANCH" -f type=branch --silent ||
      die "Add '$BRANCH' as the only deployment branch for '$ENVIRONMENT' and retry."
  fi

  gh api "$ENV_PATH" | jq -e '
    .deployment_branch_policy.custom_branch_policies == true and
    .deployment_branch_policy.protected_branches == false and
    any(.protection_rules[]; .type == "required_reviewers" and (.reviewers | length) > 0)
  ' >/dev/null || die "Verify required reviewers and custom deployment branches on '$ENVIRONMENT', then retry."
  policies="$(gh api --paginate --slurp "$ENV_PATH/deployment-branch-policies?per_page=100")" ||
    die "Cannot list deployment policies for '$ENVIRONMENT'."
  jq -e --arg branch "$BRANCH" '
    .[0].total_count == 1 and [.[].branch_policies[] | {type, name}] == [{type:"branch", name:$branch}]
  ' <<<"$policies" >/dev/null ||
    die "Restrict '$ENVIRONMENT' to branch '$BRANCH' only. Remove additional branch or tag rules and retry."
}

idcs() { oci_cli identity-domains "$@" --endpoint "$DOMAIN"; }

list_ci_apps() {
  idcs apps list --all --filter 'displayName sw "github-actions-ci-"' --attributes "id,name,displayName,description" |
    jq -ce --arg prefix "$APP_PREFIX" --arg description "$APP_DESCRIPTION" '
      [(.data.resources? // .data // [])[]
       | select(.description == $description)
       | select(."display-name" | test("^(" + $prefix + "|github-actions-ci-)[0-9]{8}T[0-9]{6}Z$"))
       | select(.id and .name)
       | {id, client_id: .name, name: ."display-name"}]'
}

update_clients() {
  local add="$1" remove="$2" trust version operations
  trust="$(idcs identity-propagation-trust get --identity-propagation-trust-id "$TRUST_ID")" || return 1
  version="$(jq -er '.etag // .data.meta.version // empty' <<<"$trust")" || return 1
  operations="$(jq -ce --arg add "$add" --argjson remove "$remove" '
    ((.data."oauth-clients" // []) - $remove + (if $add == "" then [] else [$add] end) | unique) as $clients
    | [{op:"replace", path:"oauthClients", value:$clients}]' <<<"$trust")" || return 1
  idcs identity-propagation-trust patch --identity-propagation-trust-id "$TRUST_ID" \
    --if-match "$version" --schemas '["urn:ietf:params:scim:api:messages:2.0:PatchOp"]' \
    --operations "$operations" >/dev/null
}

delete_app() {
  local id="$1"
  idcs app-status-changer put --app-status-changer-id "$id" --active false --force \
    --schemas '["urn:ietf:params:scim:schemas:oracle:idcs:AppStatusChanger"]' >/dev/null 2>&1 || true
  idcs app delete --app-id "$id" --force-delete true --force >/dev/null
}

NEW_APP_ID="" new_client="" STORED=false ATTACHED=false
finish() {
  if [[ -n "$NEW_APP_ID" && "$STORED" == false ]]; then
    warn "Rolling back the new app."
    if [[ "$ATTACHED" == true ]]; then
      update_clients "" "$(jq -cn --arg c "$new_client" '[$c]')" || warn "Could not detach the new client."
    fi
    delete_app "$NEW_APP_ID" || warn "Could not delete app $NEW_APP_ID."
  fi
  gh api --method DELETE "$LOCK_PATH/$LOCK_NAME" --silent || warn "Could not release $LOCK_NAME."
}

case "${1:-}" in
  setup-ci)
    confirm configure "Set up '$ENVIRONMENT' and sync OCI variables for $REPO?" "$APPROVE"
    ;;
  rotate-secret)
    log "Rotating credentials for $REPO in $DOMAIN"
    confirm configure "Replace OCI_CLIENT_CREDENTIALS in '$ENVIRONMENT' and retire previous clients?" "$APPROVE"
    ;;
  *) die "Use make setup-ci or make rotate-secret." ;;
esac

acquire_lock
ensure_environment "$1"

if [[ "$1" == setup-ci ]]; then
  for pair in OCI_DOMAIN_URL:domain_url OCI_AUDIENCE:audience OCI_RES_TYPE:resource_type \
              OCI_TENANCY_OCID:tenancy_ocid OCI_REGION:region; do
    gh variable set "${pair%%:*}" --repo "$REPO" --env "$ENVIRONMENT" --body "$(ci_get "${pair#*:}")" ||
      die "Could not set variable ${pair%%:*} on '$ENVIRONMENT'."
  done
  ok "Configured '$ENVIRONMENT'. For initial credentials, run: make rotate-secret"
  exit 0
fi

old_apps="$(list_ci_apps)" || die "Could not list the CI apps in $DOMAIN."

name="${APP_PREFIX}$(date -u +%Y%m%dT%H%M%SZ)"
log "Creating app $name"
created="$(idcs app create \
  --schemas '["urn:ietf:params:scim:schemas:oracle:idcs:App"]' \
  --display-name "$name" \
  --description "$APP_DESCRIPTION" \
  --based-on-template '{"value": "CustomWebAppTemplateId"}' \
  --client-type confidential \
  --is-o-auth-client true \
  --allowed-grants '["client_credentials"]' \
  --active true)" || die "Could not create the app."
NEW_APP_ID="$(jq -r '.data.id // empty' <<<"$created")"
new_client="$(jq -r '.data.name // empty' <<<"$created")"
secret="$(jq -r '.data."client-secret" // empty' <<<"$created")"
unset created
[[ -n "$NEW_APP_ID" && -n "$new_client" && -n "$secret" ]] || die "The new app came back without an id or secret."

log "Allowing the new app on the trust"
update_clients "$new_client" '[]' || die "Could not update trust $TRUST_ID."
ATTACHED=true

log "Storing the credentials in GitHub"

printf '%s:%s' "$new_client" "$secret" | gh secret set OCI_CLIENT_CREDENTIALS --repo "$REPO" --env "$ENVIRONMENT" ||
  die "Could not store the credentials in GitHub. Previous OCI credentials have been retained."
STORED=true
unset secret

log "Retiring previous clients for $REPO"
stale="$(jq -c --arg id "$NEW_APP_ID" 'map(select(.id != $id))' <<<"$old_apps")"
update_clients "$new_client" "$(jq -c 'map(.client_id)' <<<"$stale")" ||
  die "GitHub credentials updated, but old apps remain. Retry make rotate-secret."

while IFS=$'\t' read -r id app_name; do
  [[ -n "$id" ]] || continue
  if delete_app "$id"; then
    info "Deleted $app_name"
  else
    warn "Could not delete $app_name; the next run retries."
  fi
done < <(jq -r '.[] | [.id, .name] | @tsv' <<<"$stale")

ok "CI credentials are fresh ($name)."
