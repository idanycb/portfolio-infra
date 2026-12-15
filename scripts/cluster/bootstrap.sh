#!/usr/bin/env bash
# make cluster-bootstrap: secret zero, Argo CD, root app. Safe to run again at any point.
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

require_cmd kubectl helm jq curl oci infisical python3
make_tmpdir

IDENTITY_ID="${INFISICAL_IDENTITY_ID:-}"
ENV_SLUG=prod
UA_SECRET=infisical-universal-auth
UA_NAMESPACE=external-secrets
TUNNEL_SECRET_KEY=CLOUDFLARE_TUNNEL_TOKEN
CLIENT_SECRET_TTL="${INFISICAL_CLIENT_SECRET_TTL:-7776000}"
STORE_FILE="$K8S_DIR/platform/external-secrets-config/clustersecretstore.yaml"

preflight() {
  [[ -n "$IDENTITY_ID" ]] || die "Set INFISICAL_IDENTITY_ID to the ID of the read-only Universal Auth machine identity (Infisical > Organization > Access Control > Identities)."

  local placeholders
  if placeholders="$(grep -rn '^[^#]*REPLACE_WITH_' "$K8S_DIR")"; then
    printf '%s\n' "${placeholders//$ROOT\//}" >&2
    die "Fill in the placeholders above first."
  fi

  PROJECT_SLUG="$(sed -n 's/^ *projectSlug: *//p' "$STORE_FILE")"
  INFISICAL_API="${INFISICAL_API_URL:-$(sed -n 's/^ *hostAPI: *//p' "$STORE_FILE")}"
  INFISICAL_API="${INFISICAL_API%/}"
  [[ -n "$PROJECT_SLUG" && -n "$INFISICAL_API" ]] || die "Could not read projectSlug and hostAPI from ${STORE_FILE#"$ROOT"/}."

  # Argo CD reads GitHub, not this checkout. A tree that is not pushed yet bootstraps something else.
  [[ "${SKIP_REMOTE_CHECK:-0}" == 1 ]] && return 0
  log "Checking that GitHub $(repo_branch) matches kubernetes/ here"
  local raw file stale=()
  raw="$(repo_url | sed 's#https://github.com/#https://raw.githubusercontent.com/#')/$(repo_branch)"
  while IFS= read -r file; do
    curl -fsSL --max-time 20 "$raw/${file#"$ROOT"/}" 2>/dev/null | cmp -s - "$file" || stale+=("${file#"$ROOT"/}")
  done < <(find "$K8S_DIR" -type f | sort)
  if (( ${#stale[@]} )); then
    printf '    %s\n' "${stale[@]}" >&2
    die "These files differ from (or are missing on) $(repo_url)@$(repo_branch). Push kubernetes/ first, or set SKIP_REMOTE_CHECK=1."
  fi
  ok "kubernetes/ on GitHub matches."
}

cluster_access() {
  log "Writing the kubeconfig"
  write_kubeconfig
  kubectl --request-timeout=20s get --raw /readyz >/dev/null 2>&1 ||
    die "The private API endpoint does not answer. Is Tailscale up, and is the subnet router's route approved?"

  if [[ "$(kubectl auth can-i '*' '*' 2>/dev/null)" != yes ]]; then
    local user_id
    user_id="$(env -u PROFILE -u OCI_CLI_AUTH make -C "$ROOT" --no-print-directory s=bootstrap output 2>/dev/null |
      jq -r '.terraform_local_user_id // empty | select(startswith("ocid1.user."))' 2>/dev/null || true)"
    die "The OKE user behind this kubeconfig is not cluster-admin, and OKE grants no RBAC roles to non-Administrators by default.
A tenancy Administrators member must run this once, then re-run make cluster-bootstrap:
    kubectl create clusterrolebinding terraform-local-admin --clusterrole=cluster-admin --user=${user_id:-<terraform_local_user_id>}
The ID is the terraform_local_user_id output of the bootstrap stack (make output s=bootstrap)."
  fi
  ok "Cluster reachable and this user can do everything."
}

create_namespaces() {
  local ns
  for ns in "$NAMESPACE_ARGOCD" "$UA_NAMESPACE"; do
    if kubectl get namespace "$ns" >/dev/null 2>&1; then
      info "namespace $ns exists"
      continue
    fi
    kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: $ns
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
EOF
    ok "Created namespace $ns."
  done
}

# ---- Infisical (REST, so the CLI version does not matter; the CLI only supplies the login) ----

infisical_login() {
  local token
  token="$(infisical user get token --plain --domain "$INFISICAL_API")" ||
    die "Run 'infisical login --domain $INFISICAL_API' first."
  printf 'Authorization: Bearer %s\nContent-Type: application/json\n' "$token" > "$TMP_DIR/infisical-headers"
  chmod 600 "$TMP_DIR/infisical-headers"
}

# infisical_call METHOD PATH [BODY_FILE]; sets INF_STATUS and writes the response to $TMP_DIR/infisical-body.
infisical_call() {
  local data=()
  [[ -z "${3:-}" ]] || data=(--data-binary "@$3")
  INF_STATUS="$(curl -sS --max-time 30 -X "$1" -H "@$TMP_DIR/infisical-headers" "${data[@]}" \
    -o "$TMP_DIR/infisical-body" -w '%{http_code}' "$INFISICAL_API$2")" || die "Could not reach $INFISICAL_API."
}

infisical_ok() { # what
  [[ "$INF_STATUS" == 2* ]] || die "Infisical: $1 failed (HTTP $INF_STATUS): $(jq -r '.message // .' "$TMP_DIR/infisical-body" 2>/dev/null | head -c 300)"
}

infisical_project() {
  infisical_call GET "/api/v1/projects/slug/$PROJECT_SLUG"
  infisical_ok "looking up project '$PROJECT_SLUG'"
  PROJECT_ID="$(jq -er '.id' "$TMP_DIR/infisical-body")"
  jq -e --arg env "$ENV_SLUG" '.environments[] | select(.slug == $env)' "$TMP_DIR/infisical-body" >/dev/null ||
    die "Project '$PROJECT_SLUG' has no '$ENV_SLUG' environment."
}

seed_universal_auth() {
  if [[ "${ROTATE_UNIVERSAL_AUTH:-0}" != 1 ]] && kubectl -n "$UA_NAMESPACE" get secret "$UA_SECRET" >/dev/null 2>&1; then
    info "secret $UA_NAMESPACE/$UA_SECRET exists (ROTATE_UNIVERSAL_AUTH=1 replaces it)"
    return 0
  fi
  log "Creating a Universal Auth client secret for identity $IDENTITY_ID"
  infisical_call GET "/api/v1/auth/universal-auth/identities/$IDENTITY_ID"
  infisical_ok "reading the Universal Auth config (is INFISICAL_IDENTITY_ID right, and does it use Universal Auth?)"
  jq -er '.identityUniversalAuth.clientId' "$TMP_DIR/infisical-body" > "$TMP_DIR/clientId"

  jq -n --argjson ttl "$CLIENT_SECRET_TTL" '{description: "cluster-bootstrap", numUsesLimit: 0, ttl: $ttl}' > "$TMP_DIR/request.json"
  infisical_call POST "/api/v1/auth/universal-auth/identities/$IDENTITY_ID/client-secrets" "$TMP_DIR/request.json"
  infisical_ok "creating a client secret"
  jq -er '.clientSecret' "$TMP_DIR/infisical-body" > "$TMP_DIR/clientSecret"

  # Files, not --from-literal, so the secret never shows up in a process list.
  kubectl -n "$UA_NAMESPACE" create secret generic "$UA_SECRET" \
    --from-file=clientId="$TMP_DIR/clientId" --from-file=clientSecret="$TMP_DIR/clientSecret" \
    --dry-run=client -o yaml | kubectl apply --server-side --force-conflicts -f - >/dev/null
  ok "Stored $UA_NAMESPACE/$UA_SECRET (client secret TTL ${CLIENT_SECRET_TTL}s)."
}

seed_tunnel_token() {
  log "Writing $TUNNEL_SECRET_KEY to Infisical ($PROJECT_SLUG, $ENV_SLUG)"
  stack_outputs_full cloudflare | jq -ej '.tunnel_token.value' > "$TMP_DIR/tunnel-token" ||
    die "Could not read tunnel_token from the cloudflare stack. Is it applied?"
  jq -n --arg id "$PROJECT_ID" --arg env "$ENV_SLUG" --rawfile value "$TMP_DIR/tunnel-token" \
    '{projectId: $id, environment: $env, secretPath: "/", secretValue: $value}' > "$TMP_DIR/request.json"

  infisical_call GET "/api/v4/secrets/$TUNNEL_SECRET_KEY?projectId=$PROJECT_ID&environment=$ENV_SLUG&secretPath=%2F&viewSecretValue=true"
  case "$INF_STATUS" in
    2*)
      if [[ "$(jq -r '.secret.secretValue' "$TMP_DIR/infisical-body")" == "$(<"$TMP_DIR/tunnel-token")" ]]; then
        ok "$TUNNEL_SECRET_KEY is already current."
        return 0
      fi
      infisical_call PATCH "/api/v4/secrets/$TUNNEL_SECRET_KEY" "$TMP_DIR/request.json"
      infisical_ok "updating $TUNNEL_SECRET_KEY"
      ok "Updated $TUNNEL_SECRET_KEY." ;;
    404)
      infisical_call POST "/api/v4/secrets/$TUNNEL_SECRET_KEY" "$TMP_DIR/request.json"
      infisical_ok "creating $TUNNEL_SECRET_KEY"
      ok "Created $TUNNEL_SECRET_KEY." ;;
    *) infisical_ok "reading $TUNNEL_SECRET_KEY" ;;
  esac
}

install_argocd() {
  local chart repo version
  chart="$(k8s_tool sources "$K8S_DIR/apps/argocd.yaml" | jq -r 'select(.kind == "helm")')"
  repo="$(jq -r .repoURL <<<"$chart")"
  version="$(jq -r .version <<<"$chart")"

  if helm status argocd -n "$NAMESPACE_ARGOCD" >/dev/null 2>&1; then
    info "Argo CD is installed; it manages itself from kubernetes/apps/argocd.yaml now"
  else
    log "Installing Argo CD $version with Helm"
    helm upgrade --install argocd argo-cd --repo "$repo" --version "$version" --namespace "$NAMESPACE_ARGOCD" \
      --values "$K8S_DIR/platform/argocd/values.yaml" --wait --timeout 10m
    ok "Argo CD installed."
  fi
  kubectl wait --for=condition=Established --timeout=60s crd/applications.argoproj.io >/dev/null
}

apply_root() {
  log "Applying the root app"
  kubectl apply -f "$K8S_DIR/root.yaml" >/dev/null
  ok "root applied; Argo CD syncs the rest from $(repo_url)@$(repo_branch)."
}

preflight
cluster_access
create_namespaces
infisical_login
infisical_project
seed_universal_auth
seed_tunnel_token
install_argocd
apply_root

cat >&2 <<EOF

Next:
  make smoke                      wait for the first sync and run the milestone 1 checks
  kubectl -n argocd get applications
  kubectl -n argocd port-forward svc/argocd-server 8080:443    the UI, over Tailscale only
  kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d
EOF
