#!/usr/bin/env bash
# make smoke: the five milestone 1 checks from docs/ARCHITECTURE.md (04_Milestones), PASS or FAIL each.
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

require_cmd kubectl jq curl tailscale make oci
make_tmpdir

SMOKE_WAIT="${SMOKE_WAIT:-600}"
MGMT_SSH_USER="${MGMT_SSH_USER:-ubuntu}"
ECHO_MARKER='Name: echo-smoke'
CF_API=https://api.cloudflare.com/client/v4
PROBE_IMAGE=docker.io/curlimages/curl:8.24.0

PASSED=0
FAILED=0
CLEANUPS=()
CLUSTER_UP=0
LAST_RC=0

run_cleanups() {
  local i
  for ((i = ${#CLEANUPS[@]} - 1; i >= 0; i--)); do "${CLEANUPS[i]}" || warn "cleanup failed: ${CLEANUPS[i]}"; done
  rm -rf -- "$TMP_DIR"
}
trap run_cleanups EXIT
trap 'exit 130' INT TERM

pass() { # label [evidence...]
  PASSED=$((PASSED + 1)); printf '%sPASS%s  %s\n' "$C_GREEN" "$C_RESET" "$1"
  shift
  local line
  for line in "$@"; do printf '      %s%s%s\n' "$C_DIM" "$line" "$C_RESET"; done
  return 0
}
fail() { # label [detail...]
  FAILED=$((FAILED + 1)); printf '%sFAIL%s  %s\n' "$C_RED" "$C_RESET" "$1"
  shift
  (( $# == 0 )) || printf '      %s\n' "$@"
  return 0
}

# check LABEL FUNCTION: FUNCTION prints its evidence and returns 0 for PASS. It runs in this shell (not a
# subshell) so the cleanups and IDs it registers reach the EXIT trap; LAST_RC holds the verdict.
check() {
  local label="$1" fn="$2" lines=()
  LAST_RC=0
  "$fn" > "$TMP_DIR/check.out" 2>&1 || LAST_RC=$?
  mapfile -t lines < "$TMP_DIR/check.out"
  if (( LAST_RC == 0 )); then pass "$label" "${lines[@]}"; else fail "$label" "${lines[@]}"; fi
  return 0
}

# wait_for SECONDS COMMAND...: rerun COMMAND every 5 s until it succeeds or the time is up.
wait_for() {
  local deadline=$((SECONDS + $1)); shift
  until "$@"; do
    (( SECONDS < deadline )) || return 1
    sleep 5
  done
}

# ---- 1. admin path ------------------------------------------------------------------------------

admin_path() {
  (write_kubeconfig) > "$TMP_DIR/kubeconfig.out" 2>&1 ||
    { echo "could not write a kubeconfig for the OKE private endpoint:"; tail -5 "$TMP_DIR/kubeconfig.out"; return 1; }
  export KUBECONFIG="$KUBECONFIG_FILE"
  local ready
  ready="$(kubectl --request-timeout=20s get --raw /readyz 2>&1)" || { echo "kubectl get --raw /readyz: $ready"; echo "Is Tailscale up and the subnet route approved?"; return 1; }
  [[ "$ready" == ok ]] || { echo "/readyz answered: $ready"; return 1; }
  echo "GET /readyz = ok via $(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
}

# ---- 2. GitOps ----------------------------------------------------------------------------------

expected_applications() {
  { echo root; k8s_tool sources "$K8S_DIR"/apps/*.yaml | jq -r '.app'; } | sort -u
}

applications_ready() {
  local json missing bad expected
  json="$(kubectl -n "$NAMESPACE_ARGOCD" get applications.argoproj.io -o json)" || return 1
  mapfile -t expected < <(expected_applications)
  missing="$(jq -r --argjson want "$(printf '%s\n' "${expected[@]}" | jq -R . | jq -s .)" \
    '[.items[].metadata.name] as $have | $want - $have | join(", ")' <<<"$json")"
  bad="$(jq -r '.items[] | select(.status.sync.status != "Synced" or .status.health.status != "Healthy")
    | "\(.metadata.name): sync=\(.status.sync.status // "?") health=\(.status.health.status // "?")"' <<<"$json")"
  [[ -z "$missing" && -z "$bad" ]] && { echo "${#expected[@]} Applications Synced and Healthy"; return 0; }
  [[ -z "$missing" ]] || echo "missing Applications: $missing"
  [[ -z "$bad" ]] || printf '%s\n' "$bad"
  return 1
}

gitops_applications() {
  local out
  until out="$(applications_ready)"; do
    (( SECONDS < GITOPS_DEADLINE )) || { echo "$out"; return 1; }
    sleep 10
  done
  echo "$out"
}

store_ready() {
  kubectl get clustersecretstore infisical -o json 2>&1 |
    jq -e '.status.conditions[]? | select(.type == "Ready" and .status == "True")' >/dev/null
}

gitops_store() {
  until store_ready; do
    (( SECONDS < GITOPS_DEADLINE )) || {
      kubectl get clustersecretstore infisical -o jsonpath='{range .status.conditions[*]}{.type}={.status}: {.message}{"\n"}{end}' 2>&1
      return 1
    }
    sleep 10
  done
  echo "ClusterSecretStore infisical is Ready"
}

# ---- 3. private path ----------------------------------------------------------------------------

echo_pod_ip() {
  kubectl -n echo get pods -l app.kubernetes.io/name=echo --field-selector=status.phase=Running \
    -o jsonpath='{.items[0].status.podIP}' 2>/dev/null
}

private_pod_ip() {
  local ip host body
  ip="$(echo_pod_ip)"
  [[ "$ip" =~ ^[0-9]+(\.[0-9]+){3}$ ]] || { echo "no running echo pod in namespace echo"; return 1; }
  host="$(stack_outputs management 2> "$TMP_DIR/stack.err" | jq -er '.tailscale_hostname')" ||
    { echo "no tailscale_hostname in the management stack outputs:"; tail -3 "$TMP_DIR/stack.err"; return 1; }
  body="$(timeout 90 tailscale ssh "$MGMT_SSH_USER@$host" "curl -fsS --max-time 10 http://$ip:8080/" </dev/null 2>&1)" ||
    { echo "tailscale ssh $MGMT_SSH_USER@$host curl http://$ip:8080/ failed:"; echo "$body" | head -5; return 1; }
  grep -qx "$ECHO_MARKER" <<<"$body" || { echo "$host answered, but not with the echo app:"; echo "$body" | head -5; return 1; }
  echo "$host reached the echo pod at $ip:8080"
}

PROBE_NS=""
delete_probe_namespace() { [[ -z "$PROBE_NS" ]] || kubectl delete namespace "$PROBE_NS" --wait=false >/dev/null; }

private_blocked() {
  local ip logs code result
  ip="$(echo_pod_ip)"
  [[ "$ip" =~ ^[0-9]+(\.[0-9]+){3}$ ]] || { echo "no running echo pod in namespace echo"; return 1; }
  PROBE_NS="smoke-probe-$RANDOM"
  CLEANUPS+=(delete_probe_namespace)
  # No NetworkPolicy here, so only the echo namespace's own policy can stop this pod.
  kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: $PROBE_NS
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: v1
kind: Pod
metadata:
  name: probe
  namespace: $PROBE_NS
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 100
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: probe
      image: $PROBE_IMAGE
      command:
        - sh
        - -c
        - |
          c=0; curl -sk --connect-timeout 8 --max-time 10 -o /dev/null https://kubernetes.default.svc/healthz || c=\$?
          p=0; curl -s --connect-timeout 8 --max-time 10 -o /dev/null http://$ip:8080/ || p=\$?
          echo "control=\$c probe=\$p"
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop:
            - ALL
EOF
  code=""
  local deadline=$((SECONDS + 180))
  until code="$(kubectl -n "$PROBE_NS" get pod probe -o jsonpath='{.status.containerStatuses[0].state.terminated.exitCode}' 2>/dev/null)" && [[ -n "$code" ]]; do
    (( SECONDS < deadline )) || { echo "probe pod did not finish in 180 s:"; kubectl -n "$PROBE_NS" describe pod probe | tail -8; return 1; }
    sleep 3
  done
  logs="$(kubectl -n "$PROBE_NS" logs probe 2>&1)"
  result="$(grep -o 'control=[0-9]* probe=[0-9]*' <<<"$logs" | tail -1)"
  case "$result" in
    "control=0 probe=28") echo "pod in $PROBE_NS reached the API server but timed out on $ip:8080 (dropped, curl exit 28)" ;;
    "control=0 probe=0")  echo "a pod in an unrelated namespace reached the echo pod: the default-deny is not enforced"; return 1 ;;
    "") echo "probe pod printed no result (exit $code): $logs"; return 1 ;;
    *)  echo "inconclusive: $result (control must be 0 and probe 28): $logs"; return 1 ;;
  esac
}

# ---- 4. public path -----------------------------------------------------------------------------

cf_call() { # METHOD PATH [BODY_FILE]: sets CF_STATUS, response in $TMP_DIR/cf-body
  local data=()
  [[ -z "${3:-}" ]] || data=(--data-binary "@$3")
  CF_STATUS="$(curl -sS --max-time 30 -X "$1" -H "@$TMP_DIR/cf-headers" "${data[@]}" \
    -o "$TMP_DIR/cf-body" -w '%{http_code}' "$CF_API$2")" || return 1
  jq -e '.success == true' "$TMP_DIR/cf-body" >/dev/null 2>&1
}

CF_DNS_ID=""
CF_APP_ID=""
delete_public_resources() {
  local rc=0
  if [[ -n "$CF_DNS_ID" ]]; then
    if cf_call DELETE "/zones/$CF_ZONE_ID/dns_records/$CF_DNS_ID"; then CF_DNS_ID=""; else rc=1; fi
  fi
  if [[ -n "$CF_APP_ID" ]]; then
    if cf_call DELETE "/accounts/$CF_ACCOUNT_ID/access/apps/$CF_APP_ID"; then CF_APP_ID=""; else rc=1; fi
  fi
  (( rc == 0 )) || warn "Could not delete the temporary DNS record or Access app for $SMOKE_HOST; remove them in the Cloudflare dashboard."
  return "$rc"
}

# Leftovers from an interrupted run would keep the hostname public, so remove them before creating anything.
remove_stale_public_resources() {
  local ids=() id
  cf_call GET "/zones/$CF_ZONE_ID/dns_records?name=$SMOKE_HOST" || return 1
  mapfile -t ids < <(jq -r '.result[].id' "$TMP_DIR/cf-body")
  for id in "${ids[@]}"; do cf_call DELETE "/zones/$CF_ZONE_ID/dns_records/$id" || return 1; done
  cf_call GET "/accounts/$CF_ACCOUNT_ID/access/apps?per_page=100" || return 1
  mapfile -t ids < <(jq -r --arg host "$SMOKE_HOST" '.result[] | select(.domain == $host) | .id' "$TMP_DIR/cf-body")
  for id in "${ids[@]}"; do cf_call DELETE "/accounts/$CF_ACCOUNT_ID/access/apps/$id" || return 1; done
}

public_setup() {
  [[ -n "${CLOUDFLARE_API_TOKEN:-}" ]] || { echo "set CLOUDFLARE_API_TOKEN (DNS Edit on the zone, Access: Apps and Policies Edit on the account)"; return 1; }
  local outputs zone token_id client_id client_secret
  outputs="$(stack_outputs_full cloudflare 2> "$TMP_DIR/stack.err")" || { echo "could not read the cloudflare stack outputs:"; tail -3 "$TMP_DIR/stack.err"; return 1; }
  { read -r CF_ACCOUNT_ID; read -r CF_ZONE_ID; read -r CF_TUNNEL_CNAME; read -r zone; read -r token_id; read -r client_id; read -r client_secret; } < <(
    jq -r '[.account_id, .zone_id, .tunnel_cname, .zone_name, .smoke_service_token_id, .smoke_client_id, .smoke_client_secret][] | (.value // "")' <<<"$outputs")
  [[ -n "$client_secret" ]] || { echo "the cloudflare stack outputs lack account_id, zone_id, tunnel_cname, zone_name or the smoke_* values"; return 1; }
  SMOKE_HOST="echo-smoke.$zone"
  grep -q "^    - $SMOKE_HOST\$" "$K8S_DIR/workloads/echo/httproute.yaml" ||
    { echo "$SMOKE_HOST is not the HTTPRoute host in kubernetes/workloads/echo/httproute.yaml"; return 1; }
  printf 'CF-Access-Client-Id: %s\nCF-Access-Client-Secret: %s\n' "$client_id" "$client_secret" > "$TMP_DIR/access-headers"
  printf 'Authorization: Bearer %s\nContent-Type: application/json\n' "$CLOUDFLARE_API_TOKEN" > "$TMP_DIR/cf-headers"
  chmod 600 "$TMP_DIR/access-headers" "$TMP_DIR/cf-headers"

  CLEANUPS+=(delete_public_resources)
  remove_stale_public_resources || { echo "could not clean up leftovers: $(jq -c '.errors' "$TMP_DIR/cf-body" 2>/dev/null)"; return 1; }

  # Access first, so the hostname is never reachable without it.
  jq -n --arg host "$SMOKE_HOST" --arg token "$token_id" '{
      name: "smoke-echo-temporary", type: "self_hosted", domain: $host, session_duration: "30m",
      policies: [{name: "portfolio-smoke service token", decision: "non_identity",
                  include: [{service_token: {token_id: $token}}]}]}' > "$TMP_DIR/app.json"
  cf_call POST "/accounts/$CF_ACCOUNT_ID/access/apps" "$TMP_DIR/app.json" ||
    { echo "creating the Access app failed (HTTP $CF_STATUS): $(jq -c '.errors' "$TMP_DIR/cf-body")"; return 1; }
  CF_APP_ID="$(jq -er '.result.id' "$TMP_DIR/cf-body")"

  jq -n --arg host "$SMOKE_HOST" --arg target "$CF_TUNNEL_CNAME" \
    '{type: "CNAME", name: $host, content: $target, proxied: true, ttl: 1, comment: "temporary: make smoke"}' > "$TMP_DIR/dns.json"
  cf_call POST "/zones/$CF_ZONE_ID/dns_records" "$TMP_DIR/dns.json" ||
    { echo "creating the DNS record failed (HTTP $CF_STATUS): $(jq -c '.errors' "$TMP_DIR/cf-body")"; return 1; }
  CF_DNS_ID="$(jq -er '.result.id' "$TMP_DIR/cf-body")"
}

PUBLIC_STATUS=""
public_with_token_once() {
  PUBLIC_STATUS="$(curl -sS --max-time 15 -H "@$TMP_DIR/access-headers" -o "$TMP_DIR/public-body" -w '%{http_code}' "https://$SMOKE_HOST/" 2>&1)" || return 1
  [[ "$PUBLIC_STATUS" == 200 ]] && grep -qx "$ECHO_MARKER" "$TMP_DIR/public-body"
}

public_with_token() {
  wait_for 180 public_with_token_once || {
    echo "https://$SMOKE_HOST/ with the portfolio-smoke service token never returned the echo app"
    echo "last response: ${PUBLIC_STATUS:-no response} $(head -c 200 "$TMP_DIR/public-body" 2>/dev/null)"
    return 1
  }
  echo "https://$SMOKE_HOST/ answered with the echo app through the tunnel"
}

public_without_token() {
  local status
  status="$(curl -sS --max-time 15 -o "$TMP_DIR/public-denied" -w '%{http_code}' "https://$SMOKE_HOST/" 2>&1)" || { echo "request failed: $status"; return 1; }
  if [[ "$status" == 200 ]] || grep -q "$ECHO_MARKER" "$TMP_DIR/public-denied"; then
    echo "https://$SMOKE_HOST/ served the echo app without a service token (HTTP $status)"
    return 1
  fi
  echo "without the token Cloudflare Access answered HTTP $status and no echo content"
}

# ---- 5. exposure --------------------------------------------------------------------------------

exposure() {
  local out
  out="$(bash "$ROOT/.claude/skills/verify-network-exposure/run.sh" 2>&1)" || { tail -15 <<<"$out"; return 1; }
  tail -3 <<<"$out"
}

# ---- run ----------------------------------------------------------------------------------------

log "Milestone 1 smoke checks"
GITOPS_DEADLINE=$((SECONDS + SMOKE_WAIT))

check "admin path: the laptop reaches the Kubernetes API through Tailscale" admin_path
(( LAST_RC != 0 )) || CLUSTER_UP=1

# Without the admin path nothing below can say anything useful about the cluster.
cluster_check() {
  if (( CLUSTER_UP )); then check "$1" "$2"; else fail "$1" "needs the admin path"; fi
}

cluster_check "gitops: every Argo CD Application is Synced and Healthy" gitops_applications
cluster_check "gitops: ClusterSecretStore infisical is Ready" gitops_store
cluster_check "private path: portfolio-router reaches the echo pod IP" private_pod_ip
cluster_check "private path: a pod in a namespace without an allow rule is blocked" private_blocked

if (( CLUSTER_UP )); then
  if public_setup > "$TMP_DIR/public-setup.out" 2>&1; then
    check "public path: the echo app answers through the tunnel with the service token" public_with_token
    check "public path: the same hostname without the token does not reach the echo app" public_without_token
  else
    mapfile -t lines < "$TMP_DIR/public-setup.out"
    fail "public path: temporary DNS record and Access app" "${lines[@]}"
  fi
  delete_public_resources || true
else
  fail "public path: the echo app answers through the tunnel with the service token" "needs the admin path"
fi

check "exposure: verify-network-exposure passes" exposure

printf '\n%s passed, %s failed\n' "$PASSED" "$FAILED"
(( FAILED == 0 ))
