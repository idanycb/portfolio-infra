source "$(dirname "${BASH_SOURCE[0]}")/../../terraform/lib/common.sh"

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$LIB_DIR/../../.." && pwd)"
K8S_DIR="$ROOT/kubernetes"
K8S_TOOL="$LIB_DIR/k8s_tool.py"

# Cluster work always uses the local Terraform stacks, whatever s/c/p the Makefile defaulted to for bootstrap.
CLUSTER_PROFILE="${CLUSTER_PROFILE:-TERRAFORM}"
KUBECONFIG_FILE="${PORTFOLIO_KUBECONFIG:-$ROOT/.cache/kubeconfig}"
NAMESPACE_ARGOCD=argocd

k8s_tool() { python3 -I "$K8S_TOOL" "$@"; }

# PROFILE=... on the command line beats the PROFILE the outer make exported for the default (ORM) stack.
stack_make() { make -C "$ROOT" --no-print-directory PROFILE="$CLUSTER_PROFILE" "$@"; }

# Public outputs of a stack as JSON {name: value}; sensitive ones read "(sensitive)".
stack_outputs() { stack_make s="$1" output; }

# Every output including sensitive ones, as terraform's {name: {value, sensitive}}.
stack_outputs_full() { stack_make s="$1" tf a='output -json'; }

repo_url() { k8s_tool sources "$K8S_DIR/root.yaml" | jq -r '.repoURL'; }
repo_branch() { k8s_tool sources "$K8S_DIR/root.yaml" | jq -r '.targetRevision'; }

# Written fresh on every run so a rebuilt cluster never leaves a stale kubeconfig behind.
write_kubeconfig() {
  require_cmd oci kubectl jq
  export PROFILE="$CLUSTER_PROFILE" OCI_CLI_AUTH=security_token
  source "$LIB_DIR/../../terraform/lib/oci.sh"
  oci_load_profile

  local out cluster_id user
  out="$(stack_outputs oke)" || die "Could not read the oke stack outputs. Is the stack applied?"
  cluster_id="$(jq -er '.cluster_id' <<<"$out")" || die "The oke stack has no cluster_id output."

  mkdir -p "$(dirname "$KUBECONFIG_FILE")"
  oci_cli ce cluster create-kubeconfig --cluster-id "$cluster_id" --file "$KUBECONFIG_FILE" \
    --token-version 2.0.0 --kube-endpoint PRIVATE_ENDPOINT --overwrite >/dev/null
  chmod 600 "$KUBECONFIG_FILE"

  # Spell out the exec plugin so the session-token profile is used no matter what the CLI wrote.
  user="$(kubectl config --kubeconfig "$KUBECONFIG_FILE" view -o jsonpath='{.users[0].name}')"
  kubectl config --kubeconfig "$KUBECONFIG_FILE" set-credentials "$user" \
    --exec-api-version=client.authentication.k8s.io/v1beta1 --exec-command=oci --exec-interactive-mode=Never \
    --exec-arg=ce --exec-arg=cluster --exec-arg=generate-token \
    --exec-arg=--cluster-id --exec-arg="$cluster_id" --exec-arg=--region --exec-arg="$OCI_REGION" \
    --exec-arg=--profile --exec-arg="$CLUSTER_PROFILE" --exec-arg=--auth --exec-arg=security_token >/dev/null
  export KUBECONFIG="$KUBECONFIG_FILE"
  ok "Kubeconfig for $cluster_id written to ${KUBECONFIG_FILE#"$ROOT"/}."
}
