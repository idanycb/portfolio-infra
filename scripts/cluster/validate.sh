#!/usr/bin/env bash
# make k8s-validate: render everything Argo CD would render and check it, with no cluster.
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

require_cmd kustomize helm kubeconform yamllint python3 jq
python3 -I -c 'import yaml' 2>/dev/null || die "python3 needs PyYAML (python3-pyyaml)."

K8S_VERSION="${K8S_VERSION:-1.35.0}"
CACHE="$ROOT/.cache/k8s-validate"
mkdir -p "$CACHE/charts" "$CACHE/schemas"
export HELM_CACHE_HOME="$CACHE/helm/cache" HELM_CONFIG_HOME="$CACHE/helm/config" HELM_DATA_HOME="$CACHE/helm/data"
make_tmpdir
OUT="$TMP_DIR/rendered"
mkdir -p "$OUT"

log "yamllint"
yamllint -c "$ROOT/.yamllint" -f parsable "$K8S_DIR"
ok "yamllint clean."

log "Rendering the Applications under kubernetes/apps"
kustomize build "$K8S_DIR/apps" > "$TMP_DIR/apps.yaml"
k8s_tool sources "$TMP_DIR/apps.yaml" > "$TMP_DIR/sources.jsonl"
jq -s 'group_by(.app) | map({app: .[0].app, namespace: .[0].namespace,
  namespaceLabels: .[0].namespaceLabels, wave: .[0].wave})' "$TMP_DIR/sources.jsonl" > "$OUT/apps.json"

# Same chart, version and values as the Application, from a local cache so reruns need no registry.
fetch_chart() { # repoURL chart version
  local dest="$CACHE/charts/$2/$3"
  if ! compgen -G "$dest/*.tgz" >/dev/null; then
    mkdir -p "$dest"
    if [[ "$1" == http* ]]; then
      helm pull "$2" --repo "$1" --version "$3" --destination "$dest" >/dev/null
    else
      helm pull "oci://$1/$2" --version "$3" --destination "$dest" >/dev/null
    fi
  fi
  compgen -G "$dest/*.tgz" | head -1
}

index=0
while IFS= read -r src; do
  index=$((index + 1))
  app="$(jq -r .app <<<"$src")"
  kind="$(jq -r .kind <<<"$src")"
  mkdir -p "$OUT/$app"
  file="$OUT/$app/$(printf '%02d' "$index")-$kind.yaml"
  case "$kind" in
    helm)
      chart_file="$(fetch_chart "$(jq -r .repoURL <<<"$src")" "$(jq -r .chart <<<"$src")" "$(jq -r .version <<<"$src")")"
      args=(template "$(jq -r .releaseName <<<"$src")" "$chart_file" --namespace "$(jq -r .namespace <<<"$src")"
            --kube-version "$K8S_VERSION")
      [[ "$(jq -r .skipCrds <<<"$src")" == true ]] || args+=(--include-crds)
      while IFS= read -r values; do
        [[ -n "$values" ]] && args+=(--values "$ROOT/${values#\$values/}")
      done < <(jq -r '.valueFiles[]?' <<<"$src")
      helm "${args[@]}" > "$file"
      info "$app: helm $(jq -r '.chart + " " + .version' <<<"$src")"
      ;;
    path)
      dir="$ROOT/$(jq -r .path <<<"$src")"
      [[ -d "$dir" ]] || die "$app: path $dir does not exist."
      if [[ -f "$dir/kustomization.yaml" ]]; then
        kustomize build "$dir" > "$file"
      else
        cat "$dir"/*.yaml > "$file"
      fi
      info "$app: path ${dir#"$ROOT"/}"
      ;;
    ref) ;;
  esac
done < <(jq -c 'select(.kind != "ref")' "$TMP_DIR/sources.jsonl")
ok "Rendered $(jq length "$OUT/apps.json") Applications."

log "kubeconform (Kubernetes $K8S_VERSION, CRD schemas from the Datree catalog)"
cp "$K8S_DIR/root.yaml" "$OUT/root.yaml"
cp "$TMP_DIR/apps.yaml" "$OUT/children.yaml"
mapfile -t manifests < <(find "$OUT" -name '*.yaml' | sort)
result="$TMP_DIR/kubeconform.json"
kubeconform -strict -ignore-missing-schemas -output json -summary -verbose -kubernetes-version "$K8S_VERSION" \
  -cache "$CACHE/schemas" -schema-location default \
  -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json' \
  "${manifests[@]}" > "$result" || {
    jq -r '.resources[] | select(.status != "statusValid" and .status != "statusSkipped")
      | "FAIL: \(.kind)/\(.name // "?") in \(.filename | sub(".*/rendered/"; "")): \(.msg)"' "$result" >&2
    die "kubeconform found invalid manifests."
  }
jq -r '.summary | "valid \(.valid), invalid \(.invalid), errors \(.errors), skipped \(.skipped)"' "$result" | while read -r line; do ok "kubeconform: $line"; done
skipped="$(jq -r '[.resources[] | select(.status == "statusSkipped") | .kind] | group_by(.)
  | map("\(length) \(.[0])") | join(", ")' "$result")"
[[ -z "$skipped" ]] || warn "No schema, so not validated: $skipped."

# K8S_VALIDATE_KEEP=<dir> keeps the rendered manifests for inspection.
if [[ -n "${K8S_VALIDATE_KEEP:-}" ]]; then
  mkdir -p "$K8S_VALIDATE_KEEP"
  cp -r "$OUT/." "$K8S_VALIDATE_KEEP/"
  cp "$result" "$K8S_VALIDATE_KEEP/kubeconform.json"
fi

log "Pins, Pod Security, default-deny and NetworkPolicy selectors"
k8s_tool check "$OUT"

if matches="$(grep -rn '^[^#]*REPLACE_WITH_' "$K8S_DIR")"; then
  warn "Placeholders still to fill before 'make cluster-bootstrap':"
  while IFS= read -r line; do info "${line#"$ROOT"/}"; done <<<"$matches"
fi
ok "kubernetes/ validates."
