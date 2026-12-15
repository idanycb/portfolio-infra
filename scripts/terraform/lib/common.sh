set -euo pipefail

if [[ -z "${MAKELEVEL:-}" ]]; then
  echo "This is a helper for the Makefile. Run it through make (see: make help)." >&2
  exit 2
fi

if [[ -t 2 && -z "${NO_COLOR:-}" ]]; then
  C_RESET=$'\033[0m' C_BOLD=$'\033[1m' C_DIM=$'\033[2m'
  C_RED=$'\033[31m' C_GREEN=$'\033[32m' C_YELLOW=$'\033[33m' C_CYAN=$'\033[36m'
else
  C_RESET='' C_BOLD='' C_DIM='' C_RED='' C_GREEN='' C_YELLOW='' C_CYAN=''
fi

log()  { printf '%s==>%s %s\n' "${C_BOLD}${C_CYAN}" "$C_RESET" "$*" >&2; }
info() { printf '    %s%s%s\n' "$C_DIM" "$*" "$C_RESET" >&2; }
ok()   { printf '%s[ok]%s %s\n' "$C_GREEN" "$C_RESET" "$*" >&2; }
warn() { printf '%s[warn]%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
die()  { printf '%s[error]%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }

require_cmd() {
  local cmd
  for cmd in "$@"; do
    command -v "$cmd" >/dev/null 2>&1 || die "'$cmd' is not installed or not on PATH."
  done
}

confirm() {
  local word="$1" prompt="$2" auto="${3:-false}" reply
  if [[ "$auto" == true ]]; then
    warn "Auto-approved: $prompt"
    return 0
  fi
  [[ -t 0 ]] || die "No terminal to confirm on. Re-run with y=1 to auto-approve."
  printf '%s%s%s Type %s%s%s to continue: ' "$C_BOLD" "$prompt" "$C_RESET" "$C_BOLD" "$word" "$C_RESET" >&2
  read -r reply
  [[ "$reply" == "$word" ]] || die "Aborted."
}

TMP_DIR=""
make_tmpdir() {
  [[ -n "$TMP_DIR" ]] && return 0
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf -- "$TMP_DIR"' EXIT
}

# Both Terraform output -json and the state outputs map include sensitive values.
JQ_PUBLIC_OUTPUTS='map_values(if .sensitive then "(sensitive)" else .value end)'
