#!/usr/bin/env bash
set -euo pipefail

# Samba & AD Console — Automated OIDC Single Sign-On Configurator
#
# Configures OIDC settings in /etc/samba-console/samba-console.env safely
# (timestamped backup, atomic write, chmod 600, secret never printed or passed
# on process command lines), restarts samba-console.service, and verifies
# /api/auth/oidc/status. Supports both local single-server setup and automated
# multi-server fleet rollout via SSH_TARGETS.
#
# Quick single-server usage:
#   OIDC_ISSUER="https://auth.example.com/application/o/samba/" \
#   OIDC_CLIENT_ID="your-client-id" \
#   OIDC_CLIENT_SECRET="your-client-secret" \
#   APP_URL="https://samba-admin.example.com" \
#   OIDC_PROVIDER_NAME="Authentik" \
#   OIDC_ADMIN_GROUPS="Domain Admins,samba-admins" \
#   sudo -E bash deploy/setup-oidc.sh
#
# Multi-server fleet rollout usage (run from an admin workstation):
#   SSH_TARGETS="dc01.example.com fs01.example.com" \
#   APP_URL_TEMPLATE="https://{host}" \
#   OIDC_ISSUER="https://auth.example.com/application/o/samba/" \
#   OIDC_CLIENT_ID="your-client-id" \
#   OIDC_CLIENT_SECRET="your-client-secret" \
#   bash deploy/setup-oidc.sh
#
# Flags:
#   --dry-run          Validate inputs and preview changes without modifying files
#   --disable          Disable OIDC and re-enable local password login (rollback)
#   --skip-discovery   Skip outbound /.well-known/openid-configuration verification
#   --non-interactive  Fail instead of prompting for missing required variables

ENV_FILE="${ENV_FILE:-/etc/samba-console/samba-console.env}"
SERVICE_NAME="${SERVICE_NAME:-samba-console}"
SSH_USER="${SSH_USER:-root}"
SSH_PORT="${SSH_PORT:-22}"
SSH_TARGETS="${SSH_TARGETS:-}"
APP_URL_TEMPLATE="${APP_URL_TEMPLATE:-}"

DRY_RUN=false
DISABLE_MODE=false
SKIP_DISCOVERY=false
NON_INTERACTIVE=false

for arg in "$@"; do
  case "${arg}" in
    --dry-run)
      DRY_RUN=true
      ;;
    --disable)
      DISABLE_MODE=true
      ;;
    --skip-discovery)
      SKIP_DISCOVERY=true
      ;;
    --non-interactive|-y)
      NON_INTERACTIVE=true
      ;;
    -h|--help)
      sed -n '3,34p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown option: ${arg}" >&2
      echo "Run with --help for usage." >&2
      exit 1
      ;;
  esac
done

prompt_if_empty() {
  local var_name="$1"
  local label="$2"
  local default_val="${3:-}"
  local is_secret="${4:-false}"
  local current="${!var_name:-}"

  if [[ -n "${current}" ]]; then
    return 0
  fi
  if [[ "${NON_INTERACTIVE}" == true || ! -t 0 ]]; then
    if [[ -n "${default_val}" ]]; then
      printf -v "${var_name}" '%s' "${default_val}"
    fi
    return 0
  fi

  local reply=""
  if [[ "${is_secret}" == true ]]; then
    read -r -s -p "  ${label}: " reply
    echo ""
  elif [[ -n "${default_val}" ]]; then
    read -r -p "  ${label} [${default_val}]: " reply
  else
    read -r -p "  ${label}: " reply
  fi
  if [[ -z "${reply}" ]]; then
    printf -v "${var_name}" '%s' "${default_val}"
  else
    printf -v "${var_name}" '%s' "${reply}"
  fi
}

trim_trailing_slash() {
  local val="$1"
  while [[ "${val}" == */ ]]; do
    val="${val%/}"
  done
  printf '%s' "${val}"
}

validate_url() {
  local url="$1"
  local label="$2"
  if [[ ! "${url}" =~ ^https?://[^[:space:]]+$ ]]; then
    echo "ERROR: ${label} must start with http:// or https:// (got: ${url})" >&2
    exit 1
  fi
  if [[ "${url}" == http://* && "${OIDC_ALLOW_INSECURE_HTTP:-false}" != "true" ]]; then
    echo "ERROR: ${label} uses HTTP. Use HTTPS in production (or set OIDC_ALLOW_INSECURE_HTTP=true for isolated labs)." >&2
    exit 1
  fi
}

check_discovery() {
  local issuer="$1"
  local url="${issuer}/.well-known/openid-configuration"
  echo "==> Verifying OIDC discovery document: ${url}"
  if ! command -v curl >/dev/null 2>&1; then
    echo "    WARN: curl not found; skipping discovery check."
    return 0
  fi
  local body
  if ! body="$(curl -fsSL --max-time 10 -H 'Accept: application/json' "${url}")"; then
    echo "ERROR: Failed to fetch ${url}" >&2
    echo "       Check DNS, TLS certificates, firewall rules, and issuer path (or pass --skip-discovery)." >&2
    exit 1
  fi
  for field in issuer authorization_endpoint token_endpoint jwks_uri; do
    if ! printf '%s' "${body}" | grep -q "\"${field}\""; then
      echo "ERROR: Discovery response is missing required field \"${field}\"." >&2
      exit 1
    fi
  done
  echo "    Discovery OK (issuer, authorization, token, and jwks endpoints present)."
}

# Build safe KEY=VALUE payload on stdout (never echoed to user terminal if secret)
build_env_payload() {
  local effective_app_url="$1"
  if [[ "${DISABLE_MODE}" == true ]]; then
    printf 'OIDC_ENABLED=false\n'
    printf 'OIDC_DISABLE_LOCAL_LOGIN=false\n'
    return 0
  fi
  printf 'APP_URL=%s\n' "${effective_app_url}"
  printf 'OIDC_ENABLED=%s\n' "${OIDC_ENABLED:-true}"
  printf 'OIDC_PROVIDER_NAME=%s\n' "${OIDC_PROVIDER_NAME}"
  printf 'OIDC_ISSUER=%s\n' "${OIDC_ISSUER}"
  printf 'OIDC_CLIENT_ID=%s\n' "${OIDC_CLIENT_ID}"
  printf 'OIDC_CLIENT_SECRET=%s\n' "${OIDC_CLIENT_SECRET}"
  printf 'OIDC_SCOPES=%s\n' "${OIDC_SCOPES}"
  printf 'OIDC_USERNAME_CLAIM=%s\n' "${OIDC_USERNAME_CLAIM}"
  printf 'OIDC_GROUPS_CLAIM=%s\n' "${OIDC_GROUPS_CLAIM}"
  printf 'OIDC_ADMIN_GROUPS=%s\n' "${OIDC_ADMIN_GROUPS}"
  printf 'OIDC_ALLOWED_GROUPS=%s\n' "${OIDC_ALLOWED_GROUPS}"
  printf 'OIDC_DEFAULT_ROLE=%s\n' "${OIDC_DEFAULT_ROLE}"
  printf 'OIDC_TOKEN_AUTH_METHOD=%s\n' "${OIDC_TOKEN_AUTH_METHOD}"
  printf 'OIDC_FETCH_USERINFO=%s\n' "${OIDC_FETCH_USERINFO}"
  printf 'OIDC_DISABLE_LOCAL_LOGIN=%s\n' "${OIDC_DISABLE_LOCAL_LOGIN}"
  printf 'OIDC_ALLOW_INSECURE_HTTP=%s\n' "${OIDC_ALLOW_INSECURE_HTTP}"
}

# Remote/local script that reads KEY=VALUE lines on stdin and merges them atomically into ENV_FILE
read -r -d '' APPLY_SCRIPT <<'EOS' || true
set -euo pipefail
ENV_FILE="$1"
SERVICE_NAME="$2"
DRY_RUN="$3"
DISABLE_MODE="$4"

if [[ "${DRY_RUN}" != "true" && "${EUID}" -ne 0 ]]; then
  echo "ERROR: Must run as root on target server (or pass --dry-run to preview)." >&2
  exit 1
fi

UPDATES=()
while IFS= read -r line || [[ -n "${line}" ]]; do
  [[ -z "${line}" ]] && continue
  UPDATES+=("${line}")
done

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[DRY-RUN] Would update ${ENV_FILE} with keys:"
  for entry in "${UPDATES[@]}"; do
    key="${entry%%=*}"
    if [[ "${key}" == "OIDC_CLIENT_SECRET" ]]; then
      val="${entry#*=}"
      if [[ -n "${val}" ]]; then
        echo "  ${key}=<redacted (${#val} chars)>"
      else
        echo "  ${key}=<empty (public PKCE)>"
      fi
    else
      echo "  ${entry}"
    fi
  done
  echo "[DRY-RUN] Would restart ${SERVICE_NAME}.service and verify /api/auth/oidc/status."
  exit 0
fi

mkdir -p "$(dirname "${ENV_FILE}")"
if [[ -f "${ENV_FILE}" ]]; then
  BACKUP="${ENV_FILE}.bak.$(date +%Y%m%d%H%M%S)"
  cp -p "${ENV_FILE}" "${BACKUP}"
  chmod 600 "${BACKUP}"
  echo "    Backed up existing env file to ${BACKUP}"
fi

TMP_FILE="$(mktemp "${ENV_FILE}.tmp.XXXXXX")"
cleanup() { rm -f "${TMP_FILE}"; }
trap cleanup EXIT

declare -A UPDATED_MAP=()
ORDERED_KEYS=()
for entry in "${UPDATES[@]}"; do
  key="${entry%%=*}"
  val="${entry#*=}"
  UPDATED_MAP["${key}"]="${val}"
  ORDERED_KEYS+=("${key}")
done

declare -A SEEN_KEYS=()
if [[ -f "${ENV_FILE}" ]]; then
  while IFS= read -r existing_line || [[ -n "${existing_line}" ]]; do
    if [[ "${existing_line}" =~ ^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)= ]]; then
      k="${BASH_REMATCH[1]}"
      if [[ -v UPDATED_MAP["${k}"] ]]; then
        printf '%s=%s\n' "${k}" "${UPDATED_MAP[${k}]}" >> "${TMP_FILE}"
        SEEN_KEYS["${k}"]=1
        continue
      fi
    fi
    printf '%s\n' "${existing_line}" >> "${TMP_FILE}"
  done < "${ENV_FILE}"
fi

# Append any keys not previously present
ADDED_HEADER=false
for k in "${ORDERED_KEYS[@]}"; do
  if [[ ! -v SEEN_KEYS["${k}"] ]]; then
    if [[ "${ADDED_HEADER}" == false ]]; then
      printf '\n# OpenID Connect (OIDC) SSO (managed by setup-oidc.sh)\n' >> "${TMP_FILE}"
      ADDED_HEADER=true
    fi
    printf '%s=%s\n' "${k}" "${UPDATED_MAP[${k}]}" >> "${TMP_FILE}"
  fi
done

chmod 600 "${TMP_FILE}"
mv -f "${TMP_FILE}" "${ENV_FILE}"
trap - EXIT
echo "    Updated ${ENV_FILE} (mode 600)."

PORT="$(grep -E '^[[:space:]]*PORT=' "${ENV_FILE}" 2>/dev/null | tail -n 1 | cut -d= -f2- | tr -d '\r[:space:]' || true)"
PORT="${PORT:-3000}"

if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files "${SERVICE_NAME}.service" >/dev/null 2>&1; then
  systemctl restart "${SERVICE_NAME}"
  echo "    Restarted ${SERVICE_NAME}.service."
else
  echo "    WARN: systemctl unit ${SERVICE_NAME}.service not found; restart your Node server manually."
fi

if command -v curl >/dev/null 2>&1; then
  OK=false
  for _ in $(seq 1 15); do
    if STATUS_JSON="$(curl -fsS --max-time 3 "http://127.0.0.1:${PORT}/api/auth/oidc/status" 2>/dev/null)"; then
      OK=true
      break
    fi
    sleep 1
  done
  if [[ "${OK}" == true ]]; then
    echo "    Health check OK: ${STATUS_JSON}"
  else
    echo "    WARN: Could not reach http://127.0.0.1:${PORT}/api/auth/oidc/status (check BIND_ADDRS / service logs)."
    echo "          Try: journalctl -u ${SERVICE_NAME} -n 40 --no-pager"
  fi
fi

if [[ "${DISABLE_MODE}" == "true" ]]; then
  echo "    OIDC disabled; local password login restored."
fi
EOS

if [[ "${DISABLE_MODE}" == false ]]; then
  echo "==> Samba & AD Console — OIDC Configuration"
  prompt_if_empty OIDC_ISSUER "OIDC Issuer URL (e.g. https://auth.example.com/application/o/samba/)"
  prompt_if_empty OIDC_CLIENT_ID "OIDC Client ID"
  prompt_if_empty OIDC_PROVIDER_NAME "Display name on Sign-In button" "SSO (OIDC)"
  prompt_if_empty OIDC_CLIENT_SECRET "OIDC Client Secret (blank for public PKCE)" "" true
  prompt_if_empty OIDC_ADMIN_GROUPS "Admin group(s) (comma-separated, optional)" ""
  prompt_if_empty OIDC_GROUPS_CLAIM "Groups claim path" "groups"
  prompt_if_empty OIDC_USERNAME_CLAIM "Username claim" "preferred_username"
  prompt_if_empty OIDC_DEFAULT_ROLE "Fallback role (none/readonly/operator/admin)" "none"

  if [[ -z "${SSH_TARGETS}" && -z "${APP_URL_TEMPLATE}" ]]; then
    prompt_if_empty APP_URL "Public Console URL (APP_URL, e.g. https://samba-admin.example.com)"
  fi

  OIDC_ISSUER="$(trim_trailing_slash "${OIDC_ISSUER:-}")"
  OIDC_SCOPES="${OIDC_SCOPES:-openid profile email groups}"
  OIDC_USERNAME_CLAIM="${OIDC_USERNAME_CLAIM:-preferred_username}"
  OIDC_GROUPS_CLAIM="${OIDC_GROUPS_CLAIM:-groups}"
  OIDC_ADMIN_GROUPS="${OIDC_ADMIN_GROUPS:-}"
  OIDC_ALLOWED_GROUPS="${OIDC_ALLOWED_GROUPS:-}"
  OIDC_DEFAULT_ROLE="${OIDC_DEFAULT_ROLE:-none}"
  OIDC_FETCH_USERINFO="${OIDC_FETCH_USERINFO:-true}"
  OIDC_DISABLE_LOCAL_LOGIN="${OIDC_DISABLE_LOCAL_LOGIN:-false}"
  OIDC_ALLOW_INSECURE_HTTP="${OIDC_ALLOW_INSECURE_HTTP:-false}"
  OIDC_CLIENT_SECRET="${OIDC_CLIENT_SECRET:-}"
  OIDC_PROVIDER_NAME="${OIDC_PROVIDER_NAME:-SSO (OIDC)}"
  OIDC_ENABLED="${OIDC_ENABLED:-true}"

  if [[ -z "${OIDC_TOKEN_AUTH_METHOD:-}" ]]; then
    if [[ -n "${OIDC_CLIENT_SECRET}" ]]; then
      OIDC_TOKEN_AUTH_METHOD="client_secret_post"
    else
      OIDC_TOKEN_AUTH_METHOD="none"
    fi
  fi

  if [[ -z "${OIDC_ISSUER}" || -z "${OIDC_CLIENT_ID}" ]]; then
    echo "ERROR: OIDC_ISSUER and OIDC_CLIENT_ID are required." >&2
    exit 1
  fi

  validate_url "${OIDC_ISSUER}" "OIDC_ISSUER"

  if [[ "${SKIP_DISCOVERY}" == false ]]; then
    check_discovery "${OIDC_ISSUER}"
  fi
fi

# Fleet mode (SSH_TARGETS set) vs local server mode
if [[ -n "${SSH_TARGETS}" ]]; then
  echo ""
  echo "==> Fleet rollout across targets: ${SSH_TARGETS}"
  FAILED=0
  for raw_target in ${SSH_TARGETS}; do
    host="${raw_target%%=*}"
    target_app_url=""
    if [[ "${raw_target}" == *=* ]]; then
      target_app_url="${raw_target#*=}"
    elif [[ -n "${APP_URL_TEMPLATE}" ]]; then
      target_app_url="${APP_URL_TEMPLATE//\{host\}/${host}}"
    elif [[ -n "${APP_URL:-}" ]]; then
      target_app_url="${APP_URL}"
    fi

    target_app_url="$(trim_trailing_slash "${target_app_url}")"
    if [[ "${DISABLE_MODE}" == false ]]; then
      if [[ -z "${target_app_url}" ]]; then
        echo "ERROR: No APP_URL for ${host}. Set APP_URL, APP_URL_TEMPLATE, or use host=https://url syntax." >&2
        FAILED=1
        continue
      fi
      validate_url "${target_app_url}" "APP_URL (${host})"
    fi

    echo ""
    echo "--> Configuring ${host} (callback: ${target_app_url:-unchanged}/auth/callback)..."
    REMOTE_PREFIX=""
    if [[ "${SSH_USER}" != "root" ]]; then
      REMOTE_PREFIX="sudo "
    fi
    APPLY_SCRIPT_B64="$(printf '%s' "${APPLY_SCRIPT}" | base64 | tr -d '\n')"
    REMOTE_ARGS="$(printf '%q ' "${ENV_FILE}" "${SERVICE_NAME}" "${DRY_RUN}" "${DISABLE_MODE}")"
    if build_env_payload "${target_app_url}" | ssh -p "${SSH_PORT}" -o BatchMode=yes "${SSH_USER}@${host}" \
      "${REMOTE_PREFIX}bash -c \"\$(printf '%s' '${APPLY_SCRIPT_B64}' | base64 -d)\" -- ${REMOTE_ARGS}"; then
      echo "    OK: ${host}"
    else
      echo "    FAILED: ${host}" >&2
      FAILED=1
    fi
  done

  if [[ "${FAILED}" -ne 0 ]]; then
    echo ""
    echo "One or more hosts failed. Review output above." >&2
    exit 1
  fi
  echo ""
  echo "==> Fleet OIDC update complete."
  exit 0
fi

# Local single-server mode
APP_URL="$(trim_trailing_slash "${APP_URL:-}")"
if [[ "${DISABLE_MODE}" == false ]]; then
  if [[ -z "${APP_URL}" ]]; then
    echo "ERROR: APP_URL is required (e.g. https://samba-admin.example.com)." >&2
    exit 1
  fi
  validate_url "${APP_URL}" "APP_URL"
fi

echo ""
echo "==> Applying OIDC configuration locally to ${ENV_FILE}..."
build_env_payload "${APP_URL}" | bash -c "${APPLY_SCRIPT}" -- "${ENV_FILE}" "${SERVICE_NAME}" "${DRY_RUN}" "${DISABLE_MODE}"

if [[ "${DISABLE_MODE}" == false ]]; then
  echo ""
  echo "==> Next step — verify this Redirect URI is registered in your Identity Provider:"
  echo "    ${APP_URL}/auth/callback"
fi
