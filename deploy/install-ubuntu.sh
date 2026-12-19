#!/usr/bin/env bash
set -euo pipefail

# Samba & AD Console — Idempotent Ubuntu 24.04 / 26.04 LTS Installer & Updater
# Detects what is already installed and up to date. Only installs missing system
# packages, reinstalls npm deps if manifests changed, and only stops, rebuilds,
# and restarts the service when app files or the systemd unit actually changed.
#
# Usage:
#   sudo bash deploy/install-ubuntu.sh                    # normal idempotent install/update
#   sudo bash deploy/install-ubuntu.sh --force            # force dep check, rebuild, and restart
#   sudo bash deploy/install-ubuntu.sh --non-interactive  # use defaults for missing config values

INSTALL_DIR="/opt/samba-console"
CONFIG_DIR="/etc/samba-console"
ENV_FILE="${CONFIG_DIR}/samba-console.env"
SERVICE_FILE="/etc/systemd/system/samba-console.service"
APP_HASH_FILE="${INSTALL_DIR}/.deploy-app-sha256"
DEPS_HASH_FILE="${INSTALL_DIR}/.deploy-deps-sha256"
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FORCE=false
NON_INTERACTIVE=false

for arg in "$@"; do
  case "${arg}" in
    --force|-f)
      FORCE=true
      ;;
    --non-interactive|-y)
      NON_INTERACTIVE=true
      ;;
    *)
      echo "Unknown option: ${arg}"
      echo "Usage: sudo bash deploy/install-ubuntu.sh [--force] [--non-interactive]"
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run this installer as root (sudo bash deploy/install-ubuntu.sh)."
  exit 1
fi

REQUIRED_PACKAGES=(
  samba
  smbclient
  winbind
  libnss-winbind
  libpam-winbind
  krb5-user
  krb5-config
  ldb-tools
  acl
  attr
  systemd-timesyncd
  ca-certificates
  curl
  git
  build-essential
  msitools
  dnsutils
)

compute_tree_hash() {
  local base="$1"
  shift
  local files=()
  local item
  for item in "$@"; do
    if [[ -f "${base}/${item}" ]]; then
      files+=("${item}")
    elif [[ -d "${base}/${item}" ]]; then
      while IFS= read -r -d '' f; do
        files+=("${f#"${base}/"}")
      done < <(find "${base}/${item}" -type f -print0 | sort -z)
    fi
  done
  (
    cd "${base}"
    printf '%s\0' "${files[@]}" | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}'
  )
}

APP_ITEMS=(
  package.json
  package-lock.json
  server.ts
  server
  src
  index.html
  tsconfig.json
  vite.config.ts
  deploy
)

DEPS_ITEMS=(package.json package-lock.json)

SYNC_CHANGED=false
DEPS_UPDATED=false
APP_REBUILT=false
UNIT_UPDATED=false
ENV_UPDATED=false
NEED_RESTART=false
SKIPPED_STEPS=()

has_env_key() {
  local file="$1"
  local key="$2"
  [[ -f "${file}" ]] && grep -qE "^[[:space:]]*${key}=" "${file}"
}

get_env_value() {
  local file="$1"
  local key="$2"
  if [[ -f "${file}" ]]; then
    grep -E "^[[:space:]]*${key}=" "${file}" | tail -n 1 | cut -d= -f2- || true
  fi
}

prompt_env_value() {
  local var_name="$1"
  local label="$2"
  local default_val="$3"
  local secret="${4:-false}"
  local reply=""

  if [[ "${NON_INTERACTIVE}" == true || ! -t 0 ]]; then
    printf -v "${var_name}" '%s' "${default_val}"
    return
  fi

  if [[ "${secret}" == true ]]; then
    read -r -s -p "  ${label} (leave blank to set in web UI): " reply
    echo ""
  elif [[ -n "${default_val}" ]]; then
    read -r -p "  ${label} [${default_val}]: " reply
  else
    read -r -p "  ${label} (optional, leave blank to skip): " reply
  fi

  if [[ -z "${reply}" ]]; then
    printf -v "${var_name}" '%s' "${default_val}"
  else
    printf -v "${var_name}" '%s' "${reply}"
  fi
}

# 1. Check and install only missing APT packages
MISSING_PKGS=()
for pkg in "${REQUIRED_PACKAGES[@]}"; do
  if ! dpkg-query -W -f='${Status}' "${pkg}" 2>/dev/null | grep -q "install ok installed"; then
    MISSING_PKGS+=("${pkg}")
  fi
done

if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
  echo "==> Installing missing system packages: ${MISSING_PKGS[*]}"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y "${MISSING_PKGS[@]}"
else
  SKIPPED_STEPS+=("system packages (all installed)")
fi

# 2. Check Node.js >= 22
NODE_MAJOR=0
if command -v node >/dev/null 2>&1; then
  NODE_MAJOR="$(node -v | sed 's/^v//' | cut -d. -f1)"
fi

if [[ "${NODE_MAJOR}" -lt 22 ]]; then
  echo "==> Installing Node.js 22 LTS..."
  export DEBIAN_FRONTEND=noninteractive
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
  apt-get install -y nodejs
else
  SKIPPED_STEPS+=("Node.js ($(node -v))")
fi

# 3. Ensure environment file exists and prompt for any missing config values
if [[ ! -d "${CONFIG_DIR}" ]]; then
  mkdir -p "${CONFIG_DIR}"
  chmod 700 "${CONFIG_DIR}"
fi

ENV_CREATED=false
if [[ ! -f "${ENV_FILE}" ]]; then
  echo "==> Creating ${ENV_FILE}..."
  if [[ "${NON_INTERACTIVE}" == false && -t 0 ]]; then
    echo "Enter configuration values (press Enter to accept defaults):"
  fi
  : > "${ENV_FILE}"
  chmod 600 "${ENV_FILE}"
  ENV_CREATED=true
  ENV_UPDATED=true
  NEED_RESTART=true
fi

LEGACY_BIND_HOST="$(get_env_value "${ENV_FILE}" "BIND_HOST")"
DEFAULT_BIND_ADDRS="${LEGACY_BIND_HOST:-127.0.0.1}"

CONFIG_KEYS=(
  "NODE_ENV|Node environment|production|false|Environment mode (production/development)"
  "PORT|HTTP listen port|3000|false|TCP port the console listens on"
  "BIND_ADDRS|Bind addresses (comma-separated IPs)|${DEFAULT_BIND_ADDRS}|false|Local IPv4/IPv6 addresses to bind (use 127.0.0.1 behind Nginx/Caddy)"
  "SAMBA_MODE|Samba mode (live/auto/simulator)|live|false|Operating mode for Samba integration"
  "SMB_CONF_PATH|Path to smb.conf|/etc/samba/smb.conf|false|Location of the Samba configuration file"
  "SAMBA_UI_ADMIN_PASSWORD|Unix root UI password override||true|Optional override password for Unix root sign-in in the web console"
  "ALLOWED_HOSTS|Allowed UI CIDR hosts||false|Optional comma-separated CIDR list for web UI access (blank = unrestricted)"
  "ALLOWED_API_HOSTS|Allowed API CIDR hosts||false|Optional comma-separated CIDR list for /api/* access (blank = unrestricted)"
  "TRUSTED_PROXYS|Trusted reverse-proxy CIDRs||false|Optional comma-separated CIDR list trusted for X-Forwarded-For / X-Real-IP"
)

MISSING_CONFIG_KEYS=()
for spec in "${CONFIG_KEYS[@]}"; do
  IFS='|' read -r key _ _ _ _ <<< "${spec}"
  if ! has_env_key "${ENV_FILE}" "${key}"; then
    MISSING_CONFIG_KEYS+=("${spec}")
  fi
done

if [[ ${#MISSING_CONFIG_KEYS[@]} -gt 0 ]]; then
  if [[ "${ENV_CREATED}" == false ]]; then
    echo "==> Missing configuration value(s) detected in ${ENV_FILE}."
    if [[ -n "${LEGACY_BIND_HOST}" ]] && ! has_env_key "${ENV_FILE}" "BIND_ADDRS"; then
      echo "    Note: BIND_HOST=${LEGACY_BIND_HOST} is deprecated; defaulting BIND_ADDRS to ${LEGACY_BIND_HOST}."
    fi
    if [[ "${NON_INTERACTIVE}" == false && -t 0 ]]; then
      echo "Enter values for missing entries (press Enter to accept defaults):"
    fi
    # Ensure existing file ends with a newline before appending
    if [[ -s "${ENV_FILE}" && "$(tail -c 1 "${ENV_FILE}")" != "" ]]; then
      echo "" >> "${ENV_FILE}"
    fi
  fi

  for spec in "${MISSING_CONFIG_KEYS[@]}"; do
    IFS='|' read -r key label default_val secret comment <<< "${spec}"
    val=""
    prompt_env_value val "${label}" "${default_val}" "${secret}"
    {
      echo "# ${comment}"
      echo "${key}=${val}"
    } >> "${ENV_FILE}"
  done

  chmod 600 "${ENV_FILE}"
  ENV_UPDATED=true
  NEED_RESTART=true
elif [[ "${ENV_CREATED}" == false ]]; then
  SKIPPED_STEPS+=("environment config (${ENV_FILE} has all required keys)")
fi

# 4. Detect whether app files or dependency manifests changed
mkdir -p "${INSTALL_DIR}"
NEW_APP_HASH="$(compute_tree_hash "${SOURCE_DIR}" "${APP_ITEMS[@]}")"
NEW_DEPS_HASH="$(compute_tree_hash "${SOURCE_DIR}" "${DEPS_ITEMS[@]}")"

OLD_APP_HASH=""
OLD_DEPS_HASH=""
[[ -f "${APP_HASH_FILE}" ]] && OLD_APP_HASH="$(cat "${APP_HASH_FILE}")"
[[ -f "${DEPS_HASH_FILE}" ]] && OLD_DEPS_HASH="$(cat "${DEPS_HASH_FILE}")"

NEED_DEPS=false
NEED_BUILD=false
NEED_SYNC=false

if [[ "${FORCE}" == true ]]; then
  NEED_DEPS=true
  NEED_BUILD=true
  NEED_SYNC=true
else
  if [[ ! -d "${INSTALL_DIR}/node_modules" || "${NEW_DEPS_HASH}" != "${OLD_DEPS_HASH}" ]]; then
    NEED_DEPS=true
    NEED_SYNC=true
    NEED_BUILD=true
  fi
  if [[ "${NEW_APP_HASH}" != "${OLD_APP_HASH}" || ! -f "${INSTALL_DIR}/dist/index.html" ]]; then
    NEED_SYNC=true
    NEED_BUILD=true
  fi
fi

# 5. Stop service, sync updated files, install deps if needed, and rebuild only when changed
if [[ "${NEED_SYNC}" == true || "${NEED_DEPS}" == true || "${NEED_BUILD}" == true ]]; then
  if systemctl is-active --quiet samba-console 2>/dev/null; then
    echo "==> Stopping samba-console for update..."
    systemctl stop samba-console
    NEED_RESTART=true
  fi

  if [[ "${SOURCE_DIR}" != "${INSTALL_DIR}" ]]; then
    echo "==> Syncing application files into ${INSTALL_DIR}..."
    for item in "${APP_ITEMS[@]}"; do
      if [[ -f "${SOURCE_DIR}/${item}" ]]; then
        cp -f "${SOURCE_DIR}/${item}" "${INSTALL_DIR}/${item}"
      elif [[ -d "${SOURCE_DIR}/${item}" ]]; then
        rm -rf "${INSTALL_DIR:?}/${item}"
        cp -r "${SOURCE_DIR}/${item}" "${INSTALL_DIR}/${item}"
      elif [[ -e "${INSTALL_DIR}/${item}" && "${item}" == "package-lock.json" ]]; then
        rm -f "${INSTALL_DIR}/${item}"
      fi
    done
    SYNC_CHANGED=true
  fi

  cd "${INSTALL_DIR}"
  if [[ "${NEED_DEPS}" == true ]]; then
    echo "==> Installing Node dependencies..."
    if [[ -f package-lock.json ]]; then
      npm ci --no-audit --no-fund
    else
      npm install --no-audit --no-fund
    fi
    echo "${NEW_DEPS_HASH}" > "${DEPS_HASH_FILE}"
    DEPS_UPDATED=true
  else
    SKIPPED_STEPS+=("npm dependencies (unchanged)")
  fi

  if [[ "${NEED_BUILD}" == true ]]; then
    echo "==> Building production assets..."
    npm run build
    echo "${NEW_APP_HASH}" > "${APP_HASH_FILE}"
    APP_REBUILT=true
    NEED_RESTART=true
  fi
else
  SKIPPED_STEPS+=("app sync, npm dependencies, and build (no changes detected)")
fi

# 6. Install or update systemd unit only if missing or changed
if [[ ! -f "${SERVICE_FILE}" ]] || ! cmp -s "${INSTALL_DIR}/deploy/samba-console.service" "${SERVICE_FILE}"; then
  echo "==> Updating systemd unit ${SERVICE_FILE}..."
  cp -f "${INSTALL_DIR}/deploy/samba-console.service" "${SERVICE_FILE}"
  systemctl daemon-reload
  UNIT_UPDATED=true
  NEED_RESTART=true
else
  SKIPPED_STEPS+=("systemd unit (unchanged)")
fi

# 7. Enable at boot if not enabled; start or restart only when needed
if ! systemctl is-enabled --quiet samba-console 2>/dev/null; then
  echo "==> Enabling samba-console service at boot..."
  systemctl enable samba-console
fi

if [[ "${NEED_RESTART}" == true ]]; then
  echo "==> Starting/restarting samba-console..."
  systemctl restart samba-console
elif ! systemctl is-active --quiet samba-console 2>/dev/null; then
  echo "==> Starting samba-console..."
  systemctl start samba-console
else
  SKIPPED_STEPS+=("service restart (already running and up to date)")
fi

echo ""
echo "==> Done."
if [[ ${#SKIPPED_STEPS[@]} -gt 0 ]]; then
  echo "Skipped (already current):"
  for s in "${SKIPPED_STEPS[@]}"; do
    echo "  - ${s}"
  done
fi
echo "Updated:"
echo "  - env config updated: ${ENV_UPDATED}"
echo "  - app files synced:   ${SYNC_CHANGED}"
echo "  - npm deps updated:   ${DEPS_UPDATED}"
echo "  - app rebuilt:        ${APP_REBUILT}"
echo "  - systemd updated:    ${UNIT_UPDATED}"
echo "  - service restart:    ${NEED_RESTART}"
echo ""
EFFECTIVE_PORT="$(get_env_value "${ENV_FILE}" "PORT")"
EFFECTIVE_BIND="$(get_env_value "${ENV_FILE}" "BIND_ADDRS")"
echo "Status: port ${EFFECTIVE_PORT:-3000} on ${EFFECTIVE_BIND:-0.0.0.0} (put Nginx/Caddy with TLS in front — see deploy/nginx-samba-console.conf)"
