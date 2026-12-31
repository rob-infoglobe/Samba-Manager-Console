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
  iptables
  iptables-persistent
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
GROUP_UPDATED=false
IPTABLES_UPDATED=false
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
  for pkg in "${MISSING_PKGS[@]}"; do
    if [[ "${pkg}" == "iptables-persistent" ]] && command -v debconf-set-selections >/dev/null 2>&1; then
      printf 'iptables-persistent iptables-persistent/autosave_v4 boolean false\n' | debconf-set-selections
      printf 'iptables-persistent iptables-persistent/autosave_v6 boolean false\n' | debconf-set-selections
    fi
  done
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

# 3b. Ensure 'samba-console' Unix group exists with root always included
CONSOLE_GROUP="samba-console"
if ! getent group "${CONSOLE_GROUP}" >/dev/null 2>&1; then
  echo "==> Creating Unix group '${CONSOLE_GROUP}'..."
  groupadd --system "${CONSOLE_GROUP}"
  GROUP_UPDATED=true
fi

if ! id -Gn root 2>/dev/null | tr ' ' '\n' | grep -qx "${CONSOLE_GROUP}"; then
  echo "==> Adding 'root' to '${CONSOLE_GROUP}'..."
  usermod -aG "${CONSOLE_GROUP}" root
  GROUP_UPDATED=true
fi

if [[ "${NON_INTERACTIVE}" == false && -t 0 ]]; then
  CURRENT_MEMBERS="$(getent group "${CONSOLE_GROUP}" | cut -d: -f4 || true)"
  LOCAL_USERS="$(awk -F: '$3 >= 1000 && $3 < 65534 {print $1}' /etc/passwd | sort | paste -sd ', ' - || true)"
  echo ""
  echo "==> Unix console access group ('${CONSOLE_GROUP}')"
  echo "    Unix users authenticate against their Linux system password if they belong to '${CONSOLE_GROUP}'."
  echo "    Current members: ${CURRENT_MEMBERS:-root}"
  if [[ -n "${LOCAL_USERS}" ]]; then
    echo "    Available local accounts: ${LOCAL_USERS}"
  fi
  read -r -p "  Enter comma-separated Unix users to add to '${CONSOLE_GROUP}' (root is always included; Enter to skip): " GROUP_USERS_REPLY
  if [[ -n "${GROUP_USERS_REPLY}" ]]; then
    CLEAN_REPLY="$(printf '%s' "${GROUP_USERS_REPLY}" | tr ',' ' ')"
    read -r -a REQUESTED_USERS <<< "${CLEAN_REPLY}"
    for u in "${REQUESTED_USERS[@]+"${REQUESTED_USERS[@]}"}"; do
      [[ -z "${u}" || "${u}" == "root" ]] && continue
      if [[ ! "${u}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
        echo "    Warning: skipping invalid username '${u}'."
        continue
      fi
      if ! grep -q "^${u}:" /etc/passwd; then
        echo "    Warning: local Unix user '${u}' does not exist in /etc/passwd; skipping."
        continue
      fi
      if id -Gn "${u}" 2>/dev/null | tr ' ' '\n' | grep -qx "${CONSOLE_GROUP}"; then
        echo "    User '${u}' is already in '${CONSOLE_GROUP}'."
      else
        usermod -aG "${CONSOLE_GROUP}" "${u}"
        echo "    Added '${u}' to '${CONSOLE_GROUP}'."
        GROUP_UPDATED=true
      fi
    done
  fi
else
  SKIPPED_STEPS+=("samba-console group prompt (non-interactive mode; root ensured)")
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

if [[ -n "${DEPLOY_COMMIT:-}" || -n "${DEPLOY_VERSION:-}" || -n "${DEPLOY_REF:-}" ]]; then
  if [[ -n "${DEPLOY_COMMIT:-}" ]]; then
    printf '%s\n' "${DEPLOY_COMMIT}" > "${INSTALL_DIR}/.deploy-commit"
    chmod 644 "${INSTALL_DIR}/.deploy-commit"
  fi
  printf '{"repo":"%s","ref":"%s","commit":"%s","version":"%s","installedAt":"%s"}\n' \
    "${DEPLOY_REPO:-}" "${DEPLOY_REF:-}" "${DEPLOY_COMMIT:-}" "${DEPLOY_VERSION:-}" "${DEPLOY_INSTALLED_AT:-$(date -u +"%Y-%m-%dT%H:%M:%SZ")}" \
    > "${INSTALL_DIR}/.deploy-meta.json"
  chmod 644 "${INSTALL_DIR}/.deploy-meta.json"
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

# 8. Optional iptables DROP rules to hide the console port from non-allowed hosts
EFFECTIVE_PORT="$(get_env_value "${ENV_FILE}" "PORT" | tr -d '\r[:space:]')"
EFFECTIVE_PORT="${EFFECTIVE_PORT:-3000}"
EFFECTIVE_BIND="$(get_env_value "${ENV_FILE}" "BIND_ADDRS" | tr -d '\r')"
FW_CHAIN="SAMBA_CONSOLE"
FW_HASH_FILE="/etc/iptables/.samba-console-firewall.sha256"

strip_quotes() {
  local val="$1"
  val="${val#"${val%%[![:space:]]*}"}"
  val="${val%"${val##*[![:space:]]}"}"
  if [[ ( "${val}" == \"*\" && "${val}" == *\" ) || ( "${val}" == \'*\' && "${val}" == *\' ) ]]; then
    val="${val:1:${#val}-2}"
  fi
  printf '%s' "${val}"
}

is_valid_ipv4_cidr() {
  local val="$1"
  [[ "${val}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(/([0-9]{1,2}))?$ ]] || return 1
  local o
  for o in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
    (( 10#${o} >= 0 && 10#${o} <= 255 )) || return 1
  done
  if [[ -n "${BASH_REMATCH[6]:-}" ]]; then
    (( 10#${BASH_REMATCH[6]} >= 0 && 10#${BASH_REMATCH[6]} <= 32 )) || return 1
  fi
  return 0
}

is_valid_ipv6_cidr() {
  local val="$1"
  [[ "${val}" == *:* && "${val}" =~ ^[0-9a-fA-F:]+(/([0-9]{1,3}))?$ ]] || return 1
  if [[ -n "${BASH_REMATCH[2]:-}" ]]; then
    (( 10#${BASH_REMATCH[2]} >= 0 && 10#${BASH_REMATCH[2]} <= 128 )) || return 1
  fi
  return 0
}

collect_cidrs_from_list() {
  local label="$1"
  local raw="$2"
  raw="$(strip_quotes "${raw}")"
  [[ -z "${raw}" ]] && return
  local IFS=','
  local entry
  for entry in ${raw}; do
    entry="$(strip_quotes "${entry}")"
    [[ -z "${entry}" ]] && continue
    if is_valid_ipv4_cidr "${entry}"; then
      FW_IPV4_RAW+=("${entry}")
    elif is_valid_ipv6_cidr "${entry}"; then
      FW_IPV6_RAW+=("${entry}")
    else
      FW_INVALID_ENTRIES+=("${label}: ${entry}")
    fi
  done
}

apply_chain_rules() {
  local tool="$1"
  local port="$2"
  shift 2
  local cidrs=("$@")

  # Create or flush dedicated chain
  if "${tool}" -nL "${FW_CHAIN}" >/dev/null 2>&1; then
    "${tool}" -F "${FW_CHAIN}"
  else
    "${tool}" -N "${FW_CHAIN}"
  fi

  # Always allow loopback so local reverse proxies and health checks keep working
  "${tool}" -A "${FW_CHAIN}" -i lo -j ACCEPT

  local cidr
  for cidr in "${cidrs[@]+"${cidrs[@]}"}"; do
    [[ -n "${cidr}" ]] && "${tool}" -A "${FW_CHAIN}" -s "${cidr}" -j ACCEPT
  done

  # Silent DROP so non-allowed hosts receive no TCP replies (SYN-ACK / RST)
  "${tool}" -A "${FW_CHAIN}" -j DROP

  # Remove any previous jumps to our chain (e.g. if PORT changed), then insert at top of INPUT
  while "${tool}" -S INPUT 2>/dev/null | grep -qE -- "-j ${FW_CHAIN}([[:space:]]|$)"; do
    local rule_spec
    rule_spec="$("${tool}" -S INPUT | grep -E -- "-j ${FW_CHAIN}([[:space:]]|$)" | head -n 1 | sed 's/^-A /-D /')"
    # shellcheck disable=SC2086
    "${tool}" ${rule_spec}
  done
  "${tool}" -I INPUT 1 -p tcp --dport "${port}" -j "${FW_CHAIN}"
}

has_top_input_jump() {
  local tool="$1"
  local port="$2"
  local first_rule
  first_rule="$("${tool}" -S INPUT 2>/dev/null | grep -E '^-A INPUT ' | head -n 1 || true)"
  [[ "${first_rule}" == *"-p tcp"* && "${first_rule}" == *"--dport ${port}"* && "${first_rule}" == *"-j ${FW_CHAIN}"* ]]
}

if [[ "${EFFECTIVE_PORT}" =~ ^[0-9]+$ && "${EFFECTIVE_PORT}" -ge 1 && "${EFFECTIVE_PORT}" -le 65535 ]]; then
  RAW_ALLOWED_HOSTS="$(get_env_value "${ENV_FILE}" "ALLOWED_HOSTS" | tr -d '\r')"
  RAW_ALLOWED_API_HOSTS="$(get_env_value "${ENV_FILE}" "ALLOWED_API_HOSTS" | tr -d '\r')"
  RAW_TRUSTED_PROXYS="$(get_env_value "${ENV_FILE}" "TRUSTED_PROXYS" | tr -d '\r')"

  FW_IPV4_RAW=()
  FW_IPV6_RAW=()
  FW_INVALID_ENTRIES=()

  collect_cidrs_from_list "ALLOWED_HOSTS" "${RAW_ALLOWED_HOSTS}"
  collect_cidrs_from_list "ALLOWED_API_HOSTS" "${RAW_ALLOWED_API_HOSTS}"
  collect_cidrs_from_list "TRUSTED_PROXYS" "${RAW_TRUSTED_PROXYS}"

  FW_IPV4_CIDRS=()
  FW_IPV6_CIDRS=()
  if [[ ${#FW_IPV4_RAW[@]} -gt 0 ]]; then
    mapfile -t FW_IPV4_CIDRS < <(printf '%s\n' "${FW_IPV4_RAW[@]}" | sort -u)
  fi
  if [[ ${#FW_IPV6_RAW[@]} -gt 0 ]]; then
    mapfile -t FW_IPV6_CIDRS < <(printf '%s\n' "${FW_IPV6_RAW[@]}" | sort -u)
  fi

  if [[ "${NON_INTERACTIVE}" == false && -t 0 ]]; then
    echo ""
    echo "==> Firewall protection (iptables DROP rules for port ${EFFECTIVE_PORT})"
    echo "    This prevents TCP replies (SYN-ACK/RST) to non-allowed hosts during port scans."
    if [[ ${#FW_INVALID_ENTRIES[@]} -gt 0 ]]; then
      echo "    Warning: ignoring invalid CIDR entries:"
      for bad in "${FW_INVALID_ENTRIES[@]}"; do
        echo "      - ${bad}"
      done
    fi
    if [[ -z "$(strip_quotes "${RAW_ALLOWED_HOSTS}")" && -z "$(strip_quotes "${RAW_ALLOWED_API_HOSTS}")" ]]; then
      echo "    Warning: ALLOWED_HOSTS and ALLOWED_API_HOSTS are both blank."
      echo "    Applying rules now will block all remote access to port ${EFFECTIVE_PORT} (only loopback and TRUSTED_PROXYS allowed)."
    elif [[ -z "$(strip_quotes "${RAW_ALLOWED_HOSTS}")" || -z "$(strip_quotes "${RAW_ALLOWED_API_HOSTS}")" ]]; then
      echo "    Note: only one of ALLOWED_HOSTS / ALLOWED_API_HOSTS is set; iptables will restrict port ${EFFECTIVE_PORT} solely to the listed CIDRs below."
    fi
    echo "    Allowed sources: loopback (127.0.0.1 / ::1)"
    if [[ ${#FW_IPV4_CIDRS[@]} -gt 0 ]]; then
      echo "    Allowed IPv4 CIDRs: ${FW_IPV4_CIDRS[*]}"
    fi
    if [[ ${#FW_IPV6_CIDRS[@]} -gt 0 ]]; then
      echo "    Allowed IPv6 CIDRs: ${FW_IPV6_CIDRS[*]}"
    fi

    read -r -p "  Add/update persistent iptables DROP rules to restrict port ${EFFECTIVE_PORT} to allowed hosts only? [y/N]: " FW_REPLY
    if [[ "${FW_REPLY}" =~ ^[Yy]([Ee][Ss])?$ ]]; then
      IP6_AVAILABLE=false
      if command -v ip6tables >/dev/null 2>&1 && ip6tables -nL >/dev/null 2>&1; then
        IP6_AVAILABLE=true
      fi

      FW_SPEC="$(printf 'port=%s\nv4=%s\nv6=%s\nip6=%s\n' "${EFFECTIVE_PORT}" "${FW_IPV4_CIDRS[*]:-}" "${FW_IPV6_CIDRS[*]:-}" "${IP6_AVAILABLE}")"
      NEW_FW_HASH="$(printf '%s' "${FW_SPEC}" | sha256sum | awk '{print $1}')"
      OLD_FW_HASH=""
      [[ -f "${FW_HASH_FILE}" ]] && OLD_FW_HASH="$(cat "${FW_HASH_FILE}")"

      FW_DRIFT=false
      if [[ "${FORCE}" == true || "${NEW_FW_HASH}" != "${OLD_FW_HASH}" ]]; then
        FW_DRIFT=true
      elif ! iptables -nL "${FW_CHAIN}" >/dev/null 2>&1 || ! has_top_input_jump iptables "${EFFECTIVE_PORT}"; then
        FW_DRIFT=true
      elif [[ "${IP6_AVAILABLE}" == true ]] && { ! ip6tables -nL "${FW_CHAIN}" >/dev/null 2>&1 || ! has_top_input_jump ip6tables "${EFFECTIVE_PORT}"; }; then
        FW_DRIFT=true
      elif [[ ! -f /etc/iptables/rules.v4 ]]; then
        FW_DRIFT=true
      fi

      if [[ "${FW_DRIFT}" == true ]]; then
        echo "==> Applying iptables DROP rules on port ${EFFECTIVE_PORT} (chain ${FW_CHAIN})..."
        apply_chain_rules iptables "${EFFECTIVE_PORT}" "${FW_IPV4_CIDRS[@]+"${FW_IPV4_CIDRS[@]}"}"
        if [[ "${IP6_AVAILABLE}" == true ]]; then
          apply_chain_rules ip6tables "${EFFECTIVE_PORT}" "${FW_IPV6_CIDRS[@]+"${FW_IPV6_CIDRS[@]}"}"
        else
          echo "    Note: ip6tables unavailable on this host; IPv6 rules skipped."
        fi

        if ! systemctl is-enabled --quiet netfilter-persistent 2>/dev/null; then
          systemctl enable netfilter-persistent
        fi
        mkdir -p /etc/iptables
        netfilter-persistent save
        printf '%s\n' "${NEW_FW_HASH}" > "${FW_HASH_FILE}"
        IPTABLES_UPDATED=true

        if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
          echo "    Note: ufw is active. ${FW_CHAIN} is inserted at the top of INPUT so port ${EFFECTIVE_PORT} still silently drops non-allowed hosts."
        fi
      else
        SKIPPED_STEPS+=("iptables rules on port ${EFFECTIVE_PORT} (already up to date)")
      fi
    else
      SKIPPED_STEPS+=("iptables rules on port ${EFFECTIVE_PORT} (declined by user)")
    fi
  else
    SKIPPED_STEPS+=("iptables rules prompt (non-interactive mode)")
  fi
else
  echo "Warning: invalid PORT '${EFFECTIVE_PORT}' in ${ENV_FILE}; skipping iptables setup."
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
echo "  - unix group updated: ${GROUP_UPDATED}"
echo "  - app files synced:   ${SYNC_CHANGED}"
echo "  - npm deps updated:   ${DEPS_UPDATED}"
echo "  - app rebuilt:        ${APP_REBUILT}"
echo "  - systemd updated:    ${UNIT_UPDATED}"
echo "  - service restart:    ${NEED_RESTART}"
echo "  - iptables updated:   ${IPTABLES_UPDATED}"
echo ""
echo "Status: port ${EFFECTIVE_PORT} on ${EFFECTIVE_BIND:-0.0.0.0} (put Nginx/Caddy with TLS in front — see deploy/nginx-samba-console.conf)"
