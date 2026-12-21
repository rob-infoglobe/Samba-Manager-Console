#!/usr/bin/env bash
set -euo pipefail

# Samba & AD Console — Single-Download GitHub Installer & Updater (Ubuntu 24.04 / 26.04 LTS)
# Downloads the repository archive from GitHub and runs the idempotent installer.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/<OWNER>/<REPO>/main/deploy/bootstrap.sh | sudo bash -s -- --repo <OWNER>/<REPO>
#
# Optional flags:
#   --repo <owner/repo>    GitHub repository (or set GITHUB_REPO env var)
#   --ref <branch|tag|sha> Git branch, tag, or commit (default: main, or GITHUB_REF env var)
#   --force, -f            Force dependency reinstall, rebuild, and service restart
#   --non-interactive, -y  Skip config prompts and use defaults for missing keys

REPO="${GITHUB_REPO:-}"
REF="${GITHUB_REF:-main}"
COMMIT_SHA=""
INSTALL_ARGS=()
NON_INTERACTIVE=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      REPO="${2:-}"
      shift 2
      ;;
    --repo=*)
      REPO="${1#*=}"
      shift
      ;;
    --ref)
      REF="${2:-}"
      shift 2
      ;;
    --ref=*)
      REF="${1#*=}"
      shift
      ;;
    --commit)
      COMMIT_SHA="${2:-}"
      shift 2
      ;;
    --commit=*)
      COMMIT_SHA="${1#*=}"
      shift
      ;;
    --force|-f)
      INSTALL_ARGS+=("--force")
      shift
      ;;
    --non-interactive|-y)
      NON_INTERACTIVE=true
      INSTALL_ARGS+=("--non-interactive")
      shift
      ;;
    -h|--help)
      sed -n '3,16p' "${BASH_SOURCE[0]:-$0}"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      echo "Run with --help for usage." >&2
      exit 1
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run this installer as root (with sudo)." >&2
  exit 1
fi

if [[ -z "${REPO}" ]]; then
  echo "Missing GitHub repository name." >&2
  echo "Example:" >&2
  echo "  curl -fsSL https://raw.githubusercontent.com/<OWNER>/<REPO>/main/deploy/bootstrap.sh | sudo bash -s -- --repo <OWNER>/<REPO>" >&2
  exit 1
fi

# Accept either owner/repo or a full https://github.com/owner/repo(.git) URL
REPO="${REPO#https://github.com/}"
REPO="${REPO#http://github.com/}"
REPO="${REPO%.git}"
REPO="${REPO%/}"

if [[ ! "${REPO}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  echo "Invalid GitHub repository format: '${REPO}'. Expected 'owner/repo'." >&2
  exit 1
fi

if [[ -n "${COMMIT_SHA}" && ! "${COMMIT_SHA}" =~ ^[0-9A-Fa-f]{7,40}$ ]]; then
  echo "Invalid commit SHA format: '${COMMIT_SHA}'." >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
  echo "==> Installing curl and tar..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y curl tar ca-certificates
fi

# Resolve latest commit SHA if not explicitly provided so in-app update checks can compare accurately
if [[ -z "${COMMIT_SHA}" ]]; then
  RESOLVED_SHA="$(curl -fsSL -H 'Accept: application/vnd.github+json' -H 'User-Agent: Samba-Manager-Console' "https://api.github.com/repos/${REPO}/commits/${REF}" 2>/dev/null | grep -oE '"sha"[[:space:]]*:[[:space:]]*"[0-9a-f]{40}"' | head -n 1 | grep -oE '[0-9a-f]{40}' || true)"
  if [[ -n "${RESOLVED_SHA}" ]]; then
    COMMIT_SHA="${RESOLVED_SHA}"
  fi
fi

WORK_DIR="$(mktemp -d -t samba-console-XXXXXX)"
cleanup() {
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

ARCHIVE_URL="https://codeload.github.com/${REPO}/tar.gz/${REF}"
ARCHIVE_FILE="${WORK_DIR}/source.tar.gz"

echo "==> Downloading ${REPO} (${REF}) from GitHub..."
curl -fsSL "${ARCHIVE_URL}" -o "${ARCHIVE_FILE}"

echo "==> Extracting archive..."
tar -xzf "${ARCHIVE_FILE}" -C "${WORK_DIR}"

SRC_DIR="$(find "${WORK_DIR}" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
if [[ -z "${SRC_DIR}" || ! -f "${SRC_DIR}/deploy/install-ubuntu.sh" ]]; then
  echo "Downloaded archive does not contain deploy/install-ubuntu.sh." >&2
  exit 1
fi

echo "==> Launching Samba & AD Console installer..."
# When run via `curl ... | sudo bash`, reconnect stdin to /dev/tty so config prompts work.
if [[ "${NON_INTERACTIVE}" == false && ! -t 0 && -r /dev/tty ]]; then
  bash "${SRC_DIR}/deploy/install-ubuntu.sh" "${INSTALL_ARGS[@]}" < /dev/tty
else
  bash "${SRC_DIR}/deploy/install-ubuntu.sh" "${INSTALL_ARGS[@]}"
fi

if [[ -d "/opt/samba-console" ]]; then
  INSTALLED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  if [[ -n "${COMMIT_SHA}" ]]; then
    printf '%s\n' "${COMMIT_SHA}" > /opt/samba-console/.deploy-commit
  fi
  printf '{"repo":"%s","ref":"%s","commit":"%s","installedAt":"%s"}\n' \
    "${REPO}" "${REF}" "${COMMIT_SHA}" "${INSTALLED_AT}" > /opt/samba-console/.deploy-meta.json
  chmod 644 /opt/samba-console/.deploy-meta.json
  [[ -f /opt/samba-console/.deploy-commit ]] && chmod 644 /opt/samba-console/.deploy-commit || true
fi
