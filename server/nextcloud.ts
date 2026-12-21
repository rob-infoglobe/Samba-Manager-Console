import crypto from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AdGroup,
  FleetShareEntry,
  NextcloudExternalMount,
  NextcloudMountOptions,
  NextcloudReconciledShare,
  NextcloudServer,
  NextcloudSetupBundle,
  NextcloudSetupStep,
  NextcloudShareOverride,
  ServerMode,
} from '../src/types.ts';
import type { StateStore } from './store.ts';

export const DEFAULT_NEXTCLOUD_CONTAINER = 'nextcloud-aio-nextcloud';
export const DEFAULT_NEXTCLOUD_SSH_USER = 'samba-nc-sync';
export const WRAPPER_PATH = '/usr/local/bin/samba-nc-occ-wrapper';

export const DEFAULT_NEXTCLOUD_OPTIONS: NextcloudMountOptions = {
  enableSharing: false,
  filesystemCheckChanges: 1,
  encrypt: false,
  previews: true,
};

const KEYS_DIR = path.resolve(process.cwd(), 'data', 'nextcloud-keys');
const SYSTEM_SHARE_NAMES = new Set(['sysvol', 'netlogon', 'ipc$', 'print$', 'printers']);

export function isHiddenSystemShare(shareName: string): boolean {
  const lower = shareName.trim().toLowerCase();
  return SYSTEM_SHARE_NAMES.has(lower) || lower.endsWith('$');
}

export function normalizeSmbRoot(raw: string | undefined | null): string {
  if (typeof raw !== 'string') return '';
  return raw
    .trim()
    .replace(/\\+/g, '/')
    .replace(/\/+/g, '/')
    .replace(/^\/+|\/+$/g, '');
}

export function isValidSmbRoot(raw: string): boolean {
  if (typeof raw !== 'string') return false;
  if (raw.length > 240) return false;
  if (/[\0\r\n\t\x1f]/.test(raw)) return false;
  const normalized = normalizeSmbRoot(raw);
  if (!normalized) return true;
  const segments = normalized.split('/');
  return !segments.some((seg) => seg === '..' || seg === '.');
}

export function makeShareKey(sambaServerId: string, shareName: string, root = ''): string {
  const base = `${sambaServerId}::${shareName.trim().toLowerCase()}`;
  const normRoot = normalizeSmbRoot(root);
  return normRoot ? `${base}::${normRoot.toLowerCase()}` : base;
}

export function makeOverrideKey(
  nextcloudServerId: string,
  sambaServerId: string,
  shareName: string,
  root = ''
): string {
  const base = `${nextcloudServerId}::${sambaServerId}::${shareName.trim().toLowerCase()}`;
  const normRoot = normalizeSmbRoot(root);
  return normRoot ? `${base}::${normRoot.toLowerCase()}` : base;
}

export function isValidNextcloudServerId(id: string): boolean {
  return /^nc-[a-f0-9]{8,32}$/i.test(id);
}

export function isValidSshHost(host: string): boolean {
  const trimmed = host.trim();
  if (!trimmed || trimmed.length > 253 || trimmed.startsWith('-')) return false;
  if (/[\s\r\n\0'"`$;|&<>\\]/.test(trimmed)) return false;
  return /^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$/.test(trimmed);
}

export function isValidSshUser(user: string): boolean {
  return /^[a-z_][a-z0-9_-]{0,31}$/.test(user.trim());
}

export function isValidContainerName(name: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(name.trim());
}

export function isValidSmbDomain(domain: string): boolean {
  const trimmed = domain.trim();
  if (!trimmed) return true;
  return /^[A-Za-z0-9._-]{1,64}$/.test(trimmed);
}

export function isSafeSingleLineText(value: string, maxLen = 160): boolean {
  if (typeof value !== 'string') return false;
  if (value.length > maxLen) return false;
  return !/[\0\r\n\t\x1f]/.test(value);
}

export function normalizeNextcloudMountOptions(
  raw: Partial<NextcloudMountOptions> | null | undefined,
  fallback: NextcloudMountOptions = DEFAULT_NEXTCLOUD_OPTIONS
): NextcloudMountOptions {
  const checkRaw = raw?.filesystemCheckChanges;
  const filesystemCheckChanges: 0 | 1 | 2 =
    checkRaw === 0 || checkRaw === 1 || checkRaw === 2
      ? checkRaw
      : fallback.filesystemCheckChanges;
  return {
    enableSharing:
      typeof raw?.enableSharing === 'boolean' ? raw.enableSharing : fallback.enableSharing,
    filesystemCheckChanges,
    encrypt: typeof raw?.encrypt === 'boolean' ? raw.encrypt : fallback.encrypt,
    previews: typeof raw?.previews === 'boolean' ? raw.previews : fallback.previews,
  };
}

function resolveBinaryPath(candidates: string[]): string | null {
  for (const p of candidates) {
    if (fs.existsSync(p)) return p;
  }
  return null;
}

function resolveServerKeyPaths(serverId: string): {
  privateKeyPath: string;
  publicKeyPath: string;
  knownHostsPath: string;
} {
  if (!isValidNextcloudServerId(serverId)) {
    throw new Error('Invalid Nextcloud server ID.');
  }
  fs.mkdirSync(KEYS_DIR, { recursive: true, mode: 0o700 });
  const privateKeyPath = path.resolve(KEYS_DIR, `${serverId}_ed25519`);
  const publicKeyPath = path.resolve(KEYS_DIR, `${serverId}_ed25519.pub`);
  const knownHostsPath = path.resolve(KEYS_DIR, `${serverId}_known_hosts`);
  const prefix = `${KEYS_DIR}${path.sep}`;
  if (
    !privateKeyPath.startsWith(prefix) ||
    !publicKeyPath.startsWith(prefix) ||
    !knownHostsPath.startsWith(prefix)
  ) {
    throw new Error('Invalid SSH key path.');
  }
  return { privateKeyPath, publicKeyPath, knownHostsPath };
}

function sshString(buf: Buffer | string): Buffer {
  const data = typeof buf === 'string' ? Buffer.from(buf, 'utf8') : buf;
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  return Buffer.concat([len, data]);
}

function computeSshPublicKeyFingerprint(publicKeyLine: string): string {
  const parts = publicKeyLine.trim().split(/\s+/);
  if (parts.length < 2) return 'SHA256:unknown';
  try {
    const keyBlob = Buffer.from(parts[1], 'base64');
    const hash = crypto.createHash('sha256').update(keyBlob).digest('base64').replace(/=+$/, '');
    return `SHA256:${hash}`;
  } catch {
    return 'SHA256:unknown';
  }
}

/**
 * Pure-Node fallback OpenSSH Ed25519 key generator when `ssh-keygen` is unavailable.
 */
function generateOpenSshEd25519InNode(comment: string): { privateKey: string; publicKey: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubDer = publicKey.export({ format: 'der', type: 'spki' });
  const privDer = privateKey.export({ format: 'der', type: 'pkcs8' });
  const rawPub = pubDer.subarray(pubDer.length - 32);
  const rawSeed = privDer.subarray(privDer.length - 32);
  const rawPriv64 = Buffer.concat([rawSeed, rawPub]);

  const pubBlob = Buffer.concat([sshString('ssh-ed25519'), sshString(rawPub)]);
  const checkInt = crypto.randomBytes(4);
  let privBlock = Buffer.concat([
    checkInt,
    checkInt,
    sshString('ssh-ed25519'),
    sshString(rawPub),
    sshString(rawPriv64),
    sshString(comment),
  ]);
  const padLen = (8 - (privBlock.length % 8)) % 8;
  if (padLen > 0) {
    const pad = Buffer.alloc(padLen);
    for (let i = 0; i < padLen; i += 1) pad[i] = i + 1;
    privBlock = Buffer.concat([privBlock, pad]);
  }

  const numKeys = Buffer.alloc(4);
  numKeys.writeUInt32BE(1, 0);
  const fullPriv = Buffer.concat([
    Buffer.from('openssh-key-v1\0', 'ascii'),
    sshString('none'),
    sshString('none'),
    sshString(Buffer.alloc(0)),
    numKeys,
    sshString(pubBlob),
    sshString(privBlock),
  ]);

  const b64 = fullPriv.toString('base64');
  const wrapped = b64.match(/.{1,70}/g)?.join('\n') || b64;
  const openSshPrivate = `-----BEGIN OPENSSH PRIVATE KEY-----\n${wrapped}\n-----END OPENSSH PRIVATE KEY-----\n`;
  const openSshPublic = `ssh-ed25519 ${pubBlob.toString('base64')} ${comment}`;
  return { privateKey: openSshPrivate, publicKey: openSshPublic };
}

export function ensureNextcloudSshKey(
  serverId: string,
  comment: string,
  rotate = false
): { publicKey: string; fingerprint: string } {
  const { privateKeyPath, publicKeyPath } = resolveServerKeyPaths(serverId);
  if (!rotate && fs.existsSync(privateKeyPath) && fs.existsSync(publicKeyPath)) {
    const existingPub = fs.readFileSync(publicKeyPath, 'utf8').trim();
    if (existingPub.startsWith('ssh-ed25519 ')) {
      return {
        publicKey: existingPub,
        fingerprint: computeSshPublicKeyFingerprint(existingPub),
      };
    }
  }

  for (const p of [privateKeyPath, publicKeyPath]) {
    if (fs.existsSync(p)) {
      try {
        fs.unlinkSync(p);
      } catch {
        // ignore
      }
    }
  }

  const safeComment = comment.replace(/[^A-Za-z0-9@._:-]/g, '-').slice(0, 64) || `samba-console-${serverId}`;
  const sshKeygen = resolveBinaryPath(['/usr/bin/ssh-keygen', '/usr/local/bin/ssh-keygen']);
  if (sshKeygen) {
    try {
      execFileSync(sshKeygen, ['-t', 'ed25519', '-N', '', '-C', safeComment, '-f', privateKeyPath], {
        stdio: 'pipe',
        timeout: 10000,
      });
      fs.chmodSync(privateKeyPath, 0o600);
      fs.chmodSync(publicKeyPath, 0o644);
      const pub = fs.readFileSync(publicKeyPath, 'utf8').trim();
      return {
        publicKey: pub,
        fingerprint: computeSshPublicKeyFingerprint(pub),
      };
    } catch {
      // Fall through to pure-Node generator
    }
  }

  const generated = generateOpenSshEd25519InNode(safeComment);
  fs.writeFileSync(privateKeyPath, generated.privateKey, { mode: 0o600 });
  fs.writeFileSync(publicKeyPath, `${generated.publicKey}\n`, { mode: 0o644 });
  fs.chmodSync(privateKeyPath, 0o600);
  fs.chmodSync(publicKeyPath, 0o644);
  return {
    publicKey: generated.publicKey,
    fingerprint: computeSshPublicKeyFingerprint(generated.publicKey),
  };
}

export function deleteNextcloudSshKeys(serverId: string): void {
  try {
    const { privateKeyPath, publicKeyPath, knownHostsPath } = resolveServerKeyPaths(serverId);
    for (const p of [privateKeyPath, publicKeyPath, knownHostsPath]) {
      if (fs.existsSync(p)) {
        fs.unlinkSync(p);
      }
    }
  } catch {
    // ignore invalid ID or missing files
  }
}

function readHostKeyFingerprint(knownHostsPath: string): string | null {
  try {
    if (!fs.existsSync(knownHostsPath)) return null;
    const lines = fs
      .readFileSync(knownHostsPath, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'));
    if (lines.length === 0) return null;
    const parts = lines[0].split(/\s+/);
    if (parts.length < 3) return null;
    const blob = Buffer.from(parts[2], 'base64');
    const hash = crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
    return `SHA256:${hash}`;
  } catch {
    return null;
  }
}

export function buildRemoteWrapperScriptSource(): string {
  return `#!/usr/bin/env python3
"""
Restricted Nextcloud AIO files_external occ wrapper for Samba & AD Console.
Invoked strictly via SSH authorized_keys forced-command; accepts JSON on stdin.
"""
import json
import re
import subprocess
import sys

CONTAINER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9._-]{0,64}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")


def fail(msg, code=1):
    sys.stdout.write(json.dumps({"ok": False, "error": msg}) + "\\n")
    sys.exit(code)


def clean_text(val, max_len=160):
    if not isinstance(val, str):
        return None
    s = val.strip()
    if len(s) > max_len or any(ord(c) < 32 for c in s):
        return None
    return s


def run_occ(container, occ_args):
    cmd = ["docker", "exec", "-u", "www-data", container, "php", "occ"] + occ_args
    proc = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"occ exited with code {proc.returncode}").strip()
        raise RuntimeError(detail)
    return proc.stdout.strip()


def list_mounts(container):
    out = run_occ(container, ["files_external:list", "--output=json"])
    if not out:
        return []
    parsed = json.loads(out)
    if isinstance(parsed, list):
        return parsed
    if isinstance(parsed, dict):
        return list(parsed.values())
    return []


def main():
    if len(sys.argv) < 2 or not CONTAINER_RE.match(sys.argv[1]):
        fail("Invalid or missing Docker container argument.")
    container = sys.argv[1]

    raw = sys.stdin.read(65536)
    try:
        req = json.loads(raw or "{}")
    except Exception as exc:
        fail(f"Invalid JSON payload: {exc}")

    if not isinstance(req, dict):
        fail("Payload must be a JSON object.")

    action = req.get("action")

    try:
        if action in ("test", "list"):
            mounts = list_mounts(container)
            sys.stdout.write(json.dumps({"ok": True, "mounts": mounts}) + "\\n")
            return

        if action == "sync":
            mount_id = req.get("mountId")
            mount_point = clean_text(req.get("mountPoint"), 128)
            host = clean_text(req.get("host"), 253)
            share = clean_text(req.get("share"), 128)
            domain = clean_text(req.get("domain", ""), 64)
            root_raw = clean_text(req.get("root", ""), 240)
            options = req.get("options") or {}
            add_groups = req.get("addGroups") or []
            remove_groups = req.get("removeGroups") or []
            update_config = bool(req.get("updateConfig", False))

            if not mount_point or not share or not host or not HOST_RE.match(host):
                fail("Invalid mountPoint, host, or share.")
            if domain is None or not DOMAIN_RE.match(domain):
                fail("Invalid SMB domain.")
            if root_raw is None:
                fail("Invalid SMB root sub-path.")
            root_parts = [seg for seg in root_raw.replace("\\\\", "/").split("/") if seg]
            if any(seg in ("..", ".") for seg in root_parts):
                fail("Invalid SMB root sub-path.")
            root = "/".join(root_parts)

            ops = []
            if mount_id is None:
                args = [
                    "files_external:create",
                    mount_point,
                    "smb",
                    "password::logincredentials",
                    "-c",
                    f"host={host}",
                    "-c",
                    f"share={share}",
                ]
                if domain:
                    args.extend(["-c", f"domain={domain}"])
                if root:
                    args.extend(["-c", f"root={root}"])
                out = run_occ(container, args)
                m = re.search(r"(\\d+)", out)
                if not m:
                    fail(f"Unable to parse mount ID from Nextcloud output: {out}")
                mount_id = int(m.group(1))
                ops.append(f"Created SMB mount '{mount_point}' (ID {mount_id})")
            else:
                if not isinstance(mount_id, int) or isinstance(mount_id, bool) or mount_id <= 0:
                    fail("Invalid mountId.")
                if update_config:
                    run_occ(container, ["files_external:config", str(mount_id), "host", host])
                    run_occ(container, ["files_external:config", str(mount_id), "share", share])
                    if domain:
                        run_occ(container, ["files_external:config", str(mount_id), "domain", domain])
                    run_occ(container, ["files_external:config", str(mount_id), "root", root])
                    ops.append(f"Updated SMB target on mount ID {mount_id}")

            opt_enable_sharing = "true" if bool(options.get("enableSharing", False)) else "false"
            opt_check = options.get("filesystemCheckChanges", 1)
            if opt_check not in (0, 1, 2):
                opt_check = 1
            opt_encrypt = "true" if bool(options.get("encrypt", False)) else "false"
            opt_previews = "true" if bool(options.get("previews", True)) else "false"

            run_occ(container, ["files_external:option", str(mount_id), "enable_sharing", opt_enable_sharing])
            run_occ(container, ["files_external:option", str(mount_id), "filesystem_check_changes", str(opt_check)])
            run_occ(container, ["files_external:option", str(mount_id), "encrypt", opt_encrypt])
            run_occ(container, ["files_external:option", str(mount_id), "previews", opt_previews])
            ops.append(
                f"Applied options (sharing={opt_enable_sharing}, check={opt_check}, encrypt={opt_encrypt}, previews={opt_previews})"
            )

            for grp in add_groups:
                g = clean_text(grp, 128)
                if g:
                    run_occ(container, ["files_external:applicable", "--add-group", g, str(mount_id)])
                    ops.append(f"Added group '{g}'")

            for grp in remove_groups:
                g = clean_text(grp, 128)
                if g:
                    run_occ(container, ["files_external:applicable", "--remove-group", g, str(mount_id)])
                    ops.append(f"Removed group '{g}'")

            sys.stdout.write(json.dumps({"ok": True, "mountId": mount_id, "operations": ops}) + "\\n")
            return

        if action == "delete":
            mount_id = req.get("mountId")
            if not isinstance(mount_id, int) or isinstance(mount_id, bool) or mount_id <= 0:
                fail("Invalid mountId.")
            run_occ(container, ["files_external:delete", "--yes", str(mount_id)])
            sys.stdout.write(
                json.dumps(
                    {
                        "ok": True,
                        "mountId": mount_id,
                        "operations": [f"Deleted external mount ID {mount_id}"],
                    }
                )
                + "\\n"
            )
            return

        fail(f"Unsupported action: {action}")
    except Exception as exc:
        fail(str(exc))


if __name__ == "__main__":
    main()
`;
}

export function buildNextcloudSetupBundle(server: NextcloudServer): NextcloudSetupBundle {
  const sshUser = server.sshUser;
  const container = server.containerName;
  const isRootUser = sshUser === 'root';
  const sudoersFileName = `samba-nc-sync-${sshUser.replace(/[^a-z0-9_-]/gi, '-')}`;
  const sudoersPath = isRootUser ? null : `/etc/sudoers.d/${sudoersFileName}`;
  const forcedCmd = isRootUser
    ? `${WRAPPER_PATH} ${container}`
    : `sudo -n ${WRAPPER_PATH} ${container}`;
  const marker = `# samba-console:${server.id}`;
  const authorizedKeysLine = `restrict,command="${forcedCmd}" ${server.sshPublicKey.trim()} ${marker}`;
  const wrapperSource = buildRemoteWrapperScriptSource();

  const steps: NextcloudSetupStep[] = [];

  if (!isRootUser) {
    steps.push({
      id: 'create-user',
      title: `1. Create dedicated SSH user (${sshUser})`,
      description:
        'Creates a dedicated low-privilege account on the Nextcloud host and locks its password so only SSH key authentication is allowed.',
      command: [
        `if ! id -u ${sshUser} >/dev/null 2>&1; then`,
        `  sudo useradd --create-home --shell /bin/bash ${sshUser}`,
        `fi`,
        `sudo passwd -l ${sshUser} >/dev/null 2>&1 || true`,
      ].join('\n'),
    });
  }

  steps.push({
    id: 'install-wrapper',
    title: `${steps.length + 1}. Install restricted Nextcloud occ wrapper`,
    description:
      'Installs the root-owned allowlisted wrapper script that executes only files_external occ commands inside your Nextcloud AIO Docker container.',
    command: [
      `sudo tee ${WRAPPER_PATH} >/dev/null <<'SAMBA_NC_WRAPPER_EOF'`,
      wrapperSource.trimEnd(),
      `SAMBA_NC_WRAPPER_EOF`,
      `sudo chown root:root ${WRAPPER_PATH}`,
      `sudo chmod 0755 ${WRAPPER_PATH}`,
    ].join('\n'),
  });

  if (!isRootUser && sudoersPath) {
    steps.push({
      id: 'configure-sudoers',
      title: `${steps.length + 1}. Grant least-privilege sudoers access to the wrapper`,
      description:
        'Allows the SSH user to invoke only the root-owned wrapper for this specific Docker container without granting docker group membership.',
      command: [
        `printf '%s\\n' '${sshUser} ALL=(root) NOPASSWD: ${WRAPPER_PATH} ${container}' | sudo tee ${sudoersPath} >/dev/null`,
        `sudo chown root:root ${sudoersPath}`,
        `sudo chmod 0440 ${sudoersPath}`,
        `sudo visudo -cf ${sudoersPath}`,
      ].join('\n'),
    });
  }

  steps.push({
    id: 'install-authorized-keys',
    title: `${steps.length + 1}. Install SSH public key with forced-command restrictions`,
    description:
      'Adds the server public key to authorized_keys with "restrict,command=..." so the key cannot open a shell, forward ports, or run any other command. Safe to re-run after rotating keys.',
    command: [
      `NC_HOME="$(getent passwd ${sshUser} | cut -d: -f6)"`,
      `sudo install -d -m 0700 -o ${sshUser} -g ${sshUser} "$NC_HOME/.ssh"`,
      `sudo touch "$NC_HOME/.ssh/authorized_keys"`,
      `sudo grep -vF '${marker}' "$NC_HOME/.ssh/authorized_keys" | sudo tee "$NC_HOME/.ssh/authorized_keys.tmp" >/dev/null || true`,
      `printf '%s\\n' '${authorizedKeysLine.replace(/'/g, "'\\''")}' | sudo tee -a "$NC_HOME/.ssh/authorized_keys.tmp" >/dev/null`,
      `sudo mv "$NC_HOME/.ssh/authorized_keys.tmp" "$NC_HOME/.ssh/authorized_keys"`,
      `sudo chown ${sshUser}:${sshUser} "$NC_HOME/.ssh/authorized_keys"`,
      `sudo chmod 0600 "$NC_HOME/.ssh/authorized_keys"`,
    ].join('\n'),
  });

  const verifyCmd = isRootUser
    ? `echo '{"action":"test"}' | sudo ${WRAPPER_PATH} ${container}`
    : `echo '{"action":"test"}' | sudo -u ${sshUser} sudo -n ${WRAPPER_PATH} ${container}`;

  steps.push({
    id: 'verify-local',
    title: `${steps.length + 1}. Verify the wrapper locally on the Nextcloud host`,
    description:
      'Runs a read-only files_external:list check through the exact wrapper path that SSH will invoke. Expect {"ok": true, "mounts": [...]}.',
    command: verifyCmd,
  });

  const allInOneLines: string[] = [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    '',
    `# Samba & AD Console -> Nextcloud AIO SSH Sync Setup`,
    `# Target Server: ${server.name} (${server.sshHost}:${server.sshPort})`,
    `# SSH User: ${sshUser} | Docker Container: ${container}`,
    `# Key Fingerprint: ${server.sshKeyFingerprint}`,
    '',
    'if ! command -v python3 >/dev/null 2>&1; then',
    '  echo "ERROR: python3 is required on the Nextcloud Docker host." >&2',
    '  exit 1',
    'fi',
    'if ! command -v docker >/dev/null 2>&1; then',
    '  echo "ERROR: docker CLI not found on this host." >&2',
    '  exit 1',
    'fi',
    '',
  ];

  for (const step of steps) {
    allInOneLines.push(`echo "==> ${step.title}"`);
    allInOneLines.push(step.command);
    allInOneLines.push('');
  }

  allInOneLines.push('echo "Nextcloud SSH sync setup complete. You can now click Test Connection in the Samba Console."');

  const slug = server.name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40) || server.id;

  return {
    serverId: server.id,
    serverName: server.name,
    sshUser,
    sshHost: server.sshHost,
    sshPort: server.sshPort,
    containerName: container,
    sshPublicKey: server.sshPublicKey,
    sshKeyFingerprint: server.sshKeyFingerprint,
    wrapperPath: WRAPPER_PATH,
    sudoersPath,
    authorizedKeysLine,
    allInOneScript: `${allInOneLines.join('\n')}\n`,
    scriptFilename: `setup-nextcloud-sync-${slug}.sh`,
    steps,
  };
}

function parseBoolOption(val: unknown, fallback: boolean): boolean {
  if (typeof val === 'boolean') return val;
  if (typeof val === 'number') return val !== 0;
  if (typeof val === 'string') {
    const low = val.trim().toLowerCase();
    if (low === 'true' || low === '1' || low === 'yes') return true;
    if (low === 'false' || low === '0' || low === 'no') return false;
  }
  return fallback;
}

function parseCheckChangesOption(val: unknown, fallback: 0 | 1 | 2): 0 | 1 | 2 {
  const num = typeof val === 'number' ? val : Number(val);
  if (num === 0 || num === 1 || num === 2) return num;
  return fallback;
}

export function normalizeExternalMountList(rawList: unknown): NextcloudExternalMount[] {
  const items: unknown[] = Array.isArray(rawList)
    ? rawList
    : rawList && typeof rawList === 'object'
      ? Object.values(rawList as Record<string, unknown>)
      : [];

  const mounts: NextcloudExternalMount[] = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const mountId = Number(obj.mount_id ?? obj.mountId ?? obj.id);
    if (!Number.isFinite(mountId) || mountId <= 0) continue;

    const storage = String(obj.storage || obj.backend || '').trim();
    const mountPointRaw = String(obj.mount_point ?? obj.mountPoint ?? '').trim();
    const mountPoint = mountPointRaw.replace(/^\/+/, '');
    const authType = String(obj.authentication_type ?? obj.authenticationType ?? '').trim();

    const cfg =
      obj.configuration && typeof obj.configuration === 'object'
        ? (obj.configuration as Record<string, unknown>)
        : {};
    const opts =
      obj.options && typeof obj.options === 'object'
        ? (obj.options as Record<string, unknown>)
        : {};

    const applicableUsersRaw = obj.applicable_users ?? obj.applicableUsers;
    const applicableGroupsRaw = obj.applicable_groups ?? obj.applicableGroups;

    const toStringArray = (val: unknown): string[] => {
      const arr = Array.isArray(val)
        ? val
        : val && typeof val === 'object'
          ? Object.values(val as Record<string, unknown>)
          : [];
      return arr.map((item) => String(item).trim()).filter(Boolean);
    };

    const applicableUsers = toStringArray(applicableUsersRaw);
    const applicableGroups = toStringArray(applicableGroupsRaw);

    mounts.push({
      mountId,
      mountPoint,
      storage,
      authenticationType: authType,
      host: String(cfg.host ?? obj.host ?? '').trim(),
      share: String(cfg.share ?? obj.share ?? '').trim(),
      domain: String(cfg.domain ?? obj.domain ?? '').trim(),
      root: String(cfg.root ?? obj.root ?? '').trim(),
      applicableUsers,
      applicableGroups,
      options: {
        enableSharing: parseBoolOption(
          opts.enable_sharing ?? opts.enableSharing,
          DEFAULT_NEXTCLOUD_OPTIONS.enableSharing
        ),
        filesystemCheckChanges: parseCheckChangesOption(
          opts.filesystem_check_changes ?? opts.filesystemCheckChanges,
          DEFAULT_NEXTCLOUD_OPTIONS.filesystemCheckChanges
        ),
        encrypt: parseBoolOption(opts.encrypt, DEFAULT_NEXTCLOUD_OPTIONS.encrypt),
        previews: parseBoolOption(opts.previews, DEFAULT_NEXTCLOUD_OPTIONS.previews),
      },
    });
  }
  return mounts.sort((a, b) => a.mountId - b.mountId);
}

export type WrapperPayload =
  | { action: 'test' }
  | { action: 'list' }
  | {
      action: 'sync';
      mountId: number | null;
      mountPoint: string;
      host: string;
      share: string;
      domain: string;
      root?: string;
      updateConfig?: boolean;
      options: NextcloudMountOptions;
      addGroups: string[];
      removeGroups: string[];
    }
  | { action: 'delete'; mountId: number };

export interface WrapperExecResult {
  ok: boolean;
  mounts?: NextcloudExternalMount[];
  mountId?: number;
  operations?: string[];
  error?: string;
  hostKeyFingerprint?: string | null;
  durationMs: number;
  commandPreview: string;
}

export async function invokeNextcloudWrapper(
  server: NextcloudServer,
  payload: WrapperPayload,
  mode: ServerMode,
  store: StateStore
): Promise<WrapperExecResult> {
  const started = Date.now();
  const commandPreview = `ssh -p ${server.sshPort} ${server.sshUser}@${server.sshHost} [action=${payload.action}, container=${server.containerName}]`;

  if (mode === 'simulator') {
    const state = store.get();
    if (!state.simNextcloudMounts) state.simNextcloudMounts = {};
    if (!Array.isArray(state.simNextcloudMounts[server.id])) {
      state.simNextcloudMounts[server.id] = [];
    }
    const list = state.simNextcloudMounts[server.id];

    if (payload.action === 'test' || payload.action === 'list') {
      return {
        ok: true,
        mounts: list.map((m) => ({
          ...m,
          applicableUsers: [...m.applicableUsers],
          applicableGroups: [...m.applicableGroups],
          options: { ...m.options },
        })),
        hostKeyFingerprint:
          server.hostKeyFingerprint || `SHA256:sim-${server.id.replace(/^nc-/, '')}`,
        durationMs: Date.now() - started,
        commandPreview,
      };
    }

    if (payload.action === 'sync') {
      const ops: string[] = [];
      const cleanRoot = normalizeSmbRoot(payload.root);
      let target = payload.mountId !== null ? list.find((m) => m.mountId === payload.mountId) : undefined;
      if (!target) {
        const nextId = list.reduce((max, m) => Math.max(max, m.mountId), 0) + 1;
        target = {
          mountId: nextId,
          mountPoint: payload.mountPoint,
          storage: '\\OC\\Files\\Storage\\SMB',
          authenticationType: 'password::logincredentials',
          host: payload.host,
          share: payload.share,
          domain: payload.domain,
          root: cleanRoot,
          applicableUsers: [],
          applicableGroups: [],
          options: { ...payload.options },
        };
        list.push(target);
        ops.push(`Created SMB mount '${payload.mountPoint}' (ID ${nextId})`);
      } else {
        if (payload.updateConfig) {
          target.host = payload.host;
          target.share = payload.share;
          target.domain = payload.domain;
          target.root = cleanRoot;
          target.mountPoint = payload.mountPoint;
          ops.push(`Updated SMB target on mount ID ${target.mountId}`);
        }
        target.options = { ...payload.options };
      }

      ops.push(
        `Applied options (sharing=${payload.options.enableSharing}, check=${payload.options.filesystemCheckChanges}, encrypt=${payload.options.encrypt}, previews=${payload.options.previews})`
      );

      for (const grp of payload.addGroups) {
        if (!target.applicableGroups.some((g) => g.toLowerCase() === grp.toLowerCase())) {
          target.applicableGroups.push(grp);
        }
        ops.push(`Added group '${grp}'`);
      }

      for (const grp of payload.removeGroups) {
        target.applicableGroups = target.applicableGroups.filter(
          (g) => g.toLowerCase() !== grp.toLowerCase()
        );
        ops.push(`Removed group '${grp}'`);
      }

      store.save();
      return {
        ok: true,
        mountId: target.mountId,
        operations: ops,
        durationMs: Date.now() - started,
        commandPreview,
      };
    }

    if (payload.action === 'delete') {
      const idx = list.findIndex((m) => m.mountId === payload.mountId);
      if (idx < 0) {
        return {
          ok: false,
          error: `External mount ID ${payload.mountId} was not found in Nextcloud.`,
          durationMs: Date.now() - started,
          commandPreview,
        };
      }
      list.splice(idx, 1);
      store.save();
      return {
        ok: true,
        mountId: payload.mountId,
        operations: [`Deleted external mount ID ${payload.mountId}`],
        durationMs: Date.now() - started,
        commandPreview,
      };
    }
  }

  // Live mode: invoke OpenSSH binary directly without shell
  const sshBin = resolveBinaryPath(['/usr/bin/ssh', '/usr/local/bin/ssh']);
  if (!sshBin) {
    return {
      ok: false,
      error: 'OpenSSH client (/usr/bin/ssh) is not installed on this Samba console server.',
      durationMs: Date.now() - started,
      commandPreview,
    };
  }

  const { privateKeyPath, knownHostsPath } = resolveServerKeyPaths(server.id);
  if (!fs.existsSync(privateKeyPath)) {
    return {
      ok: false,
      error: 'SSH private key is missing on this server. Open Settings → Nextcloud and rotate the SSH key.',
      durationMs: Date.now() - started,
      commandPreview,
    };
  }

  const sshArgs = [
    '-i',
    privateKeyPath,
    '-p',
    String(server.sshPort),
    '-o',
    'BatchMode=yes',
    '-o',
    'IdentitiesOnly=yes',
    '-o',
    'ConnectTimeout=10',
    '-o',
    'ServerAliveInterval=5',
    '-o',
    'ServerAliveCountMax=3',
    '-o',
    'StrictHostKeyChecking=accept-new',
    '-o',
    `UserKnownHostsFile=${knownHostsPath}`,
    `${server.sshUser}@${server.sshHost}`,
  ];

  return await new Promise<WrapperExecResult>((resolve) => {
    const child = spawn(sshBin, sshArgs, {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGKILL');
        resolve({
          ok: false,
          error: `SSH request to ${server.sshHost}:${server.sshPort} timed out after 45s.`,
          durationMs: Date.now() - started,
          commandPreview,
        });
      }
    }, 45000);

    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        ok: false,
        error: err.message || 'Failed to launch ssh process.',
        durationMs: Date.now() - started,
        commandPreview,
      });
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);

      const hostKeyFingerprint = readHostKeyFingerprint(knownHostsPath);
      const trimmedOut = stdout.trim();
      const trimmedErr = stderr.trim();

      // Extract last JSON line in case MOTD or warnings appeared before JSON
      let parsed: Record<string, unknown> | null = null;
      if (trimmedOut) {
        try {
          parsed = JSON.parse(trimmedOut) as Record<string, unknown>;
        } catch {
          const lines = trimmedOut.split(/\r?\n/).reverse();
          for (const line of lines) {
            const candidate = line.trim();
            if (candidate.startsWith('{') && candidate.endsWith('}')) {
              try {
                parsed = JSON.parse(candidate) as Record<string, unknown>;
                break;
              } catch {
                // keep searching
              }
            }
          }
        }
      }

      if (parsed && parsed.ok === true) {
        resolve({
          ok: true,
          mounts: parsed.mounts !== undefined ? normalizeExternalMountList(parsed.mounts) : undefined,
          mountId: typeof parsed.mountId === 'number' ? parsed.mountId : undefined,
          operations: Array.isArray(parsed.operations)
            ? parsed.operations.map((o) => String(o))
            : undefined,
          hostKeyFingerprint,
          durationMs: Date.now() - started,
          commandPreview,
        });
        return;
      }

      const errMessage =
        (parsed && typeof parsed.error === 'string' && parsed.error) ||
        trimmedErr ||
        trimmedOut ||
        `SSH exited with code ${code ?? 'unknown'}.`;

      resolve({
        ok: false,
        error: errMessage,
        hostKeyFingerprint,
        durationMs: Date.now() - started,
        commandPreview,
      });
    });

    try {
      child.stdin.write(`${JSON.stringify(payload)}\n`);
      child.stdin.end();
    } catch (err) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve({
          ok: false,
          error: err instanceof Error ? err.message : 'Failed to write SSH payload.',
          durationMs: Date.now() - started,
          commandPreview,
        });
      }
    }
  });
}

function hasUppercaseLetters(value: string): boolean {
  return value !== value.toLowerCase();
}

function cleanGroupDisplayName(raw: string): string {
  return raw
    .trim()
    .replace(/^["',]+|["',]+$/g, '')
    .trim();
}

function normalizeGroupToken(
  raw: string,
  options?: { workgroup?: string; realm?: string | null }
): string | null {
  let token = raw.trim().replace(/,+$/, '').trim();
  if (!token) return null;

  // Handle outer quotes around the entire principal token (e.g. "@MADISON\Domain Admins")
  if (
    (token.startsWith('"') && token.endsWith('"')) ||
    (token.startsWith("'") && token.endsWith("'"))
  ) {
    token = token.slice(1, -1).trim();
  }

  if (!token.startsWith('@') && !token.startsWith('+') && !token.startsWith('&')) {
    return null;
  }

  token = token.replace(/^[@+&]+/, '').trim();
  // Strip both balanced and stray quotes (e.g., from older smb.conf parsers leaving @"group)
  token = token.replace(/^["']+|["',]+$/g, '').trim();

  // Strip DOMAIN\group prefix
  const slashIdx = token.lastIndexOf('\\');
  if (slashIdx >= 0) {
    token = token.slice(slashIdx + 1).trim();
  }

  // Strip winbind '+' separator domain prefix (e.g. MADISON+accounting)
  const plusIdx = token.indexOf('+');
  if (plusIdx > 0) {
    const prefix = token.slice(0, plusIdx).trim().toLowerCase();
    const wgLower = (options?.workgroup || '').trim().toLowerCase();
    const realmShort = (options?.realm || '').trim().toLowerCase().split('.')[0] || '';
    if (prefix === wgLower || (realmShort && prefix === realmShort)) {
      token = token.slice(plusIdx + 1).trim();
    }
  }

  // Strip @realm suffix (e.g. accounting@madison.local)
  const atIdx = token.lastIndexOf('@');
  if (atIdx > 0) {
    const suffix = token.slice(atIdx + 1).trim().toLowerCase();
    const realmLower = (options?.realm || '').trim().toLowerCase();
    const wgLower = (options?.workgroup || '').trim().toLowerCase();
    if (
      (realmLower && suffix === realmLower) ||
      (wgLower && suffix === wgLower) ||
      suffix.includes('.')
    ) {
      token = token.slice(0, atIdx).trim();
    }
  }

  token = token.replace(/^["']+|["',]+$/g, '').trim();
  if (!token) return null;
  return token;
}

function registerCanonicalGroup(map: Map<string, string>, name: string, preferOverride = false): void {
  const cleaned = cleanGroupDisplayName(name);
  if (!cleaned) return;
  const key = cleaned.toLowerCase();
  const existing = map.get(key);
  if (!existing) {
    map.set(key, cleaned);
    return;
  }
  const existingHasUpper = hasUppercaseLetters(existing);
  const candidateHasUpper = hasUppercaseLetters(cleaned);
  // Never replace mixed/capitalized casing with an all-lowercase copy
  if (existingHasUpper && !candidateHasUpper) return;
  if (!existingHasUpper && candidateHasUpper) {
    map.set(key, cleaned);
    return;
  }
  if (preferOverride) {
    map.set(key, cleaned);
  }
}

/**
 * Reconstruct split quoted group tokens that may come from older remote peer servers
 * (e.g., ['@"MADISON\\domain', 'admins'] -> ['@"MADISON\\domain admins"']).
 */
function reassembleSplitPrincipalTokens(
  list: string[],
  knownGroupKeys: Set<string>,
  options?: { workgroup?: string; realm?: string | null }
): string[] {
  const out: string[] = [];
  for (let i = 0; i < list.length; i += 1) {
    const cur = list[i];
    const hasUnmatchedQuote =
      /^[@+&]+["']/.test(cur.trim()) &&
      !cur.trim().endsWith('"') &&
      !cur.trim().endsWith("'");

    if (hasUnmatchedQuote && i + 1 < list.length) {
      let matched = false;
      let combined = cur;
      for (let j = i + 1; j < Math.min(list.length, i + 5); j += 1) {
        const nextTok = list[j];
        if (/^[@+&]/.test(nextTok.trim())) break;
        combined = `${combined} ${nextTok}`;
        const candidate = normalizeGroupToken(combined, options);
        if (candidate && knownGroupKeys.has(candidate.toLowerCase())) {
          out.push(combined);
          i = j;
          matched = true;
          break;
        }
      }
      if (matched) continue;
    }
    out.push(cur);
  }
  return out;
}

export function extractDetectedGroupsFromShare(
  share: FleetShareEntry,
  adGroups: AdGroup[],
  options?: {
    canonicalGroupMap?: Map<string, string>;
    workgroup?: string;
    realm?: string | null;
  }
): string[] {
  const seen = new Set<string>();
  const detected: string[] = [];

  const canonicalMap = new Map<string, string>();
  if (options?.canonicalGroupMap) {
    for (const [k, v] of options.canonicalGroupMap.entries()) {
      canonicalMap.set(k, v);
    }
  }
  for (const g of adGroups) {
    registerCanonicalGroup(canonicalMap, g.samAccountName);
  }
  if (hasUppercaseLetters(share.name.trim())) {
    registerCanonicalGroup(canonicalMap, share.name.trim());
  }

  const knownKeys = new Set<string>(canonicalMap.keys());

  const addGroup = (name: string) => {
    const trimmed = cleanGroupDisplayName(name);
    if (!trimmed) return;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    const canonical = canonicalMap.get(key);
    if (canonical && (hasUppercaseLetters(canonical) || !hasUppercaseLetters(trimmed))) {
      detected.push(canonical);
    } else {
      detected.push(trimmed);
    }
  };

  const tokenOpts = { workgroup: options?.workgroup, realm: options?.realm };
  const rawLists = [
    share.validUsers || [],
    share.writeList || [],
    share.readList || [],
    share.adminUsers || [],
  ];

  for (const rawList of rawLists) {
    const normalizedList = reassembleSplitPrincipalTokens(rawList, knownKeys, tokenOpts);
    for (const raw of normalizedList) {
      const grp = normalizeGroupToken(raw, tokenOpts);
      if (grp) {
        addGroup(grp);
      }
    }
  }

  // Fallback: if no explicit @group entries exist on the share, match an AD or Nextcloud group with the exact share name
  if (detected.length === 0) {
    const shareKey = share.name.trim().toLowerCase();
    const adExact = adGroups.find((g) => g.samAccountName.toLowerCase() === shareKey);
    if (adExact) {
      addGroup(adExact.samAccountName);
    }
  }

  return detected;
}

function normalizeHostBase(host: string): string {
  const lower = host.trim().toLowerCase();
  if (!lower) return '';
  // If IP address, return verbatim
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(lower) || lower.includes(':')) return lower;
  return lower.split('.')[0] || lower;
}

function defaultSmbHostForShare(share: FleetShareEntry, realm: string | null): string {
  const rawHost = (share.serverHost || share.serverName || '').trim();
  if (!rawHost) return '';
  if (rawHost.includes('.') || /^\d{1,3}(\.\d{1,3}){3}$/.test(rawHost) || rawHost.includes(':')) {
    return rawHost;
  }
  if (realm && realm.trim()) {
    return `${rawHost.toLowerCase()}.${realm.trim().toLowerCase()}`;
  }
  return rawHost;
}

function sameStringSetCaseInsensitive(a: string[], b: string[]): {
  equal: boolean;
  missingInB: string[];
  extraInB: string[];
} {
  const aMap = new Map<string, string>();
  for (const item of a) {
    const t = cleanGroupDisplayName(item);
    if (t) aMap.set(t.toLowerCase(), t);
  }
  const bMap = new Map<string, string>();
  for (const item of b) {
    const t = cleanGroupDisplayName(item);
    if (t) bMap.set(t.toLowerCase(), t);
  }

  const missingInB: string[] = [];
  for (const [k, v] of aMap.entries()) {
    if (!bMap.has(k)) missingInB.push(v);
  }
  const extraInB: string[] = [];
  for (const [k, v] of bMap.entries()) {
    if (!aMap.has(k)) extraInB.push(v);
  }
  return {
    equal: missingInB.length === 0 && extraInB.length === 0,
    missingInB,
    extraInB,
  };
}

export function reconcileSharesWithNextcloud(params: {
  ncServer: NextcloudServer;
  fleetShares: FleetShareEntry[];
  liveMounts: NextcloudExternalMount[];
  overrides: NextcloudShareOverride[];
  adGroups: AdGroup[];
  realm: string | null;
  workgroup: string;
}): {
  shares: NextcloudReconciledShare[];
  unmanagedMounts: NextcloudExternalMount[];
  summary: { total: number; active: number; outOfSync: number; notSynced: number };
} {
  const { ncServer, fleetShares, liveMounts, overrides, adGroups, realm, workgroup } = params;

  const smbMounts = liveMounts.filter((m) => m.storage.toLowerCase().includes('smb'));
  const matchedMountIds = new Set<number>();

  // Build global canonical group casing map from AD groups and existing Nextcloud mounts
  const globalCanonicalGroups = new Map<string, string>();
  for (const g of adGroups) {
    registerCanonicalGroup(globalCanonicalGroups, g.samAccountName);
  }
  for (const m of liveMounts) {
    for (const grp of m.applicableGroups) {
      registerCanonicalGroup(globalCanonicalGroups, grp);
    }
  }

  // Group overrides by base Samba share key (one share can have multiple sub-path overrides)
  const overridesByBaseShare = new Map<string, NextcloudShareOverride[]>();
  for (const ov of overrides) {
    if (ov.nextcloudServerId !== ncServer.id) continue;
    const baseKey = makeShareKey(ov.sambaServerId, ov.shareName);
    const list = overridesByBaseShare.get(baseKey);
    if (list) list.push(ov);
    else overridesByBaseShare.set(baseKey, [ov]);
  }

  const defaultDomain = ncServer.defaultDomain.trim() || workgroup.trim() || '';

  // Precompute host sets and assigned mounts per fleet share (1 Samba share -> N Nextcloud mounts)
  interface ShareMatchContext {
    share: FleetShareEntry;
    baseKey: string;
    shareLower: string;
    defaultHost: string;
    hostExactSet: Set<string>;
    hostBaseSet: Set<string>;
    mountPointLowerSet: Set<string>;
    shareOverrides: NextcloudShareOverride[];
    assignedMounts: NextcloudExternalMount[];
  }

  const contexts: ShareMatchContext[] = fleetShares.map((share) => {
    const baseKey = makeShareKey(share.serverId, share.name);
    const shareOverrides = overridesByBaseShare.get(baseKey) || [];
    const defaultHost = defaultSmbHostForShare(share, realm);
    const hostExactSet = new Set<string>();
    const hostBaseSet = new Set<string>();
    const addHostCandidate = (h: string | undefined) => {
      const clean = (h || '').trim().toLowerCase();
      if (!clean) return;
      hostExactSet.add(clean);
      const base = normalizeHostBase(clean);
      if (base) hostBaseSet.add(base);
    };
    addHostCandidate(defaultHost);
    addHostCandidate(share.serverHost);
    addHostCandidate(share.serverName);
    for (const ov of shareOverrides) {
      addHostCandidate(ov.smbHost);
    }

    const mountPointLowerSet = new Set<string>([share.name.trim().toLowerCase()]);
    for (const ov of shareOverrides) {
      const mp = (ov.mountPoint || '').trim().toLowerCase();
      if (mp) mountPointLowerSet.add(mp);
    }

    return {
      share,
      baseKey,
      shareLower: share.name.trim().toLowerCase(),
      defaultHost,
      hostExactSet,
      hostBaseSet,
      mountPointLowerSet,
      shareOverrides,
      assignedMounts: [],
    };
  });

  const assignMount = (ctx: ShareMatchContext, mount: NextcloudExternalMount) => {
    if (matchedMountIds.has(mount.mountId)) return;
    matchedMountIds.add(mount.mountId);
    ctx.assignedMounts.push(mount);
  };

  // Pass 1: Match mounts explicitly linked via an override's mountId
  for (const ctx of contexts) {
    for (const ov of ctx.shareOverrides) {
      if (typeof ov.mountId !== 'number') continue;
      const mount = smbMounts.find(
        (m) =>
          !matchedMountIds.has(m.mountId) &&
          m.mountId === ov.mountId &&
          m.share.trim().toLowerCase() === ctx.shareLower
      );
      if (mount) {
        assignMount(ctx, mount);
      }
    }
  }

  // Pass 2: Match ALL mounts with exact (host, share) match
  for (const m of smbMounts) {
    if (matchedMountIds.has(m.mountId)) continue;
    const mShare = m.share.trim().toLowerCase();
    const mHost = m.host.trim().toLowerCase();
    if (!mShare || !mHost) continue;
    const ctx = contexts.find((c) => c.shareLower === mShare && c.hostExactSet.has(mHost));
    if (ctx) {
      assignMount(ctx, m);
    }
  }

  // Pass 3: Match ALL mounts with shortname host + share match
  for (const m of smbMounts) {
    if (matchedMountIds.has(m.mountId)) continue;
    const mShare = m.share.trim().toLowerCase();
    const mHostBase = normalizeHostBase(m.host);
    if (!mShare || !mHostBase) continue;
    const ctx = contexts.find((c) => c.shareLower === mShare && c.hostBaseSet.has(mHostBase));
    if (ctx) {
      assignMount(ctx, m);
    }
  }

  // Pass 4: Fallback mountPoint + share match (e.g. when Nextcloud used an IP address for host)
  // Also learn that host alias for the Samba server so sibling sub-path mounts on the same IP/host attach too
  const learnedHostByServerId = new Map<string, Set<string>>();
  for (const m of smbMounts) {
    if (matchedMountIds.has(m.mountId)) continue;
    const mShare = m.share.trim().toLowerCase();
    const mMp = m.mountPoint.trim().toLowerCase();
    if (!mShare || !mMp) continue;
    const ctx = contexts.find(
      (c) => c.shareLower === mShare && c.mountPointLowerSet.has(mMp)
    );
    if (ctx) {
      assignMount(ctx, m);
      const mHost = m.host.trim().toLowerCase();
      if (mHost) {
        const set = learnedHostByServerId.get(ctx.share.serverId) || new Set<string>();
        set.add(mHost);
        learnedHostByServerId.set(ctx.share.serverId, set);
      }
    }
  }

  // Pass 4b: Match remaining sibling mounts on any host alias learned in Pass 4 (or from already-matched mounts on that server)
  for (const ctx of contexts) {
    for (const m of ctx.assignedMounts) {
      const mHost = m.host.trim().toLowerCase();
      if (mHost) {
        const set = learnedHostByServerId.get(ctx.share.serverId) || new Set<string>();
        set.add(mHost);
        learnedHostByServerId.set(ctx.share.serverId, set);
      }
    }
  }
  for (const m of smbMounts) {
    if (matchedMountIds.has(m.mountId)) continue;
    const mShare = m.share.trim().toLowerCase();
    const mHost = m.host.trim().toLowerCase();
    if (!mShare || !mHost) continue;
    const ctx = contexts.find(
      (c) => c.shareLower === mShare && learnedHostByServerId.get(c.share.serverId)?.has(mHost)
    );
    if (ctx) {
      assignMount(ctx, m);
    }
  }

  const usedShareKeys = new Set<string>();
  const reconciled: NextcloudReconciledShare[] = [];

  for (const ctx of contexts) {
    const { share, shareOverrides, assignedMounts } = ctx;
    const remainingOverrides = [...shareOverrides];
    const remainingMounts = [...assignedMounts].sort((a, b) => a.mountId - b.mountId);
    const pairs: Array<{
      ov: NextcloudShareOverride | null;
      liveMount: NextcloudExternalMount | null;
    }> = [];

    // 1. Pair overrides that explicitly reference a mountId
    for (let i = remainingOverrides.length - 1; i >= 0; i -= 1) {
      const ov = remainingOverrides[i];
      if (typeof ov.mountId !== 'number') continue;
      const mIdx = remainingMounts.findIndex((m) => m.mountId === ov.mountId);
      if (mIdx >= 0) {
        pairs.push({ ov, liveMount: remainingMounts[mIdx] });
        remainingOverrides.splice(i, 1);
        remainingMounts.splice(mIdx, 1);
      }
    }

    // 2. Pair remaining overrides by normalized SMB root sub-path (preferring matching mountPoint on ties)
    for (let i = remainingOverrides.length - 1; i >= 0; i -= 1) {
      const ov = remainingOverrides[i];
      const ovRoot = normalizeSmbRoot(ov.root).toLowerCase();
      const ovMp = (ov.mountPoint || '').trim().toLowerCase();
      let mIdx = -1;
      if (ovMp) {
        mIdx = remainingMounts.findIndex(
          (m) =>
            normalizeSmbRoot(m.root).toLowerCase() === ovRoot &&
            m.mountPoint.trim().toLowerCase() === ovMp
        );
      }
      if (mIdx < 0) {
        mIdx = remainingMounts.findIndex(
          (m) => normalizeSmbRoot(m.root).toLowerCase() === ovRoot
        );
      }
      if (mIdx >= 0) {
        pairs.push({ ov, liveMount: remainingMounts[mIdx] });
        remainingOverrides.splice(i, 1);
        remainingMounts.splice(mIdx, 1);
      }
    }

    // 3. Emit remaining unpaired overrides (configured mounts not yet created in Nextcloud)
    for (const ov of remainingOverrides) {
      pairs.push({ ov, liveMount: null });
    }

    // 4. Emit remaining live mounts attached to this Samba share (e.g., multiple sub-path mounts on homes)
    for (const liveMount of remainingMounts) {
      pairs.push({ ov: null, liveMount });
    }

    // 5. If the share has neither overrides nor live mounts, emit the standard unsynced base share row
    if (pairs.length === 0) {
      pairs.push({ ov: null, liveMount: null });
    }

    // Sort pairs for stable display: base share (empty root) first, then sub-paths alphabetically, then mountId
    pairs.sort((a, b) => {
      const rootA = normalizeSmbRoot(a.ov?.root ?? a.liveMount?.root ?? '');
      const rootB = normalizeSmbRoot(b.ov?.root ?? b.liveMount?.root ?? '');
      if (rootA === '' && rootB !== '') return -1;
      if (rootA !== '' && rootB === '') return 1;
      const rootCmp = rootA.localeCompare(rootB, undefined, { numeric: true, sensitivity: 'base' });
      if (rootCmp !== 0) return rootCmp;
      const mpA = (a.ov?.mountPoint || a.liveMount?.mountPoint || share.name).trim();
      const mpB = (b.ov?.mountPoint || b.liveMount?.mountPoint || share.name).trim();
      const mpCmp = mpA.localeCompare(mpB, undefined, { numeric: true, sensitivity: 'base' });
      if (mpCmp !== 0) return mpCmp;
      return (a.liveMount?.mountId ?? 0) - (b.liveMount?.mountId ?? 0);
    });

    for (const { ov, liveMount } of pairs) {
      const targetRoot =
        ov?.root !== undefined
          ? normalizeSmbRoot(ov.root)
          : normalizeSmbRoot(liveMount?.root || '');
      const isSubpathMount = targetRoot.length > 0;

      const defaultSubpathMountName = isSubpathMount
        ? targetRoot.split('/').filter(Boolean).pop() || share.name
        : share.name;
      const targetMountPoint =
        (ov?.mountPoint || '').trim() ||
        (liveMount?.mountPoint || '').trim() ||
        defaultSubpathMountName;
      const targetSmbHost = (ov?.smbHost || '').trim() || ctx.defaultHost;
      const targetSmbDomain =
        ov?.smbDomain !== undefined ? ov.smbDomain.trim() : defaultDomain;
      const desiredOptions = normalizeNextcloudMountOptions(ov?.options, ncServer.defaultOptions);

      let shareKey = makeShareKey(share.serverId, share.name, targetRoot);
      if (usedShareKeys.has(shareKey)) {
        if (liveMount) {
          shareKey = `${shareKey}::mount-${liveMount.mountId}`;
        }
        let suffix = 2;
        while (usedShareKeys.has(shareKey)) {
          shareKey = `${makeShareKey(share.serverId, share.name, targetRoot)}::${suffix}`;
          suffix += 1;
        }
      }
      usedShareKeys.add(shareKey);

      // Share-specific canonical group map prioritizes exact casing from the matched Nextcloud mount and AD
      const shareCanonicalGroups = new Map<string, string>(globalCanonicalGroups);
      if (liveMount) {
        for (const grp of liveMount.applicableGroups) {
          registerCanonicalGroup(shareCanonicalGroups, grp, true);
        }
      }

      const detectedGroups = extractDetectedGroupsFromShare(share, adGroups, {
        canonicalGroupMap: shareCanonicalGroups,
        workgroup,
        realm,
      });

      const usingCustomGroups = Boolean(ov?.useCustomGroups);
      let groupsSource: 'share' | 'custom' | 'mount' = 'share';
      let desiredGroups: string[];

      if (usingCustomGroups) {
        groupsSource = 'custom';
        desiredGroups = (ov?.groups || [])
          .map((g) => {
            const cleaned = cleanGroupDisplayName(g);
            const canonical = shareCanonicalGroups.get(cleaned.toLowerCase());
            return canonical && !hasUppercaseLetters(cleaned) && hasUppercaseLetters(canonical)
              ? canonical
              : cleaned;
          })
          .filter(Boolean);
      } else if (isSubpathMount && liveMount && !ov) {
        // Sub-path mounts (such as per-folder mounts under \\server\homes) often carry distinct Nextcloud
        // group restrictions that smb.conf does not know about; preserve them until explicitly overridden.
        groupsSource = 'mount';
        desiredGroups = [...liveMount.applicableGroups];
      } else {
        groupsSource = 'share';
        desiredGroups = [...detectedGroups];
      }

      const targetHostLower = targetSmbHost.trim().toLowerCase();
      const driftReasons: string[] = [];
      let status: 'active' | 'out_of_sync' | 'not_synced' = 'not_synced';

      if (liveMount) {
        const liveRoot = normalizeSmbRoot(liveMount.root);
        if (liveMount.host.trim().toLowerCase() !== targetHostLower && targetHostLower) {
          driftReasons.push(`SMB host (${liveMount.host || 'unset'} → ${targetSmbHost})`);
        }
        if (
          targetSmbDomain &&
          liveMount.domain.trim().toLowerCase() !== targetSmbDomain.trim().toLowerCase()
        ) {
          driftReasons.push(`Domain (${liveMount.domain || 'unset'} → ${targetSmbDomain})`);
        }
        if (liveRoot.toLowerCase() !== targetRoot.toLowerCase()) {
          driftReasons.push(`Sub-path (${liveRoot ? `/${liveRoot}` : '/'} → ${targetRoot ? `/${targetRoot}` : '/'})`);
        }
        if (liveMount.options.enableSharing !== desiredOptions.enableSharing) {
          driftReasons.push(`enable_sharing=${desiredOptions.enableSharing}`);
        }
        if (liveMount.options.filesystemCheckChanges !== desiredOptions.filesystemCheckChanges) {
          driftReasons.push(`check_changes=${desiredOptions.filesystemCheckChanges}`);
        }
        if (liveMount.options.encrypt !== desiredOptions.encrypt) {
          driftReasons.push(`encrypt=${desiredOptions.encrypt}`);
        }
        if (liveMount.options.previews !== desiredOptions.previews) {
          driftReasons.push(`previews=${desiredOptions.previews}`);
        }
        const groupDiff = sameStringSetCaseInsensitive(desiredGroups, liveMount.applicableGroups);
        if (groupDiff.missingInB.length > 0) {
          driftReasons.push(`Add group: ${groupDiff.missingInB.join(', ')}`);
        }
        if (groupDiff.extraInB.length > 0) {
          driftReasons.push(`Remove group: ${groupDiff.extraInB.join(', ')}`);
        }
        status = driftReasons.length === 0 ? 'active' : 'out_of_sync';
      }

      reconciled.push({
        shareKey,
        sambaServerId: share.serverId,
        sambaServerName: share.serverName,
        sambaServerHost: share.serverHost,
        sambaServerRole: share.serverRole,
        isLocalServer: share.isLocal,
        shareName: share.name,
        sharePath: share.path,
        shareComment: share.comment,
        hiddenSystemShare: isHiddenSystemShare(share.name),
        targetRoot,
        isSubpathMount,
        targetMountPoint,
        targetSmbHost,
        targetSmbDomain,
        detectedGroups,
        desiredGroups,
        usingCustomGroups,
        groupsSource,
        desiredOptions,
        hasOverride: Boolean(ov),
        status,
        mountId: liveMount ? liveMount.mountId : null,
        liveMount,
        driftReasons,
      });
    }
  }

  const unmanagedMounts = smbMounts.filter((m) => !matchedMountIds.has(m.mountId));

  const visibleShares = reconciled.filter((s) => !s.hiddenSystemShare);
  const summary = {
    total: visibleShares.length,
    active: visibleShares.filter((s) => s.status === 'active').length,
    outOfSync: visibleShares.filter((s) => s.status === 'out_of_sync').length,
    notSynced: visibleShares.filter((s) => s.status === 'not_synced').length,
  };

  return { shares: reconciled, unmanagedMounts, summary };
}

export function computeGroupSyncDiff(
  desiredGroups: string[],
  currentGroups: string[]
): { addGroups: string[]; removeGroups: string[] } {
  const diff = sameStringSetCaseInsensitive(desiredGroups, currentGroups);
  return {
    addGroups: diff.missingInB,
    removeGroups: diff.extraInB,
  };
}
