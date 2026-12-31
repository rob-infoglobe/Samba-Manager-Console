import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import type {
  RadiusClient,
  RadiusClientPurpose,
  RadiusClientVendor,
  RadiusClientWithSecret,
  RadiusConfigPreview,
  RadiusReadinessCheck,
  RadiusSettings,
  RadiusStatusReport,
  SimRadiusState,
  SystemStatus,
} from '../src/types.ts';
import type { StateStore } from './store.ts';
import { detectPackageManager } from './printing.ts';

export const RADIUS_DIR_DEBIAN = '/etc/freeradius/3.0';
export const RADIUS_DIR_RHEL = '/etc/raddb';
export const MANAGED_CLIENTS_FILENAME = 'samba-console.conf';
export const MANAGED_CERT_DIR_SUB = 'certs/samba-console';
export const WINBINDD_PRIV_PATH = '/var/lib/samba/winbindd_privileged';

export function resolveRadiusPaths(): {
  baseDir: string;
  clientsConf: string;
  clientsDir: string;
  managedClientsFile: string;
  mschapMod: string;
  mschapEnabled: string;
  ntlmAuthMod: string;
  ntlmAuthEnabled: string;
  certDir: string;
  certFile: string;
  keyFile: string;
  serviceName: string;
  radiusUser: string;
  binary: string;
} {
  const isRhel = !fs.existsSync(RADIUS_DIR_DEBIAN) && fs.existsSync(RADIUS_DIR_RHEL);
  const baseDir = isRhel ? RADIUS_DIR_RHEL : RADIUS_DIR_DEBIAN;
  const certDir = path.join(baseDir, MANAGED_CERT_DIR_SUB);
  return {
    baseDir,
    clientsConf: path.join(baseDir, 'clients.conf'),
    clientsDir: path.join(baseDir, 'clients.d'),
    managedClientsFile: path.join(baseDir, 'clients.d', MANAGED_CLIENTS_FILENAME),
    mschapMod: path.join(baseDir, 'mods-available', 'mschap'),
    mschapEnabled: path.join(baseDir, 'mods-enabled', 'mschap'),
    ntlmAuthMod: path.join(baseDir, 'mods-available', 'ntlm_auth'),
    ntlmAuthEnabled: path.join(baseDir, 'mods-enabled', 'ntlm_auth'),
    certDir,
    certFile: path.join(certDir, 'server.pem'),
    keyFile: path.join(certDir, 'server.key'),
    serviceName: isRhel ? 'radiusd' : 'freeradius',
    radiusUser: isRhel ? 'radiusd' : 'freerad',
    binary: isRhel ? 'radiusd' : 'freeradius',
  };
}

export function getRadiusInstallSpec(pm: 'apt' | 'apt-get' | 'dnf' | 'yum' | 'zypper' | 'unknown'): {
  packages: string[];
  command: string;
  args: string[];
} {
  if (pm === 'apt' || pm === 'apt-get') {
    const packages = ['freeradius', 'freeradius-utils', 'winbind', 'openssl'];
    return {
      packages,
      command: 'apt-get',
      args: ['install', '-y', '--no-install-recommends', ...packages],
    };
  }
  if (pm === 'dnf' || pm === 'yum') {
    const packages = ['freeradius', 'freeradius-utils', 'samba-winbind-clients', 'openssl'];
    return {
      packages,
      command: pm,
      args: ['install', '-y', ...packages],
    };
  }
  if (pm === 'zypper') {
    const packages = ['freeradius-server', 'freeradius-server-utils', 'samba-winbind', 'openssl'];
    return {
      packages,
      command: 'zypper',
      args: ['--non-interactive', 'install', ...packages],
    };
  }
  return {
    packages: ['freeradius', 'freeradius-utils', 'winbind', 'openssl'],
    command: '',
    args: [],
  };
}

export function buildDefaultRadiusSettings(hostname: string, realm: string | null): RadiusSettings {
  const cleanRealm = (realm || 'EXAMPLE.COM').toLowerCase();
  const cn = hostname.includes('.') ? hostname : `${hostname}.${cleanRealm}`;
  return {
    authPort: 1812,
    acctPort: 1813,
    listenAddress: '*',
    enableMschapv2: true,
    enablePap: false,
    enableEapPeap: true,
    enableAccounting: true,
    allowedAdGroup: '',
    replyFilterId: '',
    ntlmAuthPolicy: 'mschapv2-and-ntlmv2-only',
    certCommonName: cn,
    certOrg: realm || 'Samba AD Domain',
    certValidDays: 825,
    defaultSessionTimeout: 0,
  };
}

export function generateRadiusSecret(length = 32): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_!@#%';
  const bytes = crypto.randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

export function maskSecret(secret: string): string {
  if (!secret) return '—';
  if (secret.length <= 6) return '••••••';
  return `${secret.slice(0, 2)}${'•'.repeat(Math.min(12, secret.length - 4))}${secret.slice(-2)}`;
}

export function stripSecretFromClient(client: RadiusClientWithSecret): RadiusClient {
  return {
    id: client.id,
    name: client.name,
    shortName: client.shortName,
    ipaddr: client.ipaddr,
    secretMasked: maskSecret(client.secret),
    hasSecret: Boolean(client.secret),
    vendor: client.vendor,
    purpose: client.purpose,
    requireMessageAuthenticator: client.requireMessageAuthenticator,
    limitProxyState: client.limitProxyState,
    enabled: client.enabled,
    notes: client.notes,
    createdAt: client.createdAt,
    updatedAt: client.updatedAt,
  };
}

export function ensureRadiusState(store: StateStore, hostname: string, realm: string | null): SimRadiusState {
  const state = store.get();
  if (!state.radiusState) {
    const now = new Date().toISOString();
    state.radiusState = {
      packagesInstalled: false,
      serviceActive: false,
      serviceEnabled: false,
      freeradGroupMember: false,
      eapCertExists: false,
      eapCertSubject: null,
      eapCertExpiresAt: null,
      configApplied: false,
      configValid: null,
      configLastCheckedAt: null,
      configValidationOutput: '',
      settings: buildDefaultRadiusSettings(hostname, realm),
      clients: [
        {
          id: 'client-mikrotik-main',
          name: 'mikrotik-core-gw',
          shortName: 'mikrotik-gw',
          ipaddr: '10.20.0.1',
          secret: generateRadiusSecret(28),
          secretMasked: '',
          hasSecret: true,
          vendor: 'mikrotik',
          purpose: 'both',
          requireMessageAuthenticator: true,
          limitProxyState: true,
          enabled: true,
          notes: 'Primary MikroTik RouterOS gateway for L2TP/IKEv2 VPN and corporate Wi-Fi.',
          createdAt: now,
          updatedAt: now,
        },
      ],
    };
    state.radiusState.clients[0].secretMasked = maskSecret(state.radiusState.clients[0].secret);
    store.save();
  }
  return state.radiusState;
}

export function isValidClientName(name: string): boolean {
  return /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(name);
}

export function isValidIpOrCidr(raw: string): boolean {
  const value = raw.trim();
  if (!value) return false;
  const slashIdx = value.indexOf('/');
  const host = slashIdx >= 0 ? value.slice(0, slashIdx) : value;
  const family = net.isIP(host);
  if (family === 0) return false;
  if (slashIdx >= 0) {
    const prefixStr = value.slice(slashIdx + 1);
    if (!/^\d{1,3}$/.test(prefixStr)) return false;
    const prefix = Number(prefixStr);
    const max = family === 4 ? 32 : 128;
    if (prefix < 0 || prefix > max) return false;
  }
  return true;
}

export function isValidRadiusSecret(secret: string): boolean {
  if (!secret || secret.length < 12 || secret.length > 128) return false;
  // Reject control chars, newlines, quotes, and backslashes that would corrupt clients.conf
  return !/[\r\n\0"'\\]/.test(secret);
}

export function isValidAdGroupName(group: string): boolean {
  if (!group) return true;
  if (group.length > 80) return false;
  return /^[a-zA-Z0-9 ._\\\-()+@]+$/.test(group) && !/[`$;|&<>"'\r\n]/.test(group);
}

export function isValidVendor(v: string): v is RadiusClientVendor {
  return v === 'mikrotik' || v === 'ubiquiti' || v === 'cisco' || v === 'pfsense' || v === 'generic';
}

export function isValidPurpose(p: string): p is RadiusClientPurpose {
  return p === 'vpn' || p === 'wifi' || p === 'both';
}

export function isValidCertHost(value: string): boolean {
  return /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,120}$/.test(value);
}

function escapeRadiusDoubleQuoted(val: string): string {
  return val.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n]/g, ' ');
}

export function inspectSmbConfNtlmAuth(rawConf: string): string | null {
  const lines = rawConf.split(/\r?\n/);
  let inGlobal = true;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const secMatch = line.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      inGlobal = secMatch[1].trim().toLowerCase() === 'global';
      continue;
    }
    if (!inGlobal) continue;
    const kv = line.match(/^ntlm\s+auth\s*=\s*(.+)$/i);
    if (kv) {
      return kv[1].trim().toLowerCase();
    }
  }
  return null;
}

export function mergeNtlmAuthIntoSmbConf(
  rawConf: string,
  policy: RadiusSettings['ntlmAuthPolicy']
): string {
  const lines = rawConf.split(/\r?\n/);
  const result: string[] = [];
  let inGlobal = false;
  let sawGlobal = false;
  let updated = false;
  const targetLine = `\tntlm auth = ${policy}`;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    const secMatch = trimmed.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      if (inGlobal && !updated) {
        result.push(targetLine);
        updated = true;
      }
      inGlobal = secMatch[1].trim().toLowerCase() === 'global';
      if (inGlobal) sawGlobal = true;
      result.push(rawLine);
      continue;
    }
    if (inGlobal && /^ntlm\s+auth\s*=/i.test(trimmed)) {
      if (!updated) {
        result.push(targetLine);
        updated = true;
      }
      continue;
    }
    result.push(rawLine);
  }

  if (!sawGlobal) {
    return `[global]\n${targetLine}\n\n${rawConf.trimEnd()}\n`;
  }
  if (inGlobal && !updated) {
    result.push(targetLine);
  }
  return `${result.join('\n').trimEnd()}\n`;
}

export function generateClientsConf(clients: RadiusClientWithSecret[], maskSecrets = false): string {
  const enabledClients = clients.filter((c) => c.enabled);
  const lines: string[] = [
    '# Managed by Samba & AD Console — DO NOT EDIT MANUALLY',
    '# Defines authorized RADIUS NAS clients (MikroTik RouterOS, APs, VPN gateways)',
    '',
  ];

  if (enabledClients.length === 0) {
    lines.push('# No enabled RADIUS clients configured yet.');
    lines.push('');
    return lines.join('\n');
  }

  for (const client of enabledClients) {
    const secretValue = maskSecrets ? maskSecret(client.secret) : client.secret;
    const nastype = client.vendor === 'cisco' ? 'cisco' : 'other';
    const noteClean = (client.notes || '').replace(/[\r\n]+/g, ' ').trim();
    lines.push(`# Vendor: ${client.vendor} | Purpose: ${client.purpose}${noteClean ? ` | ${noteClean}` : ''}`);
    lines.push(`client ${client.name} {`);
    lines.push(`\tipaddr = ${client.ipaddr}`);
    lines.push(`\tsecret = "${escapeRadiusDoubleQuoted(secretValue)}"`);
    lines.push(`\tshortname = ${client.shortName || client.name}`);
    lines.push(`\tnastype = ${nastype}`);
    lines.push(`\trequire_message_authenticator = ${client.requireMessageAuthenticator ? 'yes' : 'no'}`);
    lines.push(`\tlimit_proxy_state = ${client.limitProxyState ? 'yes' : 'no'}`);
    lines.push('}');
    lines.push('');
  }
  return lines.join('\n');
}

export function generateMschapModConf(workgroup: string, settings: RadiusSettings): string {
  const safeWg = (workgroup || 'WORKGROUP').replace(/[^a-zA-Z0-9_-]/g, '');
  const groupFlag = settings.allowedAdGroup.trim()
    ? ` --require-membership-of=${safeWg}\\\\${escapeRadiusDoubleQuoted(settings.allowedAdGroup.trim())}`
    : '';
  return [
    '# Managed by Samba & AD Console — FreeRADIUS MS-CHAPv2 via Samba ntlm_auth',
    'mschap {',
    '\tuse_mppe = yes',
    '\trequire_encryption = yes',
    '\trequire_strong = yes',
    '\twith_ntdomain_hack = yes',
    `\tntlm_auth = "/usr/bin/ntlm_auth --allow-mschapv2 --request-nt-key --username=%{%{Stripped-User-Name}:-%{mschap:User-Name}} --domain=%{%{mschap:NT-Domain}:-${safeWg}}${groupFlag} --challenge=%{mschap:Challenge:-00} --nt-response=%{mschap:NT-Response:-00}"`,
    '\tntlm_auth_timeout = 10',
    '\tpasschange {',
    '\t}',
    '}',
    '',
  ].join('\n');
}

export function generateNtlmAuthModConf(workgroup: string, settings: RadiusSettings): string {
  const safeWg = (workgroup || 'WORKGROUP').replace(/[^a-zA-Z0-9_-]/g, '');
  const groupFlag = settings.allowedAdGroup.trim()
    ? ` --require-membership-of=${safeWg}\\\\${escapeRadiusDoubleQuoted(settings.allowedAdGroup.trim())}`
    : '';
  return [
    '# Managed by Samba & AD Console — FreeRADIUS PAP via Samba ntlm_auth',
    'exec ntlm_auth {',
    '\twait = yes',
    `\tprogram = "/usr/bin/ntlm_auth --request-nt-key --domain=%{%{mschap:NT-Domain}:-${safeWg}}${groupFlag} --username=%{%{Stripped-User-Name}:-%{User-Name}} --password=%{User-Password}"`,
    '}',
    '',
  ].join('\n');
}

export function buildConfigPreview(
  workgroup: string,
  settings: RadiusSettings,
  clients: RadiusClientWithSecret[]
): RadiusConfigPreview {
  const paths = resolveRadiusPaths();
  return {
    clientsConfPath: paths.managedClientsFile,
    clientsConf: generateClientsConf(clients, true),
    mschapModPath: paths.mschapMod,
    mschapMod: generateMschapModConf(workgroup, settings),
    ntlmAuthModPath: paths.ntlmAuthMod,
    ntlmAuthMod: generateNtlmAuthModConf(workgroup, settings),
    smbConfSnippet: `[global]\n\tntlm auth = ${settings.ntlmAuthPolicy}`,
  };
}

export function buildMikrotikSnippet(params: {
  dcIp: string;
  secret: string;
  authPort: number;
  acctPort: number;
  purpose: RadiusClientPurpose;
  clientName: string;
}): string {
  const serviceList =
    params.purpose === 'vpn'
      ? 'ppp'
      : params.purpose === 'wifi'
        ? 'wireless'
        : 'ppp,wireless,login';
  const safeComment = params.clientName.replace(/[^a-zA-Z0-9._-]/g, '-');
  const lines = [
    '# MikroTik RouterOS v7 / v6 — Paste into Terminal (Winbox/SSH)',
    `/radius add address=${params.dcIp} secret="${escapeRadiusDoubleQuoted(params.secret)}" service=${serviceList} authentication-port=${params.authPort} accounting-port=${params.acctPort} timeout=3s comment="Samba-AD-${safeComment}"`,
    '/radius incoming set accept=yes port=3799',
  ];
  if (params.purpose === 'vpn' || params.purpose === 'both') {
    lines.push(
      '',
      '# Enable RADIUS for VPN (L2TP / SSTP / PPTP / PPPoE)',
      '/ppp aaa set use-radius=yes accounting=yes interim-update=5m',
      '/interface l2tp-server server set authentication=mschap2'
    );
  }
  if (params.purpose === 'wifi' || params.purpose === 'both') {
    lines.push(
      '',
      '# Wi-Fi WPA2/WPA3-Enterprise (802.1X EAP-PEAP / MSCHAPv2)',
      '/interface wireless security-profiles add name=corp-ad-eap mode=dynamic-keys authentication-types=wpa2-eap eap-methods=passthrough group-ciphers=aes-ccm unicast-ciphers=aes-ccm'
    );
  }
  return lines.join('\n');
}

export function runCommandSafe(
  command: string,
  args: string[],
  options?: { timeoutMs?: number; input?: string }
): Promise<{ exitCode: number; stdout: string; stderr: string; durationMs: number }> {
  const started = Date.now();
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let finished = false;
    let proc: ReturnType<typeof spawn>;

    try {
      proc = spawn(command, args, {
        shell: false,
        env: { ...process.env, LC_ALL: 'C', DEBIAN_FRONTEND: 'noninteractive' },
      });
    } catch (err) {
      resolve({
        exitCode: 127,
        stdout: '',
        stderr: err instanceof Error ? err.message : 'Unable to execute command.',
        durationMs: Date.now() - started,
      });
      return;
    }

    const timer = setTimeout(() => {
      if (!finished) {
        finished = true;
        try {
          proc.kill('SIGTERM');
        } catch {
          // ignore
        }
        resolve({
          exitCode: 124,
          stdout,
          stderr: `${stderr}\nCommand timed out after ${(options?.timeoutMs ?? 20_000) / 1000}s.`.trim(),
          durationMs: Date.now() - started,
        });
      }
    }, options?.timeoutMs ?? 20_000);

    proc.stdout?.on('data', (chunk) => {
      if (stdout.length < 128_000) stdout += chunk.toString('utf8');
    });
    proc.stderr?.on('data', (chunk) => {
      if (stderr.length < 128_000) stderr += chunk.toString('utf8');
    });
    proc.on('error', (err) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      resolve({
        exitCode: 127,
        stdout,
        stderr: err.message,
        durationMs: Date.now() - started,
      });
    });
    proc.on('close', (code) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      resolve({
        exitCode: code ?? 1,
        stdout,
        stderr,
        durationMs: Date.now() - started,
      });
    });

    if (options?.input !== undefined && proc.stdin) {
      proc.stdin.write(options.input);
      proc.stdin.end();
    }
  });
}

function buildReadinessChecks(report: {
  packagesInstalled: boolean;
  missingPackages: string[];
  freeradGroupMember: boolean;
  radiusUser: string;
  smbConfNtlmAuth: string | null;
  enableEapPeap: boolean;
  eapCertExists: boolean;
  configManagedExists: boolean;
  configValid: boolean | null;
  serviceActive: boolean;
  clientsCount: number;
}): RadiusReadinessCheck[] {
  const ntlmOk =
    report.smbConfNtlmAuth === 'mschapv2-and-ntlmv2-only' || report.smbConfNtlmAuth === 'yes';

  const checks: RadiusReadinessCheck[] = [
    {
      id: 'packages',
      label: 'FreeRADIUS & winbind packages',
      status: report.packagesInstalled ? 'ok' : 'error',
      detail: report.packagesInstalled
        ? 'Required RADIUS and Samba authentication packages are installed.'
        : `Missing package(s): ${report.missingPackages.join(', ')}.`,
      fixAction: report.packagesInstalled ? undefined : 'install_packages',
    },
    {
      id: 'winbind-group',
      label: `${report.radiusUser} in winbindd_priv group`,
      status: report.freeradGroupMember ? 'ok' : 'error',
      detail: report.freeradGroupMember
        ? `${report.radiusUser} can access the Samba winbindd privileged socket.`
        : `${report.radiusUser} must belong to winbindd_priv to run ntlm_auth.`,
      fixAction: report.freeradGroupMember ? undefined : 'fix_group',
    },
    {
      id: 'smb-ntlm-auth',
      label: 'smb.conf ntlm auth policy',
      status: ntlmOk ? 'ok' : 'warning',
      detail: ntlmOk
        ? `ntlm auth = ${report.smbConfNtlmAuth} (MS-CHAPv2 enabled for VPN & Wi-Fi).`
        : `Currently "${report.smbConfNtlmAuth || 'default (disabled)'}". Recommended: mschapv2-and-ntlmv2-only.`,
      fixAction: ntlmOk ? undefined : 'update_smb_conf',
    },
  ];

  if (report.enableEapPeap) {
    checks.push({
      id: 'eap-cert',
      label: 'EAP-PEAP TLS certificate',
      status: report.eapCertExists ? 'ok' : 'warning',
      detail: report.eapCertExists
        ? 'Server TLS certificate is ready for WPA2/WPA3-Enterprise Wi-Fi.'
        : 'Generate a TLS certificate for 802.1X Wi-Fi authentication.',
      fixAction: report.eapCertExists ? undefined : 'generate_cert',
    });
  }

  checks.push(
    {
      id: 'config',
      label: 'RADIUS client & AD auth config',
      status: report.configManagedExists && report.configValid !== false ? 'ok' : 'warning',
      detail: !report.configManagedExists
        ? 'Managed FreeRADIUS configuration has not been applied yet.'
        : report.configValid === false
          ? 'Configuration syntax check failed — review output and re-apply.'
          : `${report.clientsCount} client(s) configured and syntax check passed.`,
      fixAction: report.configManagedExists && report.configValid !== false ? undefined : 'apply_config',
    },
    {
      id: 'service',
      label: 'FreeRADIUS daemon status',
      status: report.serviceActive ? 'ok' : 'error',
      detail: report.serviceActive
        ? 'Service is active and accepting UDP 1812/1813 requests.'
        : 'Service is stopped. Start it after applying configuration.',
      fixAction: report.serviceActive ? undefined : 'start_service',
    }
  );

  return checks;
}

export async function inspectRadiusStatus(params: {
  store: StateStore;
  system: SystemStatus;
  rawSmbConf: string;
}): Promise<RadiusStatusReport> {
  const { store, system, rawSmbConf } = params;
  const rState = ensureRadiusState(store, system.hostname, system.realm);
  const paths = resolveRadiusPaths();
  const pm = system.mode === 'live' ? detectPackageManager() : 'apt';
  const installSpec = getRadiusInstallSpec(pm);
  const smbConfNtlmAuth = inspectSmbConfNtlmAuth(rawSmbConf);

  if (system.mode === 'simulator') {
    const missingPackages = rState.packagesInstalled ? [] : installSpec.packages;
    const checks = buildReadinessChecks({
      packagesInstalled: rState.packagesInstalled,
      missingPackages,
      freeradGroupMember: rState.freeradGroupMember,
      radiusUser: paths.radiusUser,
      smbConfNtlmAuth,
      enableEapPeap: rState.settings.enableEapPeap,
      eapCertExists: rState.eapCertExists,
      configManagedExists: rState.configApplied,
      configValid: rState.configValid,
      serviceActive: rState.serviceActive,
      clientsCount: rState.clients.filter((c) => c.enabled).length,
    });
    return {
      mode: 'simulator',
      role: system.role,
      hostname: system.hostname,
      realm: system.realm,
      workgroup: system.workgroup,
      packageManager: 'apt',
      installPackages: installSpec.packages,
      packagesInstalled: rState.packagesInstalled,
      missingPackages,
      serviceInstalled: rState.packagesInstalled,
      serviceActive: rState.serviceActive,
      serviceEnabled: rState.serviceEnabled,
      freeradGroupMember: rState.freeradGroupMember,
      freeradUser: paths.radiusUser,
      winbindSocketExists: true,
      smbConfNtlmAuth,
      eapCertExists: rState.eapCertExists,
      eapCertSubject: rState.eapCertSubject,
      eapCertExpiresAt: rState.eapCertExpiresAt,
      configManagedExists: rState.configApplied,
      configValid: rState.configValid,
      configLastCheckedAt: rState.configLastCheckedAt,
      configValidationOutput: rState.configValidationOutput,
      settings: rState.settings,
      clientsCount: rState.clients.length,
      checks,
    };
  }

  // Live host detection
  const missingPackages: string[] = [];
  if (pm === 'apt' || pm === 'apt-get') {
    for (const pkg of installSpec.packages) {
      const q = await runCommandSafe('dpkg-query', ['-W', '-f=${Status}', pkg], { timeoutMs: 4000 });
      if (q.exitCode !== 0 || !q.stdout.includes('install ok installed')) {
        missingPackages.push(pkg);
      }
    }
  } else if (pm === 'dnf' || pm === 'yum' || pm === 'zypper') {
    for (const pkg of installSpec.packages) {
      const q = await runCommandSafe('rpm', ['-q', pkg], { timeoutMs: 4000 });
      if (q.exitCode !== 0) missingPackages.push(pkg);
    }
  }
  const packagesInstalled = missingPackages.length === 0;

  const [activeRes, enabledRes, idRes] = await Promise.all([
    runCommandSafe('systemctl', ['is-active', paths.serviceName], { timeoutMs: 4000 }),
    runCommandSafe('systemctl', ['is-enabled', paths.serviceName], { timeoutMs: 4000 }),
    runCommandSafe('id', ['-Gn', paths.radiusUser], { timeoutMs: 4000 }),
  ]);

  const serviceActive = activeRes.exitCode === 0 && activeRes.stdout.trim() === 'active';
  const serviceEnabled = enabledRes.exitCode === 0 && enabledRes.stdout.trim() === 'enabled';
  const serviceInstalled = packagesInstalled || fs.existsSync(paths.baseDir);
  const freeradGroupMember =
    idRes.exitCode === 0 &&
    idRes.stdout
      .trim()
      .split(/\s+/)
      .includes('winbindd_priv');

  const winbindSocketExists = fs.existsSync(WINBINDD_PRIV_PATH);
  const eapCertExists = fs.existsSync(paths.certFile) && fs.existsSync(paths.keyFile);
  let eapCertSubject: string | null = null;
  let eapCertExpiresAt: string | null = null;
  if (eapCertExists) {
    const certInfo = await runCommandSafe(
      'openssl',
      ['x509', '-in', paths.certFile, '-noout', '-subject', '-enddate'],
      { timeoutMs: 4000 }
    );
    if (certInfo.exitCode === 0) {
      const subMatch = certInfo.stdout.match(/subject=(.+)/i);
      const endMatch = certInfo.stdout.match(/notAfter=(.+)/i);
      if (subMatch) eapCertSubject = subMatch[1].trim();
      if (endMatch) eapCertExpiresAt = endMatch[1].trim();
    }
  }

  const configManagedExists = fs.existsSync(paths.managedClientsFile);
  const checks = buildReadinessChecks({
    packagesInstalled,
    missingPackages,
    freeradGroupMember,
    radiusUser: paths.radiusUser,
    smbConfNtlmAuth,
    enableEapPeap: rState.settings.enableEapPeap,
    eapCertExists,
    configManagedExists,
    configValid: rState.configValid,
    serviceActive,
    clientsCount: rState.clients.filter((c) => c.enabled).length,
  });

  return {
    mode: 'live',
    role: system.role,
    hostname: system.hostname,
    realm: system.realm,
    workgroup: system.workgroup,
    packageManager: pm,
    installPackages: installSpec.packages,
    packagesInstalled,
    missingPackages,
    serviceInstalled,
    serviceActive,
    serviceEnabled,
    freeradGroupMember,
    freeradUser: paths.radiusUser,
    winbindSocketExists,
    smbConfNtlmAuth,
    eapCertExists,
    eapCertSubject,
    eapCertExpiresAt,
    configManagedExists,
    configValid: rState.configValid,
    configLastCheckedAt: rState.configLastCheckedAt,
    configValidationOutput: rState.configValidationOutput,
    settings: rState.settings,
    clientsCount: rState.clients.length,
    checks,
  };
}
