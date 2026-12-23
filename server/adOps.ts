import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import type {
  AdComputer,
  AdSiteInfo,
  AdSubnetInfo,
  DelegationAccountInfo,
  DomainBackupRecord,
  DomainPasswordSettings,
  DrsReplicationLink,
  FsmoRoleEntry,
  LocalSambaUser,
  PsoEntry,
} from '../src/types.ts';
import { resolveBinary } from './cli.ts';
import { formatCommandPreview } from './validation.ts';
import type { StateStore } from './store.ts';
import type { DnsToolCredentials } from './dns.ts';

const execFileAsync = promisify(execFile);

export const BACKUPS_DIR = path.resolve(process.cwd(), 'data', 'backups');

export function isValidComputerName(name: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9-]{0,14}$/.test(name.trim());
}

export function isValidSiteName(name: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(name.trim());
}

export function isValidCidr(cidr: string): boolean {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return false;
  const ip = parts[0];
  const prefix = Number(parts[1]);
  if (!Number.isInteger(prefix)) return false;
  const family = net.isIP(ip);
  if (family === 4) return prefix >= 0 && prefix <= 32;
  if (family === 6) return prefix >= 0 && prefix <= 128;
  return false;
}

export function isValidSpn(spn: string): boolean {
  const s = spn.trim();
  if (!s || s.length > 256 || s.startsWith('-') || /[\s\0\r\n]/.test(s)) return false;
  return /^[A-Za-z0-9._-]+\/[A-Za-z0-9._:-]+$/.test(s);
}

export function isValidPsoName(name: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9 _.-]{0,62}$/.test(name.trim());
}

export function isValidSamAccount(name: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9 ._$-]{0,63}$/.test(name.trim());
}

export function isValidBackupFilename(filename: string): boolean {
  return /^[A-Za-z0-9._-]+\.tar\.bz2$/.test(filename) && !filename.includes('..');
}

export function isValidDomainLevel(level: string): boolean {
  return ['2008_R2', '2012', '2012_R2', '2016'].includes(level.trim());
}

export interface AdExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  durationMs: number;
  command: string;
}

function buildAuthFileContent(creds: DnsToolCredentials): string {
  let username = creds.principal.trim();
  let domain = (creds.workgroup || '').trim();
  const slashIdx = username.indexOf('\\');
  if (slashIdx > 0) {
    domain = username.slice(0, slashIdx).trim();
    username = username.slice(slashIdx + 1).trim();
  }
  const lines = [`username=${username}`, `password=${creds.password}`];
  if (domain) lines.push(`domain=${domain}`);
  return `${lines.join('\n')}\n`;
}

export async function runSambaToolAuth(
  args: string[],
  creds?: DnsToolCredentials | null,
  options?: { timeoutMs?: number; appendAuth?: boolean }
): Promise<AdExecResult> {
  const binPath = resolveBinary('samba-tool');
  const shouldAuth = options?.appendAuth !== false;
  const previewArgs = shouldAuth ? [...args, creds ? '-A <session-auth>' : '-P'] : args;
  const command = formatCommandPreview('samba-tool', previewArgs, creds ? [creds.password] : []);
  const started = Date.now();
  if (!binPath) {
    return {
      exitCode: 127,
      stdout: '',
      stderr: 'Binary "samba-tool" not found on host.',
      durationMs: Date.now() - started,
      command,
    };
  }
  let authFile: string | null = null;
  try {
    const execArgs = [...args];
    if (shouldAuth) {
      if (creds && creds.principal && creds.password) {
        authFile = path.join(
          os.tmpdir(),
          `samba-console-ad-${process.pid}-${crypto.randomBytes(6).toString('hex')}.auth`
        );
        fs.writeFileSync(authFile, buildAuthFileContent(creds), { mode: 0o600 });
        execArgs.push(`--authentication-file=${authFile}`);
      } else {
        execArgs.push('-P');
      }
    }
    const result = await execFileAsync(binPath, execArgs, {
      shell: false,
      timeout: options?.timeoutMs ?? 30000,
      maxBuffer: 4 * 1024 * 1024,
      env: { ...process.env, LC_ALL: 'C', LANG: 'C' },
    });
    return {
      exitCode: 0,
      stdout: String(result.stdout || ''),
      stderr: String(result.stderr || ''),
      durationMs: Date.now() - started,
      command,
    };
  } catch (err: unknown) {
    const e = err as { code?: number; stdout?: string; stderr?: string; message?: string };
    return {
      exitCode: typeof e.code === 'number' ? e.code : 1,
      stdout: String(e.stdout || ''),
      stderr: String(e.stderr || e.message || 'samba-tool command failed'),
      durationMs: Date.now() - started,
      command,
    };
  } finally {
    if (authFile) {
      try {
        fs.unlinkSync(authFile);
      } catch {
        // ignore cleanup error
      }
    }
  }
}

export async function runAllowlistedBinary(
  binaryName: 'pdbedit' | 'smbpasswd' | 'timedatectl' | 'chronyc' | 'net',
  args: string[],
  timeoutMs = 20000
): Promise<AdExecResult> {
  const binPath = resolveBinary(binaryName);
  const command = formatCommandPreview(binaryName, args);
  const started = Date.now();
  if (!binPath) {
    return {
      exitCode: 127,
      stdout: '',
      stderr: `Binary "${binaryName}" not found on host.`,
      durationMs: Date.now() - started,
      command,
    };
  }
  try {
    const result = await execFileAsync(binPath, args, {
      shell: false,
      timeout: timeoutMs,
      maxBuffer: 2 * 1024 * 1024,
      env: { ...process.env, LC_ALL: 'C', LANG: 'C' },
    });
    return {
      exitCode: 0,
      stdout: String(result.stdout || ''),
      stderr: String(result.stderr || ''),
      durationMs: Date.now() - started,
      command,
    };
  } catch (err: unknown) {
    const e = err as { code?: number; stdout?: string; stderr?: string; message?: string };
    return {
      exitCode: typeof e.code === 'number' ? e.code : 1,
      stdout: String(e.stdout || ''),
      stderr: String(e.stderr || e.message || `${binaryName} failed`),
      durationMs: Date.now() - started,
      command,
    };
  }
}

export async function setLocalSambaPassword(username: string, password: string, create = false): Promise<AdExecResult> {
  const binPath = resolveBinary('smbpasswd');
  const args = create ? ['-s', '-a', username] : ['-s', username];
  const command = formatCommandPreview('smbpasswd', args);
  const started = Date.now();
  if (!binPath) {
    return {
      exitCode: 127,
      stdout: '',
      stderr: 'Binary "smbpasswd" not found on host.',
      durationMs: Date.now() - started,
      command,
    };
  }
  return new Promise<AdExecResult>((resolve) => {
    const child = spawn(binPath, args, {
      shell: false,
      env: { ...process.env, LC_ALL: 'C', LANG: 'C' },
    });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill('SIGTERM');
    }, 15000);
    child.stdout.on('data', (chunk) => {
      stdout += String(chunk);
    });
    child.stderr.on('data', (chunk) => {
      stderr += String(chunk);
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({
        exitCode: 1,
        stdout,
        stderr: err.message,
        durationMs: Date.now() - started,
        command,
      });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({
        exitCode: code ?? 1,
        stdout,
        stderr,
        durationMs: Date.now() - started,
        command,
      });
    });
    child.stdin.write(`${password}\n${password}\n`);
    child.stdin.end();
  });
}

// ---------------- Parsers ----------------

export function parseDrsShowRepl(stdout: string): DrsReplicationLink[] {
  const links: DrsReplicationLink[] = [];
  let direction: 'inbound' | 'outbound' | null = null;
  let currentNc = '';
  let currentPartner = '';
  let currentSite = '';
  let consecutiveFailures = 0;
  let lastAttemptAt: string | null = null;
  let lastSuccessAt: string | null = null;
  let lastError: string | undefined;

  const flush = () => {
    if (!direction || !currentNc || !currentPartner) return;
    links.push({
      direction,
      namingContext: currentNc,
      partner: currentPartner,
      site: currentSite || 'Default-First-Site-Name',
      lastAttemptAt,
      lastSuccessAt,
      consecutiveFailures,
      status: consecutiveFailures > 0 || Boolean(lastError) ? 'error' : 'ok',
      lastError,
    });
    currentPartner = '';
    currentSite = '';
    consecutiveFailures = 0;
    lastAttemptAt = null;
    lastSuccessAt = null;
    lastError = undefined;
  };

  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (/^====\s*INBOUND NEIGHBORS\s*====/i.test(line)) {
      flush();
      direction = 'inbound';
      currentNc = '';
      continue;
    }
    if (/^====\s*OUTBOUND NEIGHBORS\s*====/i.test(line)) {
      flush();
      direction = 'outbound';
      currentNc = '';
      continue;
    }
    if (/^====\s*KCC CONNECTION/i.test(line)) {
      flush();
      direction = null;
      continue;
    }
    if (!direction) continue;

    if (/^(DC=|CN=)/i.test(line) && !line.includes(' via ')) {
      flush();
      currentNc = line;
      continue;
    }
    const viaMatch = line.match(/^([^\\]+)\\([^\s]+)\s+via\s+RPC/i);
    if (viaMatch) {
      flush();
      currentSite = viaMatch[1].trim();
      currentPartner = viaMatch[2].trim();
      continue;
    }
    const attemptMatch = line.match(/^Last attempt @\s+(.+?)\s+(was successful|failed,\s*result\s*(.*))/i);
    if (attemptMatch) {
      lastAttemptAt = attemptMatch[1].trim();
      if (/failed/i.test(attemptMatch[2])) {
        lastError = (attemptMatch[3] || attemptMatch[2]).trim();
      }
      continue;
    }
    const failMatch = line.match(/^(\d+)\s+consecutive failure/i);
    if (failMatch) {
      consecutiveFailures = Number(failMatch[1]);
      continue;
    }
    const successMatch = line.match(/^Last success @\s+(.+)$/i);
    if (successMatch) {
      lastSuccessAt = successMatch[1].trim();
    }
  }
  flush();
  return links;
}

const FSMO_KEY_MAP: Array<{ match: RegExp; key: FsmoRoleEntry['key']; label: string }> = [
  { match: /^SchemaMasterRole/i, key: 'schema', label: 'Schema Master' },
  { match: /^InfrastructureMasterRole/i, key: 'infrastructure', label: 'Infrastructure Master' },
  { match: /^RidAllocationMasterRole/i, key: 'rid', label: 'RID Pool Manager' },
  { match: /^PdcEmulationMasterRole/i, key: 'pdc', label: 'PDC Emulator' },
  { match: /^DomainNamingMasterRole/i, key: 'naming', label: 'Domain Naming Master' },
  { match: /^DomainDnsZonesMasterRole/i, key: 'domaindns', label: 'Domain DNS Zones Master' },
  { match: /^ForestDnsZonesMasterRole/i, key: 'forestdns', label: 'Forest DNS Zones Master' },
];

export function parseFsmoShow(stdout: string, localHostname: string): FsmoRoleEntry[] {
  const hostLower = (localHostname || '').split('.')[0].toLowerCase();
  const roles: FsmoRoleEntry[] = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    const match = line.match(/^([A-Za-z]+Role)\s+owner:\s*(.+)$/i);
    if (!match) continue;
    const keyInfo = FSMO_KEY_MAP.find((m) => m.match.test(match[1]));
    if (!keyInfo) continue;
    const ownerDn = match[2].trim();
    const serverMatch = ownerDn.match(/CN=([^,]+),CN=Servers/i);
    const ownerHost = serverMatch ? serverMatch[1] : ownerDn.split(',')[0].replace(/^CN=/i, '');
    roles.push({
      key: keyInfo.key,
      label: keyInfo.label,
      ownerDn,
      ownerHost,
      isLocal: ownerHost.toLowerCase() === hostLower,
    });
  }
  return roles;
}

export function parsePasswordSettings(stdout: string): DomainPasswordSettings {
  const getNum = (pattern: RegExp, fallback: number): number => {
    const m = stdout.match(pattern);
    if (!m) return fallback;
    const n = Number(m[1]);
    return Number.isFinite(n) ? n : fallback;
  };
  const getOnOff = (pattern: RegExp): 'on' | 'off' => {
    const m = stdout.match(pattern);
    return m && m[1].toLowerCase() === 'on' ? 'on' : 'off';
  };
  return {
    complexity: getOnOff(/Password complexity:\s*(on|off)/i),
    storePlaintext: getOnOff(/Store plaintext passwords:\s*(on|off)/i),
    historyLength: getNum(/Password history length:\s*(\d+)/i, 24),
    minPwdLength: getNum(/Minimum password length:\s*(\d+)/i, 7),
    minPwdAgeDays: getNum(/Minimum password age \(days\):\s*(\d+)/i, 1),
    maxPwdAgeDays: getNum(/Maximum password age \(days\):\s*(\d+)/i, 42),
    accountLockoutDurationMins: getNum(/Account lockout duration \(mins\):\s*(\d+)/i, 30),
    accountLockoutThreshold: getNum(/Account lockout threshold \(attempts\):\s*(\d+)/i, 0),
    resetAccountLockoutMins: getNum(/Reset account lockout after \(mins\):\s*(\d+)/i, 30),
    rawOutput: stdout.trim(),
  };
}

export function parseLocalPdbeditList(stdout: string): LocalSambaUser[] {
  const users: LocalSambaUser[] = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || !line.includes(':')) continue;
    const parts = line.split(':');
    if (parts.length < 3) continue;
    const username = parts[0].trim();
    if (!username) continue;
    const uid = /^\d+$/.test(parts[1].trim()) ? Number(parts[1].trim()) : null;

    // pdbedit -Lw format: user:uid:LM_HASH:NT_HASH:[flags]:LCT-HEX:
    // Never retain hash fields (parts[2], parts[3]).
    const flagCandidate = parts.find((p, idx) => idx >= 2 && /^\[.*\]$/.test(p.trim()));
    const isHashFormat = parts.length >= 6 && Boolean(flagCandidate);
    const flags = flagCandidate ? flagCandidate.trim() : '[U]';
    const disabled = flags.includes('D');
    let passwordLastSet: string | null = null;
    if (isHashFormat) {
      const lct = parts.find((p) => p.trim().startsWith('LCT-'));
      if (lct) {
        const secs = parseInt(lct.trim().slice(4), 16);
        if (Number.isFinite(secs) && secs > 0) {
          passwordLastSet = new Date(secs * 1000).toISOString();
        }
      }
    }
    const fullName = isHashFormat ? '' : parts[2]?.trim() || '';
    users.push({
      username,
      uid,
      fullName,
      homeDir: '',
      enabled: !disabled,
      passwordLastSet,
      flags,
    });
  }
  return users.sort((a, b) => a.username.localeCompare(b.username));
}

export function parseDelegationOutput(account: string, stdout: string): DelegationAccountInfo {
  const anyService = /TRUSTED_FOR_DELEGATION|For any service:\s*True/i.test(stdout);
  const anyProtocol = /TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION|any protocol:\s*True/i.test(stdout);
  const services: string[] = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (/^[A-Za-z0-9._-]+\/[A-Za-z0-9._:-]+$/.test(line)) {
      services.push(line);
    }
  }
  return { account, anyService, anyProtocol, services, rawOutput: stdout.trim() };
}

const DOMAIN_LEVEL_RANK: Record<string, number> = {
  '2008_R2': 4,
  '2012': 5,
  '2012_R2': 6,
  '2016': 7,
};

export function compareDomainLevels(a: string, b: string): number | null {
  const ra = DOMAIN_LEVEL_RANK[a];
  const rb = DOMAIN_LEVEL_RANK[b];
  if (ra === undefined || rb === undefined) return null;
  return ra - rb;
}

export function cleanSambaError(raw: string, fallback = 'Command failed.'): string {
  const cleanedLines = String(raw || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => line.replace(/^\{"timestamp"\s*:\s*.*?\}\s*(?=ERROR:|WARNING:|INFO:|$)/i, '').trim())
    .filter((line) => line && !/^\{"timestamp"\s*:\s*.*"dsdbTransaction"/i.test(line));
  return cleanedLines.join(' ').trim() || fallback;
}

export function parseDomainLevelOutput(stdout: string): {
  domainLevel: string;
  forestLevel: string;
  lowestDcLevel: string;
} {
  const dMatch = stdout.match(/Domain function level:\s*\(?([A-Za-z0-9_ ()]+?)\)?$/im);
  const fMatch = stdout.match(/Forest function level:\s*\(?([A-Za-z0-9_ ()]+?)\)?$/im);
  const lMatch = stdout.match(/Lowest function level of a DC:\s*\(?([A-Za-z0-9_ ()]+?)\)?$/im);
  const norm = (raw: string | undefined) => {
    const s = (raw || '').toUpperCase();
    if (s.includes('2016')) return '2016';
    if (s.includes('2012 R2') || s.includes('2012_R2')) return '2012_R2';
    if (s.includes('2012')) return '2012';
    if (s.includes('2008 R2') || s.includes('2008_R2')) return '2008_R2';
    return raw?.trim() || '2008_R2';
  };
  return {
    domainLevel: norm(dMatch?.[1]),
    forestLevel: norm(fMatch?.[1]),
    lowestDcLevel: lMatch?.[1] ? norm(lMatch[1]) : 'Unknown',
  };
}

export async function probeLdapsCertificate(host: string, port = 636): Promise<{
  host: string;
  port: number;
  reachable: boolean;
  subject: string | null;
  issuer: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  error: string | null;
}> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (payload: {
      reachable: boolean;
      subject: string | null;
      issuer: string | null;
      validFrom: string | null;
      validTo: string | null;
      daysRemaining: number | null;
      error: string | null;
    }) => {
      if (settled) return;
      settled = true;
      resolve({ host, port, ...payload });
    };

    const socket = tls.connect(
      {
        host,
        port,
        servername: net.isIP(host) === 0 ? host : undefined,
        rejectUnauthorized: false,
        timeout: 4000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          socket.end();
          if (!cert || !cert.valid_to) {
            finish({
              reachable: true,
              subject: null,
              issuer: null,
              validFrom: null,
              validTo: null,
              daysRemaining: null,
              error: 'No certificate presented by LDAPS endpoint.',
            });
            return;
          }
          const validToMs = Date.parse(cert.valid_to);
          const daysRemaining = Number.isFinite(validToMs)
            ? Math.floor((validToMs - Date.now()) / 86_400_000)
            : null;
          const formatDn = (obj: Record<string, string | string[]> | undefined) => {
            if (!obj) return null;
            const cn = obj.CN;
            if (typeof cn === 'string') return cn;
            if (Array.isArray(cn) && cn.length > 0) return cn[0];
            return Object.entries(obj)
              .map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(',') : v}`)
              .join(', ');
          };
          finish({
            reachable: true,
            subject: formatDn(cert.subject as unknown as Record<string, string | string[]>),
            issuer: formatDn(cert.issuer as unknown as Record<string, string | string[]>),
            validFrom: cert.valid_from ? new Date(cert.valid_from).toISOString() : null,
            validTo: cert.valid_to ? new Date(cert.valid_to).toISOString() : null,
            daysRemaining,
            error: null,
          });
        } catch (err) {
          finish({
            reachable: false,
            subject: null,
            issuer: null,
            validFrom: null,
            validTo: null,
            daysRemaining: null,
            error: err instanceof Error ? err.message : 'TLS inspection failed',
          });
        }
      }
    );
    socket.on('timeout', () => {
      socket.destroy();
      finish({
        reachable: false,
        subject: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        error: `Connection timed out connecting to ${host}:${port}`,
      });
    });
    socket.on('error', (err) => {
      finish({
        reachable: false,
        subject: null,
        issuer: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        error: err.message,
      });
    });
  });
}

export async function probeClockStatus(): Promise<{
  synchronized: boolean;
  source: string;
  offsetMs: number | null;
  summary: string;
  rawOutput: string;
}> {
  const chrony = await runAllowlistedBinary('chronyc', ['tracking'], 5000);
  if (chrony.exitCode === 0 && chrony.stdout.trim()) {
    const refMatch = chrony.stdout.match(/Reference ID\s*:\s*[^\n(]*\(([^)]*)\)/i);
    const offsetMatch = chrony.stdout.match(/System time\s*:\s*([0-9.]+)\s+seconds\s+(slow|fast)/i);
    const offsetMs = offsetMatch
      ? Math.round(Number(offsetMatch[1]) * 1000 * (offsetMatch[2].toLowerCase() === 'slow' ? -1 : 1))
      : 0;
    const synced = !/Leap status\s*:\s*Not synchronised/i.test(chrony.stdout);
    return {
      synchronized: synced,
      source: refMatch?.[1]?.trim() || 'chronyd',
      offsetMs,
      summary: synced
        ? `Synchronized via chronyd (offset ${offsetMs}ms).`
        : 'chronyd reports clock is not synchronized.',
      rawOutput: chrony.stdout.trim(),
    };
  }

  const timedate = await runAllowlistedBinary('timedatectl', ['status'], 5000);
  if (timedate.exitCode === 0 && timedate.stdout.trim()) {
    const synced = /System clock synchronized:\s*yes/i.test(timedate.stdout);
    return {
      synchronized: synced,
      source: 'systemd-timesyncd',
      offsetMs: null,
      summary: synced
        ? 'System clock is synchronized (NTP active).'
        : 'System clock is NOT synchronized — Kerberos requires <= 5 min skew.',
      rawOutput: timedate.stdout.trim(),
    };
  }

  return {
    synchronized: false,
    source: 'unavailable',
    offsetMs: null,
    summary: 'Neither chronyc nor timedatectl is available on this host.',
    rawOutput: '',
  };
}

// ---------------- Simulator Seeders ----------------

export function ensureSimComputers(store: StateStore, realm: string | null, baseDn: string | null): AdComputer[] {
  const state = store.get();
  if (Array.isArray(state.simComputers) && state.simComputers.length > 0) {
    return state.simComputers;
  }
  const domain = (realm || 'corp.example.com').toLowerCase();
  const dnRoot = baseDn || `DC=${domain.split('.').join(',DC=')}`;
  const compContainer = `CN=Computers,${dnRoot}`;
  const dcOu = `OU=Domain Controllers,${dnRoot}`;
  const now = new Date();
  const hoursAgo = (h: number) => new Date(now.getTime() - h * 3600_000).toISOString();

  state.simComputers = [
    {
      name: 'DC1',
      samAccountName: 'DC1$',
      dn: `CN=DC1,${dcOu}`,
      ouDn: dcOu,
      dnsHostName: `dc1.${domain}`,
      operatingSystem: 'Samba AD DC',
      operatingSystemVersion: '4.19',
      description: 'Primary Domain Controller',
      enabled: true,
      lastLogon: hoursAgo(0.2),
      spns: [`HOST/dc1.${domain}`, `ldap/dc1.${domain}`, `GC/dc1.${domain}`],
    },
    {
      name: 'FILES01',
      samAccountName: 'FILES01$',
      dn: `CN=FILES01,${compContainer}`,
      ouDn: compContainer,
      dnsHostName: `files01.${domain}`,
      operatingSystem: 'Debian GNU/Linux',
      operatingSystemVersion: '12',
      description: 'Primary SMB file server',
      enabled: true,
      lastLogon: hoursAgo(1.5),
      spns: [`HOST/files01.${domain}`, `cifs/files01.${domain}`],
    },
    {
      name: 'WS-OPS-14',
      samAccountName: 'WS-OPS-14$',
      dn: `CN=WS-OPS-14,${compContainer}`,
      ouDn: compContainer,
      dnsHostName: `ws-ops-14.${domain}`,
      operatingSystem: 'Windows 11 Pro',
      operatingSystemVersion: '10.0 (22631)',
      description: 'Operations workstation',
      enabled: true,
      lastLogon: hoursAgo(3),
      spns: [`HOST/ws-ops-14.${domain}`],
    },
    {
      name: 'LAPTOP-OLD-02',
      samAccountName: 'LAPTOP-OLD-02$',
      dn: `CN=LAPTOP-OLD-02,${compContainer}`,
      ouDn: compContainer,
      dnsHostName: `laptop-old-02.${domain}`,
      operatingSystem: 'Windows 10 Pro',
      operatingSystemVersion: '10.0 (19045)',
      description: 'Retired loaner laptop',
      enabled: false,
      lastLogon: hoursAgo(24 * 62),
      spns: [],
    },
  ];
  store.save();
  return state.simComputers;
}

export function ensureSimSites(store: StateStore): { sites: AdSiteInfo[]; subnets: AdSubnetInfo[] } {
  const state = store.get();
  if (!Array.isArray(state.simSites) || state.simSites.length === 0) {
    state.simSites = [
      { name: 'Default-First-Site-Name', subnets: ['192.168.44.0/24'] },
      { name: 'Branch-West', subnets: ['10.20.8.0/24'] },
    ];
    state.simSubnets = [
      { cidr: '192.168.44.0/24', site: 'Default-First-Site-Name' },
      { cidr: '10.20.8.0/24', site: 'Branch-West' },
    ];
    store.save();
  }
  if (!Array.isArray(state.simSubnets)) state.simSubnets = [];
  return { sites: state.simSites, subnets: state.simSubnets };
}

export function ensureSimPasswordSettings(store: StateStore): DomainPasswordSettings {
  const state = store.get();
  if (!state.simPasswordSettings) {
    state.simPasswordSettings = {
      complexity: 'on',
      storePlaintext: 'off',
      historyLength: 24,
      minPwdLength: 10,
      minPwdAgeDays: 1,
      maxPwdAgeDays: 90,
      accountLockoutDurationMins: 30,
      accountLockoutThreshold: 5,
      resetAccountLockoutMins: 15,
    };
    store.save();
  }
  return state.simPasswordSettings;
}

export function ensureSimPsos(store: StateStore): PsoEntry[] {
  const state = store.get();
  if (!Array.isArray(state.simPsos)) {
    state.simPsos = [
      {
        name: 'Admins-Strong-Policy',
        precedence: 10,
        minPwdLength: 14,
        historyLength: 24,
        complexity: 'on',
        minPwdAgeDays: 1,
        maxPwdAgeDays: 60,
        accountLockoutThreshold: 3,
        accountLockoutDurationMins: 60,
        appliesTo: ['Domain Admins'],
      },
    ];
    store.save();
  }
  return state.simPsos;
}

export function ensureSimBackups(store: StateStore): DomainBackupRecord[] {
  const state = store.get();
  if (!Array.isArray(state.simBackups)) {
    state.simBackups = [
      {
        id: 'bkp-seed-1',
        filename: 'samba-backup-corp.example.com-2026-12-20.tar.bz2',
        type: 'online',
        sizeBytes: 18432000,
        createdAt: new Date(Date.now() - 2 * 86_400_000).toISOString(),
        createdBy: 'Administrator',
        mode: 'simulator',
        command: 'samba-tool domain backup online --targetdir=/app/data/backups',
        status: 'completed',
        notes: 'Scheduled pre-maintenance backup',
      },
    ];
    store.save();
  }
  return state.simBackups;
}

export function ensureSimLocalUsers(store: StateStore): LocalSambaUser[] {
  const state = store.get();
  if (!Array.isArray(state.simLocalUsers)) {
    state.simLocalUsers = [
      {
        username: 'shareuser',
        uid: 1001,
        fullName: 'Shared Folder User',
        homeDir: '/home/shareuser',
        enabled: true,
        passwordLastSet: new Date(Date.now() - 12 * 86_400_000).toISOString(),
        flags: '[U]',
      },
      {
        username: 'scanner',
        uid: 1002,
        fullName: 'Office Scanner',
        homeDir: '/home/scanner',
        enabled: true,
        passwordLastSet: new Date(Date.now() - 45 * 86_400_000).toISOString(),
        flags: '[U]',
      },
    ];
    store.save();
  }
  return state.simLocalUsers;
}

export function recordSmbConfRevision(
  store: StateStore,
  content: string,
  savedBy: string,
  reason: string
): void {
  const state = store.get();
  if (!Array.isArray(state.smbConfHistory)) {
    state.smbConfHistory = [];
  }
  // Skip duplicate consecutive snapshots
  if (state.smbConfHistory[0]?.content === content) return;
  state.smbConfHistory.unshift({
    id: `rev-${crypto.randomUUID().slice(0, 8)}`,
    savedAt: new Date().toISOString(),
    savedBy,
    reason,
    content,
    bytes: Buffer.byteLength(content, 'utf8'),
  });
  if (state.smbConfHistory.length > 20) {
    state.smbConfHistory = state.smbConfHistory.slice(0, 20);
  }
}

export function buildSimFsmoRoles(hostname: string, realm: string | null, baseDn: string | null): FsmoRoleEntry[] {
  const host = (hostname || 'dc1').split('.')[0].toUpperCase();
  const domain = (realm || 'corp.example.com').toLowerCase();
  const root = baseDn || `DC=${domain.split('.').join(',DC=')}`;
  const ntds = `CN=NTDS Settings,CN=${host},CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,${root}`;
  return [
    { key: 'schema', label: 'Schema Master', ownerDn: ntds, ownerHost: host, isLocal: true },
    { key: 'naming', label: 'Domain Naming Master', ownerDn: ntds, ownerHost: host, isLocal: true },
    { key: 'pdc', label: 'PDC Emulator', ownerDn: ntds, ownerHost: host, isLocal: true },
    { key: 'rid', label: 'RID Pool Manager', ownerDn: ntds, ownerHost: host, isLocal: true },
    { key: 'infrastructure', label: 'Infrastructure Master', ownerDn: ntds, ownerHost: host, isLocal: true },
    { key: 'domaindns', label: 'Domain DNS Zones Master', ownerDn: ntds, ownerHost: host, isLocal: true },
    { key: 'forestdns', label: 'Forest DNS Zones Master', ownerDn: ntds, ownerHost: host, isLocal: true },
  ];
}

export function listDiskBackups(): Array<{ filename: string; sizeBytes: number; createdAt: string }> {
  if (!fs.existsSync(BACKUPS_DIR)) return [];
  return fs
    .readdirSync(BACKUPS_DIR)
    .filter((f) => isValidBackupFilename(f))
    .map((filename) => {
      const stat = fs.statSync(path.join(BACKUPS_DIR, filename));
      return {
        filename,
        sizeBytes: stat.size,
        createdAt: stat.mtime.toISOString(),
      };
    })
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
}
