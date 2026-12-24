import crypto from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type {
  BinaryProbe,
  ConfigValidationResult,
  GpoContainerLinks,
  GpoObject,
  GpoSecurityAce,
  GpoSecurityPermission,
  GpoStatusMode,
  SambaRole,
  SmbLock,
  SmbSession,
} from '../src/types.ts';
import { detectConfigFromSmbConf, validateSmbConfLocally } from './smbConf.ts';
import { formatCommandPreview } from './validation.ts';

const execFileAsync = promisify(execFile);

export interface ExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  durationMs: number;
  command: string;
}

const KNOWN_BIN_PATHS: Record<string, string[]> = {
  'samba-tool': ['/usr/bin/samba-tool', '/usr/local/bin/samba-tool', '/usr/sbin/samba-tool'],
  samba_dnsupdate: [
    '/usr/sbin/samba_dnsupdate',
    '/usr/local/sbin/samba_dnsupdate',
    '/usr/bin/samba_dnsupdate',
    '/usr/local/bin/samba_dnsupdate',
  ],
  testparm: ['/usr/bin/testparm', '/usr/local/bin/testparm'],
  net: ['/usr/bin/net', '/usr/local/bin/net'],
  smbstatus: ['/usr/bin/smbstatus', '/usr/local/bin/smbstatus'],
  systemctl: ['/usr/bin/systemctl', '/bin/systemctl'],
  smbcontrol: ['/usr/bin/smbcontrol', '/usr/local/bin/smbcontrol'],
  wbinfo: ['/usr/bin/wbinfo', '/usr/local/bin/wbinfo'],
  getent: ['/usr/bin/getent', '/bin/getent'],
  ldbsearch: ['/usr/bin/ldbsearch', '/usr/local/bin/ldbsearch'],
  ldbmodify: ['/usr/bin/ldbmodify', '/usr/local/bin/ldbmodify'],
  ldapsearch: ['/usr/bin/ldapsearch', '/usr/local/bin/ldapsearch'],
  smbclient: ['/usr/bin/smbclient', '/usr/local/bin/smbclient'],
  smbpasswd: ['/usr/bin/smbpasswd', '/usr/local/bin/smbpasswd'],
  kpasswd: ['/usr/bin/kpasswd', '/usr/local/bin/kpasswd'],
  msiextract: ['/usr/bin/msiextract', '/usr/local/bin/msiextract'],
  '7z': ['/usr/bin/7z', '/usr/local/bin/7z'],
  dig: ['/usr/bin/dig', '/usr/local/bin/dig'],
  python3: ['/usr/bin/python3'],
  id: ['/usr/bin/id', '/bin/id'],
  chpasswd: ['/usr/sbin/chpasswd', '/sbin/chpasswd'],
  pdbedit: ['/usr/bin/pdbedit', '/usr/local/bin/pdbedit', '/usr/sbin/pdbedit'],
  timedatectl: ['/usr/bin/timedatectl', '/bin/timedatectl'],
  chronyc: ['/usr/bin/chronyc', '/usr/local/bin/chronyc'],
  lpstat: ['/usr/bin/lpstat', '/usr/local/bin/lpstat'],
  lpadmin: ['/usr/sbin/lpadmin', '/usr/local/sbin/lpadmin', '/usr/bin/lpadmin'],
  lp: ['/usr/bin/lp', '/usr/local/bin/lp'],
  lpq: ['/usr/bin/lpq', '/usr/local/bin/lpq'],
  lprm: ['/usr/bin/lprm', '/usr/local/bin/lprm'],
  cupsenable: ['/usr/sbin/cupsenable', '/usr/bin/cupsenable'],
  cupsdisable: ['/usr/sbin/cupsdisable', '/usr/bin/cupsdisable'],
  cupsaccept: ['/usr/sbin/cupsaccept', '/usr/bin/cupsaccept'],
  cupsreject: ['/usr/sbin/cupsreject', '/usr/bin/cupsreject'],
  rpcclient: ['/usr/bin/rpcclient', '/usr/local/bin/rpcclient'],
  'apt-get': ['/usr/bin/apt-get'],
  dnf: ['/usr/bin/dnf'],
  yum: ['/usr/bin/yum'],
  zypper: ['/usr/bin/zypper'],
};

const BINARY_CACHE_TTL_MS = 60_000;
const binaryPathCache = new Map<string, { path: string | null; expiresAt: number }>();
let binaryProbeCache: { smbConfPath: string; probe: BinaryProbe; expiresAt: number } | null = null;

export function clearBinaryProbeCache(): void {
  binaryPathCache.clear();
  binaryProbeCache = null;
}

export function resolveBinary(name: string): string | null {
  const now = Date.now();
  const cached = binaryPathCache.get(name);
  if (cached && cached.expiresAt > now) {
    return cached.path;
  }
  const candidates = KNOWN_BIN_PATHS[name] || [];
  let found: string | null = null;
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      found = candidate;
      break;
    }
  }
  binaryPathCache.set(name, { path: found, expiresAt: now + BINARY_CACHE_TTL_MS });
  return found;
}

export function probeHostBinaries(smbConfPath: string): BinaryProbe {
  const now = Date.now();
  if (binaryProbeCache && binaryProbeCache.smbConfPath === smbConfPath && binaryProbeCache.expiresAt > now) {
    return binaryProbeCache.probe;
  }
  const isRootProcess = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
  const probe: BinaryProbe = {
    sambaTool: resolveBinary('samba-tool') !== null,
    testparm: resolveBinary('testparm') !== null,
    net: resolveBinary('net') !== null,
    smbstatus: resolveBinary('smbstatus') !== null,
    systemctl: resolveBinary('systemctl') !== null,
    smbConfExists: fs.existsSync(smbConfPath),
    smbConfPath,
    isRootProcess,
  };
  binaryProbeCache = { smbConfPath, probe, expiresAt: now + BINARY_CACHE_TTL_MS };
  return probe;
}

export async function runSafeCommand(
  binaryName: string,
  args: string[],
  options?: { redactValues?: string[]; timeoutMs?: number }
): Promise<ExecResult> {
  const binPath = resolveBinary(binaryName);
  const command = formatCommandPreview(binaryName, args, options?.redactValues || []);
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
      timeout: options?.timeoutMs ?? 30000,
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
      stderr: String(e.stderr || e.message || 'Command failed'),
      durationMs: Date.now() - started,
      command,
    };
  }
}

export async function validateWithLiveTestparm(raw: string): Promise<ConfigValidationResult> {
  const tempFile = path.join(os.tmpdir(), `samba-console-test-${process.pid}-${Date.now()}.conf`);
  try {
    fs.writeFileSync(tempFile, raw, { mode: 0o600 });
    const res = await runSafeCommand('testparm', ['-s', tempFile], { timeoutMs: 10000 });
    const combinedStderr = res.stderr.trim();
    const issues = combinedStderr
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0 && !l.startsWith('Load smb config files') && !l.startsWith('Loaded services file'))
      .map((line) => ({
        level: /error|invalid|unknown parameter|failed/i.test(line) ? ('error' as const) : ('warning' as const),
        line: null,
        message: line.trim(),
      }));
    const role: SambaRole =
      res.exitCode === 0 ? detectConfigFromSmbConf(res.stdout || raw).role : detectConfigFromSmbConf(raw).role;
    return {
      valid: res.exitCode === 0,
      role,
      issues,
      normalized: res.stdout || '',
      command: `testparm -s /etc/samba/smb.conf`,
    };
  } catch {
    return validateSmbConfLocally(raw);
  } finally {
    try {
      if (fs.existsSync(tempFile)) fs.unlinkSync(tempFile);
    } catch {
      // ignore cleanup errors
    }
  }
}

export async function readLiveSmbSessions(): Promise<{ sessions: SmbSession[]; locks: SmbLock[] }> {
  const sessions: SmbSession[] = [];
  const locks: SmbLock[] = [];

  const [bRes, sRes, lRes] = await Promise.all([
    runSafeCommand('smbstatus', ['-b', '--numeric']),
    runSafeCommand('smbstatus', ['-S']),
    runSafeCommand('smbstatus', ['-L']),
  ]);

  const shareByPid = new Map<number, string[]>();
  if (sRes.exitCode === 0) {
    for (const line of sRes.stdout.split(/\r?\n/)) {
      const m = line.match(/^(\S+)\s+(\d+)\s+/);
      if (m) {
        const pid = Number(m[2]);
        const list = shareByPid.get(pid) || [];
        if (!list.includes(m[1])) list.push(m[1]);
        shareByPid.set(pid, list);
      }
    }
  }

  if (bRes.exitCode === 0) {
    for (const line of bRes.stdout.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!/^\d+\s+/.test(trimmed)) continue;
      const parts = trimmed.split(/\s+/);
      if (parts.length >= 6) {
        const pid = Number(parts[0]);
        sessions.push({
          pid,
          username: parts[1],
          group: parts[2],
          machine: parts[3],
          clientIp: parts[4].replace(/[()]/g, ''),
          protocol: parts[5] || 'SMB3_11',
          encryption: parts[6] || '-',
          signing: parts[7] || '-',
          shareNames: shareByPid.get(pid) || [],
          connectedAt: new Date().toISOString(),
        });
      }
    }
  }

  if (lRes.exitCode === 0) {
    let idx = 0;
    for (const line of lRes.stdout.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!/^\d+\s+/.test(trimmed)) continue;
      const parts = trimmed.split(/\s+/);
      if (parts.length >= 8) {
        locks.push({
          id: `lock-${parts[0]}-${idx++}`,
          pid: Number(parts[0]),
          username: parts[1],
          denyMode: parts[2],
          accessMode: parts[3],
          rwMode: parts[4],
          oplock: parts[5],
          share: parts[6],
          filePath: parts.slice(7, -5).join(' ') || parts[7],
          openedAt: parts.slice(-5).join(' '),
        });
      }
    }
  }

  return { sessions, locks };
}

export async function queryLiveServiceStatus(role: SambaRole) {
  const candidates =
    role === 'ad_dc'
      ? [{ name: 'samba-ad-dc', label: 'Samba AD DC', description: 'Active Directory domain services, KDC, LDAP, and DNS.' }]
      : [
          { name: 'smbd', label: 'SMB File Server (smbd)', description: 'Serves SMB2/SMB3 shares and file locking.' },
          { name: 'nmbd', label: 'NetBIOS Name Server (nmbd)', description: 'Legacy NetBIOS browsing and name resolution.' },
          { name: 'winbind', label: 'Winbind Daemon', description: 'Resolves AD domain users and groups for Unix.' },
        ];

  return Promise.all(
    candidates.map(async (svc) => {
      const [activeRes, enabledRes] = await Promise.all([
        runSafeCommand('systemctl', ['is-active', svc.name], { timeoutMs: 4000 }),
        runSafeCommand('systemctl', ['is-enabled', svc.name], { timeoutMs: 4000 }),
      ]);
      return {
        ...svc,
        active: activeRes.stdout.trim() === 'active',
        enabled: enabledRes.stdout.trim() === 'enabled',
      };
    })
  );
}

export interface LiveAdContext {
  role: SambaRole;
  realm: string | null;
  workgroup: string;
  baseDn: string | null;
}

const CACHE_TTL_MS = 20_000;
const liveCache = new Map<string, { expiresAt: number; data: unknown }>();

function getCached<T>(key: string): T | null {
  const hit = liveCache.get(key);
  if (!hit || hit.expiresAt < Date.now()) {
    liveCache.delete(key);
    return null;
  }
  return hit.data as T;
}

function setCached(key: string, data: unknown): void {
  liveCache.set(key, { expiresAt: Date.now() + CACHE_TTL_MS, data });
}

export function clearLiveAdCache(): void {
  liveCache.clear();
}

function parseLdifRecords(output: string): Array<Record<string, string[]>> {
  const unfolded: string[] = [];
  for (const rawLine of output.split(/\r?\n/)) {
    if (rawLine.startsWith(' ') && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += rawLine.slice(1);
    } else {
      unfolded.push(rawLine);
    }
  }

  const records: Array<Record<string, string[]>> = [];
  let current: Record<string, string[]> = {};
  for (const line of unfolded) {
    const trimmed = line.trim();
    if (!trimmed) {
      if (Object.keys(current).length > 0) {
        records.push(current);
        current = {};
      }
      continue;
    }
    if (trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^([A-Za-z][A-Za-z0-9;-]*)(::?)\s*(.*)$/);
    if (!match) continue;
    const key = match[1].toLowerCase();
    const isBase64 = match[2] === '::';
    const rawVal = match[3] || '';
    let value = rawVal;
    if (isBase64) {
      try {
        value = Buffer.from(rawVal, 'base64').toString('utf8');
      } catch {
        value = rawVal;
      }
    }
    if (!current[key]) current[key] = [];
    current[key].push(value);
  }
  if (Object.keys(current).length > 0) {
    records.push(current);
  }
  return records;
}

function parseDnParts(dn: string): { name: string; parentDn: string; isContainer: boolean } {
  let commaIdx = -1;
  for (let i = 0; i < dn.length; i++) {
    if (dn[i] === '\\') {
      i++;
      continue;
    }
    if (dn[i] === ',') {
      commaIdx = i;
      break;
    }
  }
  const firstPart = commaIdx >= 0 ? dn.slice(0, commaIdx) : dn;
  const parentDn = commaIdx >= 0 ? dn.slice(commaIdx + 1) : '';
  const eqIdx = firstPart.indexOf('=');
  const attr = eqIdx > 0 ? firstPart.slice(0, eqIdx).trim().toUpperCase() : '';
  const rawName = eqIdx > 0 ? firstPart.slice(eqIdx + 1).trim() : firstPart.trim();
  const name = rawName.replace(/\\([,+"\\<>;=])/g, '$1');
  return { name, parentDn, isContainer: attr !== 'OU' };
}

function splitDomainPrincipal(raw: string): { shortName: string; domainPrefix: string | null } {
  const trimmed = raw.trim();
  const slashIdx = trimmed.indexOf('\\');
  if (slashIdx >= 0) {
    return {
      domainPrefix: trimmed.slice(0, slashIdx).trim() || null,
      shortName: trimmed.slice(slashIdx + 1).trim(),
    };
  }
  return { domainPrefix: null, shortName: trimmed };
}

function parseNetAdsKeyValues(output: string): Array<Record<string, string>> {
  const records: Array<Record<string, string>> = [];
  let current: Record<string, string> = {};
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) {
      if (Object.keys(current).length > 0) {
        records.push(current);
        current = {};
      }
      continue;
    }
    if (/^(Got \d+ repl|Using short|Failed|WARNING:)/i.test(line)) continue;
    const colonIdx = line.indexOf(':');
    if (colonIdx > 0) {
      const key = line.slice(0, colonIdx).trim().toLowerCase();
      const val = line.slice(colonIdx + 1).trim();
      current[key] = val;
    }
  }
  if (Object.keys(current).length > 0) {
    records.push(current);
  }
  return records;
}

function parseNetAdsMultiValues(output: string): Array<Record<string, string[]>> {
  const records: Array<Record<string, string[]>> = [];
  let current: Record<string, string[]> = {};
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) {
      if (Object.keys(current).length > 0) {
        records.push(current);
        current = {};
      }
      continue;
    }
    if (/^(Got \d+ repl|Using short|Failed|WARNING:)/i.test(line)) continue;
    const colonIdx = line.indexOf(':');
    if (colonIdx > 0) {
      const key = line.slice(0, colonIdx).trim().toLowerCase();
      const val = line.slice(colonIdx + 1).trim();
      if (!current[key]) current[key] = [];
      current[key].push(val);
    }
  }
  if (Object.keys(current).length > 0) {
    records.push(current);
  }
  return records;
}

const BUILTIN_GROUP_NAMES = new Set([
  'administrators',
  'users',
  'guests',
  'print operators',
  'backup operators',
  'replicator',
  'remote desktop users',
  'network configuration operators',
  'performance monitor users',
  'performance log users',
  'distributed com users',
  'iis_iusrs',
  'cryptographic operators',
  'event log readers',
  'certificate service dcom access',
  'incoming forest trust builders',
  'windows authorization access group',
  'terminal server license servers',
  'account operators',
  'server operators',
  'pre-windows 2000 compatible access',
  'rds remote access servers',
  'rds endpoint servers',
  'rds management servers',
  'hyper-v administrators',
  'access control assistance operators',
  'remote management users',
  'storage replica administrators',
  'device owners',
  'system managed accounts group',
]);

const DEFAULT_AD_GROUP_NAMES = new Set([
  'domain admins',
  'domain users',
  'domain guests',
  'domain computers',
  'domain controllers',
  'enterprise admins',
  'schema admins',
  'group policy creator owners',
  'cert publishers',
  'ras and ias servers',
  'allowed rodc password replication group',
  'denied rodc password replication group',
  'read-only domain controllers',
  'enterprise read-only domain controllers',
  'cloneable domain controllers',
  'protected users',
  'dnsadmins',
  'dnsupdateproxy',
  'key admins',
  'enterprise key admins',
]);

const WELL_KNOWN_PRIMARY_GROUP_RIDS: Record<string, string> = {
  '512': 'Domain Admins',
  '513': 'Domain Users',
  '514': 'Domain Guests',
  '515': 'Domain Computers',
  '516': 'Domain Controllers',
  '521': 'Read-only Domain Controllers',
};

export function classifyAdGroupCategory(
  samAccountName: string,
  dn: string,
  options?: { isCriticalSystemObject?: boolean; builtInFlag?: boolean }
): import('../src/types.ts').AdGroupCategory {
  const lowerSam = samAccountName.trim().toLowerCase();
  const inBuiltinContainer = /(?:^|,)CN=Builtin,/i.test(dn || '');
  if (inBuiltinContainer || BUILTIN_GROUP_NAMES.has(lowerSam)) {
    return 'builtin';
  }
  if (DEFAULT_AD_GROUP_NAMES.has(lowerSam) || options?.isCriticalSystemObject) {
    return 'default';
  }
  if (options?.builtInFlag) {
    return 'builtin';
  }
  return 'custom';
}

function parseGroupTypeFlags(raw: string | undefined): {
  groupType: import('../src/types.ts').AdGroupType;
  groupScope: import('../src/types.ts').AdGroupScope;
} {
  if (!raw) return { groupType: 'security', groupScope: 'global' };
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) return { groupType: 'security', groupScope: 'global' };
  const unsigned = parsed >>> 0;
  const isSecurity = (unsigned & 0x80000000) !== 0;
  let groupScope: import('../src/types.ts').AdGroupScope = 'global';
  if ((unsigned & 0x00000004) !== 0) groupScope = 'domain_local';
  else if ((unsigned & 0x00000008) !== 0) groupScope = 'universal';
  else if ((unsigned & 0x00000002) !== 0) groupScope = 'global';
  return {
    groupType: isSecurity ? 'security' : 'distribution',
    groupScope,
  };
}

function extractSidRid(sid: string | undefined): string | null {
  if (!sid) return null;
  const trimmed = sid.trim();
  const match = trimmed.match(/^S-\d+(?:-\d+)+-(\d+)$/);
  return match ? match[1] : null;
}

function pushUniqueCi(list: string[], seen: Set<string>, value: string): void {
  const cleaned = value.trim();
  if (!cleaned) return;
  const key = cleaned.toLowerCase();
  if (seen.has(key)) return;
  seen.add(key);
  list.push(cleaned);
}

interface RawLiveDirectorySnapshot {
  userRecords: Map<string, Record<string, string[]>>;
  groupRecords: Map<string, Record<string, string[]>>;
  computerRecords: Map<string, { sam: string; dn: string; primaryGroupId: string }>;
  dnToSam: Map<string, string>;
  ridToGroupSam: Map<string, string>;
  rawUserNames: string[];
  rawGroupNames: string[];
}

async function fetchRawLiveDirectorySnapshot(ctx: LiveAdContext): Promise<RawLiveDirectorySnapshot> {
  const cacheKey = `dir-snapshot:${ctx.role}:${ctx.realm || ctx.workgroup}`;
  const cached = getCached<RawLiveDirectorySnapshot>(cacheKey);
  if (cached) return cached;

  const userRecords = new Map<string, Record<string, string[]>>();
  const groupRecords = new Map<string, Record<string, string[]>>();
  const computerRecords = new Map<string, { sam: string; dn: string; primaryGroupId: string }>();
  const dnToSam = new Map<string, string>();
  const ridToGroupSam = new Map<string, string>();

  const registerDn = (dn: string | undefined, sam: string | undefined) => {
    if (!dn || !sam) return;
    dnToSam.set(dn.trim().toLowerCase(), sam.trim());
  };

  if (ctx.role === 'ad_dc' && resolveBinary('ldbsearch')) {
    const [uRes, gRes, cRes] = await Promise.all([
      runSafeCommand(
        'ldbsearch',
        [
          '-H',
          '/var/lib/samba/private/sam.ldb',
          '(&(objectCategory=person)(objectClass=user)(!(sAMAccountName=krbtgt)))',
          'sAMAccountName',
          'userPrincipalName',
          'displayName',
          'givenName',
          'sn',
          'mail',
          'description',
          'title',
          'department',
          'company',
          'physicalDeliveryOfficeName',
          'telephoneNumber',
          'distinguishedName',
          'uidNumber',
          'gidNumber',
          'loginShell',
          'unixHomeDirectory',
          'userAccountControl',
          'memberOf',
          'primaryGroupID',
        ],
        { timeoutMs: 20000 }
      ),
      runSafeCommand(
        'ldbsearch',
        [
          '-H',
          '/var/lib/samba/private/sam.ldb',
          '(objectClass=group)',
          'sAMAccountName',
          'displayName',
          'description',
          'distinguishedName',
          'gidNumber',
          'member',
          'groupType',
          'objectSid',
          'isCriticalSystemObject',
        ],
        { timeoutMs: 20000 }
      ),
      runSafeCommand(
        'ldbsearch',
        [
          '-H',
          '/var/lib/samba/private/sam.ldb',
          '(objectClass=computer)',
          'sAMAccountName',
          'distinguishedName',
          'primaryGroupID',
        ],
        { timeoutMs: 15000 }
      ),
    ]);

    if (uRes.exitCode === 0) {
      for (const rec of parseLdifRecords(uRes.stdout)) {
        const sam = rec.samaccountname?.[0];
        if (!sam) continue;
        userRecords.set(sam.toLowerCase(), rec);
        registerDn(rec.distinguishedname?.[0] || rec.dn?.[0], sam);
      }
    }
    if (gRes.exitCode === 0) {
      for (const rec of parseLdifRecords(gRes.stdout)) {
        const sam = rec.samaccountname?.[0];
        if (!sam) continue;
        groupRecords.set(sam.toLowerCase(), rec);
        registerDn(rec.distinguishedname?.[0] || rec.dn?.[0], sam);
        const rid = extractSidRid(rec.objectsid?.[0]);
        if (rid) ridToGroupSam.set(rid, sam);
      }
    }
    if (cRes.exitCode === 0) {
      for (const rec of parseLdifRecords(cRes.stdout)) {
        const sam = rec.samaccountname?.[0];
        const dn = rec.distinguishedname?.[0] || rec.dn?.[0] || '';
        if (!sam) continue;
        computerRecords.set(sam.toLowerCase(), {
          sam,
          dn,
          primaryGroupId: rec.primarygroupid?.[0] || '',
        });
        registerDn(dn, sam);
      }
    }
  } else if (ctx.role === 'member' && resolveBinary('net')) {
    const [uRes, gRes, cRes] = await Promise.all([
      runSafeCommand(
        'net',
        [
          'ads',
          'search',
          '-P',
          '(&(objectCategory=person)(objectClass=user)(!(sAMAccountName=krbtgt)))',
          'sAMAccountName',
          'userPrincipalName',
          'displayName',
          'givenName',
          'sn',
          'mail',
          'description',
          'title',
          'department',
          'company',
          'distinguishedName',
          'userAccountControl',
          'memberOf',
          'primaryGroupID',
        ],
        { timeoutMs: 20000 }
      ),
      runSafeCommand(
        'net',
        [
          'ads',
          'search',
          '-P',
          '(objectClass=group)',
          'sAMAccountName',
          'displayName',
          'description',
          'distinguishedName',
          'gidNumber',
          'member',
          'groupType',
          'objectSid',
          'isCriticalSystemObject',
        ],
        { timeoutMs: 20000 }
      ),
      runSafeCommand(
        'net',
        [
          'ads',
          'search',
          '-P',
          '(objectClass=computer)',
          'sAMAccountName',
          'distinguishedName',
          'primaryGroupID',
        ],
        { timeoutMs: 15000 }
      ),
    ]);

    if (uRes.exitCode === 0 && uRes.stdout.trim()) {
      for (const rec of parseNetAdsMultiValues(uRes.stdout)) {
        const sam = rec.samaccountname?.[0];
        if (!sam) continue;
        userRecords.set(sam.toLowerCase(), rec);
        registerDn(rec.distinguishedname?.[0], sam);
      }
    }
    if (gRes.exitCode === 0 && gRes.stdout.trim()) {
      for (const rec of parseNetAdsMultiValues(gRes.stdout)) {
        const sam = rec.samaccountname?.[0];
        if (!sam) continue;
        groupRecords.set(sam.toLowerCase(), rec);
        registerDn(rec.distinguishedname?.[0], sam);
        const rid = extractSidRid(rec.objectsid?.[0]);
        if (rid) ridToGroupSam.set(rid, sam);
      }
    }
    if (cRes.exitCode === 0 && cRes.stdout.trim()) {
      for (const rec of parseNetAdsMultiValues(cRes.stdout)) {
        const sam = rec.samaccountname?.[0];
        const dn = rec.distinguishedname?.[0] || '';
        if (!sam) continue;
        computerRecords.set(sam.toLowerCase(), {
          sam,
          dn,
          primaryGroupId: rec.primarygroupid?.[0] || '',
        });
        registerDn(dn, sam);
      }
    }
  }

  let rawUserNames = Array.from(userRecords.values())
    .map((r) => r.samaccountname?.[0] || '')
    .filter(Boolean);
  if (rawUserNames.length === 0) {
    if (ctx.role === 'ad_dc' && resolveBinary('samba-tool')) {
      const res = await runSafeCommand('samba-tool', ['user', 'list'], { timeoutMs: 15000 });
      if (res.exitCode === 0) {
        rawUserNames = res.stdout
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l && l.toLowerCase() !== 'krbtgt');
      }
    } else if (ctx.role === 'member') {
      if (resolveBinary('net')) {
        const res = await runSafeCommand('net', ['ads', 'user', '-P'], { timeoutMs: 15000 });
        if (res.exitCode === 0) {
          rawUserNames = res.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        }
      }
      if (rawUserNames.length === 0 && resolveBinary('wbinfo')) {
        const res = await runSafeCommand('wbinfo', ['-u'], { timeoutMs: 15000 });
        if (res.exitCode === 0) {
          rawUserNames = res.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        }
      }
    }
  }

  let rawGroupNames = Array.from(groupRecords.values())
    .map((r) => r.samaccountname?.[0] || '')
    .filter(Boolean);
  if (rawGroupNames.length === 0) {
    if (ctx.role === 'ad_dc' && resolveBinary('samba-tool')) {
      const res = await runSafeCommand('samba-tool', ['group', 'list'], { timeoutMs: 15000 });
      if (res.exitCode === 0) {
        rawGroupNames = res.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      }
    } else if (ctx.role === 'member') {
      if (resolveBinary('net')) {
        const res = await runSafeCommand('net', ['ads', 'group', '-P'], { timeoutMs: 15000 });
        if (res.exitCode === 0) {
          rawGroupNames = res.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        }
      }
      if (rawGroupNames.length === 0 && resolveBinary('wbinfo')) {
        const res = await runSafeCommand('wbinfo', ['-g'], { timeoutMs: 15000 });
        if (res.exitCode === 0) {
          rawGroupNames = res.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        }
      }
    }
  }

  const snapshot: RawLiveDirectorySnapshot = {
    userRecords,
    groupRecords,
    computerRecords,
    dnToSam,
    ridToGroupSam,
    rawUserNames: Array.from(new Set(rawUserNames)),
    rawGroupNames: Array.from(new Set(rawGroupNames)),
  };
  setCached(cacheKey, snapshot);
  return snapshot;
}

export async function readLiveAdUsers(ctx: LiveAdContext): Promise<import('../src/types.ts').AdUser[]> {
  const cacheKey = `users:${ctx.role}:${ctx.realm || ctx.workgroup}`;
  const cached = getCached<import('../src/types.ts').AdUser[]>(cacheKey);
  if (cached) return cached;

  const realmLower = (ctx.realm || ctx.workgroup || 'local').toLowerCase();
  const baseDn = ctx.baseDn || `DC=${realmLower.split('.').join(',DC=')}`;
  const snapshot = await fetchRawLiveDirectorySnapshot(ctx);

  if (snapshot.rawUserNames.length === 0) return [];
  const uniqueNames = snapshot.rawUserNames;

  // Build reverse index from group `member` DNs -> list of group sAMAccountNames
  const reverseMemberOfByDn = new Map<string, string[]>();
  const reverseMemberOfBySam = new Map<string, string[]>();
  for (const rec of snapshot.groupRecords.values()) {
    const groupSam = rec.samaccountname?.[0];
    if (!groupSam) continue;
    for (const memberDn of rec.member || []) {
      const dnKey = memberDn.trim().toLowerCase();
      if (!dnKey) continue;
      const list = reverseMemberOfByDn.get(dnKey) || [];
      if (!list.some((g) => g.toLowerCase() === groupSam.toLowerCase())) list.push(groupSam);
      reverseMemberOfByDn.set(dnKey, list);

      const resolvedSam = snapshot.dnToSam.get(dnKey) || parseDnParts(memberDn).name;
      if (resolvedSam) {
        const samKey = resolvedSam.toLowerCase();
        const sList = reverseMemberOfBySam.get(samKey) || [];
        if (!sList.some((g) => g.toLowerCase() === groupSam.toLowerCase())) sList.push(groupSam);
        reverseMemberOfBySam.set(samKey, sList);
      }
    }
  }

  // Optionally enrich first 150 entries with POSIX attributes from getent passwd
  const passwdMap = new Map<string, { uid: string; gid: string; gecos: string; home: string; shell: string }>();
  if (resolveBinary('getent') && uniqueNames.length > 0) {
    const sample = uniqueNames.slice(0, 150);
    const res = await runSafeCommand('getent', ['passwd', ...sample], { timeoutMs: 10000 });
    if (res.exitCode === 0 || res.stdout.trim().length > 0) {
      for (const line of res.stdout.split(/\r?\n/)) {
        const parts = line.split(':');
        if (parts.length >= 7) {
          const entry = {
            uid: parts[2] || '',
            gid: parts[3] || '',
            gecos: parts[4] || '',
            home: parts[5] || '',
            shell: parts[6] || '',
          };
          passwdMap.set(parts[0].toLowerCase(), entry);
          const { shortName } = splitDomainPrincipal(parts[0]);
          passwdMap.set(shortName.toLowerCase(), entry);
        }
      }
    }
  }

  const users = uniqueNames.map((raw) => {
    const { shortName } = splitDomainPrincipal(raw);
    const rec = snapshot.userRecords.get(shortName.toLowerCase());
    const first = (key: string): string => rec?.[key]?.[0] || '';
    const posix = passwdMap.get(raw.toLowerCase()) || passwdMap.get(shortName.toLowerCase());
    const dn = first('distinguishedname') || first('dn') || `CN=${shortName},CN=Users,${baseDn}`;
    const { parentDn } = parseDnParts(dn);
    const ouDn = parentDn || `CN=Users,${baseDn}`;
    const uac = Number(first('useraccountcontrol') || '0');
    const disabledByUac = (uac & 0x0002) !== 0;
    const pwdNeverExpires = (uac & 0x10000) !== 0;
    const displayName =
      first('displayname') ||
      [first('givenname'), first('sn')].filter(Boolean).join(' ') ||
      (posix?.gecos || shortName).split(',')[0].trim() ||
      shortName;

    const primaryGroupId = first('primarygroupid') || '513';
    const primaryGroup =
      snapshot.ridToGroupSam.get(primaryGroupId) ||
      WELL_KNOWN_PRIMARY_GROUP_RIDS[primaryGroupId] ||
      'Domain Users';

    const memberOf: string[] = [];
    const seenGroups = new Set<string>();
    pushUniqueCi(memberOf, seenGroups, primaryGroup);
    for (const grpDn of rec?.memberof || []) {
      const resolved = snapshot.dnToSam.get(grpDn.trim().toLowerCase()) || parseDnParts(grpDn).name;
      if (resolved) pushUniqueCi(memberOf, seenGroups, resolved);
    }
    for (const grpName of reverseMemberOfByDn.get(dn.toLowerCase()) || []) {
      pushUniqueCi(memberOf, seenGroups, grpName);
    }
    for (const grpName of reverseMemberOfBySam.get(shortName.toLowerCase()) || []) {
      pushUniqueCi(memberOf, seenGroups, grpName);
    }
    memberOf.sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }));

    return {
      id: `live-user-${shortName.toLowerCase().replace(/[^a-z0-9_.-]/g, '-')}`,
      dn,
      samAccountName: shortName,
      userPrincipalName: first('userprincipalname') || `${shortName}@${realmLower}`,
      firstName: first('givenname'),
      lastName: first('sn'),
      displayName,
      email: first('mail'),
      description: first('description') || (ctx.role === 'member' ? 'Discovered via AD/winbind' : 'Active Directory user'),
      title: first('title'),
      department: first('department'),
      company: first('company') || ctx.workgroup,
      office: first('physicaldeliveryofficename'),
      telephoneNumber: first('telephonenumber'),
      mobile: '',
      streetAddress: '',
      city: '',
      state: '',
      postalCode: '',
      country: '',
      profilePath: '',
      scriptPath: '',
      homeDrive: '',
      homeDirectory: '',
      uidNumber: first('uidnumber') || posix?.uid || '',
      gidNumber: first('gidnumber') || posix?.gid || '',
      loginShell: first('loginshell') || posix?.shell || '',
      unixHomeDirectory: first('unixhomedirectory') || posix?.home || '',
      enabled: !disabledByUac,
      lockedOut: false,
      mustChangePassword: false,
      cannotChangePassword: false,
      passwordNeverExpires: pwdNeverExpires,
      accountExpires: '',
      ouDn,
      primaryGroup,
      memberOf,
      lastLogon: null,
      createdAt: '',
    };
  });

  setCached(cacheKey, users);
  return users;
}

export async function readLiveAdGroups(ctx: LiveAdContext): Promise<import('../src/types.ts').AdGroup[]> {
  const cacheKey = `groups:${ctx.role}:${ctx.realm || ctx.workgroup}`;
  const cached = getCached<import('../src/types.ts').AdGroup[]>(cacheKey);
  if (cached) return cached;

  const realmLower = (ctx.realm || ctx.workgroup || 'local').toLowerCase();
  const baseDn = ctx.baseDn || `DC=${realmLower.split('.').join(',DC=')}`;
  const snapshot = await fetchRawLiveDirectorySnapshot(ctx);

  if (snapshot.rawGroupNames.length === 0) return [];
  const uniqueNames = snapshot.rawGroupNames;

  // Build reverse index from user `memberOf` DNs -> list of user sAMAccountNames
  const reverseMembersByGroupDn = new Map<string, string[]>();
  const reverseMembersByGroupSam = new Map<string, string[]>();
  const primaryMembersByRid = new Map<string, string[]>();

  for (const rec of snapshot.userRecords.values()) {
    const userSam = rec.samaccountname?.[0];
    if (!userSam) continue;
    const pgId = rec.primarygroupid?.[0] || '';
    if (pgId) {
      const list = primaryMembersByRid.get(pgId) || [];
      if (!list.some((m) => m.toLowerCase() === userSam.toLowerCase())) list.push(userSam);
      primaryMembersByRid.set(pgId, list);
    }
    for (const grpDn of rec.memberof || []) {
      const dnKey = grpDn.trim().toLowerCase();
      if (!dnKey) continue;
      const list = reverseMembersByGroupDn.get(dnKey) || [];
      if (!list.some((m) => m.toLowerCase() === userSam.toLowerCase())) list.push(userSam);
      reverseMembersByGroupDn.set(dnKey, list);

      const resolvedGroupSam = snapshot.dnToSam.get(dnKey) || parseDnParts(grpDn).name;
      if (resolvedGroupSam) {
        const gKey = resolvedGroupSam.toLowerCase();
        const gList = reverseMembersByGroupSam.get(gKey) || [];
        if (!gList.some((m) => m.toLowerCase() === userSam.toLowerCase())) gList.push(userSam);
        reverseMembersByGroupSam.set(gKey, gList);
      }
    }
  }

  for (const comp of snapshot.computerRecords.values()) {
    if (!comp.primaryGroupId) continue;
    const list = primaryMembersByRid.get(comp.primaryGroupId) || [];
    if (!list.some((m) => m.toLowerCase() === comp.sam.toLowerCase())) list.push(comp.sam);
    primaryMembersByRid.set(comp.primaryGroupId, list);
  }

  const groupMap = new Map<string, { gid: string; members: string[] }>();
  if (resolveBinary('getent') && uniqueNames.length > 0) {
    const sample = uniqueNames.slice(0, 150);
    const res = await runSafeCommand('getent', ['group', ...sample], { timeoutMs: 10000 });
    if (res.exitCode === 0 || res.stdout.trim().length > 0) {
      for (const line of res.stdout.split(/\r?\n/)) {
        const parts = line.split(':');
        if (parts.length >= 4) {
          const entry = {
            gid: parts[2] || '',
            members: parts[3]
              ? parts[3].split(',').map((m) => splitDomainPrincipal(m).shortName).filter(Boolean)
              : [],
          };
          groupMap.set(parts[0].toLowerCase(), entry);
          const { shortName } = splitDomainPrincipal(parts[0]);
          groupMap.set(shortName.toLowerCase(), entry);
        }
      }
    }
  }

  const groups = uniqueNames.map((raw) => {
    const { shortName } = splitDomainPrincipal(raw);
    const rec = snapshot.groupRecords.get(shortName.toLowerCase());
    const first = (key: string): string => rec?.[key]?.[0] || '';
    const canonicalName = first('samaccountname') || shortName;
    const posix = groupMap.get(raw.toLowerCase()) || groupMap.get(shortName.toLowerCase());
    const dn = first('distinguishedname') || first('dn') || `CN=${canonicalName},CN=Users,${baseDn}`;
    const { parentDn } = parseDnParts(dn);
    const ouDn = parentDn || `CN=Users,${baseDn}`;
    const isCritical = first('iscriticalsystemobject').toLowerCase() === 'true';
    const category = classifyAdGroupCategory(canonicalName, dn, { isCriticalSystemObject: isCritical });
    const { groupType, groupScope } = parseGroupTypeFlags(first('grouptype'));

    const members: string[] = [];
    const seenMembers = new Set<string>();
    for (const memberDn of rec?.member || []) {
      const resolved = snapshot.dnToSam.get(memberDn.trim().toLowerCase()) || parseDnParts(memberDn).name;
      if (resolved) pushUniqueCi(members, seenMembers, resolved);
    }
    for (const m of reverseMembersByGroupDn.get(dn.toLowerCase()) || []) {
      pushUniqueCi(members, seenMembers, m);
    }
    for (const m of reverseMembersByGroupSam.get(canonicalName.toLowerCase()) || []) {
      pushUniqueCi(members, seenMembers, m);
    }
    const rid = extractSidRid(first('objectsid'));
    if (rid) {
      for (const m of primaryMembersByRid.get(rid) || []) {
        pushUniqueCi(members, seenMembers, m);
      }
    }
    for (const m of posix?.members || []) {
      pushUniqueCi(members, seenMembers, m);
    }
    members.sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }));

    return {
      id: `live-grp-${canonicalName.toLowerCase().replace(/[^a-z0-9_.-]/g, '-')}`,
      dn,
      samAccountName: canonicalName,
      displayName: first('displayname') || canonicalName,
      description: first('description') || (ctx.role === 'member' ? 'Discovered via AD/winbind' : 'Active Directory group'),
      groupType,
      groupScope,
      gidNumber: first('gidnumber') || posix?.gid || '',
      ouDn,
      members,
      builtIn: category !== 'custom',
      category,
      createdAt: '',
    };
  });

  setCached(cacheKey, groups);
  return groups;
}

export async function readLiveOus(ctx: LiveAdContext): Promise<import('../src/types.ts').OrganizationalUnit[]> {
  const cacheKey = `ous:${ctx.role}:${ctx.realm || ctx.workgroup}`;
  const cached = getCached<import('../src/types.ts').OrganizationalUnit[]>(cacheKey);
  if (cached) return cached;

  const baseDn = ctx.baseDn || '';
  const mapByDn = new Map<string, import('../src/types.ts').OrganizationalUnit>();

  const registerDn = (dnRaw: string, description = '') => {
    const dn = dnRaw.trim();
    if (!dn) return;
    const key = dn.toLowerCase();
    if (baseDn && key === baseDn.toLowerCase()) return;
    // Skip internal deep AD config/system subtrees that clutter the OU browser
    if (/\b(CN=System|CN=Program Data|CN=NTDS Quotas|CN=ForeignSecurityPrincipals|CN=LostAndFound|CN=Infrastructure|CN=Keys|CN=TPM Devices)\b/i.test(dn)) {
      return;
    }
    const { name, parentDn, isContainer } = parseDnParts(dn);
    if (!name || !parentDn) return;
    const existing = mapByDn.get(key);
    if (existing) {
      if (!existing.description && description) existing.description = description;
      return;
    }
    const builtInContainers = new Set([
      'domain controllers',
      'users',
      'computers',
      'builtin',
      'managed service accounts',
    ]);
    mapByDn.set(key, {
      id: `live-ou-${key.replace(/[^a-z0-9]/g, '-')}`,
      dn,
      name,
      parentDn,
      description,
      builtIn: isContainer || builtInContainers.has(name.toLowerCase()),
      isContainer,
      createdAt: '',
      objectCount: 0,
    });
  };

  // 1. On an AD Domain Controller, prefer local ldbsearch over sam.ldb
  if (ctx.role === 'ad_dc' && resolveBinary('ldbsearch')) {
    const res = await runSafeCommand(
      'ldbsearch',
      [
        '-H',
        '/var/lib/samba/private/sam.ldb',
        '(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain))',
        'distinguishedName',
        'description',
      ],
      { timeoutMs: 20000 }
    );
    if (res.exitCode === 0) {
      for (const rec of parseLdifRecords(res.stdout)) {
        const dn = rec.distinguishedname?.[0] || rec.dn?.[0];
        if (!dn) continue;
        const { parentDn, isContainer } = parseDnParts(dn);
        if (isContainer && baseDn && parentDn.toLowerCase() !== baseDn.toLowerCase()) continue;
        registerDn(dn, rec.description?.[0] || '');
      }
    }
  }

  // 2. On a domain-joined Member Server (or fallback), use `net ads search -P`
  if (mapByDn.size === 0 && resolveBinary('net')) {
    const ouRes = await runSafeCommand(
      'net',
      ['ads', 'search', '-P', '(objectClass=organizationalUnit)', 'distinguishedName', 'description'],
      { timeoutMs: 20000 }
    );
    if (ouRes.exitCode === 0 && ouRes.stdout.trim()) {
      for (const rec of parseNetAdsKeyValues(ouRes.stdout)) {
        if (rec.distinguishedname) registerDn(rec.distinguishedname, rec.description || '');
      }
    }
    const containerRes = await runSafeCommand(
      'net',
      ['ads', 'search', '-P', '(|(objectClass=container)(objectClass=builtinDomain))', 'distinguishedName', 'description'],
      { timeoutMs: 15000 }
    );
    if (containerRes.exitCode === 0 && containerRes.stdout.trim()) {
      for (const rec of parseNetAdsKeyValues(containerRes.stdout)) {
        if (!rec.distinguishedname) continue;
        const { parentDn } = parseDnParts(rec.distinguishedname);
        if (baseDn && parentDn.toLowerCase() === baseDn.toLowerCase()) {
          registerDn(rec.distinguishedname, rec.description || '');
        }
      }
    }
  }

  // 3. Fallback: ldapsearch with GSSAPI if installed and configured
  if (mapByDn.size === 0 && resolveBinary('ldapsearch') && baseDn) {
    const res = await runSafeCommand(
      'ldapsearch',
      ['-Y', 'GSSAPI', '-Q', '-LLL', '-b', baseDn, '(|(objectClass=organizationalUnit)(objectClass=container))', 'distinguishedName', 'description'],
      { timeoutMs: 15000 }
    );
    if (res.exitCode === 0 && res.stdout.trim()) {
      for (const rec of parseLdifRecords(res.stdout)) {
        const dn = rec.distinguishedname?.[0] || rec.dn?.[0];
        if (!dn) continue;
        const { parentDn, isContainer } = parseDnParts(dn);
        if (isContainer && parentDn.toLowerCase() !== baseDn.toLowerCase()) continue;
        registerDn(dn, rec.description?.[0] || '');
      }
    }
  }

  // 4. Fallback: samba-tool ou list (DC or remote)
  if (mapByDn.size === 0 && resolveBinary('samba-tool')) {
    const res = await runSafeCommand('samba-tool', ['ou', 'list', '--full-dn'], { timeoutMs: 15000 });
    const text = res.exitCode === 0 ? res.stdout : (await runSafeCommand('samba-tool', ['ou', 'list'], { timeoutMs: 15000 })).stdout;
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      const dn = line.toUpperCase().includes('DC=') || !baseDn ? line : `${line},${baseDn}`;
      if (dn.toUpperCase().startsWith('OU=')) {
        registerDn(dn, '');
      }
    }
  }

  // Ensure default Users container is present if AD is active
  if (baseDn && !mapByDn.has(`cn=users,${baseDn}`.toLowerCase())) {
    registerDn(`CN=Users,${baseDn}`, 'Default container for users and groups');
  }

  const list = Array.from(mapByDn.values()).sort((a, b) => a.dn.localeCompare(b.dn, undefined, { numeric: true }));
  setCached(cacheKey, list);
  return list;
}

export async function authenticateLiveAdUser(params: {
  username: string;
  password: string;
  workgroup: string;
}): Promise<{ ok: boolean; error?: string; winbindName: string }> {
  const qualified =
    params.username.includes('\\') || params.username.includes('@') || !params.workgroup
      ? params.username
      : `${params.workgroup}\\${params.username}`;

  if (!resolveBinary('wbinfo')) {
    return { ok: false, error: 'winbind (wbinfo) is not available on this host.', winbindName: qualified };
  }

  const res = await runSafeCommand('wbinfo', ['-a', `${qualified}%${params.password}`], {
    redactValues: [params.password],
    timeoutMs: 15000,
  });

  if (res.exitCode === 0 && /succeeded/i.test(res.stdout)) {
    return { ok: true, winbindName: qualified };
  }

  // Fallback to bare username if qualified failed
  if (qualified !== params.username) {
    const bareRes = await runSafeCommand('wbinfo', ['-a', `${params.username}%${params.password}`], {
      redactValues: [params.password],
      timeoutMs: 15000,
    });
    if (bareRes.exitCode === 0 && /succeeded/i.test(bareRes.stdout)) {
      return { ok: true, winbindName: params.username };
    }
  }

  return { ok: false, error: 'Invalid Active Directory credentials.', winbindName: qualified };
}

export async function readLiveAdUserGroups(username: string, workgroup: string): Promise<string[]> {
  const names = new Set<string>();
  const stripDomain = (raw: string): string => {
    const trimmed = raw.trim();
    const slash = trimmed.indexOf('\\');
    return slash >= 0 ? trimmed.slice(slash + 1).trim() : trimmed;
  };
  const candidates = Array.from(
    new Set([
      workgroup && !username.includes('\\') ? `${workgroup}\\${username}` : username,
      username,
    ])
  );

  if (resolveBinary('wbinfo')) {
    for (const candidate of candidates) {
      const res = await runSafeCommand('wbinfo', ['-r', candidate], { timeoutMs: 10000 });
      if (res.exitCode !== 0 || !res.stdout.trim()) continue;
      const gids = res.stdout
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => /^\d+$/.test(line))
        .slice(0, 128);
      for (const gid of gids) {
        const info = await runSafeCommand('wbinfo', ['--gid-info', gid], { timeoutMs: 5000 });
        if (info.exitCode === 0 && info.stdout.trim()) {
          const groupName = info.stdout.split(':')[0]?.trim();
          if (groupName) {
            names.add(stripDomain(groupName));
          }
        }
      }
      if (names.size > 0) break;
    }
  }

  // Fallback via getent/id
  if (names.size === 0 && resolveBinary('getent')) {
    for (const candidate of candidates) {
      const res = await runSafeCommand('wbinfo', ['--user-domgroups', candidate], { timeoutMs: 10000 });
      if (res.exitCode !== 0 || !res.stdout.trim()) continue;
      for (const sid of res.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, 128)) {
        const sidInfo = await runSafeCommand('wbinfo', ['-s', sid], { timeoutMs: 5000 });
        if (sidInfo.exitCode === 0 && sidInfo.stdout.trim()) {
          const cleaned = sidInfo.stdout.replace(/\s+\d+\s*$/, '').trim();
          if (cleaned) names.add(stripDomain(cleaned));
        }
      }
      if (names.size > 0) break;
    }
  }

  return Array.from(names).sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }));
}

export function resolveCaseInsensitivePathUnderRoot(rootDir: string, relativePath: string): string | null {
  const normalizedRel = relativePath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!normalizedRel || normalizedRel.includes('\0') || normalizedRel.split('/').some((seg) => seg === '..' || seg === '')) {
    return null;
  }
  const base = path.resolve(rootDir);
  const segments = normalizedRel.split('/');
  let current = base;
  let matchingOnDisk = fs.existsSync(base);

  for (const seg of segments) {
    if (matchingOnDisk) {
      try {
        const entries = fs.readdirSync(current, { withFileTypes: true });
        const exact = entries.find((e) => e.name === seg && !e.isSymbolicLink());
        const ci = exact || entries.find((e) => e.name.toLowerCase() === seg.toLowerCase() && !e.isSymbolicLink());
        if (ci) {
          current = path.join(current, ci.name);
        } else {
          matchingOnDisk = false;
          current = path.join(current, seg);
        }
      } catch {
        matchingOnDisk = false;
        current = path.join(current, seg);
      }
    } else {
      current = path.join(current, seg);
    }
  }

  const resolved = path.resolve(current);
  if (!resolved.startsWith(`${base}${path.sep}`)) return null;
  return resolved;
}

export function resolveLiveAdmxTargetDir(realm: string | null): string {
  const realmDir = resolveLiveSysvolRealmDir(realm);
  return resolveCaseInsensitivePathUnderRoot(realmDir, 'Policies/PolicyDefinitions')
    || path.join(realmDir, 'Policies', 'PolicyDefinitions');
}

export function resolveLiveSysvolRealmDir(realm: string | null): string {
  const safeRealm = (realm || 'domain.local').toLowerCase().replace(/[^a-z0-9.\-]/g, '');
  const sysvolRoot = '/var/lib/samba/sysvol';
  return resolveCaseInsensitivePathUnderRoot(sysvolRoot, safeRealm)
    || path.join(sysvolRoot, safeRealm);
}

export function safeJoinUnderRoot(rootDir: string, relativePath: string): string | null {
  const normalizedRel = relativePath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (!normalizedRel || normalizedRel.includes('\0') || normalizedRel.split('/').some((seg) => seg === '..' || seg === '')) {
    return null;
  }
  const base = path.resolve(rootDir);
  const full = path.resolve(base, normalizedRel);
  if (!full.startsWith(`${base}${path.sep}`)) return null;
  return full;
}

export async function extractMsiPackage(msiPath: string, outDir: string): Promise<{ ok: boolean; error?: string; command: string }> {
  fs.mkdirSync(outDir, { recursive: true });
  if (resolveBinary('msiextract')) {
    const res = await runSafeCommand('msiextract', ['-C', outDir, msiPath], { timeoutMs: 60000 });
    if (res.exitCode === 0) return { ok: true, command: res.command };
    return { ok: false, error: res.stderr || 'msiextract failed.', command: res.command };
  }
  if (resolveBinary('7z')) {
    const res = await runSafeCommand('7z', ['x', '-y', `-o${outDir}`, msiPath], { timeoutMs: 60000 });
    if (res.exitCode === 0) return { ok: true, command: res.command };
    return { ok: false, error: res.stderr || '7z extraction failed.', command: res.command };
  }
  return {
    ok: false,
    error: 'Neither msiextract (msitools) nor 7z (p7zip-full) is installed on this server.',
    command: 'msiextract / 7z',
  };
}

export function collectAdmxFiles(baseDir: string): Array<{ relativePath: string; fullPath: string; size: number; fileType: 'admx' | 'adml' }> {
  const found: Array<{ relativePath: string; fullPath: string; size: number; fileType: 'admx' | 'adml' }> = [];
  const walk = (dir: string) => {
    let entries: fs.Dirent[] = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const lower = entry.name.toLowerCase();
        if (lower.endsWith('.admx') || lower.endsWith('.adml')) {
          const relFromRoot = path.relative(baseDir, full).replace(/\\/g, '/');
          // Trim leading MSI wrapper path up to PolicyDefinitions/ if present
          const idx = relFromRoot.toLowerCase().indexOf('policydefinitions/');
          let normalized: string;
          if (idx >= 0) {
            normalized = relFromRoot.slice(idx + 'policydefinitions/'.length);
          } else if (lower.endsWith('.adml')) {
            const parts = relFromRoot.split('/').filter((s) => s && s !== '.' && s !== '..');
            normalized = parts.length >= 2 ? parts.slice(-2).join('/') : path.basename(full);
          } else {
            normalized = path.basename(full);
          }
          const safeParts = normalized.split('/').filter((s) => s && s !== '.' && s !== '..');
          const relativePath = safeParts.join('/');
          const stat = fs.statSync(full);
          found.push({
            relativePath,
            fullPath: full,
            size: stat.size,
            fileType: lower.endsWith('.admx') ? 'admx' : 'adml',
          });
        }
      }
    }
  };
  walk(baseDir);
  return found.sort((a, b) => a.relativePath.localeCompare(b.relativePath, undefined, { sensitivity: 'base' }));
}

export function listLiveSysvolFilesLocal(realm: string): Record<string, { size: number; mtime: string }> {
  const rootDir = resolveLiveSysvolRealmDir(realm);
  const result: Record<string, { size: number; mtime: string }> = {};
  const realmPrefix = realm.toLowerCase();
  const skipExt = /\.(tmp|lock|lck|swp)$/i;

  const walk = (dir: string) => {
    let entries: fs.Dirent[] = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink() || skipExt.test(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        try {
          const stat = fs.statSync(full);
          const rel = path.relative(rootDir, full).replace(/\\/g, '/');
          result[`${realmPrefix}/${rel}`] = {
            size: stat.size,
            mtime: stat.mtime.toISOString(),
          };
        } catch {
          // ignore unreadable transient files
        }
      }
    }
  };
  walk(rootDir);
  return result;
}

export async function listLiveSysvolFilesRemote(
  peerHost: string,
  realm: string
): Promise<{ ok: boolean; files: Record<string, { size: number; mtime: string }>; error?: string; command: string }> {
  const realmLower = realm.toLowerCase();
  const args = [`//${peerHost}/sysvol`, '--use-kerberos=required', '-D', realmLower, '-c', 'recurse; ls'];
  const fallbackArgs = [`//${peerHost}/sysvol`, '-P', '-D', realmLower, '-c', 'recurse; ls'];
  let res = await runSafeCommand('smbclient', args, { timeoutMs: 30000 });
  if (res.exitCode !== 0) {
    res = await runSafeCommand('smbclient', fallbackArgs, { timeoutMs: 30000 });
  }
  if (res.exitCode !== 0) {
    return { ok: false, files: {}, error: res.stderr || 'Failed to list remote SYSVOL share over SMB.', command: res.command };
  }

  const files: Record<string, { size: number; mtime: string }> = {};
  let currentDir = realmLower;
  for (const rawLine of res.stdout.split(/\r?\n/)) {
    const dirMatch = rawLine.match(/^\\(.*)$/);
    if (dirMatch) {
      currentDir = dirMatch[1].replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
      continue;
    }
    const fileMatch = rawLine.match(/^\s+(.+?)\s+([AHRSND]*)\s+(\d+)\s+([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s*$/);
    if (!fileMatch) continue;
    const name = fileMatch[1].trim();
    const attrs = fileMatch[2];
    const size = Number(fileMatch[3]);
    const dateStr = fileMatch[4];
    if (name === '.' || name === '..' || attrs.includes('D')) continue;
    if (/\.(tmp|lock|lck|swp)$/i.test(name)) continue;
    const parsedDate = new Date(dateStr);
    const relPath = currentDir ? `${currentDir}/${name}` : name;
    files[relPath] = {
      size: Number.isFinite(size) ? size : 0,
      mtime: Number.isNaN(parsedDate.getTime()) ? new Date().toISOString() : parsedDate.toISOString(),
    };
  }
  return { ok: true, files, command: res.command };
}

export async function transferLiveSysvolFile(params: {
  direction: 'push' | 'pull';
  peerHost: string;
  realm: string;
  relativePath: string;
}): Promise<{ ok: boolean; error?: string; command: string; durationMs: number }> {
  const sysvolRoot = '/var/lib/samba/sysvol';
  const localPath = safeJoinUnderRoot(sysvolRoot, params.relativePath);
  if (!localPath) {
    return { ok: false, error: 'Rejected invalid SYSVOL relative path.', command: 'smbclient', durationMs: 0 };
  }
  const winRel = params.relativePath.replace(/\//g, '\\').replace(/^\\+/, '');
  if (params.direction === 'pull') {
    fs.mkdirSync(path.dirname(localPath), { recursive: true });
  }
  const cmd = params.direction === 'pull' ? `get "${winRel}" "${localPath}"` : `put "${localPath}" "${winRel}"`;
  const args = [`//${params.peerHost}/sysvol`, '--use-kerberos=required', '-c', cmd];
  let res = await runSafeCommand('smbclient', args, { timeoutMs: 30000 });
  if (res.exitCode !== 0) {
    res = await runSafeCommand('smbclient', [`//${params.peerHost}/sysvol`, '-P', '-c', cmd], { timeoutMs: 30000 });
  }
  return {
    ok: res.exitCode === 0,
    error: res.exitCode === 0 ? undefined : res.stderr || 'SMB file transfer failed.',
    command: res.command,
    durationMs: res.durationMs,
  };
}

export async function runLiveSysvolReset(): Promise<ExecResult> {
  return runSafeCommand('samba-tool', ['ntacl', 'sysvolreset'], { timeoutMs: 60000 });
}

export async function listLivePeerDcs(
  ctx: LiveAdContext,
  localHostname: string
): Promise<Array<{ hostname: string; fqdn: string; ip: string; site: string; isLocal: boolean }>> {
  const realmLower = (ctx.realm || '').toLowerCase();
  const map = new Map<string, { hostname: string; fqdn: string; ip: string; site: string; isLocal: boolean }>();
  const localLower = localHostname.toLowerCase().split('.')[0];

  if (realmLower && resolveBinary('dig')) {
    const srv = await runSafeCommand('dig', ['+short', 'SRV', `_ldap._tcp.dc._msdcs.${realmLower}`], { timeoutMs: 8000 });
    if (srv.exitCode === 0 && srv.stdout.trim()) {
      for (const line of srv.stdout.split(/\r?\n/)) {
        const parts = line.trim().split(/\s+/);
        if (parts.length < 4) continue;
        const fqdn = parts[3].replace(/\.$/, '').toLowerCase();
        if (!fqdn) continue;
        const short = fqdn.split('.')[0];
        let ip = '';
        const aRes = await runSafeCommand('dig', ['+short', 'A', fqdn], { timeoutMs: 5000 });
        if (aRes.exitCode === 0) {
          ip = aRes.stdout.split(/\r?\n/).map((l) => l.trim()).find((l) => /^\d+\.\d+\.\d+\.\d+$/.test(l)) || '';
        }
        map.set(fqdn, {
          hostname: short,
          fqdn,
          ip: ip || '-',
          site: 'Default-First-Site-Name',
          isLocal: short === localLower,
        });
      }
    }
  }

  if (ctx.role === 'ad_dc' && resolveBinary('ldbsearch')) {
    const res = await runSafeCommand(
      'ldbsearch',
      ['-H', '/var/lib/samba/private/sam.ldb', '(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))', 'name', 'dNSHostName'],
      { timeoutMs: 12000 }
    );
    if (res.exitCode === 0) {
      for (const rec of parseLdifRecords(res.stdout)) {
        const fqdn = (rec.dnshostname?.[0] || '').toLowerCase();
        const short = (rec.name?.[0] || fqdn.split('.')[0] || '').toLowerCase();
        if (!short) continue;
        const key = fqdn || `${short}.${realmLower}`;
        if (!map.has(key)) {
          map.set(key, {
            hostname: short,
            fqdn: key,
            ip: '-',
            site: 'Default-First-Site-Name',
            isLocal: short === localLower,
          });
        }
      }
    }
  }

  return Array.from(map.values()).sort((a, b) => a.fqdn.localeCompare(b.fqdn, undefined, { sensitivity: 'base' }));
}

export async function discoverLivePeersFromAdDns(
  ctx: LiveAdContext,
  localHostname: string
): Promise<Array<{ host: string; name: string; roleHint: SambaRole | null; realmHint: string | null }>> {
  const results = new Map<string, { host: string; name: string; roleHint: SambaRole | null; realmHint: string | null }>();
  const localLower = localHostname.toLowerCase().split('.')[0];
  const dcs = await listLivePeerDcs(ctx, localHostname);
  for (const dc of dcs) {
    if (dc.isLocal) continue;
    results.set(dc.fqdn.toLowerCase(), {
      host: dc.fqdn,
      name: dc.hostname.toUpperCase(),
      roleHint: 'ad_dc',
      realmHint: ctx.realm,
    });
  }

  if (ctx.role === 'ad_dc' && resolveBinary('ldbsearch')) {
    const res = await runSafeCommand(
      'ldbsearch',
      ['-H', '/var/lib/samba/private/sam.ldb', '(objectClass=computer)', 'name', 'dNSHostName', 'operatingSystem'],
      { timeoutMs: 12000 }
    );
    if (res.exitCode === 0) {
      for (const rec of parseLdifRecords(res.stdout)) {
        const fqdn = (rec.dnshostname?.[0] || '').toLowerCase();
        const osName = (rec.operatingsystem?.[0] || '').toLowerCase();
        if (!fqdn) continue;
        const short = fqdn.split('.')[0];
        if (short === localLower || results.has(fqdn)) continue;
        if (osName.includes('linux') || osName.includes('ubuntu') || osName.includes('samba') || osName.includes('unix')) {
          results.set(fqdn, {
            host: fqdn,
            name: short.toUpperCase(),
            roleHint: 'member',
            realmHint: ctx.realm,
          });
        }
      }
    }
  } else if (ctx.role === 'member' && resolveBinary('net')) {
    const res = await runSafeCommand(
      'net',
      ['ads', 'search', '-P', '(objectClass=computer)', 'name', 'dNSHostName', 'operatingSystem'],
      { timeoutMs: 15000 }
    );
    if (res.exitCode === 0) {
      for (const rec of parseNetAdsKeyValues(res.stdout)) {
        const fqdn = (rec.dnshostname || '').toLowerCase();
        const osName = (rec.operatingsystem || '').toLowerCase();
        if (!fqdn) continue;
        const short = fqdn.split('.')[0];
        if (short === localLower || results.has(fqdn)) continue;
        if (osName.includes('linux') || osName.includes('ubuntu') || osName.includes('samba') || osName.includes('unix')) {
          results.set(fqdn, {
            host: fqdn,
            name: short.toUpperCase(),
            roleHint: 'member',
            realmHint: ctx.realm,
          });
        }
      }
    }
  }

  return Array.from(results.values()).sort((a, b) => a.host.localeCompare(b.host, undefined, { sensitivity: 'base' }));
}

export async function changeLiveAdPassword(params: {
  username: string;
  currentPassword: string;
  newPassword: string;
  workgroup: string;
  realm: string | null;
}): Promise<{ ok: boolean; error?: string; command: string }> {
  const { spawn } = await import('node:child_process');
  const kpasswdBin = resolveBinary('kpasswd');
  const smbpasswdBin = resolveBinary('smbpasswd');
  const principal = params.realm ? `${params.username}@${params.realm.toUpperCase()}` : params.username;

  if (kpasswdBin) {
    const ok = await new Promise<{ ok: boolean; stderr: string }>((resolve) => {
      const child = spawn(kpasswdBin, [principal], { shell: false });
      let stderr = '';
      child.stderr.on('data', (d) => {
        stderr += String(d);
      });
      child.stdin.write(`${params.currentPassword}\n${params.newPassword}\n${params.newPassword}\n`);
      child.stdin.end();
      const timer = setTimeout(() => {
        child.kill('SIGTERM');
        resolve({ ok: false, stderr: 'kpasswd timed out.' });
      }, 15000);
      child.on('close', (code) => {
        clearTimeout(timer);
        resolve({ ok: code === 0, stderr });
      });
      child.on('error', (err) => {
        clearTimeout(timer);
        resolve({ ok: false, stderr: err.message });
      });
    });
    if (ok.ok) return { ok: true, command: `kpasswd ${principal}` };
    if (!smbpasswdBin) {
      return { ok: false, error: ok.stderr.trim() || 'Password change failed.', command: `kpasswd ${principal}` };
    }
  }

  if (smbpasswdBin) {
    const res = await new Promise<{ ok: boolean; stderr: string }>((resolve) => {
      const child = spawn(smbpasswdBin, ['-s', '-U', params.username], { shell: false });
      let stderr = '';
      child.stderr.on('data', (d) => {
        stderr += String(d);
      });
      child.stdin.write(`${params.currentPassword}\n${params.newPassword}\n${params.newPassword}\n`);
      child.stdin.end();
      const timer = setTimeout(() => {
        child.kill('SIGTERM');
        resolve({ ok: false, stderr: 'smbpasswd timed out.' });
      }, 15000);
      child.on('close', (code) => {
        clearTimeout(timer);
        resolve({ ok: code === 0, stderr });
      });
      child.on('error', (err) => {
        clearTimeout(timer);
        resolve({ ok: false, stderr: err.message });
      });
    });
    return {
      ok: res.ok,
      error: res.ok ? undefined : res.stderr.trim() || 'Password change failed.',
      command: `smbpasswd -s -U ${params.username}`,
    };
  }

  return {
    ok: false,
    error: 'Neither kpasswd nor smbpasswd is installed on this host.',
    command: `kpasswd ${principal}`,
  };
}

// ---------- Group Policy (GPO) live helpers ----------

const SAM_LDB_PATH = '/var/lib/samba/private/sam.ldb';
const APPLY_GPO_RIGHT_GUID = 'edacfd8f-ffb3-11d1-b41d-00a0c968f939';

const WELL_KNOWN_SDDL_PRINCIPALS: Record<string, string> = {
  DA: 'Domain Admins',
  EA: 'Enterprise Admins',
  SA: 'Schema Admins',
  SY: 'SYSTEM',
  AU: 'Authenticated Users',
  DU: 'Domain Users',
  DC: 'Domain Computers',
  DD: 'Domain Controllers',
  ED: 'ENTERPRISE DOMAIN CONTROLLERS',
  PA: 'Group Policy Creator Owners',
  BA: 'Administrators',
  WD: 'Everyone',
  RO: 'Enterprise Read-only Domain Controllers',
  CA: 'Cert Publishers',
};

const PRINCIPAL_TO_SDDL_ALIAS: Record<string, string> = {
  'domain admins': 'DA',
  'enterprise admins': 'EA',
  'schema admins': 'SA',
  system: 'SY',
  'authenticated users': 'AU',
  'domain users': 'DU',
  'domain computers': 'DC',
  'domain controllers': 'DD',
  'enterprise domain controllers': 'ED',
  'group policy creator owners': 'PA',
  administrators: 'BA',
  everyone: 'WD',
};

export function flagsToGpoStatus(flags: number): GpoStatusMode {
  const masked = flags & 3;
  if (masked === 1) return 'user_disabled';
  if (masked === 2) return 'computer_disabled';
  if (masked === 3) return 'all_disabled';
  return 'enabled';
}

export function gpoStatusToFlags(status: GpoStatusMode): number {
  if (status === 'user_disabled') return 1;
  if (status === 'computer_disabled') return 2;
  if (status === 'all_disabled') return 3;
  return 0;
}

function parseGeneralizedTime(raw: string | undefined): string {
  if (!raw) return new Date().toISOString();
  const m = raw.trim().match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})/);
  if (!m) return raw.trim();
  return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}.000Z`;
}

export interface RawGpLinkItem {
  gpoDn: string;
  gpoGuid: string;
  flags: number;
  enforced: boolean;
  enabled: boolean;
}

export function parseGpLink(raw: string | undefined): RawGpLinkItem[] {
  if (!raw || !raw.trim()) return [];
  const matches: RawGpLinkItem[] = [];
  const re = /\[LDAP:\/\/([^;\]]+);(\d+)\]/gi;
  let match: RegExpExecArray | null;
  while ((match = re.exec(raw)) !== null) {
    const gpoDn = match[1].trim();
    const flags = Number(match[2]) || 0;
    const guidMatch = gpoDn.match(/cn=(\{[0-9A-Fa-f\-]{36}\})/i);
    if (!guidMatch) continue;
    matches.push({
      gpoDn,
      gpoGuid: guidMatch[1].toUpperCase(),
      flags,
      enforced: (flags & 2) !== 0,
      enabled: (flags & 1) === 0,
    });
  }
  // MS-GPOL evaluates gPLink right-to-left: rightmost entry is precedence order 1
  return matches.reverse();
}

export function formatGpLink(orderedLinks: Array<{ gpoGuid: string; enforced: boolean; enabled: boolean }>, baseDn: string): string {
  if (orderedLinks.length === 0) return '';
  // Reverse back so order 1 sits rightmost per MS-GPOL specification
  return [...orderedLinks]
    .reverse()
    .map((l) => {
      const guid = l.gpoGuid.toUpperCase();
      const flags = (l.enabled ? 0 : 1) | (l.enforced ? 2 : 0);
      return `[LDAP://CN=${guid},CN=Policies,CN=System,${baseDn};${flags}]`;
    })
    .join('');
}

function containerDisplayName(dn: string, realm: string | null): string {
  if (/^DC=/i.test(dn)) {
    return (realm || dn.split(',').map((p) => p.replace(/^DC=/i, '')).join('.')).toLowerCase();
  }
  const first = dn.split(',')[0] || dn;
  return first.replace(/^(OU|CN)=/i, '');
}

function parseSddlAces(sddl: string, sidNameMap: Map<string, string>): GpoSecurityAce[] {
  const daclIdx = sddl.indexOf('D:');
  if (daclIdx < 0) return [];
  const afterDacl = sddl.slice(daclIdx + 2);
  const saclIdx = afterDacl.indexOf('S:');
  const daclStr = saclIdx >= 0 ? afterDacl.slice(0, saclIdx) : afterDacl;
  const aceRe = /\(([^)]+)\)/g;
  const byPrincipal = new Map<string, {
    principal: string;
    principalType: GpoSecurityAce['principalType'];
    sid: string;
    allowGa: boolean;
    allowWrite: boolean;
    allowRead: boolean;
    allowApply: boolean;
    denyApply: boolean;
    inherited: boolean;
  }>();

  let m: RegExpExecArray | null;
  while ((m = aceRe.exec(daclStr)) !== null) {
    const parts = m[1].split(';');
    if (parts.length < 6) continue;
    const [aceType, aceFlags, rights, objectGuid, , trustee] = parts;
    if (!trustee) continue;
    const t = trustee.trim();
    const upperT = t.toUpperCase();
    const resolved = WELL_KNOWN_SDDL_PRINCIPALS[upperT] || sidNameMap.get(t) || t;
    const principalType: GpoSecurityAce['principalType'] = WELL_KNOWN_SDDL_PRINCIPALS[upperT]
      ? 'well_known'
      : 'group';

    const existing = byPrincipal.get(t) || {
      principal: resolved,
      principalType,
      sid: t,
      allowGa: false,
      allowWrite: false,
      allowRead: false,
      allowApply: false,
      denyApply: false,
      inherited: (aceFlags || '').includes('ID'),
    };
    const r = (rights || '').toUpperCase();
    const g = (objectGuid || '').toLowerCase();
    const isApplyGuid = g === APPLY_GPO_RIGHT_GUID;

    if (aceType === 'A' || aceType === 'OA') {
      if (r.includes('GA') || r.includes('WD') || r.includes('WO')) existing.allowGa = true;
      if (r.includes('WP') || r.includes('GW') || r.includes('SD') || r.includes('CC')) existing.allowWrite = true;
      if (r.includes('RP') || r.includes('LC') || r.includes('LO') || r.includes('GR')) existing.allowRead = true;
      if (r.includes('CR') && (isApplyGuid || !g)) existing.allowApply = true;
    } else if (aceType === 'D' || aceType === 'OD') {
      if (r.includes('CR') && (isApplyGuid || !g)) existing.denyApply = true;
    }
    byPrincipal.set(t, existing);
  }

  const aces: GpoSecurityAce[] = [];
  for (const entry of byPrincipal.values()) {
    let permission: GpoSecurityPermission | null = null;
    if (entry.denyApply) permission = 'deny_apply';
    else if (entry.allowGa) permission = 'edit_delete';
    else if (entry.allowWrite) permission = 'edit';
    else if (entry.allowApply) permission = 'apply_group_policy';
    else if (entry.allowRead) permission = 'read';
    if (!permission) continue;
    aces.push({
      id: `ace-${crypto.createHash('sha1').update(entry.sid).digest('hex').slice(0, 10)}`,
      principal: entry.principal,
      principalType: entry.principalType,
      sid: entry.sid,
      permission,
      inherited: entry.inherited,
    });
  }
  return aces.sort((a, b) => a.principal.localeCompare(b.principal, undefined, { sensitivity: 'base' }));
}

export async function resolveSidForPrincipal(principal: string, workgroup: string): Promise<string | null> {
  const cleaned = principal.trim();
  const alias = PRINCIPAL_TO_SDDL_ALIAS[cleaned.toLowerCase()];
  if (alias) return alias;
  if (/^S-\d+-\d+(-\d+)+$/i.test(cleaned)) return cleaned;
  if (resolveBinary('wbinfo')) {
    const candidates = workgroup && !cleaned.includes('\\')
      ? [`${workgroup}\\${cleaned}`, cleaned]
      : [cleaned];
    for (const candidate of candidates) {
      const res = await runSafeCommand('wbinfo', ['-n', candidate], { timeoutMs: 8000 });
      if (res.exitCode === 0 && res.stdout.trim()) {
        const sid = res.stdout.trim().split(/\s+/)[0];
        if (/^S-\d+-\d+(-\d+)+$/i.test(sid)) return sid;
      }
    }
  }
  return null;
}

export async function applyLdifModify(ldifContent: string): Promise<ExecResult> {
  const tmpFile = path.join(os.tmpdir(), `samba-gpo-${crypto.randomUUID()}.ldif`);
  fs.writeFileSync(tmpFile, ldifContent, { mode: 0o600 });
  try {
    return await runSafeCommand('ldbmodify', ['-H', SAM_LDB_PATH, tmpFile], { timeoutMs: 15000 });
  } finally {
    try {
      fs.unlinkSync(tmpFile);
    } catch {
      // ignore cleanup error
    }
  }
}

export async function readLiveGpos(ctx: LiveAdContext): Promise<{
  gpos: GpoObject[];
  containers: GpoContainerLinks[];
}> {
  if (ctx.role !== 'ad_dc' || !resolveBinary('ldbsearch')) {
    return { gpos: [], containers: [] };
  }
  const realmLower = (ctx.realm || ctx.workgroup || 'domain.local').toLowerCase();
  const baseDn = ctx.baseDn || `DC=${realmLower.split('.').join(',DC=')}`;

  const [gpoRes, containerRes] = await Promise.all([
    runSafeCommand(
      'ldbsearch',
      [
        '-H',
        SAM_LDB_PATH,
        '(objectClass=groupPolicyContainer)',
        'cn',
        'displayName',
        'description',
        'flags',
        'versionNumber',
        'gPCFileSysPath',
        'gPCWQLFilter',
        'whenCreated',
        'whenChanged',
        'distinguishedName',
      ],
      { timeoutMs: 15000 }
    ),
    runSafeCommand(
      'ldbsearch',
      [
        '-H',
        SAM_LDB_PATH,
        '(|(objectClass=domainDNS)(objectClass=organizationalUnit))',
        'distinguishedName',
        'name',
        'gPLink',
        'gPOptions',
      ],
      { timeoutMs: 15000 }
    ),
  ]);

  const gpoMap = new Map<string, GpoObject>();
  if (gpoRes.exitCode === 0) {
    for (const rec of parseLdifRecords(gpoRes.stdout)) {
      const guid = (rec.cn?.[0] || '').trim().toUpperCase();
      if (!guid) continue;
      const dn = rec.distinguishedname?.[0] || `CN=${guid},CN=Policies,CN=System,${baseDn}`;
      const flags = Number(rec.flags?.[0] || 0);
      const versionNumber = Number(rec.versionnumber?.[0] || 0);
      const userVersion = (versionNumber >>> 16) & 0xffff;
      const computerVersion = versionNumber & 0xffff;
      const upperGuid = guid.toUpperCase();
      const builtIn =
        upperGuid === '{31B2F340-016D-11D2-945F-00C04FB984F9}' ||
        upperGuid === '{6AC1786C-016F-11D2-945F-00C04FB984F9}';
      gpoMap.set(upperGuid, {
        id: upperGuid,
        dn,
        displayName: rec.displayname?.[0] || upperGuid,
        description: rec.description?.[0] || '',
        status: flagsToGpoStatus(flags),
        flags,
        userVersion,
        computerVersion,
        gpcFileSysPath: rec.gpcfilesyspath?.[0] || `\\\\${realmLower}\\SysVol\\${realmLower}\\Policies\\${upperGuid}`,
        wmiFilter: rec.gpcwqlfilter?.[0] || '',
        createdAt: parseGeneralizedTime(rec.whencreated?.[0]),
        modifiedAt: parseGeneralizedTime(rec.whenchanged?.[0]),
        builtIn,
        links: [],
        security: [],
      });
    }
  }

  const containers: GpoContainerLinks[] = [];
  if (containerRes.exitCode === 0) {
    for (const rec of parseLdifRecords(containerRes.stdout)) {
      const dn = rec.distinguishedname?.[0] || '';
      if (!dn) continue;
      const isDomainRoot = dn.toLowerCase() === baseDn.toLowerCase();
      const gpOptions = Number(rec.gpoptions?.[0] || 0);
      const rawLinks = parseGpLink(rec.gplink?.[0]);
      const linksList: GpoContainerLinks['links'] = [];

      rawLinks.forEach((lk, idx) => {
        const order = idx + 1;
        const gpoObj = gpoMap.get(lk.gpoGuid);
        linksList.push({
          gpoId: lk.gpoGuid,
          gpoDisplayName: gpoObj?.displayName || lk.gpoGuid,
          enforced: lk.enforced,
          enabled: lk.enabled,
          order,
        });
        if (gpoObj) {
          gpoObj.links.push({
            containerDn: dn,
            containerName: containerDisplayName(dn, ctx.realm),
            isDomainRoot,
            enforced: lk.enforced,
            enabled: lk.enabled,
            order,
          });
        }
      });

      containers.push({
        containerDn: dn,
        containerName: containerDisplayName(dn, ctx.realm),
        isDomainRoot,
        blockInheritance: (gpOptions & 1) !== 0,
        links: linksList,
      });
    }
  }

  // Read DACL SDDL for each GPO (bounded concurrency)
  const sidNameMap = new Map<string, string>();
  const resolveSidCached = async (sid: string): Promise<void> => {
    if (sidNameMap.has(sid) || !/^S-\d+-\d+(-\d+)+$/i.test(sid) || !resolveBinary('wbinfo')) return;
    const res = await runSafeCommand('wbinfo', ['-s', sid], { timeoutMs: 5000 });
    if (res.exitCode === 0 && res.stdout.trim()) {
      const cleaned = res.stdout.replace(/\s+\d+\s*$/, '').trim();
      const shortName = cleaned.includes('\\') ? cleaned.split('\\').slice(1).join('\\') : cleaned;
      sidNameMap.set(sid, shortName || cleaned);
    }
  };

  if (resolveBinary('samba-tool')) {
    const gpoList = Array.from(gpoMap.values()).slice(0, 150);
    for (const gpo of gpoList) {
      const aclRes = await runSafeCommand('samba-tool', ['dsacl', 'get', `--objectdn=${gpo.dn}`], { timeoutMs: 8000 });
      if (aclRes.exitCode === 0 && aclRes.stdout.includes('D:')) {
        const sddlLine = aclRes.stdout.split(/\r?\n/).find((l) => l.includes('O:') && l.includes('D:')) || aclRes.stdout;
        const sidMatches = sddlLine.match(/S-\d+-\d+(?:-\d+)+/g) || [];
        for (const sid of Array.from(new Set(sidMatches)).slice(0, 32)) {
          await resolveSidCached(sid);
        }
        gpo.security = parseSddlAces(sddlLine, sidNameMap);
      }
    }
  }

  const gpos = Array.from(gpoMap.values()).sort((a, b) =>
    a.displayName.localeCompare(b.displayName, undefined, { numeric: true, sensitivity: 'base' })
  );
  containers.sort((a, b) => {
    if (a.isDomainRoot !== b.isDomainRoot) return a.isDomainRoot ? -1 : 1;
    return a.containerName.localeCompare(b.containerName, undefined, { numeric: true, sensitivity: 'base' });
  });
  return { gpos, containers };
}

export async function readLiveContainerGpLinks(containerDn: string): Promise<RawGpLinkItem[]> {
  if (!resolveBinary('ldbsearch')) return [];
  const res = await runSafeCommand(
    'ldbsearch',
    ['-H', SAM_LDB_PATH, '-b', containerDn, '-s', 'base', '(objectClass=*)', 'gPLink'],
    { timeoutMs: 10000 }
  );
  if (res.exitCode !== 0) return [];
  const recs = parseLdifRecords(res.stdout);
  return parseGpLink(recs[0]?.gplink?.[0]);
}

export async function writeLiveContainerGpLinks(
  containerDn: string,
  orderedLinks: Array<{ gpoGuid: string; enforced: boolean; enabled: boolean }>,
  baseDn: string
): Promise<ExecResult> {
  const value = formatGpLink(orderedLinks, baseDn);
  const ldif = value
    ? `dn: ${containerDn}\nchangetype: modify\nreplace: gPLink\ngPLink: ${value}\n`
    : `dn: ${containerDn}\nchangetype: modify\ndelete: gPLink\n`;
  return applyLdifModify(ldif);
}

export async function updateLiveGpoAttributes(
  gpoDn: string,
  updates: { displayName?: string; description?: string; flags?: number; wmiFilter?: string }
): Promise<ExecResult> {
  const lines: string[] = [`dn: ${gpoDn}`, 'changetype: modify'];
  let first = true;
  const addOp = (attr: string, value: string | undefined) => {
    if (value === undefined) return;
    if (!first) lines.push('-');
    first = false;
    if (value === '') {
      lines.push(`delete: ${attr}`);
    } else {
      lines.push(`replace: ${attr}`, `${attr}: ${value}`);
    }
  };
  addOp('displayName', updates.displayName);
  addOp('description', updates.description);
  addOp('flags', updates.flags !== undefined ? String(updates.flags) : undefined);
  addOp('gPCWQLFilter', updates.wmiFilter);

  if (first) {
    return { exitCode: 0, stdout: '', stderr: '', durationMs: 0, command: 'ldbmodify (no-op)' };
  }
  return applyLdifModify(`${lines.join('\n')}\n`);
}

export async function addLiveGpoSecurityAce(
  gpoDn: string,
  principal: string,
  permission: GpoSecurityPermission,
  workgroup: string
): Promise<ExecResult> {
  const sid = await resolveSidForPrincipal(principal, workgroup);
  if (!sid) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `Could not resolve SID for principal "${principal}".`,
      durationMs: 0,
      command: `wbinfo -n ${principal}`,
    };
  }
  const sddlAces: Record<GpoSecurityPermission, string> = {
    apply_group_policy: `(OA;;CR;${APPLY_GPO_RIGHT_GUID};;${sid})(A;;LCRPLORC;;;${sid})`,
    read: `(A;;LCRPLORC;;;${sid})`,
    edit: `(A;;CCLCSWLOCRRCWP;;;${sid})`,
    edit_delete: `(A;;GA;;;${sid})`,
    deny_apply: `(OD;;CR;${APPLY_GPO_RIGHT_GUID};;${sid})`,
  };
  const sddl = sddlAces[permission];
  return runSafeCommand('samba-tool', ['dsacl', 'set', `--objectdn=${gpoDn}`, `--sddl=${sddl}`], { timeoutMs: 12000 });
}

export async function deleteLiveGpoSecurityAce(
  gpoDn: string,
  principal: string,
  workgroup: string
): Promise<ExecResult> {
  const sid = await resolveSidForPrincipal(principal, workgroup);
  if (!sid) {
    return {
      exitCode: 1,
      stdout: '',
      stderr: `Could not resolve SID for principal "${principal}".`,
      durationMs: 0,
      command: `wbinfo -n ${principal}`,
    };
  }
  const getRes = await runSafeCommand('samba-tool', ['dsacl', 'get', `--objectdn=${gpoDn}`], { timeoutMs: 10000 });
  if (getRes.exitCode !== 0) return getRes;
  const sddlLine = getRes.stdout.split(/\r?\n/).find((l) => l.includes('O:') && l.includes('D:')) || '';
  const aceMatches = sddlLine.match(/\([^)]+\)/g) || [];
  const toDelete = aceMatches.filter((ace) => {
    const parts = ace.slice(1, -1).split(';');
    const trustee = (parts[5] || '').trim();
    const flags = parts[1] || '';
    return trustee.toLowerCase() === sid.toLowerCase() && !flags.includes('ID');
  });
  if (toDelete.length === 0) {
    return { exitCode: 0, stdout: 'No matching explicit ACE found.', stderr: '', durationMs: 0, command: `samba-tool dsacl get --objectdn=${gpoDn}` };
  }
  return runSafeCommand(
    'samba-tool',
    ['dsacl', 'set', `--objectdn=${gpoDn}`, `--sddl=${toDelete.join('')}`, '--action=delete'],
    { timeoutMs: 12000 }
  );
}

const UNIX_USERNAME_RE = /^[a-z_][a-z0-9_-]{0,31}$/;
export const SAMBA_CONSOLE_GROUP = 'samba-console';

export function isLiveUnixAuthAvailable(): boolean {
  if (!resolveBinary('python3')) return false;
  try {
    fs.accessSync('/etc/passwd', fs.constants.R_OK);
    fs.accessSync('/etc/shadow', fs.constants.R_OK);
    return true;
  } catch {
    return false;
  }
}

const UNIX_SHADOW_VERIFY_PY = `
import ctypes, datetime, hmac, json, sys

try:
    payload = json.load(sys.stdin)
except Exception:
    print(json.dumps({"ok": False, "code": "bad_input"}))
    sys.exit(0)

username = payload.get("username", "")
password = payload.get("password", "")
if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
    print(json.dumps({"ok": False, "code": "invalid"}))
    sys.exit(0)
if len(password.encode("utf-8")) > 1024 or "\\x00" in password or "\\r" in password or "\\n" in password:
    print(json.dumps({"ok": False, "code": "invalid"}))
    sys.exit(0)

passwd_entry = None
try:
    with open("/etc/passwd", "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\\n").split(":")
            if len(parts) >= 7 and parts[0] == username:
                passwd_entry = parts
                break
except OSError:
    print(json.dumps({"ok": False, "code": "unavailable"}))
    sys.exit(0)

if not passwd_entry:
    print(json.dumps({"ok": False, "code": "invalid"}))
    sys.exit(0)

shadow_entry = None
try:
    with open("/etc/shadow", "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\\n").split(":")
            if len(parts) >= 2 and parts[0] == username:
                shadow_entry = parts
                break
except OSError:
    print(json.dumps({"ok": False, "code": "unavailable"}))
    sys.exit(0)

if not shadow_entry:
    print(json.dumps({"ok": False, "code": "invalid"}))
    sys.exit(0)

pw_hash = shadow_entry[1]
if not pw_hash or pw_hash.startswith("!") or pw_hash.startswith("*") or pw_hash == "x":
    print(json.dumps({"ok": False, "code": "invalid"}))
    sys.exit(0)

if len(shadow_entry) >= 8 and shadow_entry[7].strip():
    try:
        expire_days = int(shadow_entry[7].strip())
        today_days = (datetime.datetime.now(datetime.timezone.utc).date() - datetime.date(1970, 1, 1)).days
        if today_days >= expire_days:
            print(json.dumps({"ok": False, "code": "invalid"}))
            sys.exit(0)
    except ValueError:
        pass

lib = None
for candidate in ("libcrypt.so.1", "libcrypt.so.2", "libcrypt.so"):
    try:
        lib = ctypes.CDLL(candidate)
        break
    except OSError:
        continue

if lib is None:
    print(json.dumps({"ok": False, "code": "unavailable"}))
    sys.exit(0)

lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
lib.crypt.restype = ctypes.c_char_p

computed = lib.crypt(password.encode("utf-8"), pw_hash.encode("utf-8"))
if not computed or computed.startswith(b"*") or not hmac.compare_digest(computed, pw_hash.encode("utf-8")):
    print(json.dumps({"ok": False, "code": "invalid"}))
    sys.exit(0)

gecos = (passwd_entry[4] or "").split(",")[0].strip()
try:
    uid = int(passwd_entry[2])
except ValueError:
    uid = -1

print(json.dumps({
    "ok": True,
    "username": username,
    "uid": uid,
    "displayName": gecos or username,
}))
`;

function runWithStdin(
  binPath: string,
  args: string[],
  input: string,
  timeoutMs = 10000
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(binPath, args, {
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, LC_ALL: 'C', LANG: 'C' },
    });
    let stdout = '';
    let stderr = '';
    let settled = false;
    const finish = (exitCode: number) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ exitCode, stdout, stderr });
    };
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {
        // ignore
      }
      stderr += 'Operation timed out.';
      finish(124);
    }, timeoutMs);

    child.stdout.on('data', (chunk) => {
      if (stdout.length < 65536) stdout += String(chunk);
    });
    child.stderr.on('data', (chunk) => {
      if (stderr.length < 65536) stderr += String(chunk);
    });
    child.on('error', (err) => {
      stderr += err.message;
      finish(1);
    });
    child.on('close', (code) => {
      finish(typeof code === 'number' ? code : 1);
    });
    child.stdin.on('error', () => {
      // ignore EPIPE if child exited early
    });
    child.stdin.end(input, 'utf8');
  });
}

async function readLocalUnixGroups(username: string): Promise<string[]> {
  if (resolveBinary('id')) {
    const res = await runSafeCommand('id', ['-Gn', '--', username], { timeoutMs: 5000 });
    if (res.exitCode === 0 && res.stdout.trim()) {
      return res.stdout.trim().split(/\s+/).filter(Boolean);
    }
  }
  const groups = new Set<string>();
  try {
    let primaryGid: string | null = null;
    const passwdLines = fs.readFileSync('/etc/passwd', 'utf8').split(/\r?\n/);
    for (const line of passwdLines) {
      const parts = line.split(':');
      if (parts.length >= 4 && parts[0] === username) {
        primaryGid = parts[3];
        break;
      }
    }
    const groupLines = fs.readFileSync('/etc/group', 'utf8').split(/\r?\n/);
    for (const line of groupLines) {
      const parts = line.split(':');
      if (parts.length < 4) continue;
      const gName = parts[0];
      const gid = parts[2];
      const members = parts[3] ? parts[3].split(',').map((m) => m.trim()) : [];
      if ((primaryGid && gid === primaryGid) || members.includes(username)) {
        groups.add(gName);
      }
    }
  } catch {
    // ignore
  }
  return Array.from(groups);
}

export async function authenticateLiveUnixUser(params: {
  username: string;
  password: string;
  requiredGroup?: string;
}): Promise<{
  ok: boolean;
  error?: string;
  notInGroup?: boolean;
  unavailable?: boolean;
  username?: string;
  displayName?: string;
  groups?: string[];
  isRoot?: boolean;
}> {
  const username = params.username.trim();
  if (!UNIX_USERNAME_RE.test(username) || !params.password) {
    return { ok: false, error: 'Invalid Unix username or password.' };
  }
  const pythonBin = resolveBinary('python3');
  if (!pythonBin || !isLiveUnixAuthAvailable()) {
    return {
      ok: false,
      unavailable: true,
      error: 'Host Unix authentication is unavailable (service must run as root with /etc/shadow readable).',
    };
  }

  const res = await runWithStdin(
    pythonBin,
    ['-c', UNIX_SHADOW_VERIFY_PY],
    JSON.stringify({ username, password: params.password }),
    10000
  );
  if (res.exitCode !== 0 || !res.stdout.trim()) {
    return { ok: false, unavailable: true, error: 'Unable to verify Unix credentials against the host system.' };
  }

  let parsed: { ok?: boolean; code?: string; username?: string; uid?: number; displayName?: string };
  try {
    parsed = JSON.parse(res.stdout.trim()) as typeof parsed;
  } catch {
    return { ok: false, unavailable: true, error: 'Unable to verify Unix credentials against the host system.' };
  }

  if (!parsed.ok) {
    if (parsed.code === 'unavailable') {
      return {
        ok: false,
        unavailable: true,
        error: 'Host Unix authentication is unavailable (libcrypt or /etc/shadow could not be accessed).',
      };
    }
    return { ok: false, error: 'Invalid Unix username or password.' };
  }

  const verifiedUsername = parsed.username || username;
  const isRoot = verifiedUsername === 'root' || parsed.uid === 0;
  const groups = await readLocalUnixGroups(verifiedUsername);
  const requiredGroup = params.requiredGroup ?? SAMBA_CONSOLE_GROUP;

  if (!isRoot && requiredGroup && !groups.includes(requiredGroup)) {
    return {
      ok: false,
      notInGroup: true,
      username: verifiedUsername,
      groups,
      error: `Your Unix account is not a member of the "${requiredGroup}" group.`,
    };
  }

  return {
    ok: true,
    username: verifiedUsername,
    displayName: isRoot ? 'System Administrator (root)' : parsed.displayName || verifiedUsername,
    groups: groups.length > 0 ? groups : isRoot ? ['root'] : [],
    isRoot,
  };
}

export async function changeLiveUnixPassword(params: {
  username: string;
  newPassword: string;
}): Promise<{ ok: boolean; error?: string }> {
  const username = params.username.trim();
  if (!UNIX_USERNAME_RE.test(username)) {
    return { ok: false, error: 'Invalid Unix username.' };
  }
  if (!params.newPassword || /[\0\r\n]/.test(params.newPassword)) {
    return { ok: false, error: 'Password contains invalid control characters.' };
  }
  const chpasswdBin = resolveBinary('chpasswd');
  if (!chpasswdBin) {
    return { ok: false, error: 'chpasswd is not available on this host.' };
  }
  const res = await runWithStdin(chpasswdBin, [], `${username}:${params.newPassword}\n`, 10000);
  if (res.exitCode !== 0) {
    return { ok: false, error: res.stderr.trim() || 'Failed updating Unix system password.' };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// Remote SYSVOL-Only Group Policy helpers (Member Server -> Windows/Samba DC)
// ---------------------------------------------------------------------------

export interface SmbSysvolCredential {
  username: string;
  password: string;
  workgroup?: string;
}

const REMOTE_DC_HOST_RE = /^[A-Za-z0-9._-]{1,253}$/;
const REMOTE_GPO_GUID_RE = /^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$/;
const ADMX_SAFE_FILE_RE = /^[A-Za-z0-9._() -]{1,160}\.(admx|adml)$/i;
const ADMX_SAFE_LANG_RE = /^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}$/i;

function safeSmbRelativePath(relPath: string): string | null {
  const normalized = relPath.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  if (!normalized || normalized.length > 512) return null;
  if (/[\0\r\n";|&`$<>]/.test(normalized)) return null;
  const segs = normalized.split('/');
  if (segs.some((s) => !s || s === '.' || s === '..')) return null;
  return segs.join('\\');
}

function safeLocalSmbQuotedPath(localPath: string): string | null {
  if (!localPath || /[\0\r\n";]/.test(localPath)) return null;
  return localPath;
}

function createSmbClientAuthFile(cred?: SmbSysvolCredential): { filePath: string | null; cleanup: () => void } {
  if (!cred || !cred.username || !cred.password) {
    return { filePath: null, cleanup: () => {} };
  }
  const cleanUser = cred.username.replace(/[\0\r\n]/g, '').trim();
  const cleanPass = cred.password.replace(/[\0\r\n]/g, '');
  const cleanDomain = (cred.workgroup || '').replace(/[\0\r\n]/g, '').trim();
  if (!cleanUser || !cleanPass) {
    return { filePath: null, cleanup: () => {} };
  }
  const filePath = path.join(os.tmpdir(), `samba-smbauth-${crypto.randomUUID()}.cred`);
  const lines = [`username=${cleanUser}`, `password=${cleanPass}`];
  if (cleanDomain && !cleanUser.includes('@') && !cleanUser.includes('\\')) {
    lines.push(`domain=${cleanDomain}`);
  }
  fs.writeFileSync(filePath, `${lines.join('\n')}\n`, { mode: 0o600 });
  return {
    filePath,
    cleanup: () => {
      try {
        if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
      } catch {
        // ignore cleanup error
      }
    },
  };
}

async function runSmbClientSysvol(
  dcHost: string,
  smbCmd: string,
  cred?: SmbSysvolCredential,
  options?: { allowMachineFallback?: boolean; timeoutMs?: number }
): Promise<ExecResult> {
  if (!resolveBinary('smbclient')) {
    return { exitCode: 127, stdout: '', stderr: 'smbclient is not installed on this server.', durationMs: 0, command: 'smbclient' };
  }
  if (!REMOTE_DC_HOST_RE.test(dcHost) || dcHost.includes('..')) {
    return { exitCode: 1, stdout: '', stderr: 'Invalid Domain Controller hostname for SYSVOL.', durationMs: 0, command: 'smbclient' };
  }
  const share = `//${dcHost}/sysvol`;
  const timeoutMs = options?.timeoutMs ?? 30000;
  const allowMachine = options?.allowMachineFallback !== false;

  const { filePath: authFile, cleanup } = createSmbClientAuthFile(cred);
  try {
    if (authFile) {
      const credRes = await runSafeCommand('smbclient', [share, '-A', authFile, '-c', smbCmd], { timeoutMs });
      if (credRes.exitCode === 0) return credRes;
      if (!allowMachine) return credRes;
    }
    const krbRes = await runSafeCommand('smbclient', [share, '--use-kerberos=required', '-c', smbCmd], { timeoutMs });
    if (krbRes.exitCode === 0) return krbRes;
    if (allowMachine) {
      return await runSafeCommand('smbclient', [share, '-P', '-c', smbCmd], { timeoutMs });
    }
    return krbRes;
  } finally {
    cleanup();
  }
}

export async function resolveRemoteDcHost(ctx: LiveAdContext, targetDc?: string | null): Promise<string | null> {
  const candidate = (targetDc || '').trim().replace(/^\\\\+/, '').split('/')[0];
  if (candidate && REMOTE_DC_HOST_RE.test(candidate) && !candidate.includes('..')) {
    return candidate;
  }
  const realmLower = (ctx.realm || '').trim().toLowerCase();
  if (realmLower && resolveBinary('dig')) {
    const srv = await runSafeCommand('dig', ['+short', 'SRV', `_ldap._tcp.dc._msdcs.${realmLower}`], { timeoutMs: 8000 });
    if (srv.exitCode === 0 && srv.stdout.trim()) {
      for (const line of srv.stdout.split(/\r?\n/)) {
        const parts = line.trim().split(/\s+/);
        if (parts.length < 4) continue;
        const fqdn = parts[3].replace(/\.$/, '').toLowerCase();
        if (fqdn && REMOTE_DC_HOST_RE.test(fqdn) && !fqdn.includes('..')) {
          return fqdn;
        }
      }
    }
  }
  if (realmLower && REMOTE_DC_HOST_RE.test(realmLower) && !realmLower.includes('..')) {
    return realmLower;
  }
  return null;
}

export function parseGptIniMetadata(raw: string | Buffer): { version: number; displayName: string | null } {
  const text = Buffer.isBuffer(raw)
    ? raw.length >= 2 && raw[0] === 0xff && raw[1] === 0xfe
      ? raw.subarray(2).toString('utf16le')
      : raw.toString('utf8')
    : raw;
  const verMatch = text.match(/^\s*Version\s*=\s*(\d+)/im);
  const nameMatch = text.match(/^\s*displayName\s*=\s*(.+?)\s*$/im);
  return {
    version: verMatch ? Number(verMatch[1]) || 0 : 0,
    displayName: nameMatch ? nameMatch[1].trim() || null : null,
  };
}

function parseSmbLsEntries(stdout: string): Array<{ name: string; isDir: boolean; size: number }> {
  const entries: Array<{ name: string; isDir: boolean; size: number }> = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const match = rawLine.match(
      /^\s+(.+?)\s+([AHRSND]*)\s+(\d+)\s+[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4}\s*$/
    );
    if (!match) continue;
    const name = match[1].trim();
    const attrs = match[2];
    if (!name || name === '.' || name === '..') continue;
    entries.push({
      name,
      isDir: attrs.includes('D'),
      size: Number(match[3]) || 0,
    });
  }
  return entries;
}

export async function readRemoteSysvolGpos(
  ctx: LiveAdContext,
  opts: { targetDc?: string | null; cred?: SmbSysvolCredential } = {}
): Promise<{
  gpos: GpoObject[];
  containers: GpoContainerLinks[];
  dcHost: string | null;
  discoverySource: 'ldap+sysvol' | 'sysvol-only';
  warnings: string[];
}> {
  const realmLower = (ctx.realm || ctx.workgroup || 'domain.local').toLowerCase();
  const baseDn = ctx.baseDn || `DC=${realmLower.split('.').join(',DC=')}`;
  const dcHost = await resolveRemoteDcHost(ctx, opts.targetDc);
  const warnings: string[] = [];
  const gpoMap = new Map<string, GpoObject>();
  const containers: GpoContainerLinks[] = [];
  let ldapWorked = false;

  // 1. Try read-only AD metadata lookup via `net ads search -P` (works against Windows DCs with no API)
  if (resolveBinary('net')) {
    const [gpoRes, containerRes] = await Promise.all([
      runSafeCommand(
        'net',
        [
          'ads',
          'search',
          '-P',
          '(objectClass=groupPolicyContainer)',
          'cn',
          'displayName',
          'description',
          'flags',
          'versionNumber',
          'gPCFileSysPath',
          'gPCWQLFilter',
          'whenCreated',
          'whenChanged',
          'distinguishedName',
        ],
        { timeoutMs: 20000 }
      ),
      runSafeCommand(
        'net',
        [
          'ads',
          'search',
          '-P',
          '(|(objectClass=domainDNS)(objectClass=organizationalUnit))',
          'distinguishedName',
          'name',
          'gPLink',
          'gPOptions',
        ],
        { timeoutMs: 20000 }
      ),
    ]);

    if (gpoRes.exitCode === 0 && gpoRes.stdout.trim()) {
      ldapWorked = true;
      for (const rec of parseNetAdsMultiValues(gpoRes.stdout)) {
        const upperGuid = (rec.cn?.[0] || '').trim().toUpperCase();
        if (!REMOTE_GPO_GUID_RE.test(upperGuid)) continue;
        const dn = rec.distinguishedname?.[0] || `CN=${upperGuid},CN=Policies,CN=System,${baseDn}`;
        const flags = Number(rec.flags?.[0] || 0);
        const versionNumber = Number(rec.versionnumber?.[0] || 0);
        const builtIn =
          upperGuid === '{31B2F340-016D-11D2-945F-00C04FB984F9}' ||
          upperGuid === '{6AC1786C-016F-11D2-945F-00C04FB984F9}';
        gpoMap.set(upperGuid, {
          id: upperGuid,
          dn,
          displayName: rec.displayname?.[0] || upperGuid,
          description: rec.description?.[0] || '',
          status: flagsToGpoStatus(flags),
          flags,
          userVersion: (versionNumber >>> 16) & 0xffff,
          computerVersion: versionNumber & 0xffff,
          gpcFileSysPath: rec.gpcfilesyspath?.[0] || `\\\\${dcHost || realmLower}\\SysVol\\${realmLower}\\Policies\\${upperGuid}`,
          wmiFilter: rec.gpcwqlfilter?.[0] || '',
          createdAt: parseGeneralizedTime(rec.whencreated?.[0]),
          modifiedAt: parseGeneralizedTime(rec.whenchanged?.[0]),
          builtIn,
          links: [],
          security: [],
        });
      }
    }

    if (containerRes.exitCode === 0 && containerRes.stdout.trim()) {
      for (const rec of parseNetAdsMultiValues(containerRes.stdout)) {
        const dn = rec.distinguishedname?.[0] || '';
        if (!dn) continue;
        const isDomainRoot = dn.toLowerCase() === baseDn.toLowerCase();
        const gpOptions = Number(rec.gpoptions?.[0] || 0);
        const rawLinks = parseGpLink(rec.gplink?.[0]);
        const linksList: GpoContainerLinks['links'] = [];
        rawLinks.forEach((lk, idx) => {
          const order = idx + 1;
          const gpoObj = gpoMap.get(lk.gpoGuid);
          linksList.push({
            gpoId: lk.gpoGuid,
            gpoDisplayName: gpoObj?.displayName || lk.gpoGuid,
            enforced: lk.enforced,
            enabled: lk.enabled,
            order,
          });
          if (gpoObj) {
            gpoObj.links.push({
              containerDn: dn,
              containerName: containerDisplayName(dn, ctx.realm),
              isDomainRoot,
              enforced: lk.enforced,
              enabled: lk.enabled,
              order,
            });
          }
        });
        containers.push({
          containerDn: dn,
          containerName: containerDisplayName(dn, ctx.realm),
          isDomainRoot,
          blockInheritance: (gpOptions & 1) !== 0,
          links: linksList,
        });
      }
    }
  }

  // 2. Always enumerate SYSVOL Policies folder directly (discovers GPOs even without LDAP access)
  if (dcHost) {
    const policiesWin = safeSmbRelativePath(`${realmLower}/Policies`);
    if (policiesWin) {
      const lsRes = await runSmbClientSysvol(dcHost, `ls "${policiesWin}\\*"`, opts.cred, { timeoutMs: 20000 });
      if (lsRes.exitCode !== 0 && gpoMap.size === 0) {
        warnings.push(lsRes.stderr.trim() || `Unable to list SYSVOL on //${dcHost}/sysvol.`);
      } else if (lsRes.exitCode === 0) {
        const entries = parseSmbLsEntries(lsRes.stdout).filter((e) => e.isDir && REMOTE_GPO_GUID_RE.test(e.name.toUpperCase()));
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'samba-gptini-'));
        try {
          for (const ent of entries.slice(0, 150)) {
            const upperGuid = ent.name.toUpperCase();
            if (gpoMap.has(upperGuid)) continue;
            const localIni = path.join(tmpDir, `${upperGuid}.ini`);
            const winIni = safeSmbRelativePath(`${realmLower}/Policies/${ent.name}/GPT.INI`);
            const localQuoted = safeLocalSmbQuotedPath(localIni);
            let versionNumber = 0;
            let iniDisplayName: string | null = null;
            if (winIni && localQuoted) {
              const iniRes = await runSmbClientSysvol(dcHost, `get "${winIni}" "${localQuoted}"`, opts.cred, { timeoutMs: 10000 });
              if (iniRes.exitCode === 0 && fs.existsSync(localIni)) {
                const meta = parseGptIniMetadata(fs.readFileSync(localIni));
                versionNumber = meta.version;
                iniDisplayName = meta.displayName;
              }
            }
            const builtIn =
              upperGuid === '{31B2F340-016D-11D2-945F-00C04FB984F9}' ||
              upperGuid === '{6AC1786C-016F-11D2-945F-00C04FB984F9}';
            const knownName =
              upperGuid === '{31B2F340-016D-11D2-945F-00C04FB984F9}'
                ? 'Default Domain Policy'
                : upperGuid === '{6AC1786C-016F-11D2-945F-00C04FB984F9}'
                  ? 'Default Domain Controllers Policy'
                  : null;
            gpoMap.set(upperGuid, {
              id: upperGuid,
              dn: `CN=${upperGuid},CN=Policies,CN=System,${baseDn}`,
              displayName: iniDisplayName || knownName || upperGuid,
              description: ldapWorked ? '' : 'Discovered via SYSVOL',
              status: 'enabled',
              flags: 0,
              userVersion: (versionNumber >>> 16) & 0xffff,
              computerVersion: versionNumber & 0xffff,
              gpcFileSysPath: `\\\\${dcHost}\\SysVol\\${realmLower}\\Policies\\${upperGuid}`,
              wmiFilter: '',
              createdAt: new Date().toISOString(),
              modifiedAt: new Date().toISOString(),
              builtIn,
              links: [],
              security: [],
            });
          }
        } finally {
          fs.rmSync(tmpDir, { recursive: true, force: true });
        }
      }
    }
  } else if (gpoMap.size === 0) {
    warnings.push('No Domain Controller hostname could be resolved for SYSVOL access.');
  }

  const gpos = Array.from(gpoMap.values()).sort((a, b) =>
    a.displayName.localeCompare(b.displayName, undefined, { numeric: true, sensitivity: 'base' })
  );
  containers.sort((a, b) => {
    if (a.isDomainRoot !== b.isDomainRoot) return a.isDomainRoot ? -1 : 1;
    return a.containerName.localeCompare(b.containerName, undefined, { numeric: true, sensitivity: 'base' });
  });

  return {
    gpos,
    containers,
    dcHost,
    discoverySource: ldapWorked ? 'ldap+sysvol' : 'sysvol-only',
    warnings,
  };
}

export async function downloadRemoteSysvolGpoFiles(params: {
  dcHost: string;
  realm: string;
  gpoId: string;
  localRootDir: string;
  cred?: SmbSysvolCredential;
}): Promise<{ downloaded: string[]; missing: string[]; warnings: string[] }> {
  const realmLower = params.realm.toLowerCase();
  const gpoId = params.gpoId.toUpperCase();
  const targets = [
    'GPT.INI',
    'Machine/Registry.pol',
    'User/Registry.pol',
    'Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf',
    'Machine/Scripts/scripts.ini',
    'Machine/Scripts/psscripts.ini',
    'User/Scripts/scripts.ini',
    'User/Scripts/psscripts.ini',
  ];

  const downloaded: string[] = [];
  const missing: string[] = [];
  const warnings: string[] = [];

  for (const rel of targets) {
    const gpoRel = `Policies/${gpoId}/${rel}`;
    const localPath = safeJoinUnderRoot(params.localRootDir, gpoRel);
    const remoteWin = safeSmbRelativePath(`${realmLower}/${gpoRel}`);
    if (!localPath || !remoteWin) continue;
    const localQuoted = safeLocalSmbQuotedPath(localPath);
    if (!localQuoted) continue;
    fs.mkdirSync(path.dirname(localPath), { recursive: true });
    const res = await runSmbClientSysvol(params.dcHost, `get "${remoteWin}" "${localQuoted}"`, params.cred, { timeoutMs: 15000 });
    if (res.exitCode === 0 && fs.existsSync(localPath) && fs.statSync(localPath).size >= 0) {
      downloaded.push(rel);
    } else {
      try {
        if (fs.existsSync(localPath)) fs.unlinkSync(localPath);
      } catch {
        // ignore
      }
      missing.push(rel);
      const stderr = res.stderr || '';
      if (/NT_STATUS_ACCESS_DENIED|NT_STATUS_LOGON_FAILURE/i.test(stderr)) {
        warnings.push(`Access denied reading ${rel} from //${params.dcHost}/sysvol.`);
      }
    }
  }
  return { downloaded, missing, warnings };
}

export async function listRemoteSysvolSubdirFiles(params: {
  dcHost: string;
  realm: string;
  relativeDir: string;
  cred?: SmbSysvolCredential;
}): Promise<string[]> {
  const winDir = safeSmbRelativePath(`${params.realm.toLowerCase()}/${params.relativeDir}`);
  if (!winDir) return [];
  const res = await runSmbClientSysvol(params.dcHost, `ls "${winDir}\\*"`, params.cred, { timeoutMs: 10000 });
  if (res.exitCode !== 0) return [];
  return parseSmbLsEntries(res.stdout)
    .filter((e) => !e.isDir)
    .map((e) => e.name)
    .slice(0, 80);
}

export async function uploadRemoteSysvolGpoFiles(params: {
  dcHost: string;
  realm: string;
  gpoId: string;
  localRootDir: string;
  relativePaths: string[];
  cred?: SmbSysvolCredential;
}): Promise<{ uploaded: string[]; failed: Array<{ path: string; error: string }> }> {
  const realmLower = params.realm.toLowerCase();
  const gpoId = params.gpoId.toUpperCase();
  const uploaded: string[] = [];
  const failed: Array<{ path: string; error: string }> = [];
  const createdDirs = new Set<string>();

  for (const rel of params.relativePaths) {
    const gpoRel = `Policies/${gpoId}/${rel}`;
    const localPath = safeJoinUnderRoot(params.localRootDir, gpoRel);
    const remoteWin = safeSmbRelativePath(`${realmLower}/${gpoRel}`);
    if (!localPath || !remoteWin || !fs.existsSync(localPath)) {
      failed.push({ path: rel, error: 'Local file missing or invalid SYSVOL path.' });
      continue;
    }
    const localQuoted = safeLocalSmbQuotedPath(localPath);
    if (!localQuoted) {
      failed.push({ path: rel, error: 'Invalid local path.' });
      continue;
    }

    // Ensure parent directory chain exists on remote SYSVOL
    const parts = `${realmLower}/${gpoRel}`.replace(/\\/g, '/').split('/').filter(Boolean);
    parts.pop();
    let accum = '';
    for (const part of parts) {
      accum = accum ? `${accum}\\${part}` : part;
      if (createdDirs.has(accum)) continue;
      createdDirs.add(accum);
      // mkdir returns non-zero if directory already exists — that is expected and safe to ignore
      await runSmbClientSysvol(params.dcHost, `mkdir "${accum}"`, params.cred, {
        allowMachineFallback: false,
        timeoutMs: 10000,
      });
    }

    const res = await runSmbClientSysvol(params.dcHost, `put "${localQuoted}" "${remoteWin}"`, params.cred, {
      allowMachineFallback: false,
      timeoutMs: 20000,
    });
    if (res.exitCode === 0) {
      uploaded.push(rel);
    } else {
      failed.push({
        path: rel,
        error: res.stderr.trim() || `Failed to upload ${rel} to //${params.dcHost}/sysvol.`,
      });
    }
  }

  return { uploaded, failed };
}

export async function syncRemoteSysvolAdmxTemplates(params: {
  dcHost: string;
  realm: string;
  cacheDir: string;
  requestedLanguage?: string;
  cred?: SmbSysvolCredential;
}): Promise<{ ok: boolean; targetDir: string; warnings: string[] }> {
  const realmLower = params.realm.toLowerCase();
  const warnings: string[] = [];
  const targetDir = path.resolve(params.cacheDir);
  const stampFile = path.join(targetDir, '.sync-stamp');

  // Reuse cache if synced within the last 5 minutes
  try {
    if (fs.existsSync(stampFile)) {
      const ageMs = Date.now() - fs.statSync(stampFile).mtimeMs;
      if (ageMs < 5 * 60 * 1000) {
        return { ok: true, targetDir, warnings };
      }
    }
  } catch {
    // proceed with fresh sync
  }

  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
  const remoteBase = safeSmbRelativePath(`${realmLower}/Policies/PolicyDefinitions`);
  if (!remoteBase) {
    return { ok: false, targetDir, warnings: ['Invalid SYSVOL PolicyDefinitions path.'] };
  }

  const rootLs = await runSmbClientSysvol(params.dcHost, `ls "${remoteBase}\\*"`, params.cred, { timeoutMs: 20000 });
  if (rootLs.exitCode !== 0) {
    warnings.push(
      `PolicyDefinitions Central Store was not found or accessible on //${params.dcHost}/sysvol/${realmLower}/Policies/PolicyDefinitions.`
    );
    return { ok: false, targetDir, warnings };
  }

  const rootEntries = parseSmbLsEntries(rootLs.stdout);
  const admxFiles = rootEntries
    .filter((e) => !e.isDir && e.name.toLowerCase().endsWith('.admx') && ADMX_SAFE_FILE_RE.test(e.name))
    .slice(0, 400);

  const langDirs = rootEntries
    .filter((e) => e.isDir && ADMX_SAFE_LANG_RE.test(e.name))
    .map((e) => e.name);

  const preferredLang = params.requestedLanguage && ADMX_SAFE_LANG_RE.test(params.requestedLanguage)
    ? params.requestedLanguage
    : 'en-US';
  const matchedLang =
    langDirs.find((l) => l.toLowerCase() === preferredLang.toLowerCase()) ||
    langDirs.find((l) => l.toLowerCase() === 'en-us') ||
    langDirs[0];

  // Pull ADMX files in bounded batches using a single smbclient session when possible
  for (let i = 0; i < admxFiles.length; i += 25) {
    const batch = admxFiles.slice(i, i + 25);
    const cmds: string[] = [];
    for (const f of batch) {
      const dest = safeJoinUnderRoot(targetDir, f.name);
      const srcWin = safeSmbRelativePath(`${realmLower}/Policies/PolicyDefinitions/${f.name}`);
      if (!dest || !srcWin) continue;
      const destQuoted = safeLocalSmbQuotedPath(dest);
      if (!destQuoted) continue;
      cmds.push(`get "${srcWin}" "${destQuoted}"`);
    }
    if (cmds.length > 0) {
      await runSmbClientSysvol(params.dcHost, cmds.join('; '), params.cred, { timeoutMs: 45000 });
    }
  }

  if (matchedLang) {
    const langDirLocal = safeJoinUnderRoot(targetDir, matchedLang);
    const langWin = safeSmbRelativePath(`${realmLower}/Policies/PolicyDefinitions/${matchedLang}`);
    if (langDirLocal && langWin) {
      fs.mkdirSync(langDirLocal, { recursive: true, mode: 0o700 });
      const langLs = await runSmbClientSysvol(params.dcHost, `ls "${langWin}\\*"`, params.cred, { timeoutMs: 20000 });
      if (langLs.exitCode === 0) {
        const admlFiles = parseSmbLsEntries(langLs.stdout)
          .filter((e) => !e.isDir && e.name.toLowerCase().endsWith('.adml') && ADMX_SAFE_FILE_RE.test(e.name))
          .slice(0, 400);
        for (let i = 0; i < admlFiles.length; i += 25) {
          const batch = admlFiles.slice(i, i + 25);
          const cmds: string[] = [];
          for (const f of batch) {
            const dest = safeJoinUnderRoot(langDirLocal, f.name);
            const srcWin = safeSmbRelativePath(`${realmLower}/Policies/PolicyDefinitions/${matchedLang}/${f.name}`);
            if (!dest || !srcWin) continue;
            const destQuoted = safeLocalSmbQuotedPath(dest);
            if (!destQuoted) continue;
            cmds.push(`get "${srcWin}" "${destQuoted}"`);
          }
          if (cmds.length > 0) {
            await runSmbClientSysvol(params.dcHost, cmds.join('; '), params.cred, { timeoutMs: 45000 });
          }
        }
      }
    }
  }

  try {
    fs.writeFileSync(stampFile, new Date().toISOString(), { mode: 0o600 });
  } catch {
    // ignore stamp write failure
  }

  return { ok: true, targetDir, warnings };
}
