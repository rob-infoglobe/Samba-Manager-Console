import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import type {
  DnsRecordEntry,
  DnsRecordParsed,
  DnsRecordType,
  DnsSoaRecord,
  DnsUpdateRunResult,
  DnsUpdateSummary,
  DnsZoneInfo,
  SambaRole,
} from '../src/types.ts';
import { resolveBinary } from './cli.ts';
import { formatCommandPreview } from './validation.ts';
import type { StateStore } from './store.ts';

const execFileAsync = promisify(execFile);

export const ALLOWED_DNS_RECORD_TYPES: readonly DnsRecordType[] = [
  'A',
  'AAAA',
  'CNAME',
  'MX',
  'TXT',
  'SRV',
  'PTR',
  'NS',
] as const;

const DNS_TYPE_SET = new Set<string>(ALLOWED_DNS_RECORD_TYPES);

export interface DnsToolCredentials {
  principal: string;
  password: string;
  workgroup?: string | null;
  realm?: string | null;
}

export interface DnsExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  durationMs: number;
  command: string;
}

export function isValidDnsServer(server: string): boolean {
  const s = server.trim();
  if (!s || s.length > 253 || s.startsWith('-')) return false;
  if (net.isIP(s) !== 0) return true;
  return /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/.test(s);
}

export function isValidDnsZone(zone: string): boolean {
  const z = zone.trim().replace(/\.+$/, '');
  if (!z || z.length > 253 || z.startsWith('-') || z.includes('..')) return false;
  return z.split('.').every((label) => {
    if (!label || label.length > 63) return false;
    return /^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/.test(label);
  });
}

export function isValidDnsRecordName(name: string): boolean {
  const n = name.trim();
  if (!n || n.length > 253) return false;
  if (n === '@' || n === '*') return true;
  if (n.startsWith('-') || n.includes('..')) return false;
  const cleaned = n.replace(/\.+$/, '');
  if (!cleaned) return false;
  return cleaned.split('.').every((label, idx) => {
    if (!label || label.length > 63) return false;
    if (label === '*' && idx === 0) return true;
    return /^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/.test(label);
  });
}

export function isValidDnsRecordType(type: string): type is DnsRecordType {
  return DNS_TYPE_SET.has(type.trim().toUpperCase());
}

export function isValidIpv4(ip: string): boolean {
  return net.isIP(ip.trim()) === 4;
}

export function isValidIpv6(ip: string): boolean {
  return net.isIP(ip.trim()) === 6;
}

export function isValidDnsTarget(target: string): boolean {
  const t = target.trim().replace(/\.+$/, '');
  if (!t || t.length > 253 || t.startsWith('-') || t.includes('..')) return false;
  return t.split('.').every((label) => {
    if (!label || label.length > 63) return false;
    return /^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/.test(label);
  });
}

export function isSafeTxtValue(text: string): boolean {
  if (typeof text !== 'string') return false;
  if (text.length === 0 || text.length > 1024) return false;
  return !/[\0\r\n\x1f]/.test(text);
}

export function normalizeZoneName(zone: string): string {
  return zone.trim().replace(/\.+$/, '').toLowerCase();
}

export function normalizeRecordName(name: string): string {
  const trimmed = name.trim();
  if (!trimmed || trimmed === '@') return '@';
  return trimmed.replace(/\.+$/, '');
}

export function stripTrailingDot(value: string): string {
  return value.trim().replace(/\.+$/, '');
}

export function isReverseZoneName(zone: string): boolean {
  const lower = normalizeZoneName(zone);
  return lower.endsWith('.in-addr.arpa') || lower.endsWith('.ip6.arpa');
}

export function isMsdcsZoneName(zone: string): boolean {
  const lower = normalizeZoneName(zone);
  return lower === '_msdcs' || lower.startsWith('_msdcs.');
}

export function isSystemDnsRecord(zone: string, name: string, type: DnsRecordType): boolean {
  const zLower = normalizeZoneName(zone);
  if (isMsdcsZoneName(zLower)) return true;
  const nLower = name.trim().toLowerCase();
  if (nLower === 'domaindnszones' || nLower === 'forestdnszones') return true;
  if (nLower.endsWith('.domaindnszones') || nLower.endsWith('.forestdnszones')) return true;
  if (nLower === '_msdcs' || nLower.endsWith('._msdcs')) return true;
  if (nLower.startsWith('_') || nLower.includes('._tcp') || nLower.includes('._udp')) return true;
  if (nLower === '@' && type === 'NS') return true;
  return false;
}

export function computeRecordFqdn(name: string, zone: string): string {
  const z = normalizeZoneName(zone);
  const n = normalizeRecordName(name);
  if (n === '@') return z;
  if (n.toLowerCase().endsWith(`.${z}`) || n.toLowerCase() === z) {
    return n;
  }
  return `${n}.${z}`;
}

export function makeDnsRecordId(zone: string, name: string, type: DnsRecordType, data: string): string {
  const raw = `${normalizeZoneName(zone)}|${normalizeRecordName(name).toLowerCase()}|${type}|${data.trim().toLowerCase()}`;
  const hash = crypto.createHash('sha1').update(raw).digest('hex').slice(0, 12);
  return `dns-${hash}`;
}

export function findMatchingReverseZoneForIpv4(
  ip: string,
  zones: DnsZoneInfo[]
): { zone: string; recordName: string } | null {
  if (!isValidIpv4(ip)) return null;
  const octets = ip.trim().split('.');
  if (octets.length !== 4) return null;
  const candidates = [
    { zone: `${octets[2]}.${octets[1]}.${octets[0]}.in-addr.arpa`, recordName: octets[3] },
    { zone: `${octets[1]}.${octets[0]}.in-addr.arpa`, recordName: `${octets[3]}.${octets[2]}` },
    { zone: `${octets[0]}.in-addr.arpa`, recordName: `${octets[3]}.${octets[2]}.${octets[1]}` },
  ];
  const zoneSet = new Set(zones.map((z) => normalizeZoneName(z.name)));
  for (const cand of candidates) {
    if (zoneSet.has(cand.zone)) {
      return cand;
    }
  }
  return null;
}

export function validateAndFormatDnsData(
  type: DnsRecordType,
  input: {
    data?: string;
    ip?: string;
    target?: string;
    priority?: number;
    weight?: number;
    port?: number;
    text?: string;
  }
): { ok: true; data: string; parsed: DnsRecordParsed } | { ok: false; error: string } {
  switch (type) {
    case 'A': {
      const ip = (input.ip ?? input.data ?? '').trim();
      if (!isValidIpv4(ip)) {
        return { ok: false, error: 'A records require a valid IPv4 address (e.g., 192.168.44.10).' };
      }
      return { ok: true, data: ip, parsed: { ip } };
    }
    case 'AAAA': {
      const ip = (input.ip ?? input.data ?? '').trim();
      if (!isValidIpv6(ip)) {
        return { ok: false, error: 'AAAA records require a valid IPv6 address (e.g., fd00::10).' };
      }
      return { ok: true, data: ip, parsed: { ip } };
    }
    case 'CNAME':
    case 'PTR':
    case 'NS': {
      const target = stripTrailingDot(input.target ?? input.data ?? '');
      if (!isValidDnsTarget(target)) {
        return { ok: false, error: `${type} records require a valid hostname or FQDN.` };
      }
      return { ok: true, data: target, parsed: { target } };
    }
    case 'MX': {
      let target = stripTrailingDot(input.target ?? '');
      let priority = Number(input.priority);
      if (!target && input.data) {
        const parts = input.data.trim().split(/\s+/);
        if (parts.length >= 2) {
          target = stripTrailingDot(parts[0]);
          priority = Number(parts[1]);
        }
      }
      if (!isValidDnsTarget(target)) {
        return { ok: false, error: 'MX records require a valid mail server hostname.' };
      }
      if (!Number.isInteger(priority) || priority < 0 || priority > 65535) {
        return { ok: false, error: 'MX priority must be an integer between 0 and 65535.' };
      }
      return { ok: true, data: `${target} ${priority}`, parsed: { target, priority } };
    }
    case 'SRV': {
      let target = stripTrailingDot(input.target ?? '');
      let port = Number(input.port);
      let priority = Number(input.priority);
      let weight = Number(input.weight);
      if (!target && input.data) {
        const parts = input.data.trim().split(/\s+/);
        if (parts.length >= 4) {
          target = stripTrailingDot(parts[0]);
          port = Number(parts[1]);
          priority = Number(parts[2]);
          weight = Number(parts[3]);
        }
      }
      if (!isValidDnsTarget(target)) {
        return { ok: false, error: 'SRV records require a valid target hostname.' };
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return { ok: false, error: 'SRV port must be an integer between 1 and 65535.' };
      }
      if (!Number.isInteger(priority) || priority < 0 || priority > 65535) {
        return { ok: false, error: 'SRV priority must be an integer between 0 and 65535.' };
      }
      if (!Number.isInteger(weight) || weight < 0 || weight > 65535) {
        return { ok: false, error: 'SRV weight must be an integer between 0 and 65535.' };
      }
      return {
        ok: true,
        data: `${target} ${port} ${priority} ${weight}`,
        parsed: { target, port, priority, weight },
      };
    }
    case 'TXT': {
      let text = (input.text ?? input.data ?? '').trim();
      if (text.length >= 2 && text.startsWith('"') && text.endsWith('"')) {
        text = text.slice(1, -1);
      }
      if (!isSafeTxtValue(text)) {
        return { ok: false, error: 'TXT records require non-empty single-line text (max 1024 characters).' };
      }
      return { ok: true, data: text, parsed: { text } };
    }
    default:
      return { ok: false, error: `Unsupported DNS record type: ${type}` };
  }
}

export function parseRawDnsData(type: DnsRecordType, rawValue: string): {
  data: string;
  parsed: DnsRecordParsed;
} {
  const value = rawValue.trim();
  switch (type) {
    case 'A':
    case 'AAAA':
      return { data: value, parsed: { ip: value } };
    case 'CNAME':
    case 'PTR':
    case 'NS': {
      const target = stripTrailingDot(value);
      return { data: target, parsed: { target } };
    }
    case 'MX': {
      // Samba outputs either "mail.example.com. (10)" or "mail.example.com. 10"
      const parenMatch = value.match(/^(\S+)\s+\((\d+)\)$/);
      if (parenMatch) {
        const target = stripTrailingDot(parenMatch[1]);
        const priority = Number(parenMatch[2]);
        return { data: `${target} ${priority}`, parsed: { target, priority } };
      }
      const parts = value.split(/\s+/);
      if (parts.length >= 2) {
        const target = stripTrailingDot(parts[0]);
        const priority = Number(parts[1]);
        if (Number.isFinite(priority)) {
          return { data: `${target} ${priority}`, parsed: { target, priority } };
        }
      }
      return { data: stripTrailingDot(value), parsed: { target: stripTrailingDot(value), priority: 10 } };
    }
    case 'SRV': {
      const parts = value.split(/\s+/);
      if (parts.length >= 4) {
        const target = stripTrailingDot(parts[0]);
        const port = Number(parts[1]);
        const priority = Number(parts[2]);
        const weight = Number(parts[3]);
        return {
          data: `${target} ${port} ${priority} ${weight}`,
          parsed: { target, port, priority, weight },
        };
      }
      return { data: value, parsed: { target: stripTrailingDot(value) } };
    }
    case 'TXT': {
      let text = value;
      if (text.length >= 2 && text.startsWith('"') && text.endsWith('"')) {
        text = text.slice(1, -1);
      }
      return { data: text, parsed: { text } };
    }
    default:
      return { data: value, parsed: {} };
  }
}

export function parseSambaToolZoneList(stdout: string): DnsZoneInfo[] {
  const zones: DnsZoneInfo[] = [];
  let current: Partial<DnsZoneInfo> | null = null;

  const flush = () => {
    if (!current || !current.name) return;
    const name = normalizeZoneName(current.name);
    zones.push({
      name,
      zoneType: current.zoneType || 'primary',
      isReverse: isReverseZoneName(name),
      isMsdcs: isMsdcsZoneName(name),
      adIntegrated: current.adIntegrated ?? true,
      dynamicUpdate: current.dynamicUpdate,
      version: current.version,
    });
    current = null;
  };

  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const kv = line.match(/^([A-Za-z0-9_]+)\s*:\s*(.*)$/);
    if (!kv) continue;
    const key = kv[1].toLowerCase();
    const val = kv[2].trim();

    if (key === 'pszzonename') {
      flush();
      current = { name: val, zoneType: 'primary', adIntegrated: true };
      continue;
    }
    if (!current) continue;
    if (key === 'zonetype') {
      const zt = val.toUpperCase();
      if (zt.includes('SECONDARY')) current.zoneType = 'secondary';
      else if (zt.includes('STUB')) current.zoneType = 'stub';
      else if (zt.includes('FORWARD')) current.zoneType = 'forwarder';
      else current.zoneType = 'primary';
    } else if (key === 'version') {
      const v = Number(val);
      if (Number.isFinite(v)) current.version = v;
    } else if (key === 'flags') {
      if (val.toUpperCase().includes('DSINTEGRATED')) {
        current.adIntegrated = true;
      }
      if (val.toUpperCase().includes('REVERSE')) {
        current.isReverse = true;
      }
    } else if (key === 'pszdppqdn' || key === 'pszdpfqdn') {
      current.adIntegrated = Boolean(val);
    }
  }
  flush();

  return zones.sort((a, b) => {
    if (a.isReverse !== b.isReverse) return a.isReverse ? 1 : -1;
    if (a.isMsdcs !== b.isMsdcs) return a.isMsdcs ? 1 : -1;
    return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
  });
}

export function qualifyDnsChildNode(rawChildName: string, parentNode = '@'): string {
  const cleaned = normalizeRecordName(rawChildName);
  const parentNorm = normalizeRecordName(parentNode);
  if (!cleaned || cleaned === '@') return parentNorm;
  if (!parentNorm || parentNorm === '@') return cleaned;
  const childLower = cleaned.toLowerCase();
  const parentLower = parentNorm.toLowerCase();
  if (childLower === parentLower || childLower.endsWith(`.${parentLower}`)) {
    return cleaned;
  }
  return `${cleaned}.${parentNorm}`;
}

export function sortDnsRecords(records: DnsRecordEntry[]): DnsRecordEntry[] {
  return records.sort((a, b) => {
    if (a.name === '@' && b.name !== '@') return -1;
    if (a.name !== '@' && b.name === '@') return 1;
    const nameCmp = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
    if (nameCmp !== 0) return nameCmp;
    const typeCmp = a.type.localeCompare(b.type);
    if (typeCmp !== 0) return typeCmp;
    return a.data.localeCompare(b.data, undefined, { numeric: true, sensitivity: 'base' });
  });
}

export function parseSambaToolDnsQueryWithChildren(
  stdout: string,
  zone: string,
  parentNode = '@'
): { records: DnsRecordEntry[]; childNodes: string[] } {
  const normalizedZone = normalizeZoneName(zone);
  const normalizedParent = normalizeRecordName(parentNode);
  const records: DnsRecordEntry[] = [];
  const childNodesSet = new Set<string>();
  const childNodes: string[] = [];
  let currentName = normalizedParent;

  for (const rawLine of stdout.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    // Header line: "Name=files, Records=1, Children=0" or "Name=, Records=4, Children=12"
    const nameMatch = trimmed.match(/^Name=([^,]*),\s*Records=\d+,\s*Children=(\d+)/i);
    if (nameMatch) {
      const rawName = nameMatch[1].trim();
      const childCount = Number(nameMatch[2]);
      if (!rawName) {
        currentName = normalizedParent;
      } else {
        const qualified = qualifyDnsChildNode(rawName, normalizedParent);
        currentName = qualified;
        if (
          childCount > 0 &&
          isValidDnsRecordName(qualified) &&
          qualified.toLowerCase() !== normalizedParent.toLowerCase()
        ) {
          const key = qualified.toLowerCase();
          if (!childNodesSet.has(key)) {
            childNodesSet.add(key);
            childNodes.push(qualified);
          }
        }
      }
      continue;
    }

    // Record line: "A: 192.168.44.10 (flags=f0, serial=12, ttl=900)"
    const recMatch = trimmed.match(/^([A-Z0-9]+):\s*(.+?)(?:\s*\((flags=[^)]*)\))?$/);
    if (!recMatch) continue;

    const rawType = recMatch[1].toUpperCase();
    if (!isValidDnsRecordType(rawType)) continue;

    const rawVal = recMatch[2].trim();
    const metaStr = recMatch[3] || '';
    const ttlMatch = metaStr.match(/ttl=(\d+)/i);
    const serialMatch = metaStr.match(/serial=(\d+)/i);
    const flagsMatch = metaStr.match(/flags=([^,\s)]+)/i);

    const ttl = ttlMatch ? Number(ttlMatch[1]) : 900;
    const serial = serialMatch ? Number(serialMatch[1]) : undefined;
    const flags = flagsMatch ? flagsMatch[1] : undefined;

    const { data, parsed } = parseRawDnsData(rawType, rawVal);
    records.push({
      id: makeDnsRecordId(normalizedZone, currentName, rawType, data),
      zone: normalizedZone,
      name: currentName,
      fqdn: computeRecordFqdn(currentName, normalizedZone),
      type: rawType,
      data,
      ttl,
      flags,
      serial,
      isSystemRecord: isSystemDnsRecord(normalizedZone, currentName, rawType),
      parsed,
    });
  }

  return { records: sortDnsRecords(records), childNodes };
}

export function parseSambaToolSoa(stdout: string): DnsSoaRecord | null {
  const m = stdout.match(
    /SOA:\s*serial=(\d+),\s*refresh=(\d+),\s*retry=(\d+),\s*expire=(\d+),\s*minttl=(\d+),\s*ns=([^,\s]+),\s*email=([^,\s)]+)/i
  );
  if (!m) return null;
  const ttlMatch = stdout.match(/SOA:[^\n]*ttl=(\d+)/i);
  return {
    serial: Number(m[1]),
    refresh: Number(m[2]),
    retry: Number(m[3]),
    expire: Number(m[4]),
    minTtl: Number(m[5]),
    primaryNs: stripTrailingDot(m[6]),
    responsiblePerson: stripTrailingDot(m[7]),
    ttl: ttlMatch ? Number(ttlMatch[1]) : 3600,
  };
}

export function parseSambaToolDnsQuery(stdout: string, zone: string): DnsRecordEntry[] {
  return parseSambaToolDnsQueryWithChildren(stdout, zone, '@').records;
}

function buildCredentialsFileContent(creds: DnsToolCredentials): string {
  let username = creds.principal.trim();
  let domain = (creds.workgroup || '').trim();
  const slashIdx = username.indexOf('\\');
  if (slashIdx > 0) {
    domain = username.slice(0, slashIdx).trim();
    username = username.slice(slashIdx + 1).trim();
  }
  const atIdx = username.indexOf('@');
  if (atIdx > 0 && !domain) {
    // Pass UPN cleanly; Samba handles username=user@REALM without domain override
  }
  const lines = [`username=${username}`, `password=${creds.password}`];
  if (domain) lines.push(`domain=${domain}`);
  return `${lines.join('\n')}\n`;
}

export async function runSambaToolDns(
  dnsArgs: string[],
  creds?: DnsToolCredentials | null,
  options?: { timeoutMs?: number; authFileOverride?: string | null }
): Promise<DnsExecResult> {
  const binPath = resolveBinary('samba-tool');
  const fullPreviewArgs = ['dns', ...dnsArgs, creds ? '-A <session-auth>' : '-P'];
  const command = formatCommandPreview('samba-tool', fullPreviewArgs, creds ? [creds.password] : []);
  const started = Date.now();

  if (!binPath) {
    return {
      exitCode: 127,
      stdout: '',
      stderr: 'Binary "samba-tool" not found on host. Switch to an AD Domain Controller peer server or install samba-tool.',
      durationMs: Date.now() - started,
      command,
    };
  }

  let ownAuthFile: string | null = null;
  try {
    const execArgs = ['dns', ...dnsArgs];
    if (options?.authFileOverride) {
      execArgs.push(`--authentication-file=${options.authFileOverride}`);
    } else if (creds && creds.principal && creds.password) {
      ownAuthFile = path.join(
        os.tmpdir(),
        `samba-console-dns-${process.pid}-${crypto.randomBytes(6).toString('hex')}.auth`
      );
      fs.writeFileSync(ownAuthFile, buildCredentialsFileContent(creds), { mode: 0o600 });
      execArgs.push(`--authentication-file=${ownAuthFile}`);
    } else {
      execArgs.push('-P');
    }

    const result = await execFileAsync(binPath, execArgs, {
      shell: false,
      timeout: options?.timeoutMs ?? 20000,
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
      stderr: String(e.stderr || e.message || 'samba-tool dns command failed'),
      durationMs: Date.now() - started,
      command,
    };
  } finally {
    if (ownAuthFile) {
      try {
        fs.unlinkSync(ownAuthFile);
      } catch {
        // ignore cleanup error
      }
    }
  }
}

async function withSharedDnsAuthFile<T>(
  creds: DnsToolCredentials | null | undefined,
  fn: (authFile: string | null) => Promise<T>
): Promise<T> {
  let authFile: string | null = null;
  try {
    if (creds && creds.principal && creds.password && resolveBinary('samba-tool')) {
      authFile = path.join(
        os.tmpdir(),
        `samba-console-dns-${process.pid}-${crypto.randomBytes(6).toString('hex')}.auth`
      );
      fs.writeFileSync(authFile, buildCredentialsFileContent(creds), { mode: 0o600 });
    }
    return await fn(authFile);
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

export async function listLiveDnsZones(
  serverName: string,
  creds?: DnsToolCredentials | null
): Promise<{ ok: boolean; zones: DnsZoneInfo[]; exec: DnsExecResult }> {
  const exec = await runSambaToolDns(['zonelist', serverName], creds);
  if (exec.exitCode !== 0) {
    return { ok: false, zones: [], exec };
  }
  return { ok: true, zones: parseSambaToolZoneList(exec.stdout), exec };
}

export async function queryLiveDnsRecords(
  serverName: string,
  zone: string,
  creds?: DnsToolCredentials | null,
  options?: { maxDepth?: number; maxNodes?: number; concurrency?: number }
): Promise<{
  ok: boolean;
  records: DnsRecordEntry[];
  nodeCount: number;
  truncated: boolean;
  soa: DnsSoaRecord | null;
  exec: DnsExecResult;
}> {
  const maxDepth = Math.max(0, Math.min(options?.maxDepth ?? 8, 12));
  const maxNodes = Math.max(1, Math.min(options?.maxNodes ?? 150, 400));
  const concurrency = Math.max(1, Math.min(options?.concurrency ?? 4, 8));

  return withSharedDnsAuthFile(creds, async (authFileOverride) => {
    const rootExec = await runSambaToolDns(['query', serverName, zone, '@', 'ALL'], creds, {
      timeoutMs: 25000,
      authFileOverride,
    });
    if (rootExec.exitCode !== 0) {
      return { ok: false, records: [], nodeCount: 1, truncated: false, soa: null, exec: rootExec };
    }
    const soa = parseSambaToolSoa(rootExec.stdout);

    const byId = new Map<string, DnsRecordEntry>();
    const visited = new Set<string>(['@']);
    const queue: Array<{ name: string; depth: number }> = [];
    let truncated = false;
    let nodeCount = 1;

    const rootParsed = parseSambaToolDnsQueryWithChildren(rootExec.stdout, zone, '@');
    for (const rec of rootParsed.records) {
      byId.set(rec.id, rec);
    }
    for (const child of rootParsed.childNodes) {
      const key = child.toLowerCase();
      if (!visited.has(key) && isValidDnsRecordName(child)) {
        visited.add(key);
        queue.push({ name: child, depth: 1 });
      }
    }

    while (queue.length > 0 && nodeCount < maxNodes) {
      const remainingBudget = maxNodes - nodeCount;
      const batch = queue.splice(0, Math.min(concurrency, remainingBudget));
      if (batch.length === 0) break;

      const results = await Promise.all(
        batch.map(async (item) => {
          const childExec = await runSambaToolDns(
            ['query', serverName, zone, item.name, 'ALL'],
            creds,
            { timeoutMs: 12000, authFileOverride }
          );
          return { item, childExec };
        })
      );

      for (const { item, childExec } of results) {
        nodeCount += 1;
        if (childExec.exitCode !== 0) continue;
        const parsed = parseSambaToolDnsQueryWithChildren(childExec.stdout, zone, item.name);
        for (const rec of parsed.records) {
          byId.set(rec.id, rec);
        }
        if (item.depth < maxDepth) {
          for (const nextChild of parsed.childNodes) {
            const key = nextChild.toLowerCase();
            if (!visited.has(key) && isValidDnsRecordName(nextChild)) {
              visited.add(key);
              queue.push({ name: nextChild, depth: item.depth + 1 });
            }
          }
        } else if (parsed.childNodes.length > 0) {
          truncated = true;
        }
      }
    }

    if (queue.length > 0) {
      truncated = true;
    }

    return {
      ok: true,
      records: sortDnsRecords(Array.from(byId.values())),
      nodeCount,
      truncated,
      soa,
      exec: rootExec,
    };
  });
}

export async function createLiveDnsZone(
  serverName: string,
  zone: string,
  creds?: DnsToolCredentials | null
): Promise<DnsExecResult> {
  return runSambaToolDns(['zonecreate', serverName, zone], creds);
}

export async function deleteLiveDnsZone(
  serverName: string,
  zone: string,
  creds?: DnsToolCredentials | null
): Promise<DnsExecResult> {
  return runSambaToolDns(['zonedelete', serverName, zone], creds);
}

export async function addLiveDnsRecord(
  serverName: string,
  zone: string,
  name: string,
  type: DnsRecordType,
  data: string,
  creds?: DnsToolCredentials | null
): Promise<DnsExecResult> {
  return runSambaToolDns(['add', serverName, zone, name, type, data], creds);
}

export async function updateLiveDnsRecord(
  serverName: string,
  zone: string,
  name: string,
  type: DnsRecordType,
  oldData: string,
  newData: string,
  creds?: DnsToolCredentials | null
): Promise<DnsExecResult> {
  return runSambaToolDns(['update', serverName, zone, name, type, oldData, newData], creds);
}

export async function deleteLiveDnsRecord(
  serverName: string,
  zone: string,
  name: string,
  type: DnsRecordType,
  data: string,
  creds?: DnsToolCredentials | null
): Promise<DnsExecResult> {
  return runSambaToolDns(['delete', serverName, zone, name, type, data], creds);
}

function makeSimRecord(
  zone: string,
  name: string,
  type: DnsRecordType,
  rawData: string,
  ttl = 900,
  serial = 10
): DnsRecordEntry {
  const normZone = normalizeZoneName(zone);
  const normName = normalizeRecordName(name);
  const { data, parsed } = parseRawDnsData(type, rawData);
  return {
    id: makeDnsRecordId(normZone, normName, type, data),
    zone: normZone,
    name: normName,
    fqdn: computeRecordFqdn(normName, normZone),
    type,
    data,
    ttl,
    flags: normName === '@' && type === 'NS' ? '600000f0' : 'f0',
    serial,
    isSystemRecord: isSystemDnsRecord(normZone, normName, type),
    parsed,
  };
}

export function ensureSimDnsData(
  store: StateStore,
  realm: string | null,
  hostname: string
): { zones: DnsZoneInfo[]; recordsByZone: Record<string, DnsRecordEntry[]> } {
  const state = store.get();
  const domain = normalizeZoneName(realm || 'corp.example.com');
  const msdcsZone = `_msdcs.${domain}`;
  const reverseZone = '44.168.192.in-addr.arpa';
  const dcHost = (hostname || 'dc1').split('.')[0].toLowerCase();
  const dcFqdn = `${dcHost}.${domain}`;

  if (!Array.isArray(state.simDnsZones) || state.simDnsZones.length === 0) {
    state.simDnsZones = [
      {
        name: domain,
        zoneType: 'primary',
        isReverse: false,
        isMsdcs: false,
        adIntegrated: true,
        dynamicUpdate: 'secure',
        version: 50,
      },
      {
        name: msdcsZone,
        zoneType: 'primary',
        isReverse: false,
        isMsdcs: true,
        adIntegrated: true,
        dynamicUpdate: 'secure',
        version: 50,
      },
      {
        name: reverseZone,
        zoneType: 'primary',
        isReverse: true,
        isMsdcs: false,
        adIntegrated: true,
        dynamicUpdate: 'secure',
        version: 50,
      },
    ];
    state.simDnsRecords = {
      [domain]: [
        makeSimRecord(domain, '@', 'NS', dcFqdn, 900, 1),
        makeSimRecord(domain, '@', 'A', '192.168.44.10', 600, 4),
        makeSimRecord(domain, dcHost, 'A', '192.168.44.10', 900, 2),
        makeSimRecord(domain, 'files', 'A', '192.168.44.20', 900, 6),
        makeSimRecord(domain, 'nextcloud', 'A', '192.168.44.30', 900, 8),
        makeSimRecord(domain, 'nas', 'CNAME', `files.${domain}`, 900, 9),
        makeSimRecord(domain, 'mail', 'A', '192.168.44.25', 900, 11),
        makeSimRecord(domain, '@', 'MX', `mail.${domain} 10`, 3600, 12),
        makeSimRecord(domain, '@', 'TXT', 'v=spf1 mx -all', 3600, 13),
        makeSimRecord(domain, '_ldap._tcp', 'SRV', `${dcFqdn} 389 0 100`, 900, 1),
        makeSimRecord(domain, '_kerberos._tcp', 'SRV', `${dcFqdn} 88 0 100`, 900, 1),
        makeSimRecord(domain, 'DomainDnsZones', 'A', '192.168.44.10', 600, 3),
        makeSimRecord(domain, 'ForestDnsZones', 'A', '192.168.44.10', 600, 3),
      ],
      [msdcsZone]: [
        makeSimRecord(msdcsZone, '@', 'NS', dcFqdn, 900, 1),
        makeSimRecord(msdcsZone, 'a1b2c3d4-e5f6-4789-8012-3456789abcde', 'CNAME', dcFqdn, 900, 2),
        makeSimRecord(msdcsZone, '_ldap._tcp.dc', 'SRV', `${dcFqdn} 389 0 100`, 900, 1),
        makeSimRecord(msdcsZone, '_kerberos._tcp.dc', 'SRV', `${dcFqdn} 88 0 100`, 900, 1),
        makeSimRecord(msdcsZone, '_ldap._tcp.Default-First-Site-Name._sites.dc', 'SRV', `${dcFqdn} 389 0 100`, 900, 1),
        makeSimRecord(msdcsZone, '_kerberos._tcp.Default-First-Site-Name._sites.dc', 'SRV', `${dcFqdn} 88 0 100`, 900, 1),
        makeSimRecord(msdcsZone, '_ldap._tcp.11111111-2222-3333-4444-555555555555.domains', 'SRV', `${dcFqdn} 389 0 100`, 900, 1),
        makeSimRecord(msdcsZone, 'gc', 'A', '192.168.44.10', 600, 2),
        makeSimRecord(msdcsZone, '_ldap._tcp.gc', 'SRV', `${dcFqdn} 3268 0 100`, 900, 1),
        makeSimRecord(msdcsZone, '_ldap._tcp.Default-First-Site-Name._sites.gc', 'SRV', `${dcFqdn} 3268 0 100`, 900, 1),
        makeSimRecord(msdcsZone, '_ldap._tcp.pdc', 'SRV', `${dcFqdn} 389 0 100`, 900, 1),
      ],
      [reverseZone]: [
        makeSimRecord(reverseZone, '@', 'NS', dcFqdn, 900, 1),
        makeSimRecord(reverseZone, '10', 'PTR', dcFqdn, 900, 2),
        makeSimRecord(reverseZone, '20', 'PTR', `files.${domain}`, 900, 6),
        makeSimRecord(reverseZone, '30', 'PTR', `nextcloud.${domain}`, 900, 8),
      ],
    };
    store.save();
  }

  if (!state.simDnsRecords || typeof state.simDnsRecords !== 'object') {
    state.simDnsRecords = {};
  }

  return {
    zones: state.simDnsZones,
    recordsByZone: state.simDnsRecords,
  };
}

const TSIG_ERROR_PATTERN =
  /TSIG|GSSAPI|GSS-TSIG|tkey|BADKEY|BADSIG|NOTAUTH|REFUSED|dns_tkey|kinit|no credentials|update failed|failed nsupdate/i;

export function isTsigOrDynamicUpdateError(output: string): boolean {
  return TSIG_ERROR_PATTERN.test(output || '');
}

export function summarizeDnsUpdateOutput(
  output: string,
  fallbackUsed: boolean,
  tsigErrorDetected: boolean
): DnsUpdateSummary {
  const text = output || '';
  const needMatch = text.match(/(\d+)\s+DNS updates and\s+(\d+)\s+DNS deletes needed/i);
  let updatesNeeded = 0;
  if (needMatch) {
    updatesNeeded = Number(needMatch[1]) + Number(needMatch[2]);
  }
  const failedMatch = text.match(/Failed update of\s+(\d+)\s+entries/i);
  const updatesFailed = failedMatch ? Number(failedMatch[1]) : 0;

  let updatesSucceeded = 0;
  if (needMatch && !failedMatch) {
    if (/No DNS updates needed/i.test(text)) {
      updatesSucceeded = 0;
    } else {
      updatesSucceeded = updatesNeeded;
    }
  } else if (needMatch && failedMatch) {
    updatesSucceeded = Math.max(0, updatesNeeded - updatesFailed);
  } else {
    const addedMatches = text.match(/Record added successfully|Successfully registered DNS/gi);
    updatesSucceeded = addedMatches ? addedMatches.length : 0;
  }

  return {
    updatesNeeded,
    updatesSucceeded,
    updatesFailed,
    tsigErrorDetected,
    fallbackUsed,
  };
}

function truncateLog(text: string, maxChars = 16000): string {
  const s = (text || '').trim();
  if (s.length <= maxChars) return s;
  return `${s.slice(0, maxChars)}\n... (output truncated)`;
}

async function execAllowlistedDnsUpdateBinary(
  binaryName: 'samba_dnsupdate' | 'net',
  args: string[],
  timeoutMs = 60000
): Promise<DnsExecResult> {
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
      stderr: String(e.stderr || e.message || `${binaryName} failed`),
      durationMs: Date.now() - started,
      command,
    };
  }
}

export async function runLiveSambaDnsUpdate(options: {
  role: SambaRole;
  allNames: boolean;
  tsigFallback: boolean;
  preferSambaTool: boolean;
  trigger: 'manual' | 'scheduled';
}): Promise<DnsUpdateRunResult> {
  const ranAt = new Date().toISOString();
  const started = Date.now();

  if (options.role === 'member') {
    const exec = await execAllowlistedDnsUpdateBinary('net', ['ads', 'dns', 'register', '-P']);
    const combined = `${exec.stdout}\n${exec.stderr}`;
    const tsigErrorDetected = exec.exitCode !== 0 && isTsigOrDynamicUpdateError(combined);
    const counts = summarizeDnsUpdateOutput(combined, false, tsigErrorDetected);
    const ok = exec.exitCode === 0;
    const summary = ok
      ? 'Member server DNS record registered with the AD domain controller.'
      : tsigErrorDetected
        ? 'DNS registration failed due to a TSIG/Kerberos authentication error.'
        : 'Member server DNS registration failed.';
    return {
      ok,
      mode: 'live',
      role: options.role,
      command: exec.command,
      fallbackCommand: null,
      fallbackUsed: false,
      tsigErrorDetected,
      exitCode: exec.exitCode,
      durationMs: Date.now() - started,
      summary,
      counts,
      stdout: truncateLog(exec.stdout),
      stderr: truncateLog(exec.stderr),
      ranAt,
      trigger: options.trigger,
    };
  }

  const primaryArgs = ['--verbose'];
  if (options.allNames) primaryArgs.push('--all-names');
  if (options.preferSambaTool) primaryArgs.push('--use-samba-tool');

  const primaryExec = await execAllowlistedDnsUpdateBinary('samba_dnsupdate', primaryArgs);
  const primaryCombined = `${primaryExec.stdout}\n${primaryExec.stderr}`;
  const tsigErrorDetected = isTsigOrDynamicUpdateError(primaryCombined);
  const shouldFallback =
    !options.preferSambaTool &&
    options.tsigFallback &&
    primaryExec.exitCode !== 127 &&
    (tsigErrorDetected || primaryExec.exitCode !== 0);

  if (!shouldFallback) {
    const counts = summarizeDnsUpdateOutput(primaryCombined, false, tsigErrorDetected);
    const ok = primaryExec.exitCode === 0 && counts.updatesFailed === 0;
    const summary = ok
      ? /No DNS updates needed/i.test(primaryCombined)
        ? 'All Active Directory DNS records are already up to date.'
        : counts.updatesNeeded > 0
          ? `Applied ${counts.updatesSucceeded} of ${counts.updatesNeeded} DNS update(s) successfully.`
          : 'Samba DNS update completed successfully.'
      : tsigErrorDetected
        ? 'DNS update encountered a TSIG/GSSAPI error. Enable fallback to --use-samba-tool or run it directly.'
        : `Samba DNS update finished with exit code ${primaryExec.exitCode}.`;
    return {
      ok,
      mode: 'live',
      role: options.role,
      command: primaryExec.command,
      fallbackCommand: null,
      fallbackUsed: false,
      tsigErrorDetected,
      exitCode: primaryExec.exitCode,
      durationMs: Date.now() - started,
      summary,
      counts,
      stdout: truncateLog(primaryExec.stdout),
      stderr: truncateLog(primaryExec.stderr),
      ranAt,
      trigger: options.trigger,
    };
  }

  // Automatic fallback to --use-samba-tool (RPC) after TSIG/dynamic update failure
  const fallbackArgs = ['--verbose'];
  if (options.allNames) fallbackArgs.push('--all-names');
  fallbackArgs.push('--use-samba-tool');

  const fallbackExec = await execAllowlistedDnsUpdateBinary('samba_dnsupdate', fallbackArgs);
  const fallbackCombined = `${fallbackExec.stdout}\n${fallbackExec.stderr}`;
  const fallbackCounts = summarizeDnsUpdateOutput(fallbackCombined, true, tsigErrorDetected);
  const ok = fallbackExec.exitCode === 0 && fallbackCounts.updatesFailed === 0;

  const combinedStdout = [
    '=== Primary attempt (GSS-TSIG) ===',
    primaryExec.stdout.trim() || '(no stdout)',
    '',
    '=== Automatic fallback (--use-samba-tool) ===',
    fallbackExec.stdout.trim() || '(no stdout)',
  ].join('\n');

  const combinedStderr = [
    primaryExec.stderr.trim() ? `[Primary] ${primaryExec.stderr.trim()}` : '',
    fallbackExec.stderr.trim() ? `[Fallback] ${fallbackExec.stderr.trim()}` : '',
  ]
    .filter(Boolean)
    .join('\n');

  const summary = ok
    ? tsigErrorDetected
      ? 'TSIG error detected — recovered automatically via --use-samba-tool.'
      : 'Primary DNS update failed — recovered automatically via --use-samba-tool.'
    : 'Both primary DNS update and --use-samba-tool fallback reported errors.';

  return {
    ok,
    mode: 'live',
    role: options.role,
    command: primaryExec.command,
    fallbackCommand: fallbackExec.command,
    fallbackUsed: true,
    tsigErrorDetected,
    exitCode: fallbackExec.exitCode,
    durationMs: Date.now() - started,
    summary,
    counts: fallbackCounts,
    stdout: truncateLog(combinedStdout),
    stderr: truncateLog(combinedStderr),
    ranAt,
    trigger: options.trigger,
  };
}

export function runSimulatedDnsUpdate(options: {
  role: SambaRole;
  hostname: string;
  realm: string | null;
  allNames: boolean;
  tsigFallback: boolean;
  preferSambaTool: boolean;
  trigger: 'manual' | 'scheduled';
}): DnsUpdateRunResult {
  const ranAt = new Date().toISOString();
  const domain = normalizeZoneName(options.realm || 'corp.example.com');
  const host = (options.hostname || 'dc1').split('.')[0].toLowerCase();

  if (options.role === 'member') {
    const command = 'net ads dns register -P';
    return {
      ok: true,
      mode: 'simulator',
      role: options.role,
      command,
      fallbackCommand: null,
      fallbackUsed: false,
      tsigErrorDetected: false,
      exitCode: 0,
      durationMs: 145,
      summary: `Registered ${host}.${domain} in AD DNS (simulator).`,
      counts: {
        updatesNeeded: 1,
        updatesSucceeded: 1,
        updatesFailed: 0,
        tsigErrorDetected: false,
        fallbackUsed: false,
      },
      stdout: `Successfully registered DNS name ${host}.${domain}`,
      stderr: '',
      ranAt,
      trigger: options.trigger,
    };
  }

  const primaryArgs = ['--verbose'];
  if (options.allNames) primaryArgs.push('--all-names');
  if (options.preferSambaTool) primaryArgs.push('--use-samba-tool');
  const command = `samba_dnsupdate ${primaryArgs.join(' ')}`;
  const simulateTsigRecovery = !options.preferSambaTool && options.tsigFallback;
  const fallbackCommand = simulateTsigRecovery
    ? `samba_dnsupdate --verbose${options.allNames ? ' --all-names' : ''} --use-samba-tool`
    : null;

  return {
    ok: true,
    mode: 'simulator',
    role: options.role,
    command,
    fallbackCommand,
    fallbackUsed: simulateTsigRecovery,
    tsigErrorDetected: simulateTsigRecovery,
    exitCode: 0,
    durationMs: simulateTsigRecovery ? 620 : 340,
    summary: simulateTsigRecovery
      ? 'TSIG error detected — recovered automatically via --use-samba-tool (simulator).'
      : 'All Active Directory DNS records are up to date (simulator).',
    counts: {
      updatesNeeded: options.allNames ? 18 : 2,
      updatesSucceeded: options.allNames ? 18 : 2,
      updatesFailed: 0,
      tsigErrorDetected: simulateTsigRecovery,
      fallbackUsed: simulateTsigRecovery,
    },
    stdout: simulateTsigRecovery
      ? [
          '=== Primary attempt (GSS-TSIG) ===',
          'IPs: [\'192.168.44.10\']',
          `2 DNS updates and 0 DNS deletes needed for ${domain}`,
          'update (nsupdate): A ' + `${host}.${domain} 192.168.44.10`,
          'TSIG error with server: tsig verify failure',
          'Failed nsupdate: 2',
          '',
          '=== Automatic fallback (--use-samba-tool) ===',
          'Calling samba_dnsupdate with --use-samba-tool',
          `Successfully verified SRV and A records for ${host}.${domain}.`,
        ].join('\n')
      : [
          `IPs: ['192.168.44.10']`,
          `No DNS updates needed for ${domain}`,
          `Verified ${host}.${domain} and _msdcs.${domain} records.`,
        ].join('\n'),
    stderr: simulateTsigRecovery ? '[Primary] ; TSIG error with server: tsig verify failure' : '',
    ranAt,
    trigger: options.trigger,
  };
}
