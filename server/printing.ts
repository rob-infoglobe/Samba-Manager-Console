import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import AdmZip from 'adm-zip';
import type {
  CupsInstallStatus,
  DiscoveredTcpPrinter,
  ParsedInfDriver,
  ParsedInfModel,
  PrintJob,
  PrintQueue,
  SimPrintState,
  StagedDriverPackage,
  WindowsPrintDriver,
} from '../src/types.ts';
import { resolveBinary } from './cli.ts';
import type { StateStore } from './store.ts';
import type { DnsToolCredentials } from './dns.ts';

const execFileAsync = promisify(execFile);

export const DEFAULT_PRINT_DOLLAR_PATH = '/var/lib/samba/drivers';
export const DEFAULT_SPOOL_PATH = '/var/spool/samba';
export const STAGED_DRIVERS_DIR = path.resolve(process.cwd(), 'data', 'print-drivers-staging');

export const ALLOWED_DRIVER_EXTENSIONS = new Set([
  '.inf',
  '.cat',
  '.dll',
  '.gpd',
  '.ppd',
  '.ini',
  '.dat',
  '.icm',
  '.icc',
  '.xml',
  '.chm',
  '.hlp',
  '.bud',
  '.bin',
  '.cfg',
  '.drv',
  '.txt',
  '.json',
  '.gdl',
  '.ntf',
  '.pcd',
  '.pnf',
]);

const MAX_PACKAGE_FILES = 120;
const MAX_SINGLE_FILE_BYTES = 18 * 1024 * 1024;
const MAX_TOTAL_PACKAGE_BYTES = 30 * 1024 * 1024;
const MAX_SCAN_HOSTS = 254;
const TCP_PORTS: Array<9100 | 631 | 515> = [9100, 631, 515];

// ---------------- Validators ----------------

export function isValidQueueName(name: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(name) && !name.includes('..');
}

export function isValidPrinterHost(host: string): boolean {
  const h = host.trim();
  if (!h || h.length > 253) return false;
  if (net.isIPv4(h)) return true;
  if (net.isIPv6(h)) return true;
  return /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/.test(h);
}

export function isValidDeviceUri(uri: string): boolean {
  const u = uri.trim();
  if (!u || u.length > 320 || /[\s'"`$;|&<>\\]/.test(u)) return false;
  try {
    const parsed = new URL(u);
    return ['socket:', 'ipp:', 'ipps:', 'lpd:', 'http:', 'https:'].includes(parsed.protocol) && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

export function isValidDriverName(name: string): boolean {
  const n = name.trim();
  return n.length >= 2 && n.length <= 128 && !/[\r\n\0"'`$;|&<>]/.test(n);
}

export function isValidAdPrincipal(principal: string): boolean {
  const p = principal.trim();
  return p.length >= 1 && p.length <= 128 && /^[A-Za-z0-9._@\\ -]+$/.test(p) && !p.startsWith('-');
}

export function isSafeDriverFilename(filename: string): boolean {
  const base = path.basename(filename);
  if (!base || base !== filename || base.startsWith('.') || base.includes('\0')) return false;
  if (/[/\\]/.test(filename)) return false;
  const ext = path.extname(base).toLowerCase();
  return ALLOWED_DRIVER_EXTENSIONS.has(ext) && /^[A-Za-z0-9._()-]+$/.test(base);
}

export function isValidStagedId(id: string): boolean {
  return /^drv-[a-f0-9]{12}$/.test(id);
}

export function isValidJobId(jobId: string): boolean {
  return /^[A-Za-z0-9._-]{1,64}$/.test(jobId) && !jobId.startsWith('-');
}

export function buildDeviceUri(host: string, port: 9100 | 631 | 515, queuePath = ''): string {
  const cleanHost = host.includes(':') ? `[${host}]` : host.trim();
  if (port === 9100) return `socket://${cleanHost}:9100`;
  if (port === 631) {
    const cleanPath = queuePath.trim().replace(/^\/+/, '') || 'ipp/print';
    return `ipp://${cleanHost}:631/${cleanPath}`;
  }
  const cleanQueue = queuePath.trim().replace(/^\/+/, '') || 'lp';
  return `lpd://${cleanHost}/${cleanQueue}`;
}

export function expandCidr24OrSmaller(cidr: string): string[] | null {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return null;
  const ip = parts[0].trim();
  const prefix = Number(parts[1]);
  if (!net.isIPv4(ip) || !Number.isInteger(prefix) || prefix < 24 || prefix > 32) {
    return null;
  }
  const octets = ip.split('.').map(Number);
  const ipInt = ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (ipInt & mask) >>> 0;
  const size = 2 ** (32 - prefix);

  const hosts: string[] = [];
  if (size <= 2) {
    for (let i = 0; i < size; i++) {
      const addr = (network + i) >>> 0;
      hosts.push(`${(addr >>> 24) & 255}.${(addr >>> 16) & 255}.${(addr >>> 8) & 255}.${addr & 255}`);
    }
  } else {
    for (let i = 1; i < size - 1 && hosts.length < MAX_SCAN_HOSTS; i++) {
      const addr = (network + i) >>> 0;
      hosts.push(`${(addr >>> 24) & 255}.${(addr >>> 16) & 255}.${(addr >>> 8) & 255}.${addr & 255}`);
    }
  }
  return hosts;
}

// ---------------- Safe CLI Runners ----------------

export interface PrintExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  command: string;
  durationMs: number;
}

export async function runPrintBinary(
  binaryName: string,
  args: string[],
  timeoutMs = 15_000,
  envExtra?: Record<string, string>
): Promise<PrintExecResult> {
  const started = Date.now();
  const bin = resolveBinary(binaryName);
  const preview = [binaryName, ...args].join(' ');
  if (!bin) {
    return {
      exitCode: 127,
      stdout: '',
      stderr: `Binary "${binaryName}" was not found on this host.`,
      command: preview,
      durationMs: Date.now() - started,
    };
  }
  try {
    const { stdout, stderr } = await execFileAsync(bin, args, {
      timeout: timeoutMs,
      maxBuffer: 4 * 1024 * 1024,
      shell: false,
      env: envExtra ? { ...process.env, ...envExtra } : process.env,
    });
    return {
      exitCode: 0,
      stdout: stdout || '',
      stderr: stderr || '',
      command: preview,
      durationMs: Date.now() - started,
    };
  } catch (err: unknown) {
    const e = err as { code?: number; stdout?: string; stderr?: string; message?: string };
    return {
      exitCode: typeof e.code === 'number' ? e.code : 1,
      stdout: e.stdout || '',
      stderr: e.stderr || e.message || 'Command execution failed.',
      command: preview,
      durationMs: Date.now() - started,
    };
  }
}

export async function runWithTempAuthFile(
  binaryName: string,
  argsBeforeAuth: string[],
  creds: DnsToolCredentials | null,
  opts?: { useKerberosFallback?: boolean; timeoutMs?: number }
): Promise<PrintExecResult> {
  const timeoutMs = opts?.timeoutMs ?? 15_000;
  if (!creds?.password) {
    const extra = opts?.useKerberosFallback ? ['-P'] : ['-N'];
    return runPrintBinary(binaryName, [...argsBeforeAuth, ...extra], timeoutMs);
  }
  const tmpFile = path.join(os.tmpdir(), `samba-print-auth-${crypto.randomUUID()}.cred`);
  try {
    const cleanPrincipal = creds.principal.replace(/[\r\n]/g, '');
    const usernamePart = cleanPrincipal.includes('@') ? cleanPrincipal.split('@')[0] : cleanPrincipal;
    const lines = [
      `username=${usernamePart}`,
      `password=${creds.password.replace(/[\r\n]/g, '')}`,
    ];
    const domainPart = creds.workgroup || (creds.realm ? creds.realm.split('.')[0].toUpperCase() : '');
    if (domainPart) {
      lines.push(`domain=${domainPart.replace(/[\r\n]/g, '')}`);
    }
    fs.writeFileSync(tmpFile, `${lines.join('\n')}\n`, { mode: 0o600 });
    fs.chmodSync(tmpFile, 0o600);
    return await runPrintBinary(binaryName, [...argsBeforeAuth, '-A', tmpFile], timeoutMs);
  } finally {
    try {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    } catch {
      // ignore cleanup failure
    }
  }
}

// ---------------- CUPS Detection & Installer ----------------

export function detectPackageManager(): 'apt-get' | 'dnf' | 'yum' | 'zypper' | 'unknown' {
  if (resolveBinary('apt-get')) return 'apt-get';
  if (resolveBinary('dnf')) return 'dnf';
  if (resolveBinary('yum')) return 'yum';
  if (resolveBinary('zypper')) return 'zypper';
  return 'unknown';
}

export function getCupsInstallSpec(pm: CupsInstallStatus['packageManager']): {
  packages: string[];
  installCommand: string;
  args: string[];
} {
  if (pm === 'apt-get') {
    return {
      packages: ['cups', 'cups-client', 'cups-bsd'],
      installCommand: 'apt-get update && apt-get install -y cups cups-client cups-bsd',
      args: ['install', '-y', 'cups', 'cups-client', 'cups-bsd'],
    };
  }
  if (pm === 'dnf') {
    return {
      packages: ['cups', 'cups-client'],
      installCommand: 'dnf install -y cups cups-client',
      args: ['install', '-y', 'cups', 'cups-client'],
    };
  }
  if (pm === 'yum') {
    return {
      packages: ['cups', 'cups-client'],
      installCommand: 'yum install -y cups cups-client',
      args: ['install', '-y', 'cups', 'cups-client'],
    };
  }
  if (pm === 'zypper') {
    return {
      packages: ['cups', 'cups-client'],
      installCommand: 'zypper --non-interactive install cups cups-client',
      args: ['--non-interactive', 'install', 'cups', 'cups-client'],
    };
  }
  return {
    packages: ['cups', 'cups-client'],
    installCommand: 'Install the "cups" and "cups-client" packages using your Linux distribution package manager.',
    args: [],
  };
}

export async function detectLiveCupsStatus(): Promise<CupsInstallStatus> {
  const pm = detectPackageManager();
  const spec = getCupsInstallSpec(pm);
  const installed = resolveBinary('lpadmin') !== null && resolveBinary('lpstat') !== null;
  let running = false;
  let enabled = false;
  if (resolveBinary('systemctl')) {
    const [activeRes, enabledRes] = await Promise.all([
      runPrintBinary('systemctl', ['is-active', 'cups'], 5000),
      runPrintBinary('systemctl', ['is-enabled', 'cups'], 5000),
    ]);
    running = activeRes.stdout.trim() === 'active';
    enabled = enabledRes.stdout.trim() === 'enabled';
  } else if (installed) {
    const r = await runPrintBinary('lpstat', ['-r'], 5000);
    running = /scheduler is running/i.test(r.stdout);
  }
  const isRoot = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
  return {
    installed,
    running,
    enabled,
    packageManager: pm,
    missingPackages: installed ? [] : spec.packages,
    installCommand: spec.installCommand,
    canAutoInstall: pm !== 'unknown' && isRoot,
  };
}

// ---------------- TCP Printer Probing & Subnet Scan ----------------

export function probeTcpPort(host: string, port: number, timeoutMs = 450): Promise<{ open: boolean; latencyMs: number }> {
  return new Promise((resolve) => {
    const started = Date.now();
    const socket = new net.Socket();
    let settled = false;
    const finish = (open: boolean) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ open, latencyMs: Date.now() - started });
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, host);
  });
}

export async function probeTcpPrinterHost(host: string, ports: Array<9100 | 631 | 515> = TCP_PORTS): Promise<DiscoveredTcpPrinter[]> {
  const results = await Promise.all(
    ports.map(async (port) => {
      const res = await probeTcpPort(host, port, 600);
      const protocol: DiscoveredTcpPrinter['protocol'] = port === 9100 ? 'socket' : port === 631 ? 'ipp' : 'lpd';
      return {
        host,
        port,
        protocol,
        suggestedUri: buildDeviceUri(host, port),
        latencyMs: res.latencyMs,
        reachable: res.open,
      };
    })
  );
  return results.filter((r) => r.reachable);
}

export async function scanSubnetForPrinters(cidr: string): Promise<DiscoveredTcpPrinter[]> {
  const hosts = expandCidr24OrSmaller(cidr);
  if (!hosts) {
    throw new Error('CIDR range must be IPv4 /24 or smaller (max 254 hosts).');
  }
  const found: DiscoveredTcpPrinter[] = [];
  const concurrency = 24;
  let index = 0;

  const worker = async () => {
    while (index < hosts.length) {
      const host = hosts[index++];
      const open = await probeTcpPrinterHost(host);
      for (const hit of open) found.push(hit);
    }
  };

  await Promise.all(Array.from({ length: Math.min(concurrency, hosts.length) }, () => worker()));
  return found.sort((a, b) => a.host.localeCompare(b.host, undefined, { numeric: true }) || a.port - b.port);
}

// ---------------- Pure Parsers ----------------

export function parseLpstatPrinters(
  statusOutput: string,
  uriOutput: string,
  optionsOutput = ''
): PrintQueue[] {
  const uriMap = new Map<string, string>();
  for (const rawLine of uriOutput.split(/\r?\n/)) {
    const m = rawLine.match(/^device for\s+([^:]+):\s*(.+)$/i);
    if (m) uriMap.set(m[1].trim(), m[2].trim());
  }

  const descMap = new Map<string, string>();
  const locMap = new Map<string, string>();
  let curName = '';
  for (const rawLine of optionsOutput.split(/\r?\n/)) {
    const head = rawLine.match(/^printer\s+(\S+)\s+/i);
    if (head) {
      curName = head[1].trim();
      continue;
    }
    if (!curName) continue;
    const descMatch = rawLine.match(/^\s*Description:\s*(.+)$/i);
    if (descMatch) descMap.set(curName, descMatch[1].trim());
    const locMatch = rawLine.match(/^\s*Location:\s*(.+)$/i);
    if (locMatch) locMap.set(curName, locMatch[1].trim());
  }

  const queues: PrintQueue[] = [];
  const lines = statusOutput.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    const m = line.match(/^printer\s+(\S+)\s+(?:now printing\s+\S+\.\s+)?(is idle|disabled|is printing)(.*)$/i);
    if (!m) continue;
    const name = m[1].trim();
    const stateText = m[2].toLowerCase();
    const state: PrintQueue['state'] = stateText.includes('disabled')
      ? 'stopped'
      : stateText.includes('printing')
        ? 'printing'
        : 'idle';
    const enabled = state !== 'stopped';
    const rest = m[3] || '';
    const acceptingJobs = !/not accepting/i.test(rest);
    const deviceUri = uriMap.get(name) || '';
    const mode: PrintQueue['mode'] = deviceUri ? 'raw' : 'raw';

    queues.push({
      name,
      description: descMap.get(name) || '',
      location: locMap.get(name) || '',
      deviceUri,
      mode,
      enabled,
      acceptingJobs,
      shared: true,
      publishInAd: false,
      state,
      stateReason: rest.trim(),
      boundDriver: null,
      activeJobs: 0,
    });
  }
  return queues.sort((a, b) => a.name.localeCompare(b.name));
}

export function parseLpqJobs(stdout: string): PrintJob[] {
  const jobs: PrintJob[] = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || /^Rank\s+Owner/i.test(line) || /no entries/i.test(line)) continue;
    const m = line.match(/^(active|\d+\w*)\s+(\S+)\s+(\d+)\s+(.+?)\s+(\d+)\s+bytes$/i);
    if (!m) continue;
    const rank = m[1].toLowerCase();
    jobs.push({
      id: m[3],
      printer: 'default',
      owner: m[2],
      title: m[4].trim(),
      sizeBytes: Number(m[5]) || 0,
      submittedAt: new Date().toISOString(),
      status: rank === 'active' ? 'printing' : 'queued',
    });
  }
  return jobs;
}

export function parseRpcEnumDrivers(stdout: string): WindowsPrintDriver[] {
  const drivers: WindowsPrintDriver[] = [];
  let currentEnv = 'Windows x64';
  let current: Partial<WindowsPrintDriver> | null = null;

  const flush = () => {
    if (!current?.name) return;
    const arch: WindowsPrintDriver['architecture'] = /ARM64/i.test(currentEnv)
      ? 'Windows ARM64'
      : /x86|W32/i.test(currentEnv)
        ? 'Windows NT x86'
        : 'Windows x64';
    drivers.push({
      name: current.name,
      architecture: arch,
      version: current.version === 'v4' ? 'v4' : 'v3',
      environment: currentEnv,
      driverFile: current.driverFile || '',
      configFile: current.configFile || '',
      dataFile: current.dataFile || '',
      helpFile: current.helpFile || '',
      assignedQueues: [],
    });
    current = null;
  };

  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    const envMatch = line.match(/^\[(.+)\]$/);
    if (envMatch) {
      flush();
      currentEnv = envMatch[1].trim();
      continue;
    }
    const nameMatch = line.match(/^Printer Driver Info \d+:\s*$/i);
    if (nameMatch) {
      flush();
      current = {};
      continue;
    }
    if (!current) continue;
    const verMatch = line.match(/^Version:\s*\[(\d+)\]/i);
    if (verMatch) current.version = verMatch[1] === '4' ? 'v4' : 'v3';
    const dName = line.match(/^Driver Name:\s*\[(.+?)\]/i);
    if (dName) current.name = dName[1].trim();
    const dPath = line.match(/^Driver Path:\s*\[(.+?)\]/i);
    if (dPath) current.driverFile = path.basename(dPath[1].replace(/\\/g, '/'));
    const dataPath = line.match(/^Datafile:\s*\[(.+?)\]/i);
    if (dataPath) current.dataFile = path.basename(dataPath[1].replace(/\\/g, '/'));
    const cfgPath = line.match(/^Configfile:\s*\[(.+?)\]/i);
    if (cfgPath) current.configFile = path.basename(cfgPath[1].replace(/\\/g, '/'));
    const hlpPath = line.match(/^Helpfile:\s*\[(.+?)\]/i);
    if (hlpPath) current.helpFile = path.basename(hlpPath[1].replace(/\\/g, '/'));
  }
  flush();
  return drivers;
}

export function parseRpcEnumPrinters(stdout: string): Map<string, string> {
  const driverByPrinter = new Map<string, string>();
  let currentPrinter = '';
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    const shareMatch = line.match(/^sharename:\[(.+?)\]/i);
    if (shareMatch) {
      currentPrinter = shareMatch[1].trim();
      continue;
    }
    const nameMatch = line.match(/^printername:\[.*?\\([^\\\]]+)\]/i);
    if (nameMatch) {
      currentPrinter = nameMatch[1].trim();
      continue;
    }
    const drvMatch = line.match(/^drivername:\[(.+?)\]/i);
    if (drvMatch && currentPrinter) {
      const drv = drvMatch[1].trim();
      if (drv) driverByPrinter.set(currentPrinter, drv);
    }
  }
  return driverByPrinter;
}

export function parsePrintOperatorRights(stdout: string): string[] {
  const accounts: string[] = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || /^SePrintOperatorPrivilege/i.test(line) || /Successfully/i.test(line)) continue;
    accounts.push(line);
  }
  return Array.from(new Set(accounts)).sort((a, b) => a.localeCompare(b));
}

// ---------------- Windows .inf Driver Parser ----------------

function parseIniSections(content: string): Map<string, string[]> {
  const sections = new Map<string, string[]>();
  let current = '';
  for (const rawLine of content.split(/\r?\n/)) {
    const noComment = rawLine.replace(/;.*$/, '').trim();
    if (!noComment) continue;
    const secMatch = noComment.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      current = secMatch[1].trim().toLowerCase();
      if (!sections.has(current)) sections.set(current, []);
      continue;
    }
    if (!current) continue;
    sections.get(current)!.push(noComment);
  }
  return sections;
}

function unquote(val: string): string {
  const t = val.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1).trim();
  }
  return t;
}

function resolveInfToken(value: string, stringsMap: Map<string, string>): string {
  return value.replace(/%([^%]+)%/g, (_m, key: string) => stringsMap.get(key.toLowerCase()) || `%${key}%`);
}

export function parseWindowsInfFile(infFilename: string, content: string): ParsedInfDriver {
  const sections = parseIniSections(content);
  const warnings: string[] = [];

  const stringsMap = new Map<string, string>();
  for (const line of sections.get('strings') || []) {
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    stringsMap.set(line.slice(0, eq).trim().toLowerCase(), unquote(line.slice(eq + 1)));
  }

  let classType = 'Printer';
  let version: ParsedInfDriver['version'] = 'v3';
  for (const line of sections.get('version') || []) {
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim().toLowerCase();
    const v = unquote(line.slice(eq + 1));
    if (k === 'class') classType = v;
    if (k === 'classversion' && v.startsWith('4')) version = 'v4';
  }
  if (/printer/i.test(classType) === false) {
    warnings.push(`INF Class is "${classType}" instead of "Printer". Verify this is a Windows print driver.`);
  }

  // Also detect v4 from PrintConfig/CoreDriverDependencies
  if (content.match(/DriverVer.*|PackageAware\s*=\s*TRUE|RequiredClass\s*=/i) && /ClassVersion\s*=\s*4|XPSDrv|V4Driver/i.test(content)) {
    version = 'v4';
  }

  let manufacturer = 'Unknown';
  const modelSectionCandidates: string[] = [];
  let architecture: ParsedInfDriver['architecture'] = 'Unknown';

  for (const line of sections.get('manufacturer') || []) {
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    manufacturer = resolveInfToken(unquote(line.slice(0, eq)), stringsMap);
    const rhsParts = line
      .slice(eq + 1)
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const baseModelSec = rhsParts[0];
    const targets = rhsParts.slice(1);
    if (targets.some((t) => /ntamd64/i.test(t))) {
      architecture = 'Windows x64';
      const amd = targets.find((t) => /ntamd64/i.test(t))!;
      modelSectionCandidates.push(`${baseModelSec}.${amd}`.toLowerCase());
    } else if (targets.some((t) => /ntarm64/i.test(t))) {
      architecture = 'Windows ARM64';
      const arm = targets.find((t) => /ntarm64/i.test(t))!;
      modelSectionCandidates.push(`${baseModelSec}.${arm}`.toLowerCase());
    } else if (targets.some((t) => /ntx86/i.test(t))) {
      architecture = 'Windows NT x86';
      const x86 = targets.find((t) => /ntx86/i.test(t))!;
      modelSectionCandidates.push(`${baseModelSec}.${x86}`.toLowerCase());
    } else if (baseModelSec) {
      modelSectionCandidates.push(baseModelSec.toLowerCase());
    }
  }

  const referencedSet = new Set<string>();
  const models: ParsedInfModel[] = [];
  const seenModels = new Set<string>();

  for (const secKey of modelSectionCandidates) {
    const lines = sections.get(secKey) || sections.get(secKey.replace(/\.ntamd64.*$/, '.ntamd64')) || [];
    for (const line of lines) {
      const eq = line.indexOf('=');
      if (eq <= 0) continue;
      const modelName = resolveInfToken(unquote(line.slice(0, eq)), stringsMap).trim();
      if (!modelName || seenModels.has(modelName.toLowerCase())) continue;
      seenModels.add(modelName.toLowerCase());

      const installSection = line.slice(eq + 1).split(',')[0].trim();
      const instLines = sections.get(installSection.toLowerCase()) || [];
      let driverFile = '';
      let configFile = '';
      let dataFile = '';
      let helpFile = '';
      const dependentFiles: string[] = [];

      for (const il of instLines) {
        const ieq = il.indexOf('=');
        if (ieq <= 0) continue;
        const ik = il.slice(0, ieq).trim().toLowerCase();
        const iv = unquote(il.slice(ieq + 1));
        if (ik === 'driverfile') driverFile = path.basename(iv);
        if (ik === 'configfile') configFile = path.basename(iv);
        if (ik === 'datafile') dataFile = path.basename(iv);
        if (ik === 'helpfile') helpFile = path.basename(iv);
        if (ik === 'copyfiles') {
          for (const ref of iv.split(',').map((s) => s.trim()).filter(Boolean)) {
            if (ref.startsWith('@')) {
              const single = path.basename(ref.slice(1));
              dependentFiles.push(single);
              referencedSet.add(single);
            } else {
              for (const fl of sections.get(ref.toLowerCase()) || []) {
                const fname = path.basename(fl.split(',')[0].trim());
                if (fname) {
                  dependentFiles.push(fname);
                  referencedSet.add(fname);
                }
              }
            }
          }
        }
      }

      for (const f of [driverFile, configFile, dataFile, helpFile]) {
        if (f) referencedSet.add(f);
      }

      models.push({
        name: modelName,
        installSection,
        driverFile,
        configFile,
        dataFile,
        helpFile,
        dependentFiles: Array.from(new Set(dependentFiles)).slice(0, 60),
      });
    }
  }

  if (models.length === 0) {
    warnings.push('No printer model entries found under [Manufacturer]. You can still register a driver name manually.');
  }
  if (architecture !== 'Windows x64' && architecture !== 'Unknown') {
    warnings.push(`Detected architecture "${architecture}". Windows 10/11 64-bit clients require "Windows x64" drivers.`);
  }
  if (version === 'v4') {
    warnings.push('Detected a v4 driver package. Registering v4 drivers is most reliable via Windows Print Management (printmanagement.msc).');
  }

  return {
    infFile: path.basename(infFilename),
    manufacturer,
    classType,
    architecture,
    version,
    models: models.slice(0, 40),
    referencedFiles: Array.from(referencedSet).sort(),
    warnings,
  };
}

// ---------------- Safe Driver Staging (.zip / individual files) ----------------

export function stageDriverPackageFromFiles(
  uploads: Array<{ filename: string; contentBase64: string }>,
  zipBase64?: string,
  zipFilename?: string
): StagedDriverPackage {
  fs.mkdirSync(STAGED_DRIVERS_DIR, { recursive: true });
  const id = `drv-${crypto.randomBytes(6).toString('hex')}`;
  const targetDir = path.join(STAGED_DRIVERS_DIR, id);
  fs.mkdirSync(targetDir, { recursive: true });

  const writtenFiles: string[] = [];
  let totalBytes = 0;
  let infContent = '';
  let infName = '';

  const saveSafeFile = (rawName: string, buffer: Buffer) => {
    if (writtenFiles.length >= MAX_PACKAGE_FILES) {
      throw new Error(`Driver package exceeds maximum file count (${MAX_PACKAGE_FILES}).`);
    }
    if (buffer.length > MAX_SINGLE_FILE_BYTES) {
      throw new Error(`File "${rawName}" exceeds the 18 MB single-file limit.`);
    }
    totalBytes += buffer.length;
    if (totalBytes > MAX_TOTAL_PACKAGE_BYTES) {
      throw new Error('Total driver package size exceeds the 30 MB limit.');
    }
    const baseName = path.basename(rawName.replace(/\\/g, '/'));
    if (!isSafeDriverFilename(baseName)) {
      throw new Error(`Rejected unsupported or unsafe driver file: "${baseName}".`);
    }
    const dest = path.resolve(targetDir, baseName);
    if (!dest.startsWith(targetDir + path.sep)) {
      throw new Error('Blocked unsafe file path outside staging directory.');
    }
    fs.writeFileSync(dest, buffer, { mode: 0o644 });
    writtenFiles.push(baseName);
    if (!infName && baseName.toLowerCase().endsWith('.inf')) {
      infName = baseName;
      infContent = buffer.toString('utf8');
    }
  };

  try {
    if (zipBase64) {
      const zipBuf = Buffer.from(zipBase64, 'base64');
      if (zipBuf.length > MAX_TOTAL_PACKAGE_BYTES) {
        throw new Error(`Archive "${zipFilename || 'driver.zip'}" exceeds the 30 MB limit.`);
      }
      const zip = new AdmZip(zipBuf);
      const entries = zip.getEntries();
      for (const entry of entries) {
        if (entry.isDirectory) continue;
        const normalizedEntry = entry.entryName.replace(/\\/g, '/');
        if (normalizedEntry.includes('..') || path.isAbsolute(normalizedEntry)) {
          throw new Error(`Blocked unsafe archive path: "${entry.entryName}".`);
        }
        const ext = path.extname(normalizedEntry).toLowerCase();
        if (!ALLOWED_DRIVER_EXTENSIONS.has(ext)) {
          continue; // skip non-driver clutter like README/DS_Store/.exe safely
        }
        const data = entry.getData();
        saveSafeFile(path.basename(normalizedEntry), data);
      }
    }

    for (const file of uploads) {
      const buf = Buffer.from(file.contentBase64, 'base64');
      saveSafeFile(file.filename, buf);
    }

    if (writtenFiles.length === 0) {
      throw new Error('No allowed driver files (.inf, .cat, .dll, .gpd, .ppd, etc.) were found in the upload.');
    }

    const parsed: ParsedInfDriver = infName
      ? parseWindowsInfFile(infName, infContent)
      : {
          infFile: '',
          manufacturer: 'Unknown',
          classType: 'Printer',
          architecture: 'Windows x64',
          version: 'v3',
          models: [],
          referencedFiles: [],
          warnings: ['No .inf file was included. Upload the driver .inf file to inspect model names automatically.'],
        };

    const pkg: StagedDriverPackage = {
      id,
      infFile: parsed.infFile,
      manufacturer: parsed.manufacturer,
      architecture: parsed.architecture,
      version: parsed.version,
      stagedDir: targetDir,
      fileCount: writtenFiles.length,
      totalBytes,
      files: Array.from(new Set(writtenFiles)).sort(),
      models: parsed.models,
      warnings: parsed.warnings,
      stagedAt: new Date().toISOString(),
      registeredModels: [],
    };
    fs.writeFileSync(path.join(targetDir, '.package.json'), JSON.stringify(pkg, null, 2), 'utf8');
    return pkg;
  } catch (err) {
    fs.rmSync(targetDir, { recursive: true, force: true });
    throw err;
  }
}

export function listStagedDriverPackages(): StagedDriverPackage[] {
  if (!fs.existsSync(STAGED_DRIVERS_DIR)) return [];
  const results: StagedDriverPackage[] = [];
  for (const name of fs.readdirSync(STAGED_DRIVERS_DIR)) {
    if (!isValidStagedId(name)) continue;
    const metaFile = path.join(STAGED_DRIVERS_DIR, name, '.package.json');
    if (!fs.existsSync(metaFile)) continue;
    try {
      results.push(JSON.parse(fs.readFileSync(metaFile, 'utf8')) as StagedDriverPackage);
    } catch {
      // ignore corrupted entry
    }
  }
  return results.sort((a, b) => b.stagedAt.localeCompare(a.stagedAt));
}

export function saveStagedDriverPackageMeta(pkg: StagedDriverPackage): void {
  if (!isValidStagedId(pkg.id)) return;
  const metaFile = path.join(STAGED_DRIVERS_DIR, pkg.id, '.package.json');
  fs.writeFileSync(metaFile, JSON.stringify(pkg, null, 2), 'utf8');
}

export function deleteStagedDriverPackage(id: string): boolean {
  if (!isValidStagedId(id)) return false;
  const targetDir = path.resolve(STAGED_DRIVERS_DIR, id);
  if (!targetDir.startsWith(STAGED_DRIVERS_DIR + path.sep)) return false;
  if (!fs.existsSync(targetDir)) return false;
  fs.rmSync(targetDir, { recursive: true, force: true });
  return true;
}

// ---------------- smb.conf Printing Stanza Builder ----------------

export function buildRecommendedPrintingSnippet(printDollarPath = DEFAULT_PRINT_DOLLAR_PATH, spoolPath = DEFAULT_SPOOL_PATH): string {
  return `[global]
    printing = cups
    printcap name = cups
    load printers = yes
    cups options = raw
    rpcd_spoolss:idle_seconds = 300
    spoolss: architecture = Windows x64

[printers]
    comment = All Printers
    path = ${spoolPath}
    browseable = no
    printable = yes
    guest ok = no
    read only = yes

[print$]
    comment = Printer Drivers
    path = ${printDollarPath}
    browseable = yes
    read only = no
    guest ok = no
    write list = root, @"Domain Admins"`;
}

export function inspectSmbConfPrinting(raw: string): {
  printingMode: string | null;
  hasPrintersSection: boolean;
  hasPrintDollarSection: boolean;
  printDollarPath: string;
  spoolPath: string;
} {
  let current = '';
  let printingMode: string | null = null;
  let hasPrintersSection = false;
  let hasPrintDollarSection = false;
  let printDollarPath = DEFAULT_PRINT_DOLLAR_PATH;
  let spoolPath = DEFAULT_SPOOL_PATH;

  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const sec = line.match(/^\[([^\]]+)\]$/);
    if (sec) {
      current = sec[1].trim().toLowerCase();
      if (current === 'printers') hasPrintersSection = true;
      if (current === 'print$') hasPrintDollarSection = true;
      continue;
    }
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim().toLowerCase();
    const v = line.slice(eq + 1).trim();
    if (current === 'global' && k === 'printing') printingMode = v;
    if (current === 'print$' && k === 'path' && v) printDollarPath = v;
    if (current === 'printers' && k === 'path' && v) spoolPath = v;
  }

  return { printingMode, hasPrintersSection, hasPrintDollarSection, printDollarPath, spoolPath };
}

export function mergePrintingStanzasIntoSmbConf(
  raw: string,
  printDollarPath = DEFAULT_PRINT_DOLLAR_PATH,
  spoolPath = DEFAULT_SPOOL_PATH
): string {
  const lines = raw.split(/\r?\n/);
  const info = inspectSmbConfPrinting(raw);

  // Ensure printing options in [global]
  const globalUpdates: Array<[string, string]> = [
    ['printing', 'cups'],
    ['printcap name', 'cups'],
    ['load printers', 'yes'],
    ['cups options', 'raw'],
    ['spoolss: architecture', 'Windows x64'],
  ];

  const findSectionRange = (name: string): { start: number; end: number } | null => {
    let start = -1;
    for (let i = 0; i < lines.length; i++) {
      const t = lines[i].trim();
      const sec = t.match(/^\[([^\]]+)\]$/);
      if (sec) {
        if (start >= 0) return { start, end: i };
        if (sec[1].trim().toLowerCase() === name.toLowerCase()) start = i;
      }
    }
    return start >= 0 ? { start, end: lines.length } : null;
  };

  let globalRange = findSectionRange('global');
  if (!globalRange) {
    lines.unshift('[global]', '');
    globalRange = { start: 0, end: lines.length };
  }
  for (const [key, val] of globalUpdates) {
    let updated = false;
    for (let i = globalRange.start + 1; i < globalRange.end; i++) {
      const t = lines[i].trim();
      if (t.startsWith('#') || t.startsWith(';')) continue;
      const eq = t.indexOf('=');
      if (eq > 0 && t.slice(0, eq).trim().toLowerCase() === key) {
        const indent = lines[i].match(/^(\s*)/)?.[1] || '    ';
        lines[i] = `${indent}${key} = ${val}`;
        updated = true;
        break;
      }
    }
    if (!updated) {
      let insertAt = globalRange.end;
      while (insertAt > globalRange.start + 1 && lines[insertAt - 1].trim() === '') insertAt--;
      lines.splice(insertAt, 0, `    ${key} = ${val}`);
      globalRange.end++;
    }
  }

  let out = lines.join('\n').replace(/\s+$/, '');
  if (!info.hasPrintersSection) {
    out += `\n\n[printers]
    comment = All Printers
    path = ${spoolPath}
    browseable = no
    printable = yes
    guest ok = no
    read only = yes`;
  }
  if (!info.hasPrintDollarSection) {
    out += `\n\n[print$]
    comment = Printer Drivers
    path = ${printDollarPath}
    browseable = yes
    read only = no
    guest ok = no
    write list = root, @"Domain Admins"`;
  }
  return `${out}\n`;
}

// ---------------- Simulator Seed ----------------

export function ensureSimPrintingState(store: StateStore, realm: string | null): SimPrintState {
  const state = store.get();
  if (!state.simPrinting) {
    const domainPrefix = realm ? realm.split('.')[0].toUpperCase() : 'CORP';
    const drivers: WindowsPrintDriver[] = [
      {
        name: 'HP Universal Printing PCL 6',
        architecture: 'Windows x64',
        version: 'v3',
        environment: 'Windows x64',
        driverFile: 'unidrv.dll',
        configFile: 'unidrvui.dll',
        dataFile: 'hpcu255u.gpd',
        helpFile: 'unidrv.hlp',
        assignedQueues: ['HP-Floor2-Laser'],
      },
      {
        name: 'Canon Generic Plus PCL6',
        architecture: 'Windows x64',
        version: 'v3',
        environment: 'Windows x64',
        driverFile: 'CNLB0M_D1234.DLL',
        configFile: 'CNLB0MUI_D1234.DLL',
        dataFile: 'CNLB0M_D1234.GPD',
        assignedQueues: ['Canon-Color-MFP'],
      },
    ];
    const queues: PrintQueue[] = [
      {
        name: 'HP-Floor2-Laser',
        description: 'HP LaserJet Enterprise M507 (Floor 2)',
        location: 'Building A - Floor 2 Copy Room',
        deviceUri: 'socket://192.168.1.40:9100',
        mode: 'raw',
        enabled: true,
        acceptingJobs: true,
        shared: true,
        publishInAd: true,
        state: 'idle',
        stateReason: '',
        boundDriver: 'HP Universal Printing PCL 6',
        activeJobs: 1,
      },
      {
        name: 'Canon-Color-MFP',
        description: 'Canon imageRUNNER ADVANCE DX Color MFP',
        location: 'Building A - Lobby',
        deviceUri: 'ipp://192.168.1.41:631/ipp/print',
        mode: 'raw',
        enabled: true,
        acceptingJobs: true,
        shared: true,
        publishInAd: true,
        state: 'idle',
        stateReason: '',
        boundDriver: 'Canon Generic Plus PCL6',
        activeJobs: 0,
      },
    ];
    const jobs: PrintJob[] = [
      {
        id: '104',
        printer: 'HP-Floor2-Laser',
        owner: 'j.miller',
        title: 'Q4 Budget Summary.pdf',
        sizeBytes: 428_032,
        submittedAt: new Date(Date.now() - 45_000).toISOString(),
        status: 'printing',
      },
    ];
    state.simPrinting = {
      cupsInstalled: false,
      cupsRunning: false,
      cupsEnabled: false,
      directoriesReady: false,
      queues,
      jobs,
      drivers,
      stagedPackages: [],
      privileges: [`${domainPrefix}\\Domain Admins`],
    };
    store.save();
  }
  return state.simPrinting;
}
