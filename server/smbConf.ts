import type {
  ConfigValidationResult,
  DnsBackend,
  ParsedConfigSection,
  SambaRole,
  SmbShare,
  TestparmIssue,
} from '../src/types.ts';
import { realmToBaseDn } from './validation.ts';

const RESERVED_SECTIONS = new Set(['global', 'ipc$']);

export function parseSmbConf(raw: string): ParsedConfigSection[] {
  const sections: ParsedConfigSection[] = [];
  let current: ParsedConfigSection | null = null;

  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const secMatch = line.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      current = { name: secMatch[1].trim(), options: [] };
      sections.push(current);
      continue;
    }
    const eqIndex = line.indexOf('=');
    if (eqIndex > 0 && current) {
      const key = line.slice(0, eqIndex).trim().toLowerCase();
      const value = line.slice(eqIndex + 1).trim();
      current.options.push({ key, value });
    }
  }
  return sections;
}

export function getOption(section: ParsedConfigSection | undefined, key: string): string | undefined {
  if (!section) return undefined;
  const target = key.toLowerCase();
  const found = [...section.options].reverse().find((opt) => opt.key === target);
  return found?.value;
}

function parseBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  const norm = value.toLowerCase();
  if (['yes', 'true', '1', 'on'].includes(norm)) return true;
  if (['no', 'false', '0', 'off'].includes(norm)) return false;
  return fallback;
}

function parseList(value: string | undefined): string[] {
  if (!value) return [];
  const tokens: string[] = [];
  let current = '';
  let inQuote = false;
  let quoteChar = '';

  const flush = () => {
    const cleaned = current.trim();
    if (cleaned) tokens.push(cleaned);
    current = '';
  };

  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    if (inQuote) {
      if (ch === quoteChar) {
        inQuote = false;
        quoteChar = '';
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inQuote = true;
      quoteChar = ch;
      continue;
    }
    if (ch === ',' || /\s/.test(ch)) {
      flush();
      continue;
    }
    current += ch;
  }
  flush();
  return tokens;
}

export function formatPrincipalList(items: string[]): string {
  return items
    .map((item) => (/[\s,]/.test(item) ? `"${item}"` : item))
    .join(' ');
}

export interface DetectedSambaConfig {
  role: SambaRole;
  realm: string | null;
  workgroup: string;
  baseDn: string | null;
  dnsBackend: DnsBackend | null;
  dnsForwarder: string | null;
  shares: SmbShare[];
}

export function detectConfigFromSmbConf(raw: string): DetectedSambaConfig {
  const sections = parseSmbConf(raw);
  const global = sections.find((s) => s.name.toLowerCase() === 'global');
  const serverRole = (getOption(global, 'server role') || '').toLowerCase();
  const security = (getOption(global, 'security') || '').toLowerCase();
  const realmRaw = getOption(global, 'realm') || '';
  const realm = realmRaw ? realmRaw.toUpperCase() : null;
  const workgroup = (getOption(global, 'workgroup') || 'WORKGROUP').toUpperCase();
  const dnsForwarder = getOption(global, 'dns forwarder') || null;
  const serverServices = (getOption(global, 'server services') || '').toLowerCase();

  let role: SambaRole = 'standalone';
  if (serverRole.includes('active directory domain controller')) {
    role = 'ad_dc';
  } else if (serverRole.includes('member server') || security === 'ads' || security === 'domain') {
    role = 'member';
  }

  let dnsBackend: DnsBackend | null = null;
  if (role === 'ad_dc') {
    if (serverServices.includes('-dns')) {
      dnsBackend = 'BIND9_DLZ';
    } else {
      dnsBackend = 'SAMBA_INTERNAL';
    }
  }

  const shares: SmbShare[] = [];
  for (const section of sections) {
    if (RESERVED_SECTIONS.has(section.name.toLowerCase())) continue;
    const knownKeys = new Set([
      'path',
      'comment',
      'browseable',
      'browsable',
      'read only',
      'writable',
      'writeable',
      'guest ok',
      'public',
      'valid users',
      'invalid users',
      'read list',
      'write list',
      'admin users',
      'force user',
      'force group',
      'create mask',
      'create mode',
      'directory mask',
      'directory mode',
      'vfs objects',
    ]);
    const extraOptions = section.options.filter((opt) => !knownKeys.has(opt.key));
    const readOnlyVal = getOption(section, 'read only');
    const writableVal = getOption(section, 'writable') ?? getOption(section, 'writeable');
    const readOnly =
      readOnlyVal !== undefined
        ? parseBool(readOnlyVal, true)
        : writableVal !== undefined
          ? !parseBool(writableVal, false)
          : true;

    shares.push({
      id: section.name.toLowerCase().replace(/[^a-z0-9_-]/g, '-'),
      name: section.name,
      path:
        getOption(section, 'path') ||
        (section.name.toLowerCase() === 'homes' ? '%H (user home directory)' : `/srv/samba/${section.name.toLowerCase()}`),
      comment: getOption(section, 'comment') || '',
      browseable: parseBool(getOption(section, 'browseable') ?? getOption(section, 'browsable'), true),
      readOnly,
      guestOk: parseBool(getOption(section, 'guest ok') ?? getOption(section, 'public'), false),
      validUsers: parseList(getOption(section, 'valid users')),
      invalidUsers: parseList(getOption(section, 'invalid users')),
      readList: parseList(getOption(section, 'read list')),
      writeList: parseList(getOption(section, 'write list')),
      adminUsers: parseList(getOption(section, 'admin users')),
      forceUser: getOption(section, 'force user') || '',
      forceGroup: getOption(section, 'force group') || '',
      createMask: getOption(section, 'create mask') || getOption(section, 'create mode') || '0664',
      directoryMask:
        getOption(section, 'directory mask') || getOption(section, 'directory mode') || '0775',
      vfsObjects: parseList(getOption(section, 'vfs objects')),
      extraOptions,
    });
  }

  return {
    role,
    realm,
    workgroup,
    baseDn: realm ? realmToBaseDn(realm) : null,
    dnsBackend,
    dnsForwarder,
    shares,
  };
}

export function serializeShareSection(share: SmbShare): string {
  const lines: string[] = [`[${share.name}]`];
  if (share.comment) lines.push(`    comment = ${share.comment}`);
  lines.push(`    path = ${share.path}`);
  lines.push(`    browseable = ${share.browseable ? 'yes' : 'no'}`);
  lines.push(`    read only = ${share.readOnly ? 'yes' : 'no'}`);
  lines.push(`    guest ok = ${share.guestOk ? 'yes' : 'no'}`);
  if (share.validUsers.length) lines.push(`    valid users = ${formatPrincipalList(share.validUsers)}`);
  if (share.invalidUsers.length) lines.push(`    invalid users = ${formatPrincipalList(share.invalidUsers)}`);
  if (share.readList.length) lines.push(`    read list = ${formatPrincipalList(share.readList)}`);
  if (share.writeList.length) lines.push(`    write list = ${formatPrincipalList(share.writeList)}`);
  if (share.adminUsers.length) lines.push(`    admin users = ${formatPrincipalList(share.adminUsers)}`);
  if (share.forceUser) lines.push(`    force user = ${share.forceUser}`);
  if (share.forceGroup) lines.push(`    force group = ${share.forceGroup}`);
  if (share.createMask) lines.push(`    create mask = ${share.createMask}`);
  if (share.directoryMask) lines.push(`    directory mask = ${share.directoryMask}`);
  if (share.vfsObjects.length) lines.push(`    vfs objects = ${share.vfsObjects.join(' ')}`);
  for (const extra of share.extraOptions) {
    if (extra.key.trim() && extra.value.trim()) {
      lines.push(`    ${extra.key.trim()} = ${extra.value.trim()}`);
    }
  }
  return lines.join('\n');
}

export function upsertShareInSmbConf(raw: string, share: SmbShare): string {
  const target = share.name.toLowerCase();
  const block = serializeShareSection(share);
  const lines = raw.split(/\r?\n/);
  const result: string[] = [];
  let skipping = false;
  let replaced = false;

  for (const line of lines) {
    const trimmed = line.trim();
    const secMatch = trimmed.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      if (skipping) skipping = false;
      if (secMatch[1].trim().toLowerCase() === target) {
        if (!replaced) {
          result.push(...block.split('\n'));
          replaced = true;
        }
        skipping = true;
        continue;
      }
    }
    if (!skipping) result.push(line);
  }

  if (!replaced) {
    while (result.length > 0 && result[result.length - 1].trim() === '') {
      result.pop();
    }
    result.push('', ...block.split('\n'), '');
  }

  return `${result.join('\n').trimEnd()}\n`;
}

export function removeShareFromSmbConf(raw: string, shareName: string): string {
  const target = shareName.toLowerCase();
  const lines = raw.split(/\r?\n/);
  const result: string[] = [];
  let skipping = false;

  for (const line of lines) {
    const trimmed = line.trim();
    const secMatch = trimmed.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      skipping = secMatch[1].trim().toLowerCase() === target;
    }
    if (!skipping) result.push(line);
  }

  return `${result.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd()}\n`;
}

export function buildDefaultStandaloneConf(hostname: string): string {
  const shortHost = hostname.split('.')[0].toUpperCase().slice(0, 15) || 'SAMBA';
  return `# Samba configuration — Standalone File Server
[global]
    workgroup = WORKGROUP
    netbios name = ${shortHost}
    server string = Samba File Server (${shortHost})
    server role = standalone server
    security = user
    map to guest = Bad User
    log file = /var/log/samba/log.%m
    max log size = 1000
    logging = file
    panic action = /usr/share/samba/panic-action %d
    vfs objects = acl_xattr
    map acl inherit = yes
    min protocol = SMB2

[shared]
    comment = General team files
    path = /srv/samba/shared
    browseable = yes
    read only = no
    guest ok = no
    valid users = @sambashare root
    create mask = 0664
    directory mask = 0775
    vfs objects = acl_xattr recycle
`;
}

export function buildAdDcConf(params: {
  hostname: string;
  realm: string;
  workgroup: string;
  dnsBackend: DnsBackend;
  dnsForwarder?: string;
  useRfc2307: boolean;
  existingShares: SmbShare[];
}): string {
  const shortHost = params.hostname.split('.')[0].toUpperCase().slice(0, 15) || 'DC01';
  const realmUpper = params.realm.toUpperCase();
  const realmLower = params.realm.toLowerCase();
  const lines: string[] = [
    `# Global parameters — Provisioned by Samba & AD Console`,
    `[global]`,
    `    netbios name = ${shortHost}`,
    `    realm = ${realmUpper}`,
    `    workgroup = ${params.workgroup.toUpperCase()}`,
    `    server role = active directory domain controller`,
  ];
  if (params.dnsBackend === 'BIND9_DLZ') {
    lines.push(`    server services = s3fs, rpc, nbt, wrepl, ldap, cldap, kdc, drepl, winbindd, ntp_signd, kcc, dnsupdate`);
  } else if (params.dnsForwarder) {
    lines.push(`    dns forwarder = ${params.dnsForwarder}`);
  }
  if (params.useRfc2307) {
    lines.push(`    idmap_ldb:use rfc2307 = yes`);
  }
  lines.push(
    `    min protocol = SMB2`,
    `    tls enabled = yes`,
    ``,
    `[sysvol]`,
    `    path = /var/lib/samba/sysvol`,
    `    read only = no`,
    ``,
    `[netlogon]`,
    `    path = /var/lib/samba/sysvol/${realmLower}/scripts`,
    `    read only = no`,
  );

  for (const share of params.existingShares) {
    const lower = share.name.toLowerCase();
    if (lower === 'sysvol' || lower === 'netlogon') continue;
    lines.push('', serializeShareSection(share));
  }

  return `${lines.join('\n')}\n`;
}

export function buildMemberConf(params: {
  hostname: string;
  realm: string;
  workgroup: string;
  existingShares: SmbShare[];
}): string {
  const shortHost = params.hostname.split('.')[0].toUpperCase().slice(0, 15) || 'FS01';
  const lines: string[] = [
    `# Global parameters — Joined AD Member Server`,
    `[global]`,
    `    workgroup = ${params.workgroup.toUpperCase()}`,
    `    netbios name = ${shortHost}`,
    `    realm = ${params.realm.toUpperCase()}`,
    `    server role = member server`,
    `    security = ADS`,
    `    kerberos method = secrets and keytab`,
    `    winbind use default domain = yes`,
    `    winbind enum users = yes`,
    `    winbind enum groups = yes`,
    `    winbind refresh tickets = yes`,
    `    idmap config * : backend = tdb`,
    `    idmap config * : range = 3000-7999`,
    `    idmap config ${params.workgroup.toUpperCase()} : backend = rid`,
    `    idmap config ${params.workgroup.toUpperCase()} : range = 10000-999999`,
    `    vfs objects = acl_xattr`,
    `    map acl inherit = yes`,
    `    store dos attributes = yes`,
    `    min protocol = SMB2`,
  ];

  for (const share of params.existingShares) {
    const lower = share.name.toLowerCase();
    if (lower === 'sysvol' || lower === 'netlogon') continue;
    lines.push('', serializeShareSection(share));
  }

  return `${lines.join('\n')}\n`;
}

export function validateSmbConfLocally(raw: string): ConfigValidationResult {
  const issues: TestparmIssue[] = [];
  const lines = raw.split(/\r?\n/);
  let currentSection: string | null = null;
  let hasGlobal = false;
  const seenSections = new Set<string>();
  const validRoles = ['standalone server', 'member server', 'active directory domain controller', 'auto'];

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;

    if (trimmed.startsWith('[')) {
      if (!trimmed.endsWith(']') || trimmed.length < 3) {
        issues.push({ level: 'error', line: lineNum, message: `Malformed section header: "${trimmed}".` });
        continue;
      }
      const name = trimmed.slice(1, -1).trim();
      if (!name) {
        issues.push({ level: 'error', line: lineNum, message: 'Section header cannot be empty.' });
        continue;
      }
      const lower = name.toLowerCase();
      if (seenSections.has(lower)) {
        issues.push({ level: 'warning', line: lineNum, message: `Duplicate section [${name}] detected.` });
      }
      seenSections.add(lower);
      currentSection = lower;
      if (lower === 'global') hasGlobal = true;
      continue;
    }

    if (!currentSection) {
      issues.push({ level: 'error', line: lineNum, message: `Directive outside of any [section]: "${trimmed}".` });
      continue;
    }

    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) {
      issues.push({ level: 'error', line: lineNum, message: `Expected key = value syntax: "${trimmed}".` });
      continue;
    }

    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    const value = trimmed.slice(eqIdx + 1).trim();

    if (currentSection === 'global' && key === 'server role') {
      if (!validRoles.includes(value.toLowerCase())) {
        issues.push({
          level: 'warning',
          line: lineNum,
          message: `Unusual server role "${value}". Expected one of: ${validRoles.join(', ')}.`,
        });
      }
    }
    if (currentSection === 'global' && key === 'security') {
      if (!['user', 'ads', 'domain', 'auto'].includes(value.toLowerCase())) {
        issues.push({ level: 'error', line: lineNum, message: `Invalid security parameter "${value}".` });
      }
    }
    if (currentSection !== 'global' && key === 'path' && value && !value.startsWith('/')) {
      issues.push({ level: 'warning', line: lineNum, message: `Share path "${value}" should be an absolute POSIX path.` });
    }
    if ((key === 'create mask' || key === 'directory mask') && value && !/^0?[0-7]{3,4}$/.test(value)) {
      issues.push({ level: 'error', line: lineNum, message: `Invalid octal mask "${value}" for ${key}.` });
    }
    if ((key === 'read only' || key === 'browseable' || key === 'guest ok') && value) {
      if (!['yes', 'no', 'true', 'false', '0', '1'].includes(value.toLowerCase())) {
        issues.push({ level: 'error', line: lineNum, message: `Expected boolean (yes/no) for ${key}, got "${value}".` });
      }
    }
    if (key === 'server max protocol' && value.toLowerCase() === 'nt1') {
      issues.push({ level: 'warning', line: lineNum, message: 'SMBv1 (NT1) is deprecated and insecure.' });
    }
  }

  if (!hasGlobal) {
    issues.push({ level: 'error', line: null, message: 'Missing required [global] section.' });
  }

  const detected = detectConfigFromSmbConf(raw);
  if (detected.role === 'ad_dc' && !detected.realm) {
    issues.push({ level: 'error', line: null, message: 'Active Directory DC role requires a "realm" parameter in [global].' });
  }
  if (detected.role === 'member' && !detected.realm) {
    issues.push({ level: 'warning', line: null, message: 'Domain member role normally specifies "realm" in [global].' });
  }

  const sections = parseSmbConf(raw);
  const normalized = sections
    .map((sec) => {
      const header = `[${sec.name}]`;
      const body = sec.options.map((o) => `\t${o.key} = ${o.value}`).join('\n');
      return body ? `${header}\n${body}` : header;
    })
    .join('\n\n');

  const hasError = issues.some((i) => i.level === 'error');
  return {
    valid: !hasError,
    role: detected.role,
    issues,
    normalized,
    command: 'testparm -s /etc/samba/smb.conf',
  };
}
