import crypto from 'node:crypto';
import type {
  GpoPolicyScope,
  GpoRegistryEntry,
  GpoRegistryValueType,
  GpoScriptEngine,
  GpoScriptEntry,
  GpoScriptPhase,
  GpoScriptsSettings,
  GpoSecurityPolicySettings,
} from '../src/types.ts';

// MS-GPOL PReg binary format constants
const PREG_SIGNATURE = Buffer.from([0x50, 0x52, 0x65, 0x67]); // "PReg"
const PREG_VERSION = 1;

const REG_TYPE_TO_CODE: Record<GpoRegistryValueType, number> = {
  REG_SZ: 1,
  REG_EXPAND_SZ: 2,
  REG_BINARY: 3,
  REG_DWORD: 4,
  REG_MULTI_SZ: 7,
  REG_QWORD: 11,
};

const CODE_TO_REG_TYPE: Record<number, GpoRegistryValueType> = {
  1: 'REG_SZ',
  2: 'REG_EXPAND_SZ',
  3: 'REG_BINARY',
  4: 'REG_DWORD',
  7: 'REG_MULTI_SZ',
  11: 'REG_QWORD',
};

// AD Group Policy Client Side Extension (CSE) GUID pairs
export const CSE_MACHINE_REGISTRY = '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]';
export const CSE_USER_REGISTRY = '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F73-3407-48AE-BA88-E8213C6761F1}]';
export const CSE_MACHINE_SECURITY = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]';
export const CSE_MACHINE_SCRIPTS = '[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]';
export const CSE_USER_SCRIPTS = '[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B66650-4972-11D1-A7CA-0000F87571E3}]';

export function makeRegistryEntryId(scope: GpoPolicyScope, key: string, valueName: string): string {
  return `reg-${crypto.createHash('sha1').update(`${scope}:${key.toLowerCase()}:${valueName.toLowerCase()}`).digest('hex').slice(0, 10)}`;
}

function encodeUtf16LeNull(str: string): Buffer {
  return Buffer.from(`${str}\0`, 'utf16le');
}

function readUtf16LeUntilNull(buf: Buffer, startOffset: number): { value: string; nextOffset: number } | null {
  let pos = startOffset;
  while (pos + 1 < buf.length) {
    if (buf[pos] === 0 && buf[pos + 1] === 0) {
      return {
        value: buf.subarray(startOffset, pos).toString('utf16le'),
        nextOffset: pos + 2,
      };
    }
    pos += 2;
  }
  return null;
}

function expectUtf16Char(buf: Buffer, offset: number, ch: string): number | null {
  if (offset + 1 >= buf.length) return null;
  const code = ch.charCodeAt(0);
  if (buf.readUInt16LE(offset) !== code) return null;
  return offset + 2;
}

export function parseRegistryPol(buf: Buffer, scope: GpoPolicyScope): GpoRegistryEntry[] {
  if (buf.length < 8) return [];
  if (!buf.subarray(0, 4).equals(PREG_SIGNATURE)) return [];
  const version = buf.readUInt32LE(4);
  if (version !== PREG_VERSION) return [];

  const entries: GpoRegistryEntry[] = [];
  let offset = 8;

  while (offset < buf.length) {
    const afterOpen = expectUtf16Char(buf, offset, '[');
    if (afterOpen === null) break;
    offset = afterOpen;

    const keyRead = readUtf16LeUntilNull(buf, offset);
    if (!keyRead) break;
    offset = keyRead.nextOffset;

    const afterSep1 = expectUtf16Char(buf, offset, ';');
    if (afterSep1 === null) break;
    offset = afterSep1;

    const valRead = readUtf16LeUntilNull(buf, offset);
    if (!valRead) break;
    offset = valRead.nextOffset;

    const afterSep2 = expectUtf16Char(buf, offset, ';');
    if (afterSep2 === null || offset + 4 > buf.length) break;
    offset = afterSep2;

    const typeCode = buf.readUInt32LE(offset);
    offset += 4;

    const afterSep3 = expectUtf16Char(buf, offset, ';');
    if (afterSep3 === null || offset + 4 > buf.length) break;
    offset = afterSep3;

    const size = buf.readUInt32LE(offset);
    offset += 4;

    const afterSep4 = expectUtf16Char(buf, offset, ';');
    if (afterSep4 === null || afterSep4 + size > buf.length) break;
    offset = afterSep4;

    const dataBuf = buf.subarray(offset, offset + size);
    offset += size;

    const afterClose = expectUtf16Char(buf, offset, ']');
    if (afterClose === null) break;
    offset = afterClose;

    const rawValueName = valRead.value;
    const isDelete = rawValueName.toLowerCase().startsWith('**del.');
    const valueName = isDelete ? rawValueName.slice(6) : rawValueName;
    const type: GpoRegistryValueType = CODE_TO_REG_TYPE[typeCode] || 'REG_BINARY';

    let data = '';
    if (isDelete) {
      data = '';
    } else if (type === 'REG_SZ' || type === 'REG_EXPAND_SZ') {
      data = dataBuf.toString('utf16le').replace(/\0+$/, '');
    } else if (type === 'REG_DWORD') {
      data = dataBuf.length >= 4 ? String(dataBuf.readUInt32LE(0)) : '0';
    } else if (type === 'REG_QWORD') {
      data = dataBuf.length >= 8 ? dataBuf.readBigUInt64LE(0).toString() : '0';
    } else if (type === 'REG_MULTI_SZ') {
      const decoded = dataBuf.toString('utf16le');
      data = decoded
        .split('\0')
        .filter((s) => s.length > 0)
        .join('\n');
    } else {
      data = dataBuf.toString('hex').toUpperCase();
    }

    entries.push({
      id: makeRegistryEntryId(scope, keyRead.value, valueName),
      key: keyRead.value,
      valueName,
      type,
      data,
      ...(isDelete ? { deleteValue: true } : {}),
    });
  }

  return entries;
}

export function serializeRegistryPol(entries: GpoRegistryEntry[]): Buffer {
  const chunks: Buffer[] = [];
  const header = Buffer.alloc(8);
  PREG_SIGNATURE.copy(header, 0);
  header.writeUInt32LE(PREG_VERSION, 4);
  chunks.push(header);

  const openBracket = Buffer.from('[', 'utf16le');
  const closeBracket = Buffer.from(']', 'utf16le');
  const sep = Buffer.from(';', 'utf16le');

  for (const entry of entries) {
    const key = entry.key.replace(/^\\+/, '').replace(/\\+$/, '');
    if (!key) continue;
    const rawValueName = entry.deleteValue ? `**del.${entry.valueName}` : entry.valueName;

    let typeCode = REG_TYPE_TO_CODE[entry.type] || 1;
    let dataBuf: Buffer;

    if (entry.deleteValue) {
      // MS-GPOL **del.<name> entries use REG_SZ with single space or null byte
      typeCode = REG_TYPE_TO_CODE.REG_SZ;
      dataBuf = encodeUtf16LeNull(' ');
    } else if (entry.type === 'REG_SZ' || entry.type === 'REG_EXPAND_SZ') {
      dataBuf = encodeUtf16LeNull(entry.data || '');
    } else if (entry.type === 'REG_DWORD') {
      const num = parseDwordValue(entry.data);
      dataBuf = Buffer.alloc(4);
      dataBuf.writeUInt32LE(num, 0);
    } else if (entry.type === 'REG_QWORD') {
      const big = parseQwordValue(entry.data);
      dataBuf = Buffer.alloc(8);
      dataBuf.writeBigUInt64LE(big, 0);
    } else if (entry.type === 'REG_MULTI_SZ') {
      const items = (entry.data || '')
        .split(/\r?\n/)
        .map((s) => s.replace(/\0/g, ''))
        .filter((s) => s.length > 0);
      dataBuf = Buffer.from(`${items.join('\0')}\0\0`, 'utf16le');
    } else {
      const cleanedHex = (entry.data || '').replace(/[^0-9a-fA-F]/g, '');
      const evenHex = cleanedHex.length % 2 === 1 ? `0${cleanedHex}` : cleanedHex;
      dataBuf = Buffer.from(evenHex, 'hex');
    }

    const typeBuf = Buffer.alloc(4);
    typeBuf.writeUInt32LE(typeCode, 0);
    const sizeBuf = Buffer.alloc(4);
    sizeBuf.writeUInt32LE(dataBuf.length, 0);

    chunks.push(
      openBracket,
      encodeUtf16LeNull(key),
      sep,
      encodeUtf16LeNull(rawValueName),
      sep,
      typeBuf,
      sep,
      sizeBuf,
      sep,
      dataBuf,
      closeBracket
    );
  }

  return Buffer.concat(chunks);
}

export function parseDwordValue(raw: string): number {
  const trimmed = String(raw ?? '').trim();
  const parsed = /^0x[0-9a-f]+$/i.test(trimmed) ? parseInt(trimmed, 16) : Number(trimmed);
  if (!Number.isFinite(parsed) || parsed < 0 || parsed > 0xffffffff) {
    throw new Error(`Invalid REG_DWORD value "${trimmed}" (must be 0 to 4294967295).`);
  }
  return Math.floor(parsed) >>> 0;
}

export function parseQwordValue(raw: string): bigint {
  const trimmed = String(raw ?? '').trim() || '0';
  try {
    const big = /^0x[0-9a-f]+$/i.test(trimmed) ? BigInt(trimmed) : BigInt(trimmed);
    if (big < 0n || big > 0xffffffffffffffffn) {
      throw new Error('out of range');
    }
    return big;
  } catch {
    throw new Error(`Invalid REG_QWORD value "${trimmed}".`);
  }
}

export function validateRegistryEntries(raw: unknown, scope: GpoPolicyScope): GpoRegistryEntry[] {
  if (!Array.isArray(raw)) return [];
  if (raw.length > 500) {
    throw new Error('A single policy scope cannot contain more than 500 registry entries.');
  }
  const seen = new Set<string>();
  const out: GpoRegistryEntry[] = [];

  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;
    const key = String(rec.key ?? '').trim().replace(/^\\+/, '').replace(/\\+$/, '');
    const valueName = String(rec.valueName ?? '').trim();
    const deleteValue = Boolean(rec.deleteValue);
    const rawType = String(rec.type ?? 'REG_DWORD').toUpperCase() as GpoRegistryValueType;
    const type: GpoRegistryValueType = rawType in REG_TYPE_TO_CODE ? rawType : 'REG_SZ';
    const data = String(rec.data ?? '');

    if (!key || key.length > 256 || /[\0\r\n;]/.test(key)) {
      throw new Error(`Invalid registry key path "${key}".`);
    }
    if (!valueName || valueName.length > 255 || /[\0\r\n;]/.test(valueName)) {
      throw new Error(`Invalid registry value name "${valueName}".`);
    }
    if (data.length > 4096 || /\0/.test(data)) {
      throw new Error(`Registry value data for "${valueName}" exceeds allowed size or contains null bytes.`);
    }

    let normalizedData = data;
    if (deleteValue) {
      normalizedData = '';
    } else if (type === 'REG_DWORD') {
      normalizedData = String(parseDwordValue(data));
    } else if (type === 'REG_QWORD') {
      normalizedData = parseQwordValue(data).toString();
    } else if (type === 'REG_BINARY') {
      const cleaned = data.replace(/\s+/g, '');
      if (cleaned && !/^[0-9a-fA-F]+$/.test(cleaned)) {
        throw new Error(`REG_BINARY value for "${valueName}" must be valid hexadecimal.`);
      }
      normalizedData = cleaned.toUpperCase();
    } else if (type === 'REG_SZ' || type === 'REG_EXPAND_SZ') {
      if (/[\r\n]/.test(data)) {
        throw new Error(`${type} value for "${valueName}" cannot contain newlines.`);
      }
    }

    const dedupeKey = `${key.toLowerCase()}::${valueName.toLowerCase()}`;
    if (seen.has(dedupeKey)) {
      throw new Error(`Duplicate policy entry for ${key}\\${valueName}.`);
    }
    seen.add(dedupeKey);

    out.push({
      id: makeRegistryEntryId(scope, key, valueName),
      key,
      valueName,
      type,
      data: normalizedData,
      ...(deleteValue ? { deleteValue: true } : {}),
    });
  }

  return out;
}

// GptTmpl.inf (UTF-16LE with BOM on Windows/Samba SYSVOL)
const MANAGED_INF_SYSTEM_KEYS = new Map<string, keyof GpoSecurityPolicySettings>([
  ['minimumpasswordlength', 'minimumPasswordLength'],
  ['passwordcomplexity', 'passwordComplexity'],
  ['passwordhistorysize', 'passwordHistorySize'],
  ['maximumpasswordage', 'maximumPasswordAge'],
  ['minimumpasswordage', 'minimumPasswordAge'],
  ['cleartextpassword', 'clearTextPassword'],
  ['lockoutbadcount', 'lockoutBadCount'],
  ['resetlockoutcount', 'resetLockoutCount'],
  ['lockoutduration', 'lockoutDuration'],
]);

const MANAGED_INF_KERB_KEYS = new Map<string, keyof GpoSecurityPolicySettings>([
  ['maxticketage', 'maxTicketAge'],
  ['maxrenewage', 'maxRenewAge'],
  ['maxserviceage', 'maxServiceAge'],
  ['maxclockskew', 'maxClockSkew'],
  ['ticketvalidateclient', 'ticketValidateClient'],
]);

function decodeInfBuffer(buf: Buffer): string {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    return buf.subarray(2).toString('utf16le');
  }
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    return buf.subarray(3).toString('utf8');
  }
  // Heuristic: many null bytes implies UTF-16LE without BOM
  const sample = buf.subarray(0, Math.min(buf.length, 64));
  let zeroCount = 0;
  for (let i = 1; i < sample.length; i += 2) {
    if (sample[i] === 0) zeroCount += 1;
  }
  if (sample.length >= 4 && zeroCount >= sample.length / 4) {
    return buf.toString('utf16le');
  }
  return buf.toString('utf8');
}

interface ParsedInf {
  sections: Map<string, Array<{ rawLine: string; key?: string; value?: string }>>;
  sectionOrder: string[];
}

function parseInfStructure(text: string): ParsedInf {
  const sections = new Map<string, Array<{ rawLine: string; key?: string; value?: string }>>();
  const sectionOrder: string[] = [];
  let current = '';

  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    const secMatch = trimmed.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      current = secMatch[1].trim();
      if (!sections.has(current)) {
        sections.set(current, []);
        sectionOrder.push(current);
      }
      continue;
    }
    if (!current) continue;
    const kvMatch = trimmed.match(/^([^=;#]+?)\s*=\s*(.*)$/);
    if (kvMatch) {
      sections.get(current)!.push({
        rawLine,
        key: kvMatch[1].trim(),
        value: kvMatch[2].trim(),
      });
    } else if (trimmed.length > 0) {
      sections.get(current)!.push({ rawLine });
    }
  }

  return { sections, sectionOrder };
}

function parseOptionalInt(val: string | undefined): number | null {
  if (val === undefined || val === '') return null;
  const n = Number(val);
  return Number.isFinite(n) ? Math.trunc(n) : null;
}

function parseOptionalBool(val: string | undefined): boolean | null {
  if (val === undefined || val === '') return null;
  return val === '1' || val.toLowerCase() === 'true';
}

export function parseGptTmplInf(buf: Buffer): {
  securityPolicy: GpoSecurityPolicySettings;
  extraInfSections: string[];
} {
  const text = decodeInfBuffer(buf);
  const parsed = parseInfStructure(text);
  const securityPolicy: GpoSecurityPolicySettings = {};
  const extraInfSections: string[] = [];

  const sp = securityPolicy as Record<keyof GpoSecurityPolicySettings, boolean | number | null | undefined>;
  for (const secName of parsed.sectionOrder) {
    const lowerSec = secName.toLowerCase();
    const lines = parsed.sections.get(secName) || [];
    if (lowerSec === 'system access') {
      for (const ln of lines) {
        if (!ln.key) continue;
        const field = MANAGED_INF_SYSTEM_KEYS.get(ln.key.toLowerCase());
        if (!field) continue;
        if (field === 'passwordComplexity' || field === 'clearTextPassword') {
          sp[field] = parseOptionalBool(ln.value);
        } else {
          sp[field] = parseOptionalInt(ln.value);
        }
      }
    } else if (lowerSec === 'kerberos policy') {
      for (const ln of lines) {
        if (!ln.key) continue;
        const field = MANAGED_INF_KERB_KEYS.get(ln.key.toLowerCase());
        if (!field) continue;
        if (field === 'ticketValidateClient') {
          sp[field] = parseOptionalBool(ln.value);
        } else {
          sp[field] = parseOptionalInt(ln.value);
        }
      }
    } else if (lowerSec !== 'unicode' && lowerSec !== 'version') {
      extraInfSections.push(secName);
    }
  }

  return { securityPolicy, extraInfSections };
}

export function hasAnySecurityPolicySetting(sp: GpoSecurityPolicySettings): boolean {
  return Object.values(sp).some((v) => v !== null && v !== undefined);
}

export function validateSecurityPolicySettings(raw: unknown): GpoSecurityPolicySettings {
  if (!raw || typeof raw !== 'object') return {};
  const rec = raw as Record<string, unknown>;
  const checkInt = (name: string, val: unknown, min: number, max: number): number | null | undefined => {
    if (val === undefined) return undefined;
    if (val === null || val === '') return null;
    const n = Number(val);
    if (!Number.isFinite(n) || !Number.isInteger(n) || n < min || n > max) {
      throw new Error(`${name} must be an integer between ${min} and ${max}.`);
    }
    return n;
  };
  const checkBool = (val: unknown): boolean | null | undefined => {
    if (val === undefined) return undefined;
    if (val === null || val === '') return null;
    return Boolean(val);
  };

  return {
    minimumPasswordLength: checkInt('Minimum password length', rec.minimumPasswordLength, 0, 128),
    passwordComplexity: checkBool(rec.passwordComplexity),
    passwordHistorySize: checkInt('Password history size', rec.passwordHistorySize, 0, 24),
    maximumPasswordAge: checkInt('Maximum password age', rec.maximumPasswordAge, -1, 999),
    minimumPasswordAge: checkInt('Minimum password age', rec.minimumPasswordAge, 0, 998),
    clearTextPassword: checkBool(rec.clearTextPassword),
    lockoutBadCount: checkInt('Account lockout threshold', rec.lockoutBadCount, 0, 999),
    resetLockoutCount: checkInt('Reset lockout counter', rec.resetLockoutCount, 1, 99999),
    lockoutDuration: checkInt('Account lockout duration', rec.lockoutDuration, 0, 99999),
    maxTicketAge: checkInt('Max ticket lifetime', rec.maxTicketAge, 1, 99999),
    maxRenewAge: checkInt('Max renewal lifetime', rec.maxRenewAge, 1, 99999),
    maxServiceAge: checkInt('Max service ticket lifetime', rec.maxServiceAge, 1, 99999),
    maxClockSkew: checkInt('Max clock skew', rec.maxClockSkew, 1, 99999),
    ticketValidateClient: checkBool(rec.ticketValidateClient),
  };
}

export function serializeGptTmplInf(
  existingBuf: Buffer | null,
  securityPolicy: GpoSecurityPolicySettings
): Buffer {
  const existingText = existingBuf ? decodeInfBuffer(existingBuf) : '';
  const parsed: ParsedInf = existingText
    ? parseInfStructure(existingText)
    : { sections: new Map(), sectionOrder: [] };

  const findSectionKey = (name: string): string =>
    parsed.sectionOrder.find((s) => s.toLowerCase() === name.toLowerCase()) || name;

  const setKv = (sectionName: string, key: string, value: string | null | undefined) => {
    const actualName = findSectionKey(sectionName);
    let lines = parsed.sections.get(actualName);
    if (!lines) {
      if (value === null || value === undefined) return;
      lines = [];
      parsed.sections.set(actualName, lines);
      parsed.sectionOrder.push(actualName);
    }
    const idx = lines.findIndex((l) => l.key?.toLowerCase() === key.toLowerCase());
    if (value === null || value === undefined) {
      if (idx >= 0) lines.splice(idx, 1);
      return;
    }
    const entry = { rawLine: `${key} = ${value}`, key, value };
    if (idx >= 0) lines[idx] = entry;
    else lines.push(entry);
  };

  setKv('Unicode', 'unicode', 'yes');
  setKv('Version', 'signature', '"$CHICAGO$"');
  setKv('Version', 'Revision', '1');

  const fmtInt = (v: number | null | undefined) => (v === null || v === undefined ? null : String(v));
  const fmtBool = (v: boolean | null | undefined) => (v === null || v === undefined ? null : v ? '1' : '0');

  setKv('System Access', 'MinimumPasswordAge', fmtInt(securityPolicy.minimumPasswordAge));
  setKv('System Access', 'MaximumPasswordAge', fmtInt(securityPolicy.maximumPasswordAge));
  setKv('System Access', 'MinimumPasswordLength', fmtInt(securityPolicy.minimumPasswordLength));
  setKv('System Access', 'PasswordComplexity', fmtBool(securityPolicy.passwordComplexity));
  setKv('System Access', 'PasswordHistorySize', fmtInt(securityPolicy.passwordHistorySize));
  setKv('System Access', 'LockoutBadCount', fmtInt(securityPolicy.lockoutBadCount));
  setKv('System Access', 'ResetLockoutCount', fmtInt(securityPolicy.resetLockoutCount));
  setKv('System Access', 'LockoutDuration', fmtInt(securityPolicy.lockoutDuration));
  setKv('System Access', 'ClearTextPassword', fmtBool(securityPolicy.clearTextPassword));

  setKv('Kerberos Policy', 'MaxTicketAge', fmtInt(securityPolicy.maxTicketAge));
  setKv('Kerberos Policy', 'MaxRenewAge', fmtInt(securityPolicy.maxRenewAge));
  setKv('Kerberos Policy', 'MaxServiceAge', fmtInt(securityPolicy.maxServiceAge));
  setKv('Kerberos Policy', 'MaxClockSkew', fmtInt(securityPolicy.maxClockSkew));
  setKv('Kerberos Policy', 'TicketValidateClient', fmtBool(securityPolicy.ticketValidateClient));

  const outLines: string[] = [];
  for (const secName of parsed.sectionOrder) {
    const lines = parsed.sections.get(secName) || [];
    if (lines.length === 0) continue;
    outLines.push(`[${secName}]`);
    for (const ln of lines) {
      outLines.push(ln.key !== undefined ? `${ln.key} = ${ln.value ?? ''}` : ln.rawLine);
    }
  }

  const content = `${outLines.join('\r\n')}\r\n`;
  return Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(content, 'utf16le')]);
}

export function updateGptIniVersion(existingContent: string | null, newVersionNumber: number): string {
  const safeVer = Math.max(0, Math.floor(newVersionNumber));
  if (!existingContent || !existingContent.trim()) {
    return `[General]\r\nVersion=${safeVer}\r\n`;
  }
  const lines = existingContent.split(/\r?\n/);
  let updated = false;
  const out = lines.map((line) => {
    if (/^\s*Version\s*=/i.test(line)) {
      updated = true;
      return `Version=${safeVer}`;
    }
    return line;
  });
  if (!updated) {
    const generalIdx = out.findIndex((l) => /^\s*\[General\]\s*$/i.test(l));
    if (generalIdx >= 0) {
      out.splice(generalIdx + 1, 0, `Version=${safeVer}`);
    } else {
      out.unshift('[General]', `Version=${safeVer}`);
    }
  }
  return `${out.filter((l, i, arr) => !(i === arr.length - 1 && l === '')).join('\r\n')}\r\n`;
}

export function mergeExtensionNames(existing: string | null | undefined, addPairs: string[]): string {
  const pairRe = /\[(\{[0-9A-Fa-f-]+\})(\{[0-9A-Fa-f-]+\})\]/g;
  const map = new Map<string, string>();
  const addFrom = (str: string) => {
    let m: RegExpExecArray | null;
    while ((m = pairRe.exec(str)) !== null) {
      const cse = m[1].toUpperCase();
      const tool = m[2].toUpperCase();
      map.set(cse, `[${cse}${tool}]`);
    }
  };
  if (existing) addFrom(existing);
  for (const p of addPairs) addFrom(p);
  return Array.from(map.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, val]) => val)
    .join('');
}

// ---------------------------------------------------------------------------
// GPO Scripts (scripts.ini & psscripts.ini — UTF-16LE with BOM)
// ---------------------------------------------------------------------------

function makeScriptEntryId(scope: GpoPolicyScope, phase: GpoScriptPhase, engine: GpoScriptEngine, order: number, cmd: string): string {
  return `scr-${crypto.createHash('sha1').update(`${scope}:${phase}:${engine}:${order}:${cmd.toLowerCase()}`).digest('hex').slice(0, 10)}`;
}

function sectionNameForPhase(phase: GpoScriptPhase): string {
  if (phase === 'startup') return 'Startup';
  if (phase === 'shutdown') return 'Shutdown';
  if (phase === 'logon') return 'Logon';
  return 'Logoff';
}

export function parseGpoScriptsIni(
  buf: Buffer,
  scope: GpoPolicyScope,
  engine: GpoScriptEngine
): { entries: GpoScriptEntry[]; psFirst: boolean | null } {
  const text = decodeInfBuffer(buf);
  const parsed = parseInfStructure(text);
  const allowedPhases: GpoScriptPhase[] =
    scope === 'computer' ? ['startup', 'shutdown'] : ['logon', 'logoff'];

  const entries: GpoScriptEntry[] = [];
  let psFirst: boolean | null = null;

  for (const secName of parsed.sectionOrder) {
    const lowerSec = secName.toLowerCase();
    const lines = parsed.sections.get(secName) || [];

    if (lowerSec === 'scriptsconfig') {
      let startVal: boolean | null = null;
      let endVal: boolean | null = null;
      for (const ln of lines) {
        if (!ln.key) continue;
        const lk = ln.key.toLowerCase();
        const v = (ln.value || '').trim().toLowerCase();
        const parsedBool = v === 'true' || v === '1' ? true : v === 'false' || v === '0' ? false : null;
        if (lk === 'startexecutepsfirst' && parsedBool !== null) {
          startVal = parsedBool;
        } else if (lk === 'endexecutepsfirst' && parsedBool !== null) {
          endVal = parsedBool;
        }
      }
      psFirst = startVal !== null ? startVal : endVal;
      continue;
    }

    const phase = allowedPhases.find((p) => p === lowerSec);
    if (!phase) continue;

    const indexed = new Map<number, { command: string; parameters: string }>();
    for (const ln of lines) {
      if (!ln.key) continue;
      const m = ln.key.match(/^(\d+)(CmdLine|Parameters)$/i);
      if (!m) continue;
      const idx = parseInt(m[1], 10);
      const field = m[2].toLowerCase();
      const rec = indexed.get(idx) || { command: '', parameters: '' };
      if (field === 'cmdline') rec.command = ln.value ?? '';
      else rec.parameters = ln.value ?? '';
      indexed.set(idx, rec);
    }

    const sortedIndices = Array.from(indexed.keys()).sort((a, b) => a - b);
    let order = 0;
    for (const idx of sortedIndices) {
      const rec = indexed.get(idx)!;
      if (!rec.command.trim()) continue;
      entries.push({
        id: makeScriptEntryId(scope, phase, engine, order, rec.command),
        scope,
        phase,
        engine,
        command: rec.command,
        parameters: rec.parameters,
        order,
      });
      order += 1;
    }
  }

  return { entries, psFirst };
}

export function serializeGpoScriptsIni(
  existingBuf: Buffer | null,
  scope: GpoPolicyScope,
  engine: GpoScriptEngine,
  allEntries: GpoScriptEntry[],
  psFirst?: boolean | null
): Buffer {
  const existingText = existingBuf ? decodeInfBuffer(existingBuf) : '';
  const parsed: ParsedInf = existingText
    ? parseInfStructure(existingText)
    : { sections: new Map(), sectionOrder: [] };

  const phases: GpoScriptPhase[] =
    scope === 'computer' ? ['startup', 'shutdown'] : ['logon', 'logoff'];

  for (const phase of phases) {
    const secName = sectionNameForPhase(phase);
    const existingSec = parsed.sectionOrder.find((s) => s.toLowerCase() === phase);
    const targetSec = existingSec || secName;
    const phaseEntries = allEntries
      .filter((e) => e.scope === scope && e.phase === phase && e.engine === engine)
      .sort((a, b) => a.order - b.order);

    const newLines: Array<{ rawLine: string; key?: string; value?: string }> = [];
    phaseEntries.forEach((e, idx) => {
      newLines.push({
        rawLine: `${idx}CmdLine=${e.command}`,
        key: `${idx}CmdLine`,
        value: e.command,
      });
      newLines.push({
        rawLine: `${idx}Parameters=${e.parameters || ''}`,
        key: `${idx}Parameters`,
        value: e.parameters || '',
      });
    });

    if (newLines.length > 0) {
      if (!parsed.sections.has(targetSec)) {
        parsed.sectionOrder.push(targetSec);
      }
      parsed.sections.set(targetSec, newLines);
    } else if (existingSec) {
      parsed.sections.delete(existingSec);
      const idx = parsed.sectionOrder.indexOf(existingSec);
      if (idx >= 0) parsed.sectionOrder.splice(idx, 1);
    }
  }

  // Update [ScriptsConfig] on psscripts.ini when psFirst is explicitly specified
  if (engine === 'powershell' && psFirst !== undefined) {
    const existingCfg = parsed.sectionOrder.find((s) => s.toLowerCase() === 'scriptsconfig');
    const cfgName = existingCfg || 'ScriptsConfig';
    const cfgLines = parsed.sections.get(cfgName) || [];
    const setCfgKey = (key: string, val: string | null) => {
      const idx = cfgLines.findIndex((l) => l.key?.toLowerCase() === key.toLowerCase());
      if (val === null) {
        if (idx >= 0) cfgLines.splice(idx, 1);
        return;
      }
      const line = { rawLine: `${key}=${val}`, key, value: val };
      if (idx >= 0) cfgLines[idx] = line;
      else cfgLines.push(line);
    };
    const strVal = psFirst === null ? null : psFirst ? 'true' : 'false';
    setCfgKey('StartExecutePSFirst', strVal);
    if (cfgLines.length > 0) {
      if (!parsed.sections.has(cfgName)) parsed.sectionOrder.push(cfgName);
      parsed.sections.set(cfgName, cfgLines);
    } else if (existingCfg) {
      parsed.sections.delete(existingCfg);
      const idx = parsed.sectionOrder.indexOf(existingCfg);
      if (idx >= 0) parsed.sectionOrder.splice(idx, 1);
    }
  }

  const outLines: string[] = [];
  for (const secName of parsed.sectionOrder) {
    const lines = parsed.sections.get(secName) || [];
    if (lines.length === 0) continue;
    outLines.push(`[${secName}]`);
    for (const ln of lines) {
      outLines.push(ln.key !== undefined ? `${ln.key}=${ln.value ?? ''}` : ln.rawLine);
    }
  }

  const content = outLines.length > 0 ? `${outLines.join('\r\n')}\r\n` : '';
  return Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(content, 'utf16le')]);
}

export function validateGpoScripts(raw: unknown): GpoScriptsSettings {
  if (!raw || typeof raw !== 'object') {
    return { entries: [] };
  }
  const rec = raw as Record<string, unknown>;
  const rawEntries = Array.isArray(rec.entries) ? rec.entries : [];
  if (rawEntries.length > 100) {
    throw new Error('A GPO cannot contain more than 100 script definitions.');
  }

  const validPhases = new Set<GpoScriptPhase>(['startup', 'shutdown', 'logon', 'logoff']);
  const out: GpoScriptEntry[] = [];
  const phaseCounts = new Map<string, number>();

  for (const item of rawEntries) {
    if (!item || typeof item !== 'object') continue;
    const e = item as Record<string, unknown>;
    const scope: GpoPolicyScope = e.scope === 'user' ? 'user' : 'computer';
    const rawPhase = String(e.phase ?? '').toLowerCase() as GpoScriptPhase;
    const phase: GpoScriptPhase = validPhases.has(rawPhase)
      ? rawPhase
      : scope === 'computer'
        ? 'startup'
        : 'logon';
    if (scope === 'computer' && phase !== 'startup' && phase !== 'shutdown') {
      throw new Error(`Invalid computer script phase "${phase}".`);
    }
    if (scope === 'user' && phase !== 'logon' && phase !== 'logoff') {
      throw new Error(`Invalid user script phase "${phase}".`);
    }
    const engine: GpoScriptEngine = e.engine === 'classic' ? 'classic' : 'powershell';
    const command = String(e.command ?? '').trim();
    const parameters = String(e.parameters ?? '');
    if (!command || command.length > 1024 || /[\0\r\n]/.test(command)) {
      throw new Error('Script command is required and cannot contain newlines or exceed 1024 characters.');
    }
    if (parameters.length > 2048 || /[\0\r\n]/.test(parameters)) {
      throw new Error('Script parameters cannot contain newlines or exceed 2048 characters.');
    }

    const bucketKey = `${scope}:${phase}:${engine}`;
    const order = phaseCounts.get(bucketKey) || 0;
    phaseCounts.set(bucketKey, order + 1);

    out.push({
      id: makeScriptEntryId(scope, phase, engine, order, command),
      scope,
      phase,
      engine,
      command,
      parameters,
      order,
    });
  }

  const parseOptBool = (val: unknown): boolean | null | undefined => {
    if (val === undefined) return undefined;
    if (val === null || val === '') return null;
    return Boolean(val);
  };

  return {
    entries: out,
    computerPsFirst: parseOptBool(rec.computerPsFirst),
    userPsFirst: parseOptBool(rec.userPsFirst),
  };
}

