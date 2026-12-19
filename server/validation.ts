import crypto from 'node:crypto';
import type { CapabilitySet } from '../src/types.ts';

export const SHARE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$/;
export const SAM_ACCOUNT_RE = /^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$/;
export const GROUP_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}$/;
export const REALM_RE = /^(?=.{3,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;
export const WORKGROUP_RE = /^[A-Za-z0-9][A-Za-z0-9\-]{0,14}$/;
export const OU_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}$/;
export const HOSTNAME_RE = /^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$/;
export const MASK_RE = /^0?[0-7]{3,4}$/;
export const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
export const POSIX_PATH_RE = /^\/[A-Za-z0-9_.\-\/]*$/;
export const DN_RE = /^(?:(?:CN|OU|DC)=[^,=+\n\r<>#;\\"]+,?)+$/i;

export function assertValid(condition: boolean, message: string): asserts condition {
  if (!condition) {
    throw new Error(message);
  }
}

export function cleanText(value: unknown, maxLen = 256): string {
  if (typeof value !== 'string') return '';
  return value.replace(/[\r\n\0]/g, ' ').trim().slice(0, maxLen);
}

export function cleanStringList(value: unknown, maxItems = 64): string[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of value) {
    const cleaned = cleanText(item, 80);
    if (cleaned && !seen.has(cleaned.toLowerCase())) {
      seen.add(cleaned.toLowerCase());
      out.push(cleaned);
    }
    if (out.length >= maxItems) break;
  }
  return out;
}

export function realmToBaseDn(realm: string): string {
  return realm
    .trim()
    .toLowerCase()
    .split('.')
    .filter(Boolean)
    .map((part) => `DC=${part}`)
    .join(',');
}

export function formatArgForDisplay(arg: string): string {
  if (/^[A-Za-z0-9_.\-/:=@+,]+$/.test(arg)) {
    return arg;
  }
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

export function formatCommandPreview(bin: string, args: string[], redactValues: string[] = []): string {
  const redactions = new Set(redactValues.filter((v) => v.length > 0));
  const formatted = args.map((arg) => {
    let safe = arg;
    for (const secret of redactions) {
      if (safe === secret) {
        safe = '********';
      } else if (safe.includes(secret)) {
        safe = safe.split(secret).join('********');
      }
    }
    if (/^--(adminpass|newpassword|password)=/i.test(safe)) {
      const idx = safe.indexOf('=');
      return `${safe.slice(0, idx + 1)}'********'`;
    }
    if (/^-U.+%/.test(safe)) {
      const idx = safe.indexOf('%');
      return `${safe.slice(0, idx + 1)}********`;
    }
    return formatArgForDisplay(safe);
  });
  return [bin, ...formatted].join(' ');
}

export interface PasswordHashRecord {
  salt: string;
  hash: string;
}

export function hashPassword(password: string): PasswordHashRecord {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}

export function verifyPassword(password: string, record: PasswordHashRecord): boolean {
  if (!record?.salt || !record?.hash) return false;
  const candidate = crypto.scryptSync(password, record.salt, 64);
  const expected = Buffer.from(record.hash, 'hex');
  if (candidate.length !== expected.length) return false;
  return crypto.timingSafeEqual(candidate, expected);
}

export function safeCompareString(a: string, b: string): boolean {
  const bufA = crypto.createHash('sha256').update(a).digest();
  const bufB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(bufA, bufB);
}

export function isStrongAdPassword(password: string): { valid: boolean; reason?: string } {
  if (typeof password !== 'string' || password.length < 8) {
    return { valid: false, reason: 'Password must be at least 8 characters long.' };
  }
  let classes = 0;
  if (/[a-z]/.test(password)) classes++;
  if (/[A-Z]/.test(password)) classes++;
  if (/[0-9]/.test(password)) classes++;
  if (/[^A-Za-z0-9]/.test(password)) classes++;
  if (classes < 3) {
    return {
      valid: false,
      reason: 'Password must contain at least 3 of: uppercase, lowercase, numbers, or symbols.',
    };
  }
  return { valid: true };
}

export function parseLoginPrincipal(input: string): {
  raw: string;
  username: string;
  domainHint: string | null;
} {
  const trimmed = cleanText(input, 128);
  if (trimmed.includes('\\')) {
    const parts = trimmed.split('\\');
    return {
      raw: trimmed,
      domainHint: parts[0]?.trim() || null,
      username: parts.slice(1).join('\\').trim(),
    };
  }
  if (trimmed.includes('@')) {
    const parts = trimmed.split('@');
    return {
      raw: trimmed,
      username: parts[0]?.trim() || '',
      domainHint: parts.slice(1).join('@').trim() || null,
    };
  }
  return { raw: trimmed, username: trimmed, domainHint: null };
}

export function makeRootCapabilities(): CapabilitySet {
  return {
    manageShares: true,
    manageUsers: true,
    manageGroups: true,
    manageOus: true,
    editConfig: true,
    manageDomain: true,
    manageSessions: true,
    viewAudit: true,
    manageAccessControl: true,
  };
}

export function makePresetCapabilities(role: 'admin' | 'operator' | 'readonly'): CapabilitySet {
  if (role === 'admin') {
    return {
      manageShares: true,
      manageUsers: true,
      manageGroups: true,
      manageOus: true,
      editConfig: true,
      manageDomain: false,
      manageSessions: true,
      viewAudit: true,
      manageAccessControl: false,
    };
  }
  if (role === 'operator') {
    return {
      manageShares: true,
      manageUsers: true,
      manageGroups: true,
      manageOus: false,
      editConfig: false,
      manageDomain: false,
      manageSessions: true,
      viewAudit: true,
      manageAccessControl: false,
    };
  }
  return {
    manageShares: false,
    manageUsers: false,
    manageGroups: false,
    manageOus: false,
    editConfig: false,
    manageDomain: false,
    manageSessions: false,
    viewAudit: true,
    manageAccessControl: false,
  };
}
