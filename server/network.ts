import dns from 'node:dns/promises';
import net from 'node:net';
import type { NextFunction, Request, Response } from 'express';
import type { NetworkAccessStatus } from '../src/types.ts';

interface ParsedCidr {
  raw: string;
  family: 4 | 6;
  network: bigint;
  prefixLen: number;
  mask: bigint;
}

const IPV4_BITS = 32n;
const IPV6_BITS = 128n;

function normalizeIp(raw: string): string {
  const trimmed = raw.trim().replace(/^\[|\]$/g, '').split('%')[0];
  if (trimmed.toLowerCase().startsWith('::ffff:')) {
    const tail = trimmed.slice(7);
    if (net.isIPv4(tail)) return tail;
  }
  return trimmed;
}

function ipv4ToBigInt(ip: string): bigint | null {
  const octets = ip.split('.');
  if (octets.length !== 4) return null;
  let value = 0n;
  for (const part of octets) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = (value << 8n) | BigInt(n);
  }
  return value;
}

function ipv6ToBigInt(ip: string): bigint | null {
  let working = ip.toLowerCase();
  if (working.includes('.')) {
    const lastColon = working.lastIndexOf(':');
    if (lastColon === -1) return null;
    const v4 = ipv4ToBigInt(working.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4 >> 16n) & 0xffffn).toString(16);
    const lo = (v4 & 0xffffn).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = working.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  if (halves.length === 1 && left.length !== 8) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const groups = halves.length === 2 ? [...left, ...Array<string>(missing).fill('0'), ...right] : left;
  if (groups.length !== 8) return null;

  let value = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }
  return value;
}

function ipToBigInt(rawIp: string): { family: 4 | 6; value: bigint } | null {
  const ip = normalizeIp(rawIp);
  const kind = net.isIP(ip);
  if (kind === 4) {
    const value = ipv4ToBigInt(ip);
    return value === null ? null : { family: 4, value };
  }
  if (kind === 6) {
    const value = ipv6ToBigInt(ip);
    return value === null ? null : { family: 6, value };
  }
  return null;
}

function buildMask(bits: bigint, prefixLen: number): bigint {
  if (prefixLen <= 0) return 0n;
  const p = BigInt(prefixLen);
  return (((1n << p) - 1n) << (bits - p));
}

function parseCidrEntry(raw: string): ParsedCidr | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const slashIdx = trimmed.indexOf('/');
  const ipPart = normalizeIp(slashIdx >= 0 ? trimmed.slice(0, slashIdx) : trimmed);
  const parsed = ipToBigInt(ipPart);
  if (!parsed) return null;
  const maxPrefix = parsed.family === 4 ? 32 : 128;
  let prefixLen = maxPrefix;
  if (slashIdx >= 0) {
    const prefixStr = trimmed.slice(slashIdx + 1).trim();
    if (!/^\d{1,3}$/.test(prefixStr)) return null;
    prefixLen = Number(prefixStr);
    if (prefixLen < 0 || prefixLen > maxPrefix) return null;
  }
  const bits = parsed.family === 4 ? IPV4_BITS : IPV6_BITS;
  const mask = buildMask(bits, prefixLen);
  return {
    raw: trimmed,
    family: parsed.family,
    network: parsed.value & mask,
    prefixLen,
    mask,
  };
}

function parseCidrList(envVar: string, rawValue: string | undefined): {
  entries: ParsedCidr[];
  invalid: Array<{ envVar: string; value: string }>;
} {
  const entries: ParsedCidr[] = [];
  const invalid: Array<{ envVar: string; value: string }> = [];
  if (!rawValue || !rawValue.trim()) {
    return { entries, invalid };
  }
  for (const token of rawValue.split(',')) {
    const cleaned = token.trim();
    if (!cleaned) continue;
    const parsed = parseCidrEntry(cleaned);
    if (parsed) {
      entries.push(parsed);
    } else {
      invalid.push({ envVar, value: cleaned });
    }
  }
  return { entries, invalid };
}

function matchesAnyCidr(rawIp: string, list: ParsedCidr[]): boolean {
  const parsed = ipToBigInt(rawIp);
  if (!parsed) return false;
  for (const cidr of list) {
    if (cidr.family !== parsed.family) continue;
    if ((parsed.value & cidr.mask) === cidr.network) {
      return true;
    }
  }
  return false;
}

export function isPrivateOrLoopbackIp(rawIp: string): boolean {
  const ip = normalizeIp(rawIp);
  const kind = net.isIP(ip);
  if (kind === 4) {
    const blocked = [
      '0.0.0.0/8',
      '10.0.0.0/8',
      '100.64.0.0/10',
      '127.0.0.0/8',
      '169.254.0.0/16',
      '172.16.0.0/12',
      '192.168.0.0/16',
      '224.0.0.0/4',
      '240.0.0.0/4',
    ].map((e) => parseCidrEntry(e)!);
    return matchesAnyCidr(ip, blocked);
  }
  if (kind === 6) {
    const blocked = ['::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8'].map(
      (e) => parseCidrEntry(e)!
    );
    return matchesAnyCidr(ip, blocked);
  }
  return true;
}

export const ALLOWED_ADMX_HOSTS = [
  'download.microsoft.com',
  'www.microsoft.com',
  'aka.ms',
];

export async function validateMicrosoftAdmxUrl(rawUrl: string): Promise<{
  ok: boolean;
  url?: URL;
  error?: string;
}> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: 'Enter a valid HTTPS URL to a Microsoft ADMX .msi package.' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'Only HTTPS URLs are permitted for ADMX template downloads.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Embedded credentials in download URLs are not allowed.' };
  }
  const hostname = parsed.hostname.toLowerCase();
  const hostAllowed = ALLOWED_ADMX_HOSTS.some((h) => hostname === h);
  if (!hostAllowed) {
    return {
      ok: false,
      error: `Download host "${hostname}" is not allowlisted. Use an official Microsoft host (${ALLOWED_ADMX_HOSTS.join(', ')}).`,
    };
  }
  if (hostname !== 'aka.ms' && !parsed.pathname.toLowerCase().endsWith('.msi')) {
    return {
      ok: false,
      error: 'URL must point to a Microsoft .msi Administrative Templates installer (or an aka.ms link).',
    };
  }
  try {
    const addrs = await dns.lookup(hostname, { all: true });
    if (addrs.length === 0) {
      return { ok: false, error: `Could not resolve hostname "${hostname}".` };
    }
    for (const addr of addrs) {
      if (isPrivateOrLoopbackIp(addr.address)) {
        return {
          ok: false,
          error: `Blocked download target "${hostname}" resolving to a non-public IP address.`,
        };
      }
    }
  } catch {
    return { ok: false, error: `DNS lookup failed for "${hostname}".` };
  }
  return { ok: true, url: parsed };
}

export function isSafePeerHost(host: string): boolean {
  const cleaned = host.trim();
  if (!cleaned || cleaned.length > 253) return false;
  if (/[\s\/\\?#@"']/.test(cleaned)) return false;
  if (net.isIP(normalizeIp(cleaned))) return true;
  return /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(
    cleaned
  );
}

export interface NetworkGuard {
  middleware: (req: Request, res: Response, next: NextFunction) => void;
  getStatus: (req: Request) => NetworkAccessStatus;
  resolveClientIp: (req: Request) => { clientIp: string; remoteAddress: string; trustedProxyMatched: boolean };
}

export function createNetworkGuard(): NetworkGuard {
  const allowedHostsParsed = parseCidrList('ALLOWED_HOSTS', process.env.ALLOWED_HOSTS);
  const allowedApiParsed = parseCidrList('ALLOWED_API_HOSTS', process.env.ALLOWED_API_HOSTS);
  const trustedProxysParsed = parseCidrList('TRUSTED_PROXYS', process.env.TRUSTED_PROXYS);

  const invalidEntries = [
    ...allowedHostsParsed.invalid,
    ...allowedApiParsed.invalid,
    ...trustedProxysParsed.invalid,
  ];

  for (const inv of invalidEntries) {
    console.warn(`[network-guard] Ignoring invalid CIDR entry in ${inv.envVar}: "${inv.value}"`);
  }

  const resolveClientIp = (req: Request) => {
    const remoteAddress = normalizeIp(req.socket?.remoteAddress || req.ip || '127.0.0.1');
    const trustedProxyMatched =
      trustedProxysParsed.entries.length > 0 && matchesAnyCidr(remoteAddress, trustedProxysParsed.entries);

    if (!trustedProxyMatched) {
      return { clientIp: remoteAddress, remoteAddress, trustedProxyMatched: false };
    }

    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      const hops = xff
        .split(',')
        .map((h) => normalizeIp(h))
        .filter((h) => net.isIP(h) !== 0);
      // Walk right-to-left skipping known trusted proxy hops to prevent spoofing
      for (let i = hops.length - 1; i >= 0; i--) {
        if (!matchesAnyCidr(hops[i], trustedProxysParsed.entries)) {
          return { clientIp: hops[i], remoteAddress, trustedProxyMatched: true };
        }
      }
      if (hops.length > 0) {
        return { clientIp: hops[0], remoteAddress, trustedProxyMatched: true };
      }
    }

    const xRealIp = req.headers['x-real-ip'];
    if (typeof xRealIp === 'string') {
      const normalized = normalizeIp(xRealIp);
      if (net.isIP(normalized) !== 0) {
        return { clientIp: normalized, remoteAddress, trustedProxyMatched: true };
      }
    }

    return { clientIp: remoteAddress, remoteAddress, trustedProxyMatched: true };
  };

  const getStatus = (req: Request): NetworkAccessStatus => {
    const resolved = resolveClientIp(req);
    return {
      ...resolved,
      allowedHosts: allowedHostsParsed.entries.map((e) => e.raw),
      allowedApiHosts: allowedApiParsed.entries.map((e) => e.raw),
      trustedProxys: trustedProxysParsed.entries.map((e) => e.raw),
      invalidEntries,
    };
  };

  const middleware = (req: Request, res: Response, next: NextFunction): void => {
    const { clientIp } = resolveClientIp(req);
    const isApi = req.path.startsWith('/api/');

    if (isApi) {
      if (allowedApiParsed.entries.length > 0 && !matchesAnyCidr(clientIp, allowedApiParsed.entries)) {
        console.warn(`[network-guard] Denied API request from ${clientIp} to ${req.path} (ALLOWED_API_HOSTS)`);
        res.status(403).json({
          error: `Access denied for client IP ${clientIp} (not permitted by ALLOWED_API_HOSTS).`,
        });
        return;
      }
      next();
      return;
    }

    if (allowedHostsParsed.entries.length > 0 && !matchesAnyCidr(clientIp, allowedHostsParsed.entries)) {
      console.warn(`[network-guard] Denied UI request from ${clientIp} to ${req.path} (ALLOWED_HOSTS)`);
      res
        .status(403)
        .type('html')
        .send(
          `<!doctype html><html><head><meta charset="utf-8"><title>403 Forbidden</title></head><body style="font-family:system-ui,sans-serif;padding:48px;background:#F4F6F8;color:#0F172A"><h1>403 Forbidden</h1><p>Access denied for client IP <code>${clientIp}</code> (not permitted by ALLOWED_HOSTS).</p></body></html>`
        );
      return;
    }

    next();
  };

  return { middleware, getStatus, resolveClientIp };
}
