import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  OidcDiscoveryTestResult,
  OidcEncryptedSecret,
  OidcPublicStatus,
  StoredOidcSettings,
} from '../src/types.ts';

const STATE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const HANDOFF_TTL_MS = 2 * 60 * 1000; // 2 minutes
const DISCOVERY_TTL_MS = 60 * 60 * 1000; // 1 hour
const JWKS_TTL_MS = 60 * 60 * 1000; // 1 hour
const JWKS_MIN_REFRESH_INTERVAL_MS = 30 * 1000; // Prevent refresh storms
const HTTP_TIMEOUT_MS = 10_000;
const CLOCK_SKEW_SECONDS = 60;
const MAX_PENDING_STATES = 1000;
const MAX_PENDING_HANDOFFS = 1000;

export const OIDC_STATE_COOKIE_NAME = 'oidc_state_nonce';
export const OIDC_HANDOFF_COOKIE_NAME = 'oidc_handoff';

const ALLOWED_JWT_ALGS = new Set([
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
]);

export interface OidcConfig {
  enabled: boolean;
  configured: boolean;
  source: 'app' | 'env' | 'none';
  envConfigured: boolean;
  providerName: string;
  issuer: string;
  clientId: string;
  clientSecret: string;
  clientSecretSource: 'app' | 'env' | 'none';
  scopes: string;
  groupsClaim: string;
  usernameClaim: string;
  adminGroups: string[];
  allowedGroups: string[];
  defaultRole: 'none' | 'readonly' | 'operator' | 'admin';
  tokenAuthMethod: 'client_secret_post' | 'client_secret_basic' | 'none';
  fetchUserInfo: boolean;
  disableLocalLogin: boolean;
  allowInsecureHttp: boolean;
  publicAppUrl: string | null;
  updatedAt: string | null;
  updatedBy: string | null;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const OIDC_KEY_FILE = path.resolve(DATA_DIR, '.oidc.key');
let cachedEncKey: Buffer | null = null;
let storedSettingsReader: (() => StoredOidcSettings | undefined) | null = null;

export function registerOidcSettingsReader(reader: () => StoredOidcSettings | undefined): void {
  storedSettingsReader = reader;
}

function getOidcEncryptionKey(): Buffer {
  const envKey = (process.env['OIDC_SETTINGS_KEY'] || '').trim();
  if (envKey) {
    return crypto.createHash('sha256').update(envKey, 'utf8').digest();
  }
  const sessionSecret = (process.env['SESSION_SECRET'] || '').trim();
  if (sessionSecret) {
    return crypto.createHmac('sha256', sessionSecret).update('samba-console-oidc-secret-v1', 'utf8').digest();
  }
  if (cachedEncKey) return cachedEncKey;

  try {
    if (fs.existsSync(OIDC_KEY_FILE)) {
      const hex = fs.readFileSync(OIDC_KEY_FILE, 'utf8').trim();
      if (/^[0-9a-f]{64}$/i.test(hex)) {
        cachedEncKey = Buffer.from(hex, 'hex');
        return cachedEncKey;
      }
    }
  } catch {
    // Fall through to generating a new key file
  }

  const generated = crypto.randomBytes(32);
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(OIDC_KEY_FILE, generated.toString('hex'), { mode: 0o600 });
  } catch {
    // Keep in memory if filesystem is read-only
  }
  cachedEncKey = generated;
  return generated;
}

export function encryptOidcSecret(plain: string): OidcEncryptedSecret {
  const key = getOidcEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return {
    cipher: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
  };
}

export function decryptOidcSecret(record: OidcEncryptedSecret | null | undefined): string {
  if (!record || !record.cipher || !record.iv || !record.tag) return '';
  try {
    const key = getOidcEncryptionKey();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(record.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(record.tag, 'base64'));
    return Buffer.concat([
      decipher.update(Buffer.from(record.cipher, 'base64')),
      decipher.final(),
    ]).toString('utf8');
  } catch {
    return '';
  }
}

export function clearOidcCaches(): void {
  discoveryCache.clear();
  jwksCache.clear();
}

interface PendingOidcState {
  nonceHash: string;
  codeVerifier: string;
  idTokenNonce: string;
  redirectUri: string;
  expiresAt: number;
}

interface PendingOidcHandoff {
  sessionToken: string;
  user: unknown;
  expiresAt: number;
}

interface DiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint?: string;
  jwks_uri: string;
  end_session_endpoint?: string;
}

interface JwkKey {
  kty: string;
  kid?: string;
  use?: string;
  alg?: string;
  [key: string]: unknown;
}

interface JwksCacheEntry {
  keys: JwkKey[];
  fetchedAt: number;
}

export interface ValidatedOidcIdentity {
  sub: string;
  username: string;
  displayName: string;
  email: string | null;
  groups: string[];
  issuer: string;
  claims: Record<string, unknown>;
}

const globalStore = globalThis as typeof globalThis & {
  __sambaOidcPendingStates?: Map<string, PendingOidcState>;
  __sambaOidcPendingHandoffs?: Map<string, PendingOidcHandoff>;
  __sambaOidcDiscoveryCache?: Map<string, { doc: DiscoveryDocument; expiresAt: number }>;
  __sambaOidcJwksCache?: Map<string, JwksCacheEntry>;
};

const pendingStates = (globalStore.__sambaOidcPendingStates ??= new Map());
const pendingHandoffs = (globalStore.__sambaOidcPendingHandoffs ??= new Map());
const discoveryCache = (globalStore.__sambaOidcDiscoveryCache ??= new Map());
const jwksCache = (globalStore.__sambaOidcJwksCache ??= new Map());

function splitCsv(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseBool(raw: string | undefined, defaultValue: boolean): boolean {
  if (!raw || !raw.trim()) return defaultValue;
  const v = raw.trim().toLowerCase();
  if (v === 'true' || v === '1' || v === 'yes' || v === 'on') return true;
  if (v === 'false' || v === '0' || v === 'no' || v === 'off') return false;
  return defaultValue;
}

function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function base64UrlEncode(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlDecode(str: string): Buffer {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

function safeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export interface OidcRequestLike {
  protocol?: string;
  headers: Record<string, string | string[] | undefined>;
  get?(name: string): string | undefined;
}

const SAFE_HOST_RE = /^[a-zA-Z0-9.\[\]:-]+$/;

function readSingleHeader(req: OidcRequestLike, name: string): string {
  const fromGet = req.get?.(name);
  if (typeof fromGet === 'string' && fromGet.trim()) return fromGet.trim();
  const raw = req.headers[name.toLowerCase()];
  if (typeof raw === 'string') return raw.trim();
  if (Array.isArray(raw) && typeof raw[0] === 'string') return raw[0].trim();
  return '';
}

export function deriveRequestAppUrl(req?: OidcRequestLike): string | null {
  if (!req) return null;
  const fwdProtoRaw = readSingleHeader(req, 'x-forwarded-proto').split(',')[0]?.trim().toLowerCase();
  const reqProto = (req.protocol || '').replace(/:$/, '').toLowerCase();
  const proto =
    fwdProtoRaw === 'https' || fwdProtoRaw === 'http'
      ? fwdProtoRaw
      : reqProto === 'https' || reqProto === 'http'
        ? reqProto
        : 'http';

  const fwdHostRaw = readSingleHeader(req, 'x-forwarded-host').split(',')[0]?.trim();
  const directHost = readSingleHeader(req, 'host').split(',')[0]?.trim();
  const host = fwdHostRaw || directHost;
  if (!host || !SAFE_HOST_RE.test(host)) return null;

  try {
    const parsed = new URL(`${proto}://${host}`);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function resolveAppUrlInfo(
  req?: OidcRequestLike,
  overrideStored?: StoredOidcSettings | null
): { url: string; source: 'env' | 'app' | 'request' | 'default' } {
  const envRaw = (process.env['APP_URL'] || '').trim();
  if (envRaw) {
    return { url: envRaw.replace(/\/+$/, ''), source: 'env' };
  }
  const stored = overrideStored !== undefined ? overrideStored : storedSettingsReader?.();
  const storedPublic = (stored?.publicAppUrl || '').trim();
  if (storedPublic) {
    try {
      return { url: new URL(storedPublic).origin, source: 'app' };
    } catch {
      // fall through
    }
  }
  const fromReq = deriveRequestAppUrl(req);
  if (fromReq) {
    return { url: fromReq, source: 'request' };
  }
  const port = Number(process.env['PORT'] || 3000);
  return { url: `http://localhost:${port}`, source: 'default' };
}

export function getAppUrl(req?: OidcRequestLike, overrideStored?: StoredOidcSettings | null): string {
  return resolveAppUrlInfo(req, overrideStored).url;
}

export function getExpectedOrigin(req?: OidcRequestLike): string {
  return new URL(getAppUrl(req)).origin;
}

export function isHttpsAppUrl(req?: OidcRequestLike): boolean {
  try {
    return new URL(getAppUrl(req)).protocol === 'https:';
  } catch {
    return false;
  }
}

export function isAllowedRequestOrigin(originHeader: string | undefined, req?: OidcRequestLike): boolean {
  if (!originHeader) return false;
  try {
    return originHeader === getExpectedOrigin(req);
  } catch {
    return false;
  }
}

export function getOidcRedirectUri(callbackPath = '/auth/callback', req?: OidcRequestLike): string {
  return `${getAppUrl(req)}${callbackPath}`;
}

export function getOidcCookieOptions(
  cookiePath: string,
  maxAgeMs?: number,
  req?: OidcRequestLike
): {
  httpOnly: true;
  secure: boolean;
  sameSite: 'none' | 'lax';
  path: string;
  maxAge?: number;
} {
  const secure = isHttpsAppUrl(req);
  return {
    httpOnly: true,
    secure,
    sameSite: secure ? 'none' : 'lax',
    path: cookiePath,
    ...(typeof maxAgeMs === 'number' ? { maxAge: maxAgeMs } : {}),
  };
}

export function parseCookieHeader(header: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!header) return cookies;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const rawVal = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      cookies[key] = decodeURIComponent(rawVal);
    } catch {
      cookies[key] = rawVal;
    }
  }
  return cookies;
}

function hasEnvOidcConfig(): boolean {
  const issuer = (process.env['OIDC_ISSUER'] || '').trim();
  const clientId = (process.env['OIDC_CLIENT_ID'] || '').trim();
  return Boolean(issuer && clientId);
}

function getEnvOidcConfig(): OidcConfig {
  const issuer = (process.env['OIDC_ISSUER'] || '').trim().replace(/\/+$/, '');
  const clientId = (process.env['OIDC_CLIENT_ID'] || '').trim();
  const clientSecret = (process.env['OIDC_CLIENT_SECRET'] || '').trim();
  const configured = Boolean(issuer && clientId);
  const enabledEnv = process.env['OIDC_ENABLED'];
  const enabled = enabledEnv && enabledEnv.trim() ? parseBool(enabledEnv, false) : configured;

  const rawDefaultRole = (process.env['OIDC_DEFAULT_ROLE'] || 'none').trim().toLowerCase();
  const defaultRole: OidcConfig['defaultRole'] =
    rawDefaultRole === 'admin' || rawDefaultRole === 'operator' || rawDefaultRole === 'readonly'
      ? rawDefaultRole
      : 'none';

  const rawAuthMethod = (process.env['OIDC_TOKEN_AUTH_METHOD'] || '').trim().toLowerCase();
  let tokenAuthMethod: OidcConfig['tokenAuthMethod'];
  if (rawAuthMethod === 'client_secret_basic' || rawAuthMethod === 'client_secret_post' || rawAuthMethod === 'none') {
    tokenAuthMethod = rawAuthMethod;
  } else {
    tokenAuthMethod = clientSecret ? 'client_secret_post' : 'none';
  }

  return {
    enabled,
    configured,
    source: configured ? 'env' : 'none',
    envConfigured: configured,
    providerName: (process.env['OIDC_PROVIDER_NAME'] || 'SSO (OIDC)').trim(),
    issuer,
    clientId,
    clientSecret,
    clientSecretSource: clientSecret ? 'env' : 'none',
    scopes: (process.env['OIDC_SCOPES'] || 'openid profile email groups').trim(),
    groupsClaim: (process.env['OIDC_GROUPS_CLAIM'] || 'groups').trim() || 'groups',
    usernameClaim: (process.env['OIDC_USERNAME_CLAIM'] || 'preferred_username').trim() || 'preferred_username',
    adminGroups: splitCsv(process.env['OIDC_ADMIN_GROUPS']),
    allowedGroups: splitCsv(process.env['OIDC_ALLOWED_GROUPS']),
    defaultRole,
    tokenAuthMethod,
    fetchUserInfo: parseBool(process.env['OIDC_FETCH_USERINFO'], true),
    disableLocalLogin: parseBool(process.env['OIDC_DISABLE_LOCAL_LOGIN'], false),
    allowInsecureHttp: parseBool(process.env['OIDC_ALLOW_INSECURE_HTTP'], false),
    publicAppUrl: null,
    updatedAt: null,
    updatedBy: null,
  };
}

export function getOidcConfig(overrideStored?: StoredOidcSettings | null): OidcConfig {
  const stored = overrideStored !== undefined ? overrideStored : storedSettingsReader?.();
  const envConfigured = hasEnvOidcConfig();
  if (!stored) {
    return getEnvOidcConfig();
  }

  const envSecret = (process.env['OIDC_CLIENT_SECRET'] || '').trim();
  const appSecret = decryptOidcSecret(stored.clientSecretEnc);
  const clientSecret = appSecret || envSecret;
  const clientSecretSource: OidcConfig['clientSecretSource'] = appSecret
    ? 'app'
    : envSecret
      ? 'env'
      : 'none';
  const issuer = (stored.issuer || '').trim().replace(/\/+$/, '');
  const clientId = (stored.clientId || '').trim();
  const configured = Boolean(issuer && clientId);

  return {
    enabled: Boolean(stored.enabled),
    configured,
    source: 'app',
    envConfigured,
    providerName: (stored.providerName || 'SSO (OIDC)').trim(),
    issuer,
    clientId,
    clientSecret,
    clientSecretSource,
    scopes: (stored.scopes || 'openid profile email groups').trim(),
    groupsClaim: (stored.groupsClaim || 'groups').trim() || 'groups',
    usernameClaim: (stored.usernameClaim || 'preferred_username').trim() || 'preferred_username',
    adminGroups: Array.isArray(stored.adminGroups) ? stored.adminGroups : [],
    allowedGroups: Array.isArray(stored.allowedGroups) ? stored.allowedGroups : [],
    defaultRole: stored.defaultRole || 'none',
    tokenAuthMethod: stored.tokenAuthMethod || (clientSecret ? 'client_secret_post' : 'none'),
    fetchUserInfo: stored.fetchUserInfo !== false,
    disableLocalLogin: Boolean(stored.disableLocalLogin),
    allowInsecureHttp: Boolean(stored.allowInsecureHttp),
    publicAppUrl: stored.publicAppUrl || null,
    updatedAt: stored.updatedAt || null,
    updatedBy: stored.updatedBy || null,
  };
}

export function getOidcPublicStatus(
  overrideStored?: StoredOidcSettings | null,
  req?: OidcRequestLike
): OidcPublicStatus {
  const cfg = getOidcConfig(overrideStored);
  const appUrlInfo = resolveAppUrlInfo(req, overrideStored);
  return {
    enabled: cfg.enabled,
    configured: cfg.configured,
    source: cfg.source,
    envConfigured: cfg.envConfigured,
    providerName: cfg.providerName,
    issuer: cfg.issuer || null,
    clientId: cfg.clientId || null,
    redirectUri: `${appUrlInfo.url}/auth/callback`,
    scopes: cfg.scopes,
    groupsClaim: cfg.groupsClaim,
    usernameClaim: cfg.usernameClaim,
    adminGroups: cfg.adminGroups,
    allowedGroups: cfg.allowedGroups,
    defaultRole: cfg.defaultRole,
    tokenAuthMethod: cfg.tokenAuthMethod,
    fetchUserInfo: cfg.fetchUserInfo,
    disableLocalLogin: cfg.disableLocalLogin,
    allowInsecureHttp: cfg.allowInsecureHttp,
    publicAppUrl: cfg.publicAppUrl,
    appUrlSource: appUrlInfo.source,
    localLoginDisabled: cfg.enabled && cfg.configured && cfg.disableLocalLogin,
    usesClientSecret: Boolean(cfg.clientSecret),
    clientSecretSource: cfg.clientSecretSource,
    updatedAt: cfg.updatedAt,
    updatedBy: cfg.updatedBy,
  };
}

export function isLocalLoginDisabled(overrideStored?: StoredOidcSettings | null): boolean {
  const cfg = getOidcConfig(overrideStored);
  return cfg.enabled && cfg.configured && cfg.disableLocalLogin;
}

function normalizeGroupListInput(raw: unknown): string[] {
  const items = Array.isArray(raw)
    ? raw.map((v) => String(v ?? '').trim())
    : typeof raw === 'string'
      ? raw.split(',').map((s) => s.trim())
      : [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    if (!item || item.length > 120) continue;
    const key = item.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
    if (out.length >= 50) break;
  }
  return out;
}

export function validateAndBuildStoredOidcSettings(
  input: Record<string, unknown>,
  existing: StoredOidcSettings | undefined,
  actor: string
): StoredOidcSettings {
  const enabled = Boolean(input['enabled']);
  const allowInsecureHttp = Boolean(input['allowInsecureHttp']);
  const fetchUserInfo = input['fetchUserInfo'] === undefined ? true : Boolean(input['fetchUserInfo']);
  const disableLocalLogin = Boolean(input['disableLocalLogin']);

  const providerName = String(input['providerName'] ?? 'SSO (OIDC)').trim() || 'SSO (OIDC)';
  if (providerName.length > 80 || /[\r\n\0]/.test(providerName)) {
    throw new Error('Provider name must be 1–80 characters without control characters.');
  }

  const issuer = String(input['issuer'] ?? '').trim().replace(/\/+$/, '');
  if (issuer) {
    assertSafeOidcEndpointUrl(issuer, allowInsecureHttp, 'Issuer URL');
  }
  if (enabled && !issuer) {
    throw new Error('Issuer URL is required when SSO (OIDC) is enabled.');
  }

  const clientId = String(input['clientId'] ?? '').trim();
  if (clientId.length > 200 || /[\r\n\0]/.test(clientId)) {
    throw new Error('Client ID must be 200 characters or fewer without control characters.');
  }
  if (enabled && !clientId) {
    throw new Error('Client ID is required when SSO (OIDC) is enabled.');
  }

  const rawDefaultRole = String(input['defaultRole'] ?? 'none').trim().toLowerCase();
  if (!['none', 'readonly', 'operator', 'admin'].includes(rawDefaultRole)) {
    throw new Error('Default role must be none, readonly, operator, or admin.');
  }
  const defaultRole = rawDefaultRole as StoredOidcSettings['defaultRole'];

  const rawAuthMethod = String(input['tokenAuthMethod'] ?? 'client_secret_post').trim().toLowerCase();
  if (!['client_secret_post', 'client_secret_basic', 'none'].includes(rawAuthMethod)) {
    throw new Error('Token auth method must be client_secret_post, client_secret_basic, or none.');
  }
  const tokenAuthMethod = rawAuthMethod as StoredOidcSettings['tokenAuthMethod'];

  const rawScopes = String(input['scopes'] ?? 'openid profile email groups')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  for (const s of rawScopes) {
    if (!/^[a-zA-Z0-9._:/-]+$/.test(s) || s.length > 80) {
      throw new Error(`Invalid scope token "${s}".`);
    }
  }
  if (rawScopes.length === 0) {
    rawScopes.push('openid', 'profile', 'email', 'groups');
  } else if (!rawScopes.includes('openid')) {
    rawScopes.unshift('openid');
  }
  const scopes = Array.from(new Set(rawScopes)).join(' ');

  const groupsClaim = String(input['groupsClaim'] ?? 'groups').trim() || 'groups';
  if (!/^[a-zA-Z0-9_.-]{1,100}$/.test(groupsClaim)) {
    throw new Error('Groups claim path may only contain letters, numbers, dots, underscores, and hyphens.');
  }

  const usernameClaim = String(input['usernameClaim'] ?? 'preferred_username').trim() || 'preferred_username';
  if (!/^[a-zA-Z0-9_.-]{1,100}$/.test(usernameClaim)) {
    throw new Error('Username claim path may only contain letters, numbers, dots, underscores, and hyphens.');
  }

  const adminGroups = normalizeGroupListInput(input['adminGroups']);
  const allowedGroups = normalizeGroupListInput(input['allowedGroups']);

  if (disableLocalLogin && (!enabled || !issuer || !clientId)) {
    throw new Error('Enable and configure OIDC with a valid Issuer URL and Client ID before disabling local password login.');
  }

  const clearClientSecret = Boolean(input['clearClientSecret']);
  const newSecretRaw = typeof input['clientSecret'] === 'string' ? input['clientSecret'].trim() : '';
  if (newSecretRaw && (/[\r\n\0]/.test(newSecretRaw) || newSecretRaw.length > 512)) {
    throw new Error('Client secret must be 512 characters or fewer without control characters.');
  }

  let clientSecretEnc: OidcEncryptedSecret | null | undefined = existing?.clientSecretEnc ?? null;
  if (clearClientSecret) {
    clientSecretEnc = null;
  } else if (newSecretRaw) {
    clientSecretEnc = encryptOidcSecret(newSecretRaw);
  }

  const hasAnySecret = Boolean(clientSecretEnc || (process.env['OIDC_CLIENT_SECRET'] || '').trim());
  if (enabled && tokenAuthMethod !== 'none' && !hasAnySecret) {
    throw new Error(
      'A Client Secret is required for the selected token authentication method. Enter a secret or switch Token Auth Method to "none" (public PKCE).'
    );
  }

  let publicAppUrl: string | null = null;
  const rawPublicAppUrl = typeof input['publicAppUrl'] === 'string' ? input['publicAppUrl'].trim() : '';
  if (rawPublicAppUrl) {
    let parsedPub: URL;
    try {
      parsedPub = new URL(rawPublicAppUrl);
    } catch {
      throw new Error('Public App URL must be a valid http:// or https:// URL (e.g. https://10.20.0.5:3000).');
    }
    if (parsedPub.protocol !== 'http:' && parsedPub.protocol !== 'https:') {
      throw new Error('Public App URL must start with http:// or https://.');
    }
    publicAppUrl = parsedPub.origin;
  }

  return {
    enabled,
    providerName,
    issuer,
    clientId,
    clientSecretEnc,
    scopes,
    groupsClaim,
    usernameClaim,
    adminGroups,
    allowedGroups,
    defaultRole,
    tokenAuthMethod,
    fetchUserInfo,
    disableLocalLogin,
    allowInsecureHttp,
    publicAppUrl,
    updatedAt: new Date().toISOString(),
    updatedBy: actor,
  };
}

export async function testOidcDiscovery(params: {
  issuer: string;
  allowInsecureHttp: boolean;
  scopes?: string;
}): Promise<OidcDiscoveryTestResult> {
  const cleanIssuer = params.issuer.trim().replace(/\/+$/, '');
  const discoveryUrl = assertSafeOidcEndpointUrl(
    `${cleanIssuer}/.well-known/openid-configuration`,
    params.allowInsecureHttp,
    'OIDC discovery'
  );

  const started = Date.now();
  const resp = await fetch(discoveryUrl.toString(), {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
  });
  if (!resp.ok) {
    throw new Error(`Discovery endpoint returned HTTP ${resp.status} from ${discoveryUrl.toString()}.`);
  }
  const doc = (await resp.json()) as Partial<DiscoveryDocument>;
  if (!doc.issuer || !doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) {
    throw new Error('Discovery document is missing required endpoints (issuer, authorization_endpoint, token_endpoint, jwks_uri).');
  }

  assertSafeOidcEndpointUrl(doc.authorization_endpoint, params.allowInsecureHttp, 'OIDC authorization_endpoint');
  assertSafeOidcEndpointUrl(doc.token_endpoint, params.allowInsecureHttp, 'OIDC token_endpoint');
  const jwksUrl = assertSafeOidcEndpointUrl(doc.jwks_uri, params.allowInsecureHttp, 'OIDC jwks_uri');
  if (doc.userinfo_endpoint) {
    assertSafeOidcEndpointUrl(doc.userinfo_endpoint, params.allowInsecureHttp, 'OIDC userinfo_endpoint');
  }

  const jwksResp = await fetch(jwksUrl.toString(), {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
  });
  if (!jwksResp.ok) {
    throw new Error(`JWKS endpoint returned HTTP ${jwksResp.status} from ${jwksUrl.toString()}.`);
  }
  const jwksBody = (await jwksResp.json()) as { keys?: unknown };
  const keyCount = Array.isArray(jwksBody.keys) ? jwksBody.keys.length : 0;
  if (keyCount === 0) {
    throw new Error('JWKS response returned zero signing keys.');
  }

  const warnings: string[] = [];
  if (doc.issuer.replace(/\/+$/, '') !== cleanIssuer) {
    warnings.push(
      `Discovery issuer ("${doc.issuer}") differs from entered Issuer URL ("${cleanIssuer}"). Update Issuer URL to match exactly.`
    );
  }
  if (params.allowInsecureHttp && cleanIssuer.startsWith('http://')) {
    warnings.push('Plain HTTP is enabled for this issuer. Use HTTPS in production.');
  }
  if (params.scopes && !params.scopes.split(/\s+/).includes('openid')) {
    warnings.push('The "openid" scope should be included for OIDC authentication.');
  }

  return {
    ok: true,
    issuer: String(doc.issuer),
    authorizationEndpoint: String(doc.authorization_endpoint),
    tokenEndpoint: String(doc.token_endpoint),
    userinfoEndpoint: doc.userinfo_endpoint ? String(doc.userinfo_endpoint) : null,
    jwksUri: String(doc.jwks_uri),
    keyCount,
    latencyMs: Date.now() - started,
    warnings,
  };
}

function assertSafeOidcEndpointUrl(rawUrl: string, allowInsecureHttp: boolean, label: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid ${label} URL.`);
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'https:' && !(allowInsecureHttp && proto === 'http:')) {
    throw new Error(`${label} must use HTTPS (enable "Allow HTTP for isolated labs" only for non-production HTTP issuers).`);
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    host === '169.254.169.254' ||
    host === 'metadata.google.internal' ||
    host.startsWith('169.254.') ||
    host === 'metadata.goog'
  ) {
    throw new Error(`${label} cannot point to a cloud metadata endpoint.`);
  }
  if (
    !allowInsecureHttp &&
    (host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '0.0.0.0' || host.endsWith('.localhost'))
  ) {
    throw new Error(`${label} cannot point to a loopback address unless isolated HTTP lab mode is enabled.`);
  }
  return parsed;
}

function pruneMap<T extends { expiresAt: number }>(map: Map<string, T>, maxEntries: number): void {
  const now = Date.now();
  for (const [k, v] of map.entries()) {
    if (v.expiresAt <= now) map.delete(k);
  }
  while (map.size >= maxEntries) {
    const oldest = map.keys().next().value;
    if (!oldest) break;
    map.delete(oldest);
  }
}

export function createOidcAuthState(redirectUri?: string): {
  state: string;
  cookieNonce: string;
  codeVerifier: string;
  codeChallenge: string;
  idTokenNonce: string;
} {
  pruneMap(pendingStates, MAX_PENDING_STATES);
  const state = crypto.randomBytes(32).toString('hex');
  const cookieNonce = crypto.randomBytes(32).toString('hex');
  const codeVerifier = base64UrlEncode(crypto.randomBytes(32));
  const codeChallenge = base64UrlEncode(crypto.createHash('sha256').update(codeVerifier, 'ascii').digest());
  const idTokenNonce = base64UrlEncode(crypto.randomBytes(24));

  pendingStates.set(state, {
    nonceHash: sha256Hex(cookieNonce),
    codeVerifier,
    idTokenNonce,
    redirectUri: redirectUri || getOidcRedirectUri('/auth/callback'),
    expiresAt: Date.now() + STATE_TTL_MS,
  });

  return { state, cookieNonce, codeVerifier, codeChallenge, idTokenNonce };
}

export function consumeOidcAuthState(
  incomingState: string | undefined,
  cookieNonce: string | undefined
): { codeVerifier: string; idTokenNonce: string; redirectUri: string } | null {
  if (!incomingState || !cookieNonce) return null;
  const entry = pendingStates.get(incomingState);
  if (!entry) return null;
  pendingStates.delete(incomingState); // Single-use
  if (entry.expiresAt <= Date.now()) return null;
  if (!safeEqualStrings(entry.nonceHash, sha256Hex(cookieNonce))) return null;
  return {
    codeVerifier: entry.codeVerifier,
    idTokenNonce: entry.idTokenNonce,
    redirectUri: entry.redirectUri,
  };
}

export function createOidcHandoff(sessionToken: string, user: unknown): string {
  pruneMap(pendingHandoffs, MAX_PENDING_HANDOFFS);
  const handoffId = crypto.randomBytes(32).toString('hex');
  pendingHandoffs.set(handoffId, {
    sessionToken,
    user,
    expiresAt: Date.now() + HANDOFF_TTL_MS,
  });
  return handoffId;
}

export function consumeOidcHandoff(
  handoffId: string | undefined
): { sessionToken: string; user: unknown } | null {
  if (!handoffId) return null;
  const entry = pendingHandoffs.get(handoffId);
  if (!entry) return null;
  pendingHandoffs.delete(handoffId); // Single-use
  if (entry.expiresAt <= Date.now()) return null;
  return { sessionToken: entry.sessionToken, user: entry.user };
}

export async function fetchDiscoveryDocument(cfg: OidcConfig): Promise<DiscoveryDocument> {
  if (!cfg.issuer) {
    throw new Error('OIDC_ISSUER is not configured.');
  }
  const cacheKey = `${cfg.issuer}|${cfg.allowInsecureHttp ? 'http' : 'https'}`;
  const cached = discoveryCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.doc;
  }

  const discoveryUrl = assertSafeOidcEndpointUrl(
    `${cfg.issuer}/.well-known/openid-configuration`,
    cfg.allowInsecureHttp,
    'OIDC discovery'
  );

  const resp = await fetch(discoveryUrl.toString(), {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
  });
  if (!resp.ok) {
    throw new Error(`OIDC discovery failed with HTTP ${resp.status}.`);
  }
  const doc = (await resp.json()) as Partial<DiscoveryDocument>;
  if (!doc.issuer || !doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) {
    throw new Error('OIDC discovery document is missing required endpoints.');
  }

  assertSafeOidcEndpointUrl(doc.authorization_endpoint, cfg.allowInsecureHttp, 'OIDC authorization_endpoint');
  assertSafeOidcEndpointUrl(doc.token_endpoint, cfg.allowInsecureHttp, 'OIDC token_endpoint');
  assertSafeOidcEndpointUrl(doc.jwks_uri, cfg.allowInsecureHttp, 'OIDC jwks_uri');
  if (doc.userinfo_endpoint) {
    assertSafeOidcEndpointUrl(doc.userinfo_endpoint, cfg.allowInsecureHttp, 'OIDC userinfo_endpoint');
  }

  const validated: DiscoveryDocument = {
    issuer: String(doc.issuer),
    authorization_endpoint: String(doc.authorization_endpoint),
    token_endpoint: String(doc.token_endpoint),
    userinfo_endpoint: doc.userinfo_endpoint ? String(doc.userinfo_endpoint) : undefined,
    jwks_uri: String(doc.jwks_uri),
    end_session_endpoint: doc.end_session_endpoint ? String(doc.end_session_endpoint) : undefined,
  };

  discoveryCache.set(cacheKey, { doc: validated, expiresAt: Date.now() + DISCOVERY_TTL_MS });
  return validated;
}

async function fetchJwks(jwksUri: string, allowInsecureHttp: boolean, forceRefresh = false): Promise<JwkKey[]> {
  const existing = jwksCache.get(jwksUri);
  const now = Date.now();
  if (existing) {
    if (!forceRefresh && now - existing.fetchedAt < JWKS_TTL_MS) {
      return existing.keys;
    }
    if (forceRefresh && now - existing.fetchedAt < JWKS_MIN_REFRESH_INTERVAL_MS) {
      return existing.keys;
    }
  }

  const safeUrl = assertSafeOidcEndpointUrl(jwksUri, allowInsecureHttp, 'OIDC jwks_uri');
  const resp = await fetch(safeUrl.toString(), {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
  });
  if (!resp.ok) {
    throw new Error(`Failed to fetch OIDC JWKS (HTTP ${resp.status}).`);
  }
  const body = (await resp.json()) as { keys?: unknown };
  if (!Array.isArray(body.keys) || body.keys.length === 0) {
    throw new Error('OIDC JWKS response contains no signing keys.');
  }
  const keys = body.keys.filter((k): k is JwkKey => Boolean(k && typeof k === 'object' && 'kty' in k));
  jwksCache.set(jwksUri, { keys, fetchedAt: now });
  return keys;
}

function verifyJwtSignature(
  signingInput: Buffer,
  signature: Buffer,
  alg: string,
  jwk: JwkKey
): boolean {
  const keyObj = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
  if (alg === 'EdDSA') {
    return crypto.verify(null, signingInput, keyObj, signature);
  }
  const hashAlg = alg.endsWith('256') ? 'sha256' : alg.endsWith('384') ? 'sha384' : 'sha512';
  if (alg.startsWith('RS')) {
    return crypto.verify(hashAlg, signingInput, keyObj, signature);
  }
  if (alg.startsWith('PS')) {
    return crypto.verify(
      hashAlg,
      signingInput,
      {
        key: keyObj,
        padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
        saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST,
      },
      signature
    );
  }
  if (alg.startsWith('ES')) {
    return crypto.verify(
      hashAlg,
      signingInput,
      { key: keyObj, dsaEncoding: 'ieee-p1363' },
      signature
    );
  }
  return false;
}

function selectCandidateJwks(keys: JwkKey[], kid: string | undefined, alg: string): JwkKey[] {
  const filtered = keys.filter((k) => {
    if (k.use && k.use !== 'sig') return false;
    if (kid && k.kid && k.kid !== kid) return false;
    if (k.alg && k.alg !== alg) return false;
    if (alg.startsWith('RS') || alg.startsWith('PS')) return k.kty === 'RSA';
    if (alg.startsWith('ES')) return k.kty === 'EC';
    if (alg === 'EdDSA') return k.kty === 'OKP';
    return false;
  });
  if (kid) {
    const exact = filtered.filter((k) => k.kid === kid);
    if (exact.length > 0) return exact;
  }
  return filtered;
}

export async function verifyOidcIdToken(
  idToken: string,
  discovery: DiscoveryDocument,
  cfg: OidcConfig,
  expectedNonce: string
): Promise<Record<string, unknown>> {
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed OIDC ID token.');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header: { alg?: unknown; kid?: unknown; typ?: unknown };
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(base64UrlDecode(headerB64).toString('utf8'));
    payload = JSON.parse(base64UrlDecode(payloadB64).toString('utf8'));
  } catch {
    throw new Error('Unable to decode OIDC ID token.');
  }

  const alg = typeof header.alg === 'string' ? header.alg : '';
  if (!ALLOWED_JWT_ALGS.has(alg)) {
    throw new Error(`Unsupported ID token signing algorithm: ${alg || 'none'}.`);
  }
  const kid = typeof header.kid === 'string' ? header.kid : undefined;

  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'ascii');
  const signature = base64UrlDecode(sigB64);

  let keys = await fetchJwks(discovery.jwks_uri, cfg.allowInsecureHttp, false);
  let candidates = selectCandidateJwks(keys, kid, alg);
  let verified = false;

  for (const jwk of candidates) {
    try {
      if (verifyJwtSignature(signingInput, signature, alg, jwk)) {
        verified = true;
        break;
      }
    } catch {
      // try next key
    }
  }

  if (!verified) {
    // Handle provider key rotation once
    keys = await fetchJwks(discovery.jwks_uri, cfg.allowInsecureHttp, true);
    candidates = selectCandidateJwks(keys, kid, alg);
    for (const jwk of candidates) {
      try {
        if (verifyJwtSignature(signingInput, signature, alg, jwk)) {
          verified = true;
          break;
        }
      } catch {
        // try next key
      }
    }
  }

  if (!verified) {
    throw new Error('OIDC ID token signature verification failed.');
  }

  const iss = typeof payload['iss'] === 'string' ? payload['iss'] : '';
  if (iss !== discovery.issuer) {
    throw new Error('OIDC ID token issuer mismatch.');
  }

  const aud = payload['aud'];
  const audList = typeof aud === 'string' ? [aud] : Array.isArray(aud) ? aud.map(String) : [];
  if (!audList.includes(cfg.clientId)) {
    throw new Error('OIDC ID token audience mismatch.');
  }
  if (audList.length > 1) {
    const azp = typeof payload['azp'] === 'string' ? payload['azp'] : '';
    if (azp !== cfg.clientId) {
      throw new Error('OIDC ID token authorized party (azp) mismatch.');
    }
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const exp = Number(payload['exp']);
  if (!Number.isFinite(exp) || exp + CLOCK_SKEW_SECONDS <= nowSec) {
    throw new Error('OIDC ID token has expired.');
  }

  if (payload['nbf'] !== undefined) {
    const nbf = Number(payload['nbf']);
    if (!Number.isFinite(nbf) || nbf - CLOCK_SKEW_SECONDS > nowSec) {
      throw new Error('OIDC ID token is not yet valid.');
    }
  }

  const nonce = typeof payload['nonce'] === 'string' ? payload['nonce'] : '';
  if (!nonce || !safeEqualStrings(nonce, expectedNonce)) {
    throw new Error('OIDC ID token nonce mismatch.');
  }

  if (typeof payload['sub'] !== 'string' || !payload['sub'].trim()) {
    throw new Error('OIDC ID token is missing the subject (sub) claim.');
  }

  return payload;
}

function readClaimPath(obj: Record<string, unknown>, claimPath: string): unknown {
  const parts = claimPath.split('.').map((p) => p.trim()).filter(Boolean);
  let current: unknown = obj;
  for (const part of parts) {
    if (!current || typeof current !== 'object' || !(part in current)) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

function extractStringListClaim(obj: Record<string, unknown>, claimPath: string): string[] {
  const value = readClaimPath(obj, claimPath);
  if (Array.isArray(value)) {
    return value
      .map((item) => {
        if (typeof item === 'string') return item.trim();
        if (item && typeof item === 'object' && 'name' in item && typeof item.name === 'string') {
          return item.name.trim();
        }
        return '';
      })
      .filter(Boolean);
  }
  if (typeof value === 'string' && value.trim()) {
    return value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [];
}

export async function buildOidcAuthorizationUrl(
  cfg: OidcConfig,
  req?: OidcRequestLike
): Promise<{
  url: string;
  cookieNonce: string;
  redirectUri: string;
}> {
  const discovery = await fetchDiscoveryDocument(cfg);
  const redirectUri = getOidcRedirectUri('/auth/callback', req);
  const { state, cookieNonce, codeChallenge, idTokenNonce } = createOidcAuthState(redirectUri);

  const authUrl = new URL(discovery.authorization_endpoint);
  authUrl.searchParams.set('client_id', cfg.clientId);
  authUrl.searchParams.set('redirect_uri', redirectUri);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('scope', cfg.scopes);
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('nonce', idTokenNonce);
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');

  return { url: authUrl.toString(), cookieNonce, redirectUri };
}

export async function exchangeCodeAndValidateOidc(params: {
  cfg: OidcConfig;
  code: string;
  codeVerifier: string;
  expectedNonce: string;
  redirectUri?: string;
}): Promise<ValidatedOidcIdentity> {
  const { cfg, code, codeVerifier, expectedNonce } = params;
  const discovery = await fetchDiscoveryDocument(cfg);

  const tokenBody = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: params.redirectUri || getOidcRedirectUri('/auth/callback'),
    code_verifier: codeVerifier,
  });

  const headers: Record<string, string> = {
    Accept: 'application/json',
    'Content-Type': 'application/x-www-form-urlencoded',
  };

  if (cfg.tokenAuthMethod === 'client_secret_basic' && cfg.clientSecret) {
    const basic = Buffer.from(`${encodeURIComponent(cfg.clientId)}:${encodeURIComponent(cfg.clientSecret)}`, 'utf8').toString('base64');
    headers['Authorization'] = `Basic ${basic}`;
  } else {
    tokenBody.set('client_id', cfg.clientId);
    if (cfg.tokenAuthMethod !== 'none' && cfg.clientSecret) {
      tokenBody.set('client_secret', cfg.clientSecret);
    }
  }

  const tokenResp = await fetch(discovery.token_endpoint, {
    method: 'POST',
    headers,
    body: tokenBody,
    signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
  });

  const tokenText = await tokenResp.text();
  let tokenData: { id_token?: string; access_token?: string; error?: string; error_description?: string } = {};
  try {
    tokenData = JSON.parse(tokenText);
  } catch {
    throw new Error(`OIDC token endpoint returned non-JSON response (HTTP ${tokenResp.status}).`);
  }

  if (!tokenResp.ok || !tokenData.id_token) {
    const detail = tokenData.error_description || tokenData.error || `HTTP ${tokenResp.status}`;
    throw new Error(`OIDC token exchange failed: ${detail}`);
  }

  const idClaims = await verifyOidcIdToken(tokenData.id_token, discovery, cfg, expectedNonce);

  let mergedClaims: Record<string, unknown> = { ...idClaims };
  if (cfg.fetchUserInfo && discovery.userinfo_endpoint && tokenData.access_token) {
    try {
      const uiResp = await fetch(discovery.userinfo_endpoint, {
        headers: {
          Accept: 'application/json',
          Authorization: `Bearer ${tokenData.access_token}`,
        },
        signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
      });
      if (uiResp.ok) {
        const uiData = (await uiResp.json()) as Record<string, unknown>;
        if (!uiData['sub'] || String(uiData['sub']) === String(idClaims['sub'])) {
          mergedClaims = { ...uiData, ...idClaims };
          // Preserve groups from userinfo if ID token omitted them
          const idGroups = extractStringListClaim(idClaims, cfg.groupsClaim);
          const uiGroups = extractStringListClaim(uiData, cfg.groupsClaim);
          if (idGroups.length === 0 && uiGroups.length > 0) {
            mergedClaims['__oidcMergedGroups'] = uiGroups;
          }
        }
      }
    } catch {
      // Userinfo enrichment is optional; continue with verified ID token claims
    }
  }

  const sub = String(idClaims['sub']);
  const rawUser = readClaimPath(mergedClaims, cfg.usernameClaim);
  const emailVal = typeof mergedClaims['email'] === 'string' ? mergedClaims['email'].trim() : null;
  const username = (typeof rawUser === 'string' && rawUser.trim()) || emailVal || sub;
  const displayName =
    (typeof mergedClaims['name'] === 'string' && mergedClaims['name'].trim()) ||
    username;

  const groupsFromId = extractStringListClaim(mergedClaims, cfg.groupsClaim);
  const groupsFallback = Array.isArray(mergedClaims['__oidcMergedGroups'])
    ? (mergedClaims['__oidcMergedGroups'] as string[])
    : [];
  const groups = Array.from(new Set([...groupsFromId, ...groupsFallback]));

  return {
    sub,
    username,
    displayName,
    email: emailVal,
    groups,
    issuer: discovery.issuer,
    claims: mergedClaims,
  };
}

export function renderOidcCallbackHtml(success: boolean, errorMessage?: string): string {
  const payload = success
    ? { type: 'OAUTH_AUTH_SUCCESS' }
    : { type: 'OAUTH_AUTH_ERROR', error: errorMessage || 'Authentication failed.' };
  const safeJson = JSON.stringify(payload).replace(/</g, '\\u003c');
  const titleText = success ? 'SSO Sign-In Successful' : 'SSO Sign-In Failed';
  const bodyText = success
    ? 'Authentication successful. This window will close automatically.'
    : errorMessage || 'Authentication failed. You can close this window and try again.';

  return `<!doctype html>
<html>
  <head><meta charset="utf-8" /><title>${titleText}</title></head>
  <body style="font-family: system-ui, -apple-system, sans-serif; padding: 24px; color: #0f172a;">
    <script>
      (function () {
        var msg = ${safeJson};
        if (window.opener) {
          window.opener.postMessage(msg, window.location.origin);
          window.close();
        } else {
          window.location.href = msg.type === 'OAUTH_AUTH_SUCCESS'
            ? '/?oidc=complete'
            : '/?oidc_error=' + encodeURIComponent(msg.error || 'Authentication failed');
        }
      })();
    </script>
    <p id="oidc-status"></p>
    <script>
      document.getElementById('oidc-status').textContent = ${JSON.stringify(bodyText).replace(/</g, '\\u003c')};
    </script>
  </body>
</html>`;
}
