import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import compression from 'compression';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import type {
  AdGroup,
  AdGroupScope,
  AdGroupType,
  AdmxBackupRecord,
  AdmxDiffStatus,
  AdmxPreviewItem,
  AdmxPreviewResult,
  AdUser,
  AuthUser,
  CapabilitySet,
  DiscoveredPeer,
  DnsBackend,
  GpoContainerLinks,
  GpoObject,
  GpoSecurityPermission,
  GpoStatusMode,
  OrganizationalUnit,
  OverviewPayload,
  PeerServer,
  PeerSessionStatus,
  SambaRole,
  ServerMode,
  SmbShare,
  SystemStatus,
  SysvolDiffAction,
  SysvolDiffItem,
  SysvolDiffStatus,
  SysvolPeerDc,
  SysvolSyncRun,
  UiAccessRule,
  GpoSettingsDocument,
  UiRole,
  FleetShareEntry,
  FleetShareServerStatus,
  FleetSharesResponse,
  FleetUpdateResult,
  FleetUpdateServerStatus,
  FsBrowseEntry,
  FsBrowseResponse,
  AppUpdateChannel,
  AppUpdateSettings,
  DnsAutoUpdateSettings,
  DnsAutoUpdateStatusResponse,
  DnsRecordEntry,
  DnsRecordType,
  DnsServerOverview,
  DnsUpdateRunResult,
  DnsZoneInfo,
  DnsZoneRecordsResponse,
  NextcloudProgressEvent,
  NextcloudServer,
  NextcloudShareOverride,
  NextcloudShareSyncItemResult,
  NextcloudSharesOverviewResponse,
} from './src/types.ts';
import {
  DEFAULT_NEXTCLOUD_CONTAINER,
  DEFAULT_NEXTCLOUD_OPTIONS,
  DEFAULT_NEXTCLOUD_SSH_USER,
  buildNextcloudSetupBundle,
  computeGroupSyncDiff,
  deleteNextcloudSshKeys,
  ensureNextcloudSshKey,
  invokeNextcloudWrapper,
  isSafeSingleLineText,
  isValidContainerName,
  isValidNextcloudServerId,
  isValidSmbDomain,
  isValidSmbRoot,
  isValidSshHost,
  isValidSshUser,
  makeOverrideKey,
  makeShareKey,
  normalizeNextcloudMountOptions,
  normalizeSmbRoot,
  reconcileSharesWithNextcloud,
} from './server/nextcloud.ts';
import {
  addLiveDnsRecord,
  computeRecordFqdn,
  createLiveDnsZone,
  deleteLiveDnsRecord,
  deleteLiveDnsZone,
  ensureSimDnsData,
  findMatchingReverseZoneForIpv4,
  isMsdcsZoneName,
  isReverseZoneName,
  isSystemDnsRecord,
  isValidDnsRecordName,
  isValidDnsRecordType,
  isValidDnsServer,
  isValidDnsZone,
  listLiveDnsZones,
  makeDnsRecordId,
  normalizeRecordName,
  normalizeZoneName,
  queryLiveDnsRecords,
  runLiveSambaDnsUpdate,
  runSimulatedDnsUpdate,
  updateLiveDnsRecord,
  validateAndFormatDnsData,
  type DnsToolCredentials,
} from './server/dns.ts';
import { recordSmbConfRevision } from './server/adOps.ts';
import { registerAdOpsRoutes } from './server/adRoutes.ts';
import { registerPrintingRoutes } from './server/printingRoutes.ts';
import { registerRadiusRoutes } from './server/radiusRoutes.ts';
import {
  DEFAULT_GITHUB_CHANNEL,
  DEFAULT_GITHUB_REF,
  DEFAULT_GITHUB_URL,
  checkGithubForUpdates,
  clearUpdateCheckCache,
  getConfiguredGithubRef,
  getConfiguredGithubRepo,
  isValidGithubRef,
  isValidGithubRepo,
  parseAndValidateGithubUrl,
  readLocalAppVersion,
  readUpdateInstallStatus,
  triggerSelfUpdate,
} from './server/updates.ts';
import {
  OIDC_HANDOFF_COOKIE_NAME,
  OIDC_STATE_COOKIE_NAME,
  buildOidcAuthorizationUrl,
  clearOidcCaches,
  consumeOidcAuthState,
  consumeOidcHandoff,
  createOidcHandoff,
  exchangeCodeAndValidateOidc,
  getOidcConfig,
  getOidcCookieOptions,
  getOidcPublicStatus,
  isAllowedRequestOrigin,
  isLocalLoginDisabled,
  parseCookieHeader,
  registerOidcSettingsReader,
  renderOidcCallbackHtml,
  testOidcDiscovery,
  validateAndBuildStoredOidcSettings,
} from './server/oidc.ts';
import {
  CSE_MACHINE_REGISTRY,
  CSE_MACHINE_SCRIPTS,
  CSE_MACHINE_SECURITY,
  CSE_USER_REGISTRY,
  CSE_USER_SCRIPTS,
  hasAnySecurityPolicySetting,
  mergeExtensionNames,
  parseGpoScriptsIni,
  parseGptTmplInf,
  parseRegistryPol,
  serializeGpoScriptsIni,
  serializeGptTmplInf,
  serializeRegistryPol,
  updateGptIniVersion,
  validateGpoScripts,
  validateRegistryEntries,
  validateSecurityPolicySettings,
} from './server/gpoSettings.ts';
import {
  buildSimulatorAdmxCatalog,
  clearAdmxCatalogCache,
  loadLiveAdmxCatalog,
} from './server/admxCatalog.ts';
import {
  addLiveGpoSecurityAce,
  applyLdifModify,
  authenticateLiveAdUser,
  authenticateLiveUnixUser,
  changeLiveAdPassword,
  changeLiveUnixPassword,
  classifyAdGroupCategory,
  clearLiveAdCache,
  isLiveUnixAuthAvailable,
  SAMBA_CONSOLE_GROUP,
  collectAdmxFiles,
  deleteLiveGpoSecurityAce,
  discoverLivePeersFromAdDns,
  downloadRemoteSysvolGpoFiles,
  extractMsiPackage,
  gpoStatusToFlags,
  listLivePeerDcs,
  listLiveSysvolFilesLocal,
  listLiveSysvolFilesRemote,
  listRemoteSysvolSubdirFiles,
  parseGptIniMetadata,
  probeHostBinaries,
  queryLiveServiceStatus,
  readLiveAdGroups,
  readLiveAdUserGroups,
  readLiveAdUsers,
  readLiveContainerGpLinks,
  readLiveGpos,
  readLiveOus,
  readLiveSmbSessions,
  readRemoteSysvolGpos,
  resolveBinary,
  resolveCaseInsensitivePathUnderRoot,
  resolveLiveAdmxTargetDir,
  resolveLiveSysvolRealmDir,
  resolveRemoteDcHost,
  clearBinaryProbeCache,
  runLiveSysvolReset,
  runSafeCommand,
  safeJoinUnderRoot,
  syncRemoteSysvolAdmxTemplates,
  transferLiveSysvolFile,
  updateLiveGpoAttributes,
  uploadRemoteSysvolGpoFiles,
  validateWithLiveTestparm,
  writeLiveContainerGpLinks,
  type SmbSysvolCredential,
} from './server/cli.ts';
import {
  ALLOWED_ADMX_HOSTS,
  createNetworkGuard,
  isSafePeerHost,
  validateMicrosoftAdmxUrl,
} from './server/network.ts';
import {
  detectConfigFromSmbConf,
  removeShareFromSmbConf,
  upsertShareInSmbConf,
  validateSmbConfLocally,
} from './server/smbConf.ts';
import { getManpageCatalogPayload, refreshManpageCatalog } from './server/smbConfManpage.ts';
import { createAuditEntry, StateStore } from './server/store.ts';
import {
  assertValid,
  cleanStringList,
  cleanText,
  DN_RE,
  formatCommandPreview,
  GROUP_NAME_RE,
  hashPassword,
  HOSTNAME_RE,
  IPV4_RE,
  isStrongAdPassword,
  makePresetCapabilities,
  makeRootCapabilities,
  MASK_RE,
  OU_NAME_RE,
  parseLoginPrincipal,
  POSIX_PATH_RE,
  REALM_RE,
  realmToBaseDn,
  safeCompareString,
  SAM_ACCOUNT_RE,
  SHARE_NAME_RE,
  verifyPassword,
  WORKGROUP_RE,
} from './server/validation.ts';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
function parseBindAddrs(raw: string | undefined): string[] {
  const seen = new Set<string>();
  const addrs: string[] = [];
  for (const part of (raw || '').split(',')) {
    const cleaned = part.trim().replace(/^\[|\]$/g, '');
    if (!cleaned) continue;
    const key = cleaned.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      addrs.push(cleaned);
    }
  }
  return addrs.length > 0 ? addrs : ['0.0.0.0'];
}

const BIND_ADDRS = parseBindAddrs(process.env.BIND_ADDRS);
const SMB_CONF_PATH = process.env.SMB_CONF_PATH || '/etc/samba/smb.conf';
const CONFIGURED_MODE = (
  ['live', 'simulator', 'auto'].includes((process.env.SAMBA_MODE || 'auto').toLowerCase())
    ? (process.env.SAMBA_MODE || 'auto').toLowerCase()
    : 'auto'
) as 'auto' | 'live' | 'simulator';

// Keep an in-memory session key if SESSION_SECRET is not provided via environment
const SESSION_KEY = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
// Per-process ephemeral AES-256-GCM key strictly in RAM for AD SSO credential forwarding (never written to disk)
const EPHEMERAL_CRED_KEY = crypto.randomBytes(32);
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

interface EphemeralAdCredential {
  principal: string;
  cipher: string;
  iv: string;
  tag: string;
}

interface SessionRecord {
  user: AuthUser;
  expiresAt: number;
  signature: string;
  adCredential?: EphemeralAdCredential;
}

const sessions = new Map<string, SessionRecord>();
const store = new StateStore();
registerOidcSettingsReader(() => store.get().oidcSettings);

function encryptEphemeralAdCredential(principal: string, password: string): EphemeralAdCredential {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', EPHEMERAL_CRED_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(password, 'utf8'), cipher.final()]);
  return {
    principal,
    cipher: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
  };
}

function decryptEphemeralAdCredential(cred: EphemeralAdCredential): { principal: string; password: string } | null {
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', EPHEMERAL_CRED_KEY, Buffer.from(cred.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(cred.tag, 'base64'));
    const plain = Buffer.concat([decipher.update(Buffer.from(cred.cipher, 'base64')), decipher.final()]).toString('utf8');
    return { principal: cred.principal, password: plain };
  } catch {
    return null;
  }
}

function signToken(token: string): string {
  return crypto.createHmac('sha256', SESSION_KEY).update(token).digest('hex');
}

function issueSession(user: AuthUser, adCredential?: { principal: string; password: string }): string {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, {
    user,
    expiresAt: Date.now() + SESSION_TTL_MS,
    signature: signToken(token),
    ...(adCredential && user.accountType === 'ad'
      ? { adCredential: encryptEphemeralAdCredential(adCredential.principal, adCredential.password) }
      : {}),
  });
  return token;
}

function getEnvAdminPassword(): string {
  return (process.env.SAMBA_UI_ADMIN_PASSWORD || '').trim();
}

function detectActiveMode(): { mode: ServerMode; binaries: ReturnType<typeof probeHostBinaries> } {
  const binaries = probeHostBinaries(SMB_CONF_PATH);
  if (CONFIGURED_MODE === 'simulator') {
    return { mode: 'simulator', binaries };
  }
  if (CONFIGURED_MODE === 'live') {
    return { mode: 'live', binaries };
  }
  const hasLiveStack =
    binaries.testparm && binaries.smbConfExists && (binaries.sambaTool || binaries.net);
  return { mode: hasLiveStack ? 'live' : 'simulator', binaries };
}

let cachedOsLabel: string | null = null;

function readOsLabel(): string {
  if (cachedOsLabel) return cachedOsLabel;
  try {
    if (fs.existsSync('/etc/os-release')) {
      const content = fs.readFileSync('/etc/os-release', 'utf8');
      const m = content.match(/^PRETTY_NAME="?([^"\n]+)"?/m);
      if (m) {
        cachedOsLabel = m[1];
        return cachedOsLabel;
      }
    }
  } catch {
    // ignore
  }
  cachedOsLabel = `${os.platform()} ${os.release()}`;
  return cachedOsLabel;
}

const SYSTEM_STATUS_CACHE_TTL_MS = 5_000;
let cachedSystemStatus: { value: SystemStatus; expiresAt: number } | null = null;
let systemStatusInFlight: Promise<SystemStatus> | null = null;

function clearSystemStatusCache(): void {
  cachedSystemStatus = null;
}

async function inspectSystemStatus(force = false): Promise<SystemStatus> {
  const now = Date.now();
  if (!force && cachedSystemStatus && cachedSystemStatus.expiresAt > now) {
    return cachedSystemStatus.value;
  }
  if (!force && systemStatusInFlight) {
    return systemStatusInFlight;
  }
  const task = computeSystemStatus().then((value) => {
    cachedSystemStatus = { value, expiresAt: Date.now() + SYSTEM_STATUS_CACHE_TTL_MS };
    return value;
  });
  systemStatusInFlight = task;
  try {
    return await task;
  } finally {
    if (systemStatusInFlight === task) {
      systemStatusInFlight = null;
    }
  }
}

async function computeSystemStatus(): Promise<SystemStatus> {
  const { mode, binaries } = detectActiveMode();
  const state = store.get();
  const envAdminConfigured = getEnvAdminPassword().length > 0;
  const liveUnixAuth = mode === 'live' && isLiveUnixAuthAvailable();
  const rootSetupRequired = !envAdminConfigured && !liveUnixAuth && !state.rootPasswordHash;
  const localVer = readLocalAppVersion();

  if (mode === 'live' && binaries.smbConfExists) {
    try {
      const rawConf = fs.readFileSync(SMB_CONF_PATH, 'utf8');
      const detected = detectConfigFromSmbConf(rawConf);
      const services = binaries.systemctl
        ? await queryLiveServiceStatus(detected.role)
        : state.services;
      return {
        mode,
        configuredMode: CONFIGURED_MODE,
        hostname: os.hostname(),
        osLabel: readOsLabel(),
        role: detected.role,
        realm: detected.realm,
        workgroup: detected.workgroup,
        baseDn: detected.baseDn,
        domainSid: state.domainSid,
        dnsBackend: detected.dnsBackend,
        dnsForwarder: detected.dnsForwarder,
        targetDc: state.targetDc,
        site: state.site,
        smbConfPath: SMB_CONF_PATH,
        detectedAt: new Date().toISOString(),
        rootSetupRequired,
        adLoginAvailable: detected.role === 'ad_dc' || detected.role === 'member',
        envAdminConfigured,
        binaries,
        services,
        version: localVer.version,
        commitSha: localVer.commitSha,
        oidc: getOidcPublicStatus(),
      };
    } catch {
      // fall through to stored state metadata
    }
  }

  return {
    mode,
    configuredMode: CONFIGURED_MODE,
    hostname: state.hostname,
    osLabel: readOsLabel(),
    role: state.role,
    realm: state.realm,
    workgroup: state.workgroup,
    baseDn: state.baseDn,
    domainSid: state.domainSid,
    dnsBackend: state.dnsBackend,
    dnsForwarder: state.dnsForwarder,
    targetDc: state.targetDc,
    site: state.site,
    smbConfPath: SMB_CONF_PATH,
    detectedAt: state.detectedAt,
    rootSetupRequired,
    adLoginAvailable: state.role === 'ad_dc' || state.role === 'member',
    envAdminConfigured,
    binaries,
    services: state.services,
    version: localVer.version,
    commitSha: localVer.commitSha,
    oidc: getOidcPublicStatus(),
  };
}

function mergeCapabilities(rules: UiAccessRule[]): {
  role: 'admin' | 'operator' | 'readonly';
  capabilities: CapabilitySet;
  matchedRuleName: string;
} {
  const rank = { readonly: 1, operator: 2, admin: 3 };
  let highest: UiAccessRule = rules[0];
  const merged: CapabilitySet = {
    manageShares: false,
    manageUsers: false,
    manageGroups: false,
    manageOus: false,
    editConfig: false,
    manageDomain: false,
    manageSessions: false,
    viewAudit: false,
    manageAccessControl: false,
  };
  for (const rule of rules) {
    if (rank[rule.role] > rank[highest.role]) {
      highest = rule;
    }
    for (const key of Object.keys(merged) as Array<keyof CapabilitySet>) {
      if (rule.capabilities[key]) {
        merged[key] = true;
      }
    }
  }
  return {
    role: highest.role,
    capabilities: merged,
    matchedRuleName: rules.map((r) => r.groupName).join(', '),
  };
}

function ensureDefaultDomainAdminsRule(role: SambaRole, baseDn: string | null): void {
  if (role !== 'member' && role !== 'ad_dc') return;
  const state = store.get();
  if (state.domainAdminsRuleInitialized) return;
  const hasRule = state.accessRules.some((r) => r.groupName.toLowerCase() === 'domain admins');
  if (!hasRule) {
    state.accessRules.push({
      id: 'rbac-domain-admins',
      groupName: 'Domain Admins',
      groupDn: baseDn ? `CN=Domain Admins,CN=Users,${baseDn}` : null,
      role: 'admin',
      capabilities: makeRootCapabilities(),
      description: 'Default full Web UI access for Active Directory Domain Admins.',
      enabled: true,
      createdBy: 'system',
      updatedAt: new Date().toISOString(),
    });
  }
  state.domainAdminsRuleInitialized = true;
  store.save();
}

function getEffectiveRole(): { mode: ServerMode; role: SambaRole } {
  const { mode, binaries } = detectActiveMode();
  if (mode === 'live' && binaries.smbConfExists) {
    try {
      const detected = detectConfigFromSmbConf(fs.readFileSync(SMB_CONF_PATH, 'utf8'));
      return { mode, role: detected.role };
    } catch {
      // ignore
    }
  }
  return { mode, role: store.get().role };
}

function getActiveSmbConf(): string {
  const { mode, binaries } = detectActiveMode();
  if (mode === 'live' && binaries.smbConfExists) {
    try {
      return fs.readFileSync(SMB_CONF_PATH, 'utf8');
    } catch {
      // ignore
    }
  }
  return store.get().smbConf;
}

function writeSmbConfSafely(nextRaw: string): void {
  const { mode } = detectActiveMode();
  if (mode === 'live') {
    const tmpPath = `${SMB_CONF_PATH}.samba-console.tmp`;
    fs.writeFileSync(tmpPath, nextRaw, { mode: 0o644 });
    fs.renameSync(tmpPath, SMB_CONF_PATH);
  }
  const state = store.get();
  state.smbConf = nextRaw;
  recordSmbConfRevision(store, nextRaw, 'system', 'Configuration saved');
  const detected = detectConfigFromSmbConf(nextRaw);
  state.role = detected.role;
  state.realm = detected.realm;
  state.workgroup = detected.workgroup;
  state.baseDn = detected.baseDn;
  state.dnsBackend = detected.dnsBackend;
  state.dnsForwarder = detected.dnsForwarder;
  state.detectedAt = new Date().toISOString();
  store.save();
  clearSystemStatusCache();
}

function readUnixGroupsHint(): string[] {
  const defaults = ['root', 'sambashare', 'sudo', 'adm', 'users'];
  try {
    if (fs.existsSync('/etc/group')) {
      const raw = fs.readFileSync('/etc/group', 'utf8');
      const names = raw
        .split(/\r?\n/)
        .map((line) => line.split(':')[0]?.trim())
        .filter((name): name is string => Boolean(name && /^[a-z_][a-z0-9_-]{0,31}$/i.test(name)));
      const set = new Set<string>([...defaults, ...names]);
      return Array.from(set).slice(0, 60);
    }
  } catch {
    // ignore
  }
  return defaults;
}

function readUnixPrincipals(): string[] {
  const groups = readUnixGroupsHint().map((g) => `@${g}`);
  const users = ['root', 'nobody', 'shareuser'];
  return Array.from(new Set([...users, ...groups]));
}

interface AuthedRequest extends Request {
  auth?: AuthUser;
  authToken?: string;
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const header = req.headers.authorization || '';
  if (!header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const token = header.slice(7).trim();
  const record = sessions.get(token);
  if (!record || record.expiresAt < Date.now() || !safeCompareString(record.signature, signToken(token))) {
    clearPeerSessionsForLocalToken(token);
    sessions.delete(token);
    res.status(401).json({ error: 'Session expired or invalid.' });
    return;
  }
  req.auth = record.user;
  req.authToken = token;
  next();
}

function requireCapability(cap: keyof CapabilitySet) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    if (!req.auth) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    if (req.auth.role === 'root' || req.auth.capabilities[cap]) {
      next();
      return;
    }
    res.status(403).json({ error: 'You do not have permission to perform this action.' });
  };
}

function sendError(res: Response, err: unknown, status = 400): void {
  const message = err instanceof Error ? err.message : 'Unexpected server error.';
  res.status(status).json({ error: message });
}

function parseDnsBackend(value: unknown): DnsBackend {
  const raw = String(value || 'SAMBA_INTERNAL').toUpperCase();
  assertValid(
    raw === 'SAMBA_INTERNAL' || raw === 'BIND9_DLZ' || raw === 'NONE',
    'Invalid DNS backend.'
  );
  return raw as DnsBackend;
}

const networkGuard = createNetworkGuard();
const app = express();
app.set('trust proxy', 1);
app.set('etag', false);
app.use(networkGuard.middleware);
app.use(compression({ threshold: 1024 }));
app.use('/api', (_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  next();
});
app.use(express.json({ limit: '2mb' }));

// In-memory stores for staged ADMX previews and federated peer session tokens (never persisted)
interface StagedAdmxPreview {
  result: AdmxPreviewResult;
  extractedDir: string | null;
  filesMap: Map<string, { fullPath?: string; sourceSize: number; sourceVersion: string; fileType: 'admx' | 'adml' }>;
  expiresAt: number;
}
const admxPreviews = new Map<string, StagedAdmxPreview>();
const ADMX_PREVIEW_TTL_MS = 15 * 60 * 1000;
const ADMX_BACKUP_ROOT = path.resolve(process.cwd(), 'data', 'admx-backups');

interface PeerSessionEntry {
  token: string;
  username: string;
  role: UiRole;
  checkedAt: string;
  autoAuthenticated?: boolean;
}
const peerSessions = new Map<string, PeerSessionEntry>();
// Brief negative cache to prevent spamming peer AD auth / causing account lockouts if creds are rejected
const peerAutoAuthCooldown = new Map<string, { until: number; error: string }>();

function peerSessionKey(localToken: string, peerId: string): string {
  return `${localToken}::${peerId}`;
}

function clearPeerSessionsForLocalToken(localToken: string): void {
  const prefix = `${localToken}::`;
  for (const key of peerSessions.keys()) {
    if (key.startsWith(prefix)) {
      peerSessions.delete(key);
    }
  }
  for (const key of peerAutoAuthCooldown.keys()) {
    if (key.startsWith(prefix)) {
      peerAutoAuthCooldown.delete(key);
    }
  }
}

function clearPeerSessionsForPeerId(peerId: string): void {
  const suffix = `::${peerId}`;
  for (const key of peerSessions.keys()) {
    if (key.endsWith(suffix)) {
      peerSessions.delete(key);
    }
  }
  for (const key of peerAutoAuthCooldown.keys()) {
    if (key.endsWith(suffix)) {
      peerAutoAuthCooldown.delete(key);
    }
  }
}

function cleanupExpiredAdmxPreviews(): void {
  const now = Date.now();
  for (const [id, entry] of admxPreviews.entries()) {
    if (entry.expiresAt < now) {
      if (entry.extractedDir) {
        try {
          fs.rmSync(entry.extractedDir, { recursive: true, force: true });
        } catch {
          // ignore
        }
      }
      admxPreviews.delete(id);
    }
  }
}

// Public metadata route (safe unauthenticated discovery info only)
app.get('/api/system/status', async (_req, res) => {
  try {
    const status = await inspectSystemStatus();
    res.json(status);
  } catch (err) {
    sendError(res, err, 500);
  }
});

// One-time root password setup (locked once claimed or when SAMBA_UI_ADMIN_PASSWORD is set)
app.post('/api/auth/setup-root', (req, res) => {
  try {
    const state = store.get();
    if (getEnvAdminPassword().length > 0) {
      res.status(409).json({
        error: 'Root password is managed by the SAMBA_UI_ADMIN_PASSWORD environment variable.',
      });
      return;
    }
    if (state.rootPasswordHash) {
      res.status(409).json({ error: 'Root console password has already been claimed.' });
      return;
    }
    const password = String(req.body?.password || '');
    const confirmPassword = String(req.body?.confirmPassword || '');
    assertValid(password.length >= 8, 'Password must be at least 8 characters long.');
    assertValid(password === confirmPassword, 'Passwords do not match.');

    state.rootPasswordHash = hashPassword(password);
    store.save();

    const user: AuthUser = {
      username: 'root',
      displayName: 'System Administrator (root)',
      accountType: 'unix',
      domain: state.hostname,
      role: 'root',
      groups: ['root'],
      matchedRuleName: null,
      capabilities: makeRootCapabilities(),
    };
    const token = issueSession(user);
    const { mode } = detectActiveMode();
    store.appendAudit(
      createAuditEntry({
        actor: 'root',
        actorType: 'unix',
        category: 'auth',
        summary: 'Claimed initial Unix root console password and signed in',
        command: 'samba-console bootstrap root',
        mode,
        exitCode: 0,
        durationMs: 12,
        stdout: 'Root credential hash saved securely using scrypt.',
      })
    );
    res.status(201).json({ token, user });
  } catch (err) {
    sendError(res, err);
  }
});

// Unified login for Unix system users (root) and authorized AD domain users
app.post('/api/auth/login', async (req, res) => {
  try {
    if (isLocalLoginDisabled()) {
      res.status(403).json({
        error: 'Local password sign-in is disabled. Please sign in using SSO (OIDC).',
      });
      return;
    }
    const rawUsername = cleanText(req.body?.username, 128);
    const password = String(req.body?.password || '');
    const loginType = req.body?.accountType === 'ad' ? 'ad' : 'unix';

    assertValid(rawUsername.length > 0, 'Username is required.');
    assertValid(password.length > 0, 'Password is required.');

    const state = store.get();
    const { mode } = detectActiveMode();
    const principal = parseLoginPrincipal(rawUsername);
    const lowerUser = principal.username.toLowerCase();

    if (loginType === 'unix' && !principal.domainHint) {
      const normalizedUnixName = lowerUser === 'root' ? 'root' : principal.username;
      const envPass = getEnvAdminPassword();

      // If SAMBA_UI_ADMIN_PASSWORD is explicitly configured, keep supporting it as the override for root.
      if (lowerUser === 'root' && envPass) {
        if (!safeCompareString(password, envPass)) {
          store.appendAudit(
            createAuditEntry({
              actor: 'root',
              actorType: 'unix',
              category: 'auth',
              summary: 'Failed Unix root sign-in attempt',
              command: 'auth verify unix:root (env override)',
              mode,
              exitCode: 1,
              durationMs: 18,
              stderr: 'Invalid credentials.',
            })
          );
          res.status(401).json({ error: 'Invalid root username or password.' });
          return;
        }
        const user: AuthUser = {
          username: 'root',
          displayName: 'System Administrator (root)',
          accountType: 'unix',
          domain: state.hostname,
          role: 'root',
          groups: ['root', SAMBA_CONSOLE_GROUP],
          matchedRuleName: null,
          capabilities: makeRootCapabilities(),
        };
        const token = issueSession(user);
        store.appendAudit(
          createAuditEntry({
            actor: 'root',
            actorType: 'unix',
            category: 'auth',
            summary: 'Signed in as Unix root',
            command: 'auth login unix:root',
            mode,
            exitCode: 0,
            durationMs: 14,
            stdout: 'Session granted with full root privileges.',
          })
        );
        res.json({ token, user });
        return;
      }

      // Live mode: authenticate against the underlying Unix system (/etc/passwd + /etc/shadow + libcrypt)
      // and require membership in the samba-console group (root is always permitted).
      if (mode === 'live' && isLiveUnixAuthAvailable()) {
        const started = Date.now();
        const authRes = await authenticateLiveUnixUser({
          username: normalizedUnixName,
          password,
          requiredGroup: SAMBA_CONSOLE_GROUP,
        });
        const durationMs = Date.now() - started;

        if (!authRes.ok) {
          store.appendAudit(
            createAuditEntry({
              actor: normalizedUnixName,
              actorType: 'unix',
              category: 'auth',
              summary: authRes.notInGroup
                ? `Denied Unix sign-in for ${normalizedUnixName} (not in ${SAMBA_CONSOLE_GROUP})`
                : `Failed Unix sign-in attempt for ${normalizedUnixName}`,
              command: `auth verify unix:${normalizedUnixName}`,
              mode,
              exitCode: 1,
              durationMs,
              stderr: authRes.error || 'Invalid credentials.',
            })
          );
          res
            .status(authRes.unavailable ? 503 : authRes.notInGroup ? 403 : 401)
            .json({ error: authRes.error || 'Invalid Unix username or password.' });
          return;
        }

        const isRoot = Boolean(authRes.isRoot);
        const unixGroups = authRes.groups || (isRoot ? ['root'] : [SAMBA_CONSOLE_GROUP]);
        const verifiedName = authRes.username || normalizedUnixName;
        const user: AuthUser = {
          username: verifiedName,
          displayName: authRes.displayName || verifiedName,
          accountType: 'unix',
          domain: os.hostname() || state.hostname,
          role: isRoot ? 'root' : 'admin',
          groups: unixGroups,
          matchedRuleName: isRoot ? null : `Unix group: ${SAMBA_CONSOLE_GROUP}`,
          capabilities: makeRootCapabilities(),
        };
        const token = issueSession(user);
        store.appendAudit(
          createAuditEntry({
            actor: verifiedName,
            actorType: 'unix',
            category: 'auth',
            summary: isRoot
              ? 'Signed in as Unix root'
              : `Signed in as Unix user ${verifiedName} (${SAMBA_CONSOLE_GROUP})`,
            command: `auth login unix:${verifiedName}`,
            mode,
            exitCode: 0,
            durationMs,
            stdout: isRoot
              ? 'Authenticated against host Unix system with full root privileges.'
              : `Authenticated against host Unix system via ${SAMBA_CONSOLE_GROUP} group.`,
          })
        );
        res.json({ token, user });
        return;
      }

      // Simulator / fallback path when host /etc/shadow is unavailable
      if (lowerUser === 'root') {
        const ok = state.rootPasswordHash
          ? verifyPassword(password, state.rootPasswordHash)
          : false;

        if (!ok) {
          store.appendAudit(
            createAuditEntry({
              actor: 'root',
              actorType: 'unix',
              category: 'auth',
              summary: 'Failed Unix root sign-in attempt',
              command: 'auth verify unix:root',
              mode,
              exitCode: 1,
              durationMs: 18,
              stderr: 'Invalid credentials.',
            })
          );
          res.status(401).json({ error: 'Invalid root username or password.' });
          return;
        }

        const user: AuthUser = {
          username: 'root',
          displayName: 'System Administrator (root)',
          accountType: 'unix',
          domain: state.hostname,
          role: 'root',
          groups: ['root'],
          matchedRuleName: null,
          capabilities: makeRootCapabilities(),
        };
        const token = issueSession(user);
        store.appendAudit(
          createAuditEntry({
            actor: 'root',
            actorType: 'unix',
            category: 'auth',
            summary: 'Signed in as Unix root',
            command: 'auth login unix:root',
            mode,
            exitCode: 0,
            durationMs: 14,
            stdout: 'Session granted with full root privileges.',
          })
        );
        res.json({ token, user });
        return;
      }

      const unixUser = state.unixUsers.find((u) => u.username.toLowerCase() === lowerUser);
      if (unixUser && verifyPassword(password, unixUser.passwordHash)) {
        const user: AuthUser = {
          username: unixUser.username,
          displayName: unixUser.displayName,
          accountType: 'unix',
          domain: state.hostname,
          role: 'operator',
          groups: unixUser.groups,
          matchedRuleName: 'Unix Local Operator',
          capabilities: makePresetCapabilities('operator'),
        };
        const token = issueSession(user);
        res.json({ token, user });
        return;
      }

      res.status(401).json({ error: 'Invalid Unix account credentials.' });
      return;
    }

    // Active Directory login path
    const sysStatus = await inspectSystemStatus();
    const serverRole = sysStatus.role;
    if (serverRole === 'standalone') {
      res.status(403).json({
        error: 'Active Directory login is unavailable while the server is standalone.',
      });
      return;
    }
    ensureDefaultDomainAdminsRule(serverRole, sysStatus.baseDn);

    const normalizeGroup = (name: string): string => {
      const trimmed = name.trim();
      const idx = trimmed.indexOf('\\');
      return (idx >= 0 ? trimmed.slice(idx + 1) : trimmed).toLowerCase();
    };

    let resolvedUsername = principal.username;
    let resolvedDisplayName = principal.username;
    let resolvedUpn = principal.raw;
    let memberGroups: string[] = [];
    let adUserRecord = state.adUsers.find(
      (u) =>
        u.samAccountName.toLowerCase() === lowerUser ||
        u.userPrincipalName.toLowerCase() === principal.raw.toLowerCase()
    );

    if (mode === 'live') {
      const authRes = await authenticateLiveAdUser({
        username: principal.raw,
        password,
        workgroup: sysStatus.workgroup,
      });
      if (!authRes.ok) {
        store.appendAudit(
          createAuditEntry({
            actor: principal.username,
            actorType: 'ad',
            category: 'auth',
            summary: `Failed AD sign-in for ${principal.username}`,
            command: `wbinfo -a ${principal.username}%********`,
            mode,
            exitCode: 1,
            durationMs: 25,
            stderr: authRes.error || 'Authentication failed.',
          })
        );
        res.status(401).json({ error: authRes.error || 'Invalid Active Directory credentials.' });
        return;
      }

      const [liveGroupsForUser, liveUsers] = await Promise.all([
        readLiveAdUserGroups(principal.username, sysStatus.workgroup),
        readLiveAdUsers({
          role: sysStatus.role,
          realm: sysStatus.realm,
          workgroup: sysStatus.workgroup,
          baseDn: sysStatus.baseDn,
        }),
      ]);
      const liveUser = liveUsers.find(
        (u) =>
          u.samAccountName.toLowerCase() === lowerUser ||
          u.userPrincipalName.toLowerCase() === principal.raw.toLowerCase()
      );
      resolvedUsername = liveUser?.samAccountName || principal.username;
      resolvedDisplayName = liveUser?.displayName || resolvedUsername;
      resolvedUpn = liveUser?.userPrincipalName || `${resolvedUsername}@${(sysStatus.realm || '').toLowerCase()}`;
      memberGroups = Array.from(new Set([...liveGroupsForUser, ...(liveUser?.memberOf || [])]));
    } else {
      if (!adUserRecord) {
        res.status(401).json({ error: 'Active Directory account not found.' });
        return;
      }
      if (!adUserRecord.enabled || adUserRecord.lockedOut) {
        res.status(403).json({
          error: adUserRecord.lockedOut
            ? 'This Active Directory account is locked out.'
            : 'This Active Directory account is disabled.',
        });
        return;
      }

      const storedPass = state.adUserPasswords[adUserRecord.samAccountName.toLowerCase()];
      if (!storedPass || !verifyPassword(password, storedPass)) {
        store.appendAudit(
          createAuditEntry({
            actor: adUserRecord.samAccountName,
            actorType: 'ad',
            category: 'auth',
            summary: `Failed AD sign-in for ${adUserRecord.samAccountName}`,
            command: `kinit ${adUserRecord.userPrincipalName}`,
            mode,
            exitCode: 1,
            durationMs: 22,
            stderr: 'Preauthentication failed.',
          })
        );
        res.status(401).json({ error: 'Invalid Active Directory credentials.' });
        return;
      }

      resolvedUsername = adUserRecord.samAccountName;
      resolvedDisplayName = adUserRecord.displayName;
      resolvedUpn = adUserRecord.userPrincipalName;
      memberGroups = adUserRecord.memberOf;
    }

    const userGroupsLower = new Set(memberGroups.map(normalizeGroup));
    const matchedRules = state.accessRules.filter(
      (rule) => rule.enabled && userGroupsLower.has(normalizeGroup(rule.groupName))
    );
    if (matchedRules.length === 0) {
      store.appendAudit(
        createAuditEntry({
          actor: resolvedUsername,
          actorType: 'ad',
          category: 'auth',
          summary: `Denied AD sign-in for ${resolvedUsername} (no authorized UI group)`,
          command: `auth rbac-check ${resolvedUsername}`,
          mode,
          exitCode: 1,
          durationMs: 11,
          stderr: 'Account is not a member of any authorized AD group.',
        })
      );
      res.status(403).json({
        error: 'Your account is not in an Active Directory group authorized to access this console.',
      });
      return;
    }

    const effective = mergeCapabilities(matchedRules);
    if (adUserRecord) {
      adUserRecord.lastLogon = new Date().toISOString();
      store.save();
    }

    const user: AuthUser = {
      username: resolvedUsername,
      displayName: resolvedDisplayName,
      accountType: 'ad',
      domain: sysStatus.realm || sysStatus.workgroup || state.realm || state.workgroup,
      role: effective.role,
      groups: memberGroups,
      matchedRuleName: effective.matchedRuleName,
      capabilities: effective.capabilities,
    };
    const adUser = { samAccountName: resolvedUsername, userPrincipalName: resolvedUpn };
    // Keep AD credentials encrypted strictly in server RAM for seamless SSO across peer Samba servers
    const token = issueSession(user, { principal: principal.raw || resolvedUpn || resolvedUsername, password });
    store.appendAudit(
      createAuditEntry({
        actor: adUser.samAccountName,
        actorType: 'ad',
        category: 'auth',
        summary: `Signed in as AD user ${adUser.samAccountName} (${effective.role})`,
        command: `kinit ${adUser.userPrincipalName}`,
        mode,
        exitCode: 0,
        durationMs: 28,
        stdout: `Authorized via AD group rule: ${effective.matchedRuleName}.`,
      })
    );
    res.json({ token, user });
  } catch (err) {
    sendError(res, err);
  }
});

app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
  res.json({ user: req.auth });
});

app.post('/api/auth/logout', requireAuth, (req: AuthedRequest, res) => {
  if (req.authToken) {
    clearPeerSessionsForLocalToken(req.authToken);
    sessions.delete(req.authToken);
  }
  res.json({ ok: true });
});

// --- OpenID Connect (OIDC) Single Sign-On routes ---
function resolveOidcRoleAndCapabilities(
  groups: string[],
  cfg: ReturnType<typeof getOidcConfig>
): { role: 'admin' | 'operator' | 'readonly'; capabilities: CapabilitySet; matchedRuleName: string } | null {
  const normalizeGroup = (name: string): string => {
    const trimmed = name.trim();
    const idx = trimmed.indexOf('\\');
    return (idx >= 0 ? trimmed.slice(idx + 1) : trimmed).toLowerCase();
  };
  const userGroupsLower = new Set(groups.map(normalizeGroup));
  const adminGroupsLower = new Set(cfg.adminGroups.map(normalizeGroup));
  const allowedGroupsLower = new Set(cfg.allowedGroups.map(normalizeGroup));

  if (allowedGroupsLower.size > 0) {
    const inAllowed = Array.from(userGroupsLower).some((g) => allowedGroupsLower.has(g));
    const inAdmin = Array.from(userGroupsLower).some((g) => adminGroupsLower.has(g));
    if (!inAllowed && !inAdmin) {
      return null;
    }
  }

  for (const adminGroup of cfg.adminGroups) {
    if (userGroupsLower.has(normalizeGroup(adminGroup))) {
      return {
        role: 'admin',
        capabilities: makeRootCapabilities(),
        matchedRuleName: `OIDC Admin Group (${adminGroup})`,
      };
    }
  }

  const matchedRules = store
    .get()
    .accessRules.filter((rule) => rule.enabled && userGroupsLower.has(normalizeGroup(rule.groupName)));
  if (matchedRules.length > 0) {
    return mergeCapabilities(matchedRules);
  }

  if (cfg.defaultRole !== 'none') {
    return {
      role: cfg.defaultRole,
      capabilities: cfg.defaultRole === 'admin' ? makeRootCapabilities() : makePresetCapabilities(cfg.defaultRole),
      matchedRuleName: `OIDC Default Role (${cfg.defaultRole})`,
    };
  }

  return null;
}

app.get('/api/auth/oidc/status', (req, res) => {
  res.json(getOidcPublicStatus(undefined, req));
});

function canManageOidcSettings(auth: AuthUser | undefined): boolean {
  if (!auth) return false;
  return (
    auth.role === 'root' ||
    auth.role === 'admin' ||
    auth.capabilities.manageDomain ||
    auth.capabilities.editConfig
  );
}

app.put('/api/auth/oidc/config', requireAuth, async (req: AuthedRequest, res) => {
  try {
    if (!canManageOidcSettings(req.auth)) {
      res.status(403).json({ error: 'Administrator or configuration privileges are required to modify SSO (OIDC) settings.' });
      return;
    }
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const state = store.get();
    const { mode } = detectActiveMode();
    const nextSettings = validateAndBuildStoredOidcSettings(body, state.oidcSettings, req.auth!.username);
    state.oidcSettings = nextSettings;
    store.save();
    clearOidcCaches();

    const secretChanged = Boolean(typeof body['clientSecret'] === 'string' && body['clientSecret'].trim());
    const secretCleared = Boolean(body['clearClientSecret']);
    store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'config',
        summary: `Updated OIDC SSO configuration (${nextSettings.enabled ? 'enabled' : 'disabled'}, provider: ${nextSettings.providerName})`,
        command: `oidc config update${secretChanged ? ' [secret updated]' : secretCleared ? ' [secret cleared]' : ''}`,
        mode,
        exitCode: 0,
        durationMs: 0,
        stdout: `Issuer: ${nextSettings.issuer || '(none)'} | Auth: ${nextSettings.tokenAuthMethod} | Local login disabled: ${nextSettings.disableLocalLogin}`,
      })
    );
    res.json(getOidcPublicStatus(undefined, req));
  } catch (err) {
    sendError(res, err, 400);
  }
});

app.delete('/api/auth/oidc/config', requireAuth, (req: AuthedRequest, res) => {
  try {
    if (!canManageOidcSettings(req.auth)) {
      res.status(403).json({ error: 'Administrator or configuration privileges are required to reset SSO (OIDC) settings.' });
      return;
    }
    const state = store.get();
    const { mode } = detectActiveMode();
    delete state.oidcSettings;
    store.save();
    clearOidcCaches();

    store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'config',
        summary: 'Cleared in-app OIDC SSO configuration (reverted to environment variables if present)',
        command: 'oidc config reset',
        mode,
        exitCode: 0,
        durationMs: 0,
      })
    );
    res.json(getOidcPublicStatus(undefined, req));
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.post('/api/auth/oidc/test', requireAuth, async (req: AuthedRequest, res) => {
  try {
    if (!canManageOidcSettings(req.auth)) {
      res.status(403).json({ error: 'Administrator or configuration privileges are required to test OIDC discovery.' });
      return;
    }
    const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
    const current = getOidcConfig();
    const issuer = typeof body['issuer'] === 'string' && body['issuer'].trim() ? body['issuer'].trim() : current.issuer;
    if (!issuer) {
      res.status(400).json({ error: 'Enter an Issuer URL before testing discovery.' });
      return;
    }
    const allowInsecureHttp =
      typeof body['allowInsecureHttp'] === 'boolean' ? body['allowInsecureHttp'] : current.allowInsecureHttp;
    const scopes = typeof body['scopes'] === 'string' ? body['scopes'].trim() : current.scopes;

    const result = await testOidcDiscovery({ issuer, allowInsecureHttp, scopes });
    const { mode } = detectActiveMode();
    store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'config',
        summary: `Tested OIDC discovery for ${result.issuer} (${result.keyCount} signing key(s), ${result.latencyMs}ms)`,
        command: 'oidc test-discovery',
        mode,
        exitCode: 0,
        durationMs: result.latencyMs,
      })
    );
    res.json(result);
  } catch (err) {
    sendError(res, err, 400);
  }
});

app.get('/api/auth/oidc/url', async (req, res) => {
  try {
    const cfg = getOidcConfig();
    if (!cfg.enabled) {
      res.status(404).json({ error: 'OIDC sign-in is disabled.' });
      return;
    }
    if (!cfg.configured) {
      res.status(500).json({
        error: 'OIDC is not fully configured. Configure Issuer URL and Client ID under Settings > SSO (OIDC) or via environment variables.',
      });
      return;
    }
    const { url, cookieNonce } = await buildOidcAuthorizationUrl(cfg, req);
    res.cookie(OIDC_STATE_COOKIE_NAME, cookieNonce, getOidcCookieOptions('/auth/callback', 10 * 60 * 1000, req));
    res.json({ url });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.get(['/auth/callback', '/auth/callback/'], async (req, res) => {
  const cookies = parseCookieHeader(req.headers.cookie);
  const stateNonce = cookies[OIDC_STATE_COOKIE_NAME];
  res.clearCookie(OIDC_STATE_COOKIE_NAME, getOidcCookieOptions('/auth/callback', undefined, req));

  const providerError = typeof req.query['error'] === 'string' ? req.query['error'] : undefined;
  const providerErrorDesc =
    typeof req.query['error_description'] === 'string' ? req.query['error_description'] : undefined;
  const code = typeof req.query['code'] === 'string' ? req.query['code'] : undefined;
  const state = typeof req.query['state'] === 'string' ? req.query['state'] : undefined;

  if (providerError) {
    res
      .status(400)
      .type('html')
      .send(renderOidcCallbackHtml(false, providerErrorDesc || providerError));
    return;
  }

  const pending = consumeOidcAuthState(state, stateNonce);
  if (!code || !pending) {
    res
      .status(400)
      .type('html')
      .send(renderOidcCallbackHtml(false, 'Invalid or expired SSO state. Please try signing in again.'));
    return;
  }

  const { mode } = detectActiveMode();
  try {
    const cfg = getOidcConfig();
    if (!cfg.enabled || !cfg.configured) {
      res
        .status(400)
        .type('html')
        .send(renderOidcCallbackHtml(false, 'OIDC authentication is not configured on this server.'));
      return;
    }

    const identity = await exchangeCodeAndValidateOidc({
      cfg,
      code,
      codeVerifier: pending.codeVerifier,
      expectedNonce: pending.idTokenNonce,
      redirectUri: pending.redirectUri,
    });

    const effective = resolveOidcRoleAndCapabilities(identity.groups, cfg);
    if (!effective) {
      store.appendAudit(
        createAuditEntry({
          actor: identity.username,
          actorType: 'oidc',
          category: 'auth',
          summary: `Denied OIDC sign-in for ${identity.username} (no authorized group or default role)`,
          command: `oidc rbac-check ${identity.username}`,
          mode,
          exitCode: 1,
          durationMs: 0,
          stderr: `Groups claim (${cfg.groupsClaim}): ${identity.groups.join(', ') || '(none)'}`,
        })
      );
      res
        .status(403)
        .type('html')
        .send(
          renderOidcCallbackHtml(
            false,
            'Your SSO account is not a member of any group authorized to access this console.'
          )
        );
      return;
    }

    let issuerHost = cfg.providerName;
    try {
      issuerHost = new URL(identity.issuer).hostname;
    } catch {
      // keep providerName fallback
    }

    const user: AuthUser = {
      username: identity.username,
      displayName: identity.displayName,
      accountType: 'oidc',
      domain: issuerHost,
      role: effective.role,
      groups: identity.groups,
      matchedRuleName: effective.matchedRuleName,
      capabilities: effective.capabilities,
    };

    const token = issueSession(user);
    const handoffId = createOidcHandoff(token, user);
    res.cookie(
      OIDC_HANDOFF_COOKIE_NAME,
      handoffId,
      getOidcCookieOptions('/api/auth/oidc/session', 2 * 60 * 1000, req)
    );

    store.appendAudit(
      createAuditEntry({
        actor: user.username,
        actorType: 'oidc',
        category: 'auth',
        summary: `Signed in via OIDC (${cfg.providerName}) as ${user.username} (${effective.role})`,
        command: `oidc callback ${issuerHost}`,
        mode,
        exitCode: 0,
        durationMs: 0,
        stdout: `Authorized via: ${effective.matchedRuleName}`,
      })
    );

    res.type('html').send(renderOidcCallbackHtml(true));
  } catch (err) {
    console.error('OIDC callback error:', err);
    const message = err instanceof Error ? err.message : 'OIDC authentication failed.';
    store.appendAudit(
      createAuditEntry({
        actor: 'oidc-callback',
        actorType: 'oidc',
        category: 'auth',
        summary: 'Failed OIDC sign-in callback',
        command: 'oidc callback',
        mode,
        exitCode: 1,
        durationMs: 0,
        stderr: message,
      })
    );
    // Avoid 502/503/504: AI Studio's Nginx proxy intercepts them with warmup.html.
    res.status(500).type('html').send(renderOidcCallbackHtml(false, message));
  }
});

app.post('/api/auth/oidc/session', (req, res) => {
  if (!isAllowedRequestOrigin(req.headers.origin, req)) {
    res.status(403).json({ error: 'Forbidden origin.' });
    return;
  }
  const cookies = parseCookieHeader(req.headers.cookie);
  const handoffId = cookies[OIDC_HANDOFF_COOKIE_NAME];
  res.clearCookie(OIDC_HANDOFF_COOKIE_NAME, getOidcCookieOptions('/api/auth/oidc/session', undefined, req));

  const handoff = consumeOidcHandoff(handoffId);
  if (!handoff) {
    res.status(401).json({ error: 'No pending OIDC sign-in session found or it expired.' });
    return;
  }
  res.json({ token: handoff.sessionToken, user: handoff.user });
});

app.post('/api/auth/change-password', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const currentPassword = String(req.body?.currentPassword || '');
    const newPassword = String(req.body?.newPassword || '');
    const confirmPassword = String(req.body?.confirmPassword || '');
    assertValid(currentPassword.length > 0, 'Current password is required.');
    assertValid(newPassword.length >= 8, 'New password must be at least 8 characters long.');
    assertValid(newPassword === confirmPassword, 'New password and confirmation do not match.');
    assertValid(newPassword !== currentPassword, 'New password must be different from your current password.');

    const authUser = req.auth!;
    if (authUser.accountType === 'oidc') {
      res.status(409).json({
        error: 'Password changes for SSO (OIDC) accounts are managed by your identity provider.',
      });
      return;
    }
    const state = store.get();
    const { mode } = detectActiveMode();

    if (authUser.accountType === 'unix') {
      if (authUser.username.toLowerCase() === 'root' && getEnvAdminPassword().length > 0) {
        res.status(409).json({
          error: 'Unix root password is overridden by the SAMBA_UI_ADMIN_PASSWORD environment variable. Update it in samba-console.env instead.',
        });
        return;
      }

      if (mode === 'live' && isLiveUnixAuthAvailable()) {
        const verifyRes = await authenticateLiveUnixUser({
          username: authUser.username,
          password: currentPassword,
          requiredGroup: SAMBA_CONSOLE_GROUP,
        });
        if (!verifyRes.ok) {
          res.status(verifyRes.notInGroup ? 403 : 401).json({
            error: verifyRes.notInGroup
              ? verifyRes.error
              : 'Current password is incorrect.',
          });
          return;
        }
        const changeRes = await changeLiveUnixPassword({
          username: verifyRes.username || authUser.username,
          newPassword,
        });
        const audit = store.appendAudit(
          createAuditEntry({
            actor: authUser.username,
            actorType: 'unix',
            category: 'auth',
            summary: changeRes.ok
              ? `Changed Unix system password for ${authUser.username}`
              : `Failed Unix system password change for ${authUser.username}`,
            command: `chpasswd (${authUser.username})`,
            mode,
            exitCode: changeRes.ok ? 0 : 1,
            durationMs: 42,
            stdout: changeRes.ok ? 'Unix system password updated.' : '',
            stderr: changeRes.error || '',
          })
        );
        if (!changeRes.ok) {
          res.status(500).json({ error: changeRes.error || 'Failed updating Unix system password.', audit });
          return;
        }
        res.json({ ok: true, audit });
        return;
      }

      if (authUser.username.toLowerCase() === 'root') {
        if (!state.rootPasswordHash || !verifyPassword(currentPassword, state.rootPasswordHash)) {
          res.status(401).json({ error: 'Current password is incorrect.' });
          return;
        }
        state.rootPasswordHash = hashPassword(newPassword);
        store.save();
        const audit = store.appendAudit(
          createAuditEntry({
            actor: authUser.username,
            actorType: 'unix',
            category: 'auth',
            summary: 'Changed Unix root console password',
            command: 'samba-console passwd root (********)',
            mode,
            exitCode: 0,
            durationMs: 28,
            stdout: 'Updated root scrypt password hash.',
          })
        );
        res.json({ ok: true, audit });
        return;
      }

      const unixUser = state.unixUsers.find((u) => u.username.toLowerCase() === authUser.username.toLowerCase());
      assertValid(Boolean(unixUser), 'Local Unix account record not found.');
      if (!verifyPassword(currentPassword, unixUser!.passwordHash)) {
        res.status(401).json({ error: 'Current password is incorrect.' });
        return;
      }
      unixUser!.passwordHash = hashPassword(newPassword);
      store.save();
      const audit = store.appendAudit(
        createAuditEntry({
          actor: authUser.username,
          actorType: 'unix',
          category: 'auth',
          summary: `Changed password for Unix user ${authUser.username}`,
          command: `samba-console passwd ${authUser.username} (********)`,
          mode,
          exitCode: 0,
          durationMs: 24,
          stdout: 'Password hash updated successfully.',
        })
      );
      res.json({ ok: true, audit });
      return;
    }

    // Active Directory user password change
    const pwCheck = isStrongAdPassword(newPassword);
    assertValid(pwCheck.valid, pwCheck.reason || 'New password does not meet AD complexity requirements.');

    if (mode === 'live') {
      const sysStatus = await inspectSystemStatus();
      const result = await changeLiveAdPassword({
        username: authUser.username,
        currentPassword,
        newPassword,
        workgroup: sysStatus.workgroup,
        realm: sysStatus.realm,
      });
      const audit = store.appendAudit(
        createAuditEntry({
          actor: authUser.username,
          actorType: 'ad',
          category: 'auth',
          summary: result.ok
            ? `Changed Active Directory password for ${authUser.username}`
            : `Failed AD password change for ${authUser.username}`,
          command: result.command,
          mode,
          exitCode: result.ok ? 0 : 1,
          durationMs: 92,
          stdout: result.ok ? 'Active Directory password updated.' : '',
          stderr: result.error || '',
        })
      );
      if (!result.ok) {
        res.status(400).json({ error: result.error || 'Failed to change Active Directory password.', audit });
        return;
      }
      if (req.authToken) {
        const rec = sessions.get(req.authToken);
        if (rec) {
          rec.adCredential = encryptEphemeralAdCredential(rec.adCredential?.principal || authUser.username, newPassword);
        }
        clearPeerSessionsForLocalToken(req.authToken);
      }
      res.json({ ok: true, audit });
      return;
    }

    const key = authUser.username.toLowerCase();
    const existing = state.adUserPasswords[key];
    if (!existing || !verifyPassword(currentPassword, existing)) {
      res.status(401).json({ error: 'Current password is incorrect.' });
      return;
    }
    state.adUserPasswords[key] = hashPassword(newPassword);
    store.save();
    if (req.authToken) {
      const rec = sessions.get(req.authToken);
      if (rec) {
        rec.adCredential = encryptEphemeralAdCredential(rec.adCredential?.principal || authUser.username, newPassword);
      }
      clearPeerSessionsForLocalToken(req.authToken);
    }
    const audit = store.appendAudit(
      createAuditEntry({
        actor: authUser.username,
        actorType: 'ad',
        category: 'auth',
        summary: `Changed Active Directory password for ${authUser.username}`,
        command: `kpasswd ${authUser.username}@${(state.realm || 'DOMAIN.LOCAL').toUpperCase()}`,
        mode,
        exitCode: 0,
        durationMs: 36,
        stdout: 'Password updated successfully.',
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.get('/api/overview', requireAuth, async (_req, res) => {
  try {
    const system = await inspectSystemStatus();
    ensureDefaultDomainAdminsRule(system.role, system.baseDn);
    const state = store.get();
    const shares = detectConfigFromSmbConf(getActiveSmbConf()).shares;
    const liveData =
      system.mode === 'live' && system.binaries.smbstatus
        ? await readLiveSmbSessions()
        : { sessions: state.sessions, locks: state.locks };

    let usersCount = state.adUsers.length;
    let enabledUsersCount = state.adUsers.filter((u) => u.enabled).length;
    let groupsCount = state.adGroups.length;
    let ousCount = state.ous.length;

    if (system.mode === 'live' && system.role !== 'standalone') {
      const ctx = {
        role: system.role,
        realm: system.realm,
        workgroup: system.workgroup,
        baseDn: system.baseDn,
      };
      const [liveUsers, liveGroups, liveOus] = await Promise.all([
        readLiveAdUsers(ctx),
        readLiveAdGroups(ctx),
        readLiveOus(ctx),
      ]);
      usersCount = liveUsers.length;
      enabledUsersCount = liveUsers.filter((u) => u.enabled).length;
      groupsCount = liveGroups.length;
      ousCount = liveOus.length;
    }

    const payload: OverviewPayload = {
      system,
      counts: {
        shares: shares.length,
        users: usersCount,
        enabledUsers: enabledUsersCount,
        groups: groupsCount,
        ous: ousCount,
        sessions: liveData.sessions.length,
        locks: liveData.locks.length,
        accessRules: state.accessRules.filter((r) => r.enabled).length,
      },
      recentAudit: state.auditLog.slice(0, 100),
      unixPrincipals: readUnixPrincipals(),
    };
    res.json(payload);
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.post('/api/system/redetect', requireAuth, async (req: AuthedRequest, res) => {
  try {
    clearLiveAdCache();
    clearBinaryProbeCache();
    clearSystemStatusCache();
    const status = await inspectSystemStatus(true);
    ensureDefaultDomainAdminsRule(status.role, status.baseDn);
    store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'system',
        summary: `Re-detected Samba role: ${status.role} (${status.mode})`,
        command: `testparm -s ${status.smbConfPath}`,
        mode: status.mode,
        exitCode: 0,
        durationMs: 31,
        stdout: `Detected workgroup=${status.workgroup}${status.realm ? ` realm=${status.realm}` : ''}.`,
      })
    );
    res.json(status);
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.get('/api/principals', requireAuth, async (_req, res) => {
  const system = await inspectSystemStatus();
  const state = store.get();
  const isLiveAd = system.mode === 'live' && system.role !== 'standalone';
  const ctx = {
    role: system.role,
    realm: system.realm,
    workgroup: system.workgroup,
    baseDn: system.baseDn,
  };
  const adUsersList = isLiveAd ? await readLiveAdUsers(ctx) : state.adUsers;
  const adGroupsList = isLiveAd ? await readLiveAdGroups(ctx) : state.adGroups;
  const wg = system.workgroup || state.workgroup;
  const cmpAlpha = (a: string, b: string) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
  res.json({
    role: system.role,
    isDomainJoined: system.role === 'ad_dc' || system.role === 'member',
    unix: readUnixPrincipals().sort((a, b) => cmpAlpha(a.replace(/^@/, ''), b.replace(/^@/, ''))),
    adUsers: [...adUsersList]
      .sort((a, b) => cmpAlpha(a.samAccountName, b.samAccountName))
      .map((u) => ({
        name: u.samAccountName,
        displayName: u.displayName,
        domainPrincipal: wg ? `${wg}\\${u.samAccountName}` : u.samAccountName,
      })),
    adGroups: [...adGroupsList]
      .sort((a, b) => cmpAlpha(a.samAccountName, b.samAccountName))
      .map((g) => ({
        name: g.samAccountName,
        displayName: g.displayName,
        domainPrincipal: wg ? `@${wg}\\${g.samAccountName}` : `@${g.samAccountName}`,
      })),
  });
});

// Domain Lifecycle Endpoints (root only)
function getDomainLockMessage(role: SambaRole): string | null {
  if (role === 'member') {
    return 'This server is currently joined to a domain. Leave the domain before provisioning or joining another domain.';
  }
  if (role === 'ad_dc') {
    return 'This server is currently an Active Directory Domain Controller. Demote or delete the domain before provisioning a new domain or joining another.';
  }
  return null;
}

function parseListQuery(req: Request): {
  offset: number;
  limit: number | null;
  search: string;
  sortKey: string;
  sortDir: 'asc' | 'desc';
} {
  const rawOffset = Number(req.query.offset ?? 0);
  const rawLimit = req.query.limit !== undefined ? Number(req.query.limit) : null;
  const offset = Number.isFinite(rawOffset) && rawOffset >= 0 ? Math.floor(rawOffset) : 0;
  const limit =
    rawLimit !== null && Number.isFinite(rawLimit) && rawLimit > 0
      ? Math.min(Math.floor(rawLimit), 1000)
      : null;
  const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
  const sortKey = typeof req.query.sortKey === 'string' ? req.query.sortKey.trim() : '';
  const sortDir = req.query.sortDir === 'desc' ? 'desc' : 'asc';
  return { offset, limit, search, sortKey, sortDir };
}

function applyListQuery<T>(
  rows: T[],
  query: ReturnType<typeof parseListQuery>,
  getSearchText: (row: T) => string,
  getSortValue: (row: T, key: string) => string | number | boolean | null | undefined
): { items: T[]; total: number; offset: number; limit: number; hasMore: boolean } {
  let filtered = rows;
  if (query.search) {
    filtered = rows.filter((row) => getSearchText(row).toLowerCase().includes(query.search));
  }
  const sorted = [...filtered];
  if (query.sortKey) {
    const dir = query.sortDir === 'desc' ? -1 : 1;
    sorted.sort((a, b) => {
      const av = getSortValue(a, query.sortKey);
      const bv = getSortValue(b, query.sortKey);
      const aEmpty = av === null || av === undefined || av === '';
      const bEmpty = bv === null || bv === undefined || bv === '';
      if (aEmpty && bEmpty) return 0;
      if (aEmpty) return 1;
      if (bEmpty) return -1;
      if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir;
      if (typeof av === 'boolean' && typeof bv === 'boolean') return (Number(av) - Number(bv)) * dir;
      return String(av).localeCompare(String(bv), undefined, { numeric: true, sensitivity: 'base' }) * dir;
    });
  }
  const total = sorted.length;
  const effectiveLimit = query.limit ?? total;
  const items = query.limit === null ? sorted.slice(query.offset) : sorted.slice(query.offset, query.offset + effectiveLimit);
  const hasMore = query.offset + items.length < total;
  return { items, total, offset: query.offset, limit: effectiveLimit, hasMore };
}

app.post('/api/domain/provision', requireAuth, requireCapability('manageDomain'), async (req: AuthedRequest, res) => {
  try {
    const { role: currentRole } = getEffectiveRole();
    const lockMsg = getDomainLockMessage(currentRole);
    if (lockMsg) {
      res.status(409).json({ error: lockMsg });
      return;
    }

    const realm = cleanText(req.body?.realm, 253).toUpperCase();
    const workgroup = cleanText(req.body?.workgroup, 15).toUpperCase();
    const dnsBackend = parseDnsBackend(req.body?.dnsBackend);
    const dnsForwarder = cleanText(req.body?.dnsForwarder, 64);
    const useRfc2307 = Boolean(req.body?.useRfc2307);
    const adminPassword = String(req.body?.adminPassword || '');
    const site = cleanText(req.body?.site, 64) || 'Default-First-Site-Name';

    assertValid(REALM_RE.test(realm), 'Enter a valid DNS realm (e.g., CORP.EXAMPLE.COM).');
    assertValid(WORKGROUP_RE.test(workgroup), 'NetBIOS domain must be 1–15 alphanumeric/hyphen characters.');
    assertValid(dnsBackend !== 'NONE', 'Select SAMBA_INTERNAL or BIND9_DLZ DNS backend.');
    if (dnsForwarder) {
      assertValid(IPV4_RE.test(dnsForwarder), 'DNS forwarder must be a valid IPv4 address.');
    }
    const pwCheck = isStrongAdPassword(adminPassword);
    assertValid(pwCheck.valid, pwCheck.reason || 'Administrator password is too weak.');

    const args = [
      'domain',
      'provision',
      ...(useRfc2307 ? ['--use-rfc2307'] : []),
      `--realm=${realm}`,
      `--domain=${workgroup}`,
      '--server-role=dc',
      `--dns-backend=${dnsBackend}`,
      `--adminpass=${adminPassword}`,
    ];
    if (dnsBackend === 'SAMBA_INTERNAL' && dnsForwarder) {
      args.push(`--option=dns forwarder = ${dnsForwarder}`);
    }
    const preview = formatCommandPreview('samba-tool', args, [adminPassword]);
    const { mode } = detectActiveMode();

    if (mode === 'live') {
      const result = await runSafeCommand('samba-tool', args, {
        redactValues: [adminPassword],
        timeoutMs: 120000,
      });
      const audit = store.appendAudit(
        createAuditEntry({
          actor: req.auth!.username,
          actorType: 'unix',
          category: 'domain',
          summary:
            result.exitCode === 0
              ? `Provisioned new AD domain ${realm}`
              : `Failed to provision AD domain ${realm}`,
          command: result.command,
          mode,
          exitCode: result.exitCode,
          durationMs: result.durationMs,
          stdout: result.stdout,
          stderr: result.stderr,
        })
      );
      if (result.exitCode !== 0) {
        res.status(500).json({ error: result.stderr || 'Domain provisioning failed.', audit });
        return;
      }
      clearLiveAdCache();
      const status = await inspectSystemStatus();
      res.json({ status, audit });
      return;
    }

    store.seedProvisionedDomain({
      realm,
      workgroup,
      dnsBackend,
      dnsForwarder,
      useRfc2307,
      adminPassword,
      site,
      isAdditionalDc: false,
    });
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: 'unix',
        category: 'domain',
        summary: `Provisioned new Active Directory domain ${realm} (${workgroup})`,
        command: preview,
        mode,
        exitCode: 0,
        durationMs: 1420,
        stdout: [
          `Looking up IPv4 addresses`,
          `Setting up secrets.ldb`,
          `Setting up the registry`,
          `Setting up the privileges database`,
          `Setting up idmap db`,
          `Setting up SAM db`,
          `Pre-loading the Samba 4 and AD schema`,
          `A Kerberos configuration suitable for Samba AD has been generated at /var/lib/samba/private/krb5.conf`,
          `Server Role:           active directory domain controller`,
          `Hostname:              ${store.get().hostname}`,
          `NetBIOS Domain:        ${workgroup}`,
          `DNS Domain:            ${realm.toLowerCase()}`,
          `DOMAIN SID:            ${store.get().domainSid}`,
        ].join('\n'),
      })
    );
    clearLiveAdCache();
    const status = await inspectSystemStatus();
    res.json({ status, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/domain/join-member', requireAuth, requireCapability('manageDomain'), async (req: AuthedRequest, res) => {
  try {
    const { role: currentRole } = getEffectiveRole();
    const lockMsg = getDomainLockMessage(currentRole);
    if (lockMsg) {
      res.status(409).json({ error: lockMsg });
      return;
    }

    const realm = cleanText(req.body?.realm, 253).toUpperCase();
    const workgroup = cleanText(req.body?.workgroup, 15).toUpperCase();
    const targetDc = cleanText(req.body?.targetDc, 253);
    const joinUser = cleanText(req.body?.joinUser, 64);
    const joinPassword = String(req.body?.joinPassword || '');
    const site = cleanText(req.body?.site, 64) || 'Default-First-Site-Name';

    assertValid(REALM_RE.test(realm), 'Enter a valid AD realm (e.g., CORP.EXAMPLE.COM).');
    assertValid(WORKGROUP_RE.test(workgroup), 'NetBIOS domain must be 1–15 alphanumeric/hyphen characters.');
    assertValid(HOSTNAME_RE.test(targetDc), 'Enter a valid target Domain Controller hostname or IP.');
    assertValid(SAM_ACCOUNT_RE.test(joinUser), 'Enter a valid domain join username.');
    assertValid(joinPassword.length > 0, 'Domain join password is required.');

    const args = ['ads', 'join', '-S', targetDc, '-U', `${joinUser}%${joinPassword}`];
    const preview = formatCommandPreview('net', args, [joinPassword]);
    const { mode } = detectActiveMode();

    if (mode === 'live') {
      const result = await runSafeCommand('net', args, {
        redactValues: [joinPassword],
        timeoutMs: 60000,
      });
      const audit = store.appendAudit(
        createAuditEntry({
          actor: req.auth!.username,
          actorType: 'unix',
          category: 'domain',
          summary:
            result.exitCode === 0
              ? `Joined domain ${realm} as member server`
              : `Failed joining domain ${realm} as member server`,
          command: result.command,
          mode,
          exitCode: result.exitCode,
          durationMs: result.durationMs,
          stdout: result.stdout,
          stderr: result.stderr,
        })
      );
      if (result.exitCode !== 0) {
        res.status(500).json({ error: result.stderr || 'Domain join failed.', audit });
        return;
      }
      clearLiveAdCache();
      const status = await inspectSystemStatus();
      res.json({ status, audit });
      return;
    }

    store.seedJoinedMember({ realm, workgroup, targetDc, site });
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: 'unix',
        category: 'domain',
        summary: `Joined existing AD domain ${realm} as a member server`,
        command: preview,
        mode,
        exitCode: 0,
        durationMs: 840,
        stdout: `Using short domain name -- ${workgroup}\nJoined '${store.get().hostname.toUpperCase()}' to dns domain '${realm.toLowerCase()}'`,
      })
    );
    clearLiveAdCache();
    const status = await inspectSystemStatus();
    res.json({ status, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/domain/join-dc', requireAuth, requireCapability('manageDomain'), async (req: AuthedRequest, res) => {
  try {
    const { role: currentRole } = getEffectiveRole();
    const lockMsg = getDomainLockMessage(currentRole);
    if (lockMsg) {
      res.status(409).json({ error: lockMsg });
      return;
    }

    const realm = cleanText(req.body?.realm, 253).toUpperCase();
    const workgroup = cleanText(req.body?.workgroup, 15).toUpperCase();
    const targetDc = cleanText(req.body?.targetDc, 253);
    const dnsBackend = parseDnsBackend(req.body?.dnsBackend);
    const site = cleanText(req.body?.site, 64) || 'Default-First-Site-Name';
    const joinUser = cleanText(req.body?.joinUser, 64);
    const joinPassword = String(req.body?.joinPassword || '');
    const useRfc2307 = Boolean(req.body?.useRfc2307);

    assertValid(REALM_RE.test(realm), 'Enter a valid AD realm.');
    assertValid(WORKGROUP_RE.test(workgroup), 'Enter a valid NetBIOS domain name.');
    assertValid(HOSTNAME_RE.test(targetDc), 'Enter a valid existing Domain Controller hostname or IP.');
    assertValid(dnsBackend !== 'NONE', 'Select SAMBA_INTERNAL or BIND9_DLZ DNS backend.');
    assertValid(SAM_ACCOUNT_RE.test(joinUser), 'Enter a valid Domain Admin username.');
    assertValid(joinPassword.length > 0, 'Domain Admin password is required.');

    const args = [
      'domain',
      'join',
      realm.toLowerCase(),
      'DC',
      `--server=${targetDc}`,
      `--site=${site}`,
      `--dns-backend=${dnsBackend}`,
      `--username=${workgroup}\\${joinUser}`,
      `--password=${joinPassword}`,
      ...(useRfc2307 ? ['--option=idmap_ldb:use rfc2307 = yes'] : []),
    ];
    const preview = formatCommandPreview('samba-tool', args, [joinPassword]);
    const { mode } = detectActiveMode();

    if (mode === 'live') {
      const result = await runSafeCommand('samba-tool', args, {
        redactValues: [joinPassword],
        timeoutMs: 120000,
      });
      const audit = store.appendAudit(
        createAuditEntry({
          actor: req.auth!.username,
          actorType: 'unix',
          category: 'domain',
          summary:
            result.exitCode === 0
              ? `Joined domain ${realm} as additional Domain Controller`
              : `Failed joining domain ${realm} as additional DC`,
          command: result.command,
          mode,
          exitCode: result.exitCode,
          durationMs: result.durationMs,
          stdout: result.stdout,
          stderr: result.stderr,
        })
      );
      if (result.exitCode !== 0) {
        res.status(500).json({ error: result.stderr || 'Additional DC join failed.', audit });
        return;
      }
      clearLiveAdCache();
      const status = await inspectSystemStatus();
      res.json({ status, audit });
      return;
    }

    store.seedProvisionedDomain({
      realm,
      workgroup,
      dnsBackend,
      useRfc2307,
      adminPassword: joinPassword,
      targetDc,
      site,
      isAdditionalDc: true,
    });
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: 'unix',
        category: 'domain',
        summary: `Joined existing AD domain ${realm} as additional Domain Controller`,
        command: preview,
        mode,
        exitCode: 0,
        durationMs: 1680,
        stdout: `Replicated ${realm} directory partitions from ${targetDc}.\nJoined domain ${workgroup} (${realm}) as a DC.`,
      })
    );
    clearLiveAdCache();
    const status = await inspectSystemStatus();
    res.json({ status, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/domain/leave', requireAuth, requireCapability('manageDomain'), async (req: AuthedRequest, res) => {
  try {
    const confirmName = cleanText(req.body?.confirmName, 128).toUpperCase();
    const currentStatus = await inspectSystemStatus();
    const state = store.get();
    const mode = currentStatus.mode;
    const previousRole = currentStatus.role;
    const expected = (currentStatus.realm || currentStatus.workgroup || state.realm || state.workgroup || 'STANDALONE').toUpperCase();
    assertValid(previousRole !== 'standalone', 'This server is already in standalone mode.');
    assertValid(confirmName === expected, `Type "${expected}" to confirm leaving/demoting the domain.`);

    const command =
      previousRole === 'ad_dc'
        ? `samba-tool domain demote --remove-other-dead-server=${currentStatus.hostname || state.hostname}`
        : `net ads leave`;

    if (mode === 'live') {
      const result =
        previousRole === 'ad_dc'
          ? await runSafeCommand('samba-tool', ['domain', 'demote'], { timeoutMs: 60000 })
          : await runSafeCommand('net', ['ads', 'leave'], { timeoutMs: 30000 });
      const audit = store.appendAudit(
        createAuditEntry({
          actor: req.auth!.username,
          actorType: 'unix',
          category: 'domain',
          summary:
            result.exitCode === 0 ? `Left/demoted domain ${expected}` : `Failed leaving domain ${expected}`,
          command: result.command,
          mode,
          exitCode: result.exitCode,
          durationMs: result.durationMs,
          stdout: result.stdout,
          stderr: result.stderr,
        })
      );
      if (result.exitCode !== 0) {
        res.status(500).json({ error: result.stderr || 'Failed to leave domain.', audit });
        return;
      }
      clearLiveAdCache();
      res.json({ status: await inspectSystemStatus(), audit });
      return;
    }

    store.resetToStandalone();
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: 'unix',
        category: 'domain',
        summary: `Reverted server from ${previousRole} (${expected}) to standalone mode`,
        command,
        mode,
        exitCode: 0,
        durationMs: 410,
        stdout: 'Domain bindings cleared. Server role reset to ROLE_STANDALONE.',
      })
    );
    clearLiveAdCache();
    res.json({ status: await inspectSystemStatus(), audit });
  } catch (err) {
    sendError(res, err);
  }
});

// Shares Management
app.get('/api/shares', requireAuth, async (_req, res) => {
  const { mode, binaries } = detectActiveMode();
  const detected = detectConfigFromSmbConf(getActiveSmbConf());
  const sessionData =
    mode === 'live' && binaries.smbstatus
      ? await readLiveSmbSessions()
      : { sessions: store.get().sessions, locks: store.get().locks };

  const shares = detected.shares.map((s) => ({
    ...s,
    activeConnections: sessionData.sessions.filter((sess) =>
      sess.shareNames.some((n) => n.toLowerCase() === s.name.toLowerCase())
    ).length,
  }));
  res.json({ shares });
});

function validateSharePayload(body: Record<string, unknown>, nameOverride?: string): SmbShare {
  const name = cleanText(nameOverride ?? body.name, 64);
  const sharePath = cleanText(body.path, 255);
  const comment = cleanText(body.comment, 160);
  const createMask = cleanText(body.createMask, 5) || '0664';
  const directoryMask = cleanText(body.directoryMask, 5) || '0775';
  const forceUser = cleanText(body.forceUser, 64);
  const forceGroup = cleanText(body.forceGroup, 64);

  assertValid(SHARE_NAME_RE.test(name), 'Share name may only contain letters, numbers, dots, hyphens, and underscores.');
  assertValid(POSIX_PATH_RE.test(sharePath) && !sharePath.includes('..'), 'Share path must be a valid absolute POSIX path.');
  assertValid(MASK_RE.test(createMask), 'Create mask must be a valid octal mode (e.g., 0664).');
  assertValid(MASK_RE.test(directoryMask), 'Directory mask must be a valid octal mode (e.g., 0775).');
  if (forceUser) assertValid(SAM_ACCOUNT_RE.test(forceUser), 'Invalid force user value.');
  if (forceGroup) assertValid(GROUP_NAME_RE.test(forceGroup), 'Invalid force group value.');

  const rawExtras = Array.isArray(body.extraOptions) ? body.extraOptions : [];
  const extraOptions = rawExtras
    .map((item) => ({
      key: cleanText((item as { key?: string })?.key, 64).toLowerCase(),
      value: cleanText((item as { value?: string })?.value, 256),
    }))
    .filter((o) => o.key && o.value && /^[a-z0-9 :_-]+$/.test(o.key));

  return {
    id: name.toLowerCase().replace(/[^a-z0-9_-]/g, '-'),
    name,
    path: sharePath,
    comment,
    browseable: Boolean(body.browseable ?? true),
    readOnly: Boolean(body.readOnly ?? false),
    guestOk: Boolean(body.guestOk ?? false),
    validUsers: cleanStringList(body.validUsers),
    invalidUsers: cleanStringList(body.invalidUsers),
    readList: cleanStringList(body.readList),
    writeList: cleanStringList(body.writeList),
    adminUsers: cleanStringList(body.adminUsers),
    forceUser,
    forceGroup,
    createMask,
    directoryMask,
    vfsObjects: cleanStringList(body.vfsObjects, 16),
    extraOptions,
  };
}

app.post('/api/shares', requireAuth, requireCapability('manageShares'), async (req: AuthedRequest, res) => {
  try {
    const share = validateSharePayload(req.body || {});
    const currentRaw = getActiveSmbConf();
    const existing = detectConfigFromSmbConf(currentRaw).shares;
    assertValid(
      !existing.some((s) => s.name.toLowerCase() === share.name.toLowerCase()),
      `Share "${share.name}" already exists.`
    );
    const nextRaw = upsertShareInSmbConf(currentRaw, share);
    const { mode } = detectActiveMode();
    const validation =
      mode === 'live' ? await validateWithLiveTestparm(nextRaw) : validateSmbConfLocally(nextRaw);
    assertValid(validation.valid, validation.issues[0]?.message || 'Invalid smb.conf generated.');

    writeSmbConfSafely(nextRaw);
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'share',
        summary: `Created SMB share [${share.name}] pointing to ${share.path}`,
        command: `net conf addshare ${share.name} ${share.path} writeable=${share.readOnly ? 'n' : 'y'} guest_ok=${share.guestOk ? 'y' : 'n'}`,
        mode,
        exitCode: 0,
        durationMs: 42,
        stdout: `Validated with testparm -s and reloaded configuration.`,
      })
    );
    res.status(201).json({ share, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.put('/api/shares/:name', requireAuth, requireCapability('manageShares'), async (req: AuthedRequest, res) => {
  try {
    const share = validateSharePayload(req.body || {}, req.params.name);
    const currentRaw = getActiveSmbConf();
    const nextRaw = upsertShareInSmbConf(currentRaw, share);
    const { mode } = detectActiveMode();
    const validation =
      mode === 'live' ? await validateWithLiveTestparm(nextRaw) : validateSmbConfLocally(nextRaw);
    assertValid(validation.valid, validation.issues[0]?.message || 'Invalid smb.conf generated.');

    writeSmbConfSafely(nextRaw);
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'share',
        summary: `Updated SMB share [${share.name}] permissions and options`,
        command: `testparm -s ${SMB_CONF_PATH} && smbcontrol all reload-config`,
        mode,
        exitCode: 0,
        durationMs: 36,
        stdout: `Updated [${share.name}] section in ${SMB_CONF_PATH}.`,
      })
    );
    res.json({ share, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.delete('/api/shares/:name', requireAuth, requireCapability('manageShares'), async (req: AuthedRequest, res) => {
  try {
    const shareName = cleanText(req.params.name, 64);
    assertValid(SHARE_NAME_RE.test(shareName), 'Invalid share name.');
    assertValid(
      !['sysvol', 'netlogon'].includes(shareName.toLowerCase()),
      'System shares [sysvol] and [netlogon] cannot be deleted.'
    );
    const currentRaw = getActiveSmbConf();
    const nextRaw = removeShareFromSmbConf(currentRaw, shareName);
    writeSmbConfSafely(nextRaw);
    const { mode } = detectActiveMode();
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'share',
        summary: `Deleted SMB share [${shareName}]`,
        command: `net conf delshare ${shareName}`,
        mode,
        exitCode: 0,
        durationMs: 28,
        stdout: `Removed [${shareName}] from ${SMB_CONF_PATH}.`,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

// Safe Filesystem Directory Browser (for SMB Share path selection & creation)
class FsRouteError extends Error {
  statusCode: number;
  constructor(message: string, statusCode = 400) {
    super(message);
    this.statusCode = statusCode;
  }
}

const BLOCKED_FS_PREFIXES = [
  '/proc',
  '/sys',
  '/dev',
  '/run',
  '/boot',
  '/root',
  '/etc',
  '/usr',
  '/bin',
  '/sbin',
  '/lib',
  '/lib64',
  '/snap',
  '/lost+found',
];

const CANDIDATE_FS_ROOTS = [
  '/srv/samba',
  '/srv',
  '/mnt',
  '/media',
  '/data',
  '/home',
  '/tank',
  '/shares',
  '/exports',
];

const SIM_DEFAULT_DIRECTORIES = [
  '/srv/samba',
  '/srv/samba/public',
  '/srv/samba/finance',
  '/srv/samba/hr',
  '/srv/samba/engineering',
  '/mnt/storage',
  '/mnt/backups',
  '/data/shares',
];

const NEW_DIR_NAME_RE = /^[A-Za-z0-9._ -]{1,128}$/;

function isBlockedFsPath(p: string): boolean {
  const normalized = path.posix.normalize(p);
  return BLOCKED_FS_PREFIXES.some(
    (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`)
  );
}

function normalizeSafeAbsPath(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new FsRouteError('Directory path must be a string.', 400);
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new FsRouteError('Directory path is required.', 400);
  }
  if (trimmed.includes('\0') || trimmed.includes('\\')) {
    throw new FsRouteError('Directory path contains invalid characters.', 400);
  }
  if (!trimmed.startsWith('/')) {
    throw new FsRouteError('Directory path must be an absolute path starting with "/".', 400);
  }
  const segments = trimmed.split('/');
  if (segments.some((seg) => seg === '..')) {
    throw new FsRouteError('Parent directory traversal ("..") is not allowed.', 400);
  }
  const normalized = path.posix.normalize(trimmed);
  if (normalized.length > 1 && normalized.endsWith('/')) {
    return normalized.slice(0, -1);
  }
  return normalized;
}

function isValidNewDirName(raw: unknown): string {
  if (typeof raw !== 'string') {
    throw new FsRouteError('Folder name must be a string.', 400);
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '.' || trimmed === '..') {
    throw new FsRouteError('Enter a valid folder name.', 400);
  }
  if (trimmed.includes('/') || trimmed.includes('\\') || trimmed.includes('\0')) {
    throw new FsRouteError('Folder name cannot contain slashes or null characters.', 400);
  }
  if (!NEW_DIR_NAME_RE.test(trimmed)) {
    throw new FsRouteError(
      'Folder name may only contain letters, numbers, spaces, dots, hyphens, and underscores (max 128 characters).',
      400
    );
  }
  return trimmed;
}

function addAncestors(set: Set<string>, dirPath: string): void {
  let curr = path.posix.normalize(dirPath);
  if (curr.length > 1 && curr.endsWith('/')) curr = curr.slice(0, -1);
  while (curr && curr !== '/' && !isBlockedFsPath(curr)) {
    set.add(curr);
    const parent = path.posix.dirname(curr);
    if (parent === curr) break;
    curr = parent;
  }
}

function ensureSimDirectories(): string[] {
  const state = store.get();
  const dirSet = new Set<string>(state.simDirectories || []);
  let mutated = !state.simDirectories;

  for (const seed of SIM_DEFAULT_DIRECTORIES) {
    const before = dirSet.size;
    addAncestors(dirSet, seed);
    if (dirSet.size !== before) mutated = true;
  }
  try {
    const shares = detectConfigFromSmbConf(getActiveSmbConf()).shares;
    for (const share of shares) {
      if (share.path && share.path.startsWith('/') && !isBlockedFsPath(share.path)) {
        const before = dirSet.size;
        addAncestors(dirSet, share.path);
        if (dirSet.size !== before) mutated = true;
      }
    }
  } catch {
    // Ignore parse issues while seeding simulator directories
  }

  const sorted = Array.from(dirSet).sort((a, b) => a.localeCompare(b));
  if (mutated) {
    state.simDirectories = sorted;
    store.save();
  }
  return sorted;
}

function getAllowedRoots(mode: ServerMode): string[] {
  const roots: string[] = [];
  const seen = new Set<string>();
  const addRoot = (candidate: string) => {
    const norm = path.posix.normalize(candidate).replace(/\/+$/, '') || '/';
    if (norm === '/' || isBlockedFsPath(norm) || seen.has(norm)) return;
    seen.add(norm);
    roots.push(norm);
  };

  if (mode === 'simulator') {
    const dirs = ensureSimDirectories();
    const dirSet = new Set(dirs);
    for (const candidate of CANDIDATE_FS_ROOTS) {
      if (dirSet.has(candidate)) addRoot(candidate);
    }
    try {
      const shares = detectConfigFromSmbConf(getActiveSmbConf()).shares;
      for (const share of shares) {
        if (share.path && share.path.startsWith('/')) {
          addRoot(path.posix.dirname(share.path));
        }
      }
    } catch {
      // Ignore
    }
    if (roots.length === 0) addRoot('/srv/samba');
    return roots;
  }

  for (const candidate of CANDIDATE_FS_ROOTS) {
    try {
      const real = fs.realpathSync(candidate);
      if (!isBlockedFsPath(real) && fs.statSync(real).isDirectory()) {
        addRoot(real);
      }
    } catch {
      // Skip roots that do not exist or are inaccessible
    }
  }
  try {
    const shares = detectConfigFromSmbConf(getActiveSmbConf()).shares;
    for (const share of shares) {
      if (!share.path || !share.path.startsWith('/')) continue;
      const parent = path.posix.dirname(share.path);
      try {
        const real = fs.realpathSync(parent);
        if (!isBlockedFsPath(real) && fs.statSync(real).isDirectory()) {
          addRoot(real);
        }
      } catch {
        // Skip inaccessible share parents
      }
    }
  } catch {
    // Ignore
  }
  return roots;
}

function canAccessFs(targetPath: string, modeBit: number): boolean {
  try {
    fs.accessSync(targetPath, modeBit);
    return true;
  } catch {
    return false;
  }
}

function browseFilesystemDirectories(
  requestedPath: string | undefined,
  mode: ServerMode,
  userCanCreate: boolean
): FsBrowseResponse {
  const allowedRoots = getAllowedRoots(mode);
  const fallbackRoot = allowedRoots[0] || (mode === 'simulator' ? '/srv/samba' : '/');

  if (mode === 'simulator') {
    const dirs = ensureSimDirectories();
    const dirSet = new Set(dirs);
    let current = fallbackRoot;
    if (requestedPath && requestedPath.trim()) {
      const candidate = normalizeSafeAbsPath(requestedPath);
      if (isBlockedFsPath(candidate)) {
        throw new FsRouteError('Browsing system directories is not allowed.', 403);
      }
      if (candidate === '/' || dirSet.has(candidate)) {
        current = candidate;
      } else {
        // Walk up to nearest existing parent directory
        let probe = candidate;
        let found: string | null = null;
        while (probe && probe !== '/') {
          probe = path.posix.dirname(probe);
          if (probe === '/' || (!isBlockedFsPath(probe) && dirSet.has(probe))) {
            found = probe;
            break;
          }
        }
        current = found || fallbackRoot;
      }
    }

    const entries: FsBrowseEntry[] = [];
    const seenNames = new Set<string>();
    for (const dir of dirs) {
      const parent = path.posix.dirname(dir);
      if (parent === current && !isBlockedFsPath(dir)) {
        const name = path.posix.basename(dir);
        if (!seenNames.has(name)) {
          seenNames.add(name);
          entries.push({
            name,
            path: dir,
            isSymlink: false,
            readable: true,
            writable: true,
            modifiedAt: null,
          });
        }
      }
    }
    entries.sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }));

    const parentPath = current === '/' ? null : path.posix.dirname(current);
    return {
      currentPath: current,
      parentPath,
      allowedRoots,
      mode,
      canCreate: userCanCreate && current !== '/',
      entries,
    };
  }

  // Live host filesystem browsing
  let target = fallbackRoot;
  if (requestedPath && requestedPath.trim()) {
    const candidate = normalizeSafeAbsPath(requestedPath);
    if (isBlockedFsPath(candidate)) {
      throw new FsRouteError('Browsing system directories is not allowed.', 403);
    }
    let probe = candidate;
    let resolved: string | null = null;
    while (true) {
      try {
        const real = fs.realpathSync(probe);
        if (isBlockedFsPath(real)) {
          throw new FsRouteError('Browsing system directories is not allowed.', 403);
        }
        const stat = fs.statSync(real);
        if (stat.isDirectory()) {
          resolved = real;
          break;
        }
      } catch (err) {
        if (err instanceof FsRouteError) throw err;
      }
      if (probe === '/') break;
      const next = path.posix.dirname(probe);
      if (next === probe) break;
      probe = next;
    }
    target = resolved || fallbackRoot;
  }

  let dirEntries: fs.Dirent[];
  try {
    dirEntries = fs.readdirSync(target, { withFileTypes: true });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'EACCES' || code === 'EPERM') {
      throw new FsRouteError(`Permission denied reading "${target}".`, 403);
    }
    throw new FsRouteError(`Unable to read directory "${target}".`, 400);
  }

  const entries: FsBrowseEntry[] = [];
  for (const dirent of dirEntries) {
    const childName = dirent.name;
    if (!childName || childName === '.' || childName === '..') continue;
    const childPath = target === '/' ? `/${childName}` : `${target}/${childName}`;
    if (isBlockedFsPath(childPath)) continue;

    let isDir = dirent.isDirectory();
    const isSymlink = dirent.isSymbolicLink();
    let stat: fs.Stats | null = null;
    let realChild = childPath;

    if (isSymlink) {
      try {
        realChild = fs.realpathSync(childPath);
        if (isBlockedFsPath(realChild)) continue;
        stat = fs.statSync(realChild);
        isDir = stat.isDirectory();
      } catch {
        // Broken or unreadable symlink
        continue;
      }
    } else if (isDir) {
      try {
        stat = fs.statSync(childPath);
      } catch {
        stat = null;
      }
    }

    if (!isDir) continue;
    entries.push({
      name: childName,
      path: childPath,
      isSymlink,
      readable: canAccessFs(realChild, fs.constants.R_OK | fs.constants.X_OK),
      writable: canAccessFs(realChild, fs.constants.W_OK | fs.constants.X_OK),
      modifiedAt: stat ? stat.mtime.toISOString() : null,
    });
  }

  entries.sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }));

  const parentPath = target === '/' ? null : path.posix.dirname(target);
  const canCreate = userCanCreate && target !== '/' && canAccessFs(target, fs.constants.W_OK | fs.constants.X_OK);
  return {
    currentPath: target,
    parentPath,
    allowedRoots,
    mode,
    canCreate,
    entries,
  };
}

function createFilesystemDirectory(
  parentPathRaw: unknown,
  nameRaw: unknown,
  mode: ServerMode
): { path: string; name: string; created: boolean } {
  const parentPath = normalizeSafeAbsPath(parentPathRaw);
  const name = isValidNewDirName(nameRaw);

  if (parentPath === '/') {
    throw new FsRouteError('Creating folders directly inside "/" is not allowed.', 403);
  }
  if (isBlockedFsPath(parentPath)) {
    throw new FsRouteError('Creating folders inside system directories is not allowed.', 403);
  }

  if (mode === 'simulator') {
    const dirs = ensureSimDirectories();
    if (!dirs.includes(parentPath)) {
      throw new FsRouteError(`Parent directory "${parentPath}" does not exist.`, 404);
    }
    const target = path.posix.join(parentPath, name);
    if (!target.startsWith(`${parentPath}/`) || path.posix.dirname(target) !== parentPath) {
      throw new FsRouteError('Invalid destination folder path.', 400);
    }
    if (isBlockedFsPath(target)) {
      throw new FsRouteError('Creating folders inside system directories is not allowed.', 403);
    }
    if (dirs.includes(target)) {
      throw new FsRouteError(`Folder "${name}" already exists in "${parentPath}".`, 409);
    }
    const state = store.get();
    state.simDirectories = [...dirs, target].sort((a, b) => a.localeCompare(b));
    store.save();
    return { path: target, name, created: true };
  }

  let realParent: string;
  try {
    realParent = fs.realpathSync(parentPath);
  } catch {
    throw new FsRouteError(`Parent directory "${parentPath}" does not exist or is inaccessible.`, 404);
  }
  if (realParent === '/' || isBlockedFsPath(realParent)) {
    throw new FsRouteError('Creating folders in this directory is not allowed.', 403);
  }
  let parentStat: fs.Stats;
  try {
    parentStat = fs.statSync(realParent);
  } catch {
    throw new FsRouteError(`Unable to inspect parent directory "${parentPath}".`, 400);
  }
  if (!parentStat.isDirectory()) {
    throw new FsRouteError(`"${parentPath}" is not a directory.`, 400);
  }

  const target = path.resolve(realParent, name);
  if (!target.startsWith(`${realParent}${path.sep}`) || path.dirname(target) !== realParent) {
    throw new FsRouteError('Invalid destination folder path.', 400);
  }
  if (isBlockedFsPath(target)) {
    throw new FsRouteError('Creating folders inside system directories is not allowed.', 403);
  }

  try {
    fs.mkdirSync(target, { mode: 0o775 });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'EEXIST') {
      throw new FsRouteError(`Folder "${name}" already exists in "${realParent}".`, 409);
    }
    if (code === 'EACCES' || code === 'EPERM') {
      throw new FsRouteError(`Permission denied creating "${name}" in "${realParent}".`, 403);
    }
    throw new FsRouteError(`Failed to create folder "${name}".`, 500);
  }
  return { path: target, name, created: true };
}

app.get('/api/filesystem/browse', requireAuth, (req: AuthedRequest, res) => {
  try {
    const { mode } = detectActiveMode();
    const userCanCreate = req.auth!.role === 'root' || req.auth!.capabilities.manageShares;
    const requestedPath = typeof req.query.path === 'string' ? req.query.path : undefined;
    const result = browseFilesystemDirectories(requestedPath, mode, userCanCreate);
    res.json(result);
  } catch (err) {
    if (err instanceof FsRouteError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    sendError(res, err);
  }
});

app.post('/api/filesystem/mkdir', requireAuth, requireCapability('manageShares'), (req: AuthedRequest, res) => {
  try {
    const { mode } = detectActiveMode();
    const created = createFilesystemDirectory(req.body?.parentPath, req.body?.name, mode);
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'share',
        summary: `Created directory ${created.path}`,
        command: `mkdir -m 0775 ${created.path}`,
        mode,
        exitCode: 0,
        durationMs: 12,
        stdout: `Created directory ${created.path}.`,
      })
    );
    res.status(201).json({ ...created, audit });
  } catch (err) {
    if (err instanceof FsRouteError) {
      res.status(err.statusCode).json({ error: err.message });
      return;
    }
    sendError(res, err);
  }
});


// Active Directory Users
app.get('/api/ad/users', requireAuth, async (req, res) => {
  const system = await inspectSystemStatus();
  const isLiveAd = system.mode === 'live' && system.role !== 'standalone';
  const allUsers = isLiveAd
    ? await readLiveAdUsers({
        role: system.role,
        realm: system.realm,
        workgroup: system.workgroup,
        baseDn: system.baseDn,
      })
    : store.get().adUsers;
  const source = isLiveAd ? (system.role === 'member' ? 'net-ads' : 'ldbsearch') : 'simulator';
  const query = parseListQuery(req);
  const ouFilter = typeof req.query.ouDn === 'string' ? req.query.ouDn.trim().toLowerCase() : '';
  const statusFilter = typeof req.query.status === 'string' ? req.query.status.trim().toLowerCase() : 'all';
  let scoped = ouFilter
    ? allUsers.filter((u) => u.ouDn.toLowerCase() === ouFilter)
    : allUsers;
  if (statusFilter === 'enabled') {
    scoped = scoped.filter((u) => u.enabled);
  } else if (statusFilter === 'disabled') {
    scoped = scoped.filter((u) => !u.enabled);
  }
  const paged = applyListQuery(
    scoped,
    query,
    (u) => `${u.displayName} ${u.samAccountName} ${u.userPrincipalName} ${u.email} ${u.department} ${u.title} ${u.ouDn}`,
    (u, key) => {
      switch (key) {
        case 'displayName': return u.displayName;
        case 'samAccountName': return u.samAccountName;
        case 'userPrincipalName': return u.userPrincipalName;
        case 'department': return u.department;
        case 'status': return u.lockedOut ? 'Locked' : !u.enabled ? 'Disabled' : 'Active';
        case 'lastLogon': return u.lastLogon ? new Date(u.lastLogon).getTime() : 0;
        case 'ouDn': return u.ouDn;
        case 'uidNumber': return u.uidNumber ?? null;
        default: return u.displayName;
      }
    }
  );
  res.json({
    users: paged.items,
    total: paged.total,
    offset: paged.offset,
    limit: paged.limit,
    hasMore: paged.hasMore,
    source,
  });
});

app.post('/api/ad/users', requireAuth, requireCapability('manageUsers'), async (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode, role: effectiveRole } = getEffectiveRole();
    assertValid(effectiveRole !== 'standalone', 'Server must be an AD Domain Controller or domain-joined first.');
    assertValid(
      !(mode === 'live' && effectiveRole === 'member'),
      'Creating AD users directly requires running on an Active Directory Domain Controller.'
    );
    const sam = cleanText(req.body?.samAccountName, 64);
    const firstName = cleanText(req.body?.firstName, 64);
    const lastName = cleanText(req.body?.lastName, 64);
    const displayName = cleanText(req.body?.displayName, 128) || [firstName, lastName].filter(Boolean).join(' ') || sam;
    const password = String(req.body?.password || '');
    const realmLower = (state.realm || 'example.local').toLowerCase();
    const baseDn = state.baseDn || realmToBaseDn(realmLower);
    const ouDn = cleanText(req.body?.ouDn, 256) || `CN=Users,${baseDn}`;

    assertValid(SAM_ACCOUNT_RE.test(sam), 'Username (sAMAccountName) must be alphanumeric with . _ - allowed.');
    assertValid(DN_RE.test(ouDn), 'Invalid Organizational Unit DN.');
    const pwCheck = isStrongAdPassword(password);
    assertValid(pwCheck.valid, pwCheck.reason || 'Password does not meet complexity rules.');
    assertValid(
      !state.adUsers.some((u) => u.samAccountName.toLowerCase() === sam.toLowerCase()),
      `AD user "${sam}" already exists.`
    );

    const dn = `CN=${displayName.replace(/[,+<>;"=\\]/g, '')},${ouDn}`;
    const desiredGroups = Array.from(
      new Set(['Domain Users', ...cleanStringList(req.body?.memberOf, 40)])
    );
    const newUser: AdUser = {
      id: `usr-${crypto.randomUUID().slice(0, 8)}`,
      dn,
      samAccountName: sam,
      userPrincipalName: cleanText(req.body?.userPrincipalName, 128) || `${sam}@${realmLower}`,
      firstName,
      lastName,
      displayName,
      email: cleanText(req.body?.email, 128) || `${sam}@${realmLower}`,
      description: cleanText(req.body?.description, 256),
      title: cleanText(req.body?.title, 128),
      department: cleanText(req.body?.department, 128),
      company: cleanText(req.body?.company, 128),
      office: cleanText(req.body?.office, 128),
      telephoneNumber: cleanText(req.body?.telephoneNumber, 48),
      mobile: cleanText(req.body?.mobile, 48),
      streetAddress: cleanText(req.body?.streetAddress, 160),
      city: cleanText(req.body?.city, 64),
      state: cleanText(req.body?.state, 64),
      postalCode: cleanText(req.body?.postalCode, 32),
      country: cleanText(req.body?.country, 4) || 'US',
      profilePath: cleanText(req.body?.profilePath, 255),
      scriptPath: cleanText(req.body?.scriptPath, 128),
      homeDrive: cleanText(req.body?.homeDrive, 4),
      homeDirectory: cleanText(req.body?.homeDirectory, 255),
      uidNumber: cleanText(req.body?.uidNumber, 16),
      gidNumber: cleanText(req.body?.gidNumber, 16),
      loginShell: cleanText(req.body?.loginShell, 64),
      unixHomeDirectory: cleanText(req.body?.unixHomeDirectory, 255),
      enabled: req.body?.enabled !== false,
      lockedOut: false,
      mustChangePassword: Boolean(req.body?.mustChangePassword),
      cannotChangePassword: Boolean(req.body?.cannotChangePassword),
      passwordNeverExpires: Boolean(req.body?.passwordNeverExpires),
      accountExpires: cleanText(req.body?.accountExpires, 32),
      ouDn,
      primaryGroup: cleanText(req.body?.primaryGroup, 64) || 'Domain Users',
      memberOf: desiredGroups,
      lastLogon: null,
      createdAt: new Date().toISOString(),
    };

    const args = ['user', 'create', sam, password];
    if (firstName) args.push(`--given-name=${firstName}`);
    if (lastName) args.push(`--surname=${lastName}`);
    if (newUser.email) args.push(`--mail-address=${newUser.email}`);
    if (newUser.description) args.push(`--description=${newUser.description}`);
    if (newUser.uidNumber) args.push(`--uid-number=${newUser.uidNumber}`);
    if (newUser.gidNumber) args.push(`--gid-number=${newUser.gidNumber}`);
    if (newUser.loginShell) args.push(`--login-shell=${newUser.loginShell}`);
    if (newUser.unixHomeDirectory) args.push(`--unix-home=${newUser.unixHomeDirectory}`);
    if (ouDn.toUpperCase().startsWith('OU=')) {
      const relative = ouDn.replace(new RegExp(`,${baseDn}$`, 'i'), '');
      args.push(`--userou=${relative}`);
    }
    const preview = formatCommandPreview('samba-tool', args, [password]);

    if (mode === 'live') {
      const result = await runSafeCommand('samba-tool', args, { redactValues: [password] });
      if (result.exitCode !== 0) {
        store.appendAudit(
          createAuditEntry({
            actor: req.auth!.username,
            actorType: req.auth!.accountType,
            category: 'user',
            summary: `Failed creating AD user ${sam}`,
            command: result.command,
            mode,
            exitCode: result.exitCode,
            durationMs: result.durationMs,
            stdout: result.stdout,
            stderr: result.stderr,
          })
        );
        res.status(500).json({ error: result.stderr || 'Failed to create AD user.' });
        return;
      }
    }

    state.adUsers.push(newUser);
    state.adUserPasswords[sam.toLowerCase()] = hashPassword(password);
    store.syncMemberships(sam, desiredGroups);
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'user',
        summary: `Created AD user ${sam} (${displayName})`,
        command: preview,
        mode,
        exitCode: 0,
        durationMs: 65,
        stdout: `User '${sam}' created successfully.`,
      })
    );
    res.status(201).json({ user: newUser, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.put('/api/ad/users/:id', requireAuth, requireCapability('manageUsers'), async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    const isLiveAd = system.mode === 'live' && system.role !== 'standalone';
    if (isLiveAd) {
      assertValid(
        system.role === 'ad_dc',
        'Updating Active Directory user memberships directly requires running on an AD Domain Controller.'
      );
      const liveCtx = {
        role: system.role,
        realm: system.realm,
        workgroup: system.workgroup,
        baseDn: system.baseDn,
      };
      const liveUsers = await readLiveAdUsers(liveCtx);
      const liveUser = liveUsers.find((u) => u.id === req.params.id);
      assertValid(Boolean(liveUser), 'AD user not found.');
      if (!liveUser) return;

      const commandsRun: string[] = [];
      if (Array.isArray(req.body.memberOf)) {
        const desired = cleanStringList(req.body.memberOf, 120);
        const primaryLower = (liveUser.primaryGroup || 'Domain Users').toLowerCase();
        const currentSet = new Set(liveUser.memberOf.map((g) => g.toLowerCase()));
        const desiredSet = new Set(desired.map((g) => g.toLowerCase()));
        const currentByLower = new Map(liveUser.memberOf.map((g) => [g.toLowerCase(), g]));
        const desiredByLower = new Map(desired.map((g) => [g.toLowerCase(), g]));

        const toAdd = Array.from(desiredSet)
          .filter((k) => !currentSet.has(k) && k !== primaryLower)
          .map((k) => desiredByLower.get(k)!);
        const toRemove = Array.from(currentSet)
          .filter((k) => !desiredSet.has(k) && k !== primaryLower)
          .map((k) => currentByLower.get(k)!);

        for (const grpName of toAdd) {
          const r = await runSafeCommand('samba-tool', ['group', 'addmembers', grpName, liveUser.samAccountName]);
          commandsRun.push(r.command);
          if (r.exitCode !== 0) {
            res.status(500).json({ error: r.stderr || `Failed to add ${liveUser.samAccountName} to "${grpName}".` });
            return;
          }
        }
        for (const grpName of toRemove) {
          const r = await runSafeCommand('samba-tool', ['group', 'removemembers', grpName, liveUser.samAccountName]);
          commandsRun.push(r.command);
          if (r.exitCode !== 0) {
            res.status(500).json({ error: r.stderr || `Failed to remove ${liveUser.samAccountName} from "${grpName}".` });
            return;
          }
        }
        clearLiveAdCache();
      }

      const refreshedUsers = await readLiveAdUsers(liveCtx);
      const updatedUser = refreshedUsers.find((u) => u.id === liveUser.id) || liveUser;
      const audit = store.appendAudit(
        createAuditEntry({
          actor: req.auth!.username,
          actorType: req.auth!.accountType,
          category: 'user',
          summary: `Updated AD user ${liveUser.samAccountName} group memberships`,
          command: commandsRun.join(' && ') || `samba-tool user show ${liveUser.samAccountName}`,
          mode: system.mode,
          exitCode: 0,
          durationMs: 48,
          stdout: `Updated group memberships for ${liveUser.dn}.`,
        })
      );
      res.json({ user: updatedUser, audit });
      return;
    }

    const state = store.get();
    const { mode } = detectActiveMode();
    const user = state.adUsers.find((u) => u.id === req.params.id);
    assertValid(Boolean(user), 'AD user not found.');
    if (!user) return;

    const editableKeys: Array<keyof AdUser> = [
      'firstName',
      'lastName',
      'displayName',
      'userPrincipalName',
      'email',
      'description',
      'title',
      'department',
      'company',
      'office',
      'telephoneNumber',
      'mobile',
      'streetAddress',
      'city',
      'state',
      'postalCode',
      'country',
      'profilePath',
      'scriptPath',
      'homeDrive',
      'homeDirectory',
      'uidNumber',
      'gidNumber',
      'loginShell',
      'unixHomeDirectory',
      'accountExpires',
      'primaryGroup',
    ];
    for (const key of editableKeys) {
      if (key in req.body) {
        (user as unknown as Record<string, string>)[key] = cleanText(req.body[key], 255);
      }
    }
    if (typeof req.body.enabled === 'boolean') user.enabled = req.body.enabled;
    if (typeof req.body.mustChangePassword === 'boolean') user.mustChangePassword = req.body.mustChangePassword;
    if (typeof req.body.cannotChangePassword === 'boolean') user.cannotChangePassword = req.body.cannotChangePassword;
    if (typeof req.body.passwordNeverExpires === 'boolean') user.passwordNeverExpires = req.body.passwordNeverExpires;
    if (Array.isArray(req.body.memberOf)) {
      store.syncMemberships(user.samAccountName, cleanStringList(req.body.memberOf, 60));
    }
    store.save();

    const command = formatCommandPreview('samba-tool', [
      'user',
      user.enabled ? 'enable' : 'disable',
      user.samAccountName,
    ]);
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'user',
        summary: `Updated AD user ${user.samAccountName} attributes and memberships`,
        command: `${command} && samba-tool user edit ${user.samAccountName}`,
        mode,
        exitCode: 0,
        durationMs: 48,
        stdout: `Updated attributes for ${user.dn}.`,
      })
    );
    res.json({ user, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/ad/users/:id/password', requireAuth, requireCapability('manageUsers'), async (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode } = detectActiveMode();
    const user = state.adUsers.find((u) => u.id === req.params.id);
    assertValid(Boolean(user), 'AD user not found.');
    if (!user) return;
    const password = String(req.body?.password || '');
    const mustChange = Boolean(req.body?.mustChangePassword);
    const pwCheck = isStrongAdPassword(password);
    assertValid(pwCheck.valid, pwCheck.reason || 'Password does not meet complexity rules.');

    const args = ['user', 'setpassword', user.samAccountName, `--newpassword=${password}`];
    if (mustChange) args.push('--must-change-at-next-login');
    const preview = formatCommandPreview('samba-tool', args, [password]);

    if (mode === 'live') {
      const result = await runSafeCommand('samba-tool', args, { redactValues: [password] });
      if (result.exitCode !== 0) {
        res.status(500).json({ error: result.stderr || 'Password reset failed.' });
        return;
      }
    }
    state.adUserPasswords[user.samAccountName.toLowerCase()] = hashPassword(password);
    user.mustChangePassword = mustChange;
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'user',
        summary: `Reset password for AD user ${user.samAccountName}`,
        command: preview,
        mode,
        exitCode: 0,
        durationMs: 52,
        stdout: `Changed password OK.`,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/ad/users/:id/unlock', requireAuth, requireCapability('manageUsers'), (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode } = detectActiveMode();
    const user = state.adUsers.find((u) => u.id === req.params.id);
    assertValid(Boolean(user), 'AD user not found.');
    if (!user) return;
    user.lockedOut = false;
    store.save();
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'user',
        summary: `Unlocked AD user ${user.samAccountName}`,
        command: formatCommandPreview('samba-tool', ['user', 'unlock', user.samAccountName]),
        mode,
        exitCode: 0,
        durationMs: 24,
        stdout: `Unlocked '${user.samAccountName}'`,
      })
    );
    res.json({ user, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/ad/users/:id/move', requireAuth, requireCapability('manageUsers'), async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    const isLiveAd = system.mode === 'live' && system.role !== 'standalone';
    assertValid(
      !(system.mode === 'live' && system.role === 'member'),
      'Moving AD users directly requires running on an Active Directory Domain Controller.'
    );
    const targetOuDn = cleanText(req.body?.targetOuDn, 256);
    assertValid(DN_RE.test(targetOuDn), 'Invalid target OU DN.');
    assertValid(
      !/^dc=/i.test(targetOuDn.trim()),
      'Users cannot be moved directly to the domain root. Choose an OU or container such as Users.'
    );

    const mode = system.mode;
    if (isLiveAd) {
      const liveUsers = await readLiveAdUsers({
        role: system.role,
        realm: system.realm,
        workgroup: system.workgroup,
        baseDn: system.baseDn,
      });
      const liveUser = liveUsers.find((u) => u.id === req.params.id);
      assertValid(Boolean(liveUser), 'AD user not found.');
      if (!liveUser) return;
      assertValid(
        liveUser.ouDn.toLowerCase() !== targetOuDn.toLowerCase(),
        `AD user "${liveUser.samAccountName}" is already in that container.`
      );

      const started = Date.now();
      const result = await runSafeCommand('samba-tool', ['user', 'move', liveUser.samAccountName, targetOuDn]);
      const durationMs = Date.now() - started;
      if (result.exitCode !== 0) {
        res.status(500).json({ error: result.stderr || result.stdout || 'Failed moving AD user.' });
        return;
      }
      clearLiveAdCache();

      const updatedUser: AdUser = {
        ...liveUser,
        ouDn: targetOuDn,
        dn: `CN=${(liveUser.displayName || liveUser.samAccountName).replace(/[,+<>;"=\\]/g, '')},${targetOuDn}`,
      };
      const audit = store.appendAudit(
        createAuditEntry({
          actor: req.auth!.username,
          actorType: req.auth!.accountType,
          category: 'ou',
          summary: `Moved AD user ${liveUser.samAccountName} to ${targetOuDn}`,
          command: formatCommandPreview('samba-tool', ['user', 'move', liveUser.samAccountName, targetOuDn]),
          mode,
          exitCode: 0,
          durationMs,
          stdout: result.stdout || `Moved user "${liveUser.samAccountName}" into ${targetOuDn}.`,
        })
      );
      res.json({ user: updatedUser, audit });
      return;
    }

    const state = store.get();
    const user = state.adUsers.find((u) => u.id === req.params.id);
    assertValid(Boolean(user), 'AD user not found.');
    if (!user) return;
    assertValid(
      user.ouDn.toLowerCase() !== targetOuDn.toLowerCase(),
      `AD user "${user.samAccountName}" is already in that container.`
    );

    user.ouDn = targetOuDn;
    user.dn = `CN=${(user.displayName || user.samAccountName).replace(/[,+<>;"=\\]/g, '')},${targetOuDn}`;
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'ou',
        summary: `Moved AD user ${user.samAccountName} to ${targetOuDn}`,
        command: formatCommandPreview('samba-tool', ['user', 'move', user.samAccountName, targetOuDn]),
        mode,
        exitCode: 0,
        durationMs: 39,
        stdout: `Moved user "${user.samAccountName}" into ${targetOuDn}.`,
      })
    );
    res.json({ user, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.delete('/api/ad/users/:id', requireAuth, requireCapability('manageUsers'), async (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode } = detectActiveMode();
    const idx = state.adUsers.findIndex((u) => u.id === req.params.id);
    assertValid(idx >= 0, 'AD user not found.');
    const user = state.adUsers[idx];
    assertValid(
      user.samAccountName.toLowerCase() !== 'administrator',
      'Built-in Administrator account cannot be deleted.'
    );
    if (mode === 'live') {
      const result = await runSafeCommand('samba-tool', ['user', 'delete', user.samAccountName]);
      if (result.exitCode !== 0) {
        res.status(500).json({ error: result.stderr || 'Failed deleting AD user.' });
        return;
      }
    }
    state.adUsers.splice(idx, 1);
    delete state.adUserPasswords[user.samAccountName.toLowerCase()];
    for (const grp of state.adGroups) {
      grp.members = grp.members.filter((m) => m.toLowerCase() !== user.samAccountName.toLowerCase());
    }
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'user',
        summary: `Deleted AD user ${user.samAccountName}`,
        command: formatCommandPreview('samba-tool', ['user', 'delete', user.samAccountName]),
        mode,
        exitCode: 0,
        durationMs: 44,
        stdout: `Deleted user ${user.samAccountName}.`,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

// Active Directory Groups
app.get('/api/ad/groups', requireAuth, async (req, res) => {
  const system = await inspectSystemStatus();
  const isLiveAd = system.mode === 'live' && system.role !== 'standalone';
  const rawGroups = isLiveAd
    ? await readLiveAdGroups({
        role: system.role,
        realm: system.realm,
        workgroup: system.workgroup,
        baseDn: system.baseDn,
      })
    : store.get().adGroups;
  const allGroups = rawGroups.map((g) => {
    const category = g.category || classifyAdGroupCategory(g.samAccountName, g.dn, { builtInFlag: g.builtIn });
    return {
      ...g,
      category,
      builtIn: category !== 'custom',
    };
  });
  const source = isLiveAd ? (system.role === 'member' ? 'net-ads' : 'ldbsearch') : 'simulator';
  const query = parseListQuery(req);
  const ouFilter = typeof req.query.ouDn === 'string' ? req.query.ouDn.trim().toLowerCase() : '';
  const categoryFilter = typeof req.query.category === 'string' ? req.query.category.trim().toLowerCase() : '';
  const scoped = allGroups.filter((g) => {
    if (ouFilter && g.ouDn.toLowerCase() !== ouFilter) return false;
    if (categoryFilter === 'custom' && g.category !== 'custom') return false;
    if (categoryFilter === 'default' && g.category !== 'default') return false;
    if (categoryFilter === 'builtin' && g.category !== 'builtin') return false;
    return true;
  });
  const paged = applyListQuery(
    scoped,
    query,
    (g) => `${g.samAccountName} ${g.displayName} ${g.description} ${g.groupType} ${g.groupScope} ${g.ouDn} ${g.gidNumber ?? ''}`,
    (g, key) => {
      switch (key) {
        case 'samAccountName': return g.samAccountName;
        case 'displayName': return g.displayName;
        case 'groupType': return `${g.groupType} ${g.groupScope}`;
        case 'gidNumber': return g.gidNumber ?? null;
        case 'members': return g.members.length;
        case 'ouDn': return g.ouDn;
        default: return g.samAccountName;
      }
    }
  );
  res.json({
    groups: paged.items,
    total: paged.total,
    offset: paged.offset,
    limit: paged.limit,
    hasMore: paged.hasMore,
    source,
  });
});

app.post('/api/ad/groups', requireAuth, requireCapability('manageGroups'), async (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode, role: effectiveRole } = getEffectiveRole();
    assertValid(effectiveRole !== 'standalone', 'Server must be an AD Domain Controller or domain-joined first.');
    assertValid(
      !(mode === 'live' && effectiveRole === 'member'),
      'Creating AD groups directly requires running on an Active Directory Domain Controller.'
    );
    const sam = cleanText(req.body?.samAccountName, 64);
    assertValid(GROUP_NAME_RE.test(sam), 'Invalid group name.');
    assertValid(
      !state.adGroups.some((g) => g.samAccountName.toLowerCase() === sam.toLowerCase()),
      `Group "${sam}" already exists.`
    );
    const groupType = (req.body?.groupType === 'distribution' ? 'distribution' : 'security') as AdGroupType;
    const groupScope = (
      ['global', 'domain_local', 'universal'].includes(req.body?.groupScope)
        ? req.body.groupScope
        : 'global'
    ) as AdGroupScope;
    const baseDn = state.baseDn || realmToBaseDn(state.realm || 'example.local');
    const ouDn = cleanText(req.body?.ouDn, 256) || `CN=Users,${baseDn}`;
    assertValid(DN_RE.test(ouDn), 'Invalid OU DN.');

    const group: AdGroup = {
      id: `grp-${crypto.randomUUID().slice(0, 8)}`,
      dn: `CN=${sam},${ouDn}`,
      samAccountName: sam,
      displayName: cleanText(req.body?.displayName, 128) || sam,
      description: cleanText(req.body?.description, 256),
      groupType,
      groupScope,
      gidNumber: cleanText(req.body?.gidNumber, 16),
      ouDn,
      members: cleanStringList(req.body?.members, 100),
      builtIn: false,
      category: 'custom',
      createdAt: new Date().toISOString(),
    };

    const scopeArg = groupScope === 'domain_local' ? 'Domain' : groupScope === 'universal' ? 'Universal' : 'Global';
    const args = ['group', 'add', sam, `--group-scope=${scopeArg}`, `--group-type=${groupType === 'distribution' ? 'Distribution' : 'Security'}`];
    if (group.description) args.push(`--description=${group.description}`);
    if (group.gidNumber) args.push(`--gid-number=${group.gidNumber}`);

    if (mode === 'live') {
      const result = await runSafeCommand('samba-tool', args);
      if (result.exitCode !== 0) {
        res.status(500).json({ error: result.stderr || 'Failed to create group.' });
        return;
      }
    }

    state.adGroups.push(group);
    for (const member of group.members) {
      const user = state.adUsers.find((u) => u.samAccountName.toLowerCase() === member.toLowerCase());
      if (user && !user.memberOf.some((g) => g.toLowerCase() === sam.toLowerCase())) {
        user.memberOf.push(sam);
      }
    }
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'group',
        summary: `Created AD group ${sam} (${groupScope} ${groupType})`,
        command: formatCommandPreview('samba-tool', args),
        mode,
        exitCode: 0,
        durationMs: 38,
        stdout: `Added group ${sam}.`,
      })
    );
    res.status(201).json({ group, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.put('/api/ad/groups/:id', requireAuth, requireCapability('manageGroups'), async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    const isLiveAd = system.mode === 'live' && system.role !== 'standalone';
    if (isLiveAd) {
      assertValid(
        system.role === 'ad_dc',
        'Updating Active Directory group memberships directly requires running on an AD Domain Controller.'
      );
      const liveCtx = {
        role: system.role,
        realm: system.realm,
        workgroup: system.workgroup,
        baseDn: system.baseDn,
      };
      const liveGroups = await readLiveAdGroups(liveCtx);
      const liveGroup = liveGroups.find((g) => g.id === req.params.id);
      assertValid(Boolean(liveGroup), 'AD group not found.');
      if (!liveGroup) return;

      const commandsRun: string[] = [];
      if (Array.isArray(req.body.members)) {
        const nextMembers = cleanStringList(req.body.members, 500);
        const currentSet = new Set(liveGroup.members.map((m) => m.toLowerCase()));
        const nextSet = new Set(nextMembers.map((m) => m.toLowerCase()));
        const currentByLower = new Map(liveGroup.members.map((m) => [m.toLowerCase(), m]));
        const nextByLower = new Map(nextMembers.map((m) => [m.toLowerCase(), m]));

        const toAdd = Array.from(nextSet)
          .filter((k) => !currentSet.has(k))
          .map((k) => nextByLower.get(k)!);
        const toRemove = Array.from(currentSet)
          .filter((k) => !nextSet.has(k))
          .map((k) => currentByLower.get(k)!);

        if (toAdd.length > 0) {
          const r = await runSafeCommand('samba-tool', [
            'group',
            'addmembers',
            liveGroup.samAccountName,
            toAdd.join(','),
          ]);
          commandsRun.push(r.command);
          if (r.exitCode !== 0) {
            res.status(500).json({ error: r.stderr || `Failed to add members to "${liveGroup.samAccountName}".` });
            return;
          }
        }
        if (toRemove.length > 0) {
          const r = await runSafeCommand('samba-tool', [
            'group',
            'removemembers',
            liveGroup.samAccountName,
            toRemove.join(','),
          ]);
          commandsRun.push(r.command);
          if (r.exitCode !== 0) {
            res.status(500).json({ error: r.stderr || `Failed to remove members from "${liveGroup.samAccountName}".` });
            return;
          }
        }
        clearLiveAdCache();
      }

      const refreshedGroups = await readLiveAdGroups(liveCtx);
      const updatedGroup = refreshedGroups.find((g) => g.id === liveGroup.id) || liveGroup;
      const audit = store.appendAudit(
        createAuditEntry({
          actor: req.auth!.username,
          actorType: req.auth!.accountType,
          category: 'group',
          summary: `Updated AD group ${liveGroup.samAccountName} (${updatedGroup.members.length} members)`,
          command: commandsRun.join(' && ') || `samba-tool group listmembers ${liveGroup.samAccountName}`,
          mode: system.mode,
          exitCode: 0,
          durationMs: 36,
          stdout: `Updated group ${liveGroup.samAccountName}.`,
        })
      );
      res.json({ group: updatedGroup, audit });
      return;
    }

    const state = store.get();
    const { mode } = detectActiveMode();
    const group = state.adGroups.find((g) => g.id === req.params.id);
    assertValid(Boolean(group), 'AD group not found.');
    if (!group) return;

    if ('description' in req.body) group.description = cleanText(req.body.description, 256);
    if ('displayName' in req.body) group.displayName = cleanText(req.body.displayName, 128) || group.samAccountName;
    if ('gidNumber' in req.body) group.gidNumber = cleanText(req.body.gidNumber, 16);
    if (Array.isArray(req.body.members)) {
      const nextMembers = cleanStringList(req.body.members, 200);
      group.members = nextMembers;
      const memberSet = new Set(nextMembers.map((m) => m.toLowerCase()));
      for (const user of state.adUsers) {
        const has = user.memberOf.some((g) => g.toLowerCase() === group.samAccountName.toLowerCase());
        const shouldHave = memberSet.has(user.samAccountName.toLowerCase());
        if (shouldHave && !has) user.memberOf.push(group.samAccountName);
        if (!shouldHave && has) {
          user.memberOf = user.memberOf.filter((g) => g.toLowerCase() !== group.samAccountName.toLowerCase());
        }
      }
    }
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'group',
        summary: `Updated AD group ${group.samAccountName} (${group.members.length} members)`,
        command: formatCommandPreview('samba-tool', [
          'group',
          'addmembers',
          group.samAccountName,
          group.members.join(','),
        ]),
        mode,
        exitCode: 0,
        durationMs: 32,
        stdout: `Updated group ${group.samAccountName}.`,
      })
    );
    res.json({ group, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.delete('/api/ad/groups/:id', requireAuth, requireCapability('manageGroups'), (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode } = detectActiveMode();
    const idx = state.adGroups.findIndex((g) => g.id === req.params.id);
    assertValid(idx >= 0, 'AD group not found.');
    const group = state.adGroups[idx];
    assertValid(!group.builtIn, `Built-in group "${group.samAccountName}" cannot be deleted.`);

    state.adGroups.splice(idx, 1);
    for (const user of state.adUsers) {
      user.memberOf = user.memberOf.filter((g) => g.toLowerCase() !== group.samAccountName.toLowerCase());
    }
    state.accessRules = state.accessRules.filter(
      (r) => r.groupName.toLowerCase() !== group.samAccountName.toLowerCase()
    );
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'group',
        summary: `Deleted AD group ${group.samAccountName}`,
        command: formatCommandPreview('samba-tool', ['group', 'delete', group.samAccountName]),
        mode,
        exitCode: 0,
        durationMs: 29,
        stdout: `Deleted group ${group.samAccountName}.`,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/ad/groups/:id/move', requireAuth, requireCapability('manageGroups'), async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    const isLiveAd = system.mode === 'live' && system.role !== 'standalone';
    assertValid(
      !(system.mode === 'live' && system.role === 'member'),
      'Moving AD groups directly requires running on an Active Directory Domain Controller.'
    );
    const targetOuDn = cleanText(req.body?.targetOuDn, 256);
    assertValid(DN_RE.test(targetOuDn), 'Invalid target OU DN.');
    assertValid(
      !/^dc=/i.test(targetOuDn.trim()),
      'Groups cannot be moved directly to the domain root. Choose an OU or container such as Users.'
    );

    const mode = system.mode;
    if (isLiveAd) {
      const liveGroups = await readLiveAdGroups({
        role: system.role,
        realm: system.realm,
        workgroup: system.workgroup,
        baseDn: system.baseDn,
      });
      const liveGroup = liveGroups.find((g) => g.id === req.params.id);
      assertValid(Boolean(liveGroup), 'AD group not found.');
      if (!liveGroup) return;
      assertValid(
        liveGroup.ouDn.toLowerCase() !== targetOuDn.toLowerCase(),
        `AD group "${liveGroup.samAccountName}" is already in that container.`
      );

      const started = Date.now();
      const result = await runSafeCommand('samba-tool', ['group', 'move', liveGroup.samAccountName, targetOuDn]);
      const durationMs = Date.now() - started;
      if (result.exitCode !== 0) {
        res.status(500).json({ error: result.stderr || result.stdout || 'Failed moving AD group.' });
        return;
      }
      clearLiveAdCache();

      const updatedGroup: AdGroup = {
        ...liveGroup,
        ouDn: targetOuDn,
        dn: `CN=${liveGroup.samAccountName.replace(/[,+<>;"=\\]/g, '')},${targetOuDn}`,
      };
      const audit = store.appendAudit(
        createAuditEntry({
          actor: req.auth!.username,
          actorType: req.auth!.accountType,
          category: 'ou',
          summary: `Moved AD group ${liveGroup.samAccountName} to ${targetOuDn}`,
          command: formatCommandPreview('samba-tool', ['group', 'move', liveGroup.samAccountName, targetOuDn]),
          mode,
          exitCode: 0,
          durationMs,
          stdout: result.stdout || `Moved group "${liveGroup.samAccountName}" into ${targetOuDn}.`,
        })
      );
      res.json({ group: updatedGroup, audit });
      return;
    }

    const state = store.get();
    const group = state.adGroups.find((g) => g.id === req.params.id);
    assertValid(Boolean(group), 'AD group not found.');
    if (!group) return;
    assertValid(
      group.ouDn.toLowerCase() !== targetOuDn.toLowerCase(),
      `AD group "${group.samAccountName}" is already in that container.`
    );

    group.ouDn = targetOuDn;
    group.dn = `CN=${group.samAccountName.replace(/[,+<>;"=\\]/g, '')},${targetOuDn}`;
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'ou',
        summary: `Moved AD group ${group.samAccountName} to ${targetOuDn}`,
        command: formatCommandPreview('samba-tool', ['group', 'move', group.samAccountName, targetOuDn]),
        mode,
        exitCode: 0,
        durationMs: 36,
        stdout: `Moved group "${group.samAccountName}" into ${targetOuDn}.`,
      })
    );
    res.json({ group, audit });
  } catch (err) {
    sendError(res, err);
  }
});

// Organizational Units (OU Tree)
app.get('/api/ad/ous', requireAuth, async (_req, res) => {
  const system = await inspectSystemStatus();
  if (system.mode === 'live' && system.role !== 'standalone') {
    const ctx = {
      role: system.role,
      realm: system.realm,
      workgroup: system.workgroup,
      baseDn: system.baseDn,
    };
    const [rawOus, liveUsers, liveGroups] = await Promise.all([
      readLiveOus(ctx),
      readLiveAdUsers(ctx),
      readLiveAdGroups(ctx),
    ]);
    const userCounts = new Map<string, number>();
    for (const u of liveUsers) {
      const key = u.ouDn.toLowerCase();
      userCounts.set(key, (userCounts.get(key) || 0) + 1);
    }
    const groupCounts = new Map<string, number>();
    for (const g of liveGroups) {
      const key = g.ouDn.toLowerCase();
      groupCounts.set(key, (groupCounts.get(key) || 0) + 1);
    }
    const ous = rawOus.map((ou) => {
      const key = ou.dn.toLowerCase();
      return { ...ou, objectCount: (userCounts.get(key) || 0) + (groupCounts.get(key) || 0) };
    });
    res.json({
      baseDn: system.baseDn,
      ous,
      source: system.role === 'member' ? 'net-ads' : 'ldbsearch',
    });
    return;
  }
  const state = store.get();
  const ous = state.ous.map((ou) => {
    const count =
      state.adUsers.filter((u) => u.ouDn.toLowerCase() === ou.dn.toLowerCase()).length +
      state.adGroups.filter((g) => g.ouDn.toLowerCase() === ou.dn.toLowerCase()).length;
    return { ...ou, objectCount: count };
  });
  res.json({ baseDn: state.baseDn, ous, source: 'simulator' });
});

app.post('/api/ad/ous', requireAuth, requireCapability('manageOus'), async (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode, role: effectiveRole } = getEffectiveRole();
    assertValid(
      !(mode === 'live' && effectiveRole === 'member'),
      'Managing Organizational Units requires running on an Active Directory Domain Controller.'
    );
    assertValid(Boolean(state.baseDn || (await inspectSystemStatus()).baseDn), 'Directory base DN is not available.');
    const name = cleanText(req.body?.name, 64);
    const parentDn = cleanText(req.body?.parentDn, 256) || state.baseDn!;
    const description = cleanText(req.body?.description, 256);

    assertValid(OU_NAME_RE.test(name), 'Invalid Organizational Unit name.');
    assertValid(DN_RE.test(parentDn), 'Invalid parent DN.');
    const dn = `OU=${name},${parentDn}`;
    assertValid(!state.ous.some((o) => o.dn.toLowerCase() === dn.toLowerCase()), `OU "${dn}" already exists.`);

    const ou: OrganizationalUnit = {
      id: `ou-${crypto.randomUUID().slice(0, 8)}`,
      dn,
      name,
      parentDn,
      description,
      builtIn: false,
      createdAt: new Date().toISOString(),
    };

    const args = ['ou', 'create', dn];
    if (description) args.push(`--description=${description}`);
    if (mode === 'live') {
      const result = await runSafeCommand('samba-tool', args);
      if (result.exitCode !== 0) {
        res.status(500).json({ error: result.stderr || 'Failed to create OU.' });
        return;
      }
    }

    state.ous.push(ou);
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'ou',
        summary: `Created Organizational Unit ${dn}`,
        command: formatCommandPreview('samba-tool', args),
        mode,
        exitCode: 0,
        durationMs: 31,
        stdout: `Added OU "${dn}".`,
      })
    );
    res.status(201).json({ ou, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.put('/api/ad/ous/:id', requireAuth, requireCapability('manageOus'), (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode } = detectActiveMode();
    const ou = state.ous.find((o) => o.id === req.params.id);
    assertValid(Boolean(ou), 'OU not found.');
    if (!ou) return;
    ou.description = cleanText(req.body?.description, 256);
    store.save();
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'ou',
        summary: `Updated description on OU ${ou.name}`,
        command: formatCommandPreview('samba-tool', ['ou', 'modify', ou.dn]),
        mode,
        exitCode: 0,
        durationMs: 22,
        stdout: `Updated ${ou.dn}.`,
      })
    );
    res.json({ ou, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.delete('/api/ad/ous/:id', requireAuth, requireCapability('manageOus'), (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode } = detectActiveMode();
    const idx = state.ous.findIndex((o) => o.id === req.params.id);
    assertValid(idx >= 0, 'OU not found.');
    const ou = state.ous[idx];
    assertValid(!ou.builtIn, 'Built-in OU cannot be deleted.');
    const hasChildOu = state.ous.some((o) => o.parentDn.toLowerCase() === ou.dn.toLowerCase());
    const hasObjects =
      state.adUsers.some((u) => u.ouDn.toLowerCase() === ou.dn.toLowerCase()) ||
      state.adGroups.some((g) => g.ouDn.toLowerCase() === ou.dn.toLowerCase());
    assertValid(!hasChildOu && !hasObjects, 'OU must be empty (no child OUs, users, or groups) before deletion.');

    state.ous.splice(idx, 1);
    store.save();
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'ou',
        summary: `Deleted Organizational Unit ${ou.dn}`,
        command: formatCommandPreview('samba-tool', ['ou', 'delete', ou.dn]),
        mode,
        exitCode: 0,
        durationMs: 26,
        stdout: `Deleted OU "${ou.dn}".`,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

// UI Access Control (AD group -> web console RBAC)
app.get('/api/access-rules', requireAuth, async (_req, res) => {
  const system = await inspectSystemStatus();
  ensureDefaultDomainAdminsRule(system.role, system.baseDn);
  res.json({ rules: store.get().accessRules });
});

app.post('/api/access-rules', requireAuth, requireCapability('manageAccessControl'), (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode } = detectActiveMode();
    const groupName = cleanText(req.body?.groupName, 64);
    assertValid(GROUP_NAME_RE.test(groupName), 'Enter a valid AD group name.');
    assertValid(
      !state.accessRules.some((r) => r.groupName.toLowerCase() === groupName.toLowerCase()),
      `An access rule for "${groupName}" already exists.`
    );
    const role = (
      ['admin', 'operator', 'readonly'].includes(req.body?.role) ? req.body.role : 'operator'
    ) as 'admin' | 'operator' | 'readonly';
    const isDomainAdmins = groupName.toLowerCase() === 'domain admins';
    const preset = isDomainAdmins && role === 'admin' ? makeRootCapabilities() : makePresetCapabilities(role);
    const customCaps = req.body?.capabilities || {};
    const capabilities: CapabilitySet = {
      manageShares: typeof customCaps.manageShares === 'boolean' ? customCaps.manageShares : preset.manageShares,
      manageUsers: typeof customCaps.manageUsers === 'boolean' ? customCaps.manageUsers : preset.manageUsers,
      manageGroups: typeof customCaps.manageGroups === 'boolean' ? customCaps.manageGroups : preset.manageGroups,
      manageOus: typeof customCaps.manageOus === 'boolean' ? customCaps.manageOus : preset.manageOus,
      editConfig: typeof customCaps.editConfig === 'boolean' ? customCaps.editConfig : preset.editConfig,
      manageDomain: typeof customCaps.manageDomain === 'boolean' ? customCaps.manageDomain : preset.manageDomain,
      manageSessions:
        typeof customCaps.manageSessions === 'boolean' ? customCaps.manageSessions : preset.manageSessions,
      viewAudit: typeof customCaps.viewAudit === 'boolean' ? customCaps.viewAudit : preset.viewAudit,
      manageAccessControl:
        typeof customCaps.manageAccessControl === 'boolean'
          ? customCaps.manageAccessControl
          : preset.manageAccessControl,
    };

    const matchedGroup = state.adGroups.find((g) => g.samAccountName.toLowerCase() === groupName.toLowerCase());
    const rule: UiAccessRule = {
      id: `rbac-${crypto.randomUUID().slice(0, 8)}`,
      groupName,
      groupDn: matchedGroup?.dn || null,
      role,
      capabilities,
      description: cleanText(req.body?.description, 256),
      enabled: req.body?.enabled !== false,
      createdBy: req.auth!.username,
      updatedAt: new Date().toISOString(),
    };
    state.accessRules.push(rule);
    if (isDomainAdmins) state.domainAdminsRuleInitialized = true;
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'rbac',
        summary: `Granted ${role} UI login access to AD group "${groupName}"`,
        command: formatCommandPreview('samba-console', ['rbac', 'allow', groupName, `--role=${role}`]),
        mode,
        exitCode: 0,
        durationMs: 14,
        stdout: `Saved AD group login policy for "${groupName}".`,
      })
    );
    res.status(201).json({ rule, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.put('/api/access-rules/:id', requireAuth, requireCapability('manageAccessControl'), (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode } = detectActiveMode();
    const rule = state.accessRules.find((r) => r.id === req.params.id);
    assertValid(Boolean(rule), 'Access rule not found.');
    if (!rule) return;

    if (['admin', 'operator', 'readonly'].includes(req.body?.role)) {
      rule.role = req.body.role;
    }
    if ('description' in req.body) rule.description = cleanText(req.body.description, 256);
    if (typeof req.body?.enabled === 'boolean') rule.enabled = req.body.enabled;
    if (req.body?.capabilities && typeof req.body.capabilities === 'object') {
      const c = req.body.capabilities;
      rule.capabilities = {
        manageShares: Boolean(c.manageShares),
        manageUsers: Boolean(c.manageUsers),
        manageGroups: Boolean(c.manageGroups),
        manageOus: Boolean(c.manageOus),
        editConfig: Boolean(c.editConfig),
        manageDomain: Boolean(c.manageDomain),
        manageSessions: Boolean(c.manageSessions),
        viewAudit: Boolean(c.viewAudit),
        manageAccessControl: Boolean(c.manageAccessControl),
      };
    }
    rule.updatedAt = new Date().toISOString();
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'rbac',
        summary: `Updated UI access policy for AD group "${rule.groupName}"`,
        command: formatCommandPreview('samba-console', ['rbac', 'update', rule.groupName, `--role=${rule.role}`]),
        mode,
        exitCode: 0,
        durationMs: 12,
        stdout: `Updated policy (${rule.enabled ? 'enabled' : 'disabled'}).`,
      })
    );
    res.json({ rule, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.delete('/api/access-rules/:id', requireAuth, requireCapability('manageAccessControl'), (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode } = detectActiveMode();
    const idx = state.accessRules.findIndex((r) => r.id === req.params.id);
    assertValid(idx >= 0, 'Access rule not found.');
    const removed = state.accessRules[idx];
    state.accessRules.splice(idx, 1);
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'rbac',
        summary: `Revoked UI login access from AD group "${removed.groupName}"`,
        command: formatCommandPreview('samba-console', ['rbac', 'revoke', removed.groupName]),
        mode,
        exitCode: 0,
        durationMs: 11,
        stdout: `Removed access rule for "${removed.groupName}".`,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

// smb.conf Live Viewer & Syntax Validator
app.get('/api/config/manpage', requireAuth, async (req, res) => {
  try {
    const payload = await getManpageCatalogPayload();
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'private, max-age=3600');
    res.setHeader('Vary', 'Accept-Encoding');
    const acceptsGzip = String(req.headers['accept-encoding'] || '').includes('gzip');
    if (acceptsGzip) {
      res.setHeader('Content-Encoding', 'gzip');
      res.setHeader('Content-Length', String(payload.gzip.length));
      res.end(payload.gzip);
      return;
    }
    res.setHeader('Content-Length', String(payload.json.length));
    res.end(payload.json);
  } catch (err) {
    sendError(res, err, 502);
  }
});

app.post('/api/config/manpage/refresh', requireAuth, requireCapability('editConfig'), async (req: AuthedRequest, res) => {
  try {
    const catalog = await refreshManpageCatalog();
    store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'config',
        summary: `Refreshed smb.conf(5) manpage catalog (${catalog.count} options)`,
        command: `curl -fsSL ${catalog.sourceUrl}`,
        mode: detectActiveMode().mode,
        exitCode: 0,
        durationMs: 0,
        stdout: `Parsed ${catalog.count} options from ${catalog.sourceUrl}.`,
      })
    );
    res.json(catalog);
  } catch (err) {
    sendError(res, err, 502);
  }
});

app.get('/api/config', requireAuth, async (_req, res) => {
  const raw = getActiveSmbConf();
  const { mode } = detectActiveMode();
  const validation = mode === 'live' ? await validateWithLiveTestparm(raw) : validateSmbConfLocally(raw);
  res.json({
    path: SMB_CONF_PATH,
    raw,
    validation,
  });
});

app.post('/api/config/validate', requireAuth, async (req, res) => {
  try {
    const raw = String(req.body?.raw || '');
    const { mode } = detectActiveMode();
    const validation = mode === 'live' ? await validateWithLiveTestparm(raw) : validateSmbConfLocally(raw);
    res.json(validation);
  } catch (err) {
    sendError(res, err);
  }
});

app.put('/api/config', requireAuth, requireCapability('editConfig'), async (req: AuthedRequest, res) => {
  try {
    const raw = String(req.body?.raw || '');
    assertValid(raw.trim().length > 0, 'smb.conf cannot be empty.');
    const { mode } = detectActiveMode();
    const validation = mode === 'live' ? await validateWithLiveTestparm(raw) : validateSmbConfLocally(raw);
    assertValid(validation.valid, validation.issues.find((i) => i.level === 'error')?.message || 'Configuration failed testparm validation.');

    writeSmbConfSafely(raw.endsWith('\n') ? raw : `${raw}\n`);
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'config',
        summary: `Validated and saved ${SMB_CONF_PATH}`,
        command: `testparm -s ${SMB_CONF_PATH} && install -m 0644 smb.conf ${SMB_CONF_PATH}`,
        mode,
        exitCode: 0,
        durationMs: 49,
        stdout: `Configuration valid. Detected role: ${validation.role}.`,
      })
    );
    res.json({ ok: true, validation, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/config/reload', requireAuth, requireCapability('editConfig'), async (req: AuthedRequest, res) => {
  const { mode, role } = getEffectiveRole();
  const cmdArgs = role === 'ad_dc' ? ['reload', 'samba-ad-dc'] : ['reload', 'smbd', 'winbind'];
  if (mode === 'live') {
    const result = await runSafeCommand('systemctl', cmdArgs);
    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'config',
        summary: result.exitCode === 0 ? 'Reloaded Samba services' : 'Failed to reload Samba services',
        command: result.command,
        mode,
        exitCode: result.exitCode,
        durationMs: result.durationMs,
        stdout: result.stdout,
        stderr: result.stderr,
      })
    );
    res.status(result.exitCode === 0 ? 200 : 500).json({ ok: result.exitCode === 0, audit });
    return;
  }
  const audit = store.appendAudit(
    createAuditEntry({
      actor: req.auth!.username,
      actorType: req.auth!.accountType,
      category: 'config',
      summary: 'Reloaded Samba daemon configuration',
      command: `smbcontrol all reload-config`,
      mode,
      exitCode: 0,
      durationMs: 37,
      stdout: 'Config reload signal dispatched to active SMB workers.',
    })
  );
  res.json({ ok: true, audit });
});

// Active SMB Sessions & Open File Locks
app.get('/api/sessions', requireAuth, async (_req, res) => {
  const { mode, binaries } = detectActiveMode();
  if (mode === 'live' && binaries.smbstatus) {
    const live = await readLiveSmbSessions();
    res.json({ ...live, command: 'smbstatus -b --numeric && smbstatus -L' });
    return;
  }
  const state = store.get();
  res.json({
    sessions: state.sessions,
    locks: state.locks,
    command: 'smbstatus -b --numeric && smbstatus -L',
  });
});

app.delete('/api/sessions/:pid', requireAuth, requireCapability('manageSessions'), async (req: AuthedRequest, res) => {
  try {
    const pid = Number(req.params.pid);
    assertValid(Number.isInteger(pid) && pid > 0, 'Invalid session PID.');
    const { mode } = detectActiveMode();
    if (mode === 'live') {
      const result = await runSafeCommand('smbcontrol', [String(pid), 'close-share']);
      const audit = store.appendAudit(
        createAuditEntry({
          actor: req.auth!.username,
          actorType: req.auth!.accountType,
          category: 'session',
          summary: `Closed SMB client session PID ${pid}`,
          command: result.command,
          mode,
          exitCode: result.exitCode,
          durationMs: result.durationMs,
          stdout: result.stdout,
          stderr: result.stderr,
        })
      );
      res.json({ ok: result.exitCode === 0, audit });
      return;
    }

    const state = store.get();
    state.sessions = state.sessions.filter((s) => s.pid !== pid);
    state.locks = state.locks.filter((l) => l.pid !== pid);
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'session',
        summary: `Disconnected SMB session PID ${pid} and released its locks`,
        command: `smbcontrol ${pid} close-share`,
        mode,
        exitCode: 0,
        durationMs: 26,
        stdout: `Session ${pid} terminated cleanly.`,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.delete('/api/locks/:id', requireAuth, requireCapability('manageSessions'), (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const { mode } = detectActiveMode();
    const lock = state.locks.find((l) => l.id === req.params.id);
    assertValid(Boolean(lock), 'Open file lock not found.');
    if (!lock) return;
    state.locks = state.locks.filter((l) => l.id !== req.params.id);
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'session',
        summary: `Released file lock on [${lock.share}] ${lock.filePath}`,
        command: formatCommandPreview('smbcontrol', [String(lock.pid), 'close-denied-share', lock.share]),
        mode,
        exitCode: 0,
        durationMs: 21,
        stdout: `Lock released for PID ${lock.pid}.`,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

// Audit Log
app.get('/api/audit', requireAuth, requireCapability('viewAudit'), (req, res) => {
  const query = parseListQuery(req);
  const category = typeof req.query.category === 'string' ? req.query.category.trim() : '';
  const allEntries = store.get().auditLog;
  const scoped =
    category && category !== 'all'
      ? allEntries.filter((entry) => entry.category === category)
      : allEntries;
  const paged = applyListQuery(
    scoped,
    query,
    (e) => `${e.timestamp} ${e.actor} ${e.actorType} ${e.category} ${e.summary} ${e.command} ${e.mode}`,
    (e, key) => {
      switch (key) {
        case 'timestamp': return new Date(e.timestamp).getTime();
        case 'actor': return e.actor;
        case 'category': return e.category;
        case 'summary': return e.summary;
        case 'mode': return e.mode;
        case 'exitCode': return e.exitCode;
        default: return new Date(e.timestamp).getTime();
      }
    }
  );
  res.json({
    entries: paged.items,
    total: paged.total,
    offset: paged.offset,
    limit: paged.limit,
    hasMore: paged.hasMore,
  });
});

// Network Access Rules (read-only view of CIDR allowlists & trusted proxies)
app.get('/api/settings/network', requireAuth, (req: AuthedRequest, res) => {
  res.json(networkGuard.getStatus(req));
});

// Helper: Require AD DC role and policy management permissions
function requirePolicyAccess(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.auth) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (req.auth.role === 'root' || req.auth.capabilities.manageDomain || req.auth.capabilities.editConfig) {
    next();
    return;
  }
  res.status(403).json({ error: 'You do not have permission to manage Group Policy templates.' });
}

async function downloadMicrosoftMsi(initialUrl: string, destPath: string): Promise<{ finalUrl: string; sizeBytes: number }> {
  const MAX_BYTES = 250 * 1024 * 1024;
  let currentUrl = initialUrl;

  for (let hop = 0; hop < 4; hop++) {
    const check = await validateMicrosoftAdmxUrl(currentUrl);
    if (!check.ok || !check.url) {
      throw new Error(check.error || 'Invalid ADMX download URL.');
    }
    const targetUrl = check.url;
    const response = await fetch(targetUrl.toString(), {
      method: 'GET',
      redirect: 'manual',
      signal: AbortSignal.timeout(60_000),
      headers: { 'User-Agent': 'Samba-AD-Console/1.0' },
    });

    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const loc = response.headers.get('location');
      if (!loc) throw new Error('Redirect response missing Location header.');
      currentUrl = new URL(loc, targetUrl).toString();
      continue;
    }

    if (!response.ok) {
      throw new Error(`Microsoft download server returned HTTP ${response.status}.`);
    }

    const contentLength = Number(response.headers.get('content-length') || '0');
    if (contentLength > MAX_BYTES) {
      throw new Error('Downloaded MSI exceeds the 250 MB safety limit.');
    }

    if (!response.body) {
      throw new Error('Empty download body received from server.');
    }

    const fileStream = fs.createWriteStream(destPath, { mode: 0o600 });
    const reader = response.body.getReader();
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_BYTES) {
          fileStream.destroy();
          if (fs.existsSync(destPath)) fs.unlinkSync(destPath);
          throw new Error('Downloaded MSI exceeded the 250 MB safety limit.');
        }
        await new Promise<void>((resolve, reject) => {
          fileStream.write(value, (err) => (err ? reject(err) : resolve()));
        });
      }
      await new Promise<void>((resolve, reject) => {
        fileStream.end((err?: Error | null) => (err ? reject(err) : resolve()));
      });
    } catch (err) {
      fileStream.destroy();
      throw err;
    }
    return { finalUrl: targetUrl.toString(), sizeBytes: total };
  }

  throw new Error('Too many redirects while fetching ADMX template package.');
}

// ADMX Policy Template Import & Backup/Restore (AD DC only)
app.get('/api/policy/admx/history', requireAuth, async (_req, res) => {
  try {
    const system = await inspectSystemStatus();
    const state = store.get();
    if (system.mode === 'simulator' && system.role === 'ad_dc') {
      store.ensureSimulatorPolicySeed();
    }
    const targetDir = resolveLiveAdmxTargetDir(system.realm);
    let existingCount = 0;
    if (system.mode === 'live') {
      if (fs.existsSync(targetDir)) {
        existingCount = collectAdmxFiles(targetDir).length;
      }
    } else {
      existingCount = Object.keys(state.simPolicyDefs || {}).length;
    }
    res.json({
      role: system.role,
      mode: system.mode,
      realm: system.realm,
      targetDir,
      existingCount,
      allowedHosts: ALLOWED_ADMX_HOSTS,
      extractorAvailable: system.mode === 'simulator' || resolveBinary('msiextract') !== null || resolveBinary('7z') !== null,
      backups: state.admxBackups,
    });
  } catch (err) {
    sendError(res, err, 500);
  }
});

// ---------- Group Policy Object (GPO) Management ----------
const GPO_GUID_RE = /^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$/;
const WELL_KNOWN_GPO_PRINCIPALS = [
  'Authenticated Users',
  'Domain Admins',
  'Domain Computers',
  'Domain Controllers',
  'Domain Users',
  'Enterprise Admins',
  'Everyone',
  'Group Policy Creator Owners',
  'SYSTEM',
];
const VALID_GPO_STATUSES = new Set<GpoStatusMode>([
  'enabled',
  'user_disabled',
  'computer_disabled',
  'all_disabled',
]);
const VALID_GPO_PERMISSIONS = new Set<GpoSecurityPermission>([
  'apply_group_policy',
  'read',
  'edit',
  'edit_delete',
  'deny_apply',
]);

function stripLdifControlChars(raw: unknown, maxLen = 256): string {
  return String(raw ?? '').replace(/[\r\n\0]+/g, ' ').trim().slice(0, maxLen);
}

function requireGpoManage(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (!req.auth) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (
    req.auth.role === 'root' ||
    req.auth.capabilities.manageDomain ||
    req.auth.capabilities.manageOus ||
    req.auth.capabilities.editConfig
  ) {
    next();
    return;
  }
  res.status(403).json({ error: 'You do not have permission to modify Group Policy Objects.' });
}

function buildSimulatorContainers(state: ReturnType<StateStore['get']>): GpoContainerLinks[] {
  const realmLower = (state.realm || 'corp.example.com').toLowerCase();
  const baseDn = state.baseDn || realmToBaseDn(realmLower);
  const blockedSet = new Set((state.simGpoBlockedContainers || []).map((dn) => dn.toLowerCase()));
  const gpos = state.simGpos || [];

  const containers: GpoContainerLinks[] = [
    {
      containerDn: baseDn,
      containerName: realmLower,
      isDomainRoot: true,
      blockInheritance: blockedSet.has(baseDn.toLowerCase()),
      links: [],
    },
  ];
  const seenDns = new Set<string>([baseDn.toLowerCase()]);

  for (const ou of state.ous) {
    const key = ou.dn.toLowerCase();
    if (seenDns.has(key)) continue;
    seenDns.add(key);
    containers.push({
      containerDn: ou.dn,
      containerName: ou.name,
      isDomainRoot: false,
      blockInheritance: blockedSet.has(key),
      links: [],
    });
  }

  for (const c of containers) {
    const collected: GpoContainerLinks['links'] = [];
    for (const gpo of gpos) {
      const link = gpo.links.find((l) => l.containerDn.toLowerCase() === c.containerDn.toLowerCase());
      if (link) {
        collected.push({
          gpoId: gpo.id,
          gpoDisplayName: gpo.displayName,
          enforced: link.enforced,
          enabled: link.enabled,
          order: link.order,
        });
      }
    }
    collected.sort((a, b) => a.order - b.order);
    // Normalize sequential order numbers
    collected.forEach((item, idx) => {
      item.order = idx + 1;
      const gpo = gpos.find((g) => g.id === item.gpoId);
      const gpoLink = gpo?.links.find((l) => l.containerDn.toLowerCase() === c.containerDn.toLowerCase());
      if (gpoLink) gpoLink.order = item.order;
    });
    c.links = collected;
  }

  containers.sort((a, b) => {
    if (a.isDomainRoot !== b.isDomainRoot) return a.isDomainRoot ? -1 : 1;
    return a.containerName.localeCompare(b.containerName, undefined, { numeric: true, sensitivity: 'base' });
  });
  return containers;
}

function getSimContainerDisplayName(state: ReturnType<StateStore['get']>, containerDn: string): { name: string; isDomainRoot: boolean } {
  const realmLower = (state.realm || 'corp.example.com').toLowerCase();
  const baseDn = state.baseDn || realmToBaseDn(realmLower);
  if (containerDn.toLowerCase() === baseDn.toLowerCase()) {
    return { name: realmLower, isDomainRoot: true };
  }
  const ou = state.ous.find((o) => o.dn.toLowerCase() === containerDn.toLowerCase());
  if (ou) return { name: ou.name, isDomainRoot: false };
  const first = containerDn.split(',')[0] || containerDn;
  return { name: first.replace(/^(OU|CN)=/i, ''), isDomainRoot: false };
}

function normalizeSimContainerOrders(state: ReturnType<StateStore['get']>, containerDn: string): void {
  const key = containerDn.toLowerCase();
  const refs: Array<{ order: number; gpoId: string }> = [];
  for (const gpo of state.simGpos || []) {
    const lk = gpo.links.find((l) => l.containerDn.toLowerCase() === key);
    if (lk) refs.push({ order: lk.order, gpoId: gpo.id });
  }
  refs.sort((a, b) => a.order - b.order);
  refs.forEach((r, idx) => {
    const gpo = (state.simGpos || []).find((g) => g.id === r.gpoId);
    const lk = gpo?.links.find((l) => l.containerDn.toLowerCase() === key);
    if (lk) lk.order = idx + 1;
  });
}

function buildGpoPrincipalsList(groups: Array<{ samAccountName: string }>, users: Array<{ samAccountName: string }>): Array<{
  name: string;
  type: 'well_known' | 'group' | 'user';
}> {
  const map = new Map<string, { name: string; type: 'well_known' | 'group' | 'user' }>();
  for (const name of WELL_KNOWN_GPO_PRINCIPALS) {
    map.set(name.toLowerCase(), { name, type: 'well_known' });
  }
  for (const g of groups) {
    if (!g.samAccountName) continue;
    const key = g.samAccountName.toLowerCase();
    if (!map.has(key)) map.set(key, { name: g.samAccountName, type: 'group' });
  }
  for (const u of users) {
    if (!u.samAccountName) continue;
    const key = u.samAccountName.toLowerCase();
    if (!map.has(key)) map.set(key, { name: u.samAccountName, type: 'user' });
  }
  return Array.from(map.values()).sort((a, b) =>
    a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' })
  );
}

function getSessionSmbCredential(req: AuthedRequest, system: SystemStatus): SmbSysvolCredential | undefined {
  const token = req.authToken;
  if (!token) return undefined;
  const rec = sessions.get(token);
  if (!rec || rec.user.accountType !== 'ad' || !rec.adCredential) return undefined;
  const dec = decryptEphemeralAdCredential(rec.adCredential);
  if (!dec || !dec.principal || !dec.password) return undefined;
  return {
    username: dec.principal,
    password: dec.password,
    workgroup: system.workgroup || undefined,
  };
}

function getRemoteAdmxCacheDir(realm: string | null): string {
  const realmLower = (realm || 'domain.local').toLowerCase().replace(/[^a-z0-9._-]/g, '');
  const preferred = path.join('/var/lib/samba-console/sysvol-cache', realmLower || 'domain.local', 'Policies', 'PolicyDefinitions');
  try {
    fs.mkdirSync(preferred, { recursive: true, mode: 0o700 });
    return preferred;
  } catch {
    return path.join(os.tmpdir(), 'samba-console-sysvol-cache', realmLower || 'domain.local', 'Policies', 'PolicyDefinitions');
  }
}

app.get('/api/ad/gpos', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    if (system.role !== 'ad_dc' && system.role !== 'member') {
      res.status(409).json({
        error: 'Group Policy management is available on an Active Directory Domain Controller or domain-joined member server.',
      });
      return;
    }

    if (system.mode === 'live') {
      const ctx = {
        role: system.role,
        realm: system.realm,
        workgroup: system.workgroup,
        baseDn: system.baseDn,
      };
      if (system.role === 'ad_dc') {
        const [{ gpos, containers }, liveGroups, liveUsers] = await Promise.all([
          readLiveGpos(ctx),
          readLiveAdGroups(ctx),
          readLiveAdUsers(ctx),
        ]);
        res.json({
          role: system.role,
          mode: system.mode,
          realm: system.realm,
          baseDn: system.baseDn,
          gpos,
          containers,
          principals: buildGpoPrincipalsList(liveGroups, liveUsers),
          source: 'ldbsearch',
          sysvolOnly: false,
          dcHost: system.hostname,
        });
        return;
      }

      // Member server SYSVOL-only mode (supports Windows Domain Controllers without a console API)
      const cred = getSessionSmbCredential(req, system);
      const [remote, liveGroups, liveUsers] = await Promise.all([
        readRemoteSysvolGpos(ctx, { targetDc: system.targetDc, cred }),
        readLiveAdGroups(ctx).catch(() => []),
        readLiveAdUsers(ctx).catch(() => []),
      ]);
      res.json({
        role: system.role,
        mode: system.mode,
        realm: system.realm,
        baseDn: system.baseDn,
        gpos: remote.gpos,
        containers: remote.containers,
        principals: buildGpoPrincipalsList(liveGroups, liveUsers),
        source: remote.discoverySource === 'ldap+sysvol' ? 'sysvol-remote-ldap' : 'sysvol-remote',
        sysvolOnly: true,
        dcHost: remote.dcHost,
        warnings: remote.warnings,
      });
      return;
    }

    const state = store.get();
    store.ensureSimulatorGpoSeed();
    const gpos = [...(state.simGpos || [])].sort((a, b) =>
      a.displayName.localeCompare(b.displayName, undefined, { numeric: true, sensitivity: 'base' })
    );
    const containers = buildSimulatorContainers(state);
    const isMember = system.role === 'member';
    res.json({
      role: system.role,
      mode: system.mode,
      realm: system.realm,
      baseDn: state.baseDn || system.baseDn,
      gpos,
      containers,
      principals: buildGpoPrincipalsList(state.adGroups, state.adUsers),
      source: isMember ? 'sysvol-remote' : 'simulator',
      sysvolOnly: isMember,
      dcHost: isMember ? state.targetDc || `dc01.${(system.realm || 'corp.example.com').toLowerCase()}` : system.hostname,
    });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.post('/api/ad/gpos', requireAuth, requireGpoManage, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(system.role === 'ad_dc', 'Creating Group Policy Objects requires an Active Directory Domain Controller.');
    const displayName = stripLdifControlChars(req.body?.displayName, 128);
    const description = stripLdifControlChars(req.body?.description, 256);
    const wmiFilter = stripLdifControlChars(req.body?.wmiFilter, 256);
    const rawStatus = cleanText(req.body?.status, 32) || 'enabled';
    const status = (VALID_GPO_STATUSES.has(rawStatus as GpoStatusMode) ? rawStatus : 'enabled') as GpoStatusMode;
    const linkContainerDn = cleanText(req.body?.linkContainerDn, 256);
    const enforced = Boolean(req.body?.enforced);
    const linkEnabled = req.body?.linkEnabled !== false;

    assertValid(displayName.length >= 2, 'GPO display name must be at least 2 characters.');
    if (linkContainerDn) {
      assertValid(DN_RE.test(linkContainerDn), 'Invalid target container DN.');
    }

    const baseDn = system.baseDn || store.get().baseDn || '';
    const realmLower = (system.realm || 'corp.example.com').toLowerCase();
    const flags = gpoStatusToFlags(status);
    let createdGuid = '';
    let commandUsed = `samba-tool gpo create "${displayName}"`;

    if (system.mode === 'live') {
      const createRes = await runSafeCommand('samba-tool', ['gpo', 'create', displayName], { timeoutMs: 20000 });
      commandUsed = createRes.command;
      if (createRes.exitCode !== 0) {
        res.status(500).json({ error: createRes.stderr || 'Failed to create Group Policy Object.' });
        return;
      }
      const guidMatch = `${createRes.stdout}\n${createRes.stderr}`.match(/\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}/);
      createdGuid = guidMatch ? guidMatch[0].toUpperCase() : '';
      if (createdGuid) {
        const gpoDn = `CN=${createdGuid},CN=Policies,CN=System,${baseDn}`;
        if (description || flags !== 0 || wmiFilter) {
          await updateLiveGpoAttributes(gpoDn, {
            description: description || undefined,
            flags: flags !== 0 ? flags : undefined,
            wmiFilter: wmiFilter || undefined,
          });
        }
        if (linkContainerDn) {
          const existingLinks = await readLiveContainerGpLinks(linkContainerDn);
          const nextLinks = [
            { gpoGuid: createdGuid, enforced, enabled: linkEnabled },
            ...existingLinks.filter((l) => l.gpoGuid !== createdGuid).map((l) => ({
              gpoGuid: l.gpoGuid,
              enforced: l.enforced,
              enabled: l.enabled,
            })),
          ];
          await writeLiveContainerGpLinks(linkContainerDn, nextLinks, baseDn);
        }
      }
    } else {
      const state = store.get();
      store.ensureSimulatorGpoSeed();
      if (!state.simGpos) state.simGpos = [];
      assertValid(
        !state.simGpos.some((g) => g.displayName.toLowerCase() === displayName.toLowerCase()),
        `A GPO named "${displayName}" already exists.`
      );
      createdGuid = `{${crypto.randomUUID().toUpperCase()}}`;
      const nowIso = new Date().toISOString();
      const links: GpoObject['links'] = [];
      if (linkContainerDn) {
        const info = getSimContainerDisplayName(state, linkContainerDn);
        links.push({
          containerDn: linkContainerDn,
          containerName: info.name,
          isDomainRoot: info.isDomainRoot,
          enforced,
          enabled: linkEnabled,
          order: 1,
        });
        for (const existingGpo of state.simGpos) {
          const lk = existingGpo.links.find((l) => l.containerDn.toLowerCase() === linkContainerDn.toLowerCase());
          if (lk) lk.order += 1;
        }
      }
      const newGpo: GpoObject = {
        id: createdGuid,
        dn: `CN=${createdGuid},CN=Policies,CN=System,${baseDn}`,
        displayName,
        description,
        status,
        flags,
        userVersion: 0,
        computerVersion: 0,
        gpcFileSysPath: `\\\\${realmLower}\\SysVol\\${realmLower}\\Policies\\${createdGuid}`,
        wmiFilter,
        createdAt: nowIso,
        modifiedAt: nowIso,
        builtIn: false,
        links,
        security: [
          { id: `ace-${createdGuid}-da`, principal: 'Domain Admins', principalType: 'group', permission: 'edit_delete', inherited: false },
          { id: `ace-${createdGuid}-ea`, principal: 'Enterprise Admins', principalType: 'group', permission: 'edit_delete', inherited: false },
          { id: `ace-${createdGuid}-sys`, principal: 'SYSTEM', principalType: 'well_known', permission: 'edit_delete', inherited: false },
          { id: `ace-${createdGuid}-au`, principal: 'Authenticated Users', principalType: 'well_known', permission: 'apply_group_policy', inherited: false },
        ],
      };
      state.simGpos.push(newGpo);
      store.save();
    }

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'gpo',
        summary: `Created GPO "${displayName}" (${createdGuid || 'pending GUID'})${linkContainerDn ? ` and linked to ${linkContainerDn}` : ''}`,
        command: commandUsed,
        mode: system.mode,
        exitCode: 0,
        durationMs: 140,
      })
    );
    res.status(201).json({ id: createdGuid, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.patch('/api/ad/gpos/:gpoId', requireAuth, requireGpoManage, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(system.role === 'ad_dc', 'Editing Group Policy Objects requires an Active Directory Domain Controller.');
    const gpoId = cleanText(req.params.gpoId, 64).toUpperCase();
    assertValid(GPO_GUID_RE.test(gpoId), 'Invalid GPO GUID.');

    const updates: { displayName?: string; description?: string; flags?: number; status?: GpoStatusMode; wmiFilter?: string } = {};
    if (req.body?.displayName !== undefined) {
      const name = stripLdifControlChars(req.body.displayName, 128);
      assertValid(name.length >= 2, 'GPO display name must be at least 2 characters.');
      updates.displayName = name;
    }
    if (req.body?.description !== undefined) {
      updates.description = stripLdifControlChars(req.body.description, 256);
    }
    if (req.body?.wmiFilter !== undefined) {
      updates.wmiFilter = stripLdifControlChars(req.body.wmiFilter, 256);
    }
    if (req.body?.status !== undefined) {
      const rawStatus = cleanText(req.body.status, 32) as GpoStatusMode;
      assertValid(VALID_GPO_STATUSES.has(rawStatus), 'Invalid GPO status.');
      updates.status = rawStatus;
      updates.flags = gpoStatusToFlags(rawStatus);
    }

    const baseDn = system.baseDn || store.get().baseDn || '';
    const gpoDn = `CN=${gpoId},CN=Policies,CN=System,${baseDn}`;
    let commandUsed = `ldbmodify -H /var/lib/samba/private/sam.ldb (${gpoId})`;

    if (system.mode === 'live') {
      const modRes = await updateLiveGpoAttributes(gpoDn, {
        displayName: updates.displayName,
        description: updates.description,
        flags: updates.flags,
        wmiFilter: updates.wmiFilter,
      });
      commandUsed = modRes.command;
      if (modRes.exitCode !== 0) {
        res.status(500).json({ error: modRes.stderr || 'Failed to update GPO attributes.' });
        return;
      }
    } else {
      const state = store.get();
      store.ensureSimulatorGpoSeed();
      const gpo = (state.simGpos || []).find((g) => g.id.toUpperCase() === gpoId);
      assertValid(Boolean(gpo), 'Group Policy Object not found.');
      if (!gpo) return;
      if (updates.displayName !== undefined) gpo.displayName = updates.displayName;
      if (updates.description !== undefined) gpo.description = updates.description;
      if (updates.wmiFilter !== undefined) gpo.wmiFilter = updates.wmiFilter;
      if (updates.status !== undefined) {
        gpo.status = updates.status;
        gpo.flags = gpoStatusToFlags(updates.status);
      }
      gpo.modifiedAt = new Date().toISOString();
      store.save();
    }

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'gpo',
        summary: `Updated GPO ${updates.displayName || gpoId}`,
        command: commandUsed,
        mode: system.mode,
        exitCode: 0,
        durationMs: 95,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.delete('/api/ad/gpos/:gpoId', requireAuth, requireGpoManage, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(system.role === 'ad_dc', 'Deleting Group Policy Objects requires an Active Directory Domain Controller.');
    const gpoId = cleanText(req.params.gpoId, 64).toUpperCase();
    assertValid(GPO_GUID_RE.test(gpoId), 'Invalid GPO GUID.');
    const isBuiltIn =
      gpoId === '{31B2F340-016D-11D2-945F-00C04FB984F9}' ||
      gpoId === '{6AC1786C-016F-11D2-945F-00C04FB984F9}';
    assertValid(!isBuiltIn, 'Default Domain Policy and Default Domain Controllers Policy cannot be deleted.');

    let label = gpoId;
    let commandUsed = `samba-tool gpo del ${gpoId}`;

    if (system.mode === 'live') {
      const delRes = await runSafeCommand('samba-tool', ['gpo', 'del', gpoId], { timeoutMs: 20000 });
      commandUsed = delRes.command;
      if (delRes.exitCode !== 0) {
        res.status(500).json({ error: delRes.stderr || 'Failed to delete GPO.' });
        return;
      }
    } else {
      const state = store.get();
      store.ensureSimulatorGpoSeed();
      const target = (state.simGpos || []).find((g) => g.id.toUpperCase() === gpoId);
      assertValid(Boolean(target), 'Group Policy Object not found.');
      if (!target) return;
      label = `${target.displayName} (${gpoId})`;
      const affectedContainers = target.links.map((l) => l.containerDn);
      state.simGpos = (state.simGpos || []).filter((g) => g.id.toUpperCase() !== gpoId);
      for (const cDn of affectedContainers) {
        normalizeSimContainerOrders(state, cDn);
      }
      store.save();
    }

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'gpo',
        summary: `Deleted GPO ${label}`,
        command: commandUsed,
        mode: system.mode,
        exitCode: 0,
        durationMs: 120,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/ad/gpos/:gpoId/links', requireAuth, requireGpoManage, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(system.role === 'ad_dc', 'Linking GPOs requires an Active Directory Domain Controller.');
    const gpoId = cleanText(req.params.gpoId, 64).toUpperCase();
    const containerDn = cleanText(req.body?.containerDn, 256);
    const enforced = Boolean(req.body?.enforced);
    const enabled = req.body?.enabled !== false;

    assertValid(GPO_GUID_RE.test(gpoId), 'Invalid GPO GUID.');
    assertValid(DN_RE.test(containerDn), 'Invalid container DN.');

    const baseDn = system.baseDn || store.get().baseDn || '';
    let commandUsed = `ldbmodify gPLink on ${containerDn}`;

    if (system.mode === 'live') {
      const existing = await readLiveContainerGpLinks(containerDn);
      const next = [
        { gpoGuid: gpoId, enforced, enabled },
        ...existing
          .filter((l) => l.gpoGuid !== gpoId)
          .map((l) => ({ gpoGuid: l.gpoGuid, enforced: l.enforced, enabled: l.enabled })),
      ];
      const modRes = await writeLiveContainerGpLinks(containerDn, next, baseDn);
      commandUsed = modRes.command;
      if (modRes.exitCode !== 0) {
        res.status(500).json({ error: modRes.stderr || 'Failed to link GPO to container.' });
        return;
      }
    } else {
      const state = store.get();
      store.ensureSimulatorGpoSeed();
      const gpo = (state.simGpos || []).find((g) => g.id.toUpperCase() === gpoId);
      assertValid(Boolean(gpo), 'Group Policy Object not found.');
      if (!gpo) return;
      const existing = gpo.links.find((l) => l.containerDn.toLowerCase() === containerDn.toLowerCase());
      if (existing) {
        existing.enforced = enforced;
        existing.enabled = enabled;
      } else {
        const info = getSimContainerDisplayName(state, containerDn);
        const maxOrder = (state.simGpos || []).reduce((max, g) => {
          const match = g.links.find((l) => l.containerDn.toLowerCase() === containerDn.toLowerCase());
          return match ? Math.max(max, match.order) : max;
        }, 0);
        gpo.links.push({
          containerDn,
          containerName: info.name,
          isDomainRoot: info.isDomainRoot,
          enforced,
          enabled,
          order: maxOrder + 1,
        });
      }
      gpo.modifiedAt = new Date().toISOString();
      normalizeSimContainerOrders(state, containerDn);
      store.save();
    }

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'gpo',
        summary: `Linked GPO ${gpoId} to ${containerDn} (enforced=${enforced}, enabled=${enabled})`,
        command: commandUsed,
        mode: system.mode,
        exitCode: 0,
        durationMs: 85,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.patch('/api/ad/gpos/:gpoId/links', requireAuth, requireGpoManage, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(system.role === 'ad_dc', 'Updating GPO links requires an Active Directory Domain Controller.');
    const gpoId = cleanText(req.params.gpoId, 64).toUpperCase();
    const containerDn = cleanText(req.body?.containerDn, 256);
    const moveDirection = req.body?.moveDirection === 'up' || req.body?.moveDirection === 'down'
      ? req.body.moveDirection
      : null;

    assertValid(GPO_GUID_RE.test(gpoId), 'Invalid GPO GUID.');
    assertValid(DN_RE.test(containerDn), 'Invalid container DN.');

    const baseDn = system.baseDn || store.get().baseDn || '';
    let commandUsed = `ldbmodify gPLink on ${containerDn}`;

    if (system.mode === 'live') {
      const existing = await readLiveContainerGpLinks(containerDn);
      const idx = existing.findIndex((l) => l.gpoGuid === gpoId);
      assertValid(idx >= 0, 'GPO is not linked to that container.');
      const next = existing.map((l) => ({
        gpoGuid: l.gpoGuid,
        enforced: l.enforced,
        enabled: l.enabled,
      }));
      if (req.body?.enforced !== undefined) next[idx].enforced = Boolean(req.body.enforced);
      if (req.body?.enabled !== undefined) next[idx].enabled = Boolean(req.body.enabled);
      if (moveDirection === 'up' && idx > 0) {
        [next[idx - 1], next[idx]] = [next[idx], next[idx - 1]];
      } else if (moveDirection === 'down' && idx < next.length - 1) {
        [next[idx + 1], next[idx]] = [next[idx], next[idx + 1]];
      }
      const modRes = await writeLiveContainerGpLinks(containerDn, next, baseDn);
      commandUsed = modRes.command;
      if (modRes.exitCode !== 0) {
        res.status(500).json({ error: modRes.stderr || 'Failed to update GPO link.' });
        return;
      }
    } else {
      const state = store.get();
      store.ensureSimulatorGpoSeed();
      const key = containerDn.toLowerCase();
      const gpo = (state.simGpos || []).find((g) => g.id.toUpperCase() === gpoId);
      assertValid(Boolean(gpo), 'Group Policy Object not found.');
      const link = gpo?.links.find((l) => l.containerDn.toLowerCase() === key);
      assertValid(Boolean(link), 'GPO is not linked to that container.');
      if (link) {
        if (req.body?.enforced !== undefined) link.enforced = Boolean(req.body.enforced);
        if (req.body?.enabled !== undefined) link.enabled = Boolean(req.body.enabled);
      }
      if (moveDirection) {
        const ordered = (state.simGpos || [])
          .map((g) => ({ gpo: g, link: g.links.find((l) => l.containerDn.toLowerCase() === key) }))
          .filter((x): x is { gpo: GpoObject; link: GpoObject['links'][number] } => Boolean(x.link))
          .sort((a, b) => a.link.order - b.link.order);
        const idx = ordered.findIndex((x) => x.gpo.id.toUpperCase() === gpoId);
        if (moveDirection === 'up' && idx > 0) {
          [ordered[idx - 1], ordered[idx]] = [ordered[idx], ordered[idx - 1]];
        } else if (moveDirection === 'down' && idx < ordered.length - 1) {
          [ordered[idx + 1], ordered[idx]] = [ordered[idx], ordered[idx + 1]];
        }
        ordered.forEach((x, i) => {
          x.link.order = i + 1;
        });
      }
      if (gpo) gpo.modifiedAt = new Date().toISOString();
      store.save();
    }

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'gpo',
        summary: `Updated GPO link ${gpoId} on ${containerDn}`,
        command: commandUsed,
        mode: system.mode,
        exitCode: 0,
        durationMs: 75,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.delete('/api/ad/gpos/:gpoId/links', requireAuth, requireGpoManage, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(system.role === 'ad_dc', 'Unlinking GPOs requires an Active Directory Domain Controller.');
    const gpoId = cleanText(req.params.gpoId, 64).toUpperCase();
    const containerDn = cleanText(req.body?.containerDn || req.query.containerDn, 256);

    assertValid(GPO_GUID_RE.test(gpoId), 'Invalid GPO GUID.');
    assertValid(DN_RE.test(containerDn), 'Invalid container DN.');

    const baseDn = system.baseDn || store.get().baseDn || '';
    let commandUsed = `samba-tool gpo dellink "${containerDn}" ${gpoId}`;

    if (system.mode === 'live') {
      const existing = await readLiveContainerGpLinks(containerDn);
      const next = existing
        .filter((l) => l.gpoGuid !== gpoId)
        .map((l) => ({ gpoGuid: l.gpoGuid, enforced: l.enforced, enabled: l.enabled }));
      const modRes = await writeLiveContainerGpLinks(containerDn, next, baseDn);
      commandUsed = modRes.command;
      if (modRes.exitCode !== 0) {
        res.status(500).json({ error: modRes.stderr || 'Failed to unlink GPO.' });
        return;
      }
    } else {
      const state = store.get();
      store.ensureSimulatorGpoSeed();
      const gpo = (state.simGpos || []).find((g) => g.id.toUpperCase() === gpoId);
      assertValid(Boolean(gpo), 'Group Policy Object not found.');
      if (gpo) {
        gpo.links = gpo.links.filter((l) => l.containerDn.toLowerCase() !== containerDn.toLowerCase());
        gpo.modifiedAt = new Date().toISOString();
      }
      normalizeSimContainerOrders(state, containerDn);
      store.save();
    }

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'gpo',
        summary: `Unlinked GPO ${gpoId} from ${containerDn}`,
        command: commandUsed,
        mode: system.mode,
        exitCode: 0,
        durationMs: 70,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.put('/api/ad/gpos/containers/inheritance', requireAuth, requireGpoManage, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(system.role === 'ad_dc', 'Updating GPO inheritance requires an Active Directory Domain Controller.');
    const containerDn = cleanText(req.body?.containerDn, 256);
    const blockInheritance = Boolean(req.body?.blockInheritance);
    assertValid(DN_RE.test(containerDn), 'Invalid container DN.');

    const modeArg = blockInheritance ? 'block' : 'inherit';
    let commandUsed = `samba-tool gpo setinheritance "${containerDn}" ${modeArg}`;

    if (system.mode === 'live') {
      const inhRes = await runSafeCommand('samba-tool', ['gpo', 'setinheritance', containerDn, modeArg], { timeoutMs: 12000 });
      commandUsed = inhRes.command;
      if (inhRes.exitCode !== 0) {
        res.status(500).json({ error: inhRes.stderr || 'Failed to update container GPO inheritance.' });
        return;
      }
    } else {
      const state = store.get();
      store.ensureSimulatorGpoSeed();
      const current = new Set((state.simGpoBlockedContainers || []).map((dn) => dn.toLowerCase()));
      const key = containerDn.toLowerCase();
      if (blockInheritance) {
        if (!current.has(key)) {
          state.simGpoBlockedContainers = [...(state.simGpoBlockedContainers || []), containerDn];
        }
      } else {
        state.simGpoBlockedContainers = (state.simGpoBlockedContainers || []).filter((dn) => dn.toLowerCase() !== key);
      }
      store.save();
    }

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'gpo',
        summary: `Set GPO inheritance to "${modeArg}" on ${containerDn}`,
        command: commandUsed,
        mode: system.mode,
        exitCode: 0,
        durationMs: 65,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/ad/gpos/:gpoId/security', requireAuth, requireGpoManage, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(system.role === 'ad_dc', 'Modifying GPO security requires an Active Directory Domain Controller.');
    const gpoId = cleanText(req.params.gpoId, 64).toUpperCase();
    const principal = cleanText(req.body?.principal, 128);
    const permission = cleanText(req.body?.permission, 32) as GpoSecurityPermission;
    const rawType = cleanText(req.body?.principalType, 24);
    const principalType: 'group' | 'user' | 'well_known' =
      rawType === 'user' || rawType === 'well_known' ? rawType : 'group';

    assertValid(GPO_GUID_RE.test(gpoId), 'Invalid GPO GUID.');
    assertValid(principal.length > 0, 'Select a user or group principal.');
    assertValid(VALID_GPO_PERMISSIONS.has(permission), 'Invalid GPO security permission.');

    const baseDn = system.baseDn || store.get().baseDn || '';
    const gpoDn = `CN=${gpoId},CN=Policies,CN=System,${baseDn}`;
    let commandUsed = `samba-tool dsacl set --objectdn="${gpoDn}" (${principal}: ${permission})`;

    if (system.mode === 'live') {
      await deleteLiveGpoSecurityAce(gpoDn, principal, system.workgroup);
      const aclRes = await addLiveGpoSecurityAce(gpoDn, principal, permission, system.workgroup);
      commandUsed = aclRes.command;
      if (aclRes.exitCode !== 0) {
        res.status(500).json({ error: aclRes.stderr || 'Failed to update GPO security descriptor.' });
        return;
      }
    } else {
      const state = store.get();
      store.ensureSimulatorGpoSeed();
      const gpo = (state.simGpos || []).find((g) => g.id.toUpperCase() === gpoId);
      assertValid(Boolean(gpo), 'Group Policy Object not found.');
      if (!gpo) return;
      const existing = gpo.security.find((a) => a.principal.toLowerCase() === principal.toLowerCase());
      if (existing) {
        existing.permission = permission;
      } else {
        gpo.security.push({
          id: `ace-${crypto.randomUUID().slice(0, 8)}`,
          principal,
          principalType,
          permission,
          inherited: false,
        });
      }
      gpo.security.sort((a, b) => a.principal.localeCompare(b.principal, undefined, { sensitivity: 'base' }));
      gpo.modifiedAt = new Date().toISOString();
      store.save();
    }

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'gpo',
        summary: `Set GPO security on ${gpoId}: ${principal} → ${permission}`,
        command: commandUsed,
        mode: system.mode,
        exitCode: 0,
        durationMs: 110,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.delete('/api/ad/gpos/:gpoId/security', requireAuth, requireGpoManage, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(system.role === 'ad_dc', 'Modifying GPO security requires an Active Directory Domain Controller.');
    const gpoId = cleanText(req.params.gpoId, 64).toUpperCase();
    const principal = cleanText(req.body?.principal || req.query.principal, 128);
    assertValid(GPO_GUID_RE.test(gpoId), 'Invalid GPO GUID.');
    assertValid(principal.length > 0, 'Specify a principal to remove.');

    const baseDn = system.baseDn || store.get().baseDn || '';
    const gpoDn = `CN=${gpoId},CN=Policies,CN=System,${baseDn}`;
    let commandUsed = `samba-tool dsacl set --action=delete --objectdn="${gpoDn}" (${principal})`;

    if (system.mode === 'live') {
      const aclRes = await deleteLiveGpoSecurityAce(gpoDn, principal, system.workgroup);
      commandUsed = aclRes.command;
      if (aclRes.exitCode !== 0) {
        res.status(500).json({ error: aclRes.stderr || 'Failed to remove security entry from GPO.' });
        return;
      }
    } else {
      const state = store.get();
      store.ensureSimulatorGpoSeed();
      const gpo = (state.simGpos || []).find((g) => g.id.toUpperCase() === gpoId);
      assertValid(Boolean(gpo), 'Group Policy Object not found.');
      if (gpo) {
        gpo.security = gpo.security.filter((a) => a.principal.toLowerCase() !== principal.toLowerCase());
        gpo.modifiedAt = new Date().toISOString();
      }
      store.save();
    }

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'gpo',
        summary: `Removed GPO security entry for ${principal} on ${gpoId}`,
        command: commandUsed,
        mode: system.mode,
        exitCode: 0,
        durationMs: 90,
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/ad/gpos/:gpoId/backup', requireAuth, requireGpoManage, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(
      system.role === 'ad_dc' || system.role === 'member',
      'Backing up GPOs requires an Active Directory Domain Controller or domain member server.'
    );
    const gpoId = cleanText(req.params.gpoId, 64).toUpperCase();
    assertValid(GPO_GUID_RE.test(gpoId), 'Invalid GPO GUID.');

    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupDir = path.join('/var/lib/samba/gpo-backups', `${gpoId}-${stamp}`);
    let commandUsed = `samba-tool gpo backup ${gpoId} --tmpdir=${backupDir}`;

    if (system.mode === 'live') {
      if (system.role === 'ad_dc') {
        fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
        const bkpRes = await runSafeCommand('samba-tool', ['gpo', 'backup', gpoId, `--tmpdir=${backupDir}`], { timeoutMs: 30000 });
        commandUsed = bkpRes.command;
        if (bkpRes.exitCode !== 0) {
          res.status(500).json({ error: bkpRes.stderr || 'GPO backup failed.' });
          return;
        }
      } else {
        const ctx = { role: system.role, realm: system.realm, workgroup: system.workgroup, baseDn: system.baseDn };
        const dcHost = await resolveRemoteDcHost(ctx, system.targetDc);
        assertValid(Boolean(dcHost && system.realm), 'Unable to resolve Domain Controller for SYSVOL backup.');
        const cred = getSessionSmbCredential(req, system);
        const safeBackupDir = path.join('/var/lib/samba-console/gpo-backups', `${gpoId}-${stamp}`);
        fs.mkdirSync(safeBackupDir, { recursive: true, mode: 0o700 });
        const dl = await downloadRemoteSysvolGpoFiles({
          dcHost: dcHost!,
          realm: system.realm!,
          gpoId,
          localRootDir: safeBackupDir,
          cred,
        });
        commandUsed = `smbclient //${dcHost}/sysvol -> ${safeBackupDir}`;
        if (dl.downloaded.length === 0) {
          res.status(500).json({ error: dl.warnings[0] || `No SYSVOL files found to back up for ${gpoId}.` });
          return;
        }
        const audit = store.appendAudit(
          createAuditEntry({
            actor: req.auth!.username,
            actorType: req.auth!.accountType,
            category: 'gpo',
            summary: `Backed up GPO ${gpoId} via SYSVOL (${dl.downloaded.length} file(s)) to ${safeBackupDir}`,
            command: commandUsed,
            mode: system.mode,
            exitCode: 0,
            durationMs: 320,
          })
        );
        res.json({ ok: true, backupPath: safeBackupDir, audit });
        return;
      }
    }

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'gpo',
        summary: `Backed up GPO ${gpoId} to ${backupDir}`,
        command: commandUsed,
        mode: system.mode,
        exitCode: 0,
        durationMs: 320,
      })
    );
    res.json({ ok: true, backupPath: backupDir, audit });
  } catch (err) {
    sendError(res, err);
  }
});

// Load parsed ADMX/ADML templates for the full-page Group Policy Management Editor
app.get('/api/ad/gpos/templates', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(
      system.role === 'ad_dc' || system.role === 'member',
      'Group Policy templates require an Active Directory Domain Controller or domain member server.'
    );
    const rawLang = typeof req.query.language === 'string' ? cleanText(req.query.language, 32) : '';
    const requestedLanguage = rawLang && /^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$/i.test(rawLang) ? rawLang : undefined;

    if (system.mode === 'live') {
      if (system.role === 'ad_dc') {
        const targetDir = resolveLiveAdmxTargetDir(system.realm);
        const catalog = loadLiveAdmxCatalog(targetDir, requestedLanguage);
        res.json(catalog);
        return;
      }
      const ctx = { role: system.role, realm: system.realm, workgroup: system.workgroup, baseDn: system.baseDn };
      const dcHost = await resolveRemoteDcHost(ctx, system.targetDc);
      if (!dcHost || !system.realm) {
        res.json({
          source: 'sysvol',
          targetDir: '',
          availableLanguages: [],
          selectedLanguage: requestedLanguage || 'en-US',
          categories: [],
          policies: [],
          warnings: ['Unable to resolve a Domain Controller hostname to fetch PolicyDefinitions from SYSVOL.'],
          fileCount: 0,
          loadedAt: new Date().toISOString(),
        });
        return;
      }
      const cacheDir = getRemoteAdmxCacheDir(system.realm);
      const cred = getSessionSmbCredential(req, system);
      const syncRes = await syncRemoteSysvolAdmxTemplates({
        dcHost,
        realm: system.realm,
        cacheDir,
        requestedLanguage,
        cred,
      });
      const catalog = loadLiveAdmxCatalog(syncRes.targetDir, requestedLanguage);
      if (syncRes.warnings.length > 0) {
        catalog.warnings = [...syncRes.warnings, ...catalog.warnings];
      }
      res.json(catalog);
      return;
    }

    store.ensureSimulatorPolicySeed();
    const realmLower = (system.realm || 'corp.example.com').toLowerCase();
    const targetDir = `/var/lib/samba/sysvol/${realmLower}/Policies/PolicyDefinitions`;
    const catalog = buildSimulatorAdmxCatalog(targetDir, requestedLanguage, true);
    res.json(catalog);
  } catch (err) {
    sendError(res, err);
  }
});

// Read actual GPO policy settings (Registry.pol Computer/User + GptTmpl.inf Security/Kerberos)
app.get('/api/ad/gpos/:gpoId/settings', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(
      system.role === 'ad_dc' || system.role === 'member',
      'Group Policy settings require an Active Directory Domain Controller or domain member server.'
    );
    const gpoId = cleanText(req.params.gpoId, 64).toUpperCase();
    assertValid(GPO_GUID_RE.test(gpoId), 'Invalid GPO GUID.');

    if (system.mode === 'live') {
      const ctx = {
        role: system.role,
        realm: system.realm,
        workgroup: system.workgroup,
        baseDn: system.baseDn,
      };
      let gpoDisplayName = gpoId;
      let gpoComputerVersion = 0;
      let gpoUserVersion = 0;
      let sysvolRealmDir = resolveLiveSysvolRealmDir(system.realm);
      let tempRootDir: string | null = null;
      let remoteDcHost: string | null = null;
      const remoteCred = system.role === 'member' ? getSessionSmbCredential(req, system) : undefined;

      try {
        if (system.role === 'ad_dc') {
          const { gpos } = await readLiveGpos(ctx);
          const gpo = gpos.find((g) => g.id.toUpperCase() === gpoId);
          assertValid(Boolean(gpo), `GPO ${gpoId} not found.`);
          if (!gpo) return;
          gpoDisplayName = gpo.displayName;
          gpoComputerVersion = gpo.computerVersion;
          gpoUserVersion = gpo.userVersion;
        } else {
          remoteDcHost = await resolveRemoteDcHost(ctx, system.targetDc);
          assertValid(Boolean(remoteDcHost && system.realm), 'Unable to resolve Domain Controller for SYSVOL access.');
          const remoteInfo = await readRemoteSysvolGpos(ctx, { targetDc: system.targetDc, cred: remoteCred });
          const gpo = remoteInfo.gpos.find((g) => g.id.toUpperCase() === gpoId);
          if (gpo) {
            gpoDisplayName = gpo.displayName;
            gpoComputerVersion = gpo.computerVersion;
            gpoUserVersion = gpo.userVersion;
          }
          tempRootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'samba-gpo-read-'));
          sysvolRealmDir = tempRootDir;
          await downloadRemoteSysvolGpoFiles({
            dcHost: remoteDcHost!,
            realm: system.realm!,
            gpoId,
            localRootDir: tempRootDir,
            cred: remoteCred,
          });
        }

        const gptIniPath = resolveCaseInsensitivePathUnderRoot(sysvolRealmDir, `Policies/${gpoId}/GPT.INI`);
        const machinePolPath = resolveCaseInsensitivePathUnderRoot(sysvolRealmDir, `Policies/${gpoId}/Machine/Registry.pol`);
        const userPolPath = resolveCaseInsensitivePathUnderRoot(sysvolRealmDir, `Policies/${gpoId}/User/Registry.pol`);
        const infPath = resolveCaseInsensitivePathUnderRoot(
          sysvolRealmDir,
          `Policies/${gpoId}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf`
        );
      const machScriptsIniPath = resolveCaseInsensitivePathUnderRoot(
        sysvolRealmDir,
        `Policies/${gpoId}/Machine/Scripts/scripts.ini`
      );
      const machPsScriptsIniPath = resolveCaseInsensitivePathUnderRoot(
        sysvolRealmDir,
        `Policies/${gpoId}/Machine/Scripts/psscripts.ini`
      );
      const userScriptsIniPath = resolveCaseInsensitivePathUnderRoot(
        sysvolRealmDir,
        `Policies/${gpoId}/User/Scripts/scripts.ini`
      );
      const userPsScriptsIniPath = resolveCaseInsensitivePathUnderRoot(
        sysvolRealmDir,
        `Policies/${gpoId}/User/Scripts/psscripts.ini`
      );
      if (
        !gptIniPath ||
        !machinePolPath ||
        !userPolPath ||
        !infPath ||
        !machScriptsIniPath ||
        !machPsScriptsIniPath ||
        !userScriptsIniPath ||
        !userPsScriptsIniPath
      ) {
        res.status(400).json({ error: 'Invalid GPO SYSVOL path.' });
        return;
      }

      const exists = (p: string) => {
        try {
          return fs.existsSync(p) && fs.statSync(p).isFile();
        } catch {
          return false;
        }
      };

      const hasGptIni = exists(gptIniPath);
      const hasMachinePol = exists(machinePolPath);
      const hasUserPol = exists(userPolPath);
      const hasInf = exists(infPath);
      const hasMachScripts = exists(machScriptsIniPath);
      const hasMachPsScripts = exists(machPsScriptsIniPath);
      const hasUserScripts = exists(userScriptsIniPath);
      const hasUserPsScripts = exists(userPsScriptsIniPath);

      const computerPolicies = hasMachinePol
        ? parseRegistryPol(fs.readFileSync(machinePolPath), 'computer')
        : [];
      const userPolicies = hasUserPol
        ? parseRegistryPol(fs.readFileSync(userPolPath), 'user')
        : [];
      const parsedInf = hasInf
        ? parseGptTmplInf(fs.readFileSync(infPath))
        : { securityPolicy: {}, extraInfSections: [] };

      const machClassic = hasMachScripts
        ? parseGpoScriptsIni(fs.readFileSync(machScriptsIniPath), 'computer', 'classic')
        : { entries: [], psFirst: null };
      const machPs = hasMachPsScripts
        ? parseGpoScriptsIni(fs.readFileSync(machPsScriptsIniPath), 'computer', 'powershell')
        : { entries: [], psFirst: null };
      const userClassic = hasUserScripts
        ? parseGpoScriptsIni(fs.readFileSync(userScriptsIniPath), 'user', 'classic')
        : { entries: [], psFirst: null };
      const userPs = hasUserPsScripts
        ? parseGpoScriptsIni(fs.readFileSync(userPsScriptsIniPath), 'user', 'powershell')
        : { entries: [], psFirst: null };

      const checkScriptFileExists = (entry: { scope: 'computer' | 'user'; phase: string; command: string }): boolean | undefined => {
        const cmd = entry.command.trim();
        if (!cmd || cmd.includes('\\') || cmd.includes('/') || cmd.includes(':')) return undefined;
        const scopeFolder = entry.scope === 'computer' ? 'Machine' : 'User';
        const phaseFolder =
          entry.phase === 'startup'
            ? 'Startup'
            : entry.phase === 'shutdown'
              ? 'Shutdown'
              : entry.phase === 'logon'
                ? 'Logon'
                : 'Logoff';
        const filePath = resolveCaseInsensitivePathUnderRoot(
          sysvolRealmDir,
          `Policies/${gpoId}/${scopeFolder}/Scripts/${phaseFolder}/${cmd}`
        );
        return filePath ? exists(filePath) : false;
      };

      const allScriptEntries = [
        ...machPs.entries,
        ...machClassic.entries,
        ...userPs.entries,
        ...userClassic.entries,
      ].map((e) => ({ ...e, fileExists: checkScriptFileExists(e) }));

      const listSafeRelativeFiles = (baseDir: string | null, maxItems = 60): string[] => {
        if (!baseDir) return [];
        const out: string[] = [];
        const walk = (dir: string, relPrefix: string, depth: number) => {
          if (out.length >= maxItems || depth > 2) return;
          let entries: fs.Dirent[] = [];
          try {
            entries = fs.readdirSync(dir, { withFileTypes: true });
          } catch {
            return;
          }
          for (const ent of entries) {
            if (out.length >= maxItems) break;
            if (ent.isSymbolicLink()) continue;
            const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
            const full = path.join(dir, ent.name);
            if (ent.isDirectory()) {
              walk(full, rel, depth + 1);
            } else if (ent.isFile()) {
              out.push(rel);
            }
          }
        };
        try {
          if (fs.existsSync(baseDir) && fs.statSync(baseDir).isDirectory()) {
            walk(baseDir, '', 0);
          }
        } catch {
          return [];
        }
        return out.sort((a, b) => a.localeCompare(b));
      };

      const PREF_WINDOWS_FOLDERS = new Set([
        'applications',
        'drives',
        'environment',
        'files',
        'folders',
        'inifiles',
        'networkshares',
        'registry',
        'shortcuts',
      ]);

      const splitPrefFiles = (files: string[]) => {
        const windowsFiles: string[] = [];
        const controlPanelFiles: string[] = [];
        for (const f of files) {
          const top = (f.split('/')[0] || '').toLowerCase();
          if (PREF_WINDOWS_FOLDERS.has(top)) windowsFiles.push(f);
          else controlPanelFiles.push(f);
        }
        return { windowsFiles, controlPanelFiles };
      };

      const machApps = tempRootDir && remoteDcHost && system.realm
        ? await listRemoteSysvolSubdirFiles({ dcHost: remoteDcHost, realm: system.realm, relativeDir: `Policies/${gpoId}/Machine/Applications`, cred: remoteCred })
        : listSafeRelativeFiles(
            resolveCaseInsensitivePathUnderRoot(sysvolRealmDir, `Policies/${gpoId}/Machine/Applications`)
          );
      const userApps = tempRootDir && remoteDcHost && system.realm
        ? await listRemoteSysvolSubdirFiles({ dcHost: remoteDcHost, realm: system.realm, relativeDir: `Policies/${gpoId}/User/Applications`, cred: remoteCred })
        : listSafeRelativeFiles(
            resolveCaseInsensitivePathUnderRoot(sysvolRealmDir, `Policies/${gpoId}/User/Applications`)
          );
      const machPrefs = splitPrefFiles(
        listSafeRelativeFiles(
          resolveCaseInsensitivePathUnderRoot(sysvolRealmDir, `Policies/${gpoId}/Machine/Preferences`)
        )
      );
      const userPrefs = splitPrefFiles(
        listSafeRelativeFiles(
          resolveCaseInsensitivePathUnderRoot(sysvolRealmDir, `Policies/${gpoId}/User/Preferences`)
        )
      );

      if (hasGptIni && tempRootDir) {
        const meta = parseGptIniMetadata(fs.readFileSync(gptIniPath));
        if (meta.version > 0 && gpoComputerVersion === 0 && gpoUserVersion === 0) {
          gpoUserVersion = (meta.version >>> 16) & 0xffff;
          gpoComputerVersion = meta.version & 0xffff;
        }
      }

      const doc: GpoSettingsDocument = {
        gpoId,
        displayName: gpoDisplayName,
        computerVersion: gpoComputerVersion,
        userVersion: gpoUserVersion,
        computerPolicies,
        userPolicies,
        securityPolicy: parsedInf.securityPolicy,
        extraInfSections: parsedInf.extraInfSections,
        scripts: {
          entries: allScriptEntries,
          computerPsFirst: machPs.psFirst ?? machClassic.psFirst ?? null,
          userPsFirst: userPs.psFirst ?? userClassic.psFirst ?? null,
        },
        source: 'sysvol',
        sysvolFiles: {
          gptIni: hasGptIni,
          machineRegistryPol: hasMachinePol,
          userRegistryPol: hasUserPol,
          gptTmplInf: hasInf,
          machineScriptsIni: hasMachScripts,
          machinePsScriptsIni: hasMachPsScripts,
          userScriptsIni: hasUserScripts,
          userPsScriptsIni: hasUserPsScripts,
        },
        sysvolInfo: {
          machineSoftwareFiles: machApps,
          userSoftwareFiles: userApps,
          machinePrefWindowsFiles: machPrefs.windowsFiles,
          machinePrefControlPanelFiles: machPrefs.controlPanelFiles,
          userPrefWindowsFiles: userPrefs.windowsFiles,
          userPrefControlPanelFiles: userPrefs.controlPanelFiles,
        },
      };
      res.json(doc);
      return;
      } finally {
        if (tempRootDir) {
          fs.rmSync(tempRootDir, { recursive: true, force: true });
        }
      }
    }

    store.ensureSimulatorGpoSeed();
    const state = store.get();
    const gpo = (state.simGpos || []).find((g) => g.id.toUpperCase() === gpoId);
    assertValid(Boolean(gpo), `GPO ${gpoId} not found.`);
    if (!gpo) return;

    const simSettingsMap = state.simGpoSettings || {};
    const existingKey = Object.keys(simSettingsMap).find((k) => k.toUpperCase() === gpoId);
    const existing = existingKey ? simSettingsMap[existingKey] : undefined;
    const doc: GpoSettingsDocument = existing
      ? {
          ...existing,
          displayName: gpo.displayName,
          computerVersion: gpo.computerVersion,
          userVersion: gpo.userVersion,
          scripts: existing.scripts || { entries: [], computerPsFirst: null, userPsFirst: null },
          source: 'simulator',
        }
      : {
          gpoId,
          displayName: gpo.displayName,
          computerVersion: gpo.computerVersion,
          userVersion: gpo.userVersion,
          computerPolicies: [],
          userPolicies: [],
          securityPolicy: {},
          extraInfSections: [],
          scripts: { entries: [], computerPsFirst: null, userPsFirst: null },
          source: 'simulator',
          sysvolFiles: {
            gptIni: true,
            machineRegistryPol: false,
            userRegistryPol: false,
            gptTmplInf: false,
          },
        };
    res.json(doc);
  } catch (err) {
    sendError(res, err);
  }
});

// Save actual GPO policy settings (updates Registry.pol, GptTmpl.inf, GPT.INI, AD versionNumber & CSE extension GUIDs)
app.put('/api/ad/gpos/:gpoId/settings', requireAuth, requireGpoManage, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    assertValid(
      system.role === 'ad_dc' || system.role === 'member',
      'Editing Group Policy settings requires an Active Directory Domain Controller or domain member server.'
    );
    const gpoId = cleanText(req.params.gpoId, 64).toUpperCase();
    assertValid(GPO_GUID_RE.test(gpoId), 'Invalid GPO GUID.');

    const computerPolicies = validateRegistryEntries(req.body?.computerPolicies, 'computer');
    const userPolicies = validateRegistryEntries(req.body?.userPolicies, 'user');
    const securityPolicy = validateSecurityPolicySettings(req.body?.securityPolicy);
    const hasSecurity = hasAnySecurityPolicySetting(securityPolicy);
    const hasScriptsPayload = req.body?.scripts !== undefined;
    const scripts = hasScriptsPayload ? validateGpoScripts(req.body?.scripts) : undefined;

    const computerChanged = Boolean(req.body?.computerChanged ?? true);
    const userChanged = Boolean(req.body?.userChanged ?? true);

    if (system.mode === 'live' && system.role === 'member') {
      const ctx = {
        role: system.role,
        realm: system.realm,
        workgroup: system.workgroup,
        baseDn: system.baseDn,
      };
      const dcHost = await resolveRemoteDcHost(ctx, system.targetDc);
      assertValid(Boolean(dcHost && system.realm), 'Unable to resolve Domain Controller for SYSVOL write.');
      const cred = getSessionSmbCredential(req, system);
      const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'samba-gpo-write-'));
      try {
        await downloadRemoteSysvolGpoFiles({
          dcHost: dcHost!,
          realm: system.realm!,
          gpoId,
          localRootDir: tmpRoot,
          cred,
        });

        const gptIniPath = resolveCaseInsensitivePathUnderRoot(tmpRoot, `Policies/${gpoId}/GPT.INI`)!;
        const machinePolPath = resolveCaseInsensitivePathUnderRoot(tmpRoot, `Policies/${gpoId}/Machine/Registry.pol`)!;
        const userPolPath = resolveCaseInsensitivePathUnderRoot(tmpRoot, `Policies/${gpoId}/User/Registry.pol`)!;
        const infPath = resolveCaseInsensitivePathUnderRoot(tmpRoot, `Policies/${gpoId}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf`)!;
        const machScriptsIniPath = resolveCaseInsensitivePathUnderRoot(tmpRoot, `Policies/${gpoId}/Machine/Scripts/scripts.ini`)!;
        const machPsScriptsIniPath = resolveCaseInsensitivePathUnderRoot(tmpRoot, `Policies/${gpoId}/Machine/Scripts/psscripts.ini`)!;
        const userScriptsIniPath = resolveCaseInsensitivePathUnderRoot(tmpRoot, `Policies/${gpoId}/User/Scripts/scripts.ini`)!;
        const userPsScriptsIniPath = resolveCaseInsensitivePathUnderRoot(tmpRoot, `Policies/${gpoId}/User/Scripts/psscripts.ini`)!;

        let currentCompVer = 0;
        let currentUserVer = 0;
        let gpoDisplayName = gpoId;
        if (fs.existsSync(gptIniPath)) {
          const meta = parseGptIniMetadata(fs.readFileSync(gptIniPath));
          currentUserVer = (meta.version >>> 16) & 0xffff;
          currentCompVer = meta.version & 0xffff;
          if (meta.displayName) gpoDisplayName = meta.displayName;
        }
        const remoteList = await readRemoteSysvolGpos(ctx, { targetDc: system.targetDc, cred });
        const remoteGpo = remoteList.gpos.find((g) => g.id.toUpperCase() === gpoId);
        if (remoteGpo) {
          gpoDisplayName = remoteGpo.displayName;
          if (currentCompVer === 0 && currentUserVer === 0) {
            currentCompVer = remoteGpo.computerVersion;
            currentUserVer = remoteGpo.userVersion;
          }
        }

        const nextComputerVer = computerChanged ? (currentCompVer + 1) & 0xffff : currentCompVer;
        const nextUserVer = userChanged ? (currentUserVer + 1) & 0xffff : currentUserVer;
        const combinedVersion = ((nextUserVer & 0xffff) << 16) | (nextComputerVer & 0xffff);
        const toUpload: string[] = [];

        if (computerPolicies.length > 0 || fs.existsSync(machinePolPath)) {
          fs.mkdirSync(path.dirname(machinePolPath), { recursive: true });
          fs.writeFileSync(machinePolPath, serializeRegistryPol(computerPolicies));
          toUpload.push('Machine/Registry.pol');
        }
        if (userPolicies.length > 0 || fs.existsSync(userPolPath)) {
          fs.mkdirSync(path.dirname(userPolPath), { recursive: true });
          fs.writeFileSync(userPolPath, serializeRegistryPol(userPolicies));
          toUpload.push('User/Registry.pol');
        }

        let extraInfSections: string[] = [];
        if (hasSecurity || fs.existsSync(infPath)) {
          const existingInf = fs.existsSync(infPath) ? fs.readFileSync(infPath) : null;
          fs.mkdirSync(path.dirname(infPath), { recursive: true });
          const serializedInf = serializeGptTmplInf(existingInf, securityPolicy);
          fs.writeFileSync(infPath, serializedInf);
          extraInfSections = parseGptTmplInf(serializedInf).extraInfSections;
          toUpload.push('Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf');
        }

        if (scripts) {
          const writeScriptFile = (
            filePath: string,
            relPath: string,
            scope: 'computer' | 'user',
            engine: 'powershell' | 'classic',
            count: number,
            psFirst?: boolean | null
          ) => {
            if (count > 0 || fs.existsSync(filePath)) {
              const existing = fs.existsSync(filePath) ? fs.readFileSync(filePath) : null;
              fs.mkdirSync(path.dirname(filePath), { recursive: true });
              fs.writeFileSync(filePath, serializeGpoScriptsIni(existing, scope, engine, scripts.entries, psFirst));
              toUpload.push(relPath);
            }
          };
          writeScriptFile(
            machScriptsIniPath,
            'Machine/Scripts/scripts.ini',
            'computer',
            'classic',
            scripts.entries.filter((e) => e.scope === 'computer' && e.engine === 'classic').length
          );
          writeScriptFile(
            machPsScriptsIniPath,
            'Machine/Scripts/psscripts.ini',
            'computer',
            'powershell',
            scripts.entries.filter((e) => e.scope === 'computer' && e.engine === 'powershell').length,
            scripts.computerPsFirst
          );
          writeScriptFile(
            userScriptsIniPath,
            'User/Scripts/scripts.ini',
            'user',
            'classic',
            scripts.entries.filter((e) => e.scope === 'user' && e.engine === 'classic').length
          );
          writeScriptFile(
            userPsScriptsIniPath,
            'User/Scripts/psscripts.ini',
            'user',
            'powershell',
            scripts.entries.filter((e) => e.scope === 'user' && e.engine === 'powershell').length,
            scripts.userPsFirst
          );
        }

        fs.mkdirSync(path.dirname(gptIniPath), { recursive: true });
        const existingIni = fs.existsSync(gptIniPath) ? fs.readFileSync(gptIniPath, 'utf8') : null;
        fs.writeFileSync(gptIniPath, updateGptIniVersion(existingIni, combinedVersion), 'utf8');
        toUpload.push('GPT.INI');

        const uploadRes = await uploadRemoteSysvolGpoFiles({
          dcHost: dcHost!,
          realm: system.realm!,
          gpoId,
          localRootDir: tmpRoot,
          relativePaths: Array.from(new Set(toUpload)),
          cred,
        });

        if (uploadRes.failed.length > 0) {
          res.status(500).json({
            error: `Failed to upload ${uploadRes.failed.length} file(s) to //${dcHost}/sysvol: ${uploadRes.failed[0].error}`,
          });
          return;
        }

        const doc: GpoSettingsDocument = {
          gpoId,
          displayName: gpoDisplayName,
          computerVersion: nextComputerVer,
          userVersion: nextUserVer,
          computerPolicies,
          userPolicies,
          securityPolicy,
          extraInfSections,
          scripts: scripts || { entries: [], computerPsFirst: null, userPsFirst: null },
          source: 'sysvol',
          sysvolFiles: {
            gptIni: true,
            machineRegistryPol: fs.existsSync(machinePolPath),
            userRegistryPol: fs.existsSync(userPolPath),
            gptTmplInf: fs.existsSync(infPath),
            machineScriptsIni: fs.existsSync(machScriptsIniPath),
            machinePsScriptsIni: fs.existsSync(machPsScriptsIniPath),
            userScriptsIni: fs.existsSync(userScriptsIniPath),
            userPsScriptsIni: fs.existsSync(userPsScriptsIniPath),
          },
        };

        const adWarning =
          'SYSVOL files were updated on the Domain Controller. Because no DC console API is connected, Active Directory versionNumber and extension GUID attributes were not modified directly.';

        const audit = store.appendAudit(
          createAuditEntry({
            actor: req.auth!.username,
            actorType: req.auth!.accountType,
            category: 'gpo',
            summary: `Updated SYSVOL policy settings for GPO "${gpoDisplayName}" on //${dcHost}/sysvol (${uploadRes.uploaded.length} file(s))`,
            command: `smbclient //${dcHost}/sysvol put Policies/${gpoId}/{${uploadRes.uploaded.join(',')}}`,
            mode: system.mode,
            exitCode: 0,
            durationMs: 220,
            stdout: `User v${nextUserVer} / Computer v${nextComputerVer}`,
          })
        );
        res.json({ settings: doc, audit, adWarning });
        return;
      } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
      }
    }

    if (system.mode === 'live') {
      const ctx = {
        role: system.role,
        realm: system.realm,
        workgroup: system.workgroup,
        baseDn: system.baseDn,
      };
      const { gpos } = await readLiveGpos(ctx);
      const gpo = gpos.find((g) => g.id.toUpperCase() === gpoId);
      assertValid(Boolean(gpo), `GPO ${gpoId} not found.`);
      if (!gpo) return;

      const sysvolRealmDir = resolveLiveSysvolRealmDir(system.realm);
      const gptIniPath = resolveCaseInsensitivePathUnderRoot(sysvolRealmDir, `Policies/${gpoId}/GPT.INI`);
      const machinePolPath = resolveCaseInsensitivePathUnderRoot(sysvolRealmDir, `Policies/${gpoId}/Machine/Registry.pol`);
      const userPolPath = resolveCaseInsensitivePathUnderRoot(sysvolRealmDir, `Policies/${gpoId}/User/Registry.pol`);
      const infPath = resolveCaseInsensitivePathUnderRoot(
        sysvolRealmDir,
        `Policies/${gpoId}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf`
      );
      if (!gptIniPath || !machinePolPath || !userPolPath || !infPath) {
        res.status(400).json({ error: 'Invalid GPO SYSVOL path.' });
        return;
      }

      const nextComputerVer = computerChanged ? (gpo.computerVersion + 1) & 0xffff : gpo.computerVersion;
      const nextUserVer = userChanged ? (gpo.userVersion + 1) & 0xffff : gpo.userVersion;
      const combinedVersion = ((nextUserVer & 0xffff) << 16) | (nextComputerVer & 0xffff);

      // Write Machine/Registry.pol
      if (computerPolicies.length > 0 || fs.existsSync(machinePolPath)) {
        fs.mkdirSync(path.dirname(machinePolPath), { recursive: true });
        fs.writeFileSync(machinePolPath, serializeRegistryPol(computerPolicies));
      }

      // Write User/Registry.pol
      if (userPolicies.length > 0 || fs.existsSync(userPolPath)) {
        fs.mkdirSync(path.dirname(userPolPath), { recursive: true });
        fs.writeFileSync(userPolPath, serializeRegistryPol(userPolicies));
      }

      // Write GptTmpl.inf (preserve existing non-managed sections such as Privilege Rights / Event Audit)
      let extraInfSections: string[] = [];
      if (hasSecurity || fs.existsSync(infPath)) {
        const existingInf = fs.existsSync(infPath) ? fs.readFileSync(infPath) : null;
        fs.mkdirSync(path.dirname(infPath), { recursive: true });
        const serializedInf = serializeGptTmplInf(existingInf, securityPolicy);
        fs.writeFileSync(infPath, serializedInf);
        extraInfSections = parseGptTmplInf(serializedInf).extraInfSections;
      }

      // Update GPT.INI version
      fs.mkdirSync(path.dirname(gptIniPath), { recursive: true });
      const existingIni = fs.existsSync(gptIniPath) ? fs.readFileSync(gptIniPath, 'utf8') : null;
      fs.writeFileSync(gptIniPath, updateGptIniVersion(existingIni, combinedVersion), 'utf8');

      // Read existing extension names from AD so we merge without clobbering other CSEs
      let existingMachExt = '';
      let existingUserExt = '';
      const extRes = await runSafeCommand(
        'ldbsearch',
        [
          '-H',
          '/var/lib/samba/private/sam.ldb',
          '-b',
          gpo.dn,
          '-s',
          'base',
          'gPCMachineExtensionNames',
          'gPCUserExtensionNames',
        ],
        { timeoutMs: 10000 }
      );
      if (extRes.exitCode === 0) {
        const machMatch = extRes.stdout.match(/^gPCMachineExtensionNames:\s*(.+)$/im);
        const userMatch = extRes.stdout.match(/^gPCUserExtensionNames:\s*(.+)$/im);
        if (machMatch) existingMachExt = machMatch[1].trim();
        if (userMatch) existingUserExt = userMatch[1].trim();
      }

      // Write scripts.ini / psscripts.ini when provided
      const machScriptsIniPath = resolveCaseInsensitivePathUnderRoot(
        sysvolRealmDir,
        `Policies/${gpoId}/Machine/Scripts/scripts.ini`
      );
      const machPsScriptsIniPath = resolveCaseInsensitivePathUnderRoot(
        sysvolRealmDir,
        `Policies/${gpoId}/Machine/Scripts/psscripts.ini`
      );
      const userScriptsIniPath = resolveCaseInsensitivePathUnderRoot(
        sysvolRealmDir,
        `Policies/${gpoId}/User/Scripts/scripts.ini`
      );
      const userPsScriptsIniPath = resolveCaseInsensitivePathUnderRoot(
        sysvolRealmDir,
        `Policies/${gpoId}/User/Scripts/psscripts.ini`
      );

      let hasAnyMachScripts = Boolean(
        (machScriptsIniPath && fs.existsSync(machScriptsIniPath)) ||
        (machPsScriptsIniPath && fs.existsSync(machPsScriptsIniPath))
      );
      let hasAnyUserScripts = Boolean(
        (userScriptsIniPath && fs.existsSync(userScriptsIniPath)) ||
        (userPsScriptsIniPath && fs.existsSync(userPsScriptsIniPath))
      );

      if (scripts && machScriptsIniPath && machPsScriptsIniPath && userScriptsIniPath && userPsScriptsIniPath) {
        const mcEntries = scripts.entries.filter((e) => e.scope === 'computer' && e.engine === 'classic');
        const mpEntries = scripts.entries.filter((e) => e.scope === 'computer' && e.engine === 'powershell');
        const ucEntries = scripts.entries.filter((e) => e.scope === 'user' && e.engine === 'classic');
        const upEntries = scripts.entries.filter((e) => e.scope === 'user' && e.engine === 'powershell');

        const writeScriptFile = (
          filePath: string,
          scope: 'computer' | 'user',
          engine: 'powershell' | 'classic',
          count: number,
          psFirst?: boolean | null
        ) => {
          if (count > 0 || fs.existsSync(filePath)) {
            const existing = fs.existsSync(filePath) ? fs.readFileSync(filePath) : null;
            fs.mkdirSync(path.dirname(filePath), { recursive: true });
            fs.writeFileSync(filePath, serializeGpoScriptsIni(existing, scope, engine, scripts.entries, psFirst));
          }
        };

        writeScriptFile(machScriptsIniPath, 'computer', 'classic', mcEntries.length);
        writeScriptFile(machPsScriptsIniPath, 'computer', 'powershell', mpEntries.length, scripts.computerPsFirst);
        writeScriptFile(userScriptsIniPath, 'user', 'classic', ucEntries.length);
        writeScriptFile(userPsScriptsIniPath, 'user', 'powershell', upEntries.length, scripts.userPsFirst);

        hasAnyMachScripts = mcEntries.length > 0 || mpEntries.length > 0;
        hasAnyUserScripts = ucEntries.length > 0 || upEntries.length > 0;
      }

      const addMachCse: string[] = [];
      if (computerPolicies.length > 0) addMachCse.push(CSE_MACHINE_REGISTRY);
      if (hasSecurity || fs.existsSync(infPath)) addMachCse.push(CSE_MACHINE_SECURITY);
      if (hasAnyMachScripts) addMachCse.push(CSE_MACHINE_SCRIPTS);
      const nextMachExt = addMachCse.length > 0 ? mergeExtensionNames(existingMachExt, addMachCse) : existingMachExt;

      const addUserCse: string[] = [];
      if (userPolicies.length > 0) addUserCse.push(CSE_USER_REGISTRY);
      if (hasAnyUserScripts) addUserCse.push(CSE_USER_SCRIPTS);
      const nextUserExt = addUserCse.length > 0 ? mergeExtensionNames(existingUserExt, addUserCse) : existingUserExt;

      const ldifLines = [
        `dn: ${gpo.dn}`,
        'changetype: modify',
        'replace: versionNumber',
        `versionNumber: ${combinedVersion}`,
      ];
      if (nextMachExt && nextMachExt !== existingMachExt) {
        ldifLines.push('-', 'replace: gPCMachineExtensionNames', `gPCMachineExtensionNames: ${nextMachExt}`);
      }
      if (nextUserExt && nextUserExt !== existingUserExt) {
        ldifLines.push('-', 'replace: gPCUserExtensionNames', `gPCUserExtensionNames: ${nextUserExt}`);
      }
      const modRes = await applyLdifModify(`${ldifLines.join('\n')}\n`);
      if (modRes.exitCode !== 0) {
        res.status(500).json({ error: modRes.stderr || 'SYSVOL files updated, but failed updating AD versionNumber/CSE attributes.' });
        return;
      }

      clearLiveAdCache();

      const scriptCount = scripts?.entries.length || 0;
      const doc: GpoSettingsDocument = {
        gpoId,
        displayName: gpo.displayName,
        computerVersion: nextComputerVer,
        userVersion: nextUserVer,
        computerPolicies,
        userPolicies,
        securityPolicy,
        extraInfSections,
        scripts: scripts || { entries: [], computerPsFirst: null, userPsFirst: null },
        source: 'sysvol',
        sysvolFiles: {
          gptIni: fs.existsSync(gptIniPath),
          machineRegistryPol: fs.existsSync(machinePolPath),
          userRegistryPol: fs.existsSync(userPolPath),
          gptTmplInf: fs.existsSync(infPath),
          machineScriptsIni: Boolean(machScriptsIniPath && fs.existsSync(machScriptsIniPath)),
          machinePsScriptsIni: Boolean(machPsScriptsIniPath && fs.existsSync(machPsScriptsIniPath)),
          userScriptsIni: Boolean(userScriptsIniPath && fs.existsSync(userScriptsIniPath)),
          userPsScriptsIni: Boolean(userPsScriptsIniPath && fs.existsSync(userPsScriptsIniPath)),
        },
      };

      const audit = store.appendAudit(
        createAuditEntry({
          actor: req.auth!.username,
          actorType: req.auth!.accountType,
          category: 'gpo',
          summary: `Updated policy settings for GPO "${gpo.displayName}" (${computerPolicies.length} computer, ${userPolicies.length} user${hasSecurity ? ', security policy' : ''}${scriptCount > 0 ? `, ${scriptCount} script(s)` : ''})`,
          command: `write SYSVOL/Policies/${gpoId}/{Registry.pol,GptTmpl.inf,scripts.ini,psscripts.ini,GPT.INI} && ldbmodify versionNumber=${combinedVersion}`,
          mode: system.mode,
          exitCode: 0,
          durationMs: 140,
          stdout: `User v${nextUserVer} / Computer v${nextComputerVer}`,
        })
      );
      res.json({ settings: doc, audit });
      return;
    }

    // Simulator persistence
    store.ensureSimulatorGpoSeed();
    const state = store.get();
    const gpo = (state.simGpos || []).find((g) => g.id.toUpperCase() === gpoId);
    assertValid(Boolean(gpo), `GPO ${gpoId} not found.`);
    if (!gpo) return;

    const nextComputerVer = computerChanged ? gpo.computerVersion + 1 : gpo.computerVersion;
    const nextUserVer = userChanged ? gpo.userVersion + 1 : gpo.userVersion;
    gpo.computerVersion = nextComputerVer;
    gpo.userVersion = nextUserVer;
    gpo.modifiedAt = new Date().toISOString();

    if (!state.simGpoSettings) state.simGpoSettings = {};
    const prev = state.simGpoSettings[gpoId];
    const nextScripts = scripts ?? prev?.scripts ?? { entries: [], computerPsFirst: null, userPsFirst: null };
    const doc: GpoSettingsDocument = {
      gpoId,
      displayName: gpo.displayName,
      computerVersion: nextComputerVer,
      userVersion: nextUserVer,
      computerPolicies,
      userPolicies,
      securityPolicy,
      extraInfSections: prev?.extraInfSections || [],
      scripts: nextScripts,
      source: 'simulator',
      sysvolFiles: {
        gptIni: true,
        machineRegistryPol: computerPolicies.length > 0,
        userRegistryPol: userPolicies.length > 0,
        gptTmplInf: hasSecurity || (prev?.extraInfSections?.length || 0) > 0,
        machineScriptsIni: nextScripts.entries.some((e) => e.scope === 'computer' && e.engine === 'classic'),
        machinePsScriptsIni: nextScripts.entries.some((e) => e.scope === 'computer' && e.engine === 'powershell'),
        userScriptsIni: nextScripts.entries.some((e) => e.scope === 'user' && e.engine === 'classic'),
        userPsScriptsIni: nextScripts.entries.some((e) => e.scope === 'user' && e.engine === 'powershell'),
      },
    };
    state.simGpoSettings[gpoId] = doc;
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'gpo',
        summary: `Updated policy settings for GPO "${gpo.displayName}" (${computerPolicies.length} computer, ${userPolicies.length} user${hasSecurity ? ', security policy' : ''})`,
        command: `write SYSVOL/Policies/${gpoId}/{Registry.pol,GptTmpl.inf,GPT.INI} && ldbmodify versionNumber`,
        mode: system.mode,
        exitCode: 0,
        durationMs: 42,
        stdout: `User v${nextUserVer} / Computer v${nextComputerVer}`,
      })
    );
    res.json({ settings: doc, audit });
  } catch (err) {
    sendError(res, err);
  }
});

const ADMX_LANG_RE = /^[a-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,2}$/i;

function normalizeAdmxLanguage(raw: unknown): string {
  const cleaned = cleanText(raw, 32) || 'en-US';
  assertValid(
    ADMX_LANG_RE.test(cleaned),
    `Invalid language tag "${cleaned}". Use a locale code such as en-US, fr-FR, or de-DE.`
  );
  return cleaned;
}

function getAdmlLanguage(relativePath: string, fileType: 'admx' | 'adml'): string | null {
  if (fileType !== 'adml') return null;
  const parts = relativePath.split('/').filter(Boolean);
  if (parts.length < 2) return null;
  return parts[0];
}

function matchesAdmxLanguage(item: Pick<AdmxPreviewItem, 'fileType' | 'language' | 'relativePath'>, selectedLanguage: string): boolean {
  if (item.fileType === 'admx') return true;
  const lang = item.language ?? getAdmlLanguage(item.relativePath, item.fileType);
  if (!lang) return false;
  return lang.toLowerCase() === selectedLanguage.toLowerCase();
}

function computeAdmxCounts(items: AdmxPreviewItem[]): AdmxPreviewResult['counts'] {
  const counts = { added: 0, overwrite: 0, identical: 0, skipped: 0 };
  for (const item of items) {
    if (item.status === 'new') counts.added++;
    else if (item.status === 'overwrite_older') counts.overwrite++;
    else if (item.status === 'identical') counts.identical++;
    else counts.skipped++;
  }
  return counts;
}

app.post('/api/policy/admx/preview', requireAuth, requirePolicyAccess, async (req: AuthedRequest, res) => {
  cleanupExpiredAdmxPreviews();
  try {
    const system = await inspectSystemStatus();
    if (system.role !== 'ad_dc') {
      res.status(409).json({ error: 'ADMX PolicyDefinitions can only be imported on an Active Directory Domain Controller.' });
      return;
    }
    const sourceUrl = cleanText(req.body?.sourceUrl, 1024);
    assertValid(sourceUrl.length > 0, 'Provide a Microsoft HTTPS URL to an ADMX .msi installer.');
    const requestedLanguage = normalizeAdmxLanguage(req.body?.language);

    const targetDir = resolveLiveAdmxTargetDir(system.realm);
    const previewId = `admx-${crypto.randomUUID().slice(0, 10)}`;
    const packageName = (() => {
      try {
        const u = new URL(sourceUrl);
        return path.basename(u.pathname) || 'AdministrativeTemplates.msi';
      } catch {
        return 'AdministrativeTemplates.msi';
      }
    })();

    if (system.mode === 'live') {
      const check = await validateMicrosoftAdmxUrl(sourceUrl);
      assertValid(check.ok, check.error || 'Invalid download URL.');

      const workDir = path.join(os.tmpdir(), `samba-admx-${previewId}`);
      const msiPath = path.join(workDir, 'package.msi');
      const extractDir = path.join(workDir, 'extracted');
      fs.mkdirSync(workDir, { recursive: true });

      try {
        await downloadMicrosoftMsi(sourceUrl, msiPath);
        const extracted = await extractMsiPackage(msiPath, extractDir);
        if (!extracted.ok) {
          throw new Error(extracted.error || 'Failed to extract MSI package.');
        }
        const admxFiles = collectAdmxFiles(extractDir);
        if (admxFiles.length === 0) {
          throw new Error('No .admx or .adml files were found inside the downloaded MSI package.');
        }

        const items: AdmxPreviewItem[] = [];
        const filesMap = new Map<string, { fullPath?: string; sourceSize: number; sourceVersion: string; fileType: 'admx' | 'adml' }>();
        const langMap = new Map<string, string>();

        for (const f of admxFiles) {
          const destPath = safeJoinUnderRoot(targetDir, f.relativePath);
          if (!destPath) continue;
          const srcStat = fs.statSync(f.fullPath);
          const itemLang = getAdmlLanguage(f.relativePath, f.fileType);
          if (itemLang && !langMap.has(itemLang.toLowerCase())) {
            langMap.set(itemLang.toLowerCase(), itemLang);
          }

          let status: AdmxDiffStatus = 'new';
          let localSize: number | null = null;
          let localModified: string | null = null;

          if (fs.existsSync(destPath)) {
            const locStat = fs.statSync(destPath);
            localSize = locStat.size;
            localModified = locStat.mtime.toISOString();
            const srcBuf = fs.readFileSync(f.fullPath);
            const locBuf = fs.readFileSync(destPath);
            if (srcBuf.equals(locBuf)) {
              status = 'identical';
            } else if (srcStat.mtimeMs >= locStat.mtimeMs) {
              status = 'overwrite_older';
            } else {
              status = 'skip_newer_local';
            }
          }

          const item: AdmxPreviewItem = {
            relativePath: f.relativePath,
            fileType: f.fileType,
            language: itemLang,
            sourceSize: f.size,
            sourceVersion: srcStat.mtime.toISOString().slice(0, 10),
            localSize,
            localModified,
            status,
          };
          items.push(item);
          filesMap.set(f.relativePath, {
            fullPath: f.fullPath,
            sourceSize: f.size,
            sourceVersion: item.sourceVersion,
            fileType: f.fileType,
          });
        }

        const availableLanguages = Array.from(langMap.values()).sort((a, b) =>
          a.localeCompare(b, undefined, { sensitivity: 'base' })
        );
        const canonicalSelected = langMap.get(requestedLanguage.toLowerCase()) || requestedLanguage;
        const filteredItems = items.filter((item) => matchesAdmxLanguage(item, canonicalSelected));

        const result: AdmxPreviewResult = {
          previewId,
          sourceUrl,
          packageName,
          targetDir,
          fetchedAt: new Date().toISOString(),
          selectedLanguage: canonicalSelected,
          availableLanguages,
          totalFiles: filteredItems.length,
          counts: computeAdmxCounts(filteredItems),
          items,
        };
        admxPreviews.set(previewId, {
          result,
          extractedDir: workDir,
          filesMap,
          expiresAt: Date.now() + ADMX_PREVIEW_TTL_MS,
        });
        res.json(result);
        return;
      } catch (err) {
        try {
          fs.rmSync(workDir, { recursive: true, force: true });
        } catch {
          // ignore
        }
        throw err;
      }
    }

    // Simulator mode: strict HTTPS Microsoft host validation too, no outbound network needed
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(sourceUrl);
    } catch {
      throw new Error('Enter a valid HTTPS URL to a Microsoft ADMX .msi package.');
    }
    assertValid(parsedUrl.protocol === 'https:', 'Only HTTPS URLs are permitted for ADMX template downloads.');
    assertValid(
      ALLOWED_ADMX_HOSTS.includes(parsedUrl.hostname.toLowerCase()),
      `Download host "${parsedUrl.hostname}" is not allowlisted. Use ${ALLOWED_ADMX_HOSTS.join(', ')}.`
    );

    const state = store.get();
    store.ensureSimulatorPolicySeed();
    const existing = state.simPolicyDefs || {};

    const simulatedBundle: Array<{ relativePath: string; fileType: 'admx' | 'adml'; sourceSize: number; sourceVersion: string; forceStatus?: AdmxDiffStatus }> = [
      { relativePath: 'WindowsExplorer.admx', fileType: 'admx', sourceSize: 98420, sourceVersion: '10.0.26100.2454', forceStatus: 'overwrite_older' },
      { relativePath: 'WindowsDefender.admx', fileType: 'admx', sourceSize: 174880, sourceVersion: '10.0.26100.2454', forceStatus: 'overwrite_older' },
      { relativePath: 'ControlPanel.admx', fileType: 'admx', sourceSize: 32140, sourceVersion: '10.0.26100.2', forceStatus: 'identical' },
      { relativePath: 'CustomCorp.admx', fileType: 'admx', sourceSize: 10900, sourceVersion: '1.2.0.0', forceStatus: 'skip_newer_local' },
      { relativePath: 'WindowsAI.admx', fileType: 'admx', sourceSize: 28410, sourceVersion: '10.0.26100.2454', forceStatus: 'new' },
      { relativePath: 'EdgeUpdate.admx', fileType: 'admx', sourceSize: 64120, sourceVersion: '131.0.2903.51', forceStatus: 'new' },
      { relativePath: 'en-US/WindowsExplorer.adml', fileType: 'adml', sourceSize: 149120, sourceVersion: '10.0.26100.2454', forceStatus: 'overwrite_older' },
      { relativePath: 'en-US/WindowsDefender.adml', fileType: 'adml', sourceSize: 241260, sourceVersion: '10.0.26100.2454', forceStatus: 'overwrite_older' },
      { relativePath: 'en-US/ControlPanel.adml', fileType: 'adml', sourceSize: 48620, sourceVersion: '10.0.26100.2', forceStatus: 'identical' },
      { relativePath: 'en-US/WindowsAI.adml', fileType: 'adml', sourceSize: 41890, sourceVersion: '10.0.26100.2454', forceStatus: 'new' },
      { relativePath: 'en-US/EdgeUpdate.adml', fileType: 'adml', sourceSize: 93440, sourceVersion: '131.0.2903.51', forceStatus: 'new' },
      { relativePath: 'fr-FR/WindowsExplorer.adml', fileType: 'adml', sourceSize: 162440, sourceVersion: '10.0.26100.2454', forceStatus: 'new' },
      { relativePath: 'fr-FR/WindowsDefender.adml', fileType: 'adml', sourceSize: 259810, sourceVersion: '10.0.26100.2454', forceStatus: 'new' },
      { relativePath: 'fr-FR/ControlPanel.adml', fileType: 'adml', sourceSize: 52310, sourceVersion: '10.0.26100.2', forceStatus: 'new' },
      { relativePath: 'fr-FR/WindowsAI.adml', fileType: 'adml', sourceSize: 45120, sourceVersion: '10.0.26100.2454', forceStatus: 'new' },
      { relativePath: 'fr-FR/EdgeUpdate.adml', fileType: 'adml', sourceSize: 101230, sourceVersion: '131.0.2903.51', forceStatus: 'new' },
      { relativePath: 'de-DE/WindowsExplorer.adml', fileType: 'adml', sourceSize: 158910, sourceVersion: '10.0.26100.2454', forceStatus: 'new' },
      { relativePath: 'de-DE/WindowsDefender.adml', fileType: 'adml', sourceSize: 254320, sourceVersion: '10.0.26100.2454', forceStatus: 'new' },
      { relativePath: 'de-DE/ControlPanel.adml', fileType: 'adml', sourceSize: 51190, sourceVersion: '10.0.26100.2', forceStatus: 'new' },
      { relativePath: 'de-DE/WindowsAI.adml', fileType: 'adml', sourceSize: 44600, sourceVersion: '10.0.26100.2454', forceStatus: 'new' },
      { relativePath: 'de-DE/EdgeUpdate.adml', fileType: 'adml', sourceSize: 98940, sourceVersion: '131.0.2903.51', forceStatus: 'new' },
      { relativePath: 'es-ES/WindowsExplorer.adml', fileType: 'adml', sourceSize: 156420, sourceVersion: '10.0.26100.2454', forceStatus: 'new' },
      { relativePath: 'es-ES/WindowsDefender.adml', fileType: 'adml', sourceSize: 249880, sourceVersion: '10.0.26100.2454', forceStatus: 'new' },
      { relativePath: 'es-ES/ControlPanel.adml', fileType: 'adml', sourceSize: 50410, sourceVersion: '10.0.26100.2', forceStatus: 'new' },
      { relativePath: 'es-ES/WindowsAI.adml', fileType: 'adml', sourceSize: 43810, sourceVersion: '10.0.26100.2454', forceStatus: 'new' },
      { relativePath: 'es-ES/EdgeUpdate.adml', fileType: 'adml', sourceSize: 96840, sourceVersion: '131.0.2903.51', forceStatus: 'new' },
    ];

    const items: AdmxPreviewItem[] = [];
    const filesMap = new Map<string, { fullPath?: string; sourceSize: number; sourceVersion: string; fileType: 'admx' | 'adml' }>();
    const langMap = new Map<string, string>();

    for (const f of simulatedBundle) {
      const key = `PolicyDefinitions/${f.relativePath}`;
      const loc = existing[key];
      const itemLang = getAdmlLanguage(f.relativePath, f.fileType);
      if (itemLang && !langMap.has(itemLang.toLowerCase())) {
        langMap.set(itemLang.toLowerCase(), itemLang);
      }
      let status: AdmxDiffStatus = f.forceStatus || 'new';
      if (!loc) status = 'new';
      else if (loc.version === f.sourceVersion && loc.size === f.sourceSize) status = 'identical';
      else if (f.forceStatus === 'skip_newer_local') status = 'skip_newer_local';
      else status = 'overwrite_older';

      items.push({
        relativePath: f.relativePath,
        fileType: f.fileType,
        language: itemLang,
        sourceSize: f.sourceSize,
        sourceVersion: f.sourceVersion,
        localSize: loc ? loc.size : null,
        localModified: loc ? loc.mtime : null,
        status,
      });
      filesMap.set(f.relativePath, { sourceSize: f.sourceSize, sourceVersion: f.sourceVersion, fileType: f.fileType });
    }

    const availableLanguages = Array.from(langMap.values()).sort((a, b) =>
      a.localeCompare(b, undefined, { sensitivity: 'base' })
    );
    const canonicalSelected = langMap.get(requestedLanguage.toLowerCase()) || requestedLanguage;
    const filteredItems = items.filter((item) => matchesAdmxLanguage(item, canonicalSelected));

    const result: AdmxPreviewResult = {
      previewId,
      sourceUrl,
      packageName,
      targetDir,
      fetchedAt: new Date().toISOString(),
      selectedLanguage: canonicalSelected,
      availableLanguages,
      totalFiles: filteredItems.length,
      counts: computeAdmxCounts(filteredItems),
      items,
    };
    admxPreviews.set(previewId, {
      result,
      extractedDir: null,
      filesMap,
      expiresAt: Date.now() + ADMX_PREVIEW_TTL_MS,
    });
    res.json(result);
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/policy/admx/import', requireAuth, requirePolicyAccess, async (req: AuthedRequest, res) => {
  cleanupExpiredAdmxPreviews();
  try {
    const previewId = cleanText(req.body?.previewId, 64);
    const runReset = Boolean(req.body?.runSysvolReset ?? true);
    const staged = admxPreviews.get(previewId);
    assertValid(Boolean(staged), 'Staged ADMX preview expired or not found. Fetch the URL again.');
    if (!staged) return;

    const requestedLang = req.body?.language !== undefined
      ? normalizeAdmxLanguage(req.body.language)
      : staged.result.selectedLanguage || 'en-US';
    const matchedLang = staged.result.availableLanguages.find(
      (lang) => lang.toLowerCase() === requestedLang.toLowerCase()
    );
    const selectedLanguage = matchedLang || requestedLang;
    const selectedItems = staged.result.items.filter((item) => matchesAdmxLanguage(item, selectedLanguage));

    const system = await inspectSystemStatus();
    const state = store.get();
    const backupId = `bkp-${Date.now()}`;
    const backupDir = path.join(ADMX_BACKUP_ROOT, backupId);
    const recordedFiles: AdmxBackupRecord['files'] = [];
    let addedCount = 0;
    let overwrittenCount = 0;
    let skippedCount = 0;
    let identicalCount = 0;
    let aclResetRan = false;

    if (system.mode === 'live') {
      fs.mkdirSync(staged.result.targetDir, { recursive: true });
      for (const item of selectedItems) {
        if (item.status === 'identical') {
          identicalCount++;
          continue;
        }
        if (item.status === 'skip_newer_local') {
          skippedCount++;
          continue;
        }
        const meta = staged.filesMap.get(item.relativePath);
        const destPath = safeJoinUnderRoot(staged.result.targetDir, item.relativePath);
        if (!meta?.fullPath || !destPath) continue;

        let previousSize: number | null = null;
        let previousModified: string | null = null;
        if (item.status === 'overwrite_older' && fs.existsSync(destPath)) {
          const st = fs.statSync(destPath);
          previousSize = st.size;
          previousModified = st.mtime.toISOString();
          const bkpFile = safeJoinUnderRoot(backupDir, item.relativePath);
          if (bkpFile) {
            fs.mkdirSync(path.dirname(bkpFile), { recursive: true });
            fs.copyFileSync(destPath, bkpFile);
          }
          overwrittenCount++;
        } else {
          addedCount++;
        }

        fs.mkdirSync(path.dirname(destPath), { recursive: true });
        fs.copyFileSync(meta.fullPath, destPath);
        recordedFiles.push({
          relativePath: item.relativePath,
          previousSize,
          previousModified,
          newSize: item.sourceSize,
          action: item.status === 'overwrite_older' ? 'overwritten' : 'added',
        });
      }

      if (runReset) {
        const resetRes = await runLiveSysvolReset();
        aclResetRan = resetRes.exitCode === 0;
      }

      if (staged.extractedDir) {
        try {
          fs.rmSync(staged.extractedDir, { recursive: true, force: true });
        } catch {
          // ignore
        }
      }
    } else {
      store.ensureSimulatorPolicySeed();
      if (!state.simPolicyDefs) state.simPolicyDefs = {};
      const nowIso = new Date().toISOString();
      for (const item of selectedItems) {
        if (item.status === 'identical') {
          identicalCount++;
          continue;
        }
        if (item.status === 'skip_newer_local') {
          skippedCount++;
          continue;
        }
        const key = `PolicyDefinitions/${item.relativePath}`;
        const prev = state.simPolicyDefs[key] || null;
        recordedFiles.push({
          relativePath: item.relativePath,
          previousSize: prev ? prev.size : null,
          previousModified: prev ? prev.mtime : null,
          newSize: item.sourceSize,
          action: item.status === 'overwrite_older' ? 'overwritten' : 'added',
        });
        state.simPolicyDefs[key] = {
          size: item.sourceSize,
          mtime: nowIso,
          version: item.sourceVersion,
        };
        if (item.status === 'overwrite_older') overwrittenCount++;
        else addedCount++;
      }
      aclResetRan = runReset;
    }

    admxPreviews.delete(previewId);

    const record: AdmxBackupRecord = {
      id: backupId,
      sourceUrl: staged.result.sourceUrl,
      packageName: staged.result.packageName,
      language: selectedLanguage,
      importedAt: new Date().toISOString(),
      actor: req.auth!.username,
      backupPath: backupDir,
      addedCount,
      overwrittenCount,
      skippedCount,
      identicalCount,
      aclResetRan,
      restoredAt: null,
      files: recordedFiles,
    };
    state.admxBackups.unshift(record);
    if (state.admxBackups.length > 50) state.admxBackups = state.admxBackups.slice(0, 50);
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'policy',
        summary: `Imported ADMX package ${record.packageName} [${selectedLanguage}] (${addedCount} new, ${overwrittenCount} overwritten with backup, ${skippedCount} skipped)`,
        command: `samba-admx import ${record.packageName} --lang ${selectedLanguage}${aclResetRan ? ' && samba-tool ntacl sysvolreset' : ''}`,
        mode: system.mode,
        exitCode: 0,
        durationMs: 420,
        stdout: `Target: ${staged.result.targetDir}\nLanguage: ${selectedLanguage}\nBackup saved: ${backupDir}`,
      })
    );
    clearAdmxCatalogCache();
    res.json({ record, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/policy/admx/restore/:backupId', requireAuth, requirePolicyAccess, async (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const system = await inspectSystemStatus();
    const record = state.admxBackups.find((b) => b.id === req.params.backupId);
    assertValid(Boolean(record), 'ADMX backup record not found.');
    if (!record) return;
    assertValid(!record.restoredAt, 'This ADMX import has already been rolled back.');

    const targetDir = resolveLiveAdmxTargetDir(system.realm);
    if (system.mode === 'live') {
      for (const f of record.files) {
        const destPath = safeJoinUnderRoot(targetDir, f.relativePath);
        if (!destPath) continue;
        if (f.action === 'overwritten') {
          const bkpFile = safeJoinUnderRoot(record.backupPath, f.relativePath);
          if (bkpFile && fs.existsSync(bkpFile)) {
            fs.mkdirSync(path.dirname(destPath), { recursive: true });
            fs.copyFileSync(bkpFile, destPath);
          }
        } else if (f.action === 'added' && fs.existsSync(destPath)) {
          fs.unlinkSync(destPath);
        }
      }
      await runLiveSysvolReset();
    } else {
      if (!state.simPolicyDefs) state.simPolicyDefs = {};
      for (const f of record.files) {
        const key = `PolicyDefinitions/${f.relativePath}`;
        if (f.action === 'overwritten' && f.previousSize !== null) {
          state.simPolicyDefs[key] = {
            size: f.previousSize,
            mtime: f.previousModified || new Date().toISOString(),
            version: 'restored',
          };
        } else if (f.action === 'added') {
          delete state.simPolicyDefs[key];
        }
      }
    }

    record.restoredAt = new Date().toISOString();
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'policy',
        summary: `Restored ADMX backup ${record.id} (${record.packageName})`,
        command: `samba-admx restore ${record.id} && samba-tool ntacl sysvolreset`,
        mode: system.mode,
        exitCode: 0,
        durationMs: 210,
        stdout: `Rolled back ${record.files.length} file changes.`,
      })
    );
    clearAdmxCatalogCache();
    res.json({ record, audit });
  } catch (err) {
    sendError(res, err);
  }
});

// SYSVOL Sync (DC-to-DC over SMB)
app.get('/api/policy/sysvol/peers', requireAuth, async (_req, res) => {
  try {
    const system = await inspectSystemStatus();
    const state = store.get();
    let peers: SysvolPeerDc[] = [];
    if (system.role === 'ad_dc') {
      if (system.mode === 'live') {
        peers = await listLivePeerDcs(
          { role: system.role, realm: system.realm, workgroup: system.workgroup, baseDn: system.baseDn },
          system.hostname
        );
      } else {
        store.ensureSimulatorPolicySeed();
        const realmLower = (system.realm || 'corp.example.com').toLowerCase();
        peers = [
          {
            hostname: system.hostname,
            fqdn: `${system.hostname}.${realmLower}`,
            ip: '10.20.0.10',
            site: system.site || 'Default-First-Site-Name',
            isLocal: true,
          },
          {
            hostname: 'dc02',
            fqdn: `dc02.${realmLower}`,
            ip: '10.20.0.11',
            site: system.site || 'Default-First-Site-Name',
            isLocal: false,
          },
          {
            hostname: 'dc03',
            fqdn: `dc03.${realmLower}`,
            ip: '10.20.4.11',
            site: 'Austin-Branch-Site',
            isLocal: false,
          },
        ];
      }
    }
    res.json({
      role: system.role,
      mode: system.mode,
      realm: system.realm,
      peers,
      runs: state.sysvolRuns,
    });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.post('/api/policy/sysvol/diff', requireAuth, requireCapability('manageDomain'), async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    if (system.role !== 'ad_dc') {
      res.status(409).json({ error: 'SYSVOL sync is only available on Active Directory Domain Controllers.' });
      return;
    }
    const peerDc = cleanText(req.body?.peerDc, 253);
    assertValid(isSafePeerHost(peerDc), 'Select or enter a valid peer Domain Controller hostname or IP.');
    const realm = system.realm || 'corp.example.com';

    let localFiles: Record<string, { size: number; mtime: string }> = {};
    let peerFiles: Record<string, { size: number; mtime: string }> = {};
    let command = `smbclient //${peerDc}/sysvol -k -D ${realm.toLowerCase()} -c 'recurse; ls'`;

    if (system.mode === 'live') {
      localFiles = listLiveSysvolFilesLocal(realm);
      const remoteRes = await listLiveSysvolFilesRemote(peerDc, realm);
      command = remoteRes.command;
      if (!remoteRes.ok) {
        res.status(502).json({ error: remoteRes.error || 'Could not inspect peer SYSVOL over SMB.' });
        return;
      }
      peerFiles = remoteRes.files;
    } else {
      store.ensureSimulatorPolicySeed();
      const sim = store.get().simSysvolFiles!;
      localFiles = sim.local;
      peerFiles = sim.peers[peerDc.toLowerCase()] || sim.peers[Object.keys(sim.peers)[0]] || {};
    }

    const allPaths = Array.from(new Set([...Object.keys(localFiles), ...Object.keys(peerFiles)])).sort((a, b) =>
      a.localeCompare(b, undefined, { sensitivity: 'base' })
    );

    const items: SysvolDiffItem[] = [];
    const counts = { localOnly: 0, peerOnly: 0, localNewer: 0, peerNewer: 0, identical: 0 };

    for (const rel of allPaths) {
      const loc = localFiles[rel] || null;
      const peer = peerFiles[rel] || null;
      let status: SysvolDiffStatus = 'identical';
      let defaultAction: SysvolDiffAction = 'skip';

      if (loc && !peer) {
        status = 'local_only';
        defaultAction = 'push';
        counts.localOnly++;
      } else if (!loc && peer) {
        status = 'peer_only';
        defaultAction = 'pull';
        counts.peerOnly++;
      } else if (loc && peer) {
        const locTime = new Date(loc.mtime).getTime();
        const peerTime = new Date(peer.mtime).getTime();
        if (Math.abs(locTime - peerTime) < 2000 && loc.size === peer.size) {
          status = 'identical';
          defaultAction = 'skip';
          counts.identical++;
        } else if (locTime > peerTime) {
          status = 'local_newer';
          defaultAction = 'push';
          counts.localNewer++;
        } else if (peerTime > locTime) {
          status = 'peer_newer';
          defaultAction = 'pull';
          counts.peerNewer++;
        } else {
          status = 'identical';
          defaultAction = 'skip';
          counts.identical++;
        }
      }

      items.push({
        relativePath: rel,
        sizeLocal: loc ? loc.size : null,
        sizePeer: peer ? peer.size : null,
        mtimeLocal: loc ? loc.mtime : null,
        mtimePeer: peer ? peer.mtime : null,
        status,
        defaultAction,
      });
    }

    res.json({
      peerDc,
      scannedAt: new Date().toISOString(),
      command,
      counts,
      items,
      localSysvolDir: resolveLiveSysvolRealmDir(realm),
    });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/policy/sysvol/sync', requireAuth, requireCapability('manageDomain'), async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    if (system.role !== 'ad_dc') {
      res.status(409).json({ error: 'SYSVOL sync is only available on Active Directory Domain Controllers.' });
      return;
    }
    const peerDc = cleanText(req.body?.peerDc, 253);
    assertValid(isSafePeerHost(peerDc), 'Invalid peer Domain Controller.');
    const directionModeRaw = String(req.body?.directionMode || 'newest_wins');
    const directionMode: SysvolSyncRun['directionMode'] = ['newest_wins', 'push_all', 'pull_all', 'custom'].includes(directionModeRaw)
      ? (directionModeRaw as SysvolSyncRun['directionMode'])
      : 'newest_wins';
    const runReset = Boolean(req.body?.runSysvolReset ?? true);
    const rawItems = Array.isArray(req.body?.items) ? req.body.items : [];
    assertValid(rawItems.length > 0, 'No SYSVOL items provided to sync.');

    const realm = system.realm || 'corp.example.com';
    const startedAt = new Date().toISOString();
    let pushedCount = 0;
    let pulledCount = 0;
    let skippedCount = 0;
    let aclResetRan = false;
    const errors: string[] = [];

    if (system.mode === 'live') {
      for (const entry of rawItems) {
        const rel = cleanText(entry?.relativePath, 512);
        const action = entry?.action === 'push' || entry?.action === 'pull' ? entry.action : 'skip';
        if (action === 'skip' || !rel) {
          skippedCount++;
          continue;
        }
        const tx = await transferLiveSysvolFile({
          direction: action,
          peerHost: peerDc,
          realm,
          relativePath: rel,
        });
        if (tx.ok) {
          if (action === 'push') pushedCount++;
          else pulledCount++;
        } else {
          errors.push(`${rel}: ${tx.error}`);
        }
      }
      if (runReset && pulledCount > 0) {
        const resetRes = await runLiveSysvolReset();
        aclResetRan = resetRes.exitCode === 0;
        if (resetRes.exitCode !== 0) {
          errors.push(`ntacl sysvolreset failed: ${resetRes.stderr}`);
        }
      }
    } else {
      store.ensureSimulatorPolicySeed();
      const sim = store.get().simSysvolFiles!;
      const peerKey = sim.peers[peerDc.toLowerCase()] ? peerDc.toLowerCase() : Object.keys(sim.peers)[0];
      const peerMap = sim.peers[peerKey];
      for (const entry of rawItems) {
        const rel = cleanText(entry?.relativePath, 512);
        const action = entry?.action === 'push' || entry?.action === 'pull' ? entry.action : 'skip';
        if (action === 'skip' || !rel) {
          skippedCount++;
          continue;
        }
        if (action === 'push' && sim.local[rel]) {
          peerMap[rel] = { ...sim.local[rel] };
          pushedCount++;
        } else if (action === 'pull' && peerMap[rel]) {
          sim.local[rel] = { ...peerMap[rel] };
          pulledCount++;
        } else {
          skippedCount++;
        }
      }
      aclResetRan = runReset && pulledCount > 0;
    }

    const completedAt = new Date().toISOString();
    const run: SysvolSyncRun = {
      id: `sync-${Date.now()}`,
      peerDc,
      startedAt,
      completedAt,
      actor: req.auth!.username,
      directionMode,
      pushedCount,
      pulledCount,
      skippedCount,
      aclResetRan,
      status: errors.length === 0 ? 'completed' : 'failed',
      summary:
        errors.length === 0
          ? `Synced SYSVOL with ${peerDc}: ${pushedCount} pushed, ${pulledCount} pulled, ${skippedCount} skipped`
          : `SYSVOL sync with ${peerDc} completed with ${errors.length} error(s)`,
      command: `smbclient //${peerDc}/sysvol -k (${directionMode}: push=${pushedCount}, pull=${pulledCount})${aclResetRan ? ' && samba-tool ntacl sysvolreset' : ''}`,
    };

    const state = store.get();
    state.sysvolRuns.unshift(run);
    if (state.sysvolRuns.length > 50) state.sysvolRuns = state.sysvolRuns.slice(0, 50);
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'sysvol',
        summary: run.summary,
        command: run.command,
        mode: system.mode,
        exitCode: errors.length === 0 ? 0 : 1,
        durationMs: Math.max(25, Date.parse(completedAt) - Date.parse(startedAt)),
        stdout: `Pushed: ${pushedCount}, Pulled: ${pulledCount}, Skipped: ${skippedCount}`,
        stderr: errors.join('\n'),
      })
    );
    res.status(errors.length === 0 ? 200 : 207).json({ run, errors, audit });
  } catch (err) {
    sendError(res, err);
  }
});

// Multi-Server Peer Discovery & Server-Side Federated Proxy
function canManagePeers(user: AuthUser): boolean {
  return user.role === 'root' || user.capabilities.manageAccessControl;
}

function canManageUpdates(user: AuthUser): boolean {
  return user.role === 'root' || user.capabilities.manageDomain || user.capabilities.editConfig;
}

function getPeerSessionStatus(localToken: string | undefined, peerId: string): PeerSessionStatus {
  if (!localToken) {
    return { peerId, authenticated: false, username: null, role: null, checkedAt: null };
  }
  const hit = peerSessions.get(peerSessionKey(localToken, peerId));
  if (!hit) {
    return { peerId, authenticated: false, username: null, role: null, checkedAt: null };
  }
  return {
    peerId,
    authenticated: true,
    username: hit.username,
    role: hit.role,
    checkedAt: hit.checkedAt,
    autoAuthenticated: Boolean(hit.autoAuthenticated),
  };
}

function sessionCanAutoAuth(localToken: string | undefined): boolean {
  if (!localToken) return false;
  const rec = sessions.get(localToken);
  return Boolean(rec && rec.user.accountType === 'ad' && rec.adCredential);
}

async function ensurePeerSession(
  localToken: string,
  peer: PeerServer,
  options: { forceRetry?: boolean } = {}
): Promise<{ session: PeerSessionEntry | null; error?: string; offline?: boolean }> {
  const key = peerSessionKey(localToken, peer.id);
  const existing = peerSessions.get(key);
  if (existing && !options.forceRetry) {
    return { session: existing };
  }

  const rec = sessions.get(localToken);
  if (!rec || rec.user.accountType !== 'ad' || !rec.adCredential) {
    return { session: null, error: `Sign in to ${peer.name} (${peer.host}) to access its settings.` };
  }

  if (!options.forceRetry) {
    const cooldown = peerAutoAuthCooldown.get(key);
    if (cooldown && cooldown.until > Date.now()) {
      return { session: null, error: cooldown.error };
    }
  }

  const creds = decryptEphemeralAdCredential(rec.adCredential);
  if (!creds) {
    return { session: null, error: `Sign in to ${peer.name} (${peer.host}) to access its settings.` };
  }

  const { mode } = detectActiveMode();
  if (mode === 'simulator') {
    const checkedAt = new Date().toISOString();
    peer.lastSeenAt = checkedAt;
    store.save();
    const simEntry: PeerSessionEntry = {
      token: `sim-peer-${crypto.randomUUID().slice(0, 12)}`,
      username: rec.user.username,
      role: rec.user.role,
      checkedAt,
      autoAuthenticated: true,
    };
    peerSessions.set(key, simEntry);
    peerAutoAuthCooldown.delete(key);
    return { session: simEntry };
  }

  try {
    const resp = await peerHttpRequest(peer, '/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        username: creds.principal,
        password: creds.password,
        accountType: 'ad',
      }),
      timeoutMs: 8000,
    });
    const parsed = resp.contentType.includes('application/json') ? JSON.parse(resp.bodyText || '{}') : {};
    if (resp.status >= 200 && resp.status < 300 && parsed?.token) {
      const checkedAt = new Date().toISOString();
      peer.lastSeenAt = checkedAt;
      store.save();
      const entry: PeerSessionEntry = {
        token: String(parsed.token),
        username: String(parsed.user?.username || rec.user.username),
        role: (parsed.user?.role || 'readonly') as UiRole,
        checkedAt,
        autoAuthenticated: true,
      };
      peerSessions.set(key, entry);
      peerAutoAuthCooldown.delete(key);
      return { session: entry };
    }
    const errMsg = parsed?.error || `Domain credentials were not accepted on ${peer.name}.`;
    peerAutoAuthCooldown.set(key, { until: Date.now() + 30_000, error: errMsg });
    return { session: null, error: errMsg };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : `Unable to reach ${peer.name}.`;
    peerAutoAuthCooldown.set(key, { until: Date.now() + 15_000, error: errMsg });
    return { session: null, error: errMsg, offline: true };
  }
}

async function peerHttpRequest(
  peer: PeerServer,
  targetPath: string,
  options: { method?: string; body?: string; bearerToken?: string; timeoutMs?: number } = {}
): Promise<{ status: number; contentType: string; bodyText: string }> {
  return new Promise((resolve, reject) => {
    const client = peer.protocol === 'https' ? https : http;
    const headers: Record<string, string> = {
      Accept: 'application/json',
    };
    if (options.body) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(Buffer.byteLength(options.body));
    }
    if (options.bearerToken) {
      headers.Authorization = `Bearer ${options.bearerToken}`;
    }

    const req = client.request(
      {
        hostname: peer.host,
        port: peer.port,
        path: targetPath,
        method: options.method || 'GET',
        headers,
        timeout: options.timeoutMs ?? 8000,
        rejectUnauthorized: peer.protocol === 'https' ? peer.verifyTls : undefined,
      },
      (resp) => {
        const chunks: Buffer[] = [];
        let total = 0;
        resp.on('data', (chunk: Buffer) => {
          total += chunk.length;
          if (total > 5 * 1024 * 1024) {
            req.destroy(new Error('Peer server response exceeded 5 MB limit.'));
            return;
          }
          chunks.push(chunk);
        });
        resp.on('end', () => {
          resolve({
            status: resp.statusCode || 502,
            contentType: String(resp.headers['content-type'] || 'application/json'),
            bodyText: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error(`Connection to peer ${peer.host}:${peer.port} timed out.`)));
    req.on('error', reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

app.get('/api/peers', requireAuth, (req: AuthedRequest, res) => {
  const canAutoAuth = sessionCanAutoAuth(req.authToken);
  const { mode } = detectActiveMode();
  const peers = store.get().peerServers.map((peer) => {
    const apiAvailable =
      mode === 'simulator'
        ? peer.apiAvailable ?? true
        : peer.apiAvailable === true
          ? true
          : peer.apiAvailable === false
            ? false
            : Boolean(peer.lastSeenAt);
    const gpoApiAvailable =
      mode === 'simulator'
        ? peer.gpoApiAvailable ?? true
        : apiAvailable && peer.gpoApiAvailable !== false;
    return {
      ...peer,
      apiAvailable,
      gpoApiAvailable,
      session: getPeerSessionStatus(req.authToken, peer.id),
      canAutoAuth,
    };
  });
  res.json({ peers, canManage: canManagePeers(req.auth!), canAutoAuth });
});

app.get('/api/peers/discover', requireAuth, async (_req, res) => {
  try {
    const system = await inspectSystemStatus();
    const state = store.get();
    const existingHosts = new Set(state.peerServers.map((p) => p.host.toLowerCase()));
    let discovered: DiscoveredPeer[] = [];

    if (system.mode === 'live' && system.role !== 'standalone') {
      const raw = await discoverLivePeersFromAdDns(
        { role: system.role, realm: system.realm, workgroup: system.workgroup, baseDn: system.baseDn },
        system.hostname
      );
      discovered = raw.map((d) => ({
        host: d.host,
        name: d.name,
        port: 3000,
        protocol: 'http',
        source: 'ad_dns',
        roleHint: d.roleHint,
        realmHint: d.realmHint,
        alreadyRegistered: existingHosts.has(d.host.toLowerCase()),
      }));
    } else if (system.role !== 'standalone') {
      const realmLower = (system.realm || 'corp.example.com').toLowerCase();
      const simCandidates: Array<{ host: string; name: string; roleHint: SambaRole }> = [
        { host: `dc02.${realmLower}`, name: 'DC02', roleHint: 'ad_dc' },
        { host: `dc03.${realmLower}`, name: 'DC03', roleHint: 'ad_dc' },
        { host: `fs01.${realmLower}`, name: 'FS01 (Member File Server)', roleHint: 'member' },
      ];
      discovered = simCandidates.map((c) => ({
        ...c,
        port: 3000,
        protocol: 'http',
        source: 'ad_dns',
        realmHint: system.realm,
        alreadyRegistered: existingHosts.has(c.host.toLowerCase()),
      }));
    }

    res.json({ discovered, realm: system.realm, role: system.role });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.post('/api/peers', requireAuth, (req: AuthedRequest, res) => {
  try {
    if (!canManagePeers(req.auth!)) {
      res.status(403).json({ error: 'Only administrators can register peer Samba servers.' });
      return;
    }
    const name = cleanText(req.body?.name, 80);
    const host = cleanText(req.body?.host, 253);
    const port = Number(req.body?.port ?? 3000);
    const protocol: 'http' | 'https' = req.body?.protocol === 'https' ? 'https' : 'http';
    const verifyTls = Boolean(req.body?.verifyTls ?? true);
    const source: 'manual' | 'ad_dns' = req.body?.source === 'ad_dns' ? 'ad_dns' : 'manual';
    const roleHint: SambaRole | null = ['standalone', 'member', 'ad_dc'].includes(req.body?.roleHint)
      ? req.body.roleHint
      : null;
    const realmHint = cleanText(req.body?.realmHint, 128) || null;

    assertValid(name.length > 0, 'Enter a display name for this Samba server.');
    assertValid(isSafePeerHost(host), 'Enter a valid IP address or hostname (no scheme or path).');
    assertValid(Number.isInteger(port) && port >= 1 && port <= 65535, 'Port must be between 1 and 65535.');

    const state = store.get();
    assertValid(
      !state.peerServers.some((p) => p.host.toLowerCase() === host.toLowerCase() && p.port === port),
      `A peer server at ${host}:${port} is already registered.`
    );

    const now = new Date().toISOString();
    const isSim = detectActiveMode().mode === 'simulator';
    const peer: PeerServer = {
      id: `peer-${crypto.randomUUID().slice(0, 8)}`,
      name,
      host,
      port,
      protocol,
      verifyTls,
      source,
      roleHint,
      realmHint,
      lastSeenAt: null,
      apiAvailable: isSim ? true : false,
      gpoApiAvailable: isSim ? true : undefined,
      apiCheckedAt: null,
      createdBy: req.auth!.username,
      createdAt: now,
      updatedAt: now,
    };
    state.peerServers.push(peer);
    store.save();

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'peer',
        summary: `Registered peer Samba server "${peer.name}" (${peer.protocol}://${peer.host}:${peer.port})`,
        command: `samba-console peer add ${peer.host}:${peer.port}`,
        mode: detectActiveMode().mode,
        exitCode: 0,
        durationMs: 10,
        stdout: `Source: ${peer.source}, verifyTls=${peer.verifyTls}`,
      })
    );
    res.status(201).json({ peer, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.put('/api/peers/:id', requireAuth, (req: AuthedRequest, res) => {
  try {
    if (!canManagePeers(req.auth!)) {
      res.status(403).json({ error: 'Only administrators can update peer Samba servers.' });
      return;
    }
    const state = store.get();
    const peer = state.peerServers.find((p) => p.id === req.params.id);
    assertValid(Boolean(peer), 'Peer server not found.');
    if (!peer) return;

    const prevEndpoint = `${peer.protocol}://${peer.host.toLowerCase()}:${peer.port}`;
    if (req.body?.name !== undefined) {
      const name = cleanText(req.body.name, 80);
      assertValid(name.length > 0, 'Display name cannot be empty.');
      peer.name = name;
    }
    if (req.body?.host !== undefined) {
      const host = cleanText(req.body.host, 253);
      assertValid(isSafePeerHost(host), 'Invalid peer host or IP address.');
      peer.host = host;
    }
    if (req.body?.port !== undefined) {
      const port = Number(req.body.port);
      assertValid(Number.isInteger(port) && port >= 1 && port <= 65535, 'Port must be between 1 and 65535.');
      peer.port = port;
    }
    if (req.body?.protocol === 'http' || req.body?.protocol === 'https') {
      peer.protocol = req.body.protocol;
    }
    if (typeof req.body?.verifyTls === 'boolean') {
      peer.verifyTls = req.body.verifyTls;
    }
    const nextEndpoint = `${peer.protocol}://${peer.host.toLowerCase()}:${peer.port}`;
    if (nextEndpoint !== prevEndpoint) {
      assertValid(
        !state.peerServers.some(
          (p) => p.id !== peer.id && p.host.toLowerCase() === peer.host.toLowerCase() && p.port === peer.port
        ),
        `A peer server at ${peer.host}:${peer.port} is already registered.`
      );
      clearPeerSessionsForPeerId(peer.id);
      peer.lastSeenAt = null;
      peer.apiAvailable = detectActiveMode().mode === 'simulator';
      peer.gpoApiAvailable = undefined;
      peer.apiCheckedAt = null;
    }
    peer.updatedAt = new Date().toISOString();
    store.save();
    res.json({ peer });
  } catch (err) {
    sendError(res, err);
  }
});

app.delete('/api/peers/:id', requireAuth, (req: AuthedRequest, res) => {
  try {
    if (!canManagePeers(req.auth!)) {
      res.status(403).json({ error: 'Only administrators can remove peer Samba servers.' });
      return;
    }
    const state = store.get();
    const idx = state.peerServers.findIndex((p) => p.id === req.params.id);
    assertValid(idx >= 0, 'Peer server not found.');
    const removed = state.peerServers[idx];
    state.peerServers.splice(idx, 1);
    store.save();
    clearPeerSessionsForPeerId(removed.id);

    const audit = store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'peer',
        summary: `Removed peer Samba server "${removed.name}" (${removed.host}:${removed.port})`,
        command: `samba-console peer remove ${removed.host}:${removed.port}`,
        mode: detectActiveMode().mode,
        exitCode: 0,
        durationMs: 8,
        stdout: 'Cleared cached peer sessions.',
      })
    );
    res.json({ ok: true, audit });
  } catch (err) {
    sendError(res, err);
  }
});

app.post('/api/peers/:id/test', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const peer = state.peerServers.find((p) => p.id === req.params.id);
    assertValid(Boolean(peer), 'Peer server not found.');
    if (!peer) return;

    const { mode } = detectActiveMode();
    if (mode === 'simulator') {
      peer.lastSeenAt = new Date().toISOString();
      store.save();
      res.json({
        reachable: true,
        status: {
          hostname: peer.host.split('.')[0],
          role: peer.roleHint || 'member',
          realm: peer.realmHint || state.realm,
          mode: 'simulator',
        },
        checkedAt: peer.lastSeenAt,
      });
      return;
    }

    const checkedAt = new Date().toISOString();
    const resp = await peerHttpRequest(peer, '/api/system/status', { method: 'GET', timeoutMs: 6000 });
    if (resp.status >= 200 && resp.status < 300) {
      let data: SystemStatus;
      try {
        data = JSON.parse(resp.bodyText) as SystemStatus;
      } catch {
        peer.apiAvailable = false;
        peer.gpoApiAvailable = false;
        peer.apiCheckedAt = checkedAt;
        store.save();
        res.status(502).json({ reachable: false, error: 'Peer did not return valid Samba Console API status JSON.' });
        return;
      }
      peer.lastSeenAt = checkedAt;
      peer.apiAvailable = true;
      peer.apiCheckedAt = checkedAt;
      peer.roleHint = data.role;
      peer.realmHint = data.realm;
      store.save();
      res.json({ reachable: true, status: data, checkedAt: peer.lastSeenAt });
      return;
    }
    peer.apiAvailable = false;
    peer.gpoApiAvailable = false;
    peer.apiCheckedAt = checkedAt;
    store.save();
    res.status(502).json({ reachable: false, error: `Peer responded with HTTP ${resp.status}.` });
  } catch (err) {
    const peer = store.get().peerServers.find((p) => p.id === req.params.id);
    if (peer) {
      peer.apiAvailable = false;
      peer.gpoApiAvailable = false;
      peer.apiCheckedAt = new Date().toISOString();
      store.save();
    }
    res.status(502).json({ reachable: false, error: err instanceof Error ? err.message : 'Unable to reach peer server.' });
  }
});

app.post('/api/peers/:id/auth', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const peer = state.peerServers.find((p) => p.id === req.params.id);
    assertValid(Boolean(peer), 'Peer server not found.');
    if (!peer || !req.authToken) return;

    const username = cleanText(req.body?.username || req.auth!.username, 128);
    const password = String(req.body?.password || '');
    const accountType: 'unix' | 'ad' = req.body?.accountType === 'unix' || req.body?.accountType === 'ad'
      ? req.body.accountType
      : req.auth!.accountType;

    assertValid(username.length > 0 && password.length > 0, 'Username and password are required.');

    const { mode } = detectActiveMode();
    if (mode === 'simulator') {
      const checkedAt = new Date().toISOString();
      peer.lastSeenAt = checkedAt;
      store.save();
      peerSessions.set(peerSessionKey(req.authToken, peer.id), {
        token: `sim-peer-${crypto.randomUUID().slice(0, 12)}`,
        username,
        role: req.auth!.role,
        checkedAt,
      });
      res.json({ ok: true, session: getPeerSessionStatus(req.authToken, peer.id) });
      return;
    }

    const resp = await peerHttpRequest(peer, '/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password, accountType }),
      timeoutMs: 10_000,
    });
    const parsed = resp.contentType.includes('application/json') ? JSON.parse(resp.bodyText || '{}') : {};
    if (resp.status < 200 || resp.status >= 300 || !parsed?.token) {
      if (resp.status === 404) {
        peer.apiAvailable = false;
        peer.gpoApiAvailable = false;
        peer.apiCheckedAt = new Date().toISOString();
        store.save();
      }
      res.status(resp.status === 403 ? 403 : 401).json({
        error: parsed?.error || 'Peer server rejected your credentials.',
      });
      return;
    }

    const checkedAt = new Date().toISOString();
    peer.lastSeenAt = checkedAt;
    peer.apiAvailable = true;
    peer.apiCheckedAt = checkedAt;
    store.save();
    peerSessions.set(peerSessionKey(req.authToken, peer.id), {
      token: String(parsed.token),
      username: String(parsed.user?.username || username),
      role: (parsed.user?.role || 'readonly') as UiRole,
      checkedAt,
      autoAuthenticated: false,
    });
    peerAutoAuthCooldown.delete(peerSessionKey(req.authToken, peer.id));

    store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'peer',
        summary: `Authenticated session to peer server "${peer.name}" as ${username}`,
        command: `peer-proxy login ${peer.host}:${peer.port} (${username})`,
        mode,
        exitCode: 0,
        durationMs: 44,
        stdout: 'Peer session token cached in memory for current user session.',
      })
    );
    res.json({ ok: true, session: getPeerSessionStatus(req.authToken, peer.id) });
  } catch (err) {
    res.status(502).json({ error: err instanceof Error ? err.message : 'Unable to authenticate with peer server.' });
  }
});

// Silently test current session's in-memory domain credentials against a peer server before prompting
app.post('/api/peers/:id/auto-auth', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const state = store.get();
    const peer = state.peerServers.find((p) => p.id === req.params.id);
    assertValid(Boolean(peer), 'Peer server not found.');
    if (!peer || !req.authToken) return;

    const result = await ensurePeerSession(req.authToken, peer, { forceRetry: Boolean(req.body?.force) });
    if (result.session) {
      res.json({
        authenticated: true,
        session: getPeerSessionStatus(req.authToken, peer.id),
      });
      return;
    }
    res.json({
      authenticated: false,
      offline: Boolean(result.offline),
      error: result.error || `Sign in required on ${peer.name}.`,
      session: getPeerSessionStatus(req.authToken, peer.id),
    });
  } catch (err) {
    res.json({
      authenticated: false,
      offline: true,
      error: err instanceof Error ? err.message : 'Unable to test domain credentials on peer server.',
    });
  }
});

app.post('/api/peers/:id/logout', requireAuth, async (req: AuthedRequest, res) => {
  const peer = store.get().peerServers.find((p) => p.id === req.params.id);
  if (req.authToken && peer) {
    const key = peerSessionKey(req.authToken, peer.id);
    const cached = peerSessions.get(key);
    peerSessions.delete(key);
    if (cached && detectActiveMode().mode === 'live') {
      try {
        await peerHttpRequest(peer, '/api/auth/logout', { method: 'POST', bearerToken: cached.token, timeoutMs: 4000 });
      } catch {
        // ignore network disconnect on logout
      }
    }
  }
  res.json({ ok: true });
});

// Strict server-side proxy: only forwards to registered peer IDs and safe /api/* paths
const BLOCKED_PROXY_PREFIXES = ['/api/auth/setup-root', '/api/peers', '/api/nextcloud'];

app.all('/api/peers/:id/proxy/*', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const peer = store.get().peerServers.find((p) => p.id === req.params.id);
    if (!peer) {
      res.status(404).json({ error: 'Peer server not found.' });
      return;
    }
    const rawSubPath = String((req.params as Record<string, string>)[0] || '');
    const cleanedSubPath = rawSubPath.replace(/^\/+/, '');
    if (!cleanedSubPath || cleanedSubPath.includes('..') || cleanedSubPath.includes('\\') || cleanedSubPath.includes('\0')) {
      res.status(400).json({ error: 'Invalid proxy path.' });
      return;
    }
    const qsIdx = req.originalUrl.indexOf('?');
    const querySuffix = qsIdx >= 0 ? req.originalUrl.slice(qsIdx) : '';
    const targetApiPath = `/api/${cleanedSubPath}${querySuffix}`;

    if (BLOCKED_PROXY_PREFIXES.some((prefix) => targetApiPath.startsWith(prefix))) {
      res.status(403).json({ error: 'This endpoint cannot be accessed via the peer proxy.' });
      return;
    }

    let session = req.authToken ? peerSessions.get(peerSessionKey(req.authToken, peer.id)) : undefined;
    if (!session && req.authToken) {
      const autoRes = await ensurePeerSession(req.authToken, peer);
      if (autoRes.session) {
        session = autoRes.session;
      } else if (autoRes.offline) {
        res.status(502).json({ error: autoRes.error || `Unable to reach ${peer.name}.` });
        return;
      }
    }
    if (!session) {
      res.status(401).json({
        needsPeerAuth: true,
        peerId: peer.id,
        peerName: peer.name,
        error: `Sign in to ${peer.name} (${peer.host}) to access its settings.`,
      });
      return;
    }

    // Simulator mode returns safe synthetic peer overview/shares/gpo/updates snapshots for immediate UI testing
    if (detectActiveMode().mode === 'simulator') {
      if (cleanedSubPath === 'system/status') {
        const localStatus = await inspectSystemStatus();
        res.json({
          ...localStatus,
          hostname: peer.host.split('.')[0],
          role: peer.roleHint || 'member',
          realm: peer.realmHint || store.get().realm,
        });
        return;
      }
      if (cleanedSubPath === 'overview') {
        const localStatus = await inspectSystemStatus();
        res.json({
          system: {
            ...localStatus,
            hostname: peer.host.split('.')[0],
            role: peer.roleHint || 'member',
            realm: peer.realmHint || localStatus.realm,
          },
          counts: {
            shares: 3,
            users: store.get().adUsers.length,
            enabledUsers: store.get().adUsers.filter((u) => u.enabled).length,
            groups: store.get().adGroups.length,
            ous: store.get().ous.length,
            sessions: 2,
            locks: 1,
            accessRules: store.get().accessRules.length,
          },
          recentAudit: store.get().auditLog.slice(0, 10),
          unixPrincipals: readUnixPrincipals(),
        });
        return;
      }
      if (cleanedSubPath === 'shares' && req.method === 'GET') {
        res.json({ shares: store.getSharesWithCounts() });
        return;
      }
      if (cleanedSubPath === 'shares' && req.method === 'POST') {
        const validated = validateSharePayload((req.body || {}) as Record<string, unknown>);
        const currentConf = getActiveSmbConf();
        const updatedConf = upsertShareInSmbConf(currentConf, validated);
        store.get().smbConf = updatedConf;
        store.save();
        res.status(201).json({ share: validated });
        return;
      }
      if (cleanedSubPath.startsWith('shares/') && (req.method === 'PUT' || req.method === 'DELETE')) {
        const shareName = decodeURIComponent(cleanedSubPath.slice('shares/'.length));
        const currentConf = getActiveSmbConf();
        if (req.method === 'PUT') {
          const validated = validateSharePayload((req.body || {}) as Record<string, unknown>, shareName);
          store.get().smbConf = upsertShareInSmbConf(currentConf, validated);
          store.save();
          res.json({ share: validated });
        } else {
          store.get().smbConf = removeShareFromSmbConf(currentConf, shareName);
          store.save();
          res.json({ ok: true });
        }
        return;
      }
      if (cleanedSubPath === 'filesystem/browse' && req.method === 'GET') {
        const userCanCreate = req.auth!.role === 'root' || req.auth!.capabilities.manageShares;
        const requestedPath = typeof req.query.path === 'string' ? req.query.path : undefined;
        try {
          res.json(browseFilesystemDirectories(requestedPath, 'simulator', userCanCreate));
        } catch (err) {
          if (err instanceof FsRouteError) {
            res.status(err.statusCode).json({ error: err.message });
            return;
          }
          sendError(res, err);
        }
        return;
      }
      if (cleanedSubPath === 'filesystem/mkdir' && req.method === 'POST') {
        const canManageShares = req.auth!.role === 'root' || req.auth!.capabilities.manageShares;
        if (!canManageShares) {
          res.status(403).json({ error: 'You do not have permission to create directories.' });
          return;
        }
        try {
          const created = createFilesystemDirectory(req.body?.parentPath, req.body?.name, 'simulator');
          const audit = store.appendAudit(
            createAuditEntry({
              actor: req.auth!.username,
              actorType: req.auth!.accountType,
              category: 'share',
              summary: `Created directory ${created.path} on ${peer.name}`,
              command: `mkdir -m 0775 ${created.path}`,
              mode: 'simulator',
              exitCode: 0,
              durationMs: 14,
              stdout: `Created directory ${created.path} on ${peer.name}.`,
            })
          );
          res.status(201).json({ ...created, audit });
        } catch (err) {
          if (err instanceof FsRouteError) {
            res.status(err.statusCode).json({ error: err.message });
            return;
          }
          sendError(res, err);
        }
        return;
      }
      if (cleanedSubPath === 'principals') {
        const state = store.get();
        res.json({
          unix: readUnixPrincipals(),
          adUsers: state.adUsers.map((u) => ({
            name: u.samAccountName,
            displayName: u.displayName,
            domainPrincipal: `${state.workgroup}\\${u.samAccountName}`,
          })),
          adGroups: state.adGroups.map((g) => ({
            name: g.samAccountName,
            displayName: g.displayName || g.samAccountName,
            domainPrincipal: `@${state.workgroup}\\${g.samAccountName}`,
          })),
        });
        return;
      }
      if (cleanedSubPath === 'ad/gpos' && req.method === 'GET') {
        store.ensureSimulatorGpoSeed();
        const state = store.get();
        res.json({
          role: 'ad_dc',
          mode: 'simulator',
          realm: peer.realmHint || state.realm,
          baseDn: state.baseDn,
          gpos: state.simGpos || [],
          containers: buildSimulatorContainers(state),
          principals: buildGpoPrincipalsList(state.adGroups, state.adUsers),
          source: `peer:${peer.name}`,
        });
        return;
      }
      if (cleanedSubPath.startsWith('ad/gpos/templates')) {
        const lang = typeof req.query.language === 'string' ? req.query.language : 'en-US';
        res.json(buildSimulatorAdmxCatalog(lang));
        return;
      }
      if (cleanedSubPath === 'system/updates/check') {
        res.json(await checkGithubForUpdates({ force: req.query.force === '1' }));
        return;
      }
      if (cleanedSubPath === 'system/updates/install' && req.method === 'POST') {
        const status = triggerSelfUpdate({
          ref: typeof req.body?.ref === 'string' ? req.body.ref : undefined,
          commitSha: typeof req.body?.commitSha === 'string' ? req.body.commitSha : null,
          versionLabel: typeof req.body?.versionLabel === 'string' ? req.body.versionLabel : null,
          targetLabel: typeof req.body?.targetLabel === 'string' ? req.body.targetLabel : undefined,
          forceLiveMode: false,
        });
        res.json({ ok: true, status });
        return;
      }
      if (cleanedSubPath === 'config') {
        const raw = getActiveSmbConf();
        res.json({ path: SMB_CONF_PATH, raw, validation: validateSmbConfLocally(raw) });
        return;
      }
    }

    const method = req.method.toUpperCase();
    const bodyStr = ['POST', 'PUT', 'PATCH'].includes(method) ? JSON.stringify(req.body || {}) : undefined;
    let resp = await peerHttpRequest(peer, targetApiPath, {
      method,
      body: bodyStr,
      bearerToken: session.token,
      timeoutMs: 12_000,
    });

    // If cached peer session expired, transparently re-test domain credentials once before prompting
    if (resp.status === 401 && req.authToken) {
      peerSessions.delete(peerSessionKey(req.authToken, peer.id));
      const retry = await ensurePeerSession(req.authToken, peer, { forceRetry: true });
      if (retry.session) {
        resp = await peerHttpRequest(peer, targetApiPath, {
          method,
          body: bodyStr,
          bearerToken: retry.session.token,
          timeoutMs: 12_000,
        });
      }
    }

    if (resp.status === 401 && req.authToken) {
      peerSessions.delete(peerSessionKey(req.authToken, peer.id));
      res.status(401).json({
        needsPeerAuth: true,
        peerId: peer.id,
        peerName: peer.name,
        error: `Your session on ${peer.name} expired. Please sign in again.`,
      });
      return;
    }

    const isGpoPath = cleanedSubPath === 'ad/gpos' || cleanedSubPath.startsWith('ad/gpos/');
    if (isGpoPath) {
      const checkedAt = new Date().toISOString();
      if (resp.status === 404) {
        peer.gpoApiAvailable = false;
        peer.apiCheckedAt = checkedAt;
        store.save();
      } else if (resp.status >= 200 && resp.status < 300) {
        peer.gpoApiAvailable = true;
        peer.apiAvailable = true;
        peer.apiCheckedAt = checkedAt;
        store.save();
      }
    }

    res.status(resp.status).type(resp.contentType).send(resp.bodyText);
  } catch (err) {
    const peer = store.get().peerServers.find((p) => p.id === req.params.id);
    if (peer) {
      peer.apiAvailable = false;
      peer.gpoApiAvailable = false;
      peer.apiCheckedAt = new Date().toISOString();
      store.save();
    }
    res.status(502).json({ error: err instanceof Error ? err.message : 'Peer proxy request failed.' });
  }
});

async function collectFleetShares(localToken: string): Promise<{
  system: SystemStatus;
  shares: FleetShareEntry[];
  servers: FleetShareServerStatus[];
}> {
  const system = await inspectSystemStatus();
  const { mode, binaries } = detectActiveMode();
  const detected = detectConfigFromSmbConf(getActiveSmbConf());
  const sessionData =
    mode === 'live' && binaries.smbstatus
      ? await readLiveSmbSessions()
      : { sessions: store.get().sessions, locks: store.get().locks };

  const localShares: FleetShareEntry[] = detected.shares.map((s) => ({
    ...s,
    activeConnections: sessionData.sessions.filter((sess) =>
      sess.shareNames.some((n) => n.toLowerCase() === s.name.toLowerCase())
    ).length,
    serverId: 'local',
    serverName: system.hostname,
    serverHost: system.hostname,
    serverRole: system.role,
    isLocal: true,
  }));

  const servers: FleetShareServerStatus[] = [
    {
      serverId: 'local',
      name: system.hostname,
      host: system.hostname,
      role: system.role,
      isLocal: true,
      status: 'ok',
      error: null,
      shareCount: localShares.length,
    },
  ];
  const allShares: FleetShareEntry[] = [...localShares];

  const peers = store.get().peerServers;
  const peerResults = await Promise.all(
    peers.map(async (peer) => {
      const authRes = await ensurePeerSession(localToken, peer);
      if (!authRes.session) {
        return {
          server: {
            serverId: peer.id,
            name: peer.name,
            host: peer.host,
            role: peer.roleHint || ('member' as SambaRole),
            isLocal: false,
            status: authRes.offline ? ('offline' as const) : ('auth_required' as const),
            error: authRes.error || `Sign in required on ${peer.name}.`,
            shareCount: 0,
          },
          shares: [] as FleetShareEntry[],
        };
      }

      if (mode === 'simulator') {
        const baseShares = store.getSharesWithCounts().map((s) => ({
          ...s,
          serverId: peer.id,
          serverName: peer.name,
          serverHost: peer.host,
          serverRole: peer.roleHint || ('member' as SambaRole),
          isLocal: false,
        }));
        return {
          server: {
            serverId: peer.id,
            name: peer.name,
            host: peer.host,
            role: peer.roleHint || ('member' as SambaRole),
            isLocal: false,
            status: 'ok' as const,
            error: null,
            shareCount: baseShares.length,
          },
          shares: baseShares,
        };
      }

      try {
        let resp = await peerHttpRequest(peer, '/api/shares', {
          method: 'GET',
          bearerToken: authRes.session.token,
          timeoutMs: 8000,
        });
        if (resp.status === 401) {
          peerSessions.delete(peerSessionKey(localToken, peer.id));
          const retry = await ensurePeerSession(localToken, peer, { forceRetry: true });
          if (retry.session) {
            resp = await peerHttpRequest(peer, '/api/shares', {
              method: 'GET',
              bearerToken: retry.session.token,
              timeoutMs: 8000,
            });
          }
        }
        if (resp.status === 401) {
          peerSessions.delete(peerSessionKey(localToken, peer.id));
          return {
            server: {
              serverId: peer.id,
              name: peer.name,
              host: peer.host,
              role: peer.roleHint || ('member' as SambaRole),
              isLocal: false,
              status: 'auth_required' as const,
              error: `Session expired on ${peer.name}.`,
              shareCount: 0,
            },
            shares: [] as FleetShareEntry[],
          };
        }
        if (resp.status < 200 || resp.status >= 300) {
          return {
            server: {
              serverId: peer.id,
              name: peer.name,
              host: peer.host,
              role: peer.roleHint || ('member' as SambaRole),
              isLocal: false,
              status: 'offline' as const,
              error: `HTTP ${resp.status} from ${peer.name}.`,
              shareCount: 0,
            },
            shares: [] as FleetShareEntry[],
          };
        }
        const parsed = JSON.parse(resp.bodyText || '{}') as { shares?: SmbShare[] };
        const list = Array.isArray(parsed.shares) ? parsed.shares : [];
        const mapped: FleetShareEntry[] = list.map((s) => ({
          ...s,
          serverId: peer.id,
          serverName: peer.name,
          serverHost: peer.host,
          serverRole: peer.roleHint || ('member' as SambaRole),
          isLocal: false,
        }));
        return {
          server: {
            serverId: peer.id,
            name: peer.name,
            host: peer.host,
            role: peer.roleHint || ('member' as SambaRole),
            isLocal: false,
            status: 'ok' as const,
            error: null,
            shareCount: mapped.length,
          },
          shares: mapped,
        };
      } catch (err) {
        return {
          server: {
            serverId: peer.id,
            name: peer.name,
            host: peer.host,
            role: peer.roleHint || ('member' as SambaRole),
            isLocal: false,
            status: 'offline' as const,
            error: err instanceof Error ? err.message : `Unable to reach ${peer.name}.`,
            shareCount: 0,
          },
          shares: [] as FleetShareEntry[],
        };
      }
    })
  );

  for (const r of peerResults) {
    servers.push(r.server);
    allShares.push(...r.shares);
  }

  return { system, shares: allShares, servers };
}

// Unified multi-server shares aggregator (auto-tests AD domain credentials on each registered peer)
app.get('/api/fleet/shares', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const result = await collectFleetShares(req.authToken!);
    const payload: FleetSharesResponse = { shares: result.shares, servers: result.servers };
    res.json(payload);
  } catch (err) {
    sendError(res, err, 500);
  }
});

// ---------------------------------------------------------------------------
// Nextcloud AIO External Storage Sync Connector
// ---------------------------------------------------------------------------

function canManageNextcloud(user: AuthUser): boolean {
  return user.role === 'root' || user.capabilities.manageDomain || user.capabilities.editConfig;
}

function wantsNdjsonStream(req: Request): boolean {
  const accept = String(req.headers.accept || '').toLowerCase();
  return req.query.stream === '1' || req.query.stream === 'true' || accept.includes('application/x-ndjson');
}

function initNdjsonStream(res: Response): void {
  res.status(200);
  res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('X-Accel-Buffering', 'no');
  if (typeof res.flushHeaders === 'function') {
    res.flushHeaders();
  }
}

function writeNdjsonEvent(res: Response, event: NextcloudProgressEvent): void {
  if (res.writableEnded) return;
  res.write(`${JSON.stringify(event)}\n`);
  const maybeFlush = (res as Response & { flush?: () => void }).flush;
  if (typeof maybeFlush === 'function') {
    maybeFlush.call(res);
  }
}

type NextcloudOverviewProgressFn = (update: {
  stage: string;
  message: string;
  detail?: string;
  percent: number;
}) => void;

async function buildNextcloudOverviewForServer(
  ncServer: NextcloudServer,
  localToken: string,
  onProgress?: NextcloudOverviewProgressFn
): Promise<NextcloudSharesOverviewResponse> {
  const peerCount = store.get().peerServers.length;
  onProgress?.({
    stage: 'discover_shares',
    message:
      peerCount > 0
        ? `Discovering Samba shares on local server and ${peerCount} peer server${peerCount === 1 ? '' : 's'}...`
        : 'Discovering Samba shares on local server...',
    percent: 12,
  });

  const fleet = await collectFleetShares(localToken);
  const system = fleet.system;
  const okServers = fleet.servers.filter((s) => s.status === 'ok').length;
  onProgress?.({
    stage: 'shares_discovered',
    message: `Discovered ${fleet.shares.length} Samba share${fleet.shares.length === 1 ? '' : 's'} across ${okServers} server${okServers === 1 ? '' : 's'}.`,
    detail: fleet.servers.map((s) => `${s.name} (${s.shareCount})`).join(' · '),
    percent: 34,
  });

  const isLiveAd = system.mode === 'live' && system.role !== 'standalone';
  let adGroups: AdGroup[] = [];
  if (isLiveAd) {
    onProgress?.({
      stage: 'load_ad_groups',
      message: 'Loading Active Directory groups for share permission matching...',
      percent: 45,
    });
  }
  try {
    adGroups = isLiveAd
      ? await readLiveAdGroups({
          role: system.role,
          realm: system.realm,
          workgroup: system.workgroup,
          baseDn: system.baseDn,
        })
      : store.get().adGroups;
  } catch {
    adGroups = store.get().adGroups;
  }

  onProgress?.({
    stage: 'query_nextcloud',
    message: `Connecting to ${ncServer.name} (${ncServer.sshHost}) over SSH...`,
    detail: `docker exec -u www-data ${ncServer.containerName} php occ files_external:list --output=json`,
    percent: 60,
  });

  const listRes = await invokeNextcloudWrapper(ncServer, { action: 'list' }, system.mode, store);
  const liveMounts = listRes.ok && listRes.mounts ? listRes.mounts : [];
  if (listRes.hostKeyFingerprint && listRes.hostKeyFingerprint !== ncServer.hostKeyFingerprint) {
    ncServer.hostKeyFingerprint = listRes.hostKeyFingerprint;
    store.save();
  }

  onProgress?.({
    stage: 'reconcile',
    message: listRes.ok
      ? `Found ${liveMounts.length} Nextcloud external mount${liveMounts.length === 1 ? '' : 's'}; matching against Samba shares...`
      : `Nextcloud SSH check failed (${listRes.error || 'unreachable'}).`,
    detail: listRes.ok ? `SSH completed in ${listRes.durationMs}ms` : undefined,
    percent: 88,
  });

  const reconciled = reconcileSharesWithNextcloud({
    ncServer,
    fleetShares: fleet.shares,
    liveMounts,
    overrides: store.get().nextcloudShareOverrides,
    adGroups,
    realm: system.realm,
    workgroup: system.workgroup,
  });

  return {
    server: ncServer,
    reachable: listRes.ok,
    connectionError: listRes.ok ? null : listRes.error || 'Unable to query Nextcloud over SSH.',
    checkedAt: new Date().toISOString(),
    mode: system.mode,
    fleetServers: fleet.servers,
    shares: reconciled.shares,
    unmanagedMounts: reconciled.unmanagedMounts,
    summary: reconciled.summary,
  };
}

app.get('/api/nextcloud/servers', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    const servers = store.get().nextcloudServers;
    res.json({
      servers,
      canManage: canManageNextcloud(req.auth!),
      defaultDomain: system.workgroup || (system.realm ? system.realm.split('.')[0].toUpperCase() : ''),
    });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.post('/api/nextcloud/servers', requireAuth, async (req: AuthedRequest, res) => {
  try {
    if (!canManageNextcloud(req.auth!)) {
      res.status(403).json({ error: 'Administrator privileges are required to configure Nextcloud servers.' });
      return;
    }
    const body = (req.body || {}) as Record<string, unknown>;
    const name = String(body.name || '').trim();
    const sshHost = String(body.sshHost || '').trim();
    const sshPort = Number(body.sshPort ?? 22);
    const sshUser = String(body.sshUser || DEFAULT_NEXTCLOUD_SSH_USER).trim();
    const containerName = String(body.containerName || DEFAULT_NEXTCLOUD_CONTAINER).trim();
    const defaultDomain = String(body.defaultDomain || '').trim();

    if (!name || !isSafeSingleLineText(name, 80)) {
      res.status(400).json({ error: 'Please provide a valid display name (up to 80 characters).' });
      return;
    }
    if (!isValidSshHost(sshHost)) {
      res.status(400).json({ error: 'Please provide a valid SSH hostname or IP address.' });
      return;
    }
    if (!Number.isInteger(sshPort) || sshPort < 1 || sshPort > 65535) {
      res.status(400).json({ error: 'SSH port must be between 1 and 65535.' });
      return;
    }
    if (!isValidSshUser(sshUser)) {
      res.status(400).json({
        error: 'SSH username must start with a lowercase letter or underscore and contain only a-z, 0-9, _, or -.',
      });
      return;
    }
    if (!isValidContainerName(containerName)) {
      res.status(400).json({ error: 'Invalid Docker container name.' });
      return;
    }
    if (!isValidSmbDomain(defaultDomain)) {
      res.status(400).json({ error: 'Invalid SMB domain or workgroup name.' });
      return;
    }

    const system = await inspectSystemStatus();
    const id = `nc-${crypto.randomBytes(6).toString('hex')}`;
    const keyInfo = ensureNextcloudSshKey(id, `samba-console@${system.hostname}`);
    const now = new Date().toISOString();
    const defaultOptions = normalizeNextcloudMountOptions(
      (body.defaultOptions || {}) as Record<string, unknown>,
      DEFAULT_NEXTCLOUD_OPTIONS
    );

    const server: NextcloudServer = {
      id,
      name,
      sshHost,
      sshPort,
      sshUser,
      containerName,
      defaultDomain: defaultDomain || system.workgroup || '',
      defaultOptions,
      sshPublicKey: keyInfo.publicKey,
      sshKeyFingerprint: keyInfo.fingerprint,
      hostKeyFingerprint: null,
      createdAt: now,
      updatedAt: now,
      lastTestedAt: null,
      lastTestOk: null,
      lastTestMessage: null,
      lastMountCount: null,
    };

    store.get().nextcloudServers.push(server);
    store.save();

    const setup = buildNextcloudSetupBundle(server);
    store.appendAudit({
      actor: req.auth!.username,
      actorType: req.auth!.accountType,
      category: 'nextcloud',
      summary: `Added Nextcloud server "${server.name}" (${server.sshUser}@${server.sshHost}:${server.sshPort})`,
      command: `ssh-keygen -t ed25519 (${server.sshKeyFingerprint})`,
      mode: system.mode,
      exitCode: 0,
      durationMs: 1,
      stdout: `Generated SSH key ${server.sshKeyFingerprint} for container ${server.containerName}`,
      stderr: '',
    });

    res.status(201).json({ server, setup });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.put('/api/nextcloud/servers/:id', requireAuth, async (req: AuthedRequest, res) => {
  try {
    if (!canManageNextcloud(req.auth!)) {
      res.status(403).json({ error: 'Administrator privileges are required to update Nextcloud servers.' });
      return;
    }
    const id = String(req.params.id || '').trim();
    if (!isValidNextcloudServerId(id)) {
      res.status(400).json({ error: 'Invalid Nextcloud server ID.' });
      return;
    }
    const server = store.get().nextcloudServers.find((s) => s.id === id);
    if (!server) {
      res.status(404).json({ error: 'Nextcloud server not found.' });
      return;
    }

    const body = (req.body || {}) as Record<string, unknown>;
    const name = body.name !== undefined ? String(body.name).trim() : server.name;
    const sshHost = body.sshHost !== undefined ? String(body.sshHost).trim() : server.sshHost;
    const sshPort = body.sshPort !== undefined ? Number(body.sshPort) : server.sshPort;
    const sshUser = body.sshUser !== undefined ? String(body.sshUser).trim() : server.sshUser;
    const containerName =
      body.containerName !== undefined ? String(body.containerName).trim() : server.containerName;
    const defaultDomain =
      body.defaultDomain !== undefined ? String(body.defaultDomain).trim() : server.defaultDomain;

    if (!name || !isSafeSingleLineText(name, 80)) {
      res.status(400).json({ error: 'Please provide a valid display name.' });
      return;
    }
    if (!isValidSshHost(sshHost)) {
      res.status(400).json({ error: 'Please provide a valid SSH hostname or IP address.' });
      return;
    }
    if (!Number.isInteger(sshPort) || sshPort < 1 || sshPort > 65535) {
      res.status(400).json({ error: 'SSH port must be between 1 and 65535.' });
      return;
    }
    if (!isValidSshUser(sshUser)) {
      res.status(400).json({ error: 'Invalid SSH username.' });
      return;
    }
    if (!isValidContainerName(containerName)) {
      res.status(400).json({ error: 'Invalid Docker container name.' });
      return;
    }
    if (!isValidSmbDomain(defaultDomain)) {
      res.status(400).json({ error: 'Invalid SMB domain or workgroup name.' });
      return;
    }

    const hostChanged = sshHost !== server.sshHost || sshPort !== server.sshPort;
    server.name = name;
    server.sshHost = sshHost;
    server.sshPort = sshPort;
    server.sshUser = sshUser;
    server.containerName = containerName;
    server.defaultDomain = defaultDomain;
    if (body.defaultOptions && typeof body.defaultOptions === 'object') {
      server.defaultOptions = normalizeNextcloudMountOptions(
        body.defaultOptions as Record<string, unknown>,
        server.defaultOptions
      );
    }
    if (hostChanged) {
      server.hostKeyFingerprint = null;
    }
    server.updatedAt = new Date().toISOString();
    store.save();

    const setup = buildNextcloudSetupBundle(server);
    const { mode } = detectActiveMode();
    store.appendAudit({
      actor: req.auth!.username,
      actorType: req.auth!.accountType,
      category: 'nextcloud',
      summary: `Updated Nextcloud server "${server.name}" (${server.sshUser}@${server.sshHost}:${server.sshPort})`,
      command: `nextcloud-config update ${server.id}`,
      mode,
      exitCode: 0,
      durationMs: 1,
      stdout: `Container: ${server.containerName}, Domain: ${server.defaultDomain}`,
      stderr: '',
    });

    res.json({ server, setup });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.delete('/api/nextcloud/servers/:id', requireAuth, (req: AuthedRequest, res) => {
  try {
    if (!canManageNextcloud(req.auth!)) {
      res.status(403).json({ error: 'Administrator privileges are required to remove Nextcloud servers.' });
      return;
    }
    const id = String(req.params.id || '').trim();
    if (!isValidNextcloudServerId(id)) {
      res.status(400).json({ error: 'Invalid Nextcloud server ID.' });
      return;
    }
    const state = store.get();
    const idx = state.nextcloudServers.findIndex((s) => s.id === id);
    if (idx < 0) {
      res.status(404).json({ error: 'Nextcloud server not found.' });
      return;
    }
    const [removed] = state.nextcloudServers.splice(idx, 1);
    state.nextcloudShareOverrides = state.nextcloudShareOverrides.filter(
      (o) => o.nextcloudServerId !== id
    );
    if (state.simNextcloudMounts) {
      delete state.simNextcloudMounts[id];
    }
    store.save();
    deleteNextcloudSshKeys(id);

    const { mode } = detectActiveMode();
    store.appendAudit({
      actor: req.auth!.username,
      actorType: req.auth!.accountType,
      category: 'nextcloud',
      summary: `Removed Nextcloud server "${removed.name}"`,
      command: `nextcloud-config delete ${id}`,
      mode,
      exitCode: 0,
      durationMs: 1,
      stdout: 'Removed server configuration and local SSH keys.',
      stderr: '',
    });

    res.json({ deleted: true, id });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.get('/api/nextcloud/servers/:id/setup', requireAuth, async (req: AuthedRequest, res) => {
  try {
    if (!canManageNextcloud(req.auth!)) {
      res.status(403).json({ error: 'Administrator privileges are required to view Nextcloud host setup commands.' });
      return;
    }
    const id = String(req.params.id || '').trim();
    if (!isValidNextcloudServerId(id)) {
      res.status(400).json({ error: 'Invalid Nextcloud server ID.' });
      return;
    }
    const server = store.get().nextcloudServers.find((s) => s.id === id);
    if (!server) {
      res.status(404).json({ error: 'Nextcloud server not found.' });
      return;
    }
    // Ensure key material exists on disk
    const system = await inspectSystemStatus();
    const ensured = ensureNextcloudSshKey(server.id, `samba-console@${system.hostname}`, false);
    if (ensured.publicKey !== server.sshPublicKey) {
      server.sshPublicKey = ensured.publicKey;
      server.sshKeyFingerprint = ensured.fingerprint;
      store.save();
    }
    res.json(buildNextcloudSetupBundle(server));
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.post('/api/nextcloud/servers/:id/rotate-key', requireAuth, async (req: AuthedRequest, res) => {
  try {
    if (!canManageNextcloud(req.auth!)) {
      res.status(403).json({ error: 'Administrator privileges are required to rotate SSH keys.' });
      return;
    }
    const id = String(req.params.id || '').trim();
    if (!isValidNextcloudServerId(id)) {
      res.status(400).json({ error: 'Invalid Nextcloud server ID.' });
      return;
    }
    const server = store.get().nextcloudServers.find((s) => s.id === id);
    if (!server) {
      res.status(404).json({ error: 'Nextcloud server not found.' });
      return;
    }
    const system = await inspectSystemStatus();
    const rotated = ensureNextcloudSshKey(server.id, `samba-console@${system.hostname}`, true);
    server.sshPublicKey = rotated.publicKey;
    server.sshKeyFingerprint = rotated.fingerprint;
    server.updatedAt = new Date().toISOString();
    server.lastTestOk = null;
    server.lastTestMessage = 'SSH key rotated. Re-run the setup commands on the Nextcloud host.';
    store.save();

    store.appendAudit({
      actor: req.auth!.username,
      actorType: req.auth!.accountType,
      category: 'nextcloud',
      summary: `Rotated SSH key for Nextcloud server "${server.name}"`,
      command: `ssh-keygen -t ed25519 (rotate ${server.id})`,
      mode: system.mode,
      exitCode: 0,
      durationMs: 1,
      stdout: `New fingerprint: ${server.sshKeyFingerprint}`,
      stderr: '',
    });

    res.json({ server, setup: buildNextcloudSetupBundle(server) });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.post('/api/nextcloud/servers/:id/test', requireAuth, async (req: AuthedRequest, res) => {
  try {
    if (!canManageNextcloud(req.auth!)) {
      res.status(403).json({ error: 'Administrator privileges are required to test Nextcloud connections.' });
      return;
    }
    const id = String(req.params.id || '').trim();
    if (!isValidNextcloudServerId(id)) {
      res.status(400).json({ error: 'Invalid Nextcloud server ID.' });
      return;
    }
    const server = store.get().nextcloudServers.find((s) => s.id === id);
    if (!server) {
      res.status(404).json({ error: 'Nextcloud server not found.' });
      return;
    }
    const { mode } = detectActiveMode();
    const result = await invokeNextcloudWrapper(server, { action: 'test' }, mode, store);
    const now = new Date().toISOString();
    server.lastTestedAt = now;
    server.lastTestOk = result.ok;
    if (result.hostKeyFingerprint) {
      server.hostKeyFingerprint = result.hostKeyFingerprint;
    }
    if (result.ok) {
      const mountCount = result.mounts ? result.mounts.length : 0;
      server.lastMountCount = mountCount;
      server.lastTestMessage = `Connected (${mountCount} external mount${mountCount === 1 ? '' : 's'} found)`;
    } else {
      server.lastTestMessage = result.error || 'SSH connection failed.';
    }
    store.save();

    store.appendAudit({
      actor: req.auth!.username,
      actorType: req.auth!.accountType,
      category: 'nextcloud',
      summary: result.ok
        ? `Verified Nextcloud SSH connection to "${server.name}"`
        : `Nextcloud SSH test failed for "${server.name}"`,
      command: result.commandPreview,
      mode,
      exitCode: result.ok ? 0 : 1,
      durationMs: result.durationMs,
      stdout: result.ok ? server.lastTestMessage || '' : '',
      stderr: result.ok ? '' : result.error || '',
    });

    res.json({
      ok: result.ok,
      message: server.lastTestMessage,
      mountCount: server.lastMountCount,
      hostKeyFingerprint: server.hostKeyFingerprint,
      server,
    });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.get('/api/nextcloud/servers/:id/shares', requireAuth, async (req: AuthedRequest, res) => {
  const streaming = wantsNdjsonStream(req);
  try {
    const id = String(req.params.id || '').trim();
    if (!isValidNextcloudServerId(id)) {
      res.status(400).json({ error: 'Invalid Nextcloud server ID.' });
      return;
    }
    const server = store.get().nextcloudServers.find((s) => s.id === id);
    if (!server) {
      res.status(404).json({ error: 'Nextcloud server not found.' });
      return;
    }

    if (streaming) {
      initNdjsonStream(res);
      const overview = await buildNextcloudOverviewForServer(server, req.authToken!, (u) => {
        writeNdjsonEvent(res, {
          type: 'progress',
          stage: u.stage,
          message: u.message,
          detail: u.detail,
          percent: u.percent,
          timestamp: new Date().toISOString(),
        });
      });
      writeNdjsonEvent(res, {
        type: 'complete',
        stage: 'done',
        message: `Loaded ${overview.summary.total} share${overview.summary.total === 1 ? '' : 's'} (${overview.summary.active} active, ${overview.summary.outOfSync} out of sync).`,
        percent: 100,
        overview,
        ok: true,
        timestamp: new Date().toISOString(),
      });
      res.end();
      return;
    }

    const overview = await buildNextcloudOverviewForServer(server, req.authToken!);
    res.json(overview);
  } catch (err) {
    if (streaming && res.headersSent) {
      writeNdjsonEvent(res, {
        type: 'error',
        message: err instanceof Error ? err.message : 'Unable to load Nextcloud share status.',
        error: err instanceof Error ? err.message : 'Unable to load Nextcloud share status.',
        timestamp: new Date().toISOString(),
      });
      res.end();
      return;
    }
    sendError(res, err, 500);
  }
});

app.put(
  '/api/nextcloud/servers/:id/overrides',
  requireAuth,
  requireCapability('manageShares'),
  (req: AuthedRequest, res) => {
    try {
      const id = String(req.params.id || '').trim();
      if (!isValidNextcloudServerId(id)) {
        res.status(400).json({ error: 'Invalid Nextcloud server ID.' });
        return;
      }
      const server = store.get().nextcloudServers.find((s) => s.id === id);
      if (!server) {
        res.status(404).json({ error: 'Nextcloud server not found.' });
        return;
      }
      const body = (req.body || {}) as Record<string, unknown>;
      const sambaServerId = String(body.sambaServerId || '').trim();
      const shareName = String(body.shareName || '').trim();
      if (!sambaServerId || !shareName || !isSafeSingleLineText(shareName, 128)) {
        res.status(400).json({ error: 'Valid sambaServerId and shareName are required.' });
        return;
      }

      const mountPoint = body.mountPoint !== undefined ? String(body.mountPoint).trim() : '';
      const smbHost = body.smbHost !== undefined ? String(body.smbHost).trim() : '';
      const smbDomain = body.smbDomain !== undefined ? String(body.smbDomain).trim() : undefined;
      const rootRaw = body.root !== undefined ? String(body.root) : '';
      const previousRootRaw =
        body.previousRoot !== undefined ? String(body.previousRoot) : undefined;
      const rawMountId = body.mountId;
      const mountId =
        typeof rawMountId === 'number' && Number.isInteger(rawMountId) && rawMountId > 0
          ? rawMountId
          : undefined;
      const useCustomGroups = Boolean(body.useCustomGroups);
      const rawGroups = Array.isArray(body.groups) ? body.groups : [];
      const groups: string[] = [];
      const seen = new Set<string>();
      for (const g of rawGroups) {
        const clean = String(g || '').trim();
        if (!clean || !isSafeSingleLineText(clean, 128)) continue;
        const lower = clean.toLowerCase();
        if (!seen.has(lower)) {
          seen.add(lower);
          groups.push(clean);
        }
      }

      if (mountPoint && !isSafeSingleLineText(mountPoint, 128)) {
        res.status(400).json({ error: 'Invalid mount point name.' });
        return;
      }
      if (smbHost && !isValidSshHost(smbHost)) {
        res.status(400).json({ error: 'Invalid SMB host override.' });
        return;
      }
      if (smbDomain !== undefined && !isValidSmbDomain(smbDomain)) {
        res.status(400).json({ error: 'Invalid SMB domain override.' });
        return;
      }
      if (!isValidSmbRoot(rootRaw)) {
        res.status(400).json({ error: 'Invalid SMB remote sub-path.' });
        return;
      }
      if (previousRootRaw !== undefined && !isValidSmbRoot(previousRootRaw)) {
        res.status(400).json({ error: 'Invalid previous SMB remote sub-path.' });
        return;
      }

      const root = normalizeSmbRoot(rootRaw);
      const previousRoot =
        previousRootRaw !== undefined ? normalizeSmbRoot(previousRootRaw) : undefined;
      const key = makeOverrideKey(id, sambaServerId, shareName, root);
      const prevKey =
        previousRoot !== undefined
          ? makeOverrideKey(id, sambaServerId, shareName, previousRoot)
          : null;
      const state = store.get();

      if (body.reset === true) {
        const keysToRemove = new Set<string>([key]);
        if (prevKey) keysToRemove.add(prevKey);
        const beforeLen = state.nextcloudShareOverrides.length;
        state.nextcloudShareOverrides = state.nextcloudShareOverrides.filter(
          (o) => !keysToRemove.has(o.key)
        );
        if (state.nextcloudShareOverrides.length !== beforeLen) {
          store.save();
        }
        res.json({ ok: true, reset: true });
        return;
      }

      // If the sub-path changed, remove the previous override key so no stale entry remains
      if (prevKey && prevKey !== key) {
        state.nextcloudShareOverrides = state.nextcloudShareOverrides.filter(
          (o) => o.key !== prevKey
        );
      }

      const existingIdx = state.nextcloudShareOverrides.findIndex((o) => o.key === key);
      const existing = existingIdx >= 0 ? state.nextcloudShareOverrides[existingIdx] : undefined;

      const override: NextcloudShareOverride = {
        key,
        nextcloudServerId: id,
        sambaServerId,
        shareName,
        root: root || undefined,
        mountId: mountId ?? existing?.mountId,
        mountPoint: mountPoint || undefined,
        smbHost: smbHost || undefined,
        smbDomain: smbDomain !== undefined ? smbDomain : undefined,
        useCustomGroups,
        groups: useCustomGroups ? groups : undefined,
        options:
          body.options && typeof body.options === 'object'
            ? normalizeNextcloudMountOptions(
                body.options as Record<string, unknown>,
                server.defaultOptions
              )
            : undefined,
        updatedAt: new Date().toISOString(),
      };

      if (existingIdx >= 0) {
        state.nextcloudShareOverrides[existingIdx] = override;
      } else {
        state.nextcloudShareOverrides.push(override);
      }
      store.save();
      res.json({
        ok: true,
        override,
        shareKey: makeShareKey(sambaServerId, shareName, root),
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  }
);

app.post(
  '/api/nextcloud/servers/:id/sync',
  requireAuth,
  requireCapability('manageShares'),
  async (req: AuthedRequest, res) => {
    const streaming = wantsNdjsonStream(req);
    const emit = (event: Omit<NextcloudProgressEvent, 'timestamp'>) => {
      if (!streaming) return;
      writeNdjsonEvent(res, { ...event, timestamp: new Date().toISOString() });
    };

    try {
      const id = String(req.params.id || '').trim();
      if (!isValidNextcloudServerId(id)) {
        res.status(400).json({ error: 'Invalid Nextcloud server ID.' });
        return;
      }
      const server = store.get().nextcloudServers.find((s) => s.id === id);
      if (!server) {
        res.status(404).json({ error: 'Nextcloud server not found.' });
        return;
      }

      const body = (req.body || {}) as {
        mode?: 'all' | 'selected';
        shareKeys?: string[];
        includeSystemShares?: boolean;
      };
      const syncMode = body.mode === 'all' ? 'all' : 'selected';
      const requestedKeys = new Set(
        Array.isArray(body.shareKeys) ? body.shareKeys.map((k) => String(k).trim()) : []
      );

      if (streaming) {
        initNdjsonStream(res);
      }

      const initialOverview = await buildNextcloudOverviewForServer(
        server,
        req.authToken!,
        streaming
          ? (u) =>
              emit({
                type: 'progress',
                stage: `preflight_${u.stage}`,
                message: u.message,
                detail: u.detail,
                percent: Math.min(20, Math.round(u.percent * 0.2)),
              })
          : undefined
      );

      if (!initialOverview.reachable) {
        const errMsg =
          initialOverview.connectionError || `Unable to reach Nextcloud server "${server.name}".`;
        if (streaming) {
          emit({ type: 'error', message: errMsg, error: errMsg });
          res.end();
        } else {
          res.status(502).json({ error: errMsg });
        }
        return;
      }

      const targets =
        syncMode === 'all'
          ? initialOverview.shares.filter(
              (s) => Boolean(body.includeSystemShares) || !s.hiddenSystemShare
            )
          : initialOverview.shares.filter((s) => requestedKeys.has(s.shareKey));

      if (targets.length === 0) {
        const errMsg = 'No matching shares selected to synchronize.';
        if (streaming) {
          emit({ type: 'error', message: errMsg, error: errMsg });
          res.end();
        } else {
          res.status(400).json({ error: errMsg });
        }
        return;
      }

      emit({
        type: 'progress',
        stage: 'sync_plan',
        message: `Synchronizing ${targets.length} share${targets.length === 1 ? '' : 's'} with ${server.name}...`,
        completed: 0,
        total: targets.length,
        percent: 22,
      });

      const { mode } = detectActiveMode();
      const results: NextcloudShareSyncItemResult[] = [];

      for (let idx = 0; idx < targets.length; idx += 1) {
        const item = targets[idx];
        const started = Date.now();
        const shareDisplay = item.targetRoot
          ? `${item.shareName}/${item.targetRoot}`
          : item.shareName;
        const stepStartPct = 22 + Math.round((idx / targets.length) * 66);
        const stepDonePct = 22 + Math.round(((idx + 1) / targets.length) * 66);

        if (item.status === 'active' && item.liveMount && syncMode === 'all') {
          const unchangedResult: NextcloudShareSyncItemResult = {
            shareKey: item.shareKey,
            shareName: item.shareName,
            targetMountPoint: item.targetMountPoint,
            targetRoot: item.targetRoot,
            sambaServerName: item.sambaServerName,
            ok: true,
            action: 'unchanged',
            mountId: item.mountId,
            message: `Already up to date (Mount ID ${item.mountId})`,
            operations: [],
          };
          results.push(unchangedResult);
          emit({
            type: 'item_result',
            stage: 'sync_item',
            message: `Skipped "${shareDisplay}" — already up to date (Mount ID ${item.mountId})`,
            completed: idx + 1,
            total: targets.length,
            percent: stepDonePct,
            itemResult: unchangedResult,
          });
          continue;
        }

        const existingGroups = item.liveMount ? item.liveMount.applicableGroups : [];
        const { addGroups, removeGroups } = computeGroupSyncDiff(item.desiredGroups, existingGroups);
        const configChanged = Boolean(
          item.liveMount &&
            (item.liveMount.host.trim().toLowerCase() !== item.targetSmbHost.trim().toLowerCase() ||
              item.liveMount.share.trim().toLowerCase() !== item.shareName.trim().toLowerCase() ||
              normalizeSmbRoot(item.liveMount.root).toLowerCase() !==
                normalizeSmbRoot(item.targetRoot).toLowerCase() ||
              (item.targetSmbDomain &&
                item.liveMount.domain.trim().toLowerCase() !==
                  item.targetSmbDomain.trim().toLowerCase()))
        );

        const targetPathPreview = `//${item.targetSmbHost}/${item.shareName}${item.targetRoot ? `/${item.targetRoot}` : ''}`;
        const pendingDetails: string[] = [targetPathPreview];
        if (configChanged) pendingDetails.push('updating SMB target');
        if (addGroups.length > 0) pendingDetails.push(`+${addGroups.join(', ')}`);
        if (removeGroups.length > 0) pendingDetails.push(`-${removeGroups.join(', ')}`);

        emit({
          type: 'progress',
          stage: 'sync_item',
          message:
            item.mountId === null
              ? `Creating Nextcloud mount "/${item.targetMountPoint}" for ${shareDisplay} (${idx + 1}/${targets.length})...`
              : `Updating Mount ID ${item.mountId} ("/${item.targetMountPoint}") for ${shareDisplay} (${idx + 1}/${targets.length})...`,
          detail: pendingDetails.join(' · '),
          completed: idx,
          total: targets.length,
          percent: stepStartPct,
        });

        const execRes = await invokeNextcloudWrapper(
          server,
          {
            action: 'sync',
            mountId: item.mountId,
            mountPoint: item.targetMountPoint,
            host: item.targetSmbHost,
            share: item.shareName,
            domain: item.targetSmbDomain,
            root: item.targetRoot,
            updateConfig: configChanged,
            options: item.desiredOptions,
            addGroups,
            removeGroups,
          },
          mode,
          store
        );

        const actionLabel = !execRes.ok
          ? 'failed'
          : item.mountId === null
            ? 'created'
            : 'updated';

        const itemResult: NextcloudShareSyncItemResult = {
          shareKey: item.shareKey,
          shareName: item.shareName,
          targetMountPoint: item.targetMountPoint,
          targetRoot: item.targetRoot,
          sambaServerName: item.sambaServerName,
          ok: execRes.ok,
          action: actionLabel,
          mountId: execRes.mountId ?? item.mountId,
          message: execRes.ok
            ? actionLabel === 'created'
              ? `Created in Nextcloud (Mount ID ${execRes.mountId})`
              : `Updated Nextcloud mount (ID ${execRes.mountId ?? item.mountId})`
            : execRes.error || 'Sync failed.',
          operations: execRes.operations || [],
        };
        results.push(itemResult);

        emit({
          type: 'item_result',
          stage: 'sync_item',
          message: execRes.ok
            ? `${actionLabel === 'created' ? 'Created' : 'Updated'} "/${item.targetMountPoint}" (${shareDisplay}) in ${Date.now() - started}ms`
            : `Failed "${shareDisplay}": ${execRes.error || 'Sync failed.'}`,
          detail: (execRes.operations || []).join(' · ') || undefined,
          completed: idx + 1,
          total: targets.length,
          percent: stepDonePct,
          itemResult,
        });

        const shareRef = item.targetRoot
          ? `${item.sambaServerName}/${item.shareName}/${item.targetRoot}`
          : `${item.sambaServerName}/${item.shareName}`;

        store.appendAudit({
          actor: req.auth!.username,
          actorType: req.auth!.accountType,
          category: 'nextcloud',
          summary: execRes.ok
            ? `${actionLabel === 'created' ? 'Created' : 'Updated'} Nextcloud SMB mount "${item.targetMountPoint}" on ${server.name} (${shareRef})`
            : `Failed to sync "${item.shareName}${item.targetRoot ? `/${item.targetRoot}` : ''}" to Nextcloud ${server.name}`,
          command: execRes.commandPreview,
          mode,
          exitCode: execRes.ok ? 0 : 1,
          durationMs: Date.now() - started,
          stdout: (execRes.operations || []).join('; '),
          stderr: execRes.ok ? '' : execRes.error || '',
        });
      }

      emit({
        type: 'progress',
        stage: 'verify_refresh',
        message: `Refreshing mount list from ${server.name} to verify final state...`,
        completed: targets.length,
        total: targets.length,
        percent: 92,
      });

      const refreshedOverview = await buildNextcloudOverviewForServer(server, req.authToken!);
      const allOk = results.every((r) => r.ok);

      if (streaming) {
        emit({
          type: 'complete',
          stage: 'done',
          message: `Completed synchronization for ${results.length} share${results.length === 1 ? '' : 's'}.`,
          completed: targets.length,
          total: targets.length,
          percent: 100,
          ok: allOk,
          results,
          overview: refreshedOverview,
        });
        res.end();
        return;
      }

      res.json({
        ok: allOk,
        results,
        overview: refreshedOverview,
      });
    } catch (err) {
      if (streaming && res.headersSent) {
        const errMsg = err instanceof Error ? err.message : 'Nextcloud synchronization failed.';
        emit({ type: 'error', message: errMsg, error: errMsg });
        res.end();
        return;
      }
      sendError(res, err, 500);
    }
  }
);

app.delete(
  '/api/nextcloud/servers/:id/mounts/:mountId',
  requireAuth,
  requireCapability('manageShares'),
  async (req: AuthedRequest, res) => {
    const streaming = wantsNdjsonStream(req);
    const emit = (event: Omit<NextcloudProgressEvent, 'timestamp'>) => {
      if (!streaming) return;
      writeNdjsonEvent(res, { ...event, timestamp: new Date().toISOString() });
    };

    try {
      const id = String(req.params.id || '').trim();
      const mountId = Number(req.params.mountId);
      if (!isValidNextcloudServerId(id)) {
        res.status(400).json({ error: 'Invalid Nextcloud server ID.' });
        return;
      }
      if (!Number.isInteger(mountId) || mountId <= 0) {
        res.status(400).json({ error: 'Invalid Nextcloud mount ID.' });
        return;
      }
      const server = store.get().nextcloudServers.find((s) => s.id === id);
      if (!server) {
        res.status(404).json({ error: 'Nextcloud server not found.' });
        return;
      }

      if (streaming) {
        initNdjsonStream(res);
        emit({
          type: 'progress',
          stage: 'delete_mount',
          message: `Connecting to ${server.name} (${server.sshHost}) to delete Mount ID ${mountId}...`,
          detail: `php occ files_external:delete --yes ${mountId}`,
          percent: 30,
        });
      }

      const { mode } = detectActiveMode();
      const execRes = await invokeNextcloudWrapper(
        server,
        { action: 'delete', mountId },
        mode,
        store
      );

      store.appendAudit({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'nextcloud',
        summary: execRes.ok
          ? `Deleted Nextcloud external mount ID ${mountId} on "${server.name}"`
          : `Failed to delete Nextcloud external mount ID ${mountId} on "${server.name}"`,
        command: execRes.commandPreview,
        mode,
        exitCode: execRes.ok ? 0 : 1,
        durationMs: execRes.durationMs,
        stdout: (execRes.operations || []).join('; '),
        stderr: execRes.ok ? '' : execRes.error || '',
      });

      if (!execRes.ok) {
        const errMsg = execRes.error || `Failed to delete mount ID ${mountId}.`;
        if (streaming) {
          emit({ type: 'error', message: errMsg, error: errMsg });
          res.end();
        } else {
          res.status(502).json({ error: errMsg });
        }
        return;
      }

      // Clear any stale mountId link on stored overrides pointing to this deleted mount
      const state = store.get();
      let overrideChanged = false;
      for (const ov of state.nextcloudShareOverrides) {
        if (ov.nextcloudServerId === id && ov.mountId === mountId) {
          ov.mountId = undefined;
          overrideChanged = true;
        }
      }
      if (overrideChanged) {
        store.save();
      }

      emit({
        type: 'progress',
        stage: 'verify_refresh',
        message: `Removed Mount ID ${mountId}; refreshing mount list from ${server.name}...`,
        percent: 75,
      });

      const refreshedOverview = await buildNextcloudOverviewForServer(server, req.authToken!);

      if (streaming) {
        emit({
          type: 'complete',
          stage: 'done',
          message: `Deleted Mount ID ${mountId} from ${server.name}.`,
          percent: 100,
          ok: true,
          deletedMountId: mountId,
          overview: refreshedOverview,
        });
        res.end();
        return;
      }

      res.json({ ok: true, deletedMountId: mountId, overview: refreshedOverview });
    } catch (err) {
      if (streaming && res.headersSent) {
        const errMsg = err instanceof Error ? err.message : 'Failed to remove mount from Nextcloud.';
        emit({ type: 'error', message: errMsg, error: errMsg });
        res.end();
        return;
      }
      sendError(res, err, 500);
    }
  }
);

// =============================================================================
// Samba AD Domain DNS Management API
// =============================================================================

function canManageDns(user: AuthUser): boolean {
  return user.role === 'root' || user.capabilities.manageDomain;
}

function getDnsCredentialsFromRequest(req: AuthedRequest, system: SystemStatus): DnsToolCredentials | null {
  if (!req.authToken) return null;
  const session = sessions.get(req.authToken);
  if (!session?.adCredential) return null;
  const dec = decryptEphemeralAdCredential(session.adCredential);
  if (!dec || !dec.principal || !dec.password) return null;
  return {
    principal: dec.principal,
    password: dec.password,
    workgroup: system.workgroup,
    realm: system.realm,
  };
}

async function resolveDnsTargetServer(
  system: SystemStatus,
  overrideServer?: string
): Promise<string> {
  const cleanedOverride = (overrideServer || '').trim();
  if (cleanedOverride && isValidDnsServer(cleanedOverride)) {
    return cleanedOverride;
  }
  if (system.role === 'ad_dc') {
    return '127.0.0.1';
  }
  if (system.mode === 'live' && system.role === 'member') {
    const resolved = await resolveRemoteDcHost(
      {
        role: system.role,
        realm: system.realm,
        workgroup: system.workgroup,
        baseDn: system.baseDn,
      },
      store.get().targetDc
    );
    if (resolved && isValidDnsServer(resolved)) {
      return resolved;
    }
  }
  if (system.targetDc && isValidDnsServer(system.targetDc)) {
    return system.targetDc;
  }
  if (system.hostname && isValidDnsServer(system.hostname)) {
    return system.hostname;
  }
  return '127.0.0.1';
}

function formatDnsFriendlyError(stderr: string, fallback: string): string {
  const trimmed = (stderr || '').trim();
  if (!trimmed) return fallback;
  if (/WERR_ACCESS_DENIED|NT_STATUS_ACCESS_DENIED|LDAP_INSUFFICIENT_ACCESS/i.test(trimmed)) {
    return 'Access denied by Samba DNS. Sign in with an AD account in Domain Admins or DnsAdmins to manage DNS records.';
  }
  if (/WERR_DNS_ERROR_RECORD_ALREADY_EXISTS/i.test(trimmed)) {
    return 'A matching DNS record already exists in this zone.';
  }
  if (/WERR_DNS_ERROR_RECORD_DOES_NOT_EXIST/i.test(trimmed)) {
    return 'The target DNS record no longer exists in this zone.';
  }
  if (/WERR_DNS_ERROR_ZONE_ALREADY_EXISTS/i.test(trimmed)) {
    return 'A DNS zone with this name already exists.';
  }
  if (/WERR_DNS_ERROR_ZONE_DOES_NOT_EXIST/i.test(trimmed)) {
    return 'The requested DNS zone does not exist on this domain controller.';
  }
  return trimmed.split(/\r?\n/).slice(-3).join(' ').slice(0, 320);
}

app.get('/api/dns/zones', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    if (system.role === 'standalone') {
      res.status(400).json({ error: 'Domain DNS management is only available on Active Directory domains.' });
      return;
    }

    const creds = getDnsCredentialsFromRequest(req, system);
    const serverName = await resolveDnsTargetServer(
      system,
      typeof req.query.server === 'string' ? req.query.server : undefined
    );
    const displayServer =
      serverName === '127.0.0.1' ? system.hostname || serverName : serverName;

    if (system.mode === 'simulator') {
      const sim = ensureSimDnsData(store, system.realm, system.hostname);
      const zones: DnsZoneInfo[] = sim.zones.map((z) => ({
        ...z,
        recordCount: (sim.recordsByZone[normalizeZoneName(z.name)] || []).length,
      }));
      const payload: DnsServerOverview = {
        serverName: displayServer,
        mode: system.mode,
        role: system.role,
        realm: system.realm,
        dnsBackend: system.dnsBackend,
        dnsForwarder: system.dnsForwarder,
        zones,
        canManage: canManageDns(req.auth!),
        usingMachineAuth: !creds,
        commandPreview: `samba-tool dns zonelist ${displayServer}`,
        checkedAt: new Date().toISOString(),
      };
      res.json(payload);
      return;
    }

    const result = await listLiveDnsZones(serverName, creds);
    if (!result.ok) {
      res.status(502).json({
        error: formatDnsFriendlyError(
          result.exec.stderr,
          `Failed to query DNS zones on ${displayServer}.`
        ),
        command: result.exec.command,
      });
      return;
    }

    const payload: DnsServerOverview = {
      serverName: displayServer,
      mode: system.mode,
      role: system.role,
      realm: system.realm,
      dnsBackend: system.dnsBackend,
      dnsForwarder: system.dnsForwarder,
      zones: result.zones,
      canManage: canManageDns(req.auth!),
      usingMachineAuth: !creds,
      commandPreview: result.exec.command,
      checkedAt: new Date().toISOString(),
    };
    res.json(payload);
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.post('/api/dns/zones', requireAuth, requireCapability('manageDomain'), async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    if (system.role === 'standalone') {
      res.status(400).json({ error: 'Domain DNS management is only available on Active Directory domains.' });
      return;
    }
    const rawZone = String(req.body?.name || '').trim();
    if (!isValidDnsZone(rawZone)) {
      res.status(400).json({ error: 'Enter a valid DNS zone name (e.g., corp.example.com or 44.168.192.in-addr.arpa).' });
      return;
    }
    const zoneName = normalizeZoneName(rawZone);
    const creds = getDnsCredentialsFromRequest(req, system);
    const serverName = await resolveDnsTargetServer(
      system,
      typeof req.body?.server === 'string' ? req.body.server : undefined
    );
    const displayServer = serverName === '127.0.0.1' ? system.hostname || serverName : serverName;
    const started = Date.now();

    if (system.mode === 'simulator') {
      const sim = ensureSimDnsData(store, system.realm, system.hostname);
      if (sim.zones.some((z) => normalizeZoneName(z.name) === zoneName)) {
        res.status(409).json({ error: `DNS zone "${zoneName}" already exists.` });
        return;
      }
      const newZone: DnsZoneInfo = {
        name: zoneName,
        zoneType: 'primary',
        isReverse: isReverseZoneName(zoneName),
        isMsdcs: isMsdcsZoneName(zoneName),
        adIntegrated: true,
        dynamicUpdate: 'secure',
        version: 50,
        recordCount: 1,
      };
      sim.zones.push(newZone);
      const dcFqdn = `${(system.hostname || 'dc1').split('.')[0].toLowerCase()}.${normalizeZoneName(system.realm || 'corp.example.com')}`;
      sim.recordsByZone[zoneName] = [
        {
          id: makeDnsRecordId(zoneName, '@', 'NS', dcFqdn),
          zone: zoneName,
          name: '@',
          fqdn: zoneName,
          type: 'NS',
          data: dcFqdn,
          ttl: 900,
          flags: '600000f0',
          serial: 1,
          isSystemRecord: true,
          parsed: { target: dcFqdn },
        },
      ];
      store.save();

      store.appendAudit({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'dns',
        summary: `Created DNS zone "${zoneName}"`,
        command: `samba-tool dns zonecreate ${displayServer} ${zoneName}`,
        mode: system.mode,
        exitCode: 0,
        durationMs: Date.now() - started,
        stdout: `Zone ${zoneName} created successfully`,
        stderr: '',
      });
      res.status(201).json({ ok: true, zone: newZone });
      return;
    }

    const exec = await createLiveDnsZone(serverName, zoneName, creds);
    store.appendAudit({
      actor: req.auth!.username,
      actorType: req.auth!.accountType,
      category: 'dns',
      summary: exec.exitCode === 0 ? `Created DNS zone "${zoneName}"` : `Failed to create DNS zone "${zoneName}"`,
      command: exec.command,
      mode: system.mode,
      exitCode: exec.exitCode,
      durationMs: exec.durationMs,
      stdout: exec.stdout.slice(0, 500),
      stderr: exec.stderr.slice(0, 500),
    });

    if (exec.exitCode !== 0) {
      res.status(502).json({
        error: formatDnsFriendlyError(exec.stderr, `Failed to create DNS zone "${zoneName}".`),
        command: exec.command,
      });
      return;
    }
    res.status(201).json({
      ok: true,
      zone: {
        name: zoneName,
        zoneType: 'primary',
        isReverse: isReverseZoneName(zoneName),
        isMsdcs: isMsdcsZoneName(zoneName),
        adIntegrated: true,
      },
    });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.delete('/api/dns/zones/:zone', requireAuth, requireCapability('manageDomain'), async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    if (system.role === 'standalone') {
      res.status(400).json({ error: 'Domain DNS management is only available on Active Directory domains.' });
      return;
    }
    const rawZone = String(req.params.zone || '').trim();
    if (!isValidDnsZone(rawZone)) {
      res.status(400).json({ error: 'Invalid DNS zone name.' });
      return;
    }
    const zoneName = normalizeZoneName(rawZone);
    const realmLower = normalizeZoneName(system.realm || '');
    if (realmLower && (zoneName === realmLower || zoneName === `_msdcs.${realmLower}`)) {
      res.status(400).json({
        error: `Refusing to delete core Active Directory zone "${zoneName}".`,
      });
      return;
    }

    const creds = getDnsCredentialsFromRequest(req, system);
    const serverName = await resolveDnsTargetServer(
      system,
      typeof req.query.server === 'string' ? req.query.server : undefined
    );
    const displayServer = serverName === '127.0.0.1' ? system.hostname || serverName : serverName;
    const started = Date.now();

    if (system.mode === 'simulator') {
      const sim = ensureSimDnsData(store, system.realm, system.hostname);
      const state = store.get();
      const idx = sim.zones.findIndex((z) => normalizeZoneName(z.name) === zoneName);
      if (idx < 0) {
        res.status(404).json({ error: `DNS zone "${zoneName}" not found.` });
        return;
      }
      sim.zones.splice(idx, 1);
      if (state.simDnsRecords) {
        delete state.simDnsRecords[zoneName];
      }
      store.save();

      store.appendAudit({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'dns',
        summary: `Deleted DNS zone "${zoneName}"`,
        command: `samba-tool dns zonedelete ${displayServer} ${zoneName}`,
        mode: system.mode,
        exitCode: 0,
        durationMs: Date.now() - started,
        stdout: `Zone ${zoneName} deleted successfully`,
        stderr: '',
      });
      res.json({ ok: true, deletedZone: zoneName });
      return;
    }

    const exec = await deleteLiveDnsZone(serverName, zoneName, creds);
    store.appendAudit({
      actor: req.auth!.username,
      actorType: req.auth!.accountType,
      category: 'dns',
      summary: exec.exitCode === 0 ? `Deleted DNS zone "${zoneName}"` : `Failed to delete DNS zone "${zoneName}"`,
      command: exec.command,
      mode: system.mode,
      exitCode: exec.exitCode,
      durationMs: exec.durationMs,
      stdout: exec.stdout.slice(0, 500),
      stderr: exec.stderr.slice(0, 500),
    });

    if (exec.exitCode !== 0) {
      res.status(502).json({
        error: formatDnsFriendlyError(exec.stderr, `Failed to delete DNS zone "${zoneName}".`),
        command: exec.command,
      });
      return;
    }
    res.json({ ok: true, deletedZone: zoneName });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.get('/api/dns/zones/:zone/records', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    if (system.role === 'standalone') {
      res.status(400).json({ error: 'Domain DNS management is only available on Active Directory domains.' });
      return;
    }
    const rawZone = String(req.params.zone || '').trim();
    if (!isValidDnsZone(rawZone)) {
      res.status(400).json({ error: 'Invalid DNS zone name.' });
      return;
    }
    const zoneName = normalizeZoneName(rawZone);
    const creds = getDnsCredentialsFromRequest(req, system);
    const serverName = await resolveDnsTargetServer(
      system,
      typeof req.query.server === 'string' ? req.query.server : undefined
    );
    const displayServer = serverName === '127.0.0.1' ? system.hostname || serverName : serverName;

    if (system.mode === 'simulator') {
      const sim = ensureSimDnsData(store, system.realm, system.hostname);
      if (!sim.zones.some((z) => normalizeZoneName(z.name) === zoneName)) {
        res.status(404).json({ error: `DNS zone "${zoneName}" not found.` });
        return;
      }
      const records = [...(sim.recordsByZone[zoneName] || [])].sort((a, b) => {
        if (a.name === '@' && b.name !== '@') return -1;
        if (a.name !== '@' && b.name === '@') return 1;
        const nameCmp = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
        if (nameCmp !== 0) return nameCmp;
        return a.type.localeCompare(b.type);
      });
      const domain = normalizeZoneName(system.realm || 'corp.example.com');
      const dcHost = (system.hostname || 'dc1').split('.')[0].toLowerCase();
      const payload: DnsZoneRecordsResponse = {
        serverName: displayServer,
        zone: zoneName,
        records,
        total: records.length,
        soa: {
          serial: 42,
          refresh: 900,
          retry: 600,
          expire: 86400,
          minTtl: 3600,
          primaryNs: `${dcHost}.${domain}`,
          responsiblePerson: `hostmaster.${domain}`,
          ttl: 3600,
        },
        checkedAt: new Date().toISOString(),
        commandPreview: `samba-tool dns query ${displayServer} ${zoneName} @ ALL`,
      };
      res.json(payload);
      return;
    }

    const result = await queryLiveDnsRecords(serverName, zoneName, creds);
    if (!result.ok) {
      res.status(502).json({
        error: formatDnsFriendlyError(
          result.exec.stderr,
          `Failed to query DNS records in "${zoneName}".`
        ),
        command: result.exec.command,
      });
      return;
    }
    const payload: DnsZoneRecordsResponse = {
      serverName: displayServer,
      zone: zoneName,
      records: result.records,
      total: result.records.length,
      nodeCount: result.nodeCount,
      truncated: result.truncated,
      soa: result.soa,
      checkedAt: new Date().toISOString(),
      commandPreview: result.exec.command,
    };
    res.json(payload);
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.post(
  '/api/dns/zones/:zone/records',
  requireAuth,
  requireCapability('manageDomain'),
  async (req: AuthedRequest, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.role === 'standalone') {
        res.status(400).json({ error: 'Domain DNS management is only available on Active Directory domains.' });
        return;
      }
      const rawZone = String(req.params.zone || '').trim();
      if (!isValidDnsZone(rawZone)) {
        res.status(400).json({ error: 'Invalid DNS zone name.' });
        return;
      }
      const zoneName = normalizeZoneName(rawZone);
      const body = (req.body || {}) as Record<string, unknown>;
      const rawName = String(body.name ?? '').trim();
      const rawType = String(body.type ?? '').trim().toUpperCase();
      const createPtr = Boolean(body.createPtr);

      if (!isValidDnsRecordName(rawName)) {
        res.status(400).json({ error: 'Enter a valid DNS record name (use @ for the zone apex).' });
        return;
      }
      if (!isValidDnsRecordType(rawType)) {
        res.status(400).json({ error: 'Unsupported DNS record type.' });
        return;
      }

      const recordName = normalizeRecordName(rawName);
      const recordType: DnsRecordType = rawType;
      const validated = validateAndFormatDnsData(recordType, {
        data: typeof body.data === 'string' ? body.data : undefined,
        ip: typeof body.ip === 'string' ? body.ip : undefined,
        target: typeof body.target === 'string' ? body.target : undefined,
        priority: body.priority !== undefined ? Number(body.priority) : undefined,
        weight: body.weight !== undefined ? Number(body.weight) : undefined,
        port: body.port !== undefined ? Number(body.port) : undefined,
        text: typeof body.text === 'string' ? body.text : undefined,
      });
      if (!validated.ok) {
        res.status(400).json({ error: validated.error });
        return;
      }

      const creds = getDnsCredentialsFromRequest(req, system);
      const serverName = await resolveDnsTargetServer(
        system,
        typeof body.server === 'string' ? body.server : undefined
      );
      const displayServer = serverName === '127.0.0.1' ? system.hostname || serverName : serverName;
      const started = Date.now();
      let ptrCreated: { zone: string; name: string; target: string } | null = null;
      let ptrWarning: string | null = null;

      if (system.mode === 'simulator') {
        const sim = ensureSimDnsData(store, system.realm, system.hostname);
        if (!sim.zones.some((z) => normalizeZoneName(z.name) === zoneName)) {
          res.status(404).json({ error: `DNS zone "${zoneName}" not found.` });
          return;
        }
        const list = (sim.recordsByZone[zoneName] = sim.recordsByZone[zoneName] || []);
        if (
          list.some(
            (r) =>
              r.name.toLowerCase() === recordName.toLowerCase() &&
              r.type === recordType &&
              r.data.toLowerCase() === validated.data.toLowerCase()
          )
        ) {
          res.status(409).json({ error: 'A matching DNS record already exists in this zone.' });
          return;
        }

        const newRec: DnsRecordEntry = {
          id: makeDnsRecordId(zoneName, recordName, recordType, validated.data),
          zone: zoneName,
          name: recordName,
          fqdn: computeRecordFqdn(recordName, zoneName),
          type: recordType,
          data: validated.data,
          ttl: 900,
          flags: 'f0',
          serial: 100,
          isSystemRecord: isSystemDnsRecord(zoneName, recordName, recordType),
          parsed: validated.parsed,
        };
        list.push(newRec);

        if (createPtr && recordType === 'A') {
          const match = findMatchingReverseZoneForIpv4(validated.data, sim.zones);
          if (match) {
            const ptrTarget = computeRecordFqdn(recordName, zoneName);
            const ptrList = (sim.recordsByZone[match.zone] = sim.recordsByZone[match.zone] || []);
            const exists = ptrList.some(
              (r) =>
                r.name.toLowerCase() === match.recordName.toLowerCase() &&
                r.type === 'PTR' &&
                r.data.toLowerCase() === ptrTarget.toLowerCase()
            );
            if (!exists) {
              ptrList.push({
                id: makeDnsRecordId(match.zone, match.recordName, 'PTR', ptrTarget),
                zone: match.zone,
                name: match.recordName,
                fqdn: computeRecordFqdn(match.recordName, match.zone),
                type: 'PTR',
                data: ptrTarget,
                ttl: 900,
                flags: 'f0',
                serial: 100,
                isSystemRecord: false,
                parsed: { target: ptrTarget },
              });
            }
            ptrCreated = { zone: match.zone, name: match.recordName, target: ptrTarget };
          } else {
            ptrWarning = `No matching reverse lookup zone exists for ${validated.data}.`;
          }
        }
        store.save();

        store.appendAudit({
          actor: req.auth!.username,
          actorType: req.auth!.accountType,
          category: 'dns',
          summary: `Added DNS ${recordType} record "${recordName}" → "${validated.data}" in ${zoneName}${ptrCreated ? ` (+ PTR in ${ptrCreated.zone})` : ''}`,
          command: `samba-tool dns add ${displayServer} ${zoneName} ${recordName} ${recordType} ${validated.data}`,
          mode: system.mode,
          exitCode: 0,
          durationMs: Date.now() - started,
          stdout: 'Record added successfully',
          stderr: '',
        });

        res.status(201).json({ ok: true, record: newRec, ptrCreated, ptrWarning });
        return;
      }

      const exec = await addLiveDnsRecord(
        serverName,
        zoneName,
        recordName,
        recordType,
        validated.data,
        creds
      );

      if (exec.exitCode === 0 && createPtr && recordType === 'A') {
        const zonesRes = await listLiveDnsZones(serverName, creds);
        if (zonesRes.ok) {
          const match = findMatchingReverseZoneForIpv4(validated.data, zonesRes.zones);
          if (match) {
            const ptrTarget = computeRecordFqdn(recordName, zoneName);
            const ptrExec = await addLiveDnsRecord(
              serverName,
              match.zone,
              match.recordName,
              'PTR',
              ptrTarget,
              creds
            );
            if (ptrExec.exitCode === 0) {
              ptrCreated = { zone: match.zone, name: match.recordName, target: ptrTarget };
            } else {
              ptrWarning = formatDnsFriendlyError(
                ptrExec.stderr,
                `Record created, but PTR record could not be added in ${match.zone}.`
              );
            }
          } else {
            ptrWarning = `Record created, but no matching reverse lookup zone exists for ${validated.data}.`;
          }
        }
      }

      store.appendAudit({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'dns',
        summary:
          exec.exitCode === 0
            ? `Added DNS ${recordType} record "${recordName}" → "${validated.data}" in ${zoneName}${ptrCreated ? ` (+ PTR in ${ptrCreated.zone})` : ''}`
            : `Failed to add DNS ${recordType} record "${recordName}" in ${zoneName}`,
        command: exec.command,
        mode: system.mode,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        stdout: exec.stdout.slice(0, 500),
        stderr: exec.stderr.slice(0, 500),
      });

      if (exec.exitCode !== 0) {
        res.status(502).json({
          error: formatDnsFriendlyError(
            exec.stderr,
            `Failed to add ${recordType} record "${recordName}" in ${zoneName}.`
          ),
          command: exec.command,
        });
        return;
      }

      res.status(201).json({
        ok: true,
        record: {
          id: makeDnsRecordId(zoneName, recordName, recordType, validated.data),
          zone: zoneName,
          name: recordName,
          fqdn: computeRecordFqdn(recordName, zoneName),
          type: recordType,
          data: validated.data,
          ttl: 900,
          isSystemRecord: isSystemDnsRecord(zoneName, recordName, recordType),
          parsed: validated.parsed,
        },
        ptrCreated,
        ptrWarning,
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  }
);

app.put(
  '/api/dns/zones/:zone/records',
  requireAuth,
  requireCapability('manageDomain'),
  async (req: AuthedRequest, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.role === 'standalone') {
        res.status(400).json({ error: 'Domain DNS management is only available on Active Directory domains.' });
        return;
      }
      const rawZone = String(req.params.zone || '').trim();
      if (!isValidDnsZone(rawZone)) {
        res.status(400).json({ error: 'Invalid DNS zone name.' });
        return;
      }
      const zoneName = normalizeZoneName(rawZone);
      const body = (req.body || {}) as Record<string, unknown>;
      const rawName = String(body.name ?? '').trim();
      const rawType = String(body.type ?? '').trim().toUpperCase();
      const oldData = String(body.oldData ?? '').trim();

      if (!isValidDnsRecordName(rawName)) {
        res.status(400).json({ error: 'Invalid DNS record name.' });
        return;
      }
      if (!isValidDnsRecordType(rawType)) {
        res.status(400).json({ error: 'Unsupported DNS record type.' });
        return;
      }
      if (!oldData) {
        res.status(400).json({ error: 'Original record value (oldData) is required to update.' });
        return;
      }

      const recordName = normalizeRecordName(rawName);
      const recordType: DnsRecordType = rawType;
      const oldValidated = validateAndFormatDnsData(recordType, { data: oldData });
      const newValidated = validateAndFormatDnsData(recordType, {
        data: typeof body.data === 'string' ? body.data : undefined,
        ip: typeof body.ip === 'string' ? body.ip : undefined,
        target: typeof body.target === 'string' ? body.target : undefined,
        priority: body.priority !== undefined ? Number(body.priority) : undefined,
        weight: body.weight !== undefined ? Number(body.weight) : undefined,
        port: body.port !== undefined ? Number(body.port) : undefined,
        text: typeof body.text === 'string' ? body.text : undefined,
      });
      if (!oldValidated.ok) {
        res.status(400).json({ error: `Invalid original record value: ${oldValidated.error}` });
        return;
      }
      if (!newValidated.ok) {
        res.status(400).json({ error: newValidated.error });
        return;
      }

      const creds = getDnsCredentialsFromRequest(req, system);
      const serverName = await resolveDnsTargetServer(
        system,
        typeof body.server === 'string' ? body.server : undefined
      );
      const displayServer = serverName === '127.0.0.1' ? system.hostname || serverName : serverName;
      const started = Date.now();

      if (system.mode === 'simulator') {
        const sim = ensureSimDnsData(store, system.realm, system.hostname);
        const list = sim.recordsByZone[zoneName];
        if (!list) {
          res.status(404).json({ error: `DNS zone "${zoneName}" not found.` });
          return;
        }
        const idx = list.findIndex(
          (r) =>
            r.name.toLowerCase() === recordName.toLowerCase() &&
            r.type === recordType &&
            r.data.toLowerCase() === oldValidated.data.toLowerCase()
        );
        if (idx < 0) {
          res.status(404).json({ error: 'The original DNS record could not be found.' });
          return;
        }
        const updated: DnsRecordEntry = {
          ...list[idx],
          id: makeDnsRecordId(zoneName, recordName, recordType, newValidated.data),
          data: newValidated.data,
          parsed: newValidated.parsed,
          serial: (list[idx].serial ?? 1) + 1,
        };
        list[idx] = updated;
        store.save();

        store.appendAudit({
          actor: req.auth!.username,
          actorType: req.auth!.accountType,
          category: 'dns',
          summary: `Updated DNS ${recordType} record "${recordName}" in ${zoneName}: "${oldValidated.data}" → "${newValidated.data}"`,
          command: `samba-tool dns update ${displayServer} ${zoneName} ${recordName} ${recordType} ${oldValidated.data} ${newValidated.data}`,
          mode: system.mode,
          exitCode: 0,
          durationMs: Date.now() - started,
          stdout: 'Record updated successfully',
          stderr: '',
        });
        res.json({ ok: true, record: updated });
        return;
      }

      const exec = await updateLiveDnsRecord(
        serverName,
        zoneName,
        recordName,
        recordType,
        oldValidated.data,
        newValidated.data,
        creds
      );

      store.appendAudit({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'dns',
        summary:
          exec.exitCode === 0
            ? `Updated DNS ${recordType} record "${recordName}" in ${zoneName}: "${oldValidated.data}" → "${newValidated.data}"`
            : `Failed to update DNS ${recordType} record "${recordName}" in ${zoneName}`,
        command: exec.command,
        mode: system.mode,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        stdout: exec.stdout.slice(0, 500),
        stderr: exec.stderr.slice(0, 500),
      });

      if (exec.exitCode !== 0) {
        res.status(502).json({
          error: formatDnsFriendlyError(
            exec.stderr,
            `Failed to update ${recordType} record "${recordName}" in ${zoneName}.`
          ),
          command: exec.command,
        });
        return;
      }

      res.json({
        ok: true,
        record: {
          id: makeDnsRecordId(zoneName, recordName, recordType, newValidated.data),
          zone: zoneName,
          name: recordName,
          fqdn: computeRecordFqdn(recordName, zoneName),
          type: recordType,
          data: newValidated.data,
          ttl: 900,
          isSystemRecord: isSystemDnsRecord(zoneName, recordName, recordType),
          parsed: newValidated.parsed,
        },
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  }
);

app.delete(
  '/api/dns/zones/:zone/records',
  requireAuth,
  requireCapability('manageDomain'),
  async (req: AuthedRequest, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.role === 'standalone') {
        res.status(400).json({ error: 'Domain DNS management is only available on Active Directory domains.' });
        return;
      }
      const rawZone = String(req.params.zone || '').trim();
      if (!isValidDnsZone(rawZone)) {
        res.status(400).json({ error: 'Invalid DNS zone name.' });
        return;
      }
      const zoneName = normalizeZoneName(rawZone);
      const body = (req.body || {}) as Record<string, unknown>;
      const rawName = String(body.name ?? req.query.name ?? '').trim();
      const rawType = String(body.type ?? req.query.type ?? '').trim().toUpperCase();
      const rawData = String(body.data ?? req.query.data ?? '').trim();

      if (!isValidDnsRecordName(rawName)) {
        res.status(400).json({ error: 'Invalid DNS record name.' });
        return;
      }
      if (!isValidDnsRecordType(rawType)) {
        res.status(400).json({ error: 'Unsupported DNS record type.' });
        return;
      }
      if (!rawData) {
        res.status(400).json({ error: 'Record data is required to delete a specific DNS record.' });
        return;
      }

      const recordName = normalizeRecordName(rawName);
      const recordType: DnsRecordType = rawType;
      const validated = validateAndFormatDnsData(recordType, { data: rawData });
      if (!validated.ok) {
        res.status(400).json({ error: validated.error });
        return;
      }

      const creds = getDnsCredentialsFromRequest(req, system);
      const serverName = await resolveDnsTargetServer(
        system,
        typeof body.server === 'string'
          ? body.server
          : typeof req.query.server === 'string'
            ? req.query.server
            : undefined
      );
      const displayServer = serverName === '127.0.0.1' ? system.hostname || serverName : serverName;
      const started = Date.now();

      if (system.mode === 'simulator') {
        const sim = ensureSimDnsData(store, system.realm, system.hostname);
        const list = sim.recordsByZone[zoneName];
        if (!list) {
          res.status(404).json({ error: `DNS zone "${zoneName}" not found.` });
          return;
        }
        const idx = list.findIndex(
          (r) =>
            r.name.toLowerCase() === recordName.toLowerCase() &&
            r.type === recordType &&
            r.data.toLowerCase() === validated.data.toLowerCase()
        );
        if (idx < 0) {
          res.status(404).json({ error: 'DNS record not found in this zone.' });
          return;
        }
        list.splice(idx, 1);
        store.save();

        store.appendAudit({
          actor: req.auth!.username,
          actorType: req.auth!.accountType,
          category: 'dns',
          summary: `Deleted DNS ${recordType} record "${recordName}" → "${validated.data}" from ${zoneName}`,
          command: `samba-tool dns delete ${displayServer} ${zoneName} ${recordName} ${recordType} ${validated.data}`,
          mode: system.mode,
          exitCode: 0,
          durationMs: Date.now() - started,
          stdout: 'Record deleted successfully',
          stderr: '',
        });
        res.json({ ok: true });
        return;
      }

      const exec = await deleteLiveDnsRecord(
        serverName,
        zoneName,
        recordName,
        recordType,
        validated.data,
        creds
      );

      store.appendAudit({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'dns',
        summary:
          exec.exitCode === 0
            ? `Deleted DNS ${recordType} record "${recordName}" → "${validated.data}" from ${zoneName}`
            : `Failed to delete DNS ${recordType} record "${recordName}" from ${zoneName}`,
        command: exec.command,
        mode: system.mode,
        exitCode: exec.exitCode,
        durationMs: exec.durationMs,
        stdout: exec.stdout.slice(0, 500),
        stderr: exec.stderr.slice(0, 500),
      });

      if (exec.exitCode !== 0) {
        res.status(502).json({
          error: formatDnsFriendlyError(
            exec.stderr,
            `Failed to delete ${recordType} record "${recordName}" from ${zoneName}.`
          ),
          command: exec.command,
        });
        return;
      }

      res.json({ ok: true });
    } catch (err) {
      sendError(res, err, 500);
    }
  }
);

// ---------------- DNS Auto-Update (samba_dnsupdate / net ads dns register) ----------------

const DEFAULT_DNS_AUTO_UPDATE_SETTINGS: DnsAutoUpdateSettings = {
  enabled: false,
  intervalMinutes: 60,
  allNames: false,
  tsigFallback: true,
  preferSambaTool: false,
};

let dnsAutoUpdateRunning = false;
let dnsAutoUpdateNextRunAt: string | null = null;

function resolveDnsAutoUpdateSettings(): DnsAutoUpdateSettings {
  const saved = store.get().dnsAutoUpdate?.settings;
  if (!saved || typeof saved !== 'object') {
    return { ...DEFAULT_DNS_AUTO_UPDATE_SETTINGS };
  }
  const rawInterval = Number(saved.intervalMinutes);
  const intervalMinutes = Number.isFinite(rawInterval)
    ? Math.max(5, Math.min(1440, Math.round(rawInterval)))
    : DEFAULT_DNS_AUTO_UPDATE_SETTINGS.intervalMinutes;
  return {
    enabled: Boolean(saved.enabled),
    intervalMinutes,
    allNames: Boolean(saved.allNames),
    tsigFallback: saved.tsigFallback !== false,
    preferSambaTool: Boolean(saved.preferSambaTool),
  };
}

function scheduleNextDnsAutoUpdate(settings: DnsAutoUpdateSettings, baseTimeMs = Date.now()): void {
  if (!settings.enabled) {
    dnsAutoUpdateNextRunAt = null;
    return;
  }
  dnsAutoUpdateNextRunAt = new Date(baseTimeMs + settings.intervalMinutes * 60_000).toISOString();
}

function buildDnsAutoUpdateStatus(
  system: SystemStatus,
  user: AuthUser
): DnsAutoUpdateStatusResponse {
  const settings = resolveDnsAutoUpdateSettings();
  const lastRun = store.get().dnsAutoUpdate?.lastRun ?? null;
  return {
    settings,
    role: system.role,
    mode: system.mode,
    running: dnsAutoUpdateRunning,
    lastRun,
    nextRunAt: settings.enabled ? dnsAutoUpdateNextRunAt : null,
    canManage: canManageDns(user),
  };
}

async function executeDnsAutoUpdate(params: {
  trigger: 'manual' | 'scheduled';
  actor: string;
  actorType: 'unix' | 'ad' | 'oidc' | 'system';
  overrides?: Partial<Pick<DnsAutoUpdateSettings, 'allNames' | 'tsigFallback' | 'preferSambaTool'>>;
}): Promise<DnsUpdateRunResult> {
  const settings = resolveDnsAutoUpdateSettings();
  const allNames =
    params.overrides?.allNames !== undefined ? Boolean(params.overrides.allNames) : settings.allNames;
  const tsigFallback =
    params.overrides?.tsigFallback !== undefined
      ? Boolean(params.overrides.tsigFallback)
      : settings.tsigFallback;
  const preferSambaTool =
    params.overrides?.preferSambaTool !== undefined
      ? Boolean(params.overrides.preferSambaTool)
      : settings.preferSambaTool;

  dnsAutoUpdateRunning = true;
  try {
    const system = await inspectSystemStatus();
    if (system.role === 'standalone') {
      throw new Error('Domain DNS updates are only available on Active Directory domains.');
    }

    const result =
      system.mode === 'simulator'
        ? runSimulatedDnsUpdate({
            role: system.role,
            hostname: system.hostname,
            realm: system.realm,
            allNames,
            tsigFallback,
            preferSambaTool,
            trigger: params.trigger,
          })
        : await runLiveSambaDnsUpdate({
            role: system.role,
            allNames,
            tsigFallback,
            preferSambaTool,
            trigger: params.trigger,
          });

    const state = store.get();
    state.dnsAutoUpdate = {
      settings,
      lastRun: result,
    };
    store.save();

    if (settings.enabled) {
      scheduleNextDnsAutoUpdate(settings);
    }

    const triggerLabel = params.trigger === 'scheduled' ? 'Scheduled' : 'Manual';
    store.appendAudit({
      actor: params.actor,
      actorType: params.actorType,
      category: 'dns',
      summary: `${triggerLabel} DNS update: ${result.summary}`,
      command: result.fallbackCommand ? `${result.command} -> ${result.fallbackCommand}` : result.command,
      mode: result.mode,
      exitCode: result.exitCode,
      durationMs: result.durationMs,
      stdout: result.stdout.slice(0, 1000),
      stderr: result.stderr.slice(0, 500),
    });

    return result;
  } finally {
    dnsAutoUpdateRunning = false;
  }
}

// Initialize schedule on server boot
{
  const initialDnsSettings = resolveDnsAutoUpdateSettings();
  if (initialDnsSettings.enabled) {
    const lastRanMs = store.get().dnsAutoUpdate?.lastRun?.ranAt
      ? Date.parse(store.get().dnsAutoUpdate!.lastRun!.ranAt)
      : Date.now();
    const baseMs = Number.isFinite(lastRanMs) ? lastRanMs : Date.now();
    const dueMs = baseMs + initialDnsSettings.intervalMinutes * 60_000;
    dnsAutoUpdateNextRunAt = new Date(Math.max(dueMs, Date.now() + 60_000)).toISOString();
  }
  const dnsScheduler = setInterval(() => {
    void (async () => {
      try {
        if (dnsAutoUpdateRunning) return;
        const settings = resolveDnsAutoUpdateSettings();
        if (!settings.enabled || !dnsAutoUpdateNextRunAt) return;
        if (Date.now() < Date.parse(dnsAutoUpdateNextRunAt)) return;
        const system = await inspectSystemStatus();
        if (system.role === 'standalone') return;
        await executeDnsAutoUpdate({
          trigger: 'scheduled',
          actor: 'scheduler',
          actorType: 'system',
        });
      } catch {
        // reschedule on unexpected error
        const settings = resolveDnsAutoUpdateSettings();
        scheduleNextDnsAutoUpdate(settings);
      }
    })();
  }, 60_000);
  if (typeof dnsScheduler.unref === 'function') {
    dnsScheduler.unref();
  }
}

app.get('/api/dns/update', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const system = await inspectSystemStatus();
    if (system.role === 'standalone') {
      res.status(400).json({ error: 'Domain DNS management is only available on Active Directory domains.' });
      return;
    }
    res.json(buildDnsAutoUpdateStatus(system, req.auth!));
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.put(
  '/api/dns/update/settings',
  requireAuth,
  requireCapability('manageDomain'),
  async (req: AuthedRequest, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.role === 'standalone') {
        res.status(400).json({ error: 'Domain DNS management is only available on Active Directory domains.' });
        return;
      }
      const body = (req.body || {}) as Record<string, unknown>;
      const rawInterval = Number(body.intervalMinutes ?? 60);
      if (!Number.isFinite(rawInterval) || rawInterval < 5 || rawInterval > 1440) {
        res.status(400).json({ error: 'Update interval must be between 5 and 1440 minutes.' });
        return;
      }
      const nextSettings: DnsAutoUpdateSettings = {
        enabled: Boolean(body.enabled),
        intervalMinutes: Math.round(rawInterval),
        allNames: Boolean(body.allNames),
        tsigFallback: body.tsigFallback !== false,
        preferSambaTool: Boolean(body.preferSambaTool),
      };
      const state = store.get();
      state.dnsAutoUpdate = {
        settings: nextSettings,
        lastRun: state.dnsAutoUpdate?.lastRun ?? null,
      };
      store.save();
      scheduleNextDnsAutoUpdate(nextSettings);

      store.appendAudit({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'dns',
        summary: nextSettings.enabled
          ? `Enabled automatic DNS updates every ${nextSettings.intervalMinutes} min (TSIG fallback ${nextSettings.tsigFallback ? 'on' : 'off'})`
          : 'Disabled automatic DNS updates',
        command: 'internal dns-auto-update config',
        mode: system.mode,
        exitCode: 0,
        durationMs: 0,
        stdout: JSON.stringify(nextSettings),
        stderr: '',
      });

      res.json(buildDnsAutoUpdateStatus(system, req.auth!));
    } catch (err) {
      sendError(res, err, 500);
    }
  }
);

app.post(
  '/api/dns/update/run',
  requireAuth,
  requireCapability('manageDomain'),
  async (req: AuthedRequest, res) => {
    try {
      const system = await inspectSystemStatus();
      if (system.role === 'standalone') {
        res.status(400).json({ error: 'Domain DNS management is only available on Active Directory domains.' });
        return;
      }
      if (dnsAutoUpdateRunning) {
        res.status(409).json({ error: 'A DNS update is already running. Please wait for it to finish.' });
        return;
      }
      const body = (req.body || {}) as Record<string, unknown>;
      const overrides: Partial<
        Pick<DnsAutoUpdateSettings, 'allNames' | 'tsigFallback' | 'preferSambaTool'>
      > = {};
      if (typeof body.allNames === 'boolean') overrides.allNames = body.allNames;
      if (typeof body.tsigFallback === 'boolean') overrides.tsigFallback = body.tsigFallback;
      if (typeof body.preferSambaTool === 'boolean') overrides.preferSambaTool = body.preferSambaTool;

      const result = await executeDnsAutoUpdate({
        trigger: 'manual',
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        overrides,
      });
      res.json({
        result,
        status: buildDnsAutoUpdateStatus(system, req.auth!),
      });
    } catch (err) {
      sendError(res, err, 500);
    }
  }
);

registerAdOpsRoutes({
  app,
  store,
  requireAuth,
  requireCapability,
  inspectSystemStatus,
  getDnsCredentialsFromRequest: (req, system) =>
    getDnsCredentialsFromRequest(req as unknown as AuthedRequest, system),
  sendError,
  applySmbConfUpdate: async (newContent, actor) => {
    try {
      writeSmbConfSafely(newContent);
      recordSmbConfRevision(store, newContent, actor, 'Restored revision');
      store.save();
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Failed to write smb.conf' };
    }
  },
});

registerRadiusRoutes({
  app,
  store,
  requireAuth,
  inspectSystemStatus,
  getActiveSmbConf,
  applySmbConfUpdate: async (newContent, actor) => {
    try {
      const validation =
        detectActiveMode().mode === 'live'
          ? await validateWithLiveTestparm(newContent)
          : validateSmbConfLocally(newContent);
      if (!validation.valid) {
        return {
          ok: false,
          error: validation.issues.find((i) => i.level === 'error')?.message || 'Configuration failed testparm validation.',
        };
      }
      writeSmbConfSafely(newContent);
      recordSmbConfRevision(store, newContent, actor, 'Updated ntlm auth policy for FreeRADIUS');
      store.save();
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Failed to write smb.conf' };
    }
  },
  sendError,
});

registerPrintingRoutes({
  app,
  store,
  requireAuth,
  requireCapability,
  inspectSystemStatus,
  getActiveSmbConf,
  getDnsCredentialsFromRequest: (req, system) =>
    getDnsCredentialsFromRequest(req as unknown as AuthedRequest, system),
  applySmbConfUpdate: async (newContent, actor) => {
    try {
      const validation =
        detectActiveMode().mode === 'live'
          ? await validateWithLiveTestparm(newContent)
          : validateSmbConfLocally(newContent);
      if (!validation.valid) {
        return {
          ok: false,
          error: validation.issues.find((i) => i.level === 'error')?.message || 'Configuration failed testparm validation.',
        };
      }
      writeSmbConfSafely(newContent);
      recordSmbConfRevision(store, newContent, actor, 'Configured CUPS + [print$] printing stanzas');
      store.save();
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Failed to write smb.conf' };
    }
  },
  sendError,
});

function resolveUpdateSettings(): AppUpdateSettings {
  const saved = store.get().updateSettings;
  const fallbackRepo = getConfiguredGithubRepo();
  const fallbackRef = getConfiguredGithubRef();
  const validated = saved?.repoUrl ? parseAndValidateGithubUrl(saved.repoUrl) : null;
  const repo = validated && validated.ok ? validated.repo : fallbackRepo;
  const repoUrl = validated && validated.ok ? validated.url : `https://github.com/${fallbackRepo}`;
  const branch = saved?.branch && isValidGithubRef(saved.branch) ? saved.branch : fallbackRef;
  const channel: AppUpdateChannel =
    saved?.channel === 'release' || saved?.channel === 'branch' ? saved.channel : DEFAULT_GITHUB_CHANNEL;
  return {
    autoCheck: saved?.autoCheck !== false,
    repoUrl,
    repo,
    branch,
    channel,
    defaultRepoUrl: DEFAULT_GITHUB_URL,
    defaultBranch: DEFAULT_GITHUB_REF,
    defaultChannel: DEFAULT_GITHUB_CHANNEL,
  };
}

// GitHub Release / Commit Update Checker & Fleet Installer
app.get('/api/system/updates/settings', requireAuth, (_req, res) => {
  res.json(resolveUpdateSettings());
});

app.put('/api/system/updates/settings', requireAuth, (req: AuthedRequest, res) => {
  try {
    if (!canManageUpdates(req.auth!)) {
      res.status(403).json({ error: 'Only administrators can modify update settings.' });
      return;
    }
    const autoCheck = req.body?.autoCheck;
    if (typeof autoCheck !== 'boolean') {
      res.status(400).json({ error: 'autoCheck must be a boolean.' });
      return;
    }
    const urlCheck = parseAndValidateGithubUrl(typeof req.body?.repoUrl === 'string' ? req.body.repoUrl : '');
    if (!urlCheck.ok) {
      res.status(400).json({ error: urlCheck.error });
      return;
    }
    const rawBranch = typeof req.body?.branch === 'string' ? req.body.branch.trim() : DEFAULT_GITHUB_REF;
    const branch = rawBranch || DEFAULT_GITHUB_REF;
    if (!isValidGithubRef(branch)) {
      res.status(400).json({ error: 'Invalid Git branch or ref name.' });
      return;
    }
    const rawChannel = req.body?.channel;
    const channel: AppUpdateChannel =
      rawChannel === 'release' ? 'release' : DEFAULT_GITHUB_CHANNEL;

    store.get().updateSettings = {
      autoCheck,
      repoUrl: urlCheck.url,
      branch,
      channel,
    };
    store.save();
    clearUpdateCheckCache();

    store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'config',
        summary: `Updated GitHub update settings (autoCheck=${autoCheck ? 'on' : 'off'}, channel=${channel}, repo=${urlCheck.repo}, branch=${branch})`,
        command: 'update-settings',
        mode: detectActiveMode().mode,
        exitCode: 0,
        durationMs: 12,
      })
    );

    res.json(resolveUpdateSettings());
  } catch (err) {
    sendError(res, err, 400);
  }
});

app.get('/api/system/updates/check', requireAuth, async (req, res) => {
  try {
    const cfg = resolveUpdateSettings();
    const force = req.query.force === '1' || req.query.force === 'true';
    const ref = typeof req.query.ref === 'string' && isValidGithubRef(req.query.ref) ? req.query.ref : cfg.branch;
    const channel: AppUpdateChannel =
      req.query.channel === 'release'
        ? 'release'
        : req.query.channel === 'branch'
          ? 'branch'
          : cfg.channel;
    const result = await checkGithubForUpdates({ force, ref, repo: cfg.repo, channel });
    res.json(result);
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.post('/api/system/updates/install', requireAuth, (req: AuthedRequest, res) => {
  try {
    if (!canManageUpdates(req.auth!)) {
      res.status(403).json({ error: 'Only administrators can install application updates.' });
      return;
    }
    const cfg = resolveUpdateSettings();
    const { mode } = detectActiveMode();
    const rawRepo = typeof req.body?.repo === 'string' ? req.body.repo.trim() : '';
    const effectiveRepo = rawRepo ? (isValidGithubRepo(rawRepo) ? rawRepo : '') : cfg.repo;
    if (!effectiveRepo) {
      res.status(400).json({ error: 'Invalid GitHub repository.' });
      return;
    }
    const ref = typeof req.body?.ref === 'string' ? req.body.ref.trim() : cfg.branch;
    if (ref && !isValidGithubRef(ref)) {
      res.status(400).json({ error: 'Invalid Git ref.' });
      return;
    }
    const commitSha = typeof req.body?.commitSha === 'string' ? req.body.commitSha.trim() : null;
    const versionLabel = typeof req.body?.versionLabel === 'string' ? req.body.versionLabel.trim() : null;
    const targetLabel = typeof req.body?.targetLabel === 'string' ? cleanText(req.body.targetLabel, 64) : undefined;
    const status = triggerSelfUpdate({
      repo: effectiveRepo,
      ref,
      commitSha,
      versionLabel,
      targetLabel,
      forceLiveMode: mode === 'live',
    });

    store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'config',
        summary: `Initiated console update (${status.targetLabel || status.targetRef || 'latest'})`,
        command: `deploy/bootstrap.sh --repo ${effectiveRepo} --ref ${status.targetRef || cfg.branch} --non-interactive`,
        mode: status.mode,
        exitCode: status.state === 'failed' ? 1 : 0,
        durationMs: 25,
        stdout: status.message || '',
      })
    );
    res.json({ ok: status.state !== 'failed', status });
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.get('/api/system/updates/fleet', requireAuth, async (req: AuthedRequest, res) => {
  try {
    const cfg = resolveUpdateSettings();
    const force = req.query.force === '1' || req.query.force === 'true';
    const localToken = req.authToken!;
    const [latest, localSystem] = await Promise.all([
      checkGithubForUpdates({ force, repo: cfg.repo, ref: cfg.branch, channel: cfg.channel }),
      inspectSystemStatus(),
    ]);
    const localInstall = readUpdateInstallStatus();

    const isBehind = (commitSha: string | null | undefined, version: string | null | undefined): boolean => {
      if (latest.latestCommit) {
        if (commitSha) {
          const a = latest.latestCommit.toLowerCase();
          const b = commitSha.toLowerCase();
          return !(a === b || a.startsWith(b) || b.startsWith(a.slice(0, 7)));
        }
        if (latest.source === 'commit') return true;
      }
      if (latest.source === 'release' && latest.latestVersion) {
        if (!version) return true;
        return latest.latestVersion.replace(/^v/i, '') !== version.replace(/^v/i, '') && latest.updateAvailable;
      }
      return false;
    };

    const servers: FleetUpdateServerStatus[] = [
      {
        serverId: 'local',
        name: localSystem.hostname,
        host: localSystem.hostname,
        role: localSystem.role,
        isLocal: true,
        reachable: true,
        authenticated: true,
        currentVersion: latest.currentVersion || localSystem.version || null,
        currentCommit: localSystem.commitSha || latest.currentCommit,
        updateAvailable: latest.updateAvailable,
        installState: localInstall.state,
        installMessage: localInstall.message,
        error: null,
      },
    ];

    const { mode } = detectActiveMode();
    const peerStatuses = await Promise.all(
      store.get().peerServers.map(async (peer): Promise<FleetUpdateServerStatus> => {
        if (mode === 'simulator') {
          const authRes = await ensurePeerSession(localToken, peer);
          return {
            serverId: peer.id,
            name: peer.name,
            host: peer.host,
            role: peer.roleHint || 'member',
            isLocal: false,
            reachable: true,
            authenticated: Boolean(authRes.session),
            currentVersion: localSystem.version || latest.currentVersion,
            currentCommit: localSystem.commitSha || null,
            updateAvailable: latest.updateAvailable,
            installState: 'idle',
            installMessage: null,
            error: null,
          };
        }

        try {
          const checkedAt = new Date().toISOString();
          const statusResp = await peerHttpRequest(peer, '/api/system/status', { method: 'GET', timeoutMs: 6000 });
          if (statusResp.status < 200 || statusResp.status >= 300) {
            peer.apiAvailable = false;
            peer.gpoApiAvailable = false;
            peer.apiCheckedAt = checkedAt;
            return {
              serverId: peer.id,
              name: peer.name,
              host: peer.host,
              role: peer.roleHint || 'member',
              isLocal: false,
              reachable: false,
              authenticated: false,
              currentVersion: null,
              currentCommit: null,
              updateAvailable: false,
              installState: 'idle',
              installMessage: null,
              error: `HTTP ${statusResp.status}`,
            };
          }
          const peerStatus = JSON.parse(statusResp.bodyText || '{}') as SystemStatus;
          peer.roleHint = peerStatus.role || peer.roleHint;
          peer.realmHint = peerStatus.realm || peer.realmHint;
          peer.lastSeenAt = checkedAt;
          peer.apiAvailable = true;
          peer.apiCheckedAt = checkedAt;

          const authRes = await ensurePeerSession(localToken, peer);
          let installState: FleetUpdateServerStatus['installState'] = 'idle';
          let installMessage: string | null = null;
          if (authRes.session) {
            try {
              const chkResp = await peerHttpRequest(peer, '/api/system/updates/check', {
                method: 'GET',
                bearerToken: authRes.session.token,
                timeoutMs: 6000,
              });
              if (chkResp.status >= 200 && chkResp.status < 300) {
                const chk = JSON.parse(chkResp.bodyText || '{}') as { installStatus?: { state?: FleetUpdateServerStatus['installState']; message?: string | null } };
                if (chk.installStatus?.state) installState = chk.installStatus.state;
                installMessage = chk.installStatus?.message || null;
              }
            } catch {
              // ignore optional status poll error
            }
          }

          return {
            serverId: peer.id,
            name: peer.name,
            host: peer.host,
            role: peerStatus.role || peer.roleHint || 'member',
            isLocal: false,
            reachable: true,
            authenticated: Boolean(authRes.session),
            currentVersion: peerStatus.version || null,
            currentCommit: peerStatus.commitSha || null,
            updateAvailable: isBehind(peerStatus.commitSha, peerStatus.version),
            installState,
            installMessage,
            error: null,
          };
        } catch (err) {
          peer.apiAvailable = false;
          peer.gpoApiAvailable = false;
          peer.apiCheckedAt = new Date().toISOString();
          return {
            serverId: peer.id,
            name: peer.name,
            host: peer.host,
            role: peer.roleHint || 'member',
            isLocal: false,
            reachable: false,
            authenticated: false,
            currentVersion: null,
            currentCommit: null,
            updateAvailable: false,
            installState: 'idle',
            installMessage: null,
            error: err instanceof Error ? err.message : 'Unreachable',
          };
        }
      })
    );

    store.save();
    servers.push(...peerStatuses);
    const payload: FleetUpdateResult = { latest, servers };
    res.json(payload);
  } catch (err) {
    sendError(res, err, 500);
  }
});

app.post('/api/system/updates/fleet/install', requireAuth, async (req: AuthedRequest, res) => {
  try {
    if (!canManageUpdates(req.auth!)) {
      res.status(403).json({ error: 'Only administrators can install updates across Samba servers.' });
      return;
    }
    const cfg = resolveUpdateSettings();
    const localToken = req.authToken!;
    const latest = await checkGithubForUpdates({ force: false, repo: cfg.repo, ref: cfg.branch, channel: cfg.channel });
    const targetRef =
      cfg.channel === 'release' && latest.source === 'release' && (latest.latestTag || latest.latestVersion)
        ? (latest.latestTag || latest.latestVersion)!
        : cfg.branch;
    const versionLabel = latest.latestVersion || latest.latestTag || null;
    const requestedIds: string[] = Array.isArray(req.body?.serverIds)
      ? req.body.serverIds.map((v: unknown) => String(v))
      : ['local', ...store.get().peerServers.map((p) => p.id)];

    const results: Array<{ serverId: string; name: string; ok: boolean; state: string; message: string }> = [];
    const { mode } = detectActiveMode();

    // Update remote peers FIRST so this server stays online until all dispatches complete
    for (const peer of store.get().peerServers) {
      if (!requestedIds.includes(peer.id)) continue;
      const authRes = await ensurePeerSession(localToken, peer);
      if (!authRes.session) {
        results.push({
          serverId: peer.id,
          name: peer.name,
          ok: false,
          state: 'failed',
          message: authRes.error || `Sign in required on ${peer.name}.`,
        });
        continue;
      }

      if (mode === 'simulator') {
        results.push({
          serverId: peer.id,
          name: peer.name,
          ok: true,
          state: 'completed',
          message: `Simulator dry-run update dispatched for ${peer.name} (${latest.latestVersion || targetRef}).`,
        });
        continue;
      }

      try {
        const resp = await peerHttpRequest(peer, '/api/system/updates/install', {
          method: 'POST',
          bearerToken: authRes.session.token,
          body: JSON.stringify({
            repo: cfg.repo,
            ref: targetRef,
            commitSha: latest.latestCommit,
            versionLabel,
            targetLabel: latest.latestVersion || targetRef,
          }),
          timeoutMs: 10_000,
        });
        const parsed = resp.contentType.includes('application/json') ? JSON.parse(resp.bodyText || '{}') : {};
        results.push({
          serverId: peer.id,
          name: peer.name,
          ok: resp.status >= 200 && resp.status < 300,
          state: parsed?.status?.state || (resp.status < 300 ? 'running' : 'failed'),
          message: parsed?.status?.message || parsed?.error || `HTTP ${resp.status}`,
        });
      } catch (err) {
        results.push({
          serverId: peer.id,
          name: peer.name,
          ok: false,
          state: 'failed',
          message: err instanceof Error ? err.message : 'Failed to trigger remote update.',
        });
      }
    }

    // Trigger local server update LAST
    if (requestedIds.includes('local')) {
      const localStatus = triggerSelfUpdate({
        repo: cfg.repo,
        ref: targetRef,
        commitSha: latest.latestCommit,
        versionLabel,
        targetLabel: latest.latestVersion || targetRef,
        forceLiveMode: mode === 'live',
      });
      results.unshift({
        serverId: 'local',
        name: (await inspectSystemStatus()).hostname,
        ok: localStatus.state !== 'failed',
        state: localStatus.state,
        message: localStatus.message || 'Update dispatched.',
      });
    }

    store.appendAudit(
      createAuditEntry({
        actor: req.auth!.username,
        actorType: req.auth!.accountType,
        category: 'config',
        summary: `Triggered fleet update (${latest.latestVersion || targetRef}) on ${results.length} server(s)`,
        command: `fleet-update --ref ${targetRef} --servers ${results.map((r) => r.name).join(',')}`,
        mode,
        exitCode: results.some((r) => !r.ok) ? 1 : 0,
        durationMs: 60,
        stdout: results.map((r) => `${r.name}: ${r.state}`).join('\n'),
      })
    );

    res.json({ ok: results.every((r) => r.ok), target: latest.latestVersion || targetRef, results });
  } catch (err) {
    sendError(res, err, 500);
  }
});

// Mount Vite in development or serve built dist/ in production
async function startServer(): Promise<void> {
  const isProd = process.env.NODE_ENV === 'production';
  const httpServer = http.createServer(app);
  if (!isProd) {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: {
        middlewareMode: true,
        ws: { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(
      express.static(distDir, {
        index: false,
        setHeaders: (res, filePath) => {
          if (filePath.endsWith('.html')) {
            res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
          } else if (filePath.includes(`${path.sep}assets${path.sep}`)) {
            res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
          }
        },
      })
    );
    app.get(/^(?!\/api\/).*/, (_req, res) => {
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const { mode } = detectActiveMode();
  const servers: http.Server[] = [httpServer];
  for (let i = 1; i < BIND_ADDRS.length; i++) {
    servers.push(http.createServer(app));
  }

  await Promise.all(
    BIND_ADDRS.map(
      (addr, idx) =>
        new Promise<void>((resolve, reject) => {
          const srv = servers[idx];
          const onError = (err: Error) => reject(new Error(`Failed to bind ${addr}:${PORT}: ${err.message}`));
          srv.once('error', onError);
          srv.listen(PORT, addr, () => {
            srv.off('error', onError);
            const displayAddr = addr.includes(':') ? `[${addr}]` : addr;
            console.log(`Samba & AD Console listening on http://${displayAddr}:${PORT} (mode: ${mode})`);
            resolve();
          });
        })
    )
  );
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
