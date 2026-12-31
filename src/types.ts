export type ServerMode = 'live' | 'simulator';

export type SambaRole = 'standalone' | 'member' | 'ad_dc';

export type UiRole = 'root' | 'admin' | 'operator' | 'readonly';

export type DnsBackend = 'SAMBA_INTERNAL' | 'BIND9_DLZ' | 'NONE';

export interface CapabilitySet {
  manageShares: boolean;
  manageUsers: boolean;
  manageGroups: boolean;
  manageOus: boolean;
  editConfig: boolean;
  manageDomain: boolean;
  manageSessions: boolean;
  viewAudit: boolean;
  manageAccessControl: boolean;
  managePrinters?: boolean;
}

export interface ServiceStatus {
  name: string;
  label: string;
  active: boolean;
  enabled: boolean;
  description: string;
}

export interface BinaryProbe {
  sambaTool: boolean;
  testparm: boolean;
  net: boolean;
  smbstatus: boolean;
  systemctl: boolean;
  smbConfExists: boolean;
  smbConfPath: string;
  isRootProcess: boolean;
}

export interface SystemStatus {
  mode: ServerMode;
  configuredMode: 'auto' | 'live' | 'simulator';
  hostname: string;
  osLabel: string;
  role: SambaRole;
  realm: string | null;
  workgroup: string;
  baseDn: string | null;
  domainSid: string | null;
  dnsBackend: DnsBackend | null;
  dnsForwarder: string | null;
  targetDc: string | null;
  site: string | null;
  smbConfPath: string;
  detectedAt: string;
  rootSetupRequired: boolean;
  adLoginAvailable: boolean;
  envAdminConfigured: boolean;
  binaries: BinaryProbe;
  services: ServiceStatus[];
  version?: string;
  commitSha?: string | null;
  oidc?: OidcPublicStatus;
}

export interface OidcEncryptedSecret {
  cipher: string;
  iv: string;
  tag: string;
}

export interface StoredOidcSettings {
  enabled: boolean;
  providerName: string;
  issuer: string;
  clientId: string;
  clientSecretEnc?: OidcEncryptedSecret | null;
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
  publicAppUrl?: string | null;
  updatedAt: string;
  updatedBy: string;
}

export interface OidcPublicStatus {
  enabled: boolean;
  configured: boolean;
  source: 'app' | 'env' | 'none';
  envConfigured: boolean;
  providerName: string;
  issuer: string | null;
  clientId: string | null;
  redirectUri: string;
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
  appUrlSource: 'env' | 'app' | 'request' | 'default';
  localLoginDisabled: boolean;
  usesClientSecret: boolean;
  clientSecretSource: 'app' | 'env' | 'none';
  updatedAt: string | null;
  updatedBy: string | null;
}

export interface OidcDiscoveryTestResult {
  ok: boolean;
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  userinfoEndpoint: string | null;
  jwksUri: string;
  keyCount: number;
  latencyMs: number;
  warnings: string[];
}

export interface AuthUser {
  username: string;
  displayName: string;
  accountType: 'unix' | 'ad' | 'oidc';
  domain: string;
  role: UiRole;
  groups: string[];
  matchedRuleName: string | null;
  capabilities: CapabilitySet;
}

export interface UiAccessRule {
  id: string;
  groupName: string;
  groupDn: string | null;
  role: 'admin' | 'operator' | 'readonly';
  capabilities: CapabilitySet;
  description: string;
  enabled: boolean;
  createdBy: string;
  updatedAt: string;
}

export interface SmbShare {
  id: string;
  name: string;
  path: string;
  comment: string;
  browseable: boolean;
  readOnly: boolean;
  guestOk: boolean;
  validUsers: string[];
  invalidUsers: string[];
  readList: string[];
  writeList: string[];
  adminUsers: string[];
  forceUser: string;
  forceGroup: string;
  createMask: string;
  directoryMask: string;
  vfsObjects: string[];
  extraOptions: Array<{ key: string; value: string }>;
  activeConnections?: number;
}

export interface AdUser {
  id: string;
  dn: string;
  samAccountName: string;
  userPrincipalName: string;
  firstName: string;
  lastName: string;
  displayName: string;
  email: string;
  description: string;
  title: string;
  department: string;
  company: string;
  office: string;
  telephoneNumber: string;
  mobile: string;
  streetAddress: string;
  city: string;
  state: string;
  postalCode: string;
  country: string;
  profilePath: string;
  scriptPath: string;
  homeDrive: string;
  homeDirectory: string;
  uidNumber: string;
  gidNumber: string;
  loginShell: string;
  unixHomeDirectory: string;
  enabled: boolean;
  lockedOut: boolean;
  mustChangePassword: boolean;
  cannotChangePassword: boolean;
  passwordNeverExpires: boolean;
  accountExpires: string;
  ouDn: string;
  primaryGroup: string;
  memberOf: string[];
  lastLogon: string | null;
  createdAt: string;
}

export type AdGroupType = 'security' | 'distribution';
export type AdGroupScope = 'global' | 'domain_local' | 'universal';
export type AdGroupCategory = 'custom' | 'default' | 'builtin';

export interface AdGroup {
  id: string;
  dn: string;
  samAccountName: string;
  displayName: string;
  description: string;
  groupType: AdGroupType;
  groupScope: AdGroupScope;
  gidNumber: string;
  ouDn: string;
  members: string[];
  builtIn: boolean;
  category?: AdGroupCategory;
  createdAt: string;
}

export interface OrganizationalUnit {
  id: string;
  dn: string;
  name: string;
  parentDn: string;
  description: string;
  builtIn: boolean;
  isContainer?: boolean;
  createdAt: string;
  objectCount?: number;
}

export interface SmbSession {
  pid: number;
  username: string;
  group: string;
  machine: string;
  clientIp: string;
  protocol: string;
  encryption: string;
  signing: string;
  shareNames: string[];
  connectedAt: string;
}

export interface SmbLock {
  id: string;
  pid: number;
  username: string;
  share: string;
  filePath: string;
  denyMode: string;
  accessMode: string;
  rwMode: string;
  oplock: string;
  openedAt: string;
}

export type AuditCategory =
  | 'auth'
  | 'domain'
  | 'share'
  | 'user'
  | 'group'
  | 'ou'
  | 'config'
  | 'session'
  | 'rbac'
  | 'policy'
  | 'gpo'
  | 'sysvol'
  | 'peer'
  | 'nextcloud'
  | 'dns'
  | 'system';

export interface AuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  actorType: 'unix' | 'ad' | 'oidc' | 'system';
  category: AuditCategory;
  summary: string;
  command: string;
  mode: ServerMode;
  exitCode: number;
  durationMs: number;
  stdout: string;
  stderr: string;
}

export interface OverviewPayload {
  system: SystemStatus;
  counts: {
    shares: number;
    users: number;
    enabledUsers: number;
    groups: number;
    ous: number;
    sessions: number;
    locks: number;
    accessRules: number;
  };
  recentAudit: AuditEntry[];
  unixPrincipals: string[];
}

export interface TestparmIssue {
  level: 'error' | 'warning' | 'info';
  line: number | null;
  message: string;
}

export interface ConfigValidationResult {
  valid: boolean;
  role: SambaRole;
  issues: TestparmIssue[];
  normalized: string;
  command: string;
}

export interface ParsedConfigSection {
  name: string;
  options: Array<{ key: string; value: string }>;
}

export type ViewId =
  | 'overview'
  | 'domain'
  | 'shares'
  | 'printers'
  | 'nextcloud'
  | 'users'
  | 'local_users'
  | 'groups'
  | 'ous'
  | 'computers'
  | 'dns'
  | 'radius'
  | 'health'
  | 'security'
  | 'gpo'
  | 'policy'
  | 'access'
  | 'config'
  | 'sessions'
  | 'audit'
  | 'settings';

export interface NetworkAccessStatus {
  clientIp: string;
  remoteAddress: string;
  trustedProxyMatched: boolean;
  allowedHosts: string[];
  allowedApiHosts: string[];
  trustedProxys: string[];
  invalidEntries: Array<{ envVar: string; value: string }>;
}

export type AdmxDiffStatus = 'new' | 'overwrite_older' | 'identical' | 'skip_newer_local';

export interface AdmxPreviewItem {
  relativePath: string;
  fileType: 'admx' | 'adml';
  language?: string | null;
  sourceSize: number;
  sourceVersion: string;
  localSize: number | null;
  localModified: string | null;
  status: AdmxDiffStatus;
}

export interface AdmxPreviewResult {
  previewId: string;
  sourceUrl: string;
  packageName: string;
  targetDir: string;
  fetchedAt: string;
  selectedLanguage: string;
  availableLanguages: string[];
  totalFiles: number;
  counts: {
    added: number;
    overwrite: number;
    identical: number;
    skipped: number;
  };
  items: AdmxPreviewItem[];
}

export interface AdmxBackupRecord {
  id: string;
  sourceUrl: string;
  packageName: string;
  language?: string;
  importedAt: string;
  actor: string;
  backupPath: string;
  addedCount: number;
  overwrittenCount: number;
  skippedCount: number;
  identicalCount: number;
  aclResetRan: boolean;
  restoredAt: string | null;
  files: Array<{
    relativePath: string;
    previousSize: number | null;
    previousModified: string | null;
    newSize: number;
    action: 'added' | 'overwritten';
  }>;
}

export type SysvolDiffStatus =
  | 'local_only'
  | 'peer_only'
  | 'local_newer'
  | 'peer_newer'
  | 'identical';

export type SysvolDiffAction = 'push' | 'pull' | 'skip';

export interface SysvolDiffItem {
  relativePath: string;
  sizeLocal: number | null;
  sizePeer: number | null;
  mtimeLocal: string | null;
  mtimePeer: string | null;
  status: SysvolDiffStatus;
  defaultAction: SysvolDiffAction;
}

export interface SysvolPeerDc {
  hostname: string;
  fqdn: string;
  ip: string;
  site: string;
  isLocal: boolean;
}

export interface SysvolSyncRun {
  id: string;
  peerDc: string;
  startedAt: string;
  completedAt: string;
  actor: string;
  directionMode: 'newest_wins' | 'push_all' | 'pull_all' | 'custom';
  pushedCount: number;
  pulledCount: number;
  skippedCount: number;
  aclResetRan: boolean;
  status: 'completed' | 'failed';
  summary: string;
  command: string;
}

export interface PeerServer {
  id: string;
  name: string;
  host: string;
  port: number;
  protocol: 'http' | 'https';
  verifyTls: boolean;
  source: 'manual' | 'ad_dns';
  roleHint: SambaRole | null;
  realmHint: string | null;
  lastSeenAt: string | null;
  apiAvailable?: boolean;
  gpoApiAvailable?: boolean;
  apiCheckedAt?: string | null;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface DiscoveredPeer {
  host: string;
  name: string;
  port: number;
  protocol: 'http' | 'https';
  source: 'ad_dns';
  roleHint: SambaRole | null;
  realmHint: string | null;
  alreadyRegistered: boolean;
}

export interface PeerSessionStatus {
  peerId: string;
  authenticated: boolean;
  username: string | null;
  role: UiRole | null;
  checkedAt: string | null;
  autoAuthenticated?: boolean;
}

export interface FleetShareEntry extends SmbShare {
  serverId: string; // 'local' or peer ID
  serverName: string;
  serverHost: string;
  serverRole: SambaRole;
  isLocal: boolean;
}

export interface FleetShareServerStatus {
  serverId: string;
  name: string;
  host: string;
  role: SambaRole;
  isLocal: boolean;
  status: 'ok' | 'auth_required' | 'offline';
  error: string | null;
  shareCount: number;
}

export interface FleetSharesResponse {
  shares: FleetShareEntry[];
  servers: FleetShareServerStatus[];
}

export interface FsBrowseEntry {
  name: string;
  path: string;
  isSymlink: boolean;
  readable: boolean;
  writable: boolean;
  modifiedAt: string | null;
}

export interface FsBrowseResponse {
  currentPath: string;
  parentPath: string | null;
  allowedRoots: string[];
  mode: ServerMode;
  canCreate: boolean;
  entries: FsBrowseEntry[];
}

export interface AppUpdateInstallStatus {
  state: 'idle' | 'running' | 'completed' | 'failed';
  startedAt: string | null;
  finishedAt: string | null;
  targetRef: string | null;
  targetLabel: string | null;
  message: string | null;
  logTail: string | null;
  mode: ServerMode;
}

export type AppUpdateChannel = 'branch' | 'release';

export interface AppUpdateCheckResult {
  repo: string;
  ref: string;
  channel?: AppUpdateChannel;
  currentVersion: string;
  currentCommit: string | null;
  currentRef?: string | null;
  versionSource?: 'deploy-meta' | 'git-tag' | 'package';
  installedAt: string | null;
  latestVersion: string | null;
  latestTag?: string | null;
  latestTagCommit?: string | null;
  latestCommit: string | null;
  latestPublishedAt: string | null;
  releaseNotes: string | null;
  releaseUrl: string;
  updateAvailable: boolean;
  source: 'release' | 'commit';
  checkedAt: string;
  isLiveHost: boolean;
  installStatus: AppUpdateInstallStatus;
  error?: string;
}

export interface FleetUpdateServerStatus {
  serverId: string;
  name: string;
  host: string;
  role: SambaRole;
  isLocal: boolean;
  reachable: boolean;
  authenticated: boolean;
  currentVersion: string | null;
  currentCommit: string | null;
  updateAvailable: boolean;
  installState: AppUpdateInstallStatus['state'];
  installMessage: string | null;
  error: string | null;
}

export interface FleetUpdateResult {
  latest: AppUpdateCheckResult;
  servers: FleetUpdateServerStatus[];
}

export interface AppUpdateSettings {
  autoCheck: boolean;
  repoUrl: string;
  repo: string;
  branch: string;
  channel: AppUpdateChannel;
  defaultRepoUrl: string;
  defaultBranch: string;
  defaultChannel: AppUpdateChannel;
}

export type GpoStatusMode =
  | 'enabled'
  | 'user_disabled'
  | 'computer_disabled'
  | 'all_disabled';

export type GpoSecurityPermission =
  | 'apply_group_policy'
  | 'read'
  | 'edit'
  | 'edit_delete'
  | 'deny_apply';

export interface GpoLinkEntry {
  containerDn: string;
  containerName: string;
  isDomainRoot: boolean;
  enforced: boolean;
  enabled: boolean;
  order: number;
}

export interface GpoSecurityAce {
  id: string;
  principal: string;
  principalType: 'group' | 'user' | 'well_known';
  sid?: string;
  permission: GpoSecurityPermission;
  inherited: boolean;
}

export interface GpoObject {
  id: string; // GUID e.g. {31B2F340-016D-11D2-945F-00C04FB984F9}
  dn: string;
  displayName: string;
  description: string;
  status: GpoStatusMode;
  flags: number;
  userVersion: number;
  computerVersion: number;
  gpcFileSysPath: string;
  wmiFilter: string;
  createdAt: string;
  modifiedAt: string;
  builtIn: boolean;
  links: GpoLinkEntry[];
  security: GpoSecurityAce[];
}

export interface GpoContainerLinks {
  containerDn: string;
  containerName: string;
  isDomainRoot: boolean;
  blockInheritance: boolean;
  links: Array<{
    gpoId: string;
    gpoDisplayName: string;
    enforced: boolean;
    enabled: boolean;
    order: number;
  }>;
}

export type GpoRegistryValueType =
  | 'REG_SZ'
  | 'REG_EXPAND_SZ'
  | 'REG_BINARY'
  | 'REG_DWORD'
  | 'REG_MULTI_SZ'
  | 'REG_QWORD';

export type GpoPolicyScope = 'computer' | 'user';

export interface GpoRegistryEntry {
  id: string;
  key: string;
  valueName: string;
  type: GpoRegistryValueType;
  data: string; // string for SZ/EXPAND_SZ/QWORD, decimal for DWORD, newline-separated for MULTI_SZ, hex for BINARY
  deleteValue?: boolean;
}

export interface GpoSecurityPolicySettings {
  // [System Access] — Password Policy
  minimumPasswordLength?: number | null;
  passwordComplexity?: boolean | null;
  passwordHistorySize?: number | null;
  maximumPasswordAge?: number | null;
  minimumPasswordAge?: number | null;
  clearTextPassword?: boolean | null;
  // [System Access] — Account Lockout Policy
  lockoutBadCount?: number | null;
  resetLockoutCount?: number | null;
  lockoutDuration?: number | null;
  // [Kerberos Policy]
  maxTicketAge?: number | null;
  maxRenewAge?: number | null;
  maxServiceAge?: number | null;
  maxClockSkew?: number | null;
  ticketValidateClient?: boolean | null;
}

export type GpoScriptEngine = 'powershell' | 'classic';
export type GpoScriptPhase = 'startup' | 'shutdown' | 'logon' | 'logoff';

export interface GpoScriptEntry {
  id: string;
  scope: GpoPolicyScope;
  phase: GpoScriptPhase;
  engine: GpoScriptEngine;
  command: string;
  parameters: string;
  order: number;
  fileExists?: boolean;
}

export interface GpoScriptsSettings {
  entries: GpoScriptEntry[];
  computerPsFirst?: boolean | null;
  userPsFirst?: boolean | null;
}

export interface GpoSettingsDocument {
  gpoId: string;
  displayName: string;
  computerVersion: number;
  userVersion: number;
  computerPolicies: GpoRegistryEntry[];
  userPolicies: GpoRegistryEntry[];
  securityPolicy: GpoSecurityPolicySettings;
  extraInfSections: string[]; // preserved non-managed section names in GptTmpl.inf
  scripts?: GpoScriptsSettings;
  source: 'sysvol' | 'simulator';
  sysvolFiles: {
    gptIni: boolean;
    machineRegistryPol: boolean;
    userRegistryPol: boolean;
    gptTmplInf: boolean;
    machineScriptsIni?: boolean;
    machinePsScriptsIni?: boolean;
    userScriptsIni?: boolean;
    userPsScriptsIni?: boolean;
  };
  sysvolInfo?: {
    machineSoftwareFiles?: string[];
    userSoftwareFiles?: string[];
    machinePrefWindowsFiles?: string[];
    machinePrefControlPanelFiles?: string[];
    userPrefWindowsFiles?: string[];
    userPrefControlPanelFiles?: string[];
  };
}

export type AdmxRegistryValue =
  | { type: 'decimal'; value: string }
  | { type: 'string'; value: string }
  | { type: 'delete' }
  | { type: 'none' };

export interface AdmxListItem {
  key: string;
  valueName: string;
  value: AdmxRegistryValue;
}

export interface AdmxEnumItem {
  displayName: string;
  value: AdmxRegistryValue;
  valueList?: AdmxListItem[];
}

export type AdmxElement =
  | {
      kind: 'boolean';
      id: string;
      valueName: string;
      key?: string;
      label: string;
      required?: boolean;
      defaultChecked?: boolean;
      trueValue?: AdmxRegistryValue;
      falseValue?: AdmxRegistryValue;
      trueList?: AdmxListItem[];
      falseList?: AdmxListItem[];
    }
  | {
      kind: 'decimal';
      id: string;
      valueName: string;
      key?: string;
      label: string;
      required?: boolean;
      minValue?: number;
      maxValue?: number;
      defaultValue?: number;
      spinStep?: number;
      soft?: boolean;
      storeAsText?: boolean;
    }
  | {
      kind: 'longDecimal';
      id: string;
      valueName: string;
      key?: string;
      label: string;
      required?: boolean;
      minValue?: number;
      maxValue?: number;
      defaultValue?: number;
      spinStep?: number;
      soft?: boolean;
      storeAsText?: boolean;
    }
  | {
      kind: 'text';
      id: string;
      valueName: string;
      key?: string;
      label: string;
      required?: boolean;
      maxLength?: number;
      defaultValue?: string;
      expandable?: boolean;
      soft?: boolean;
    }
  | {
      kind: 'multiText';
      id: string;
      valueName: string;
      key?: string;
      label: string;
      required?: boolean;
      maxLength?: number;
      defaultValue?: string[];
      soft?: boolean;
    }
  | {
      kind: 'enum';
      id: string;
      valueName: string;
      key?: string;
      label: string;
      required?: boolean;
      defaultIndex?: number;
      items: AdmxEnumItem[];
    }
  | {
      kind: 'list';
      id: string;
      key: string;
      label: string;
      required?: boolean;
      valuePrefix?: string;
      explicitValue?: boolean;
      additive?: boolean;
      expandable?: boolean;
    };

export interface AdmxCategory {
  id: string;
  name: string;
  parentId: string | null;
  displayName: string;
  explainText: string;
  sourceFile: string;
}

export interface AdmxPolicyDefinition {
  id: string;
  name: string;
  namespace: string;
  policyClass: 'Machine' | 'User' | 'Both';
  categoryId: string;
  displayName: string;
  explainText: string;
  supportedOn: string;
  sourceFile: string;
  key: string;
  valueName?: string;
  enabledValue?: AdmxRegistryValue;
  disabledValue?: AdmxRegistryValue;
  enabledList?: AdmxListItem[];
  disabledList?: AdmxListItem[];
  elements: AdmxElement[];
}

export interface AdmxTemplateCatalog {
  source: 'sysvol' | 'simulator';
  targetDir: string;
  availableLanguages: string[];
  selectedLanguage: string;
  categories: AdmxCategory[];
  policies: AdmxPolicyDefinition[];
  warnings: string[];
  fileCount: number;
  loadedAt: string;
}

export interface NextcloudMountOptions {
  enableSharing: boolean;
  filesystemCheckChanges: 0 | 1 | 2;
  encrypt: boolean;
  previews: boolean;
}

export interface NextcloudServer {
  id: string;
  name: string;
  sshHost: string;
  sshPort: number;
  sshUser: string;
  containerName: string;
  defaultDomain: string;
  defaultOptions: NextcloudMountOptions;
  sshPublicKey: string;
  sshKeyFingerprint: string;
  hostKeyFingerprint: string | null;
  createdAt: string;
  updatedAt: string;
  lastTestedAt: string | null;
  lastTestOk: boolean | null;
  lastTestMessage: string | null;
  lastMountCount: number | null;
}

export interface NextcloudSetupStep {
  id: string;
  title: string;
  description: string;
  command: string;
}

export interface NextcloudSetupBundle {
  serverId: string;
  serverName: string;
  sshUser: string;
  sshHost: string;
  sshPort: number;
  containerName: string;
  sshPublicKey: string;
  sshKeyFingerprint: string;
  wrapperPath: string;
  sudoersPath: string | null;
  authorizedKeysLine: string;
  allInOneScript: string;
  scriptFilename: string;
  steps: NextcloudSetupStep[];
}

export interface NextcloudShareOverride {
  key: string;
  nextcloudServerId: string;
  sambaServerId: string;
  shareName: string;
  root?: string;
  mountId?: number;
  mountPoint?: string;
  smbHost?: string;
  smbDomain?: string;
  groups?: string[];
  useCustomGroups?: boolean;
  options?: NextcloudMountOptions;
  updatedAt: string;
}

export interface NextcloudExternalMount {
  mountId: number;
  mountPoint: string;
  storage: string;
  authenticationType: string;
  host: string;
  share: string;
  domain: string;
  root: string;
  applicableUsers: string[];
  applicableGroups: string[];
  options: NextcloudMountOptions;
}

export interface NextcloudReconciledShare {
  shareKey: string;
  sambaServerId: string;
  sambaServerName: string;
  sambaServerHost: string;
  sambaServerRole: SambaRole;
  isLocalServer: boolean;
  shareName: string;
  sharePath: string;
  shareComment: string;
  hiddenSystemShare: boolean;
  targetRoot: string;
  isSubpathMount: boolean;
  targetMountPoint: string;
  targetSmbHost: string;
  targetSmbDomain: string;
  detectedGroups: string[];
  desiredGroups: string[];
  usingCustomGroups: boolean;
  groupsSource?: 'share' | 'custom' | 'mount';
  desiredOptions: NextcloudMountOptions;
  hasOverride: boolean;
  status: 'active' | 'out_of_sync' | 'not_synced';
  mountId: number | null;
  liveMount: NextcloudExternalMount | null;
  driftReasons: string[];
}

export interface NextcloudShareSyncItemResult {
  shareKey: string;
  shareName: string;
  targetMountPoint?: string;
  targetRoot?: string;
  sambaServerName: string;
  ok: boolean;
  action: 'created' | 'updated' | 'unchanged' | 'deleted' | 'failed';
  mountId: number | null;
  message: string;
  operations: string[];
}

export interface NextcloudSharesOverviewResponse {
  server: NextcloudServer;
  reachable: boolean;
  connectionError: string | null;
  checkedAt: string;
  mode: ServerMode;
  fleetServers: FleetShareServerStatus[];
  shares: NextcloudReconciledShare[];
  unmanagedMounts: NextcloudExternalMount[];
  summary: {
    total: number;
    active: number;
    outOfSync: number;
    notSynced: number;
  };
}

export interface NextcloudProgressEvent {
  type: 'progress' | 'item_result' | 'complete' | 'error';
  stage?: string;
  message: string;
  detail?: string;
  completed?: number;
  total?: number;
  percent?: number;
  timestamp: string;
  itemResult?: NextcloudShareSyncItemResult;
  overview?: NextcloudSharesOverviewResponse;
  results?: NextcloudShareSyncItemResult[];
  deletedMountId?: number;
  ok?: boolean;
  error?: string;
}

export type DnsRecordType = 'A' | 'AAAA' | 'CNAME' | 'MX' | 'TXT' | 'SRV' | 'PTR' | 'NS';

export interface DnsZoneInfo {
  name: string;
  zoneType: 'primary' | 'secondary' | 'stub' | 'forwarder';
  isReverse: boolean;
  isMsdcs: boolean;
  adIntegrated?: boolean;
  dynamicUpdate?: string;
  version?: number;
  recordCount?: number;
}

export interface DnsRecordParsed {
  ip?: string;
  target?: string;
  priority?: number;
  weight?: number;
  port?: number;
  text?: string;
}

export interface DnsRecordEntry {
  id: string;
  zone: string;
  name: string;
  fqdn: string;
  type: DnsRecordType;
  data: string;
  ttl: number;
  flags?: string;
  serial?: number;
  isSystemRecord: boolean;
  parsed: DnsRecordParsed;
}

export interface DnsServerOverview {
  serverName: string;
  mode: ServerMode;
  role: SambaRole;
  realm: string | null;
  dnsBackend: DnsBackend | null;
  dnsForwarder: string | null;
  zones: DnsZoneInfo[];
  canManage: boolean;
  usingMachineAuth: boolean;
  commandPreview: string;
  checkedAt: string;
}

export interface DnsSoaRecord {
  serial: number;
  refresh: number;
  retry: number;
  expire: number;
  minTtl: number;
  primaryNs: string;
  responsiblePerson: string;
  ttl?: number;
}

export interface DnsZoneRecordsResponse {
  serverName: string;
  zone: string;
  records: DnsRecordEntry[];
  total: number;
  nodeCount?: number;
  truncated?: boolean;
  soa?: DnsSoaRecord | null;
  checkedAt: string;
  commandPreview: string;
}

export interface DnsAutoUpdateSettings {
  enabled: boolean;
  intervalMinutes: number;
  allNames: boolean;
  tsigFallback: boolean;
  preferSambaTool: boolean;
}

export interface DnsUpdateSummary {
  updatesNeeded: number;
  updatesSucceeded: number;
  updatesFailed: number;
  tsigErrorDetected: boolean;
  fallbackUsed: boolean;
}

export interface DnsUpdateRunResult {
  ok: boolean;
  mode: ServerMode;
  role: SambaRole;
  command: string;
  fallbackCommand?: string | null;
  fallbackUsed: boolean;
  tsigErrorDetected: boolean;
  exitCode: number;
  durationMs: number;
  summary: string;
  counts: DnsUpdateSummary;
  stdout: string;
  stderr: string;
  ranAt: string;
  trigger: 'manual' | 'scheduled';
}

export interface DnsAutoUpdateStatusResponse {
  settings: DnsAutoUpdateSettings;
  role: SambaRole;
  mode: ServerMode;
  running: boolean;
  lastRun: DnsUpdateRunResult | null;
  nextRunAt: string | null;
  canManage: boolean;
}

export interface AdComputer {
  name: string;
  samAccountName: string;
  dn: string;
  ouDn: string;
  dnsHostName: string;
  operatingSystem: string;
  operatingSystemVersion: string;
  description: string;
  enabled: boolean;
  lastLogon: string | null;
  spns: string[];
}

export interface DrsReplicationLink {
  direction: 'inbound' | 'outbound';
  namingContext: string;
  partner: string;
  site: string;
  lastAttemptAt: string | null;
  lastSuccessAt: string | null;
  consecutiveFailures: number;
  status: 'ok' | 'error';
  lastError?: string;
}

export interface DrsStatusResponse {
  mode: ServerMode;
  checkedAt: string;
  dcName: string;
  links: DrsReplicationLink[];
  healthy: boolean;
  rawOutput: string;
  commandPreview: string;
}

export interface FsmoRoleEntry {
  key: 'schema' | 'naming' | 'pdc' | 'rid' | 'infrastructure' | 'domaindns' | 'foreigndns' | 'forestdns';
  label: string;
  ownerDn: string;
  ownerHost: string;
  isLocal: boolean;
}

export interface FsmoStatusResponse {
  mode: ServerMode;
  checkedAt: string;
  roles: FsmoRoleEntry[];
  rawOutput: string;
  commandPreview: string;
}

export interface CommandReportResponse {
  ok: boolean;
  mode: ServerMode;
  command: string;
  exitCode: number;
  durationMs: number;
  summary: string;
  errorCount?: number;
  stdout: string;
  stderr: string;
  ranAt: string;
}

export interface AdSiteInfo {
  name: string;
  subnets: string[];
}

export interface AdSubnetInfo {
  cidr: string;
  site: string;
}

export interface SitesStatusResponse {
  mode: ServerMode;
  sites: AdSiteInfo[];
  subnets: AdSubnetInfo[];
  checkedAt: string;
}

export interface DomainPasswordSettings {
  complexity: 'on' | 'off';
  storePlaintext: 'on' | 'off';
  historyLength: number;
  minPwdLength: number;
  minPwdAgeDays: number;
  maxPwdAgeDays: number;
  accountLockoutDurationMins: number;
  accountLockoutThreshold: number;
  resetAccountLockoutMins: number;
  rawOutput?: string;
}

export interface PsoEntry {
  name: string;
  precedence: number;
  minPwdLength: number;
  historyLength: number;
  complexity: 'on' | 'off';
  minPwdAgeDays: number;
  maxPwdAgeDays: number;
  accountLockoutThreshold: number;
  accountLockoutDurationMins: number;
  appliesTo: string[];
}

export interface DelegationAccountInfo {
  account: string;
  anyService: boolean;
  anyProtocol: boolean;
  services: string[];
  rawOutput?: string;
}

export interface DomainBackupRecord {
  id: string;
  filename: string;
  type: 'online' | 'offline';
  sizeBytes: number;
  createdAt: string;
  createdBy: string;
  mode: ServerMode;
  command: string;
  status: 'completed' | 'failed';
  notes?: string;
}

export interface SmbConfRevision {
  id: string;
  savedAt: string;
  savedBy: string;
  reason: string;
  content: string;
  bytes: number;
}

export interface PlatformHealthReport {
  mode: ServerMode;
  checkedAt: string;
  clock: {
    synchronized: boolean;
    source: string;
    offsetMs: number | null;
    summary: string;
    rawOutput: string;
  };
  ldaps: {
    host: string;
    port: number;
    reachable: boolean;
    subject: string | null;
    issuer: string | null;
    validFrom: string | null;
    validTo: string | null;
    daysRemaining: number | null;
    error: string | null;
  };
}

export interface DomainLifecycleInfo {
  mode: ServerMode;
  role: SambaRole;
  realm: string | null;
  domainLevel: string;
  forestLevel: string;
  lowestDcLevel?: string;
  availableLevels: string[];
  rawOutput?: string;
}

export interface LocalSambaUser {
  username: string;
  uid: number | null;
  fullName: string;
  homeDir: string;
  enabled: boolean;
  passwordLastSet: string | null;
  flags: string;
}

export type SmbConfOptionScope = 'G' | 'S' | 'G/S';

export interface SmbConfOptionDoc {
  name: string;
  normalizedName: string;
  scope: SmbConfOptionScope;
  anchorId: string;
  url: string;
  defaultValue: string | null;
  examples: string[];
  description: string;
  paragraphs: string[];
  synonymOf: string | null;
  deprecated: boolean;
  valueType: 'boolean' | 'integer' | 'enum' | 'string';
  enumValues?: string[];
}

export interface SmbConfManpageCatalog {
  sourceUrl: string;
  fetchedAt: string;
  count: number;
  options: SmbConfOptionDoc[];
}

export interface CupsInstallStatus {
  installed: boolean;
  running: boolean;
  enabled: boolean;
  packageManager: 'apt-get' | 'dnf' | 'yum' | 'zypper' | 'unknown';
  missingPackages: string[];
  installCommand: string;
  canAutoInstall: boolean;
}

export interface DiscoveredTcpPrinter {
  host: string;
  port: 9100 | 631 | 515;
  protocol: 'socket' | 'ipp' | 'lpd';
  suggestedUri: string;
  latencyMs: number;
  reachable: boolean;
}

export interface PrintQueue {
  name: string;
  description: string;
  location: string;
  deviceUri: string;
  mode: 'raw' | 'ppd';
  enabled: boolean;
  acceptingJobs: boolean;
  shared: boolean;
  publishInAd: boolean;
  state: 'idle' | 'printing' | 'stopped';
  stateReason: string;
  boundDriver: string | null;
  activeJobs: number;
}

export interface PrintJob {
  id: string;
  printer: string;
  owner: string;
  title: string;
  sizeBytes: number;
  submittedAt: string;
  status: 'queued' | 'printing' | 'held';
}

export interface WindowsPrintDriver {
  name: string;
  architecture: 'Windows x64' | 'Windows NT x86' | 'Windows ARM64';
  version: 'v3' | 'v4';
  environment: string;
  driverFile: string;
  configFile: string;
  dataFile: string;
  helpFile?: string;
  assignedQueues: string[];
}

export interface ParsedInfModel {
  name: string;
  installSection: string;
  driverFile: string;
  configFile: string;
  dataFile: string;
  helpFile: string;
  dependentFiles: string[];
}

export interface ParsedInfDriver {
  infFile: string;
  manufacturer: string;
  classType: string;
  architecture: 'Windows x64' | 'Windows NT x86' | 'Windows ARM64' | 'Unknown';
  version: 'v3' | 'v4';
  models: ParsedInfModel[];
  referencedFiles: string[];
  warnings: string[];
}

export interface StagedDriverPackage {
  id: string;
  infFile: string;
  manufacturer: string;
  architecture: 'Windows x64' | 'Windows NT x86' | 'Windows ARM64' | 'Unknown';
  version: 'v3' | 'v4';
  stagedDir: string;
  fileCount: number;
  totalBytes: number;
  files: string[];
  models: ParsedInfModel[];
  warnings: string[];
  stagedAt: string;
  registeredModels: string[];
}

export interface PrintPrivilegeEntry {
  account: string;
  privilege: string;
}

export interface PrintReadinessCheck {
  id: string;
  label: string;
  status: 'ok' | 'warning' | 'error';
  detail: string;
  fixHint?: string;
}

export interface PrintReadinessReport {
  mode: ServerMode;
  role: SambaRole;
  serverHostname: string;
  realm: string | null;
  cups: CupsInstallStatus;
  sambaPrintingMode: string | null;
  hasPrintersSection: boolean;
  hasPrintDollarSection: boolean;
  printDollarPath: string;
  spoolPath: string;
  directoriesReady: boolean;
  privileges: PrintPrivilegeEntry[];
  checks: PrintReadinessCheck[];
  recommendedSmbConfSnippet: string;
}

export interface SimPrintState {
  cupsInstalled: boolean;
  cupsRunning: boolean;
  cupsEnabled: boolean;
  directoriesReady: boolean;
  queues: PrintQueue[];
  jobs: PrintJob[];
  drivers: WindowsPrintDriver[];
  stagedPackages: StagedDriverPackage[];
  privileges: string[];
}

export type RadiusClientVendor = 'mikrotik' | 'ubiquiti' | 'cisco' | 'pfsense' | 'generic';

export type RadiusClientPurpose = 'vpn' | 'wifi' | 'both';

export interface RadiusClient {
  id: string;
  name: string;
  shortName: string;
  ipaddr: string;
  secretMasked: string;
  hasSecret: boolean;
  vendor: RadiusClientVendor;
  purpose: RadiusClientPurpose;
  requireMessageAuthenticator: boolean;
  limitProxyState: boolean;
  enabled: boolean;
  notes: string;
  createdAt: string;
  updatedAt: string;
}

export interface RadiusClientWithSecret extends RadiusClient {
  secret: string;
}

export interface RadiusSettings {
  authPort: number;
  acctPort: number;
  listenAddress: string;
  enableMschapv2: boolean;
  enablePap: boolean;
  enableEapPeap: boolean;
  enableAccounting: boolean;
  allowedAdGroup: string;
  replyFilterId: string;
  ntlmAuthPolicy: 'mschapv2-and-ntlmv2-only' | 'yes' | 'disabled';
  certCommonName: string;
  certOrg: string;
  certValidDays: number;
  defaultSessionTimeout: number;
}

export interface RadiusReadinessCheck {
  id: string;
  label: string;
  status: 'ok' | 'warning' | 'error';
  detail: string;
  fixAction?: 'install_packages' | 'fix_group' | 'update_smb_conf' | 'generate_cert' | 'apply_config' | 'start_service';
}

export interface RadiusStatusReport {
  mode: ServerMode;
  role: SambaRole;
  hostname: string;
  realm: string | null;
  workgroup: string;
  packageManager: 'apt' | 'apt-get' | 'dnf' | 'yum' | 'zypper' | 'unknown';
  installPackages: string[];
  packagesInstalled: boolean;
  missingPackages: string[];
  serviceInstalled: boolean;
  serviceActive: boolean;
  serviceEnabled: boolean;
  freeradGroupMember: boolean;
  freeradUser: string;
  winbindSocketExists: boolean;
  smbConfNtlmAuth: string | null;
  eapCertExists: boolean;
  eapCertSubject: string | null;
  eapCertExpiresAt: string | null;
  configManagedExists: boolean;
  configValid: boolean | null;
  configLastCheckedAt: string | null;
  configValidationOutput: string;
  settings: RadiusSettings;
  clientsCount: number;
  checks: RadiusReadinessCheck[];
}

export interface RadiusTestResult {
  ok: boolean;
  verdict: 'accept' | 'reject' | 'error';
  method: 'mschapv2' | 'pap';
  username: string;
  durationMs: number;
  command: string;
  summary: string;
  output: string;
}

export interface RadiusConfigPreview {
  clientsConfPath: string;
  clientsConf: string;
  mschapModPath: string;
  mschapMod: string;
  ntlmAuthModPath: string;
  ntlmAuthMod: string;
  smbConfSnippet: string;
}

export interface SimRadiusState {
  packagesInstalled: boolean;
  serviceActive: boolean;
  serviceEnabled: boolean;
  freeradGroupMember: boolean;
  eapCertExists: boolean;
  eapCertSubject: string | null;
  eapCertExpiresAt: string | null;
  configApplied: boolean;
  configValid: boolean | null;
  configLastCheckedAt: string | null;
  configValidationOutput: string;
  settings: RadiusSettings;
  clients: RadiusClientWithSecret[];
}


