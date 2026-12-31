import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  AdComputer,
  AdGroup,
  AdmxBackupRecord,
  AdSiteInfo,
  AdSubnetInfo,
  AdUser,
  AuditCategory,
  AuditEntry,
  DelegationAccountInfo,
  DnsAutoUpdateSettings,
  DnsBackend,
  DnsRecordEntry,
  DnsUpdateRunResult,
  DnsZoneInfo,
  DomainBackupRecord,
  DomainPasswordSettings,
  GpoObject,
  GpoSettingsDocument,
  LocalSambaUser,
  NextcloudExternalMount,
  NextcloudServer,
  NextcloudShareOverride,
  OrganizationalUnit,
  PeerServer,
  PsoEntry,
  SambaRole,
  ServiceStatus,
  SmbConfRevision,
  SimPrintState,
  SimRadiusState,
  SmbLock,
  SmbShare,
  SmbSession,
  StoredOidcSettings,
  SysvolSyncRun,
  UiAccessRule,
} from '../src/types.ts';
import {
  buildAdDcConf,
  buildDefaultStandaloneConf,
  buildMemberConf,
  detectConfigFromSmbConf,
} from './smbConf.ts';
import {
  hashPassword,
  makeRootCapabilities,
  type PasswordHashRecord,
  realmToBaseDn,
} from './validation.ts';

export interface StoredUnixUser {
  username: string;
  displayName: string;
  groups: string[];
  passwordHash: PasswordHashRecord;
}

export interface PersistedState {
  version: number;
  hostname: string;
  role: SambaRole;
  realm: string | null;
  workgroup: string;
  baseDn: string | null;
  domainSid: string | null;
  dnsBackend: DnsBackend | null;
  dnsForwarder: string | null;
  targetDc: string | null;
  site: string | null;
  detectedAt: string;
  smbConf: string;
  rootPasswordHash: PasswordHashRecord | null;
  unixUsers: StoredUnixUser[];
  adUserPasswords: Record<string, PasswordHashRecord>;
  adUsers: AdUser[];
  adGroups: AdGroup[];
  ous: OrganizationalUnit[];
  accessRules: UiAccessRule[];
  sessions: SmbSession[];
  locks: SmbLock[];
  auditLog: AuditEntry[];
  services: ServiceStatus[];
  domainAdminsRuleInitialized?: boolean;
  admxBackups: AdmxBackupRecord[];
  sysvolRuns: SysvolSyncRun[];
  peerServers: PeerServer[];
  nextcloudServers: NextcloudServer[];
  nextcloudShareOverrides: NextcloudShareOverride[];
  simNextcloudMounts?: Record<string, NextcloudExternalMount[]>;
  simDnsZones?: DnsZoneInfo[];
  simDnsRecords?: Record<string, DnsRecordEntry[]>;
  simPolicyDefs?: Record<string, { size: number; mtime: string; version: string }>;
  simSysvolFiles?: {
    local: Record<string, { size: number; mtime: string }>;
    peers: Record<string, Record<string, { size: number; mtime: string }>>;
  };
  simGpos?: GpoObject[];
  simGpoBlockedContainers?: string[];
  simGpoSettings?: Record<string, GpoSettingsDocument>;
  simDirectories?: string[];
  updateSettings?: {
    autoCheck: boolean;
    repoUrl: string;
    branch: string;
    channel?: 'branch' | 'release';
  };
  dnsAutoUpdate?: {
    settings: DnsAutoUpdateSettings;
    lastRun?: DnsUpdateRunResult | null;
  };
  smbConfHistory?: SmbConfRevision[];
  simComputers?: AdComputer[];
  simSites?: AdSiteInfo[];
  simSubnets?: AdSubnetInfo[];
  simPasswordSettings?: DomainPasswordSettings;
  simPsos?: PsoEntry[];
  simDelegations?: Record<string, DelegationAccountInfo>;
  simBackups?: DomainBackupRecord[];
  simLocalUsers?: LocalSambaUser[];
  simDomainLevel?: { domainLevel: string; forestLevel: string; lowestDcLevel?: string };
  simPrinting?: SimPrintState;
  radiusState?: SimRadiusState;
  oidcSettings?: StoredOidcSettings;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STATE_FILE = path.resolve(DATA_DIR, 'samba-state.json');

function createInitialState(): PersistedState {
  const hostname = os.hostname() || 'samba-host-01';
  const now = new Date().toISOString();
  const smbConf = buildDefaultStandaloneConf(hostname);

  return {
    version: 1,
    hostname,
    role: 'standalone',
    realm: null,
    workgroup: 'WORKGROUP',
    baseDn: null,
    domainSid: null,
    dnsBackend: null,
    dnsForwarder: null,
    targetDc: null,
    site: null,
    detectedAt: now,
    smbConf,
    rootPasswordHash: null,
    unixUsers: [],
    adUserPasswords: {},
    adUsers: [],
    adGroups: [],
    ous: [],
    accessRules: [],
    sessions: [
      {
        pid: 1842,
        username: 'shareuser',
        group: 'sambashare',
        machine: 'ws-ops-14',
        clientIp: '10.20.4.114',
        protocol: 'SMB3_11',
        encryption: 'AES-128-GCM',
        signing: 'AES-128-CMAC',
        shareNames: ['shared'],
        connectedAt: new Date(Date.now() - 42 * 60 * 1000).toISOString(),
      },
    ],
    locks: [
      {
        id: 'lock-init-1',
        pid: 1842,
        username: 'shareuser',
        share: 'shared',
        filePath: 'operations/q4-capacity-plan.xlsx',
        denyMode: 'DENY_NONE',
        accessMode: '0x12019f',
        rwMode: 'RDWR',
        oplock: 'LEASE(RWH)',
        openedAt: new Date(Date.now() - 18 * 60 * 1000).toISOString(),
      },
    ],
    auditLog: [
      {
        id: `aud-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: now,
        actor: 'system',
        actorType: 'system',
        category: 'system',
        summary: 'Detected fresh standalone Samba configuration on startup',
        command: 'testparm -s /etc/samba/smb.conf',
        mode: 'simulator',
        exitCode: 0,
        durationMs: 24,
        stdout: 'Loaded services file OK.\nServer role: ROLE_STANDALONE',
        stderr: '',
      },
    ],
    services: [
      {
        name: 'smbd',
        label: 'SMB File Server (smbd)',
        active: true,
        enabled: true,
        description: 'Serves SMB2/SMB3 shares, authentication, and file locking.',
      },
      {
        name: 'nmbd',
        label: 'NetBIOS Name Server (nmbd)',
        active: true,
        enabled: true,
        description: 'Provides NetBIOS name resolution and workgroup browsing.',
      },
      {
        name: 'winbind',
        label: 'Winbind Daemon',
        active: false,
        enabled: false,
        description: 'Activates once joined to an Active Directory domain.',
      },
    ],
    admxBackups: [],
    sysvolRuns: [],
    peerServers: [],
    nextcloudServers: [],
    nextcloudShareOverrides: [],
    simNextcloudMounts: {},
    updateSettings: {
      autoCheck: true,
      repoUrl: 'https://github.com/rob-infoglobe/Samba-Manager-Console',
      branch: 'main',
      channel: 'branch',
    },
  };
}

export class StateStore {
  private state: PersistedState;

  constructor() {
    this.state = this.load();
  }

  private load(): PersistedState {
    try {
      if (fs.existsSync(STATE_FILE)) {
        const raw = fs.readFileSync(STATE_FILE, 'utf8');
        const parsed = JSON.parse(raw) as PersistedState;
        if (parsed && typeof parsed === 'object' && parsed.version === 1) {
          if (!Array.isArray(parsed.admxBackups)) parsed.admxBackups = [];
          if (!Array.isArray(parsed.sysvolRuns)) parsed.sysvolRuns = [];
          if (!Array.isArray(parsed.peerServers)) parsed.peerServers = [];
          if (!Array.isArray(parsed.nextcloudServers)) parsed.nextcloudServers = [];
          if (!Array.isArray(parsed.nextcloudShareOverrides)) parsed.nextcloudShareOverrides = [];
          if (!parsed.simNextcloudMounts || typeof parsed.simNextcloudMounts !== 'object') {
            parsed.simNextcloudMounts = {};
          }
          if (!parsed.updateSettings || typeof parsed.updateSettings !== 'object') {
            parsed.updateSettings = {
              autoCheck: true,
              repoUrl: 'https://github.com/rob-infoglobe/Samba-Manager-Console',
              branch: 'main',
              channel: 'branch',
            };
          } else {
            if (typeof parsed.updateSettings.autoCheck !== 'boolean') {
              parsed.updateSettings.autoCheck = true;
            }
            if (typeof parsed.updateSettings.repoUrl !== 'string' || !parsed.updateSettings.repoUrl.trim()) {
              parsed.updateSettings.repoUrl = 'https://github.com/rob-infoglobe/Samba-Manager-Console';
            }
            if (typeof parsed.updateSettings.branch !== 'string' || !parsed.updateSettings.branch.trim()) {
              parsed.updateSettings.branch = 'main';
            }
            if (parsed.updateSettings.channel !== 'branch' && parsed.updateSettings.channel !== 'release') {
              parsed.updateSettings.channel = 'branch';
            }
          }
          return parsed;
        }
      }
    } catch {
      // fall through and regenerate clean state
    }
    const initial = createInitialState();
    this.save(initial);
    return initial;
  }

  get(): PersistedState {
    return this.state;
  }

  private dataDirReady = false;

  save(next?: PersistedState): PersistedState {
    if (next) this.state = next;
    if (!this.dataDirReady) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      this.dataDirReady = true;
    }
    const tmp = `${STATE_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state), { mode: 0o600 });
    fs.renameSync(tmp, STATE_FILE);
    return this.state;
  }

  appendAudit(entry: Omit<AuditEntry, 'id' | 'timestamp'>): AuditEntry {
    const record: AuditEntry = {
      id: `aud-${crypto.randomUUID().slice(0, 8)}`,
      timestamp: new Date().toISOString(),
      ...entry,
    };
    this.state.auditLog.unshift(record);
    if (this.state.auditLog.length > 500) {
      this.state.auditLog = this.state.auditLog.slice(0, 500);
    }
    this.save();
    return record;
  }

  getSharesWithCounts(): SmbShare[] {
    const detected = detectConfigFromSmbConf(this.state.smbConf);
    return detected.shares.map((share) => ({
      ...share,
      activeConnections: this.state.sessions.filter((s) =>
        s.shareNames.some((n) => n.toLowerCase() === share.name.toLowerCase())
      ).length,
    }));
  }

  seedProvisionedDomain(params: {
    realm: string;
    workgroup: string;
    dnsBackend: DnsBackend;
    dnsForwarder?: string;
    useRfc2307: boolean;
    adminPassword: string;
    targetDc?: string | null;
    site?: string | null;
    isAdditionalDc?: boolean;
  }): void {
    const realmUpper = params.realm.toUpperCase();
    const realmLower = params.realm.toLowerCase();
    const workgroup = params.workgroup.toUpperCase();
    const baseDn = realmToBaseDn(realmUpper);
    const now = new Date().toISOString();
    const existingShares = detectConfigFromSmbConf(this.state.smbConf).shares;
    const sidParts = [
      Math.floor(100000000 + Math.random() * 899999999),
      Math.floor(100000000 + Math.random() * 899999999),
      Math.floor(100000000 + Math.random() * 899999999),
    ];

    this.state.role = 'ad_dc';
    this.state.realm = realmUpper;
    this.state.workgroup = workgroup;
    this.state.baseDn = baseDn;
    this.state.domainSid = `S-1-5-21-${sidParts.join('-')}`;
    this.state.dnsBackend = params.dnsBackend;
    this.state.dnsForwarder = params.dnsForwarder || null;
    this.state.targetDc = params.isAdditionalDc ? params.targetDc || null : null;
    this.state.site = params.site || 'Default-First-Site-Name';
    this.state.detectedAt = now;
    this.state.smbConf = buildAdDcConf({
      hostname: this.state.hostname,
      realm: realmUpper,
      workgroup,
      dnsBackend: params.dnsBackend,
      dnsForwarder: params.dnsForwarder,
      useRfc2307: params.useRfc2307,
      existingShares,
    });

    const usersContainer = `CN=Users,${baseDn}`;
    const deptOu = `OU=Departments,${baseDn}`;
    const engOu = `OU=Engineering,${deptOu}`;
    const opsOu = `OU=Operations,${deptOu}`;
    const svcOu = `OU=Service Accounts,${baseDn}`;

    this.state.ous = [
      {
        id: 'ou-domain-controllers',
        dn: `OU=Domain Controllers,${baseDn}`,
        name: 'Domain Controllers',
        parentDn: baseDn,
        description: 'Default container for domain controllers',
        builtIn: true,
        createdAt: now,
      },
      {
        id: 'ou-departments',
        dn: deptOu,
        name: 'Departments',
        parentDn: baseDn,
        description: 'Company organizational units and user accounts',
        builtIn: false,
        createdAt: now,
      },
      {
        id: 'ou-engineering',
        dn: engOu,
        name: 'Engineering',
        parentDn: deptOu,
        description: 'Platform and infrastructure engineers',
        builtIn: false,
        createdAt: now,
      },
      {
        id: 'ou-operations',
        dn: opsOu,
        name: 'Operations',
        parentDn: deptOu,
        description: 'IT operations and helpdesk staff',
        builtIn: false,
        createdAt: now,
      },
      {
        id: 'ou-service-accounts',
        dn: svcOu,
        name: 'Service Accounts',
        parentDn: baseDn,
        description: 'Non-interactive application and backup accounts',
        builtIn: false,
        createdAt: now,
      },
    ];

    const builtinContainer = `CN=Builtin,${baseDn}`;
    this.state.adGroups = [
      {
        id: 'grp-domain-admins',
        dn: `CN=Domain Admins,${usersContainer}`,
        samAccountName: 'Domain Admins',
        displayName: 'Domain Admins',
        description: 'Designated administrators of the domain',
        groupType: 'security',
        groupScope: 'global',
        gidNumber: params.useRfc2307 ? '10512' : '',
        ouDn: usersContainer,
        members: ['Administrator'],
        builtIn: true,
        category: 'default',
        createdAt: now,
      },
      {
        id: 'grp-domain-users',
        dn: `CN=Domain Users,${usersContainer}`,
        samAccountName: 'Domain Users',
        displayName: 'Domain Users',
        description: 'All domain users',
        groupType: 'security',
        groupScope: 'global',
        gidNumber: params.useRfc2307 ? '10513' : '',
        ouDn: usersContainer,
        members: ['Administrator', 'mchen', 'jpatel'],
        builtIn: true,
        category: 'default',
        createdAt: now,
      },
      {
        id: 'grp-administrators',
        dn: `CN=Administrators,${builtinContainer}`,
        samAccountName: 'Administrators',
        displayName: 'Administrators',
        description: 'Administrators have complete and unrestricted access to the domain',
        groupType: 'security',
        groupScope: 'domain_local',
        gidNumber: params.useRfc2307 ? '10544' : '',
        ouDn: builtinContainer,
        members: ['Administrator', 'Domain Admins'],
        builtIn: true,
        category: 'builtin',
        createdAt: now,
      },
      {
        id: 'grp-server-operators',
        dn: `CN=Server Operators,${builtinContainer}`,
        samAccountName: 'Server Operators',
        displayName: 'Server Operators',
        description: 'Members can administer domain servers and shares',
        groupType: 'security',
        groupScope: 'domain_local',
        gidNumber: params.useRfc2307 ? '10549' : '',
        ouDn: builtinContainer,
        members: ['jpatel'],
        builtIn: true,
        category: 'builtin',
        createdAt: now,
      },
      {
        id: 'grp-samba-web-admins',
        dn: `CN=Samba Web Admins,${opsOu}`,
        samAccountName: 'Samba Web Admins',
        displayName: 'Samba Web Admins',
        description: 'Delegated AD group for Samba console administration',
        groupType: 'security',
        groupScope: 'global',
        gidNumber: params.useRfc2307 ? '11001' : '',
        ouDn: opsOu,
        members: ['Administrator', 'mchen'],
        builtIn: false,
        category: 'custom',
        createdAt: now,
      },
      {
        id: 'grp-engineering-staff',
        dn: `CN=Engineering Staff,${engOu}`,
        samAccountName: 'Engineering Staff',
        displayName: 'Engineering Staff',
        description: 'Access to engineering file shares',
        groupType: 'security',
        groupScope: 'global',
        gidNumber: params.useRfc2307 ? '11002' : '',
        ouDn: engOu,
        members: ['mchen'],
        builtIn: false,
        category: 'custom',
        createdAt: now,
      },
    ];

    this.state.adUsers = [
      {
        id: 'usr-administrator',
        dn: `CN=Administrator,${usersContainer}`,
        samAccountName: 'Administrator',
        userPrincipalName: `Administrator@${realmLower}`,
        firstName: 'Domain',
        lastName: 'Administrator',
        displayName: 'Administrator',
        email: `admin@${realmLower}`,
        description: 'Built-in account for administering the domain',
        title: 'Domain Administrator',
        department: 'IT Infrastructure',
        company: workgroup,
        office: 'Core Datacenter',
        telephoneNumber: '',
        mobile: '',
        streetAddress: '',
        city: '',
        state: '',
        postalCode: '',
        country: 'US',
        profilePath: '',
        scriptPath: '',
        homeDrive: 'H:',
        homeDirectory: `\\\\${this.state.hostname}\\homes\\Administrator`,
        uidNumber: params.useRfc2307 ? '10500' : '',
        gidNumber: params.useRfc2307 ? '10513' : '',
        loginShell: params.useRfc2307 ? '/bin/bash' : '',
        unixHomeDirectory: params.useRfc2307 ? '/home/Administrator' : '',
        enabled: true,
        lockedOut: false,
        mustChangePassword: false,
        cannotChangePassword: false,
        passwordNeverExpires: true,
        accountExpires: '',
        ouDn: usersContainer,
        primaryGroup: 'Domain Users',
        memberOf: ['Domain Admins', 'Domain Users', 'Samba Web Admins'],
        lastLogon: now,
        createdAt: now,
      },
      {
        id: 'usr-mchen',
        dn: `CN=Maya Chen,${engOu}`,
        samAccountName: 'mchen',
        userPrincipalName: `mchen@${realmLower}`,
        firstName: 'Maya',
        lastName: 'Chen',
        displayName: 'Maya Chen',
        email: `mchen@${realmLower}`,
        description: 'Senior Systems Engineer',
        title: 'Senior Systems Engineer',
        department: 'Engineering',
        company: workgroup,
        office: 'Seattle HQ',
        telephoneNumber: '+1-206-555-0142',
        mobile: '+1-206-555-0198',
        streetAddress: '400 Pine St',
        city: 'Seattle',
        state: 'WA',
        postalCode: '98101',
        country: 'US',
        profilePath: `\\\\${this.state.hostname}\\profiles\\mchen`,
        scriptPath: 'logon.bat',
        homeDrive: 'H:',
        homeDirectory: `\\\\${this.state.hostname}\\homes\\mchen`,
        uidNumber: params.useRfc2307 ? '10510' : '',
        gidNumber: params.useRfc2307 ? '10513' : '',
        loginShell: params.useRfc2307 ? '/bin/bash' : '',
        unixHomeDirectory: params.useRfc2307 ? `/home/${realmLower}/mchen` : '',
        enabled: true,
        lockedOut: false,
        mustChangePassword: false,
        cannotChangePassword: false,
        passwordNeverExpires: false,
        accountExpires: '',
        ouDn: engOu,
        primaryGroup: 'Domain Users',
        memberOf: ['Domain Users', 'Engineering Staff', 'Samba Web Admins'],
        lastLogon: new Date(Date.now() - 2 * 3600 * 1000).toISOString(),
        createdAt: now,
      },
      {
        id: 'usr-jpatel',
        dn: `CN=Jatin Patel,${opsOu}`,
        samAccountName: 'jpatel',
        userPrincipalName: `jpatel@${realmLower}`,
        firstName: 'Jatin',
        lastName: 'Patel',
        displayName: 'Jatin Patel',
        email: `jpatel@${realmLower}`,
        description: 'Storage and File Services Operator',
        title: 'Infrastructure Operator',
        department: 'Operations',
        company: workgroup,
        office: 'Austin Branch',
        telephoneNumber: '+1-512-555-0181',
        mobile: '',
        streetAddress: '120 Congress Ave',
        city: 'Austin',
        state: 'TX',
        postalCode: '78701',
        country: 'US',
        profilePath: '',
        scriptPath: '',
        homeDrive: 'H:',
        homeDirectory: `\\\\${this.state.hostname}\\homes\\jpatel`,
        uidNumber: params.useRfc2307 ? '10511' : '',
        gidNumber: params.useRfc2307 ? '10513' : '',
        loginShell: params.useRfc2307 ? '/bin/bash' : '',
        unixHomeDirectory: params.useRfc2307 ? `/home/${realmLower}/jpatel` : '',
        enabled: true,
        lockedOut: false,
        mustChangePassword: false,
        cannotChangePassword: false,
        passwordNeverExpires: false,
        accountExpires: '',
        ouDn: opsOu,
        primaryGroup: 'Domain Users',
        memberOf: ['Domain Users', 'Server Operators'],
        lastLogon: new Date(Date.now() - 19 * 3600 * 1000).toISOString(),
        createdAt: now,
      },
    ];

    this.state.adUserPasswords = {
      administrator: hashPassword(params.adminPassword),
    };

    if (this.state.accessRules.length === 0) {
      this.state.accessRules = [
        {
          id: 'rbac-domain-admins',
          groupName: 'Domain Admins',
          groupDn: `CN=Domain Admins,${usersContainer}`,
          role: 'admin',
          capabilities: makeRootCapabilities(),
          description: 'Default full Web UI access for Active Directory Domain Admins.',
          enabled: true,
          createdBy: 'system',
          updatedAt: now,
        },
      ];
      this.state.domainAdminsRuleInitialized = true;
    }

    this.state.services = [
      {
        name: 'samba-ad-dc',
        label: 'Samba AD DC',
        active: true,
        enabled: true,
        description: 'Active Directory domain services, Kerberos KDC, LDAP, and internal DNS.',
      },
    ];

    this.state.sessions = [
      {
        pid: 4108,
        username: `${workgroup}\\mchen`,
        group: `${workgroup}\\Domain Users`,
        machine: 'eng-laptop-07',
        clientIp: '10.20.12.48',
        protocol: 'SMB3_11',
        encryption: 'AES-128-GCM',
        signing: 'AES-128-CMAC',
        shareNames: ['shared', 'netlogon'],
        connectedAt: new Date(Date.now() - 15 * 60 * 1000).toISOString(),
      },
      {
        pid: 4192,
        username: `${workgroup}\\jpatel`,
        group: `${workgroup}\\Server Operators`,
        machine: 'ops-desk-03',
        clientIp: '10.20.8.22',
        protocol: 'SMB3_11',
        encryption: 'AES-128-GCM',
        signing: 'AES-128-CMAC',
        shareNames: ['sysvol'],
        connectedAt: new Date(Date.now() - 8 * 60 * 1000).toISOString(),
      },
    ];

    this.state.locks = [
      {
        id: 'lock-ad-1',
        pid: 4108,
        username: `${workgroup}\\mchen`,
        share: 'shared',
        filePath: 'architecture/smb-acl-spec.docx',
        denyMode: 'DENY_WRITE',
        accessMode: '0x12019f',
        rwMode: 'RDWR',
        oplock: 'LEASE(RWH)',
        openedAt: new Date(Date.now() - 11 * 60 * 1000).toISOString(),
      },
      {
        id: 'lock-ad-2',
        pid: 4192,
        username: `${workgroup}\\jpatel`,
        share: 'sysvol',
        filePath: `${realmLower}/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/GPT.INI`,
        denyMode: 'DENY_NONE',
        accessMode: '0x120089',
        rwMode: 'RDONLY',
        oplock: 'LEASE(RH)',
        openedAt: new Date(Date.now() - 5 * 60 * 1000).toISOString(),
      },
    ];

    this.save();
  }

  seedJoinedMember(params: {
    realm: string;
    workgroup: string;
    targetDc: string;
    site?: string;
  }): void {
    const realmUpper = params.realm.toUpperCase();
    const realmLower = params.realm.toLowerCase();
    const workgroup = params.workgroup.toUpperCase();
    const baseDn = realmToBaseDn(realmUpper);
    const now = new Date().toISOString();
    const existingShares = detectConfigFromSmbConf(this.state.smbConf).shares;

    this.state.role = 'member';
    this.state.realm = realmUpper;
    this.state.workgroup = workgroup;
    this.state.baseDn = baseDn;
    this.state.domainSid = `S-1-5-21-3192481022-918237401-441028311`;
    this.state.dnsBackend = 'NONE';
    this.state.dnsForwarder = null;
    this.state.targetDc = params.targetDc;
    this.state.site = params.site || 'Default-First-Site-Name';
    this.state.detectedAt = now;
    this.state.smbConf = buildMemberConf({
      hostname: this.state.hostname,
      realm: realmUpper,
      workgroup,
      existingShares,
    });

    const usersContainer = `CN=Users,${baseDn}`;
    this.state.ous = [
      {
        id: 'ou-users',
        dn: `OU=Corporate Users,${baseDn}`,
        name: 'Corporate Users',
        parentDn: baseDn,
        description: 'Remote AD users discovered via LDAP/winbind',
        builtIn: false,
        createdAt: now,
      },
    ];
    this.state.adGroups = [
      {
        id: 'grp-domain-admins',
        dn: `CN=Domain Admins,${usersContainer}`,
        samAccountName: 'Domain Admins',
        displayName: 'Domain Admins',
        description: 'Remote Active Directory domain administrators',
        groupType: 'security',
        groupScope: 'global',
        gidNumber: '',
        ouDn: usersContainer,
        members: ['Administrator'],
        builtIn: true,
        createdAt: now,
      },
      {
        id: 'grp-domain-users',
        dn: `CN=Domain Users,${usersContainer}`,
        samAccountName: 'Domain Users',
        displayName: 'Domain Users',
        description: 'All remote Active Directory users',
        groupType: 'security',
        groupScope: 'global',
        gidNumber: '',
        ouDn: usersContainer,
        members: ['Administrator', 'mchen'],
        builtIn: true,
        createdAt: now,
      },
      {
        id: 'grp-server-operators',
        dn: `CN=Server Operators,${usersContainer}`,
        samAccountName: 'Server Operators',
        displayName: 'Server Operators',
        description: 'Storage and share operators',
        groupType: 'security',
        groupScope: 'domain_local',
        gidNumber: '',
        ouDn: usersContainer,
        members: ['jpatel'],
        builtIn: true,
        createdAt: now,
      },
    ];
    this.state.adUsers = [
      {
        id: 'usr-administrator',
        dn: `CN=Administrator,${usersContainer}`,
        samAccountName: 'Administrator',
        userPrincipalName: `Administrator@${realmLower}`,
        firstName: 'Domain',
        lastName: 'Administrator',
        displayName: 'Administrator',
        email: `admin@${realmLower}`,
        description: 'Remote AD Administrator',
        title: 'Domain Admin',
        department: 'IT',
        company: workgroup,
        office: '',
        telephoneNumber: '',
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
        uidNumber: '',
        gidNumber: '',
        loginShell: '',
        unixHomeDirectory: '',
        enabled: true,
        lockedOut: false,
        mustChangePassword: false,
        cannotChangePassword: false,
        passwordNeverExpires: true,
        accountExpires: '',
        ouDn: usersContainer,
        primaryGroup: 'Domain Users',
        memberOf: ['Domain Admins', 'Domain Users'],
        lastLogon: now,
        createdAt: now,
      },
    ];
    this.state.accessRules = [
      {
        id: 'rbac-domain-admins',
        groupName: 'Domain Admins',
        groupDn: `CN=Domain Admins,${usersContainer}`,
        role: 'admin',
        capabilities: makeRootCapabilities(),
        description: 'Default full Web UI access for Active Directory Domain Admins.',
        enabled: true,
        createdBy: 'system',
        updatedAt: now,
      },
    ];
    this.state.domainAdminsRuleInitialized = true;
    this.state.services = [
      {
        name: 'smbd',
        label: 'SMB File Server (smbd)',
        active: true,
        enabled: true,
        description: 'Serves SMB2/SMB3 shares with AD Kerberos authentication.',
      },
      {
        name: 'nmbd',
        label: 'NetBIOS Name Server (nmbd)',
        active: true,
        enabled: true,
        description: 'Provides NetBIOS name resolution.',
      },
      {
        name: 'winbind',
        label: 'Winbind Daemon',
        active: true,
        enabled: true,
        description: `Connected to ${params.targetDc} (${realmUpper}).`,
      },
    ];
    this.save();
  }

  resetToStandalone(): void {
    const now = new Date().toISOString();
    this.state.role = 'standalone';
    this.state.realm = null;
    this.state.workgroup = 'WORKGROUP';
    this.state.baseDn = null;
    this.state.domainSid = null;
    this.state.dnsBackend = null;
    this.state.dnsForwarder = null;
    this.state.targetDc = null;
    this.state.site = null;
    this.state.detectedAt = now;
    this.state.smbConf = buildDefaultStandaloneConf(this.state.hostname);
    this.state.adUsers = [];
    this.state.adGroups = [];
    this.state.ous = [];
    this.state.adUserPasswords = {};
    this.state.accessRules = [];
    this.state.domainAdminsRuleInitialized = false;
    this.state.services = [
      {
        name: 'smbd',
        label: 'SMB File Server (smbd)',
        active: true,
        enabled: true,
        description: 'Serves SMB2/SMB3 shares and file locking.',
      },
      {
        name: 'nmbd',
        label: 'NetBIOS Name Server (nmbd)',
        active: true,
        enabled: true,
        description: 'Provides NetBIOS name resolution.',
      },
      {
        name: 'winbind',
        label: 'Winbind Daemon',
        active: false,
        enabled: false,
        description: 'Activates once joined to an Active Directory domain.',
      },
    ];
    this.state.simPolicyDefs = undefined;
    this.state.simSysvolFiles = undefined;
    this.state.simGpos = undefined;
    this.state.simGpoBlockedContainers = undefined;
    this.state.simGpoSettings = undefined;
    this.save();
  }

  ensureSimulatorPolicySeed(): void {
    const realmLower = (this.state.realm || 'corp.example.com').toLowerCase();
    const now = Date.now();
    const isoDaysAgo = (days: number, hrs = 0) =>
      new Date(now - days * 86400_000 - hrs * 3600_000).toISOString();

    let changed = false;
    if (!this.state.simPolicyDefs || Object.keys(this.state.simPolicyDefs).length === 0) {
      this.state.simPolicyDefs = {
        'PolicyDefinitions/WindowsExplorer.admx': { size: 94210, mtime: isoDaysAgo(180), version: '10.0.22621.1' },
        'PolicyDefinitions/en-US/WindowsExplorer.adml': { size: 142880, mtime: isoDaysAgo(180), version: '10.0.22621.1' },
        'PolicyDefinitions/WindowsDefender.admx': { size: 168420, mtime: isoDaysAgo(210), version: '10.0.22621.1' },
        'PolicyDefinitions/en-US/WindowsDefender.adml': { size: 234910, mtime: isoDaysAgo(210), version: '10.0.22621.1' },
        'PolicyDefinitions/ControlPanel.admx': { size: 32140, mtime: isoDaysAgo(90), version: '10.0.26100.2' },
        'PolicyDefinitions/en-US/ControlPanel.adml': { size: 48620, mtime: isoDaysAgo(90), version: '10.0.26100.2' },
        'PolicyDefinitions/CustomCorp.admx': { size: 11420, mtime: isoDaysAgo(5), version: '1.4.0.0' },
        'PolicyDefinitions/en-US/CustomCorp.adml': { size: 15890, mtime: isoDaysAgo(5), version: '1.4.0.0' },
      };
      changed = true;
    }

    if (!this.state.simSysvolFiles) {
      const peer1Fqdn = `dc02.${realmLower}`;
      const peer2Fqdn = `dc03.${realmLower}`;
      const baseFiles: Record<string, { size: number; mtime: string }> = {
        [`${realmLower}/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/GPT.INI`]: {
          size: 59,
          mtime: isoDaysAgo(3, 2),
        },
        [`${realmLower}/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/MACHINE/Registry.pol`]: {
          size: 4096,
          mtime: isoDaysAgo(3, 2),
        },
        [`${realmLower}/Policies/{6AC1786C-016F-11D2-945F-00C04FB984F9}/GPT.INI`]: {
          size: 61,
          mtime: isoDaysAgo(14),
        },
        [`${realmLower}/Policies/{6AC1786C-016F-11D2-945F-00C04FB984F9}/MACHINE/Microsoft/Windows NT/SecEdit/GptTmpl.inf`]: {
          size: 2840,
          mtime: isoDaysAgo(14),
        },
        [`${realmLower}/Policies/PolicyDefinitions/WindowsExplorer.admx`]: {
          size: 94210,
          mtime: isoDaysAgo(180),
        },
        [`${realmLower}/Policies/PolicyDefinitions/en-US/WindowsExplorer.adml`]: {
          size: 142880,
          mtime: isoDaysAgo(180),
        },
        [`${realmLower}/scripts/logon.bat`]: {
          size: 642,
          mtime: isoDaysAgo(2, 1),
        },
      };

      const localCopy = {
        ...baseFiles,
        [`${realmLower}/Policies/{8F3A1120-209A-4D55-A021-9A2B1C3D4E5F}/GPT.INI`]: {
          size: 64,
          mtime: isoDaysAgo(0, 4),
        },
        [`${realmLower}/Policies/{8F3A1120-209A-4D55-A021-9A2B1C3D4E5F}/USER/Registry.pol`]: {
          size: 1840,
          mtime: isoDaysAgo(0, 4),
        },
      };

      const peer1Copy = {
        ...baseFiles,
        [`${realmLower}/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/GPT.INI`]: {
          size: 63,
          mtime: isoDaysAgo(0, 1),
        },
        [`${realmLower}/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/MACHINE/Registry.pol`]: {
          size: 4612,
          mtime: isoDaysAgo(0, 1),
        },
        [`${realmLower}/scripts/map-drives.ps1`]: {
          size: 1924,
          mtime: isoDaysAgo(1, 5),
        },
      };

      const peer2Copy = {
        ...baseFiles,
        [`${realmLower}/scripts/logon.bat`]: {
          size: 598,
          mtime: isoDaysAgo(10),
        },
        [`${realmLower}/Policies/PolicyDefinitions/WindowsDefender.admx`]: {
          size: 171200,
          mtime: isoDaysAgo(1, 2),
        },
      };

      this.state.simSysvolFiles = {
        local: localCopy,
        peers: {
          [peer1Fqdn]: peer1Copy,
          [peer2Fqdn]: peer2Copy,
        },
      };
      changed = true;
    }

    if (changed) this.save();
  }

  ensureSimulatorGpoSeed(): void {
    const realm = (this.state.realm || 'corp.example.com').toLowerCase();
    const baseDn = this.state.baseDn || realmToBaseDn(realm);
    if (Array.isArray(this.state.simGpos) && this.state.simGpos.length > 0) {
      let changed = false;
      if (!Array.isArray(this.state.simGpoBlockedContainers)) {
        this.state.simGpoBlockedContainers = [];
        changed = true;
      }
      if (!this.state.simGpoSettings) {
        this.state.simGpoSettings = this.buildDefaultSimGpoSettings();
        changed = true;
      }
      if (changed) this.save();
      return;
    }

    const now = Date.now();
    const isoDaysAgo = (days: number) => new Date(now - days * 86400_000).toISOString();
    const sysPath = (guid: string) => `\\\\${realm}\\SysVol\\${realm}\\Policies\\${guid}`;
    const dcOu = this.state.ous.find((o) => o.name.toLowerCase() === 'domain controllers')?.dn || `OU=Domain Controllers,${baseDn}`;
    const firstCustomOu = this.state.ous.find((o) => !o.builtIn && !o.isContainer)?.dn || '';

    const defaultSecurity = (guid: string, includeAuthUsers = true): GpoObject['security'] => {
      const aces: GpoObject['security'] = [
        { id: `ace-${guid}-da`, principal: 'Domain Admins', principalType: 'group', permission: 'edit_delete', inherited: false },
        { id: `ace-${guid}-ea`, principal: 'Enterprise Admins', principalType: 'group', permission: 'edit_delete', inherited: false },
        { id: `ace-${guid}-sys`, principal: 'SYSTEM', principalType: 'well_known', permission: 'edit_delete', inherited: false },
      ];
      if (includeAuthUsers) {
        aces.push({
          id: `ace-${guid}-au`,
          principal: 'Authenticated Users',
          principalType: 'well_known',
          permission: 'apply_group_policy',
          inherited: false,
        });
      }
      return aces;
    };

    const g1 = '{31B2F340-016D-11D2-945F-00C04FB984F9}';
    const g2 = '{6AC1786C-016F-11D2-945F-00C04FB984F9}';
    const g3 = '{8F3A1120-209A-4D55-A021-9A2B1C3D4E5F}';
    const g4 = '{B4E72C91-55A3-41D8-9E12-7C8F0A1B2C3D}';

    this.state.simGpos = [
      {
        id: g1,
        dn: `CN=${g1},CN=Policies,CN=System,${baseDn}`,
        displayName: 'Default Domain Policy',
        description: 'Domain-wide password policy, account lockout, and Kerberos lifetime defaults.',
        status: 'enabled',
        flags: 0,
        userVersion: 1,
        computerVersion: 14,
        gpcFileSysPath: sysPath(g1),
        wmiFilter: '',
        createdAt: isoDaysAgo(240),
        modifiedAt: isoDaysAgo(3),
        builtIn: true,
        links: [
          { containerDn: baseDn, containerName: realm, isDomainRoot: true, enforced: true, enabled: true, order: 1 },
        ],
        security: defaultSecurity(g1, true),
      },
      {
        id: g2,
        dn: `CN=${g2},CN=Policies,CN=System,${baseDn}`,
        displayName: 'Default Domain Controllers Policy',
        description: 'Security auditing, user rights assignment, and SMB signing for Domain Controllers.',
        status: 'enabled',
        flags: 0,
        userVersion: 0,
        computerVersion: 8,
        gpcFileSysPath: sysPath(g2),
        wmiFilter: '',
        createdAt: isoDaysAgo(240),
        modifiedAt: isoDaysAgo(14),
        builtIn: true,
        links: [
          { containerDn: dcOu, containerName: 'Domain Controllers', isDomainRoot: false, enforced: false, enabled: true, order: 1 },
        ],
        security: defaultSecurity(g2, true),
      },
      {
        id: g3,
        dn: `CN=${g3},CN=Policies,CN=System,${baseDn}`,
        displayName: 'Workstation Drive Mappings',
        description: 'Maps corporate SMB shares and configures Windows Explorer defaults for staff users.',
        status: 'computer_disabled',
        flags: 2,
        userVersion: 6,
        computerVersion: 0,
        gpcFileSysPath: sysPath(g3),
        wmiFilter: 'Windows 10/11 Workstations',
        createdAt: isoDaysAgo(62),
        modifiedAt: isoDaysAgo(1),
        builtIn: false,
        links: firstCustomOu
          ? [{ containerDn: firstCustomOu, containerName: firstCustomOu.split(',')[0].replace(/^OU=/i, ''), isDomainRoot: false, enforced: false, enabled: true, order: 1 }]
          : [{ containerDn: baseDn, containerName: realm, isDomainRoot: true, enforced: false, enabled: true, order: 2 }],
        security: [
          ...defaultSecurity(g3, false),
          { id: `ace-${g3}-du`, principal: 'Domain Users', principalType: 'group', permission: 'apply_group_policy', inherited: false },
          { id: `ace-${g3}-ro`, principal: 'Domain Computers', principalType: 'group', permission: 'read', inherited: false },
        ],
      },
      {
        id: g4,
        dn: `CN=${g4},CN=Policies,CN=System,${baseDn}`,
        displayName: 'Legacy Kiosk Restrictions (Disabled)',
        description: 'Retired kiosk lockdown policy kept temporarily for rollback reference.',
        status: 'all_disabled',
        flags: 3,
        userVersion: 4,
        computerVersion: 3,
        gpcFileSysPath: sysPath(g4),
        wmiFilter: '',
        createdAt: isoDaysAgo(190),
        modifiedAt: isoDaysAgo(45),
        builtIn: false,
        links: [],
        security: defaultSecurity(g4, true),
      },
    ];
    this.state.simGpoBlockedContainers = [];
    this.state.simGpoSettings = this.buildDefaultSimGpoSettings();
    this.save();
  }

  private buildDefaultSimGpoSettings(): Record<string, GpoSettingsDocument> {
    const g1 = '{31B2F340-016D-11D2-945F-00C04FB984F9}';
    const g2 = '{6AC1786C-016F-11D2-945F-00C04FB984F9}';
    const g3 = '{8F3A1120-209A-4D55-A021-9A2B1C3D4E5F}';
    const g4 = '{B4E72C91-55A3-41D8-9E12-7C8F0A1B2C3D}';
    const realm = (this.state.realm || 'corp.example.com').toLowerCase();
    return {
      [g1]: {
        gpoId: g1,
        displayName: 'Default Domain Policy',
        computerVersion: 14,
        userVersion: 1,
        computerPolicies: [
          {
            id: 'sim-c-smb1',
            key: 'SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters',
            valueName: 'SMB1',
            type: 'REG_DWORD',
            data: '0',
          },
          {
            id: 'sim-c-ntlm',
            key: 'SYSTEM\\CurrentControlSet\\Control\\Lsa',
            valueName: 'LmCompatibilityLevel',
            type: 'REG_DWORD',
            data: '5',
          },
        ],
        userPolicies: [],
        securityPolicy: {
          minimumPasswordLength: 10,
          passwordComplexity: true,
          passwordHistorySize: 24,
          maximumPasswordAge: 90,
          minimumPasswordAge: 1,
          clearTextPassword: false,
          lockoutBadCount: 5,
          resetLockoutCount: 15,
          lockoutDuration: 15,
          maxTicketAge: 10,
          maxRenewAge: 7,
          maxServiceAge: 600,
          maxClockSkew: 5,
          ticketValidateClient: true,
        },
        extraInfSections: [],
        scripts: {
          entries: [
            {
              id: 'sim-scr-startup-ps1',
              scope: 'computer',
              phase: 'startup',
              engine: 'powershell',
              command: 'Register-DeviceBaseline.ps1',
              parameters: '-Mode Quiet',
              order: 0,
              fileExists: true,
            },
          ],
          computerPsFirst: true,
          userPsFirst: null,
        },
        source: 'simulator',
        sysvolFiles: {
          gptIni: true,
          machineRegistryPol: true,
          userRegistryPol: false,
          gptTmplInf: true,
          machinePsScriptsIni: true,
        },
      },
      [g2]: {
        gpoId: g2,
        displayName: 'Default Domain Controllers Policy',
        computerVersion: 8,
        userVersion: 0,
        computerPolicies: [
          {
            id: 'sim-c-smbsign',
            key: 'SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters',
            valueName: 'RequireSecuritySignature',
            type: 'REG_DWORD',
            data: '1',
          },
          {
            id: 'sim-c-llmnr',
            key: 'SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient',
            valueName: 'EnableMulticast',
            type: 'REG_DWORD',
            data: '0',
          },
        ],
        userPolicies: [],
        securityPolicy: {
          lockoutBadCount: 5,
          resetLockoutCount: 30,
          lockoutDuration: 30,
        },
        extraInfSections: ['Privilege Rights', 'Event Audit'],
        source: 'simulator',
        sysvolFiles: { gptIni: true, machineRegistryPol: true, userRegistryPol: false, gptTmplInf: true },
      },
      [g3]: {
        gpoId: g3,
        displayName: 'Workstation Drive Mappings',
        computerVersion: 0,
        userVersion: 6,
        computerPolicies: [],
        userPolicies: [
          {
            id: 'sim-u-scrtime',
            key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop',
            valueName: 'ScreenSaveTimeOut',
            type: 'REG_SZ',
            data: '600',
          },
          {
            id: 'sim-u-scrsec',
            key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop',
            valueName: 'ScreenSaverIsSecure',
            type: 'REG_SZ',
            data: '1',
          },
          {
            id: 'sim-u-home',
            key: 'SOFTWARE\\Policies\\Microsoft\\Edge',
            valueName: 'HomepageLocation',
            type: 'REG_SZ',
            data: `https://intranet.${realm}`,
          },
        ],
        securityPolicy: {},
        extraInfSections: [],
        source: 'simulator',
        sysvolFiles: { gptIni: true, machineRegistryPol: false, userRegistryPol: true, gptTmplInf: false },
      },
      [g4]: {
        gpoId: g4,
        displayName: 'Legacy Kiosk Restrictions (Disabled)',
        computerVersion: 3,
        userVersion: 4,
        computerPolicies: [
          {
            id: 'sim-c-usb',
            key: 'SYSTEM\\CurrentControlSet\\Services\\USBSTOR',
            valueName: 'Start',
            type: 'REG_DWORD',
            data: '4',
          },
        ],
        userPolicies: [
          {
            id: 'sim-u-nocp',
            key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer',
            valueName: 'NoControlPanel',
            type: 'REG_DWORD',
            data: '1',
          },
          {
            id: 'sim-u-norun',
            key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer',
            valueName: 'NoRun',
            type: 'REG_DWORD',
            data: '1',
          },
        ],
        securityPolicy: {},
        extraInfSections: [],
        source: 'simulator',
        sysvolFiles: { gptIni: true, machineRegistryPol: true, userRegistryPol: true, gptTmplInf: false },
      },
    };
  }

  syncMemberships(userSam: string, desiredGroups: string[]): void {
    const lowerUser = userSam.toLowerCase();
    const desiredLower = new Set(desiredGroups.map((g) => g.toLowerCase()));
    const resolvedNames: string[] = [];

    for (const grp of this.state.adGroups) {
      const wantMember = desiredLower.has(grp.samAccountName.toLowerCase());
      const hasMember = grp.members.some((m) => m.toLowerCase() === lowerUser);
      if (wantMember) {
        resolvedNames.push(grp.samAccountName);
        if (!hasMember) grp.members.push(userSam);
      } else if (hasMember) {
        grp.members = grp.members.filter((m) => m.toLowerCase() !== lowerUser);
      }
    }

    const user = this.state.adUsers.find((u) => u.samAccountName.toLowerCase() === lowerUser);
    if (user) {
      user.memberOf = resolvedNames;
    }
  }
}

export function createAuditEntry(params: {
  actor: string;
  actorType: 'unix' | 'ad' | 'oidc' | 'system';
  category: AuditCategory;
  summary: string;
  command: string;
  mode: 'live' | 'simulator';
  exitCode: number;
  durationMs: number;
  stdout?: string;
  stderr?: string;
}): Omit<AuditEntry, 'id' | 'timestamp'> {
  return {
    actor: params.actor,
    actorType: params.actorType,
    category: params.category,
    summary: params.summary,
    command: params.command,
    mode: params.mode,
    exitCode: params.exitCode,
    durationMs: params.durationMs,
    stdout: params.stdout ?? '',
    stderr: params.stderr ?? '',
  };
}
