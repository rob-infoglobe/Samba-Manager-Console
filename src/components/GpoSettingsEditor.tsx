import React, { useMemo, useState } from 'react';
import { Pencil, Plus, Search, ShieldCheck, Trash2, X } from 'lucide-react';
import type {
  GpoPolicyScope,
  GpoRegistryEntry,
  GpoRegistryValueType,
  GpoSecurityPolicySettings,
  GpoSettingsDocument,
} from '../types.ts';
import { Button, CommandPreview, Field, inputCls, monoInputCls, NoticeBanner } from './UiPrimitives.tsx';

interface PolicyCatalogTemplate {
  id: string;
  scope: GpoPolicyScope;
  category: string;
  title: string;
  description: string;
  key: string;
  valueName: string;
  type: GpoRegistryValueType;
  defaultData: string;
  valueHint?: string;
}

const POLICY_CATALOG: PolicyCatalogTemplate[] = [
  // Computer Configuration
  {
    id: 'c-smb1',
    scope: 'computer',
    category: 'Network & SMB',
    title: 'Disable SMBv1 Server Protocol',
    description: 'Hardens hosts by disabling legacy SMBv1 support.',
    key: 'SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters',
    valueName: 'SMB1',
    type: 'REG_DWORD',
    defaultData: '0',
    valueHint: '0 = Disabled, 1 = Enabled',
  },
  {
    id: 'c-smbsign',
    scope: 'computer',
    category: 'Network & SMB',
    title: 'Require SMB Server Signing',
    description: 'Requires packet signing for incoming SMB connections.',
    key: 'SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters',
    valueName: 'RequireSecuritySignature',
    type: 'REG_DWORD',
    defaultData: '1',
    valueHint: '1 = Required, 0 = Optional',
  },
  {
    id: 'c-ntlmv2',
    scope: 'computer',
    category: 'Authentication',
    title: 'LAN Manager Authentication Level (NTLMv2 Only)',
    description: 'Rejects LM and NTLMv1 authentication responses.',
    key: 'SYSTEM\\CurrentControlSet\\Control\\Lsa',
    valueName: 'LmCompatibilityLevel',
    type: 'REG_DWORD',
    defaultData: '5',
    valueHint: '5 = Send NTLMv2 only, refuse LM & NTLM',
  },
  {
    id: 'c-llmnr',
    scope: 'computer',
    category: 'Network & SMB',
    title: 'Turn Off Multicast Name Resolution (LLMNR)',
    description: 'Reduces credential poisoning exposure on local subnets.',
    key: 'SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient',
    valueName: 'EnableMulticast',
    type: 'REG_DWORD',
    defaultData: '0',
    valueHint: '0 = Off, 1 = On',
  },
  {
    id: 'c-usbstor',
    scope: 'computer',
    category: 'Device Control',
    title: 'Disable Removable USB Storage Driver',
    description: 'Prevents USB mass storage devices from mounting.',
    key: 'SYSTEM\\CurrentControlSet\\Services\\USBSTOR',
    valueName: 'Start',
    type: 'REG_DWORD',
    defaultData: '4',
    valueHint: '4 = Disabled, 3 = Enabled',
  },
  {
    id: 'c-inactivity',
    scope: 'computer',
    category: 'System & Logon',
    title: 'Machine Inactivity Limit (Seconds)',
    description: 'Automatically locks workstations after idle timeout.',
    key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',
    valueName: 'InactivityTimeoutSecs',
    type: 'REG_DWORD',
    defaultData: '900',
    valueHint: 'Seconds (e.g. 900 = 15 minutes)',
  },
  {
    id: 'c-fastswitch',
    scope: 'computer',
    category: 'System & Logon',
    title: 'Hide Fast User Switching Entry Points',
    description: 'Prevents switching users without signing out.',
    key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',
    valueName: 'HideFastUserSwitching',
    type: 'REG_DWORD',
    defaultData: '1',
    valueHint: '1 = Hidden, 0 = Shown',
  },
  {
    id: 'c-notice-title',
    scope: 'computer',
    category: 'System & Logon',
    title: 'Logon Legal Notice Title',
    description: 'Heading shown before interactive sign-in.',
    key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',
    valueName: 'legalnoticecaption',
    type: 'REG_SZ',
    defaultData: 'Authorized Access Only',
  },
  {
    id: 'c-notice-text',
    scope: 'computer',
    category: 'System & Logon',
    title: 'Logon Legal Notice Message',
    description: 'Body text displayed before interactive sign-in.',
    key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',
    valueName: 'legalnoticetext',
    type: 'REG_SZ',
    defaultData: 'This system is restricted to authorized users.',
  },
  {
    id: 'c-wu-noreboot',
    scope: 'computer',
    category: 'Windows Update',
    title: 'No Auto-Restart with Logged-On Users',
    description: 'Prevents automatic reboot during active user sessions.',
    key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU',
    valueName: 'NoAutoRebootWithLoggedOnUsers',
    type: 'REG_DWORD',
    defaultData: '1',
    valueHint: '1 = Enabled, 0 = Disabled',
  },
  {
    id: 'c-wsus',
    scope: 'computer',
    category: 'Windows Update',
    title: 'Intranet Update Service Location (WSUS)',
    description: 'Specifies the internal HTTP/HTTPS update server URL.',
    key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate',
    valueName: 'WUServer',
    type: 'REG_SZ',
    defaultData: 'https://wsus.internal:8531',
  },
  {
    id: 'c-ps-exec',
    scope: 'computer',
    category: 'PowerShell',
    title: 'PowerShell Execution Policy',
    description: 'Sets script execution policy for the machine.',
    key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell',
    valueName: 'ExecutionPolicy',
    type: 'REG_SZ',
    defaultData: 'RemoteSigned',
    valueHint: 'AllSigned, RemoteSigned, or Unrestricted',
  },
  // User Configuration
  {
    id: 'u-scrtimeout',
    scope: 'user',
    category: 'Desktop & Screen Lock',
    title: 'Screen Saver Timeout (Seconds)',
    description: 'Idle time before the screen saver activates.',
    key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop',
    valueName: 'ScreenSaveTimeOut',
    type: 'REG_SZ',
    defaultData: '600',
    valueHint: 'Seconds (e.g. 600 = 10 minutes)',
  },
  {
    id: 'u-scrsecure',
    scope: 'user',
    category: 'Desktop & Screen Lock',
    title: 'Password Protect Screen Saver',
    description: 'Requires unlock credentials on resume.',
    key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop',
    valueName: 'ScreenSaverIsSecure',
    type: 'REG_SZ',
    defaultData: '1',
    valueHint: '1 = Enabled, 0 = Disabled',
  },
  {
    id: 'u-wallpaper',
    scope: 'user',
    category: 'Desktop & Screen Lock',
    title: 'Desktop Wallpaper Path',
    description: 'Enforces a corporate wallpaper from UNC or local path.',
    key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',
    valueName: 'Wallpaper',
    type: 'REG_SZ',
    defaultData: '\\\\server\\netlogon\\wallpaper.jpg',
  },
  {
    id: 'u-nocp',
    scope: 'user',
    category: 'Restrictions',
    title: 'Prohibit Control Panel & PC Settings',
    description: 'Blocks user access to Control Panel and Settings app.',
    key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer',
    valueName: 'NoControlPanel',
    type: 'REG_DWORD',
    defaultData: '1',
    valueHint: '1 = Blocked, 0 = Allowed',
  },
  {
    id: 'u-norun',
    scope: 'user',
    category: 'Restrictions',
    title: 'Remove Run Menu from Start Menu',
    description: 'Hides the Run dialog shortcut.',
    key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer',
    valueName: 'NoRun',
    type: 'REG_DWORD',
    defaultData: '1',
    valueHint: '1 = Hidden, 0 = Shown',
  },
  {
    id: 'u-nocmd',
    scope: 'user',
    category: 'Restrictions',
    title: 'Prevent Access to Command Prompt',
    description: 'Disables cmd.exe for standard users.',
    key: 'SOFTWARE\\Policies\\Microsoft\\Windows\\System',
    valueName: 'DisableCMD',
    type: 'REG_DWORD',
    defaultData: '1',
    valueHint: '1 = Disable interactive & scripts, 2 = Disable interactive only',
  },
  {
    id: 'u-noregedit',
    scope: 'user',
    category: 'Restrictions',
    title: 'Prevent Access to Registry Editor',
    description: 'Blocks regedit.exe for standard users.',
    key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',
    valueName: 'DisableRegistryTools',
    type: 'REG_DWORD',
    defaultData: '1',
    valueHint: '1 = Blocked, 0 = Allowed',
  },
  {
    id: 'u-notaskmgr',
    scope: 'user',
    category: 'Restrictions',
    title: 'Remove Task Manager',
    description: 'Prevents users from opening Task Manager.',
    key: 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System',
    valueName: 'DisableTaskMgr',
    type: 'REG_DWORD',
    defaultData: '1',
    valueHint: '1 = Blocked, 0 = Allowed',
  },
  {
    id: 'u-edge-home',
    scope: 'user',
    category: 'Browser (Edge)',
    title: 'Managed Home Page URL',
    description: 'Sets the default home page in Microsoft Edge.',
    key: 'SOFTWARE\\Policies\\Microsoft\\Edge',
    valueName: 'HomepageLocation',
    type: 'REG_SZ',
    defaultData: 'https://intranet.example.com',
  },
  {
    id: 'u-edge-startup',
    scope: 'user',
    category: 'Browser (Edge)',
    title: 'Action on Startup',
    description: 'Controls tabs opened when Microsoft Edge launches.',
    key: 'SOFTWARE\\Policies\\Microsoft\\Edge',
    valueName: 'RestoreOnStartup',
    type: 'REG_DWORD',
    defaultData: '4',
    valueHint: '1 = Restore last session, 4 = Open URL list, 5 = New tab',
  },
];

const REG_TYPE_OPTIONS: GpoRegistryValueType[] = [
  'REG_DWORD',
  'REG_SZ',
  'REG_EXPAND_SZ',
  'REG_MULTI_SZ',
  'REG_QWORD',
  'REG_BINARY',
];

function findCatalogMatch(scope: GpoPolicyScope, entry: GpoRegistryEntry): PolicyCatalogTemplate | undefined {
  return POLICY_CATALOG.find(
    (t) =>
      t.scope === scope &&
      t.key.toLowerCase() === entry.key.toLowerCase() &&
      t.valueName.toLowerCase() === entry.valueName.toLowerCase()
  );
}

function makeClientEntryId(): string {
  return `new-${Math.random().toString(36).slice(2, 10)}`;
}

export function GpoSettingsEditor({
  gpoId,
  settings,
  loading,
  canManage,
  dirty,
  onChange,
}: {
  gpoId: string;
  settings: GpoSettingsDocument | null;
  loading: boolean;
  canManage: boolean;
  dirty: boolean;
  onChange: (next: GpoSettingsDocument, scopeChanged: 'computer' | 'user' | 'both') => void;
}) {
  const [subTab, setSubTab] = useState<'computer' | 'user' | 'security'>('computer');
  const [search, setSearch] = useState('');

  // Add/Edit registry entry modal/panel
  const [editorOpen, setEditorOpen] = useState(false);
  const [editorScope, setEditorScope] = useState<GpoPolicyScope>('computer');
  const [editorMode, setEditorMode] = useState<'catalog' | 'custom'>('catalog');
  const [catalogSearch, setCatalogSearch] = useState('');
  const [editingEntryId, setEditingEntryId] = useState<string | null>(null);
  const [draftKey, setDraftKey] = useState('');
  const [draftValueName, setDraftValueName] = useState('');
  const [draftType, setDraftType] = useState<GpoRegistryValueType>('REG_DWORD');
  const [draftData, setDraftData] = useState('');
  const [draftDeleteValue, setDraftDeleteValue] = useState(false);
  const [draftError, setDraftError] = useState<string | null>(null);

  const activeEntries = useMemo(() => {
    if (!settings) return [];
    const list = subTab === 'user' ? settings.userPolicies : settings.computerPolicies;
    const q = search.trim().toLowerCase();
    const filtered = !q
      ? list
      : list.filter((e) => {
          const match = findCatalogMatch(subTab === 'user' ? 'user' : 'computer', e);
          return `${e.key} ${e.valueName} ${e.type} ${e.data} ${match?.title || ''} ${match?.category || ''}`
            .toLowerCase()
            .includes(q);
        });
    return [...filtered].sort((a, b) =>
      `${a.key}\\${a.valueName}`.localeCompare(`${b.key}\\${b.valueName}`, undefined, {
        numeric: true,
        sensitivity: 'base',
      })
    );
  }, [settings, subTab, search]);

  const catalogItems = useMemo(() => {
    const q = catalogSearch.trim().toLowerCase();
    return POLICY_CATALOG.filter((t) => {
      if (t.scope !== editorScope) return false;
      if (!q) return true;
      return `${t.title} ${t.category} ${t.description} ${t.key} ${t.valueName}`.toLowerCase().includes(q);
    }).sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: 'base' }));
  }, [editorScope, catalogSearch]);

  const openAddEntry = (scope: GpoPolicyScope) => {
    setEditorScope(scope);
    setEditorMode('catalog');
    setCatalogSearch('');
    setEditingEntryId(null);
    setDraftKey('');
    setDraftValueName('');
    setDraftType('REG_DWORD');
    setDraftData('1');
    setDraftDeleteValue(false);
    setDraftError(null);
    setEditorOpen(true);
  };

  const openEditEntry = (scope: GpoPolicyScope, entry: GpoRegistryEntry) => {
    setEditorScope(scope);
    setEditorMode('custom');
    setEditingEntryId(entry.id);
    setDraftKey(entry.key);
    setDraftValueName(entry.valueName);
    setDraftType(entry.type);
    setDraftData(entry.data);
    setDraftDeleteValue(Boolean(entry.deleteValue));
    setDraftError(null);
    setEditorOpen(true);
  };

  const applyCatalogTemplate = (tpl: PolicyCatalogTemplate) => {
    setDraftKey(tpl.key);
    setDraftValueName(tpl.valueName);
    setDraftType(tpl.type);
    setDraftData(tpl.defaultData);
    setDraftDeleteValue(false);
    setDraftError(null);
    setEditorMode('custom');
  };

  const commitEntry = () => {
    if (!settings) return;
    const key = draftKey.trim().replace(/^\\+/, '').replace(/\\+$/, '');
    const valueName = draftValueName.trim();
    if (!key) {
      setDraftError('Registry key path is required.');
      return;
    }
    if (!valueName) {
      setDraftError('Value name is required.');
      return;
    }
    if (/[;\r\n]/.test(key) || /[;\r\n]/.test(valueName)) {
      setDraftError('Key path and value name cannot contain semicolons or newlines.');
      return;
    }
    if (!draftDeleteValue && draftType === 'REG_DWORD') {
      const trimmed = draftData.trim();
      const parsed = /^0x[0-9a-f]+$/i.test(trimmed) ? parseInt(trimmed, 16) : Number(trimmed);
      if (!Number.isFinite(parsed) || parsed < 0 || parsed > 0xffffffff) {
        setDraftError('REG_DWORD must be a number between 0 and 4294967295 (or hex like 0x1).');
        return;
      }
    }
    if (!draftDeleteValue && draftType === 'REG_BINARY') {
      const cleaned = draftData.replace(/\s+/g, '');
      if (cleaned && !/^[0-9a-fA-F]+$/.test(cleaned)) {
        setDraftError('REG_BINARY must contain hexadecimal characters only.');
        return;
      }
    }

    const listKey = editorScope === 'user' ? 'userPolicies' : 'computerPolicies';
    const currentList = settings[listKey];
    const duplicate = currentList.find(
      (e) =>
        e.id !== editingEntryId &&
        e.key.toLowerCase() === key.toLowerCase() &&
        e.valueName.toLowerCase() === valueName.toLowerCase()
    );
    if (duplicate) {
      setDraftError(`A policy for ${key}\\${valueName} already exists in this scope.`);
      return;
    }

    const newEntry: GpoRegistryEntry = {
      id: editingEntryId || makeClientEntryId(),
      key,
      valueName,
      type: draftType,
      data: draftDeleteValue ? '' : draftData,
      ...(draftDeleteValue ? { deleteValue: true } : {}),
    };

    const nextList = editingEntryId
      ? currentList.map((e) => (e.id === editingEntryId ? newEntry : e))
      : [...currentList, newEntry];

    onChange({ ...settings, [listKey]: nextList }, editorScope);
    setEditorOpen(false);
  };

  const removeEntry = (scope: GpoPolicyScope, id: string) => {
    if (!settings) return;
    const listKey = scope === 'user' ? 'userPolicies' : 'computerPolicies';
    onChange(
      { ...settings, [listKey]: settings[listKey].filter((e) => e.id !== id) },
      scope
    );
  };

  const updateSecurityField = <K extends keyof GpoSecurityPolicySettings>(
    field: K,
    value: GpoSecurityPolicySettings[K]
  ) => {
    if (!settings) return;
    onChange(
      {
        ...settings,
        securityPolicy: {
          ...settings.securityPolicy,
          [field]: value,
        },
      },
      'computer'
    );
  };

  const parseIntInput = (raw: string): number | null => {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    const n = Number(trimmed);
    return Number.isFinite(n) ? Math.trunc(n) : null;
  };

  if (loading) {
    return (
      <div className="space-y-3 py-4">
        {[1, 2, 3].map((i) => (
          <div key={i} className="h-12 rounded-md bg-[#F1F5F9] animate-pulse" />
        ))}
      </div>
    );
  }

  if (!settings) {
    return <NoticeBanner tone="warning">Policy settings could not be loaded for this GPO.</NoticeBanner>;
  }

  const sp = settings.securityPolicy;
  const activeSecurityCount = Object.values(sp).filter((v) => v !== null && v !== undefined).length;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex items-center gap-1 rounded-md bg-[#F1F5F9] p-1">
          {(
            [
              { id: 'computer', label: `Computer Policies (${settings.computerPolicies.length})` },
              { id: 'user', label: `User Policies (${settings.userPolicies.length})` },
              { id: 'security', label: `Security & Kerberos (${activeSecurityCount})` },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => {
                setSubTab(t.id);
                setSearch('');
                setEditorOpen(false);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap cursor-pointer ${
                subTab === t.id ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569] hover:text-[#0F172A]'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
        {dirty ? (
          <span className="text-xs font-medium text-[#B45309]">Unsaved changes</span>
        ) : (
          <span className="text-xs text-[#64748B]">
            Source: {settings.source === 'sysvol' ? 'Live SYSVOL' : 'Simulator'}
          </span>
        )}
      </div>

      {subTab === 'security' ? (
        <div className="space-y-5">
          {settings.extraInfSections.length > 0 ? (
            <NoticeBanner tone="info">
              Existing GptTmpl.inf sections preserved on save:{' '}
              <span className="font-mono">{settings.extraInfSections.join(', ')}</span>
            </NoticeBanner>
          ) : null}

          <div className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-4">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[#0066CC]" />
              <h4 className="text-sm font-semibold text-[#0F172A]">Password Policy</h4>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <Field label="Minimum Password Length" hint="Characters (leave blank = not defined)">
                <input
                  type="number"
                  min={0}
                  max={128}
                  value={sp.minimumPasswordLength ?? ''}
                  onChange={(e) => updateSecurityField('minimumPasswordLength', parseIntInput(e.target.value))}
                  disabled={!canManage}
                  placeholder="Not defined"
                  className={monoInputCls}
                />
              </Field>
              <Field label="Password History Enforced" hint="Passwords remembered (0–24)">
                <input
                  type="number"
                  min={0}
                  max={24}
                  value={sp.passwordHistorySize ?? ''}
                  onChange={(e) => updateSecurityField('passwordHistorySize', parseIntInput(e.target.value))}
                  disabled={!canManage}
                  placeholder="Not defined"
                  className={monoInputCls}
                />
              </Field>
              <Field label="Maximum Password Age" hint="Days (-1 = never expires)">
                <input
                  type="number"
                  min={-1}
                  max={999}
                  value={sp.maximumPasswordAge ?? ''}
                  onChange={(e) => updateSecurityField('maximumPasswordAge', parseIntInput(e.target.value))}
                  disabled={!canManage}
                  placeholder="Not defined"
                  className={monoInputCls}
                />
              </Field>
              <Field label="Minimum Password Age" hint="Days (0 = immediate change allowed)">
                <input
                  type="number"
                  min={0}
                  max={998}
                  value={sp.minimumPasswordAge ?? ''}
                  onChange={(e) => updateSecurityField('minimumPasswordAge', parseIntInput(e.target.value))}
                  disabled={!canManage}
                  placeholder="Not defined"
                  className={monoInputCls}
                />
              </Field>
              <Field label="Password Complexity">
                <select
                  value={sp.passwordComplexity === null || sp.passwordComplexity === undefined ? '' : sp.passwordComplexity ? '1' : '0'}
                  onChange={(e) =>
                    updateSecurityField(
                      'passwordComplexity',
                      e.target.value === '' ? null : e.target.value === '1'
                    )
                  }
                  disabled={!canManage}
                  className={inputCls}
                >
                  <option value="">Not defined</option>
                  <option value="1">Enabled (require complexity)</option>
                  <option value="0">Disabled</option>
                </select>
              </Field>
              <Field label="Store Passwords Using Reversible Encryption">
                <select
                  value={sp.clearTextPassword === null || sp.clearTextPassword === undefined ? '' : sp.clearTextPassword ? '1' : '0'}
                  onChange={(e) =>
                    updateSecurityField(
                      'clearTextPassword',
                      e.target.value === '' ? null : e.target.value === '1'
                    )
                  }
                  disabled={!canManage}
                  className={inputCls}
                >
                  <option value="">Not defined</option>
                  <option value="0">Disabled (recommended)</option>
                  <option value="1">Enabled</option>
                </select>
              </Field>
            </div>
          </div>

          <div className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-4">
            <h4 className="text-sm font-semibold text-[#0F172A]">Account Lockout Policy</h4>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <Field label="Lockout Threshold" hint="Invalid attempts (0 = off)">
                <input
                  type="number"
                  min={0}
                  max={999}
                  value={sp.lockoutBadCount ?? ''}
                  onChange={(e) => updateSecurityField('lockoutBadCount', parseIntInput(e.target.value))}
                  disabled={!canManage}
                  placeholder="Not defined"
                  className={monoInputCls}
                />
              </Field>
              <Field label="Lockout Duration" hint="Minutes (0 = admin unlock)">
                <input
                  type="number"
                  min={0}
                  max={99999}
                  value={sp.lockoutDuration ?? ''}
                  onChange={(e) => updateSecurityField('lockoutDuration', parseIntInput(e.target.value))}
                  disabled={!canManage}
                  placeholder="Not defined"
                  className={monoInputCls}
                />
              </Field>
              <Field label="Reset Counter After" hint="Minutes">
                <input
                  type="number"
                  min={1}
                  max={99999}
                  value={sp.resetLockoutCount ?? ''}
                  onChange={(e) => updateSecurityField('resetLockoutCount', parseIntInput(e.target.value))}
                  disabled={!canManage}
                  placeholder="Not defined"
                  className={monoInputCls}
                />
              </Field>
            </div>
          </div>

          <div className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-4">
            <h4 className="text-sm font-semibold text-[#0F172A]">Kerberos Policy</h4>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <Field label="Max User Ticket Lifetime (TGT)" hint="Hours">
                <input
                  type="number"
                  min={1}
                  max={99999}
                  value={sp.maxTicketAge ?? ''}
                  onChange={(e) => updateSecurityField('maxTicketAge', parseIntInput(e.target.value))}
                  disabled={!canManage}
                  placeholder="Not defined"
                  className={monoInputCls}
                />
              </Field>
              <Field label="Max Ticket Renewal Lifetime" hint="Days">
                <input
                  type="number"
                  min={1}
                  max={99999}
                  value={sp.maxRenewAge ?? ''}
                  onChange={(e) => updateSecurityField('maxRenewAge', parseIntInput(e.target.value))}
                  disabled={!canManage}
                  placeholder="Not defined"
                  className={monoInputCls}
                />
              </Field>
              <Field label="Max Service Ticket Lifetime" hint="Minutes">
                <input
                  type="number"
                  min={1}
                  max={99999}
                  value={sp.maxServiceAge ?? ''}
                  onChange={(e) => updateSecurityField('maxServiceAge', parseIntInput(e.target.value))}
                  disabled={!canManage}
                  placeholder="Not defined"
                  className={monoInputCls}
                />
              </Field>
              <Field label="Max Clock Skew" hint="Minutes">
                <input
                  type="number"
                  min={1}
                  max={99999}
                  value={sp.maxClockSkew ?? ''}
                  onChange={(e) => updateSecurityField('maxClockSkew', parseIntInput(e.target.value))}
                  disabled={!canManage}
                  placeholder="Not defined"
                  className={monoInputCls}
                />
              </Field>
              <Field label="Enforce User Logon Restrictions">
                <select
                  value={sp.ticketValidateClient === null || sp.ticketValidateClient === undefined ? '' : sp.ticketValidateClient ? '1' : '0'}
                  onChange={(e) =>
                    updateSecurityField(
                      'ticketValidateClient',
                      e.target.value === '' ? null : e.target.value === '1'
                    )
                  }
                  disabled={!canManage}
                  className={inputCls}
                >
                  <option value="">Not defined</option>
                  <option value="1">Enabled (recommended)</option>
                  <option value="0">Disabled</option>
                </select>
              </Field>
            </div>
          </div>

          <CommandPreview
            command={`Policies/${gpoId}/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf (UTF-16LE)`}
          />
        </div>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <div className="relative flex-1 min-w-[200px] max-w-sm">
              <Search className="h-3.5 w-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={`Filter ${subTab} registry policies...`}
                className={`${inputCls} pl-8 py-1.5 text-xs`}
              />
            </div>
            {canManage ? (
              <Button variant="primary" size="sm" onClick={() => openAddEntry(subTab)}>
                <Plus className="h-3.5 w-3.5" />
                Add Policy Setting
              </Button>
            ) : null}
          </div>

          {editorOpen ? (
            <div className="rounded-md border border-[#CBD5E1] bg-[#F8FAFC] p-4 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <h4 className="text-sm font-semibold text-[#0F172A]">
                    {editingEntryId ? 'Edit' : 'Add'} {editorScope === 'user' ? 'User' : 'Computer'} Policy Setting
                  </h4>
                  {!editingEntryId ? (
                    <div className="inline-flex rounded bg-[#E2E8F0]/70 p-0.5 text-[11px]">
                      <button
                        type="button"
                        onClick={() => setEditorMode('catalog')}
                        className={`px-2 py-0.5 rounded font-medium cursor-pointer ${
                          editorMode === 'catalog' ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569]'
                        }`}
                      >
                        Catalog
                      </button>
                      <button
                        type="button"
                        onClick={() => setEditorMode('custom')}
                        className={`px-2 py-0.5 rounded font-medium cursor-pointer ${
                          editorMode === 'custom' ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569]'
                        }`}
                      >
                        Custom Registry
                      </button>
                    </div>
                  ) : null}
                </div>
                <button
                  type="button"
                  onClick={() => setEditorOpen(false)}
                  className="p-1 text-[#64748B] hover:text-[#0F172A] cursor-pointer"
                  aria-label="Cancel entry editor"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {draftError ? <NoticeBanner tone="error">{draftError}</NoticeBanner> : null}

              {editorMode === 'catalog' ? (
                <div className="space-y-3">
                  <div className="relative">
                    <Search className="h-3.5 w-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={catalogSearch}
                      onChange={(e) => setCatalogSearch(e.target.value)}
                      placeholder="Search common Windows policies (SMB, Firewall, USB, Lock Screen, Edge...)"
                      className={`${inputCls} pl-8 py-1.5 text-xs`}
                      autoFocus
                    />
                  </div>
                  <div className="max-h-60 overflow-y-auto divide-y divide-[#E2E8F0] rounded-md border border-[#E2E8F0] bg-white">
                    {catalogItems.length === 0 ? (
                      <p className="p-4 text-xs text-[#64748B] text-center">No matching templates. Try Custom Registry.</p>
                    ) : (
                      catalogItems.map((tpl) => (
                        <button
                          key={tpl.id}
                          type="button"
                          onClick={() => applyCatalogTemplate(tpl)}
                          className="w-full text-left px-3.5 py-2.5 hover:bg-[#EBF4FF] transition-colors cursor-pointer"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <p className="text-xs font-semibold text-[#0F172A]">{tpl.title}</p>
                            <span className="text-[11px] text-[#64748B] shrink-0">{tpl.category}</span>
                          </div>
                          <p className="text-[11px] text-[#475569] mt-0.5">{tpl.description}</p>
                          <p className="text-[10px] font-mono text-[#64748B] mt-0.5 truncate">
                            {tpl.key}\{tpl.valueName} ({tpl.type})
                          </p>
                        </button>
                      ))
                    )}
                  </div>
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div className="sm:col-span-2">
                      <Field label="Registry Key Path" required>
                        <input
                          type="text"
                          value={draftKey}
                          onChange={(e) => setDraftKey(e.target.value)}
                          placeholder="SOFTWARE\Policies\Microsoft\Windows\System"
                          className={monoInputCls}
                        />
                      </Field>
                    </div>
                    <Field label="Value Name" required>
                      <input
                        type="text"
                        value={draftValueName}
                        onChange={(e) => setDraftValueName(e.target.value)}
                        placeholder="EnableSmartScreen"
                        className={monoInputCls}
                      />
                    </Field>
                    <Field label="Value Type">
                      <select
                        value={draftType}
                        onChange={(e) => setDraftType(e.target.value as GpoRegistryValueType)}
                        disabled={draftDeleteValue}
                        className={inputCls}
                      >
                        {REG_TYPE_OPTIONS.map((t) => (
                          <option key={t} value={t}>
                            {t}
                          </option>
                        ))}
                      </select>
                    </Field>
                  </div>

                  <label className="inline-flex items-center gap-2 text-xs text-[#334155] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={draftDeleteValue}
                      onChange={(e) => setDraftDeleteValue(e.target.checked)}
                    />
                    Remove this registry value on clients (<span className="font-mono">**del.</span>)
                  </label>

                  {!draftDeleteValue ? (
                    <Field
                      label={draftType === 'REG_MULTI_SZ' ? 'Data (one value per line)' : 'Value Data'}
                      hint={
                        findCatalogMatch(editorScope, {
                          id: '',
                          key: draftKey,
                          valueName: draftValueName,
                          type: draftType,
                          data: '',
                        })?.valueHint ||
                        (draftType === 'REG_DWORD'
                          ? 'Decimal 0–4294967295 or hex (e.g. 0x1)'
                          : draftType === 'REG_BINARY'
                            ? 'Hex bytes (e.g. 0102AABB)'
                            : undefined)
                      }
                    >
                      {draftType === 'REG_MULTI_SZ' ? (
                        <textarea
                          rows={3}
                          value={draftData}
                          onChange={(e) => setDraftData(e.target.value)}
                          className={monoInputCls}
                        />
                      ) : (
                        <input
                          type="text"
                          value={draftData}
                          onChange={(e) => setDraftData(e.target.value)}
                          className={monoInputCls}
                        />
                      )}
                    </Field>
                  ) : null}

                  <div className="flex justify-end gap-2 pt-1">
                    <Button variant="secondary" size="sm" onClick={() => setEditorOpen(false)}>
                      Cancel
                    </Button>
                    <Button variant="primary" size="sm" onClick={commitEntry}>
                      {editingEntryId ? 'Apply Change' : 'Add to GPO'}
                    </Button>
                  </div>
                </div>
              )}
            </div>
          ) : null}

          {activeEntries.length === 0 ? (
            <div className="rounded-md border border-dashed border-[#CBD5E1] bg-[#F9FAFB] px-4 py-8 text-center">
              <p className="text-sm font-medium text-[#334155]">
                No {subTab} registry policies configured
              </p>
              <p className="mt-1 text-xs text-[#64748B]">
                Add a common policy from the catalog or define a custom Registry.pol entry.
              </p>
            </div>
          ) : (
            <div className="rounded-md border border-[#E2E8F0] overflow-x-auto bg-white">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] text-[#64748B] uppercase tracking-wider font-semibold">
                  <tr>
                    <th className="px-3.5 py-2.5">Setting / Key Path</th>
                    <th className="px-3 py-2.5">Value</th>
                    <th className="px-3 py-2.5">Type</th>
                    <th className="px-3 py-2.5">Data</th>
                    {canManage ? <th className="px-3.5 py-2.5 text-right">Actions</th> : null}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {activeEntries.map((entry) => {
                    const tpl = findCatalogMatch(subTab, entry);
                    return (
                      <tr key={entry.id} className="hover:bg-[#F9FAFB] align-top">
                        <td className="px-3.5 py-2.5 min-w-[200px]">
                          {tpl ? <p className="font-medium text-[#0F172A]">{tpl.title}</p> : null}
                          <p className="font-mono text-[11px] text-[#475569] break-all">{entry.key}</p>
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[#0F172A] whitespace-nowrap">
                          {entry.deleteValue ? (
                            <span className="text-[#B91C1C]">**del.{entry.valueName}</span>
                          ) : (
                            entry.valueName
                          )}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[#64748B] whitespace-nowrap">
                          {entry.type}
                        </td>
                        <td className="px-3 py-2.5 font-mono text-[#0F172A] break-all max-w-[180px]">
                          {entry.deleteValue ? (
                            <span className="italic text-[#64748B]">(delete value)</span>
                          ) : entry.data ? (
                            entry.data.replace(/\n/g, ', ')
                          ) : (
                            <span className="text-[#94A3B8]">(empty)</span>
                          )}
                        </td>
                        {canManage ? (
                          <td className="px-3.5 py-2.5 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1">
                              <button
                                type="button"
                                onClick={() => openEditEntry(subTab, entry)}
                                className="p-1 text-[#475569] hover:text-[#0052A3] hover:bg-[#EBF4FF] rounded cursor-pointer"
                                title="Edit policy entry"
                              >
                                <Pencil className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => removeEntry(subTab, entry.id)}
                                className="p-1 text-[#B91C1C] hover:bg-[#FEF2F2] rounded cursor-pointer"
                                title="Remove policy entry"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </div>
                          </td>
                        ) : null}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          <CommandPreview
            command={`Policies/${gpoId}/${subTab === 'user' ? 'User' : 'Machine'}/Registry.pol (MS-GPOL PReg v1)`}
          />
        </div>
      )}
    </div>
  );
}
