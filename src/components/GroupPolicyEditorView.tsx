import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowDown,
  ArrowLeft,
  ArrowUp,
  ChevronDown,
  ChevronRight,
  Database,
  Folder,
  FolderOpen,
  Globe,
  Monitor,
  Package,
  Pencil,
  Plus,
  RotateCcw,
  Save,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Trash2,
  User,
  X,
} from 'lucide-react';
import type {
  AdmxElement,
  AdmxPolicyDefinition,
  AdmxTemplateCatalog,
  GpoObject,
  GpoPolicyScope,
  GpoRegistryEntry,
  GpoRegistryValueType,
  GpoScriptEngine,
  GpoScriptEntry,
  GpoScriptPhase,
  GpoScriptsSettings,
  GpoSecurityPolicySettings,
  GpoSettingsDocument,
} from '../types.ts';
import { apiFetch } from '../api.ts';
import {
  type AdmxCategoryTreeNode,
  type AdmxElementValue,
  type AdmxElementValuesMap,
  type AdmxListElementRow,
  applyPolicyStateToEntries,
  buildCategoryTreeForScope,
  getUnmappedEntries,
  type PolicyConfigState,
  policyMatchesScope,
  previewPolicyWrites,
  resolvePolicyState,
  validatePolicyElements,
} from '../admxMapper.ts';
import { Button, ConfirmModal, Field, inputCls, monoInputCls, NoticeBanner } from './UiPrimitives.tsx';

type SecuritySectionId = 'all' | 'password' | 'lockout' | 'kerberos';

type FolderOverviewSection =
  | 'policies'
  | 'software'
  | 'windows_settings'
  | 'account_policies'
  | 'preferences'
  | 'pref_windows'
  | 'pref_control_panel';

type SelectedTreeNode =
  | { kind: 'security'; section?: SecuritySectionId }
  | { kind: 'scripts'; scope: GpoPolicyScope }
  | { kind: 'custom_registry'; scope: GpoPolicyScope }
  | { kind: 'admx_root'; scope: GpoPolicyScope }
  | { kind: 'admx_category'; scope: GpoPolicyScope; categoryId: string }
  | { kind: 'folder_overview'; scope: GpoPolicyScope; section: FolderOverviewSection };

type StateFilter = 'all' | 'configured' | 'enabled' | 'disabled';

interface ListedPolicyItem {
  scope: GpoPolicyScope;
  policy: AdmxPolicyDefinition;
  state: PolicyConfigState;
  categoryPath: string;
}

const REG_TYPE_OPTIONS: GpoRegistryValueType[] = [
  'REG_DWORD',
  'REG_SZ',
  'REG_EXPAND_SZ',
  'REG_MULTI_SZ',
  'REG_QWORD',
  'REG_BINARY',
];

const STATE_LABEL: Record<PolicyConfigState, { text: string; className: string }> = {
  not_configured: { text: 'Not Configured', className: 'text-[#64748B]' },
  enabled: { text: 'Enabled', className: 'text-[#15803D] font-medium' },
  disabled: { text: 'Disabled', className: 'text-[#334155] font-medium' },
  custom: { text: 'Custom / Partial', className: 'text-[#B45309] font-medium' },
};

function makeDraftSignature(doc: GpoSettingsDocument | null): string {
  if (!doc) return '';
  const normList = (list: GpoRegistryEntry[]) =>
    [...list]
      .map((e) => ({
        key: e.key.trim().toLowerCase(),
        valueName: e.valueName.trim().toLowerCase(),
        type: e.type,
        data: e.deleteValue ? '' : e.data,
        deleteValue: Boolean(e.deleteValue),
      }))
      .sort((a, b) => `${a.key}\\${a.valueName}`.localeCompare(`${b.key}\\${b.valueName}`));
  const normScripts = (s: GpoScriptsSettings | undefined) => ({
    computerPsFirst: s?.computerPsFirst ?? null,
    userPsFirst: s?.userPsFirst ?? null,
    entries: [...(s?.entries || [])]
      .map((e) => ({
        scope: e.scope,
        phase: e.phase,
        engine: e.engine,
        command: e.command,
        parameters: e.parameters || '',
        order: e.order,
      }))
      .sort((a, b) =>
        `${a.scope}:${a.phase}:${a.engine}:${String(a.order).padStart(4, '0')}`.localeCompare(
          `${b.scope}:${b.phase}:${b.engine}:${String(b.order).padStart(4, '0')}`
        )
      ),
  });
  return JSON.stringify({
    computer: normList(doc.computerPolicies),
    user: normList(doc.userPolicies),
    security: doc.securityPolicy,
    scripts: normScripts(doc.scripts),
  });
}

function buildCategoryPath(categoryId: string, nodeMap: Map<string, AdmxCategoryTreeNode>): string {
  const parts: string[] = [];
  const seen = new Set<string>();
  let cur: string | null = categoryId;
  while (cur && !seen.has(cur)) {
    seen.add(cur);
    const node = nodeMap.get(cur);
    if (!node) break;
    parts.push(node.displayName);
    cur = node.parentId;
  }
  return parts.reverse().join(' / ');
}

function collectPoliciesUnderNode(node: AdmxCategoryTreeNode, out: AdmxPolicyDefinition[] = []): AdmxPolicyDefinition[] {
  out.push(...node.directPolicies);
  for (const ch of node.children) collectPoliciesUnderNode(ch, out);
  return out;
}

function makeClientEntryId(): string {
  return `reg-${Math.random().toString(36).slice(2, 10)}`;
}

export function GroupPolicyEditorView({
  gpo,
  canManage,
  fetchFn = apiFetch,
  onBack,
  onSaved,
  onNotify,
  onOpenPolicyDefs,
}: {
  gpo: GpoObject;
  canManage: boolean;
  fetchFn?: <T>(url: string, options?: RequestInit) => Promise<T>;
  onBack: () => void;
  onSaved: () => Promise<void> | void;
  onNotify: (msg: string) => void;
  onOpenPolicyDefs?: () => void;
}) {
  const [settings, setSettings] = useState<GpoSettingsDocument | null>(null);
  const [savedSignature, setSavedSignature] = useState('');
  const [computerChanged, setComputerChanged] = useState(false);
  const [userChanged, setUserChanged] = useState(false);
  const [loadingSettings, setLoadingSettings] = useState(true);

  const [catalog, setCatalog] = useState<AdmxTemplateCatalog | null>(null);
  const [selectedLang, setSelectedLang] = useState<string>('');
  const [loadingCatalog, setLoadingCatalog] = useState(true);
  const [warningsDismissed, setWarningsDismissed] = useState(false);

  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [confirmLeaveOpen, setConfirmLeaveOpen] = useState(false);

  // Unified Tree state (mirrors Microsoft GPME: Policies & Preferences under Computer/User Configuration)
  const [expandedNodes, setExpandedNodes] = useState<Set<string>>(
    () =>
      new Set([
        'scope:computer',
        'policies:computer',
        'winset:computer',
        'admx:computer',
        'prefs:computer',
        'scope:user',
        'policies:user',
        'winset:user',
        'admx:user',
        'prefs:user',
      ])
  );
  const [selectedNode, setSelectedNode] = useState<SelectedTreeNode>({ kind: 'admx_root', scope: 'computer' });

  // Search & filters
  const [search, setSearch] = useState('');
  const [stateFilter, setStateFilter] = useState<StateFilter>('all');

  // Selected policy & live element editing state
  const [selectedPolicyKey, setSelectedPolicyKey] = useState<{ scope: GpoPolicyScope; id: string } | null>(null);
  const [draftPolicyState, setDraftPolicyState] = useState<PolicyConfigState>('not_configured');
  const [draftElementValues, setDraftElementValues] = useState<AdmxElementValuesMap>({});
  const [elementErrors, setElementErrors] = useState<Record<string, string>>({});

  // Custom Registry sub-view state
  const [showAllRaw, setShowAllRaw] = useState(false);
  const [rawEditorOpen, setRawEditorOpen] = useState(false);
  const [rawEditingId, setRawEditingId] = useState<string | null>(null);
  const [rawKey, setRawKey] = useState('');
  const [rawValueName, setRawValueName] = useState('');
  const [rawType, setRawType] = useState<GpoRegistryValueType>('REG_DWORD');
  const [rawData, setRawData] = useState('1');
  const [rawDelete, setRawDelete] = useState(false);
  const [rawError, setRawError] = useState<string | null>(null);

  // Scripts sub-view state
  const [scriptEditorOpen, setScriptEditorOpen] = useState(false);
  const [scriptEditingId, setScriptEditingId] = useState<string | null>(null);
  const [scriptPhase, setScriptPhase] = useState<GpoScriptPhase>('startup');
  const [scriptEngine, setScriptEngine] = useState<GpoScriptEngine>('powershell');
  const [scriptCommand, setScriptCommand] = useState('');
  const [scriptParams, setScriptParams] = useState('');
  const [scriptError, setScriptError] = useState<string | null>(null);

  const listRef = useRef<HTMLDivElement | null>(null);

  const loadSettings = useCallback(async () => {
    setLoadingSettings(true);
    setError(null);
    try {
      const doc = await fetchFn<GpoSettingsDocument>(`/api/ad/gpos/${encodeURIComponent(gpo.id)}/settings`);
      setSettings(doc);
      setSavedSignature(makeDraftSignature(doc));
      setComputerChanged(false);
      setUserChanged(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load GPO settings.');
    } finally {
      setLoadingSettings(false);
    }
  }, [fetchFn, gpo.id]);

  const loadTemplates = useCallback(async (language?: string) => {
    setLoadingCatalog(true);
    try {
      const qs = language ? `?language=${encodeURIComponent(language)}` : '';
      const cat = await fetchFn<AdmxTemplateCatalog>(`/api/ad/gpos/templates${qs}`);
      setCatalog(cat);
      setSelectedLang(cat.selectedLanguage);
      setWarningsDismissed(false);
      // Auto-expand top-level ADMX categories on initial load for crisp discoverability
      setExpandedNodes((prev) => {
        const next = new Set(prev);
        for (const c of cat.categories) {
          if (!c.parentId) {
            next.add(`cat:computer:${c.id}`);
            next.add(`cat:user:${c.id}`);
          }
        }
        return next;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load ADMX policy templates.');
    } finally {
      setLoadingCatalog(false);
    }
  }, [fetchFn]);

  useEffect(() => {
    void loadSettings();
    void loadTemplates();
  }, [loadSettings, loadTemplates]);

  const dirty = useMemo(() => {
    if (!settings) return false;
    return makeDraftSignature(settings) !== savedSignature;
  }, [settings, savedSignature]);

  useEffect(() => {
    if (!dirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [dirty]);

  // Build Computer & User category trees + state maps
  const computerTree = useMemo(
    () =>
      buildCategoryTreeForScope(
        catalog?.categories || [],
        catalog?.policies || [],
        'computer',
        settings?.computerPolicies || []
      ),
    [catalog, settings?.computerPolicies]
  );

  const userTree = useMemo(
    () =>
      buildCategoryTreeForScope(
        catalog?.categories || [],
        catalog?.policies || [],
        'user',
        settings?.userPolicies || []
      ),
    [catalog, settings?.userPolicies]
  );

  const unmappedComputer = useMemo(
    () => getUnmappedEntries(settings?.computerPolicies || [], catalog?.policies || [], 'computer'),
    [settings?.computerPolicies, catalog?.policies]
  );

  const unmappedUser = useMemo(
    () => getUnmappedEntries(settings?.userPolicies || [], catalog?.policies || [], 'user'),
    [settings?.userPolicies, catalog?.policies]
  );

  const securityCounts = useMemo(() => {
    if (!settings) return { password: 0, lockout: 0, kerberos: 0, total: 0 };
    const sp = settings.securityPolicy;
    const isDef = (v: unknown) => v !== null && v !== undefined;
    const password = [
      sp.minimumPasswordLength,
      sp.passwordHistorySize,
      sp.passwordComplexity,
      sp.maximumPasswordAge,
      sp.minimumPasswordAge,
      sp.clearTextPassword,
    ].filter(isDef).length;
    const lockout = [sp.lockoutBadCount, sp.lockoutDuration, sp.resetLockoutCount].filter(isDef).length;
    const kerberos = [
      sp.maxTicketAge,
      sp.maxRenewAge,
      sp.maxServiceAge,
      sp.maxClockSkew,
      sp.ticketValidateClient,
    ].filter(isDef).length;
    return { password, lockout, kerberos, total: password + lockout + kerberos };
  }, [settings]);

  const activeSecurityCount = securityCounts.total;

  const sysvolInfo = settings?.sysvolInfo;
  const softwareCounts = useMemo(
    () => ({
      computer: sysvolInfo?.machineSoftwareFiles?.length || 0,
      user: sysvolInfo?.userSoftwareFiles?.length || 0,
    }),
    [sysvolInfo]
  );
  const prefCounts = useMemo(() => {
    const cWin = sysvolInfo?.machinePrefWindowsFiles?.length || 0;
    const cCp = sysvolInfo?.machinePrefControlPanelFiles?.length || 0;
    const uWin = sysvolInfo?.userPrefWindowsFiles?.length || 0;
    const uCp = sysvolInfo?.userPrefControlPanelFiles?.length || 0;
    return {
      computer: { windows: cWin, controlPanel: cCp, total: cWin + cCp },
      user: { windows: uWin, controlPanel: uCp, total: uWin + uCp },
    };
  }, [sysvolInfo]);

  const computerScripts = useMemo(
    () => (settings?.scripts?.entries || []).filter((e) => e.scope === 'computer'),
    [settings?.scripts?.entries]
  );

  const userScripts = useMemo(
    () => (settings?.scripts?.entries || []).filter((e) => e.scope === 'user'),
    [settings?.scripts?.entries]
  );

  // Compute policies visible in the right-hand list
  const listedPolicies = useMemo((): ListedPolicyItem[] => {
    const q = search.trim().toLowerCase();
    const out: ListedPolicyItem[] = [];

    const appendFromScope = (
      scope: GpoPolicyScope,
      tree: ReturnType<typeof buildCategoryTreeForScope>,
      categoryFilterId: string | null
    ) => {
      let candidates: AdmxPolicyDefinition[] = [];
      if (categoryFilterId) {
        const node = tree.nodeMap.get(categoryFilterId);
        if (node) candidates = collectPoliciesUnderNode(node);
      } else {
        candidates = (catalog?.policies || []).filter((p) => policyMatchesScope(p, scope));
      }

      for (const p of candidates) {
        const resolved = tree.stateMap.get(p.id) || { state: 'not_configured' as PolicyConfigState };
        const categoryPath = buildCategoryPath(p.categoryId, tree.nodeMap);
        if (stateFilter === 'configured' && resolved.state === 'not_configured') continue;
        if (stateFilter === 'enabled' && resolved.state !== 'enabled') continue;
        if (stateFilter === 'disabled' && resolved.state !== 'disabled') continue;
        if (q) {
          const hay = `${p.displayName} ${p.explainText} ${p.key} ${p.valueName || ''} ${categoryPath} ${p.sourceFile}`.toLowerCase();
          if (!hay.includes(q)) continue;
        }
        out.push({ scope, policy: p, state: resolved.state, categoryPath });
      }
    };

    if (
      q &&
      (selectedNode.kind === 'security' ||
        selectedNode.kind === 'scripts' ||
        selectedNode.kind === 'custom_registry' ||
        selectedNode.kind === 'folder_overview')
    ) {
      // Global search jumps across both scopes
      appendFromScope('computer', computerTree, null);
      appendFromScope('user', userTree, null);
    } else if (selectedNode.kind === 'admx_category') {
      appendFromScope(
        selectedNode.scope,
        selectedNode.scope === 'computer' ? computerTree : userTree,
        q ? null : selectedNode.categoryId
      );
    } else if (selectedNode.kind === 'admx_root') {
      if (q) {
        appendFromScope(selectedNode.scope, selectedNode.scope === 'computer' ? computerTree : userTree, null);
      } else {
        appendFromScope(selectedNode.scope, selectedNode.scope === 'computer' ? computerTree : userTree, null);
      }
    } else {
      return [];
    }

    return out.sort((a, b) =>
      a.policy.displayName.localeCompare(b.policy.displayName, undefined, { sensitivity: 'base' })
    );
  }, [catalog, computerTree, userTree, selectedNode, search, stateFilter]);

  const activePolicy = useMemo(() => {
    if (!selectedPolicyKey || !catalog) return null;
    const pol = catalog.policies.find((p) => p.id === selectedPolicyKey.id);
    if (!pol) return null;
    return { scope: selectedPolicyKey.scope, policy: pol };
  }, [selectedPolicyKey, catalog]);

  // Synchronize draft element editor when switching selected policy or finishing settings load
  useEffect(() => {
    if (!activePolicy || !settings) {
      setElementErrors({});
      return;
    }
    const entries = activePolicy.scope === 'user' ? settings.userPolicies : settings.computerPolicies;
    const resolved = resolvePolicyState(activePolicy.policy, entries);
    setDraftPolicyState(resolved.state);
    setDraftElementValues(resolved.elementValues);
    setElementErrors({});
  }, [activePolicy?.scope, activePolicy?.policy.id, loadingSettings]); // eslint-disable-line react-hooks/exhaustive-deps

  // Keep selected policy coherent if list changes
  useEffect(() => {
    if (selectedNode.kind !== 'admx_root' && selectedNode.kind !== 'admx_category' && !search.trim()) {
      return;
    }
    if (listedPolicies.length === 0) {
      setSelectedPolicyKey(null);
      return;
    }
    if (
      !selectedPolicyKey ||
      !listedPolicies.some((item) => item.scope === selectedPolicyKey.scope && item.policy.id === selectedPolicyKey.id)
    ) {
      setSelectedPolicyKey({ scope: listedPolicies[0].scope, id: listedPolicies[0].policy.id });
    }
  }, [listedPolicies, selectedNode.kind, search]); // eslint-disable-line react-hooks/exhaustive-deps

  const configuredMode = stateFilter === 'configured';

  const buildConfiguredExpandedSet = useCallback((): Set<string> => {
    const next = new Set<string>();
    const visitTree = (scope: GpoPolicyScope, nodes: AdmxCategoryTreeNode[]) => {
      for (const n of nodes) {
        if (n.configuredCount > 0) {
          next.add(`cat:${scope}:${n.id}`);
          visitTree(scope, n.children);
        }
      }
    };

    visitTree('computer', computerTree.roots);
    visitTree('user', userTree.roots);

    const compAdmxTotal = computerTree.totalConfigured + unmappedComputer.length;
    const userAdmxTotal = userTree.totalConfigured + unmappedUser.length;
    const compWinTotal = activeSecurityCount + computerScripts.length;
    const userWinTotal = userScripts.length;
    const compPoliciesTotal = compAdmxTotal + compWinTotal + softwareCounts.computer;
    const userPoliciesTotal = userAdmxTotal + userWinTotal + softwareCounts.user;

    if (compAdmxTotal > 0) next.add('admx:computer');
    if (userAdmxTotal > 0) next.add('admx:user');
    if (compWinTotal > 0) next.add('winset:computer');
    if (userWinTotal > 0) next.add('winset:user');
    if (activeSecurityCount > 0) {
      next.add('sec:computer');
      next.add('acctpol:computer');
    }
    if (compPoliciesTotal > 0) next.add('policies:computer');
    if (userPoliciesTotal > 0) next.add('policies:user');
    if (prefCounts.computer.total > 0) next.add('prefs:computer');
    if (prefCounts.user.total > 0) next.add('prefs:user');
    if (compPoliciesTotal + prefCounts.computer.total > 0) next.add('scope:computer');
    if (userPoliciesTotal + prefCounts.user.total > 0) next.add('scope:user');

    return next;
  }, [
    computerTree,
    userTree,
    unmappedComputer.length,
    unmappedUser.length,
    activeSecurityCount,
    computerScripts.length,
    userScripts.length,
    softwareCounts,
    prefCounts,
  ]);

  const handleFilterChange = useCallback(
    (next: StateFilter) => {
      setStateFilter(next);
      if (next !== 'configured') return;

      setExpandedNodes(buildConfiguredExpandedSet());

      // Jump straight to a node with configured settings if the current node has none
      const nodeHasConfigured = (): boolean => {
        if (selectedNode.kind === 'security') {
          if (selectedNode.section === 'password') return securityCounts.password > 0;
          if (selectedNode.section === 'lockout') return securityCounts.lockout > 0;
          if (selectedNode.section === 'kerberos') return securityCounts.kerberos > 0;
          return activeSecurityCount > 0;
        }
        if (selectedNode.kind === 'scripts') {
          return (selectedNode.scope === 'computer' ? computerScripts.length : userScripts.length) > 0;
        }
        if (selectedNode.kind === 'custom_registry') {
          return (selectedNode.scope === 'computer' ? unmappedComputer.length : unmappedUser.length) > 0;
        }
        if (selectedNode.kind === 'admx_root') {
          return (selectedNode.scope === 'computer' ? computerTree.totalConfigured : userTree.totalConfigured) > 0;
        }
        if (selectedNode.kind === 'folder_overview') {
          const s = selectedNode.scope;
          if (selectedNode.section === 'software') return softwareCounts[s] > 0;
          if (selectedNode.section === 'pref_windows') return prefCounts[s].windows > 0;
          if (selectedNode.section === 'pref_control_panel') return prefCounts[s].controlPanel > 0;
          if (selectedNode.section === 'preferences') return prefCounts[s].total > 0;
          if (selectedNode.section === 'account_policies') return s === 'computer' && activeSecurityCount > 0;
          if (selectedNode.section === 'windows_settings') {
            return (s === 'computer' ? activeSecurityCount + computerScripts.length : userScripts.length) > 0;
          }
          return (
            s === 'computer'
              ? computerTree.totalConfigured + unmappedComputer.length + activeSecurityCount + computerScripts.length + softwareCounts.computer
              : userTree.totalConfigured + unmappedUser.length + userScripts.length + softwareCounts.user
          ) > 0;
        }
        const tree = selectedNode.scope === 'computer' ? computerTree : userTree;
        return (tree.nodeMap.get(selectedNode.categoryId)?.configuredCount || 0) > 0;
      };

      if (!nodeHasConfigured()) {
        if (computerTree.totalConfigured > 0) {
          setSelectedNode({ kind: 'admx_root', scope: 'computer' });
        } else if (userTree.totalConfigured > 0) {
          setSelectedNode({ kind: 'admx_root', scope: 'user' });
        } else if (computerScripts.length > 0) {
          setSelectedNode({ kind: 'scripts', scope: 'computer' });
        } else if (userScripts.length > 0) {
          setSelectedNode({ kind: 'scripts', scope: 'user' });
        } else if (activeSecurityCount > 0) {
          setSelectedNode({ kind: 'security', section: 'all' });
        } else if (unmappedComputer.length > 0) {
          setSelectedNode({ kind: 'custom_registry', scope: 'computer' });
        } else if (unmappedUser.length > 0) {
          setSelectedNode({ kind: 'custom_registry', scope: 'user' });
        }
      }
    },
    [
      buildConfiguredExpandedSet,
      selectedNode,
      securityCounts,
      activeSecurityCount,
      computerScripts.length,
      userScripts.length,
      unmappedComputer.length,
      unmappedUser.length,
      computerTree,
      userTree,
      softwareCounts,
      prefCounts,
    ]
  );

  const lastConfiguredLoadKey = useRef<string>('');
  useEffect(() => {
    if (!configuredMode) {
      lastConfiguredLoadKey.current = '';
      return;
    }
    if (loadingCatalog || loadingSettings) return;
    const syncKey = `${catalog?.loadedAt || ''}:${settings?.gpoId || ''}`;
    if (lastConfiguredLoadKey.current === syncKey) return;
    lastConfiguredLoadKey.current = syncKey;
    setExpandedNodes(buildConfiguredExpandedSet());
  }, [configuredMode, loadingCatalog, loadingSettings, catalog?.loadedAt, settings?.gpoId, buildConfiguredExpandedSet]);

  const toggleExpand = (id: string) => {
    setExpandedNodes((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleSelectPolicy = (item: ListedPolicyItem) => {
    setSelectedPolicyKey({ scope: item.scope, id: item.policy.id });
    // Expand parent category path in tree when selecting via global search
    const tree = item.scope === 'computer' ? computerTree : userTree;
    setExpandedNodes((prev) => {
      const next = new Set(prev);
      next.add(`scope:${item.scope}`);
      next.add(`policies:${item.scope}`);
      next.add(`admx:${item.scope}`);
      let cur: string | null = item.policy.categoryId;
      while (cur) {
        next.add(`cat:${item.scope}:${cur}`);
        cur = tree.nodeMap.get(cur)?.parentId || null;
      }
      return next;
    });
  };

  const commitPolicyToDraft = (
    scope: GpoPolicyScope,
    policy: AdmxPolicyDefinition,
    nextState: 'not_configured' | 'enabled' | 'disabled',
    nextValues: AdmxElementValuesMap
  ) => {
    if (!settings || !canManage) return;
    if (nextState === 'enabled') {
      const errs = validatePolicyElements(policy, nextValues);
      setElementErrors(errs);
      if (Object.keys(errs).length > 0) return;
    } else {
      setElementErrors({});
    }

    const listKey = scope === 'user' ? 'userPolicies' : 'computerPolicies';
    const updatedList = applyPolicyStateToEntries(settings[listKey], policy, nextState, nextValues);
    setSettings({ ...settings, [listKey]: updatedList });
    if (scope === 'user') setUserChanged(true);
    else setComputerChanged(true);
  };

  const handlePolicyStateChange = (nextState: 'not_configured' | 'enabled' | 'disabled') => {
    if (!activePolicy || !canManage) return;
    setDraftPolicyState(nextState);
    if (nextState === 'enabled') {
      // Auto-commit only if all elements currently pass validation; otherwise let admin fill required fields
      const errs = validatePolicyElements(activePolicy.policy, draftElementValues);
      setElementErrors(errs);
      if (Object.keys(errs).length === 0) {
        commitPolicyToDraft(activePolicy.scope, activePolicy.policy, 'enabled', draftElementValues);
      }
    } else {
      commitPolicyToDraft(activePolicy.scope, activePolicy.policy, nextState, draftElementValues);
    }
  };

  const handleElementChange = (elId: string, value: AdmxElementValue) => {
    if (!activePolicy || !canManage) return;
    const nextValues = { ...draftElementValues, [elId]: value };
    setDraftElementValues(nextValues);
    const errs = validatePolicyElements(activePolicy.policy, nextValues);
    setElementErrors(errs);
    if (draftPolicyState === 'enabled' && Object.keys(errs).length === 0) {
      commitPolicyToDraft(activePolicy.scope, activePolicy.policy, 'enabled', nextValues);
    }
  };

  const handleSave = async () => {
    if (!settings || !canManage) return;
    setSaving(true);
    setError(null);
    try {
      const res = await fetchFn<{ settings: GpoSettingsDocument; adWarning?: string }>(
        `/api/ad/gpos/${encodeURIComponent(gpo.id)}/settings`,
        {
          method: 'PUT',
          body: JSON.stringify({
            computerPolicies: settings.computerPolicies,
            userPolicies: settings.userPolicies,
            securityPolicy: settings.securityPolicy,
            scripts: settings.scripts || { entries: [], computerPsFirst: null, userPsFirst: null },
            computerChanged: computerChanged || !userChanged,
            userChanged,
          }),
        }
      );
      setSettings(res.settings);
      setSavedSignature(makeDraftSignature(res.settings));
      setComputerChanged(false);
      setUserChanged(false);
      onNotify(
        res.adWarning
          ? `Saved SYSVOL settings for "${gpo.displayName}". ${res.adWarning}`
          : `Saved Group Policy settings for "${gpo.displayName}".`
      );
      await onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save GPO settings.');
    } finally {
      setSaving(false);
    }
  };

  const handleDiscard = () => {
    setRawEditorOpen(false);
    void loadSettings();
  };

  const handleRequestBack = () => {
    if (dirty) {
      setConfirmLeaveOpen(true);
      return;
    }
    onBack();
  };

  const handleLanguageChange = (nextLang: string) => {
    setSelectedLang(nextLang);
    void loadTemplates(nextLang);
  };

  const handleListKeyDown = (e: React.KeyboardEvent) => {
    if (listedPolicies.length === 0) return;
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    const curIdx = selectedPolicyKey
      ? listedPolicies.findIndex(
          (item) => item.scope === selectedPolicyKey.scope && item.policy.id === selectedPolicyKey.id
        )
      : -1;
    const nextIdx =
      e.key === 'ArrowDown'
        ? Math.min(listedPolicies.length - 1, curIdx + 1)
        : Math.max(0, curIdx <= 0 ? 0 : curIdx - 1);
    handleSelectPolicy(listedPolicies[nextIdx]);
  };

  // Security Policy updates
  const updateSecurityField = <K extends keyof GpoSecurityPolicySettings>(
    field: K,
    value: GpoSecurityPolicySettings[K]
  ) => {
    if (!settings || !canManage) return;
    setSettings({
      ...settings,
      securityPolicy: { ...settings.securityPolicy, [field]: value },
    });
    setComputerChanged(true);
  };

  const parseIntInput = (raw: string): number | null => {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    const n = Number(trimmed);
    return Number.isFinite(n) ? Math.trunc(n) : null;
  };

  // Custom Registry CRUD
  const openRawAdd = () => {
    setRawEditingId(null);
    setRawKey('');
    setRawValueName('');
    setRawType('REG_DWORD');
    setRawData('1');
    setRawDelete(false);
    setRawError(null);
    setRawEditorOpen(true);
  };

  const openRawEdit = (entry: GpoRegistryEntry) => {
    setRawEditingId(entry.id);
    setRawKey(entry.key);
    setRawValueName(entry.valueName);
    setRawType(entry.type);
    setRawData(entry.data);
    setRawDelete(Boolean(entry.deleteValue));
    setRawError(null);
    setRawEditorOpen(true);
  };

  const commitRawEntry = (scope: GpoPolicyScope) => {
    if (!settings || !canManage) return;
    const key = rawKey.trim().replace(/^\\+/, '').replace(/\\+$/, '');
    const valueName = rawValueName.trim();
    if (!key) return setRawError('Registry key path is required.');
    if (!valueName) return setRawError('Value name is required.');
    if (/[;\r\n]/.test(key) || /[;\r\n]/.test(valueName)) {
      return setRawError('Key path and value name cannot contain semicolons or newlines.');
    }
    if (!rawDelete && rawType === 'REG_DWORD') {
      const trimmed = rawData.trim();
      const parsed = /^0x[0-9a-f]+$/i.test(trimmed) ? parseInt(trimmed, 16) : Number(trimmed);
      if (!Number.isFinite(parsed) || parsed < 0 || parsed > 0xffffffff) {
        return setRawError('REG_DWORD must be between 0 and 4294967295 (or hex like 0x1).');
      }
    }
    if (!rawDelete && rawType === 'REG_BINARY') {
      const cleaned = rawData.replace(/\s+/g, '');
      if (cleaned && !/^[0-9a-fA-F]+$/.test(cleaned)) {
        return setRawError('REG_BINARY must contain hexadecimal characters only.');
      }
    }

    const listKey = scope === 'user' ? 'userPolicies' : 'computerPolicies';
    const current = settings[listKey];
    const duplicate = current.find(
      (e) =>
        e.id !== rawEditingId &&
        e.key.toLowerCase() === key.toLowerCase() &&
        e.valueName.toLowerCase() === valueName.toLowerCase()
    );
    if (duplicate) {
      return setRawError(`An entry for ${key}\\${valueName} already exists in this scope.`);
    }

    const entry: GpoRegistryEntry = {
      id: rawEditingId || makeClientEntryId(),
      key,
      valueName,
      type: rawType,
      data: rawDelete ? '' : rawData,
      ...(rawDelete ? { deleteValue: true } : {}),
    };
    const nextList = rawEditingId ? current.map((e) => (e.id === rawEditingId ? entry : e)) : [...current, entry];
    setSettings({ ...settings, [listKey]: nextList });
    if (scope === 'user') setUserChanged(true);
    else setComputerChanged(true);
    setRawEditorOpen(false);
  };

  const removeRawEntry = (scope: GpoPolicyScope, id: string) => {
    if (!settings || !canManage) return;
    const listKey = scope === 'user' ? 'userPolicies' : 'computerPolicies';
    setSettings({ ...settings, [listKey]: settings[listKey].filter((e) => e.id !== id) });
    if (scope === 'user') setUserChanged(true);
    else setComputerChanged(true);
  };

  const renderCategoryNodes = (scope: GpoPolicyScope, nodes: AdmxCategoryTreeNode[], depth = 0) => {
    const stateMap = scope === 'computer' ? computerTree.stateMap : userTree.stateMap;
    return nodes.map((node) => {
      const expandId = `cat:${scope}:${node.id}`;
      const isExpanded = expandedNodes.has(expandId);
      const isSelected =
        selectedNode.kind === 'admx_category' &&
        selectedNode.scope === scope &&
        selectedNode.categoryId === node.id;
      const hasChildren = node.children.length > 0;
      const hasConfigured = node.configuredCount > 0;
      const hasDirectConfigured = node.directPolicies.some((p) => {
        const s = stateMap.get(p.id)?.state;
        return s && s !== 'not_configured';
      });

      const rowCls = isSelected
        ? 'bg-[#EBF4FF] text-[#0052A3] font-semibold'
        : configuredMode
          ? hasDirectConfigured
            ? 'bg-[#F0F7FF] text-[#0F172A] font-semibold hover:bg-[#EBF4FF]'
            : hasConfigured
              ? 'text-[#1E293B] font-medium hover:bg-[#F1F5F9]'
              : 'text-[#94A3B8] hover:bg-[#F1F5F9]'
          : hasDirectConfigured
            ? 'text-[#0F172A] font-medium hover:bg-[#F1F5F9]'
            : 'text-[#334155] hover:bg-[#F1F5F9]';

      const iconCls =
        hasConfigured || isSelected || isExpanded
          ? 'h-3.5 w-3.5 shrink-0 text-[#0066CC]'
          : configuredMode
            ? 'h-3.5 w-3.5 shrink-0 text-[#CBD5E1]'
            : 'h-3.5 w-3.5 shrink-0 text-[#64748B]';

      return (
        <div key={expandId}>
          <div
            className={`group flex items-center gap-1 pr-2 rounded-md text-xs transition-colors ${rowCls}`}
            style={{ paddingLeft: `${depth * 12 + 12}px` }}
          >
            {hasChildren ? (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  toggleExpand(expandId);
                }}
                className={`p-1 hover:text-[#0F172A] cursor-pointer shrink-0 ${
                  configuredMode && !hasConfigured ? 'text-[#CBD5E1]' : 'text-[#64748B]'
                }`}
                aria-label={isExpanded ? `Collapse ${node.displayName}` : `Expand ${node.displayName}`}
              >
                {isExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
              </button>
            ) : (
              <span className="w-[22px] shrink-0" />
            )}
            <button
              type="button"
              onClick={() => {
                setSelectedNode({ kind: 'admx_category', scope, categoryId: node.id });
                setRawEditorOpen(false);
                if (hasChildren && !isExpanded) toggleExpand(expandId);
              }}
              className="flex flex-1 items-center gap-1.5 py-1.5 min-w-0 text-left cursor-pointer"
            >
              {isSelected || isExpanded ? (
                <FolderOpen className={iconCls} />
              ) : (
                <Folder className={iconCls} />
              )}
              <span className="truncate flex-1">{node.displayName}</span>
              {hasConfigured ? (
                <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3] shrink-0">
                  {node.configuredCount}
                </span>
              ) : null}
            </button>
          </div>
          {hasChildren && isExpanded ? renderCategoryNodes(scope, node.children, depth + 1) : null}
        </div>
      );
    });
  };

  const renderElementControl = (el: AdmxElement, disabled: boolean) => {
    const val = draftElementValues[el.id];
    const err = elementErrors[el.id];

    if (el.kind === 'boolean') {
      return (
        <div key={el.id} className="space-y-1">
          <label className={`flex items-start gap-2.5 text-xs ${disabled ? 'text-[#94A3B8]' : 'text-[#0F172A] cursor-pointer'}`}>
            <input
              type="checkbox"
              checked={Boolean(val)}
              disabled={disabled}
              onChange={(e) => handleElementChange(el.id, e.target.checked)}
              className="mt-0.5"
            />
            <span>{el.label}</span>
          </label>
          {err ? <p className="text-xs text-[#B91C1C] pl-6">{err}</p> : null}
        </div>
      );
    }

    if (el.kind === 'decimal' || el.kind === 'longDecimal') {
      const hintParts: string[] = [];
      if (el.minValue !== undefined && el.maxValue !== undefined) {
        hintParts.push(`Range: ${el.minValue}–${el.maxValue}`);
      } else if (el.minValue !== undefined) {
        hintParts.push(`Min: ${el.minValue}`);
      } else if (el.maxValue !== undefined) {
        hintParts.push(`Max: ${el.maxValue}`);
      }
      if (el.storeAsText) hintParts.push('Stored as text');
      return (
        <Field key={el.id} label={el.label} required={el.required} hint={hintParts.join(' · ') || undefined} error={err}>
          <input
            type="number"
            min={el.minValue}
            max={el.maxValue}
            step={el.spinStep || 1}
            disabled={disabled}
            value={String(val ?? '')}
            onChange={(e) => handleElementChange(el.id, e.target.value)}
            className={`${monoInputCls} min-h-[34px] py-1.5 text-xs tabular-nums disabled:bg-[#F8FAFC] disabled:text-[#94A3B8]`}
          />
        </Field>
      );
    }

    if (el.kind === 'text') {
      return (
        <Field
          key={el.id}
          label={el.label}
          required={el.required}
          hint={el.maxLength ? `Max ${el.maxLength} characters` : undefined}
          error={err}
        >
          <input
            type="text"
            maxLength={el.maxLength}
            disabled={disabled}
            value={String(val ?? '')}
            onChange={(e) => handleElementChange(el.id, e.target.value)}
            className={`${inputCls} min-h-[34px] py-1.5 text-xs disabled:bg-[#F8FAFC] disabled:text-[#94A3B8]`}
          />
        </Field>
      );
    }

    if (el.kind === 'multiText') {
      const linesText = Array.isArray(val) ? (val as string[]).join('\n') : String(val ?? '');
      return (
        <Field key={el.id} label={el.label} required={el.required} hint="One entry per line (REG_MULTI_SZ)" error={err}>
          <textarea
            rows={4}
            disabled={disabled}
            value={linesText}
            onChange={(e) => handleElementChange(el.id, e.target.value.split(/\r?\n/))}
            className={`${monoInputCls} py-1.5 text-xs disabled:bg-[#F8FAFC] disabled:text-[#94A3B8]`}
          />
        </Field>
      );
    }

    if (el.kind === 'enum') {
      const idx = typeof val === 'number' ? val : Number(val ?? el.defaultIndex ?? 0);
      return (
        <Field key={el.id} label={el.label} required={el.required} error={err}>
          <select
            disabled={disabled}
            value={Number.isFinite(idx) ? idx : 0}
            onChange={(e) => handleElementChange(el.id, Number(e.target.value))}
            className={`${inputCls} min-h-[34px] py-1.5 text-xs disabled:bg-[#F8FAFC] disabled:text-[#94A3B8]`}
          >
            {el.items.map((opt, i) => (
              <option key={`${el.id}-${i}`} value={i}>
                {opt.displayName}
              </option>
            ))}
          </select>
        </Field>
      );
    }

    // List element
    const rows: AdmxListElementRow[] = Array.isArray(val) ? (val as AdmxListElementRow[]) : [];
    const updateRow = (index: number, patch: Partial<AdmxListElementRow>) => {
      const next = rows.map((r, i) => (i === index ? { ...r, ...patch } : r));
      handleElementChange(el.id, next);
    };
    const addRow = () => {
      handleElementChange(el.id, [...rows, { key: '', value: '' }]);
    };
    const removeRow = (index: number) => {
      handleElementChange(el.id, rows.filter((_, i) => i !== index));
    };

    return (
      <div key={el.id} className="space-y-2">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[13px] font-medium text-[#0F172A]">
            {el.label}
            {el.required ? <span className="text-[#B91C1C] ml-0.5">*</span> : null}
          </span>
          {!disabled ? (
            <Button variant="secondary" size="sm" onClick={addRow}>
              <Plus className="h-3.5 w-3.5" />
              Add item
            </Button>
          ) : null}
        </div>
        {rows.length === 0 ? (
          <p className="text-xs text-[#64748B] rounded border border-dashed border-[#CBD5E1] bg-[#F9FAFB] px-3 py-2.5">
            No list items defined.
          </p>
        ) : (
          <div className="space-y-1.5">
            {rows.map((row, idx) => (
              <div key={`${el.id}-row-${idx}`} className="flex items-center gap-2">
                {el.explicitValue ? (
                  <input
                    type="text"
                    placeholder="Value name"
                    disabled={disabled}
                    value={row.key}
                    onChange={(e) => updateRow(idx, { key: e.target.value })}
                    className={`${monoInputCls} min-h-[34px] py-1 text-xs flex-1 disabled:bg-[#F8FAFC]`}
                  />
                ) : (
                  <span className="font-mono text-[11px] text-[#64748B] w-14 shrink-0 text-right tabular-nums">
                    {el.valuePrefix ? `${el.valuePrefix}${idx + 1}` : `#${idx + 1}`}
                  </span>
                )}
                <input
                  type="text"
                  placeholder="Value data"
                  disabled={disabled}
                  value={row.value}
                  onChange={(e) => updateRow(idx, { value: e.target.value })}
                  className={`${monoInputCls} min-h-[34px] py-1 text-xs flex-[2] disabled:bg-[#F8FAFC]`}
                />
                {!disabled ? (
                  <button
                    type="button"
                    onClick={() => removeRow(idx)}
                    className="p-1.5 text-[#B91C1C] hover:bg-[#FEF2F2] rounded cursor-pointer shrink-0"
                    title="Remove item"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                ) : null}
              </div>
            ))}
          </div>
        )}
        {err ? <p className="text-xs text-[#B91C1C]">{err}</p> : null}
      </div>
    );
  };

  const renderPolicyEditorWorkspace = () => {
    const isGlobalSearch = Boolean(search.trim());
    const headingText = isGlobalSearch
      ? `Search results for "${search.trim()}"`
      : selectedNode.kind === 'admx_category'
        ? buildCategoryPath(
            selectedNode.categoryId,
            selectedNode.scope === 'computer' ? computerTree.nodeMap : userTree.nodeMap
          )
        : selectedNode.kind === 'admx_root'
          ? `${selectedNode.scope === 'computer' ? 'Computer' : 'User'} Configuration / Policies / Administrative Templates`
          : 'Administrative Templates';

    const loading = loadingCatalog || loadingSettings;
    const hasTemplates = (catalog?.policies.length || 0) > 0;

    if (!loading && !hasTemplates) {
      return (
        <div className="p-8 text-center space-y-3">
          <Folder className="h-8 w-8 mx-auto text-[#94A3B8]" />
          <h3 className="text-sm font-semibold text-[#0F172A]">No ADMX policy templates installed</h3>
          <p className="text-xs text-[#64748B] max-w-md mx-auto">
            Import Windows or custom ADMX/ADML template files into your SYSVOL PolicyDefinitions central store to browse and configure policies here.
          </p>
          <div className="flex items-center justify-center gap-2 pt-1">
            {onOpenPolicyDefs ? (
              <Button variant="primary" size="sm" onClick={onOpenPolicyDefs}>
                Import ADMX Templates
              </Button>
            ) : null}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setSelectedNode({ kind: 'custom_registry', scope: 'computer' })}
            >
              Open Custom Registry
            </Button>
          </div>
        </div>
      );
    }

    const previewTargetState =
      draftPolicyState === 'custom' ? 'not_configured' : draftPolicyState;
    const previewWrites = activePolicy
      ? previewPolicyWrites(activePolicy.policy, previewTargetState, draftElementValues)
      : [];
    const optionsDisabled = !canManage || draftPolicyState !== 'enabled';

    return (
      <div className="flex flex-col h-full min-h-[620px]">
        {/* List toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#E2E8F0] bg-[#F9FAFB] px-4 py-2.5">
          <div className="min-w-0 flex items-center gap-2 text-xs text-[#475569]">
            <span className="font-medium text-[#0F172A] truncate">{headingText}</span>
            <span className="text-[#94A3B8]">·</span>
            <span className="font-mono tabular-nums text-[#64748B] shrink-0">
              {listedPolicies.length} {listedPolicies.length === 1 ? 'setting' : 'settings'}
            </span>
          </div>
          <div className="inline-flex items-center rounded-md border border-[#E2E8F0] bg-white p-0.5 text-[11px]">
            {(
              [
                { id: 'all', label: 'All' },
                { id: 'configured', label: 'Configured' },
                { id: 'enabled', label: 'Enabled' },
                { id: 'disabled', label: 'Disabled' },
              ] as const
            ).map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => handleFilterChange(f.id)}
                className={`px-2.5 py-1 rounded font-medium cursor-pointer whitespace-nowrap ${
                  stateFilter === f.id
                    ? 'bg-[#0066CC] text-white'
                    : 'text-[#475569] hover:text-[#0F172A]'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>

        {/* Policy List */}
        <div
          ref={listRef}
          tabIndex={0}
          onKeyDown={handleListKeyDown}
          className="h-[250px] overflow-y-auto border-b border-[#E2E8F0] focus:outline-none"
        >
          {loading ? (
            <div className="p-3 space-y-2">
              {[1, 2, 3, 4, 5].map((i) => (
                <div key={i} className="h-8 rounded bg-[#F1F5F9] animate-pulse" />
              ))}
            </div>
          ) : listedPolicies.length === 0 ? (
            <div className="p-8 text-center space-y-3">
              <p className="text-sm font-medium text-[#334155]">No policies match your current view</p>
              <p className="text-xs text-[#64748B]">
                {search.trim() || stateFilter !== 'all'
                  ? stateFilter === 'configured' &&
                    computerTree.totalConfigured === 0 &&
                    userTree.totalConfigured === 0 &&
                    activeSecurityCount === 0 &&
                    computerScripts.length === 0 &&
                    userScripts.length === 0 &&
                    unmappedComputer.length === 0 &&
                    unmappedUser.length === 0
                    ? 'No configured entries were found in Registry.pol, GptTmpl.inf, or Scripts INI files for this GPO.'
                    : 'Adjust your search text or state filter, or jump to another section with configured settings.'
                  : 'Select a subfolder in the left tree to view its settings.'}
              </p>
              {stateFilter === 'configured' &&
              (computerTree.totalConfigured > 0 ||
                userTree.totalConfigured > 0 ||
                activeSecurityCount > 0 ||
                computerScripts.length > 0 ||
                userScripts.length > 0 ||
                unmappedComputer.length > 0 ||
                unmappedUser.length > 0) ? (
                <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                  {computerTree.totalConfigured > 0 ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setSearch('');
                        setSelectedNode({ kind: 'admx_root', scope: 'computer' });
                      }}
                    >
                      Computer ADMX ({computerTree.totalConfigured})
                    </Button>
                  ) : null}
                  {userTree.totalConfigured > 0 ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setSearch('');
                        setSelectedNode({ kind: 'admx_root', scope: 'user' });
                      }}
                    >
                      User ADMX ({userTree.totalConfigured})
                    </Button>
                  ) : null}
                  {computerScripts.length > 0 ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setSearch('');
                        setSelectedNode({ kind: 'scripts', scope: 'computer' });
                      }}
                    >
                      Computer Scripts ({computerScripts.length})
                    </Button>
                  ) : null}
                  {userScripts.length > 0 ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setSearch('');
                        setSelectedNode({ kind: 'scripts', scope: 'user' });
                      }}
                    >
                      User Scripts ({userScripts.length})
                    </Button>
                  ) : null}
                  {activeSecurityCount > 0 ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setSearch('');
                        setSelectedNode({ kind: 'security' });
                      }}
                    >
                      Security Settings ({activeSecurityCount})
                    </Button>
                  ) : null}
                  {unmappedComputer.length > 0 ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setSearch('');
                        setSelectedNode({ kind: 'custom_registry', scope: 'computer' });
                      }}
                    >
                      Computer Custom Registry ({unmappedComputer.length})
                    </Button>
                  ) : null}
                  {unmappedUser.length > 0 ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setSearch('');
                        setSelectedNode({ kind: 'custom_registry', scope: 'user' });
                      }}
                    >
                      User Custom Registry ({unmappedUser.length})
                    </Button>
                  ) : null}
                </div>
              ) : null}
              {(search.trim() || stateFilter !== 'all') ? (
                <div className="pt-1">
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      setSearch('');
                      handleFilterChange('all');
                    }}
                  >
                    Clear Filters
                  </Button>
                </div>
              ) : null}
            </div>
          ) : (
            <table className="w-full text-left border-collapse text-xs">
              <thead className="sticky top-0 bg-[#F9FAFB] border-b border-[#E2E8F0] text-[#64748B] font-semibold">
                <tr>
                  <th className="px-4 py-2">Setting</th>
                  {isGlobalSearch ? <th className="px-3 py-2 w-[180px]">Scope / Path</th> : null}
                  <th className="px-4 py-2 w-[135px] text-right">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9]">
                {listedPolicies.map((item) => {
                  const isSel =
                    selectedPolicyKey?.scope === item.scope &&
                    selectedPolicyKey?.id === item.policy.id;
                  const meta = STATE_LABEL[item.state];
                  return (
                    <tr
                      key={`${item.scope}:${item.policy.id}`}
                      onClick={() => handleSelectPolicy(item)}
                      className={`h-[38px] cursor-pointer transition-colors ${
                        isSel ? 'bg-[#EBF4FF]' : 'hover:bg-[#F8FAFC]'
                      }`}
                    >
                      <td className={`px-4 py-1.5 ${isSel ? 'font-medium text-[#0052A3]' : 'text-[#0F172A]'}`}>
                        {item.policy.displayName}
                      </td>
                      {isGlobalSearch ? (
                        <td className="px-3 py-1.5 text-[#64748B] truncate max-w-[200px]">
                          {item.scope === 'computer' ? 'Computer' : 'User'} / {item.categoryPath}
                        </td>
                      ) : null}
                      <td className={`px-4 py-1.5 text-right whitespace-nowrap ${meta.className}`}>
                        {meta.text}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        {/* Detail & Help split pane */}
        {activePolicy ? (
          <div className="flex-1 grid grid-cols-1 xl:grid-cols-12 min-h-0">
            {/* Left: 3-state editing + dynamic options */}
            <div className="xl:col-span-7 p-5 space-y-5 xl:border-r border-[#E2E8F0] overflow-y-auto">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold text-[#0F172A]">{activePolicy.policy.displayName}</h3>
                  <p className="mt-0.5 text-[11px] text-[#64748B]">
                    {activePolicy.scope === 'computer' ? 'Computer Configuration' : 'User Configuration'}
                    {' · '}
                    <span className="font-mono">{activePolicy.policy.sourceFile}</span>
                  </p>
                </div>
                {canManage && draftPolicyState !== 'not_configured' ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => handlePolicyStateChange('not_configured')}
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    Remove Definition
                  </Button>
                ) : null}
              </div>

              {draftPolicyState === 'custom' ? (
                <NoticeBanner
                  tone="warning"
                  title="Custom / Partial registry state detected"
                >
                  This setting’s registry entries differ from the ADMX template defaults. Select{' '}
                  <strong>Not Configured</strong>, <strong>Enabled</strong>, or <strong>Disabled</strong>{' '}
                  below to normalize it, or edit the raw values under <strong>Custom Registry</strong>.
                </NoticeBanner>
              ) : null}

              {/* 3-State Radio Selector */}
              <div className="flex flex-wrap items-center gap-5 border-y border-[#E2E8F0] py-3">
                {(
                  [
                    { value: 'not_configured', label: 'Not Configured' },
                    { value: 'enabled', label: 'Enabled' },
                    { value: 'disabled', label: 'Disabled' },
                  ] as const
                ).map((opt) => (
                  <label
                    key={opt.value}
                    className={`inline-flex items-center gap-2 text-xs font-medium ${
                      !canManage ? 'text-[#94A3B8]' : 'text-[#0F172A] cursor-pointer'
                    }`}
                  >
                    <input
                      type="radio"
                      name={`policy-state-${activePolicy.policy.id}`}
                      checked={draftPolicyState === opt.value}
                      disabled={!canManage}
                      onChange={() => handlePolicyStateChange(opt.value)}
                    />
                    {opt.label}
                  </label>
                ))}
              </div>

              {/* Options Panel */}
              <div className="space-y-3">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">Options</h4>
                {activePolicy.policy.elements.length === 0 ? (
                  <p className="text-xs text-[#64748B]">
                    No additional options are defined for this policy setting.
                  </p>
                ) : (
                  <div className="space-y-4">
                    {activePolicy.policy.elements.map((el) => renderElementControl(el, optionsDisabled))}
                  </div>
                )}
                {draftPolicyState === 'enabled' && Object.keys(elementErrors).length > 0 ? (
                  <p className="text-xs text-[#B91C1C]">
                    Fix the highlighted option errors above to apply this policy definition.
                  </p>
                ) : null}
              </div>
            </div>

            {/* Right: Help, Supported On & Registry Preview */}
            <div className="xl:col-span-5 bg-[#F9FAFB] p-5 space-y-5 overflow-y-auto">
              <div className="space-y-1">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">Supported On</h4>
                <p className="text-xs text-[#0F172A]">
                  {activePolicy.policy.supportedOn || 'Not specified by template'}
                </p>
              </div>

              <div className="space-y-1.5">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">Help</h4>
                {activePolicy.policy.explainText ? (
                  <div className="space-y-2 text-xs leading-relaxed text-[#334155]">
                    {activePolicy.policy.explainText
                      .split(/\n{2,}/)
                      .filter(Boolean)
                      .map((para, i) => (
                        <p key={i}>{para}</p>
                      ))}
                  </div>
                ) : (
                  <p className="text-xs text-[#64748B]">No explanation text provided by this template.</p>
                )}
              </div>

              <div className="space-y-2 border-t border-[#E2E8F0] pt-4">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                  Registry Impact ({draftPolicyState === 'custom' ? 'Unchanged' : STATE_LABEL[draftPolicyState].text})
                </h4>
                {draftPolicyState === 'custom' ? (
                  <p className="text-xs text-[#64748B]">
                    Current custom values are preserved until you choose a template state.
                  </p>
                ) : previewWrites.length === 0 ? (
                  <p className="text-xs text-[#64748B]">No Registry.pol writes.</p>
                ) : (
                  <div className="space-y-2">
                    {previewWrites.map((w, idx) => (
                      <div key={idx} className="rounded border border-[#E2E8F0] bg-white px-3 py-2 text-[11px] font-mono break-all">
                        <p className="text-[#475569]">{w.key}</p>
                        <p className="mt-0.5 text-[#0F172A]">
                          <span className={w.deleteValue ? 'text-[#B91C1C]' : 'font-medium'}>{w.valueName}</span>
                          {' = '}
                          <span className="text-[#0052A3]">{w.data}</span>
                          {' '}
                          <span className="text-[#94A3B8]">({w.type})</span>
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        ) : (
          <div className="flex-1 flex items-center justify-center p-8 text-xs text-[#64748B]">
            Select a policy setting above to inspect its explanation and configure its state.
          </div>
        )}
      </div>
    );
  };

  const renderSecurityWorkspace = (section: SecuritySectionId = 'all') => {
    if (!settings) return null;
    const sp = settings.securityPolicy;
    const showPassword = section === 'all' || section === 'password';
    const showLockout = section === 'all' || section === 'lockout';
    const showKerberos = section === 'all' || section === 'kerberos';
    const heading =
      section === 'password'
        ? 'Account Policies / Password Policy'
        : section === 'lockout'
          ? 'Account Policies / Account Lockout Policy'
          : section === 'kerberos'
            ? 'Account Policies / Kerberos Policy'
            : 'Security Settings (GptTmpl.inf)';
    return (
      <div className="p-5 space-y-5 overflow-y-auto">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-[#0F172A]">{heading}</h2>
            <p className="text-xs text-[#64748B] mt-0.5">
              Password policy, account lockout thresholds, and Kerberos ticket lifetimes stored in GptTmpl.inf.
            </p>
          </div>
          <span className="font-mono text-[11px] text-[#64748B]">
            Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf
          </span>
        </div>

        {settings.extraInfSections.length > 0 ? (
          <NoticeBanner tone="info">
            Additional existing GptTmpl.inf sections will be preserved untouched on save:{' '}
            <span className="font-mono">{settings.extraInfSections.join(', ')}</span>
          </NoticeBanner>
        ) : null}

        {showPassword ? (
        <div className="border-t border-[#E2E8F0] pt-4 space-y-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[#475569]">Password Policy</h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            <Field label="Minimum Password Length" hint="Characters (leave blank = not defined)">
              <input
                type="number"
                min={0}
                max={128}
                disabled={!canManage}
                value={sp.minimumPasswordLength ?? ''}
                onChange={(e) => updateSecurityField('minimumPasswordLength', parseIntInput(e.target.value))}
                placeholder="Not defined"
                className={`${monoInputCls} tabular-nums`}
              />
            </Field>
            <Field label="Password History Size" hint="Passwords remembered (0–24)">
              <input
                type="number"
                min={0}
                max={24}
                disabled={!canManage}
                value={sp.passwordHistorySize ?? ''}
                onChange={(e) => updateSecurityField('passwordHistorySize', parseIntInput(e.target.value))}
                placeholder="Not defined"
                className={`${monoInputCls} tabular-nums`}
              />
            </Field>
            <Field label="Password Complexity">
              <select
                disabled={!canManage}
                value={sp.passwordComplexity === null || sp.passwordComplexity === undefined ? '' : sp.passwordComplexity ? '1' : '0'}
                onChange={(e) => updateSecurityField('passwordComplexity', e.target.value === '' ? null : e.target.value === '1')}
                className={inputCls}
              >
                <option value="">Not defined</option>
                <option value="1">Enabled (require complexity)</option>
                <option value="0">Disabled</option>
              </select>
            </Field>
            <Field label="Maximum Password Age" hint="Days (-1 = never expires)">
              <input
                type="number"
                min={-1}
                max={999}
                disabled={!canManage}
                value={sp.maximumPasswordAge ?? ''}
                onChange={(e) => updateSecurityField('maximumPasswordAge', parseIntInput(e.target.value))}
                placeholder="Not defined"
                className={`${monoInputCls} tabular-nums`}
              />
            </Field>
            <Field label="Minimum Password Age" hint="Days (0 = immediate change)">
              <input
                type="number"
                min={0}
                max={998}
                disabled={!canManage}
                value={sp.minimumPasswordAge ?? ''}
                onChange={(e) => updateSecurityField('minimumPasswordAge', parseIntInput(e.target.value))}
                placeholder="Not defined"
                className={`${monoInputCls} tabular-nums`}
              />
            </Field>
            <Field label="Reversible Encryption">
              <select
                disabled={!canManage}
                value={sp.clearTextPassword === null || sp.clearTextPassword === undefined ? '' : sp.clearTextPassword ? '1' : '0'}
                onChange={(e) => updateSecurityField('clearTextPassword', e.target.value === '' ? null : e.target.value === '1')}
                className={inputCls}
              >
                <option value="">Not defined</option>
                <option value="0">Disabled (recommended)</option>
                <option value="1">Enabled</option>
              </select>
            </Field>
          </div>
        </div>
        ) : null}

        {showLockout ? (
        <div className="border-t border-[#E2E8F0] pt-4 space-y-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[#475569]">Account Lockout Policy</h3>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <Field label="Lockout Threshold" hint="Invalid attempts (0 = off)">
              <input
                type="number"
                min={0}
                max={999}
                disabled={!canManage}
                value={sp.lockoutBadCount ?? ''}
                onChange={(e) => updateSecurityField('lockoutBadCount', parseIntInput(e.target.value))}
                placeholder="Not defined"
                className={`${monoInputCls} tabular-nums`}
              />
            </Field>
            <Field label="Lockout Duration" hint="Minutes (0 = admin unlock)">
              <input
                type="number"
                min={0}
                max={99999}
                disabled={!canManage}
                value={sp.lockoutDuration ?? ''}
                onChange={(e) => updateSecurityField('lockoutDuration', parseIntInput(e.target.value))}
                placeholder="Not defined"
                className={`${monoInputCls} tabular-nums`}
              />
            </Field>
            <Field label="Reset Counter After" hint="Minutes">
              <input
                type="number"
                min={1}
                max={99999}
                disabled={!canManage}
                value={sp.resetLockoutCount ?? ''}
                onChange={(e) => updateSecurityField('resetLockoutCount', parseIntInput(e.target.value))}
                placeholder="Not defined"
                className={`${monoInputCls} tabular-nums`}
              />
            </Field>
          </div>
        </div>
        ) : null}

        {showKerberos ? (
        <div className="border-t border-[#E2E8F0] pt-4 space-y-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-[#475569]">Kerberos Policy</h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            <Field label="Max User Ticket Lifetime" hint="Hours">
              <input
                type="number"
                min={1}
                max={99999}
                disabled={!canManage}
                value={sp.maxTicketAge ?? ''}
                onChange={(e) => updateSecurityField('maxTicketAge', parseIntInput(e.target.value))}
                placeholder="Not defined"
                className={`${monoInputCls} tabular-nums`}
              />
            </Field>
            <Field label="Max Renewal Lifetime" hint="Days">
              <input
                type="number"
                min={1}
                max={99999}
                disabled={!canManage}
                value={sp.maxRenewAge ?? ''}
                onChange={(e) => updateSecurityField('maxRenewAge', parseIntInput(e.target.value))}
                placeholder="Not defined"
                className={`${monoInputCls} tabular-nums`}
              />
            </Field>
            <Field label="Max Service Ticket Lifetime" hint="Minutes">
              <input
                type="number"
                min={1}
                max={99999}
                disabled={!canManage}
                value={sp.maxServiceAge ?? ''}
                onChange={(e) => updateSecurityField('maxServiceAge', parseIntInput(e.target.value))}
                placeholder="Not defined"
                className={`${monoInputCls} tabular-nums`}
              />
            </Field>
            <Field label="Max Clock Skew" hint="Minutes">
              <input
                type="number"
                min={1}
                max={99999}
                disabled={!canManage}
                value={sp.maxClockSkew ?? ''}
                onChange={(e) => updateSecurityField('maxClockSkew', parseIntInput(e.target.value))}
                placeholder="Not defined"
                className={`${monoInputCls} tabular-nums`}
              />
            </Field>
            <Field label="Enforce User Logon Restrictions">
              <select
                disabled={!canManage}
                value={sp.ticketValidateClient === null || sp.ticketValidateClient === undefined ? '' : sp.ticketValidateClient ? '1' : '0'}
                onChange={(e) => updateSecurityField('ticketValidateClient', e.target.value === '' ? null : e.target.value === '1')}
                className={inputCls}
              >
                <option value="">Not defined</option>
                <option value="1">Enabled (recommended)</option>
                <option value="0">Disabled</option>
              </select>
            </Field>
          </div>
        </div>
        ) : null}
      </div>
    );
  };

  const renderCustomRegistryWorkspace = (scope: GpoPolicyScope) => {
    if (!settings) return null;
    const unmapped = scope === 'user' ? unmappedUser : unmappedComputer;
    const allEntries = scope === 'user' ? settings.userPolicies : settings.computerPolicies;
    const rows = showAllRaw ? allEntries : unmapped;
    const unmappedIds = new Set(unmapped.map((u) => u.id));

    return (
      <div className="flex flex-col h-full">
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#E2E8F0] bg-[#F9FAFB] px-4 py-2.5">
          <div className="min-w-0">
            <h2 className="text-xs font-semibold text-[#0F172A]">
              {scope === 'computer' ? 'Computer' : 'User'} Configuration / Custom Registry
            </h2>
            <p className="text-[11px] text-[#64748B]">
              Raw Registry.pol entries not matched to an installed ADMX template definition.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <div className="inline-flex items-center rounded-md border border-[#E2E8F0] bg-white p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setShowAllRaw(false)}
                className={`px-2.5 py-1 rounded font-medium cursor-pointer whitespace-nowrap ${
                  !showAllRaw ? 'bg-[#0066CC] text-white' : 'text-[#475569] hover:text-[#0F172A]'
                }`}
              >
                Unmapped ({unmapped.length})
              </button>
              <button
                type="button"
                onClick={() => setShowAllRaw(true)}
                className={`px-2.5 py-1 rounded font-medium cursor-pointer whitespace-nowrap ${
                  showAllRaw ? 'bg-[#0066CC] text-white' : 'text-[#475569] hover:text-[#0F172A]'
                }`}
              >
                All Raw ({allEntries.length})
              </button>
            </div>
            {canManage ? (
              <Button variant="primary" size="sm" onClick={openRawAdd}>
                <Plus className="h-3.5 w-3.5" />
                Add Entry
              </Button>
            ) : null}
          </div>
        </div>

        <div className="p-4 space-y-4 overflow-y-auto flex-1">
          {rawEditorOpen ? (
            <div className="rounded-md border border-[#CBD5E1] bg-[#F8FAFC] p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-[#0F172A]">
                  {rawEditingId ? 'Edit' : 'Add'} {scope === 'user' ? 'User' : 'Computer'} Registry Value
                </h3>
                <button
                  type="button"
                  onClick={() => setRawEditorOpen(false)}
                  className="p-1 text-[#64748B] hover:text-[#0F172A] cursor-pointer"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              {rawError ? <NoticeBanner tone="error">{rawError}</NoticeBanner> : null}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="sm:col-span-2">
                  <Field label="Registry Key Path" required>
                    <input
                      type="text"
                      value={rawKey}
                      onChange={(e) => setRawKey(e.target.value)}
                      placeholder="SOFTWARE\Policies\Example"
                      className={monoInputCls}
                    />
                  </Field>
                </div>
                <Field label="Value Name" required>
                  <input
                    type="text"
                    value={rawValueName}
                    onChange={(e) => setRawValueName(e.target.value)}
                    placeholder="MySetting"
                    className={monoInputCls}
                  />
                </Field>
                <Field label="Type">
                  <select
                    value={rawType}
                    disabled={rawDelete}
                    onChange={(e) => setRawType(e.target.value as GpoRegistryValueType)}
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
                  checked={rawDelete}
                  onChange={(e) => setRawDelete(e.target.checked)}
                />
                Delete this registry value on clients (<span className="font-mono">**del.</span>)
              </label>
              {!rawDelete ? (
                <Field label={rawType === 'REG_MULTI_SZ' ? 'Data (one value per line)' : 'Value Data'}>
                  {rawType === 'REG_MULTI_SZ' ? (
                    <textarea
                      rows={3}
                      value={rawData}
                      onChange={(e) => setRawData(e.target.value)}
                      className={monoInputCls}
                    />
                  ) : (
                    <input
                      type="text"
                      value={rawData}
                      onChange={(e) => setRawData(e.target.value)}
                      className={monoInputCls}
                    />
                  )}
                </Field>
              ) : null}
              <div className="flex justify-end gap-2">
                <Button variant="secondary" size="sm" onClick={() => setRawEditorOpen(false)}>
                  Cancel
                </Button>
                <Button variant="primary" size="sm" onClick={() => commitRawEntry(scope)}>
                  {rawEditingId ? 'Apply Change' : 'Add Entry'}
                </Button>
              </div>
            </div>
          ) : null}

          {rows.length === 0 ? (
            <div className="rounded-md border border-dashed border-[#CBD5E1] bg-[#F9FAFB] p-8 text-center">
              <p className="text-sm font-medium text-[#334155]">
                {showAllRaw ? `No ${scope} registry entries configured` : 'No unmapped custom registry entries'}
              </p>
              <p className="mt-1 text-xs text-[#64748B]">
                All configured entries are currently managed through Administrative Templates, or you can add a raw value above.
              </p>
            </div>
          ) : (
            <div className="rounded-md border border-[#E2E8F0] overflow-x-auto bg-white">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] text-[#64748B] font-semibold">
                  <tr>
                    <th className="px-3.5 py-2.5">Key Path</th>
                    <th className="px-3 py-2.5">Value</th>
                    <th className="px-3 py-2.5">Type</th>
                    <th className="px-3 py-2.5">Data</th>
                    {showAllRaw ? <th className="px-3 py-2.5">Source</th> : null}
                    {canManage ? <th className="px-3.5 py-2.5 text-right">Actions</th> : null}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {rows.map((entry) => (
                    <tr key={entry.id} className="hover:bg-[#F9FAFB] align-top">
                      <td className="px-3.5 py-2.5 font-mono text-[11px] text-[#334155] break-all">{entry.key}</td>
                      <td className="px-3 py-2.5 font-mono whitespace-nowrap">
                        {entry.deleteValue ? (
                          <span className="text-[#B91C1C]">**del.{entry.valueName}</span>
                        ) : (
                          <span className="text-[#0F172A]">{entry.valueName}</span>
                        )}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[#64748B] whitespace-nowrap">{entry.type}</td>
                      <td className="px-3 py-2.5 font-mono text-[#0F172A] break-all max-w-[200px]">
                        {entry.deleteValue ? (
                          <span className="italic text-[#64748B]">(delete value)</span>
                        ) : entry.data ? (
                          entry.data.replace(/\n/g, ', ')
                        ) : (
                          <span className="text-[#94A3B8]">(empty)</span>
                        )}
                      </td>
                      {showAllRaw ? (
                        <td className="px-3 py-2.5 text-[#64748B] whitespace-nowrap">
                          {unmappedIds.has(entry.id) ? 'Custom' : 'ADMX'}
                        </td>
                      ) : null}
                      {canManage ? (
                        <td className="px-3.5 py-2.5 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            <button
                              type="button"
                              onClick={() => openRawEdit(entry)}
                              className="p-1 text-[#475569] hover:text-[#0052A3] hover:bg-[#EBF4FF] rounded cursor-pointer"
                              title="Edit entry"
                            >
                              <Pencil className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => removeRawEntry(scope, entry.id)}
                              className="p-1 text-[#B91C1C] hover:bg-[#FEF2F2] rounded cursor-pointer"
                              title="Remove entry"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    );
  };

  const renderFolderOverviewWorkspace = (scope: GpoPolicyScope, section: FolderOverviewSection) => {
    const scopeLabel = scope === 'computer' ? 'Computer Configuration' : 'User Configuration';
    const scopeFolder = scope === 'computer' ? 'Machine' : 'User';
    const tree = scope === 'computer' ? computerTree : userTree;
    const unmapped = scope === 'computer' ? unmappedComputer : unmappedUser;
    const scopeScripts = scope === 'computer' ? computerScripts : userScripts;

    const renderReadOnlyFiles = (title: string, subtitle: string, sysvolPath: string, files: string[]) => (
      <div className="p-5 space-y-5 overflow-y-auto flex-1">
        <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[#E2E8F0] pb-4">
          <div>
            <h2 className="text-sm font-semibold text-[#0F172A]">{title}</h2>
            <p className="text-xs text-[#64748B] mt-0.5">{subtitle}</p>
          </div>
          <span className="font-mono text-[11px] text-[#64748B]">{sysvolPath}</span>
        </div>

        {files.length > 0 ? (
          <div className="space-y-3">
            <NoticeBanner tone="info" title={`${files.length} SYSVOL file${files.length === 1 ? '' : 's'} detected`}>
              Direct web editing for this Group Policy area is not yet supported. Existing files remain untouched in SYSVOL and can be edited with Windows RSAT Group Policy Management Editor.
            </NoticeBanner>
            <div className="rounded-md border border-[#E2E8F0] bg-white overflow-hidden">
              <div className="bg-[#F9FAFB] border-b border-[#E2E8F0] px-3.5 py-2 text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                Detected Files
              </div>
              <ul className="divide-y divide-[#F1F5F9] text-xs font-mono text-[#334155]">
                {files.map((f) => (
                  <li key={f} className="px-3.5 py-2 break-all">
                    {sysvolPath}/{f}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        ) : (
          <div className="rounded-md border border-dashed border-[#CBD5E1] bg-[#F9FAFB] p-8 text-center space-y-1.5">
            <p className="text-sm font-medium text-[#334155]">No files configured in {sysvolPath}</p>
            <p className="text-xs text-[#64748B] max-w-md mx-auto">
              This node mirrors the Microsoft Group Policy Management Editor layout. Direct editing for Software Installation and Group Policy Preferences XML is read-only here; use Windows RSAT GPMC if you need to modify these items.
            </p>
          </div>
        )}
      </div>
    );

    if (section === 'software') {
      const files =
        (scope === 'computer' ? sysvolInfo?.machineSoftwareFiles : sysvolInfo?.userSoftwareFiles) || [];
      return renderReadOnlyFiles(
        `${scopeLabel} / Policies / Software Settings`,
        'MSI package deployment metadata (Software Installation).',
        `${scopeFolder}/Applications`,
        files
      );
    }

    if (section === 'pref_windows') {
      const files =
        (scope === 'computer' ? sysvolInfo?.machinePrefWindowsFiles : sysvolInfo?.userPrefWindowsFiles) || [];
      return renderReadOnlyFiles(
        `${scopeLabel} / Preferences / Windows Settings`,
        'Group Policy Preferences XML for Environment, Files, Folders, INI Files, Registry, Shortcuts, and Drive Maps.',
        `${scopeFolder}/Preferences`,
        files
      );
    }

    if (section === 'pref_control_panel') {
      const files =
        (scope === 'computer'
          ? sysvolInfo?.machinePrefControlPanelFiles
          : sysvolInfo?.userPrefControlPanelFiles) || [];
      return renderReadOnlyFiles(
        `${scopeLabel} / Preferences / Control Panel Settings`,
        'Group Policy Preferences XML for Printers, Scheduled Tasks, Local Users & Groups, Services, and Power Options.',
        `${scopeFolder}/Preferences`,
        files
      );
    }

    if (section === 'preferences') {
      const winFiles =
        (scope === 'computer' ? sysvolInfo?.machinePrefWindowsFiles : sysvolInfo?.userPrefWindowsFiles) || [];
      const cpFiles =
        (scope === 'computer'
          ? sysvolInfo?.machinePrefControlPanelFiles
          : sysvolInfo?.userPrefControlPanelFiles) || [];
      return renderReadOnlyFiles(
        `${scopeLabel} / Preferences`,
        'Group Policy Preferences XML items stored under SYSVOL.',
        `${scopeFolder}/Preferences`,
        [...winFiles, ...cpFiles].sort((a, b) => a.localeCompare(b))
      );
    }

    type OverviewRow = { name: string; detail: string; count: number; onOpen: () => void };
    let heading = '';
    let subtitle = '';
    let rows: OverviewRow[] = [];

    if (section === 'policies') {
      heading = `${scopeLabel} / Policies`;
      subtitle = 'Select a policy area below or expand it in the left tree.';
      rows = [
        {
          name: 'Software Settings',
          detail: `${scopeFolder}/Applications (read-only detection)`,
          count: softwareCounts[scope],
          onOpen: () => setSelectedNode({ kind: 'folder_overview', scope, section: 'software' }),
        },
        {
          name: 'Windows Settings',
          detail:
            scope === 'computer'
              ? 'Scripts (Startup/Shutdown) and Security Settings (GptTmpl.inf)'
              : 'Scripts (Logon/Logoff)',
          count: scopeScripts.length + (scope === 'computer' ? activeSecurityCount : 0),
          onOpen: () => {
            setExpandedNodes((prev) => new Set([...prev, `winset:${scope}`]));
            setSelectedNode({ kind: 'folder_overview', scope, section: 'windows_settings' });
          },
        },
        {
          name: 'Administrative Templates',
          detail: `ADMX policy definitions (${tree.totalConfigured} configured) & Custom Registry (${unmapped.length})`,
          count: tree.totalConfigured + unmapped.length,
          onOpen: () => {
            setExpandedNodes((prev) => new Set([...prev, `admx:${scope}`]));
            setSelectedNode({ kind: 'admx_root', scope });
          },
        },
      ];
    } else if (section === 'windows_settings') {
      heading = `${scopeLabel} / Policies / Windows Settings`;
      subtitle =
        scope === 'computer'
          ? 'Manage Startup/Shutdown scripts and Account/Kerberos security policies.'
          : 'Manage Logon/Logoff scripts for users.';
      rows = [
        {
          name: scope === 'computer' ? 'Scripts (Startup/Shutdown)' : 'Scripts (Logon/Logoff)',
          detail: `${scopeFolder}/Scripts/{psscripts.ini, scripts.ini}`,
          count: scopeScripts.length,
          onOpen: () => setSelectedNode({ kind: 'scripts', scope }),
        },
      ];
      if (scope === 'computer') {
        rows.push({
          name: 'Security Settings',
          detail: 'Account Policies (Password, Lockout, Kerberos) in GptTmpl.inf',
          count: activeSecurityCount,
          onOpen: () => {
            setExpandedNodes((prev) => new Set([...prev, 'sec:computer', 'acctpol:computer']));
            setSelectedNode({ kind: 'security', section: 'all' });
          },
        });
      }
    } else {
      heading = `${scopeLabel} / Policies / Windows Settings / Security Settings / Account Policies`;
      subtitle = 'Select an account policy category stored in GptTmpl.inf.';
      rows = [
        {
          name: 'Password Policy',
          detail: 'Minimum length, complexity, history, password age, reversible encryption',
          count: securityCounts.password,
          onOpen: () => setSelectedNode({ kind: 'security', section: 'password' }),
        },
        {
          name: 'Account Lockout Policy',
          detail: 'Lockout threshold, duration, and reset counter',
          count: securityCounts.lockout,
          onOpen: () => setSelectedNode({ kind: 'security', section: 'lockout' }),
        },
        {
          name: 'Kerberos Policy',
          detail: 'Ticket lifetimes, renewal, clock skew, logon restrictions',
          count: securityCounts.kerberos,
          onOpen: () => setSelectedNode({ kind: 'security', section: 'kerberos' }),
        },
      ];
    }

    return (
      <div className="p-5 space-y-4 overflow-y-auto flex-1">
        <div className="border-b border-[#E2E8F0] pb-3">
          <h2 className="text-sm font-semibold text-[#0F172A]">{heading}</h2>
          <p className="text-xs text-[#64748B] mt-0.5">{subtitle}</p>
        </div>
        <div className="rounded-md border border-[#E2E8F0] bg-white overflow-hidden">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] text-[#64748B] font-semibold">
              <tr>
                <th className="px-4 py-2.5">Name</th>
                <th className="px-4 py-2.5">Description</th>
                <th className="px-4 py-2.5 text-right w-[120px]">Configured</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F1F5F9]">
              {rows.map((row) => (
                <tr
                  key={row.name}
                  onClick={row.onOpen}
                  className="hover:bg-[#F8FAFC] cursor-pointer transition-colors"
                >
                  <td className="px-4 py-3 font-medium text-[#0052A3] whitespace-nowrap">{row.name}</td>
                  <td className="px-4 py-3 text-[#475569]">{row.detail}</td>
                  <td className="px-4 py-3 text-right font-mono tabular-nums font-semibold text-[#0F172A]">
                    {row.count > 0 ? row.count : <span className="font-normal text-[#94A3B8]">0</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  };

  return (
    <div className="space-y-4">
      {/* Top Bar / Breadcrumb + Global Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0 space-y-0.5">
          <div className="flex items-center gap-2 text-xs text-[#64748B]">
            <button
              type="button"
              onClick={handleRequestBack}
              className="inline-flex items-center gap-1 font-medium text-[#0052A3] hover:underline cursor-pointer whitespace-nowrap"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Group Policy
            </button>
            <span>/</span>
            <span className="truncate font-semibold text-[#0F172A]">{gpo.displayName}</span>
          </div>
          <p className="text-[11px] text-[#64748B] font-mono tabular-nums truncate">
            {gpo.id} · U {settings?.userVersion ?? gpo.userVersion} / C {settings?.computerVersion ?? gpo.computerVersion}
            {settings ? ` · ${settings.source === 'sysvol' ? 'Live SYSVOL' : 'Simulator'}` : ''}
            {dirty ? ' · Unsaved changes' : ''}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Locale selector / read-only display */}
          <div className="inline-flex items-center gap-1.5 text-xs text-[#475569] pr-1">
            <Globe className="h-3.5 w-3.5 text-[#64748B]" />
            {catalog && catalog.availableLanguages.length > 1 ? (
              <select
                value={selectedLang}
                onChange={(e) => handleLanguageChange(e.target.value)}
                aria-label="ADML template language"
                className="rounded-md border border-[#CBD5E1] bg-white px-2 py-1.5 text-xs text-[#0F172A] focus:border-[#0066CC] focus:outline-none"
              >
                {catalog.availableLanguages.map((lang) => (
                  <option key={lang} value={lang}>
                    {lang}
                  </option>
                ))}
              </select>
            ) : (
              <span className="font-mono text-xs">{selectedLang || 'en-US'}</span>
            )}
          </div>

          <div className="relative w-56 sm:w-64">
            <Search className="h-3.5 w-3.5 text-[#64748B] absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search policies, help, keys..."
              className={`${inputCls} min-h-[34px] pl-8 pr-7 py-1.5 text-xs`}
            />
            {search ? (
              <button
                type="button"
                onClick={() => setSearch('')}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[#94A3B8] hover:text-[#475569] cursor-pointer"
                aria-label="Clear search"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            ) : null}
          </div>

          {canManage ? (
            <>
              <Button variant="secondary" size="sm" onClick={handleDiscard} disabled={!dirty || saving}>
                Discard
              </Button>
              <Button variant="primary" size="sm" onClick={handleSave} disabled={!dirty || saving || loadingSettings}>
                <Save className="h-3.5 w-3.5" />
                {saving ? 'Saving...' : 'Save Changes'}
              </Button>
            </>
          ) : null}
        </div>
      </div>

      {error ? (
        <NoticeBanner tone="error" onDismiss={() => setError(null)}>
          {error}
        </NoticeBanner>
      ) : null}

      {catalog && catalog.warnings.length > 0 && !warningsDismissed ? (
        <NoticeBanner
          tone="warning"
          title={`${catalog.warnings.length} template warning${catalog.warnings.length === 1 ? '' : 's'}`}
          onDismiss={() => setWarningsDismissed(true)}
        >
          <ul className="list-disc pl-4 space-y-0.5 text-xs">
            {catalog.warnings.slice(0, 5).map((w, i) => (
              <li key={i}>{w}</li>
            ))}
            {catalog.warnings.length > 5 ? <li>...and {catalog.warnings.length - 5} more.</li> : null}
          </ul>
        </NoticeBanner>
      ) : null}

      {/* Dual-Pane Editor Frame */}
      <div className="grid grid-cols-1 lg:grid-cols-[300px_minmax(0,1fr)] rounded-lg border border-[#E2E8F0] bg-white overflow-hidden min-h-[620px]">
        {/* Left Pane: Microsoft GPME-style Unified Tree */}
        <aside className="border-b lg:border-b-0 lg:border-r border-[#E2E8F0] bg-[#F9FAFB] flex flex-col max-h-[360px] lg:max-h-[calc(100vh-200px)]">
          <div className="flex items-center justify-between gap-2 px-3 py-2 border-b border-[#E2E8F0]">
            <span className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
              Policy Tree
            </span>
            <div className="inline-flex items-center rounded border border-[#E2E8F0] bg-white p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => handleFilterChange('all')}
                className={`px-2 py-0.5 rounded font-medium cursor-pointer whitespace-nowrap ${
                  !configuredMode ? 'bg-[#0066CC] text-white' : 'text-[#475569] hover:text-[#0F172A]'
                }`}
              >
                All
              </button>
              <button
                type="button"
                onClick={() => handleFilterChange('configured')}
                className={`px-2 py-0.5 rounded font-medium cursor-pointer whitespace-nowrap ${
                  configuredMode ? 'bg-[#0066CC] text-white' : 'text-[#475569] hover:text-[#0F172A]'
                }`}
              >
                Configured
              </button>
            </div>
          </div>

          <div className="p-2 overflow-y-auto flex-1 space-y-1">
          {(['computer', 'user'] as const).map((scope) => {
            const isExpanded = expandedNodes.has(`scope:${scope}`);
            const policiesExpanded = expandedNodes.has(`policies:${scope}`);
            const winsetExpanded = expandedNodes.has(`winset:${scope}`);
            const secExpanded = expandedNodes.has(`sec:${scope}`);
            const acctPolExpanded = expandedNodes.has(`acctpol:${scope}`);
            const admxExpanded = expandedNodes.has(`admx:${scope}`);
            const prefsExpanded = expandedNodes.has(`prefs:${scope}`);

            const tree = scope === 'computer' ? computerTree : userTree;
            const unmapped = scope === 'computer' ? unmappedComputer : unmappedUser;
            const scopeScripts = scope === 'computer' ? computerScripts : userScripts;
            const scopeSoftware = softwareCounts[scope];
            const scopePrefs = prefCounts[scope];
            const winSetCount = scopeScripts.length + (scope === 'computer' ? activeSecurityCount : 0);
            const admxTotalCount = tree.totalConfigured + unmapped.length;
            const policiesTotalCount = scopeSoftware + winSetCount + admxTotalCount;
            const scopeConfiguredTotal = policiesTotalCount + scopePrefs.total;

            const isFolderSel = (section: FolderOverviewSection) =>
              selectedNode.kind === 'folder_overview' &&
              selectedNode.scope === scope &&
              selectedNode.section === section;

            const treeRowClass = (selected: boolean, count: number, highlightDirect = false) =>
              selected
                ? 'bg-[#EBF4FF] text-[#0052A3] font-semibold'
                : configuredMode
                  ? count > 0
                    ? highlightDirect
                      ? 'bg-[#F0F7FF] text-[#0F172A] font-semibold hover:bg-[#EBF4FF]'
                      : 'text-[#1E293B] font-medium hover:bg-[#F1F5F9]'
                    : 'text-[#94A3B8] hover:bg-[#F1F5F9]'
                  : 'text-[#334155] hover:bg-[#F1F5F9]';

            const treeIconClass = (selected: boolean, count: number, accent = '#0066CC') =>
              selected || count > 0
                ? accent === '#0066CC'
                  ? 'h-3.5 w-3.5 shrink-0 text-[#0066CC]'
                  : 'h-3.5 w-3.5 shrink-0 text-[#475569]'
                : configuredMode
                  ? 'h-3.5 w-3.5 shrink-0 text-[#CBD5E1]'
                  : 'h-3.5 w-3.5 shrink-0 text-[#64748B]';

            const chevronClass = (count: number) =>
              `p-1 hover:text-[#0F172A] cursor-pointer shrink-0 ${
                configuredMode && count === 0 ? 'text-[#CBD5E1]' : 'text-[#64748B]'
              }`;

            return (
              <div key={scope} className="space-y-0.5">
                {/* Root: Computer Configuration / User Configuration */}
                <button
                  type="button"
                  onClick={() => toggleExpand(`scope:${scope}`)}
                  className={`w-full flex items-center gap-1.5 px-2 py-1.5 rounded-md text-xs font-semibold hover:bg-[#F1F5F9] cursor-pointer text-left transition-colors ${
                    configuredMode && scopeConfiguredTotal === 0 ? 'text-[#94A3B8]' : 'text-[#0F172A]'
                  }`}
                >
                  {isExpanded ? (
                    <ChevronDown className={`h-3.5 w-3.5 shrink-0 ${configuredMode && scopeConfiguredTotal === 0 ? 'text-[#CBD5E1]' : 'text-[#64748B]'}`} />
                  ) : (
                    <ChevronRight className={`h-3.5 w-3.5 shrink-0 ${configuredMode && scopeConfiguredTotal === 0 ? 'text-[#CBD5E1]' : 'text-[#64748B]'}`} />
                  )}
                  {scope === 'computer' ? (
                    <Monitor className={`h-3.5 w-3.5 shrink-0 ${configuredMode && scopeConfiguredTotal === 0 ? 'text-[#CBD5E1]' : 'text-[#0066CC]'}`} />
                  ) : (
                    <User className={`h-3.5 w-3.5 shrink-0 ${configuredMode && scopeConfiguredTotal === 0 ? 'text-[#CBD5E1]' : 'text-[#0066CC]'}`} />
                  )}
                  <span className="flex-1 truncate">
                    {scope === 'computer' ? 'Computer Configuration' : 'User Configuration'}
                  </span>
                  {scopeConfiguredTotal > 0 ? (
                    <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3] shrink-0">
                      {scopeConfiguredTotal}
                    </span>
                  ) : null}
                </button>

                {isExpanded ? (
                  <div className="space-y-0.5">
                    {/* Policies folder */}
                    <div>
                      <div
                        className={`flex items-center gap-0.5 pr-2 rounded-md text-xs transition-colors ${treeRowClass(
                          isFolderSel('policies'),
                          policiesTotalCount
                        )}`}
                        style={{ paddingLeft: '14px' }}
                      >
                        <button
                          type="button"
                          onClick={() => toggleExpand(`policies:${scope}`)}
                          className={chevronClass(policiesTotalCount)}
                          aria-label={policiesExpanded ? 'Collapse Policies' : 'Expand Policies'}
                        >
                          {policiesExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedNode({ kind: 'folder_overview', scope, section: 'policies' });
                            setRawEditorOpen(false);
                            setScriptEditorOpen(false);
                          }}
                          className="flex flex-1 items-center gap-1.5 py-1.5 min-w-0 text-left cursor-pointer"
                        >
                          {policiesExpanded ? (
                            <FolderOpen className={treeIconClass(isFolderSel('policies'), policiesTotalCount)} />
                          ) : (
                            <Folder className={treeIconClass(isFolderSel('policies'), policiesTotalCount)} />
                          )}
                          <span className="flex-1 truncate">Policies</span>
                          {policiesTotalCount > 0 ? (
                            <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3] shrink-0">
                              {policiesTotalCount}
                            </span>
                          ) : null}
                        </button>
                      </div>

                      {policiesExpanded ? (
                        <div className="space-y-0.5 mt-0.5">
                          {/* Policies -> Software Settings */}
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedNode({ kind: 'folder_overview', scope, section: 'software' });
                              setRawEditorOpen(false);
                              setScriptEditorOpen(false);
                            }}
                            className={`w-full flex items-center gap-1.5 pl-12 pr-2 py-1.5 rounded-md text-xs cursor-pointer text-left transition-colors ${treeRowClass(
                              isFolderSel('software'),
                              scopeSoftware,
                              true
                            )}`}
                          >
                            <Package className={treeIconClass(isFolderSel('software'), scopeSoftware, '#475569')} />
                            <span className="flex-1 truncate">Software Settings</span>
                            {scopeSoftware > 0 ? (
                              <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3]">
                                {scopeSoftware}
                              </span>
                            ) : null}
                          </button>

                          {/* Policies -> Windows Settings */}
                          <div>
                            <div
                              className={`flex items-center gap-0.5 pr-2 rounded-md text-xs transition-colors ${treeRowClass(
                                isFolderSel('windows_settings'),
                                winSetCount
                              )}`}
                              style={{ paddingLeft: '26px' }}
                            >
                              <button
                                type="button"
                                onClick={() => toggleExpand(`winset:${scope}`)}
                                className={chevronClass(winSetCount)}
                                aria-label={winsetExpanded ? 'Collapse Windows Settings' : 'Expand Windows Settings'}
                              >
                                {winsetExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedNode({ kind: 'folder_overview', scope, section: 'windows_settings' });
                                  setRawEditorOpen(false);
                                  setScriptEditorOpen(false);
                                }}
                                className="flex flex-1 items-center gap-1.5 py-1.5 min-w-0 text-left cursor-pointer"
                              >
                                {winsetExpanded ? (
                                  <FolderOpen className={treeIconClass(isFolderSel('windows_settings'), winSetCount)} />
                                ) : (
                                  <Folder className={treeIconClass(isFolderSel('windows_settings'), winSetCount)} />
                                )}
                                <span className="flex-1 truncate">Windows Settings</span>
                                {winSetCount > 0 ? (
                                  <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3] shrink-0">
                                    {winSetCount}
                                  </span>
                                ) : null}
                              </button>
                            </div>

                            {winsetExpanded ? (
                              <div className="space-y-0.5 mt-0.5">
                                {/* Scripts (Startup/Shutdown or Logon/Logoff) */}
                                <button
                                  type="button"
                                  onClick={() => {
                                    setSelectedNode({ kind: 'scripts', scope });
                                    setRawEditorOpen(false);
                                    setScriptEditorOpen(false);
                                  }}
                                  className={`w-full flex items-center gap-1.5 pl-14 pr-2 py-1.5 rounded-md text-xs cursor-pointer text-left transition-colors ${treeRowClass(
                                    selectedNode.kind === 'scripts' && selectedNode.scope === scope,
                                    scopeScripts.length,
                                    true
                                  )}`}
                                >
                                  <Terminal
                                    className={treeIconClass(
                                      selectedNode.kind === 'scripts' && selectedNode.scope === scope,
                                      scopeScripts.length
                                    )}
                                  />
                                  <span className="flex-1 truncate">
                                    {scope === 'computer' ? 'Scripts (Startup/Shutdown)' : 'Scripts (Logon/Logoff)'}
                                  </span>
                                  {scopeScripts.length > 0 ? (
                                    <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3]">
                                      {scopeScripts.length}
                                    </span>
                                  ) : null}
                                </button>

                                {/* Computer -> Security Settings -> Account Policies */}
                                {scope === 'computer' ? (
                                  <div>
                                    <div
                                      className={`flex items-center gap-0.5 pr-2 rounded-md text-xs transition-colors ${treeRowClass(
                                        selectedNode.kind === 'security' && (!selectedNode.section || selectedNode.section === 'all'),
                                        activeSecurityCount
                                      )}`}
                                      style={{ paddingLeft: '36px' }}
                                    >
                                      <button
                                        type="button"
                                        onClick={() => toggleExpand('sec:computer')}
                                        className={chevronClass(activeSecurityCount)}
                                        aria-label={secExpanded ? 'Collapse Security Settings' : 'Expand Security Settings'}
                                      >
                                        {secExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setSelectedNode({ kind: 'security', section: 'all' });
                                          setRawEditorOpen(false);
                                          setScriptEditorOpen(false);
                                        }}
                                        className="flex flex-1 items-center gap-1.5 py-1.5 min-w-0 text-left cursor-pointer"
                                      >
                                        <ShieldCheck
                                          className={treeIconClass(
                                            selectedNode.kind === 'security',
                                            activeSecurityCount
                                          )}
                                        />
                                        <span className="flex-1 truncate">Security Settings</span>
                                        {activeSecurityCount > 0 ? (
                                          <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3] shrink-0">
                                            {activeSecurityCount}
                                          </span>
                                        ) : null}
                                      </button>
                                    </div>

                                    {secExpanded ? (
                                      <div className="space-y-0.5 mt-0.5">
                                        <div
                                          className={`flex items-center gap-0.5 pr-2 rounded-md text-xs transition-colors ${treeRowClass(
                                            isFolderSel('account_policies'),
                                            activeSecurityCount
                                          )}`}
                                          style={{ paddingLeft: '48px' }}
                                        >
                                          <button
                                            type="button"
                                            onClick={() => toggleExpand('acctpol:computer')}
                                            className={chevronClass(activeSecurityCount)}
                                            aria-label={acctPolExpanded ? 'Collapse Account Policies' : 'Expand Account Policies'}
                                          >
                                            {acctPolExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                                          </button>
                                          <button
                                            type="button"
                                            onClick={() => {
                                              setSelectedNode({ kind: 'folder_overview', scope: 'computer', section: 'account_policies' });
                                              setRawEditorOpen(false);
                                              setScriptEditorOpen(false);
                                            }}
                                            className="flex flex-1 items-center gap-1.5 py-1.5 min-w-0 text-left cursor-pointer"
                                          >
                                            {acctPolExpanded ? (
                                              <FolderOpen className={treeIconClass(isFolderSel('account_policies'), activeSecurityCount)} />
                                            ) : (
                                              <Folder className={treeIconClass(isFolderSel('account_policies'), activeSecurityCount)} />
                                            )}
                                            <span className="flex-1 truncate">Account Policies</span>
                                            {activeSecurityCount > 0 ? (
                                              <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3] shrink-0">
                                                {activeSecurityCount}
                                              </span>
                                            ) : null}
                                          </button>
                                        </div>

                                        {acctPolExpanded ? (
                                          <div className="space-y-0.5 mt-0.5">
                                            {(
                                              [
                                                { id: 'password', label: 'Password Policy', count: securityCounts.password },
                                                { id: 'lockout', label: 'Account Lockout Policy', count: securityCounts.lockout },
                                                { id: 'kerberos', label: 'Kerberos Policy', count: securityCounts.kerberos },
                                              ] as const
                                            ).map((sub) => {
                                              const isSel = selectedNode.kind === 'security' && selectedNode.section === sub.id;
                                              return (
                                                <button
                                                  key={sub.id}
                                                  type="button"
                                                  onClick={() => {
                                                    setSelectedNode({ kind: 'security', section: sub.id });
                                                    setRawEditorOpen(false);
                                                    setScriptEditorOpen(false);
                                                  }}
                                                  className={`w-full flex items-center gap-1.5 pl-[72px] pr-2 py-1.5 rounded-md text-xs cursor-pointer text-left transition-colors ${treeRowClass(
                                                    isSel,
                                                    sub.count,
                                                    true
                                                  )}`}
                                                >
                                                  <ShieldCheck className={treeIconClass(isSel, sub.count)} />
                                                  <span className="flex-1 truncate">{sub.label}</span>
                                                  {sub.count > 0 ? (
                                                    <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3]">
                                                      {sub.count}
                                                    </span>
                                                  ) : null}
                                                </button>
                                              );
                                            })}
                                          </div>
                                        ) : null}
                                      </div>
                                    ) : null}
                                  </div>
                                ) : null}
                              </div>
                            ) : null}
                          </div>

                          {/* Policies -> Administrative Templates */}
                          <div>
                            <div
                              className={`flex items-center gap-0.5 pr-2 rounded-md text-xs transition-colors ${treeRowClass(
                                selectedNode.kind === 'admx_root' && selectedNode.scope === scope,
                                admxTotalCount
                              )}`}
                              style={{ paddingLeft: '26px' }}
                            >
                              <button
                                type="button"
                                onClick={() => toggleExpand(`admx:${scope}`)}
                                className={chevronClass(admxTotalCount)}
                                aria-label={admxExpanded ? 'Collapse Administrative Templates' : 'Expand Administrative Templates'}
                              >
                                {admxExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedNode({ kind: 'admx_root', scope });
                                  setRawEditorOpen(false);
                                  setScriptEditorOpen(false);
                                }}
                                className="flex flex-1 items-center gap-1.5 py-1.5 min-w-0 text-left cursor-pointer"
                              >
                                {admxExpanded ? (
                                  <FolderOpen
                                    className={treeIconClass(
                                      selectedNode.kind === 'admx_root' && selectedNode.scope === scope,
                                      admxTotalCount
                                    )}
                                  />
                                ) : (
                                  <Folder
                                    className={treeIconClass(
                                      selectedNode.kind === 'admx_root' && selectedNode.scope === scope,
                                      admxTotalCount
                                    )}
                                  />
                                )}
                                <span className="flex-1 truncate">Administrative Templates</span>
                                {admxTotalCount > 0 ? (
                                  <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3] shrink-0">
                                    {admxTotalCount}
                                  </span>
                                ) : null}
                              </button>
                            </div>
                            {admxExpanded ? (
                              <div className="space-y-0.5 mt-0.5">
                                {renderCategoryNodes(scope, tree.roots, 2)}
                                {/* Unmapped / raw Registry.pol entries under Administrative Templates */}
                                <button
                                  type="button"
                                  onClick={() => {
                                    setSelectedNode({ kind: 'custom_registry', scope });
                                    setRawEditorOpen(false);
                                    setScriptEditorOpen(false);
                                  }}
                                  className={`w-full flex items-center gap-1.5 pl-[56px] pr-2 py-1.5 rounded-md text-xs cursor-pointer text-left transition-colors ${treeRowClass(
                                    selectedNode.kind === 'custom_registry' && selectedNode.scope === scope,
                                    unmapped.length,
                                    true
                                  )}`}
                                >
                                  <Database
                                    className={treeIconClass(
                                      selectedNode.kind === 'custom_registry' && selectedNode.scope === scope,
                                      unmapped.length
                                    )}
                                  />
                                  <span className="flex-1 truncate">Custom Registry</span>
                                  {unmapped.length > 0 ? (
                                    <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3]">
                                      {unmapped.length}
                                    </span>
                                  ) : null}
                                </button>
                              </div>
                            ) : null}
                          </div>
                        </div>
                      ) : null}
                    </div>

                    {/* Preferences folder */}
                    <div>
                      <div
                        className={`flex items-center gap-0.5 pr-2 rounded-md text-xs transition-colors ${treeRowClass(
                          isFolderSel('preferences'),
                          scopePrefs.total
                        )}`}
                        style={{ paddingLeft: '14px' }}
                      >
                        <button
                          type="button"
                          onClick={() => toggleExpand(`prefs:${scope}`)}
                          className={chevronClass(scopePrefs.total)}
                          aria-label={prefsExpanded ? 'Collapse Preferences' : 'Expand Preferences'}
                        >
                          {prefsExpanded ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedNode({ kind: 'folder_overview', scope, section: 'preferences' });
                            setRawEditorOpen(false);
                            setScriptEditorOpen(false);
                          }}
                          className="flex flex-1 items-center gap-1.5 py-1.5 min-w-0 text-left cursor-pointer"
                        >
                          {prefsExpanded ? (
                            <FolderOpen className={treeIconClass(isFolderSel('preferences'), scopePrefs.total, '#475569')} />
                          ) : (
                            <Folder className={treeIconClass(isFolderSel('preferences'), scopePrefs.total, '#475569')} />
                          )}
                          <span className="flex-1 truncate">Preferences</span>
                          {scopePrefs.total > 0 ? (
                            <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3] shrink-0">
                              {scopePrefs.total}
                            </span>
                          ) : null}
                        </button>
                      </div>

                      {prefsExpanded ? (
                        <div className="space-y-0.5 mt-0.5">
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedNode({ kind: 'folder_overview', scope, section: 'pref_windows' });
                              setRawEditorOpen(false);
                              setScriptEditorOpen(false);
                            }}
                            className={`w-full flex items-center gap-1.5 pl-12 pr-2 py-1.5 rounded-md text-xs cursor-pointer text-left transition-colors ${treeRowClass(
                              isFolderSel('pref_windows'),
                              scopePrefs.windows,
                              true
                            )}`}
                          >
                            <Folder className={treeIconClass(isFolderSel('pref_windows'), scopePrefs.windows, '#475569')} />
                            <span className="flex-1 truncate">Windows Settings</span>
                            {scopePrefs.windows > 0 ? (
                              <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3]">
                                {scopePrefs.windows}
                              </span>
                            ) : null}
                          </button>

                          <button
                            type="button"
                            onClick={() => {
                              setSelectedNode({ kind: 'folder_overview', scope, section: 'pref_control_panel' });
                              setRawEditorOpen(false);
                              setScriptEditorOpen(false);
                            }}
                            className={`w-full flex items-center gap-1.5 pl-12 pr-2 py-1.5 rounded-md text-xs cursor-pointer text-left transition-colors ${treeRowClass(
                              isFolderSel('pref_control_panel'),
                              scopePrefs.controlPanel,
                              true
                            )}`}
                          >
                            <SlidersHorizontal
                              className={treeIconClass(isFolderSel('pref_control_panel'), scopePrefs.controlPanel, '#475569')}
                            />
                            <span className="flex-1 truncate">Control Panel Settings</span>
                            {scopePrefs.controlPanel > 0 ? (
                              <span className="font-mono text-[11px] tabular-nums font-semibold text-[#0052A3]">
                                {scopePrefs.controlPanel}
                              </span>
                            ) : null}
                          </button>
                        </div>
                      ) : null}
                    </div>
                  </div>
                ) : null}
              </div>
            );
          })}
          </div>
        </aside>

        {/* Right Pane: Dynamic Workspace */}
        <section className="min-w-0 flex flex-col">
          {search.trim() &&
          (selectedNode.kind === 'security' ||
            selectedNode.kind === 'scripts' ||
            selectedNode.kind === 'custom_registry' ||
            selectedNode.kind === 'folder_overview')
            ? renderPolicyEditorWorkspace()
            : selectedNode.kind === 'security'
              ? renderSecurityWorkspace(selectedNode.section || 'all')
              : selectedNode.kind === 'folder_overview'
                ? renderFolderOverviewWorkspace(selectedNode.scope, selectedNode.section)
                : selectedNode.kind === 'scripts'
                ? (() => {
                    const scope = selectedNode.scope;
                    const phases: Array<{ id: GpoScriptPhase; label: string }> =
                      scope === 'computer'
                        ? [
                            { id: 'startup', label: 'Startup' },
                            { id: 'shutdown', label: 'Shutdown' },
                          ]
                        : [
                            { id: 'logon', label: 'Logon' },
                            { id: 'logoff', label: 'Logoff' },
                          ];
                    const currentScripts = (settings?.scripts || { entries: [] });
                    const scopedEntries = currentScripts.entries.filter((e) => e.scope === scope);
                    const psFirstVal = scope === 'computer' ? currentScripts.computerPsFirst : currentScripts.userPsFirst;

                    const updateScripts = (next: GpoScriptsSettings) => {
                      if (!settings || !canManage) return;
                      setSettings({ ...settings, scripts: next });
                      if (scope === 'user') setUserChanged(true);
                      else setComputerChanged(true);
                    };

                    const openAddScript = (defaultPhase: GpoScriptPhase) => {
                      setScriptEditingId(null);
                      setScriptPhase(defaultPhase);
                      setScriptEngine('powershell');
                      setScriptCommand('');
                      setScriptParams('');
                      setScriptError(null);
                      setScriptEditorOpen(true);
                    };

                    const openEditScript = (entry: GpoScriptEntry) => {
                      setScriptEditingId(entry.id);
                      setScriptPhase(entry.phase);
                      setScriptEngine(entry.engine);
                      setScriptCommand(entry.command);
                      setScriptParams(entry.parameters);
                      setScriptError(null);
                      setScriptEditorOpen(true);
                    };

                    const commitScript = () => {
                      const cmd = scriptCommand.trim();
                      if (!cmd) return setScriptError('Script name or command path is required.');
                      if (/[\r\n]/.test(cmd) || /[\r\n]/.test(scriptParams)) {
                        return setScriptError('Script command and parameters cannot contain newlines.');
                      }
                      const all = currentScripts.entries;
                      let nextEntries: GpoScriptEntry[];
                      if (scriptEditingId) {
                        nextEntries = all.map((e) =>
                          e.id === scriptEditingId
                            ? { ...e, phase: scriptPhase, engine: scriptEngine, command: cmd, parameters: scriptParams }
                            : e
                        );
                      } else {
                        const bucketCount = all.filter(
                          (e) => e.scope === scope && e.phase === scriptPhase && e.engine === scriptEngine
                        ).length;
                        nextEntries = [
                          ...all,
                          {
                            id: `scr-${Math.random().toString(36).slice(2, 10)}`,
                            scope,
                            phase: scriptPhase,
                            engine: scriptEngine,
                            command: cmd,
                            parameters: scriptParams,
                            order: bucketCount,
                          },
                        ];
                      }
                      updateScripts({ ...currentScripts, entries: nextEntries });
                      setScriptEditorOpen(false);
                    };

                    const removeScript = (id: string) => {
                      updateScripts({
                        ...currentScripts,
                        entries: currentScripts.entries.filter((e) => e.id !== id),
                      });
                    };

                    const moveScript = (target: GpoScriptEntry, dir: -1 | 1) => {
                      const bucket = currentScripts.entries
                        .filter(
                          (e) => e.scope === target.scope && e.phase === target.phase && e.engine === target.engine
                        )
                        .sort((a, b) => a.order - b.order);
                      const idx = bucket.findIndex((e) => e.id === target.id);
                      const swapIdx = idx + dir;
                      if (idx < 0 || swapIdx < 0 || swapIdx >= bucket.length) return;
                      const reordered = [...bucket];
                      const tmp = reordered[idx];
                      reordered[idx] = reordered[swapIdx];
                      reordered[swapIdx] = tmp;
                      const orderMap = new Map(reordered.map((item, i) => [item.id, i]));
                      updateScripts({
                        ...currentScripts,
                        entries: currentScripts.entries.map((e) =>
                          orderMap.has(e.id) ? { ...e, order: orderMap.get(e.id)! } : e
                        ),
                      });
                    };

                    return (
                      <div className="flex flex-col h-full">
                        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#E2E8F0] bg-[#F9FAFB] px-4 py-2.5">
                          <div className="min-w-0">
                            <h2 className="text-xs font-semibold text-[#0F172A]">
                              {scope === 'computer' ? 'Computer' : 'User'} Configuration / Scripts ({scope === 'computer' ? 'Startup & Shutdown' : 'Logon & Logoff'})
                            </h2>
                            <p className="text-[11px] text-[#64748B] font-mono">
                              {scope === 'computer' ? 'Machine' : 'User'}/Scripts/{'{psscripts.ini, scripts.ini}'}
                            </p>
                          </div>
                          <div className="flex items-center gap-2">
                            <select
                              disabled={!canManage}
                              value={psFirstVal === null || psFirstVal === undefined ? '' : psFirstVal ? '1' : '0'}
                              onChange={(e) => {
                                const val = e.target.value === '' ? null : e.target.value === '1';
                                updateScripts({
                                  ...currentScripts,
                                  ...(scope === 'computer' ? { computerPsFirst: val } : { userPsFirst: val }),
                                });
                              }}
                              aria-label="PowerShell script execution order"
                              className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A] focus:border-[#0066CC] focus:outline-none"
                            >
                              <option value="">Execution order: Default</option>
                              <option value="1">Run PowerShell scripts first</option>
                              <option value="0">Run classic scripts first</option>
                            </select>
                            {canManage ? (
                              <Button variant="primary" size="sm" onClick={() => openAddScript(phases[0].id)}>
                                <Plus className="h-3.5 w-3.5" />
                                Add Script
                              </Button>
                            ) : null}
                          </div>
                        </div>

                        <div className="p-5 space-y-5 overflow-y-auto flex-1">
                          {scriptEditorOpen ? (
                            <div className="rounded-md border border-[#CBD5E1] bg-[#F8FAFC] p-4 space-y-3">
                              <div className="flex items-center justify-between gap-2">
                                <h3 className="text-xs font-semibold text-[#0F172A]">
                                  {scriptEditingId ? 'Edit' : 'Add'} {scope === 'computer' ? 'Computer' : 'User'} Script
                                </h3>
                                <button
                                  type="button"
                                  onClick={() => setScriptEditorOpen(false)}
                                  className="p-1 text-[#64748B] hover:text-[#0F172A] cursor-pointer"
                                >
                                  <X className="h-4 w-4" />
                                </button>
                              </div>
                              {scriptError ? <NoticeBanner tone="error">{scriptError}</NoticeBanner> : null}
                              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                                <Field label="Trigger Phase">
                                  <select
                                    value={scriptPhase}
                                    onChange={(e) => setScriptPhase(e.target.value as GpoScriptPhase)}
                                    className={inputCls}
                                  >
                                    {phases.map((p) => (
                                      <option key={p.id} value={p.id}>
                                        {p.label}
                                      </option>
                                    ))}
                                  </select>
                                </Field>
                                <Field label="Script Engine">
                                  <select
                                    value={scriptEngine}
                                    onChange={(e) => setScriptEngine(e.target.value as GpoScriptEngine)}
                                    className={inputCls}
                                  >
                                    <option value="powershell">PowerShell (psscripts.ini)</option>
                                    <option value="classic">Classic Batch / Exe (scripts.ini)</option>
                                  </select>
                                </Field>
                                <div className="sm:col-span-2">
                                  <Field
                                    label="Script Name or Path"
                                    required
                                    hint="e.g. Deploy-Agent.ps1 (inside SYSVOL Scripts folder) or \\\\server\\share\\script.ps1"
                                  >
                                    <input
                                      type="text"
                                      value={scriptCommand}
                                      onChange={(e) => setScriptCommand(e.target.value)}
                                      placeholder={scriptEngine === 'powershell' ? 'Startup-Baseline.ps1' : 'startup.bat'}
                                      className={monoInputCls}
                                    />
                                  </Field>
                                </div>
                                <div className="sm:col-span-2">
                                  <Field label="Script Parameters (optional)">
                                    <input
                                      type="text"
                                      value={scriptParams}
                                      onChange={(e) => setScriptParams(e.target.value)}
                                      placeholder="-ExecutionPolicy Bypass -Quiet"
                                      className={monoInputCls}
                                    />
                                  </Field>
                                </div>
                              </div>
                              <div className="flex justify-end gap-2">
                                <Button variant="secondary" size="sm" onClick={() => setScriptEditorOpen(false)}>
                                  Cancel
                                </Button>
                                <Button variant="primary" size="sm" onClick={commitScript}>
                                  {scriptEditingId ? 'Apply Change' : 'Add Script'}
                                </Button>
                              </div>
                            </div>
                          ) : null}

                          {phases.map((phase) => {
                            const phaseRows = scopedEntries
                              .filter((e) => e.phase === phase.id)
                              .sort((a, b) => {
                                if (a.engine !== b.engine) return a.engine === 'powershell' ? -1 : 1;
                                return a.order - b.order;
                              });
                            return (
                              <div key={phase.id} className="space-y-2">
                                <div className="flex items-center justify-between gap-2">
                                  <h3 className="text-xs font-semibold uppercase tracking-wider text-[#475569]">
                                    {phase.label} Scripts ({phaseRows.length})
                                  </h3>
                                  {canManage ? (
                                    <Button variant="ghost" size="sm" onClick={() => openAddScript(phase.id)}>
                                      <Plus className="h-3.5 w-3.5" />
                                      Add {phase.label}
                                    </Button>
                                  ) : null}
                                </div>
                                {phaseRows.length === 0 ? (
                                  <div className="rounded-md border border-dashed border-[#CBD5E1] bg-[#F9FAFB] px-4 py-5 text-xs text-[#64748B] text-center">
                                    No {phase.label.toLowerCase()} scripts defined.
                                  </div>
                                ) : (
                                  <div className="rounded-md border border-[#E2E8F0] overflow-x-auto bg-white">
                                    <table className="w-full text-left border-collapse text-xs">
                                      <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] text-[#64748B] font-semibold">
                                        <tr>
                                          <th className="px-3 py-2 w-[100px]">Engine</th>
                                          <th className="px-3 py-2">Script / Command</th>
                                          <th className="px-3 py-2">Parameters</th>
                                          <th className="px-3 py-2 w-[130px]">SYSVOL File</th>
                                          {canManage ? <th className="px-3 py-2 w-[120px] text-right">Actions</th> : null}
                                        </tr>
                                      </thead>
                                      <tbody className="divide-y divide-[#E2E8F0]">
                                        {phaseRows.map((entry) => {
                                          const engineBucket = phaseRows.filter((r) => r.engine === entry.engine);
                                          const pos = engineBucket.findIndex((r) => r.id === entry.id);
                                          return (
                                            <tr key={entry.id} className="hover:bg-[#F9FAFB] align-top">
                                              <td className="px-3 py-2.5 whitespace-nowrap font-medium text-[#334155]">
                                                {entry.engine === 'powershell' ? 'PowerShell' : 'Classic'}
                                              </td>
                                              <td className="px-3 py-2.5 font-mono text-[#0F172A] break-all">
                                                {entry.command}
                                              </td>
                                              <td className="px-3 py-2.5 font-mono text-[#475569] break-all">
                                                {entry.parameters || <span className="text-[#94A3B8]">—</span>}
                                              </td>
                                              <td className="px-3 py-2.5 whitespace-nowrap">
                                                {entry.fileExists === true ? (
                                                  <span className="text-[#15803D] font-medium">Found</span>
                                                ) : entry.fileExists === false ? (
                                                  <span className="text-[#B45309] font-medium">Missing file</span>
                                                ) : (
                                                  <span className="text-[#64748B]">External / Path</span>
                                                )}
                                              </td>
                                              {canManage ? (
                                                <td className="px-3 py-2.5 text-right whitespace-nowrap">
                                                  <div className="inline-flex items-center gap-0.5">
                                                    <button
                                                      type="button"
                                                      disabled={pos <= 0}
                                                      onClick={() => moveScript(entry, -1)}
                                                      className="p-1 text-[#64748B] hover:text-[#0F172A] disabled:opacity-30 cursor-pointer"
                                                      title="Move up"
                                                    >
                                                      <ArrowUp className="h-3.5 w-3.5" />
                                                    </button>
                                                    <button
                                                      type="button"
                                                      disabled={pos < 0 || pos >= engineBucket.length - 1}
                                                      onClick={() => moveScript(entry, 1)}
                                                      className="p-1 text-[#64748B] hover:text-[#0F172A] disabled:opacity-30 cursor-pointer"
                                                      title="Move down"
                                                    >
                                                      <ArrowDown className="h-3.5 w-3.5" />
                                                    </button>
                                                    <button
                                                      type="button"
                                                      onClick={() => openEditScript(entry)}
                                                      className="p-1 text-[#475569] hover:text-[#0052A3] hover:bg-[#EBF4FF] rounded cursor-pointer"
                                                      title="Edit script"
                                                    >
                                                      <Pencil className="h-3.5 w-3.5" />
                                                    </button>
                                                    <button
                                                      type="button"
                                                      onClick={() => removeScript(entry.id)}
                                                      className="p-1 text-[#B91C1C] hover:bg-[#FEF2F2] rounded cursor-pointer"
                                                      title="Remove script"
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
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    );
                  })()
                : selectedNode.kind === 'custom_registry'
                  ? renderCustomRegistryWorkspace(selectedNode.scope)
                  : renderPolicyEditorWorkspace()}
        </section>
      </div>

      <ConfirmModal
        open={confirmLeaveOpen}
        title="Discard unsaved policy changes?"
        description={`You have unsaved changes for "${gpo.displayName}". Leaving now will discard them.`}
        confirmLabel="Discard & Leave"
        onConfirm={() => {
          setConfirmLeaveOpen(false);
          onBack();
        }}
        onCancel={() => setConfirmLeaveOpen(false)}
      />
    </div>
  );
}
