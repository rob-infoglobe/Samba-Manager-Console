import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Archive,
  ArrowDown,
  ArrowUp,
  FolderTree,
  Link2,
  Maximize2,
  Plus,
  RefreshCw,
  Shield,
  Trash2,
  Unlink,
  X,
} from 'lucide-react';
import type {
  AuthUser,
  GpoContainerLinks,
  GpoObject,
  GpoSecurityPermission,
  GpoSettingsDocument,
  GpoStatusMode,
  SystemStatus,
} from '../types.ts';
import type { PeerWithSession } from './SettingsView.tsx';
import { ApiError, apiFetch, apiFetchForPeer, formatDateTime, formatRelativeTime } from '../api.ts';
import { GpoSettingsEditor } from './GpoSettingsEditor.tsx';
import { GroupPolicyEditorView } from './GroupPolicyEditorView.tsx';
import {
  Button,
  CommandPreview,
  ConfirmModal,
  Drawer,
  EmptyState,
  Field,
  inputCls,
  NoticeBanner,
  StatusText,
  ToggleSwitch,
} from './UiPrimitives.tsx';
import {
  SortableHeader,
  TableFooter,
  TableSearchInput,
  useClientTable,
} from './TableControls.tsx';

interface GpoPrincipalOption {
  name: string;
  type: 'well_known' | 'group' | 'user';
}

interface GpoListResponse {
  role: string;
  mode: 'live' | 'simulator';
  realm: string | null;
  baseDn: string | null;
  gpos: GpoObject[];
  containers: GpoContainerLinks[];
  principals: GpoPrincipalOption[];
  source: string;
  sysvolOnly?: boolean;
  dcHost?: string | null;
  warnings?: string[];
}

const GPO_STATUS_META: Record<GpoStatusMode, { label: string; tone: 'ok' | 'warn' | 'danger' | 'neutral' }> = {
  enabled: { label: 'Enabled', tone: 'ok' },
  user_disabled: { label: 'User disabled', tone: 'warn' },
  computer_disabled: { label: 'Computer disabled', tone: 'warn' },
  all_disabled: { label: 'All disabled', tone: 'danger' },
};

const GPO_PERMISSION_OPTIONS: Array<{ value: GpoSecurityPermission; label: string; hint: string }> = [
  { value: 'apply_group_policy', label: 'Apply Group Policy', hint: 'Read and apply this GPO' },
  { value: 'read', label: 'Read Only', hint: 'Read settings without applying' },
  { value: 'edit', label: 'Edit Settings', hint: 'Modify GPO settings' },
  { value: 'edit_delete', label: 'Full Control (Edit, Delete, Security)', hint: 'Edit, delete, and modify permissions' },
  { value: 'deny_apply', label: 'Deny Apply Group Policy', hint: 'Explicitly exclude from applying this GPO' },
];

export function GroupPolicyView({
  status,
  user,
  peers = [],
  isRemoteContext = false,
  onRequestPeerAuth,
  onOpenSettings,
  onNotify,
  onOpenPolicyDefs,
}: {
  status: SystemStatus;
  user: AuthUser;
  peers?: PeerWithSession[];
  isRemoteContext?: boolean;
  onRequestPeerAuth?: (peer: PeerWithSession, error?: string | null) => void;
  onOpenSettings?: () => void;
  onNotify: (msg: string) => void;
  onOpenPolicyDefs?: () => void;
}) {
  const canManage =
    user.role === 'root' ||
    user.capabilities.manageDomain ||
    user.capabilities.manageOus ||
    user.capabilities.editConfig;

  const [unavailableGpoPeerIds, setUnavailableGpoPeerIds] = useState<Set<string>>(() => new Set());
  const dcPeers = useMemo(
    () =>
      peers.filter(
        (p) =>
          p.roleHint === 'ad_dc' &&
          p.apiAvailable === true &&
          p.gpoApiAvailable !== false &&
          !unavailableGpoPeerIds.has(p.id)
      ),
    [peers, unavailableGpoPeerIds]
  );
  const [selectedDcPeerId, setSelectedDcPeerId] = useState<string>(() =>
    status.role === 'ad_dc' || isRemoteContext
      ? 'local'
      : peers.find((p) => p.roleHint === 'ad_dc' && p.apiAvailable === true && p.gpoApiAvailable !== false)?.id ||
        (status.role === 'member' ? 'local' : '')
  );

  useEffect(() => {
    if (status.role === 'ad_dc' || isRemoteContext) {
      if (!selectedDcPeerId) setSelectedDcPeerId('local');
      return;
    }
    if (!selectedDcPeerId || (selectedDcPeerId !== 'local' && !dcPeers.some((p) => p.id === selectedDcPeerId))) {
      setSelectedDcPeerId(dcPeers[0]?.id || (status.role === 'member' ? 'local' : ''));
    }
  }, [dcPeers, isRemoteContext, selectedDcPeerId, status.role]);

  const effectiveDcAvailable =
    status.role === 'ad_dc' || status.role === 'member' || isRemoteContext || Boolean(selectedDcPeerId);
  const activeRemoteDc =
    !isRemoteContext && selectedDcPeerId && selectedDcPeerId !== 'local'
      ? dcPeers.find((p) => p.id === selectedDcPeerId) || null
      : null;

  const gpoFetch = useCallback(
    async <T,>(url: string, options?: RequestInit): Promise<T> => {
      if (isRemoteContext || !selectedDcPeerId || selectedDcPeerId === 'local') {
        return apiFetch<T>(url, options);
      }
      try {
        return await apiFetchForPeer<T>(selectedDcPeerId, url, options);
      } catch (err) {
        if (err instanceof ApiError && err.needsPeerAuth && onRequestPeerAuth) {
          const peer = peers.find((p) => p.id === selectedDcPeerId);
          if (peer) onRequestPeerAuth(peer, err.message);
        }
        throw err;
      }
    },
    [isRemoteContext, onRequestPeerAuth, peers, selectedDcPeerId]
  );

  const [tab, setTab] = useState<'gpos' | 'containers'>('gpos');
  const [data, setData] = useState<GpoListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);

  const [gpoSearch, setGpoSearch] = useState('');
  const [containerSearch, setContainerSearch] = useState('');

  // Create drawer
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newStatus, setNewStatus] = useState<GpoStatusMode>('enabled');
  const [newWmiFilter, setNewWmiFilter] = useState('');
  const [newLinkContainer, setNewLinkContainer] = useState('');
  const [newLinkEnforced, setNewLinkEnforced] = useState(false);
  const [newLinkEnabled, setNewLinkEnabled] = useState(true);

  // Full-page dual-pane ADMX editor
  const [editingFullGpoId, setEditingFullGpoId] = useState<string | null>(null);

  // Edit drawer
  const [selectedGpoId, setSelectedGpoId] = useState<string | null>(null);
  const [drawerTab, setDrawerTab] = useState<'general' | 'settings' | 'links' | 'security'>('general');
  const [editName, setEditName] = useState('');
  const [editDesc, setEditDesc] = useState('');
  const [editStatus, setEditStatus] = useState<GpoStatusMode>('enabled');
  const [editWmiFilter, setEditWmiFilter] = useState('');
  const [drawerError, setDrawerError] = useState<string | null>(null);

  // GPO Settings editor state
  const [gpoSettings, setGpoSettings] = useState<GpoSettingsDocument | null>(null);
  const [settingsLoading, setSettingsLoading] = useState(false);
  const [settingsDirty, setSettingsDirty] = useState(false);
  const [settingsComputerChanged, setSettingsComputerChanged] = useState(false);
  const [settingsUserChanged, setSettingsUserChanged] = useState(false);

  // Link add inside GPO drawer
  const [addLinkContainerDn, setAddLinkContainerDn] = useState('');
  const [addLinkEnforced, setAddLinkEnforced] = useState(false);
  const [addLinkEnabled, setAddLinkEnabled] = useState(true);

  // Security add inside GPO drawer
  const [addPrincipal, setAddPrincipal] = useState('');
  const [addPermission, setAddPermission] = useState<GpoSecurityPermission>('apply_group_policy');

  // Quick link modal from Container Links tab
  const [quickLinkContainer, setQuickLinkContainer] = useState<GpoContainerLinks | null>(null);
  const [quickLinkGpoId, setQuickLinkGpoId] = useState('');
  const [quickLinkEnforced, setQuickLinkEnforced] = useState(false);
  const [quickLinkEnabled, setQuickLinkEnabled] = useState(true);

  // Delete confirm modal
  const [deleteTarget, setDeleteTarget] = useState<GpoObject | null>(null);

  const loadGpos = useCallback(async () => {
    setLoading(true);
    try {
      const res = await gpoFetch<GpoListResponse>('/api/ad/gpos');
      setData(res);
      setError(null);
    } catch (err) {
      if (err instanceof ApiError && (err.status === 404 || err.status === 502) && !isRemoteContext && selectedDcPeerId && selectedDcPeerId !== 'local') {
        const failedPeer = dcPeers.find((p) => p.id === selectedDcPeerId);
        setUnavailableGpoPeerIds((prev) => {
          const next = new Set(prev);
          next.add(selectedDcPeerId);
          return next;
        });
        setSelectedDcPeerId(status.role === 'ad_dc' || status.role === 'member' ? 'local' : '');
        setError(null);
        if (failedPeer) {
          onNotify(`${failedPeer.name} does not have the Group Policy API available and was removed from the selector.`);
        }
        return;
      }
      if (err instanceof ApiError && err.status === 404 && isRemoteContext) {
        setError(
          'This server does not have the Group Policy API installed. Return to your local server or select a Domain Controller with the console API enabled.'
        );
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to load Group Policy Objects.');
    } finally {
      setLoading(false);
    }
  }, [dcPeers, gpoFetch, isRemoteContext, onNotify, selectedDcPeerId, status.role]);

  useEffect(() => {
    if (effectiveDcAvailable) {
      void loadGpos();
    } else {
      setLoading(false);
    }
  }, [effectiveDcAvailable, loadGpos]);

  const selectedGpo = useMemo(
    () => data?.gpos.find((g) => g.id === selectedGpoId) || null,
    [data, selectedGpoId]
  );

  const editingFullGpo = useMemo(
    () => data?.gpos.find((g) => g.id === editingFullGpoId) || null,
    [data, editingFullGpoId]
  );

  useEffect(() => {
    if (selectedGpo) {
      setEditName(selectedGpo.displayName);
      setEditDesc(selectedGpo.description);
      setEditStatus(selectedGpo.status);
      setEditWmiFilter(selectedGpo.wmiFilter);
    }
  }, [selectedGpo]);

  const sortedContainers = useMemo(() => {
    const list = data?.containers || [];
    return [...list].sort((a, b) => {
      if (a.isDomainRoot !== b.isDomainRoot) return a.isDomainRoot ? -1 : 1;
      return a.containerName.localeCompare(b.containerName, undefined, { numeric: true, sensitivity: 'base' });
    });
  }, [data]);

  const sortedPrincipals = useMemo(() => {
    const list = data?.principals || [];
    return [...list].sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' }));
  }, [data]);

  const sortedGpoOptions = useMemo(() => {
    const list = data?.gpos || [];
    return [...list].sort((a, b) =>
      a.displayName.localeCompare(b.displayName, undefined, { numeric: true, sensitivity: 'base' })
    );
  }, [data]);

  const filteredGpos = useMemo(() => {
    const q = gpoSearch.trim().toLowerCase();
    const list = data?.gpos || [];
    if (!q) return list;
    return list.filter((g) =>
      `${g.displayName} ${g.id} ${g.description} ${g.status} ${g.wmiFilter} ${g.links.map((l) => l.containerName).join(' ')}`
        .toLowerCase()
        .includes(q)
    );
  }, [data, gpoSearch]);

  const gpoTable = useClientTable<GpoObject>(filteredGpos, {
    defaultSortKey: 'displayName',
    defaultSortDir: 'asc',
    resetKey: gpoSearch,
    getValue: (r, key) => {
      switch (key) {
        case 'displayName': return r.displayName;
        case 'status': return GPO_STATUS_META[r.status].label;
        case 'id': return r.id;
        case 'links': return r.links.length;
        case 'version': return r.computerVersion + r.userVersion;
        case 'modifiedAt': return new Date(r.modifiedAt).getTime();
        default: return r.displayName;
      }
    },
  });

  const filteredContainers = useMemo(() => {
    const q = containerSearch.trim().toLowerCase();
    if (!q) return sortedContainers;
    return sortedContainers.filter((c) =>
      `${c.containerName} ${c.containerDn} ${c.links.map((l) => l.gpoDisplayName).join(' ')}`
        .toLowerCase()
        .includes(q)
    );
  }, [sortedContainers, containerSearch]);

  const containerTable = useClientTable<GpoContainerLinks>(filteredContainers, {
    defaultSortKey: 'containerName',
    defaultSortDir: 'asc',
    resetKey: containerSearch,
    getValue: (r, key) => {
      switch (key) {
        case 'containerName': return r.isDomainRoot ? `0-${r.containerName}` : `1-${r.containerName}`;
        case 'blockInheritance': return r.blockInheritance ? 1 : 0;
        case 'links': return r.links.length;
        default: return r.containerName;
      }
    },
  });

  const loadGpoSettings = useCallback(async (gpoId: string) => {
    setSettingsLoading(true);
    setDrawerError(null);
    try {
      const doc = await gpoFetch<GpoSettingsDocument>(`/api/ad/gpos/${encodeURIComponent(gpoId)}/settings`);
      setGpoSettings(doc);
      setSettingsDirty(false);
      setSettingsComputerChanged(false);
      setSettingsUserChanged(false);
    } catch (err) {
      setGpoSettings(null);
      setDrawerError(err instanceof Error ? err.message : 'Unable to load GPO settings.');
    } finally {
      setSettingsLoading(false);
    }
  }, [gpoFetch]);

  const handleSaveSettings = async () => {
    if (!selectedGpo || !gpoSettings) return;
    setBusyAction('save-settings');
    setDrawerError(null);
    try {
      const res = await gpoFetch<{ settings: GpoSettingsDocument; adWarning?: string }>(
        `/api/ad/gpos/${encodeURIComponent(selectedGpo.id)}/settings`,
        {
          method: 'PUT',
          body: JSON.stringify({
            computerPolicies: gpoSettings.computerPolicies,
            userPolicies: gpoSettings.userPolicies,
            securityPolicy: gpoSettings.securityPolicy,
            computerChanged: settingsComputerChanged || !settingsUserChanged,
            userChanged: settingsUserChanged,
          }),
        }
      );
      setGpoSettings(res.settings);
      setSettingsDirty(false);
      setSettingsComputerChanged(false);
      setSettingsUserChanged(false);
      onNotify(
        res.adWarning
          ? `Saved SYSVOL settings for "${selectedGpo.displayName}". ${res.adWarning}`
          : `Saved policy settings for "${selectedGpo.displayName}".`
      );
      await loadGpos();
    } catch (err) {
      setDrawerError(err instanceof Error ? err.message : 'Unable to save GPO settings.');
    } finally {
      setBusyAction(null);
    }
  };

  const openGpoDrawer = (gpo: GpoObject, initialTab: 'general' | 'settings' | 'links' | 'security' = 'general') => {
    setSelectedGpoId(gpo.id);
    setDrawerTab(initialTab);
    setDrawerError(null);
    setGpoSettings(null);
    setSettingsDirty(false);
    setSettingsComputerChanged(false);
    setSettingsUserChanged(false);
    setAddLinkContainerDn(sortedContainers[0]?.containerDn || '');
    setAddLinkEnforced(false);
    setAddLinkEnabled(true);
    setAddPrincipal(sortedPrincipals[0]?.name || '');
    setAddPermission('apply_group_policy');
    if (initialTab === 'settings') {
      void loadGpoSettings(gpo.id);
    }
  };

  const handleCreateGpo = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusyAction('create');
    try {
      await gpoFetch('/api/ad/gpos', {
        method: 'POST',
        body: JSON.stringify({
          displayName: newName,
          description: newDesc,
          status: newStatus,
          wmiFilter: newWmiFilter,
          linkContainerDn: newLinkContainer || undefined,
          enforced: newLinkEnforced,
          linkEnabled: newLinkEnabled,
        }),
      });
      onNotify(`Created Group Policy "${newName}".`);
      setCreateOpen(false);
      setNewName('');
      setNewDesc('');
      setNewStatus('enabled');
      setNewWmiFilter('');
      setNewLinkContainer('');
      setNewLinkEnforced(false);
      setNewLinkEnabled(true);
      await loadGpos();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create GPO.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleSaveGeneral = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedGpo) return;
    setDrawerError(null);
    setBusyAction('save-general');
    try {
      await gpoFetch(`/api/ad/gpos/${encodeURIComponent(selectedGpo.id)}`, {
        method: 'PATCH',
        body: JSON.stringify({
          displayName: editName,
          description: editDesc,
          status: editStatus,
          wmiFilter: editWmiFilter,
        }),
      });
      onNotify(`Updated GPO "${editName}".`);
      await loadGpos();
    } catch (err) {
      setDrawerError(err instanceof Error ? err.message : 'Failed to save GPO changes.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleBackupGpo = async (gpo: GpoObject) => {
    setDrawerError(null);
    setBusyAction(`backup-${gpo.id}`);
    try {
      const res = await gpoFetch<{ backupPath: string }>(`/api/ad/gpos/${encodeURIComponent(gpo.id)}/backup`, {
        method: 'POST',
      });
      onNotify(`Backed up "${gpo.displayName}" to ${res.backupPath}.`);
    } catch (err) {
      setDrawerError(err instanceof Error ? err.message : 'GPO backup failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteGpo = async () => {
    if (!deleteTarget) return;
    setDrawerError(null);
    setError(null);
    setBusyAction('delete');
    try {
      await gpoFetch(`/api/ad/gpos/${encodeURIComponent(deleteTarget.id)}`, { method: 'DELETE' });
      onNotify(`Deleted GPO "${deleteTarget.displayName}".`);
      if (selectedGpoId === deleteTarget.id) setSelectedGpoId(null);
      setDeleteTarget(null);
      await loadGpos();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to delete GPO.';
      if (selectedGpoId === deleteTarget.id) setDrawerError(msg);
      else setError(msg);
      setDeleteTarget(null);
    } finally {
      setBusyAction(null);
    }
  };

  const handleAddLink = async (gpoId: string, containerDn: string, enforced: boolean, enabled: boolean) => {
    setDrawerError(null);
    setError(null);
    setBusyAction('add-link');
    try {
      await gpoFetch(`/api/ad/gpos/${encodeURIComponent(gpoId)}/links`, {
        method: 'POST',
        body: JSON.stringify({ containerDn, enforced, enabled }),
      });
      onNotify('Linked GPO to container.');
      setQuickLinkContainer(null);
      await loadGpos();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to link GPO.';
      if (selectedGpoId) setDrawerError(msg);
      else setError(msg);
    } finally {
      setBusyAction(null);
    }
  };

  const handleUpdateLink = async (
    gpoId: string,
    containerDn: string,
    patch: { enforced?: boolean; enabled?: boolean; moveDirection?: 'up' | 'down' }
  ) => {
    setDrawerError(null);
    setError(null);
    setBusyAction(`link-${gpoId}-${containerDn}`);
    try {
      await gpoFetch(`/api/ad/gpos/${encodeURIComponent(gpoId)}/links`, {
        method: 'PATCH',
        body: JSON.stringify({ containerDn, ...patch }),
      });
      await loadGpos();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to update GPO link.';
      if (selectedGpoId) setDrawerError(msg);
      else setError(msg);
    } finally {
      setBusyAction(null);
    }
  };

  const handleUnlink = async (gpoId: string, containerDn: string) => {
    setDrawerError(null);
    setError(null);
    setBusyAction(`unlink-${gpoId}-${containerDn}`);
    try {
      await gpoFetch(`/api/ad/gpos/${encodeURIComponent(gpoId)}/links`, {
        method: 'DELETE',
        body: JSON.stringify({ containerDn }),
      });
      onNotify('Unlinked GPO from container.');
      await loadGpos();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to unlink GPO.';
      if (selectedGpoId) setDrawerError(msg);
      else setError(msg);
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleInheritance = async (container: GpoContainerLinks) => {
    setError(null);
    setBusyAction(`inh-${container.containerDn}`);
    try {
      const nextBlock = !container.blockInheritance;
      await gpoFetch('/api/ad/gpos/containers/inheritance', {
        method: 'PUT',
        body: JSON.stringify({ containerDn: container.containerDn, blockInheritance: nextBlock }),
      });
      onNotify(`${nextBlock ? 'Blocked' : 'Re-enabled'} GPO inheritance on ${container.containerName}.`);
      await loadGpos();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update inheritance.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleSetSecurity = async (gpoId: string, principal: string, permission: GpoSecurityPermission) => {
    if (!principal) return;
    setDrawerError(null);
    setBusyAction(`sec-${principal}`);
    const option = sortedPrincipals.find((p) => p.name.toLowerCase() === principal.toLowerCase());
    try {
      await gpoFetch(`/api/ad/gpos/${encodeURIComponent(gpoId)}/security`, {
        method: 'POST',
        body: JSON.stringify({
          principal,
          principalType: option?.type || 'group',
          permission,
        }),
      });
      onNotify(`Updated security filtering for ${principal}.`);
      await loadGpos();
    } catch (err) {
      setDrawerError(err instanceof Error ? err.message : 'Failed to update GPO security.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleRemoveSecurity = async (gpoId: string, principal: string) => {
    setDrawerError(null);
    setBusyAction(`sec-del-${principal}`);
    try {
      await gpoFetch(`/api/ad/gpos/${encodeURIComponent(gpoId)}/security`, {
        method: 'DELETE',
        body: JSON.stringify({ principal }),
      });
      onNotify(`Removed ${principal} from GPO security descriptor.`);
      await loadGpos();
    } catch (err) {
      setDrawerError(err instanceof Error ? err.message : 'Failed to remove security entry.');
    } finally {
      setBusyAction(null);
    }
  };

  if (!effectiveDcAvailable) {
    return (
      <div className="space-y-4">
        <div>
          <h1 className="text-xl font-semibold text-[#0F172A]">Group Policy</h1>
          <p className="mt-1 text-sm text-[#64748B]">Manage Active Directory Group Policy Objects, OU links, enforcement, and security filtering.</p>
        </div>
        <NoticeBanner tone="warning" title="Connect a Domain Controller API">
          This server is a domain member. Register or discover an Active Directory Domain Controller running this console API in Settings to manage Group Policy remotely with your domain credentials.
        </NoticeBanner>
        {onOpenSettings ? (
          <Button variant="primary" size="sm" onClick={onOpenSettings}>
            Open Settings &amp; Peer Servers
          </Button>
        ) : null}
      </div>
    );
  }

  if (editingFullGpo) {
    return (
      <GroupPolicyEditorView
        gpo={editingFullGpo}
        canManage={canManage}
        fetchFn={gpoFetch}
        onBack={() => setEditingFullGpoId(null)}
        onSaved={loadGpos}
        onNotify={onNotify}
        onOpenPolicyDefs={onOpenPolicyDefs}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-[#0F172A]">Group Policy</h1>
          <p className="mt-1 text-sm text-[#64748B]">
            {activeRemoteDc
              ? `Managing domain Group Policy remotely via ${activeRemoteDc.name} (${activeRemoteDc.host}).`
              : 'Create, edit, link, enforce, block inheritance, and configure security filtering for domain GPOs.'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {!isRemoteContext && (dcPeers.length > 0 || status.role === 'member') ? (
            <select
              aria-label="Target Domain Controller for Group Policy"
              value={selectedDcPeerId}
              onChange={(e) => setSelectedDcPeerId(e.target.value)}
              className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A]"
            >
              {status.role === 'ad_dc' ? (
                <option value="local">Local DC: {status.hostname}</option>
              ) : status.role === 'member' ? (
                <option value="local">
                  SYSVOL Direct ({data?.dcHost || status.targetDc || status.realm || 'Domain Controller'})
                </option>
              ) : null}
              {dcPeers.map((dc) => (
                <option key={dc.id} value={dc.id}>
                  DC API: {dc.name} ({dc.host})
                </option>
              ))}
            </select>
          ) : null}
          <Button variant="secondary" size="sm" onClick={loadGpos} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
          {canManage && !data?.sysvolOnly ? (
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setNewLinkContainer('');
                setCreateOpen(true);
              }}
            >
              <Plus className="h-3.5 w-3.5" />
              Create GPO
            </Button>
          ) : null}
        </div>
      </div>

      {data?.sysvolOnly ? (
        <NoticeBanner tone="info" title="Managing Group Policy directly via SYSVOL">
          Connected to {data.dcHost ? <code className="font-mono">{data.dcHost}</code> : 'the domain'} without a Domain Controller console API (such as a Windows Domain Controller). You can browse, back up, and edit GPO policy settings and scripts directly over SYSVOL. Creating or deleting GPOs, OU links, inheritance, and security ACLs must be changed on the Domain Controller.
        </NoticeBanner>
      ) : null}

      {data?.warnings && data.warnings.length > 0 ? (
        <NoticeBanner tone="warning" title="SYSVOL notice">
          {data.warnings[0]}
        </NoticeBanner>
      ) : null}

      {error ? (
        <NoticeBanner tone="error" onDismiss={() => setError(null)}>
          {error}
        </NoticeBanner>
      ) : null}

      <div className="flex items-center gap-1 border-b border-[#E2E8F0]">
        <button
          type="button"
          onClick={() => setTab('gpos')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors cursor-pointer ${
            tab === 'gpos'
              ? 'border-[#0066CC] text-[#0052A3]'
              : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
          }`}
        >
          <Shield className="h-4 w-4" />
          Group Policies ({data?.gpos.length ?? 0})
        </button>
        <button
          type="button"
          onClick={() => setTab('containers')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors cursor-pointer ${
            tab === 'containers'
              ? 'border-[#0066CC] text-[#0052A3]'
              : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
          }`}
        >
          <FolderTree className="h-4 w-4" />
          Container Links & Inheritance ({data?.containers.length ?? 0})
        </button>
      </div>

      {tab === 'gpos' ? (
        <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
            <TableSearchInput value={gpoSearch} onChange={setGpoSearch} placeholder="Search GPOs by name, GUID, or linked OU..." />
            <span className="text-xs text-[#64748B] tabular-nums">
              {gpoTable.total} policy object{gpoTable.total === 1 ? '' : 's'}
            </span>
          </div>

          {loading && !data ? (
            <p className="px-5 py-10 text-sm text-[#64748B]">Loading Group Policy Objects...</p>
          ) : gpoTable.total === 0 ? (
            <div className="p-6">
              <EmptyState
                title={gpoSearch ? 'No matching GPOs' : 'No Group Policy Objects found'}
                description={
                  gpoSearch
                    ? 'Clear the search filter to see all domain GPOs.'
                    : 'Create your first Group Policy Object to manage Windows and Samba client policies.'
                }
              />
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                    <tr>
                      <SortableHeader label="Display Name" sortKey="displayName" activeKey={gpoTable.sortKey} sortDir={gpoTable.sortDir} onSort={gpoTable.toggleSort} />
                      <SortableHeader label="Status" sortKey="status" activeKey={gpoTable.sortKey} sortDir={gpoTable.sortDir} onSort={gpoTable.toggleSort} />
                      <SortableHeader label="GUID" sortKey="id" activeKey={gpoTable.sortKey} sortDir={gpoTable.sortDir} onSort={gpoTable.toggleSort} />
                      <SortableHeader label="Links" sortKey="links" activeKey={gpoTable.sortKey} sortDir={gpoTable.sortDir} onSort={gpoTable.toggleSort} />
                      <SortableHeader label="Version (U / C)" sortKey="version" activeKey={gpoTable.sortKey} sortDir={gpoTable.sortDir} onSort={gpoTable.toggleSort} />
                      <SortableHeader label="Modified" sortKey="modifiedAt" activeKey={gpoTable.sortKey} sortDir={gpoTable.sortDir} onSort={gpoTable.toggleSort} />
                      <th className="px-5 py-3 text-xs font-semibold uppercase tracking-wider text-[#64748B] text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E2E8F0] text-sm">
                    {gpoTable.visibleRows.map((gpo) => {
                      const statusMeta = GPO_STATUS_META[gpo.status];
                      const enforcedCount = gpo.links.filter((l) => l.enforced).length;
                      return (
                        <tr key={gpo.id} className="hover:bg-[#F9FAFB]">
                          <td className="px-5 py-3">
                            <button
                              type="button"
                              onClick={() => openGpoDrawer(gpo, 'general')}
                              className="text-left font-medium text-[#0052A3] hover:underline cursor-pointer"
                            >
                              {gpo.displayName}
                            </button>
                            {gpo.description ? (
                              <p className="mt-0.5 text-xs text-[#64748B] truncate max-w-md">{gpo.description}</p>
                            ) : null}
                          </td>
                          <td className="px-5 py-3 text-xs whitespace-nowrap">
                            <StatusText tone={statusMeta.tone}>{statusMeta.label}</StatusText>
                          </td>
                          <td className="px-5 py-3 font-mono text-xs text-[#475569] whitespace-nowrap">{gpo.id}</td>
                          <td className="px-5 py-3 text-xs text-[#334155] whitespace-nowrap tabular-nums">
                            {gpo.links.length === 0 ? (
                              <span className="text-[#64748B]">Unlinked</span>
                            ) : (
                              <button
                                type="button"
                                onClick={() => openGpoDrawer(gpo, 'links')}
                                className="text-[#0052A3] hover:underline cursor-pointer"
                              >
                                {gpo.links.length} link{gpo.links.length === 1 ? '' : 's'}
                                {enforcedCount > 0 ? ` (${enforcedCount} enforced)` : ''}
                              </button>
                            )}
                          </td>
                          <td className="px-5 py-3 font-mono text-xs text-[#475569] whitespace-nowrap tabular-nums">
                            {gpo.userVersion} / {gpo.computerVersion}
                          </td>
                          <td className="px-5 py-3 text-xs text-[#64748B] whitespace-nowrap">
                            {formatRelativeTime(gpo.modifiedAt)}
                          </td>
                          <td className="px-5 py-3 text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <Button
                                variant="secondary"
                                size="sm"
                                onClick={() => setEditingFullGpoId(gpo.id)}
                              >
                                Edit Settings
                              </Button>
                              <Button variant="ghost" size="sm" onClick={() => openGpoDrawer(gpo, 'general')}>
                                Manage
                              </Button>
                              {canManage && !gpo.builtIn && !data?.sysvolOnly ? (
                                <Button
                                  variant="ghost"
                                  size="sm"
                                  aria-label={`Delete ${gpo.displayName}`}
                                  onClick={() => setDeleteTarget(gpo)}
                                  className="text-[#B91C1C] hover:text-[#991B1B] hover:bg-[#FEF2F2]"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </Button>
                              ) : null}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <TableFooter
                startOffset={gpoTable.startOffset}
                visibleCount={gpoTable.visibleRows.length}
                total={gpoTable.total}
                hasMore={gpoTable.hasMore}
                currentPage={gpoTable.currentPage}
                totalPages={gpoTable.totalPages}
                onLoadMore={gpoTable.loadMore}
                onGoToPage={gpoTable.goToPage}
                sentinelRef={gpoTable.sentinelRef}
              />
            </>
          )}
        </section>
      ) : (
        <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
            <TableSearchInput value={containerSearch} onChange={setContainerSearch} placeholder="Search domain root, OUs, or linked GPOs..." />
            <span className="text-xs text-[#64748B] tabular-nums">
              {containerTable.total} container{containerTable.total === 1 ? '' : 's'}
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                <tr>
                  <SortableHeader label="Container" sortKey="containerName" activeKey={containerTable.sortKey} sortDir={containerTable.sortDir} onSort={containerTable.toggleSort} />
                  <SortableHeader label="Inheritance" sortKey="blockInheritance" activeKey={containerTable.sortKey} sortDir={containerTable.sortDir} onSort={containerTable.toggleSort} />
                  <SortableHeader label="Linked GPOs (Precedence Order)" sortKey="links" activeKey={containerTable.sortKey} sortDir={containerTable.sortDir} onSort={containerTable.toggleSort} />
                  <th className="px-5 py-3 text-xs font-semibold uppercase tracking-wider text-[#64748B] text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] text-sm">
                {containerTable.visibleRows.map((c) => (
                  <tr key={c.containerDn} className="hover:bg-[#F9FAFB] align-top">
                    <td className="px-5 py-3">
                      <p className="font-medium text-[#0F172A]">
                        {c.containerName}
                        {c.isDomainRoot ? (
                          <span className="ml-2 text-xs font-normal text-[#64748B]">(Domain Root)</span>
                        ) : null}
                      </p>
                      <p className="mt-0.5 font-mono text-[11px] text-[#64748B]">{c.containerDn}</p>
                    </td>
                    <td className="px-5 py-3 whitespace-nowrap">
                      {c.isDomainRoot ? (
                        <span className="text-xs text-[#64748B]">Root</span>
                      ) : canManage && !data?.sysvolOnly ? (
                        <button
                          type="button"
                          onClick={() => handleToggleInheritance(c)}
                          disabled={busyAction === `inh-${c.containerDn}`}
                          className="text-xs font-medium cursor-pointer hover:underline"
                        >
                          <StatusText tone={c.blockInheritance ? 'warn' : 'ok'}>
                            {c.blockInheritance ? 'Blocked' : 'Inherited'}
                          </StatusText>
                        </button>
                      ) : (
                        <StatusText tone={c.blockInheritance ? 'warn' : 'ok'}>
                          {c.blockInheritance ? 'Blocked' : 'Inherited'}
                        </StatusText>
                      )}
                    </td>
                    <td className="px-5 py-3">
                      {c.links.length === 0 ? (
                        <span className="text-xs text-[#64748B]">No linked GPOs</span>
                      ) : (
                        <div className="space-y-1.5">
                          {c.links.map((lk, idx) => (
                            <div
                              key={`${c.containerDn}-${lk.gpoId}`}
                              className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-1.5 text-xs"
                            >
                              <div className="min-w-0">
                                <span className="font-mono text-[#64748B] mr-2">#{lk.order}</span>
                                <span className="font-medium text-[#0F172A]">{lk.gpoDisplayName}</span>
                                {lk.enforced ? (
                                  <span className="ml-2 text-[#0052A3] font-medium">Enforced</span>
                                ) : null}
                                {!lk.enabled ? (
                                  <span className="ml-2 text-[#B45309] font-medium">Disabled</span>
                                ) : null}
                              </div>
                              {canManage && !data?.sysvolOnly ? (
                                <div className="inline-flex items-center gap-1">
                                  <button
                                    type="button"
                                    disabled={idx === 0}
                                    onClick={() => handleUpdateLink(lk.gpoId, c.containerDn, { moveDirection: 'up' })}
                                    className="p-1 text-[#64748B] hover:text-[#0F172A] disabled:opacity-30 cursor-pointer"
                                    title="Raise precedence"
                                  >
                                    <ArrowUp className="h-3.5 w-3.5" />
                                  </button>
                                  <button
                                    type="button"
                                    disabled={idx === c.links.length - 1}
                                    onClick={() => handleUpdateLink(lk.gpoId, c.containerDn, { moveDirection: 'down' })}
                                    className="p-1 text-[#64748B] hover:text-[#0F172A] disabled:opacity-30 cursor-pointer"
                                    title="Lower precedence"
                                  >
                                    <ArrowDown className="h-3.5 w-3.5" />
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => handleUpdateLink(lk.gpoId, c.containerDn, { enforced: !lk.enforced })}
                                    className="px-1.5 py-0.5 rounded text-[11px] border border-[#CBD5E1] bg-white text-[#334155] hover:bg-[#F1F5F9] cursor-pointer"
                                  >
                                    {lk.enforced ? 'Unenforce' : 'Enforce'}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => handleUpdateLink(lk.gpoId, c.containerDn, { enabled: !lk.enabled })}
                                    className="px-1.5 py-0.5 rounded text-[11px] border border-[#CBD5E1] bg-white text-[#334155] hover:bg-[#F1F5F9] cursor-pointer"
                                  >
                                    {lk.enabled ? 'Disable' : 'Enable'}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => handleUnlink(lk.gpoId, c.containerDn)}
                                    className="p-1 text-[#B91C1C] hover:bg-[#FEF2F2] rounded cursor-pointer"
                                    title="Unlink GPO"
                                  >
                                    <Unlink className="h-3.5 w-3.5" />
                                  </button>
                                </div>
                              ) : null}
                            </div>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      {canManage && !data?.sysvolOnly ? (
                        <Button
                          variant="secondary"
                          size="sm"
                          onClick={() => {
                            setQuickLinkContainer(c);
                            setQuickLinkGpoId(sortedGpoOptions[0]?.id || '');
                            setQuickLinkEnforced(false);
                            setQuickLinkEnabled(true);
                          }}
                          disabled={sortedGpoOptions.length === 0}
                        >
                          <Link2 className="h-3.5 w-3.5" />
                          Link GPO
                        </Button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <TableFooter
            startOffset={containerTable.startOffset}
            visibleCount={containerTable.visibleRows.length}
            total={containerTable.total}
            hasMore={containerTable.hasMore}
            currentPage={containerTable.currentPage}
            totalPages={containerTable.totalPages}
            onLoadMore={containerTable.loadMore}
            onGoToPage={containerTable.goToPage}
            sentinelRef={containerTable.sentinelRef}
          />
        </section>
      )}

      {/* Create GPO Drawer */}
      <Drawer
        open={createOpen}
        title="Create Group Policy Object"
        subtitle={data?.baseDn || status.baseDn || ''}
        onClose={() => setCreateOpen(false)}
        widthClass="max-w-lg"
        footer={
          <>
            <Button variant="secondary" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="create-gpo-form"
              variant="primary"
              disabled={busyAction === 'create' || newName.trim().length < 2}
            >
              {busyAction === 'create' ? 'Creating...' : 'Create GPO'}
            </Button>
          </>
        }
      >
        <form id="create-gpo-form" onSubmit={handleCreateGpo} className="space-y-4">
          <Field label="Display Name" required>
            <input
              type="text"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="e.g. Corporate Firewall Baseline"
              className={inputCls}
              required
              autoFocus
            />
          </Field>
          <Field label="Description">
            <textarea
              rows={2}
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              placeholder="Optional summary of settings managed by this GPO"
              className={inputCls}
            />
          </Field>
          <Field label="GPO Status">
            <select
              value={newStatus}
              onChange={(e) => setNewStatus(e.target.value as GpoStatusMode)}
              className={inputCls}
            >
              <option value="enabled">Enabled (User & Computer)</option>
              <option value="computer_disabled">Computer configuration disabled</option>
              <option value="user_disabled">User configuration disabled</option>
              <option value="all_disabled">All settings disabled</option>
            </select>
          </Field>
          <Field label="WMI Filter (optional)">
            <input
              type="text"
              value={newWmiFilter}
              onChange={(e) => setNewWmiFilter(e.target.value)}
              placeholder="e.g. Windows 10/11 Workstations"
              className={inputCls}
            />
          </Field>
          <div className="border-t border-[#E2E8F0] pt-4 space-y-3">
            <Field label="Initial Link Container (optional)" hint="You can also link or unlink additional OUs later.">
              <select
                value={newLinkContainer}
                onChange={(e) => setNewLinkContainer(e.target.value)}
                className={inputCls}
              >
                <option value="">Do not link yet</option>
                {sortedContainers.map((c) => (
                  <option key={c.containerDn} value={c.containerDn}>
                    {c.isDomainRoot ? `${c.containerName} (Domain Root)` : `${c.containerName} — ${c.containerDn}`}
                  </option>
                ))}
              </select>
            </Field>
            {newLinkContainer ? (
              <div className="space-y-1 pl-1">
                <ToggleSwitch
                  checked={newLinkEnabled}
                  onChange={setNewLinkEnabled}
                  label="Link enabled"
                />
                <ToggleSwitch
                  checked={newLinkEnforced}
                  onChange={setNewLinkEnforced}
                  label="Enforced (No Override)"
                  description="Prevents child containers with Block Inheritance from bypassing this GPO."
                />
              </div>
            ) : null}
          </div>
          <CommandPreview
            command={`samba-tool gpo create "${newName.trim() || '<name>'}"${newLinkContainer ? ` && ldbmodify gPLink on "${newLinkContainer}"` : ''}`}
          />
        </form>
      </Drawer>

      {/* Edit GPO Drawer */}
      <Drawer
        open={Boolean(selectedGpo)}
        title={selectedGpo?.displayName || 'Manage GPO'}
        subtitle={selectedGpo?.id || ''}
        onClose={() => setSelectedGpoId(null)}
        widthClass={drawerTab === 'settings' ? 'max-w-4xl' : 'max-w-2xl'}
        footer={
          selectedGpo ? (
            <div className="w-full flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                {canManage ? (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => handleBackupGpo(selectedGpo)}
                    disabled={busyAction === `backup-${selectedGpo.id}`}
                  >
                    <Archive className="h-3.5 w-3.5" />
                    {busyAction === `backup-${selectedGpo.id}` ? 'Backing up...' : 'Backup GPO'}
                  </Button>
                ) : null}
                {canManage && !selectedGpo.builtIn && !data?.sysvolOnly ? (
                  <Button
                    variant="danger"
                    size="sm"
                    onClick={() => setDeleteTarget(selectedGpo)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Delete
                  </Button>
                ) : null}
              </div>
              <div className="flex items-center gap-2">
                <Button variant="secondary" onClick={() => setSelectedGpoId(null)}>
                  Close
                </Button>
                {drawerTab === 'general' && canManage && !data?.sysvolOnly ? (
                  <Button
                    type="submit"
                    form="edit-gpo-general-form"
                    variant="primary"
                    disabled={busyAction === 'save-general'}
                  >
                    {busyAction === 'save-general' ? 'Saving...' : 'Save Changes'}
                  </Button>
                ) : drawerTab === 'settings' && canManage ? (
                  <Button
                    variant="primary"
                    disabled={busyAction === 'save-settings' || settingsLoading || !gpoSettings || !settingsDirty}
                    onClick={handleSaveSettings}
                  >
                    {busyAction === 'save-settings' ? 'Saving...' : 'Save Settings'}
                  </Button>
                ) : null}
              </div>
            </div>
          ) : null
        }
      >
        {selectedGpo ? (
          <div className="space-y-5">
            {drawerError ? (
              <NoticeBanner tone="error" onDismiss={() => setDrawerError(null)}>
                {drawerError}
              </NoticeBanner>
            ) : null}

            <div className="flex flex-wrap items-center gap-1 border-b border-[#E2E8F0]">
              {(
                [
                  { id: 'general', label: 'General' },
                  { id: 'settings', label: 'Settings' },
                  { id: 'links', label: `Links (${selectedGpo.links.length})` },
                  { id: 'security', label: `Security Filtering (${selectedGpo.security.length})` },
                ] as const
              ).map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => {
                    setDrawerTab(t.id);
                    if (t.id === 'settings' && !gpoSettings && !settingsLoading && selectedGpo) {
                      void loadGpoSettings(selectedGpo.id);
                    }
                  }}
                  className={`px-3.5 py-2 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
                    drawerTab === t.id
                      ? 'border-[#0066CC] text-[#0052A3]'
                      : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            {drawerTab === 'general' ? (
              <form id="edit-gpo-general-form" onSubmit={handleSaveGeneral} className="space-y-4">
                <Field label="Display Name" required>
                  <input
                    type="text"
                    value={editName}
                    onChange={(e) => setEditName(e.target.value)}
                    disabled={!canManage || Boolean(data?.sysvolOnly)}
                    className={inputCls}
                    required
                  />
                </Field>
                <Field label="Description">
                  <textarea
                    rows={2}
                    value={editDesc}
                    onChange={(e) => setEditDesc(e.target.value)}
                    disabled={!canManage || Boolean(data?.sysvolOnly)}
                    className={inputCls}
                  />
                </Field>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <Field label="GPO Status">
                    <select
                      value={editStatus}
                      onChange={(e) => setEditStatus(e.target.value as GpoStatusMode)}
                      disabled={!canManage || Boolean(data?.sysvolOnly)}
                      className={inputCls}
                    >
                      <option value="enabled">Enabled (User & Computer)</option>
                      <option value="computer_disabled">Computer configuration disabled</option>
                      <option value="user_disabled">User configuration disabled</option>
                      <option value="all_disabled">All settings disabled</option>
                    </select>
                  </Field>
                  <Field label="WMI Filter">
                    <input
                      type="text"
                      value={editWmiFilter}
                      onChange={(e) => setEditWmiFilter(e.target.value)}
                      disabled={!canManage || Boolean(data?.sysvolOnly)}
                      placeholder="None"
                      className={inputCls}
                    />
                  </Field>
                </div>

                <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-4 grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div>
                    <p className="text-[#64748B]">Distinguished Name</p>
                    <p className="mt-0.5 font-mono text-[#0F172A] break-all">{selectedGpo.dn}</p>
                  </div>
                  <div>
                    <p className="text-[#64748B]">SYSVOL Path</p>
                    <p className="mt-0.5 font-mono text-[#0F172A] break-all">{selectedGpo.gpcFileSysPath}</p>
                  </div>
                  <div>
                    <p className="text-[#64748B]">Version (User / Computer)</p>
                    <p className="mt-0.5 font-mono text-[#0F172A] tabular-nums">
                      {selectedGpo.userVersion} / {selectedGpo.computerVersion}
                    </p>
                  </div>
                  <div>
                    <p className="text-[#64748B]">Created / Modified</p>
                    <p className="mt-0.5 text-[#0F172A] tabular-nums">
                      {formatDateTime(selectedGpo.createdAt)} · {formatRelativeTime(selectedGpo.modifiedAt)}
                    </p>
                  </div>
                </div>
                {selectedGpo.builtIn ? (
                  <p className="text-xs text-[#64748B]">
                    Built-in default policy: deletion is disabled to protect domain integrity.
                  </p>
                ) : null}
                <CommandPreview
                  command={`ldbmodify -H /var/lib/samba/private/sam.ldb  # CN=${selectedGpo.id},CN=Policies,CN=System,${data?.baseDn || ''}`}
                />
              </form>
            ) : drawerTab === 'settings' ? (
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-3 rounded-md border border-[#E2E8F0] bg-[#F9FAFB] px-3.5 py-2.5">
                  <p className="text-xs text-[#475569]">
                    Browse ADMX templates in a full-page tree with 3-state editing and help text.
                  </p>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      const id = selectedGpo.id;
                      setSelectedGpoId(null);
                      setEditingFullGpoId(id);
                    }}
                  >
                    <Maximize2 className="h-3.5 w-3.5" />
                    Open Policy Editor
                  </Button>
                </div>
                <GpoSettingsEditor
                  gpoId={selectedGpo.id}
                  settings={gpoSettings}
                  loading={settingsLoading}
                  canManage={canManage}
                  dirty={settingsDirty}
                  onChange={(next, scopeChanged) => {
                    setGpoSettings(next);
                    setSettingsDirty(true);
                    if (scopeChanged === 'computer' || scopeChanged === 'both') {
                      setSettingsComputerChanged(true);
                    }
                    if (scopeChanged === 'user' || scopeChanged === 'both') {
                      setSettingsUserChanged(true);
                    }
                  }}
                />
              </div>
            ) : drawerTab === 'links' ? (
              <div className="space-y-5">
                {canManage && !data?.sysvolOnly ? (
                  <div className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-4 space-y-3">
                    <p className="text-xs font-semibold text-[#0F172A]">Link to Container or OU</p>
                    <div className="flex flex-col sm:flex-row gap-2.5 items-stretch sm:items-end">
                      <div className="flex-1 min-w-0">
                        <select
                          value={addLinkContainerDn}
                          onChange={(e) => setAddLinkContainerDn(e.target.value)}
                          className={inputCls}
                        >
                          {sortedContainers.map((c) => (
                            <option key={c.containerDn} value={c.containerDn}>
                              {c.isDomainRoot ? `${c.containerName} (Domain Root)` : c.containerName}
                            </option>
                          ))}
                        </select>
                      </div>
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={!addLinkContainerDn || busyAction === 'add-link'}
                        onClick={() => handleAddLink(selectedGpo.id, addLinkContainerDn, addLinkEnforced, addLinkEnabled)}
                      >
                        <Link2 className="h-3.5 w-3.5" />
                        Link GPO
                      </Button>
                    </div>
                    <div className="flex flex-wrap items-center gap-5 text-xs text-[#334155]">
                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={addLinkEnabled}
                          onChange={(e) => setAddLinkEnabled(e.target.checked)}
                        />
                        Link enabled
                      </label>
                      <label className="inline-flex items-center gap-2 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={addLinkEnforced}
                          onChange={(e) => setAddLinkEnforced(e.target.checked)}
                        />
                        Enforced (No Override)
                      </label>
                    </div>
                  </div>
                ) : null}

                {selectedGpo.links.length === 0 ? (
                  <p className="text-sm text-[#64748B] py-4">
                    This GPO is not currently linked to the domain root or any Organizational Unit.
                  </p>
                ) : (
                  <div className="divide-y divide-[#E2E8F0] rounded-md border border-[#E2E8F0]">
                    {selectedGpo.links.map((lk) => (
                      <div key={lk.containerDn} className="p-4 flex flex-wrap items-center justify-between gap-3">
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-[#0F172A]">
                            {lk.containerName}
                            {lk.isDomainRoot ? (
                              <span className="ml-2 text-xs font-normal text-[#64748B]">(Domain Root)</span>
                            ) : null}
                          </p>
                          <p className="mt-0.5 font-mono text-[11px] text-[#64748B] break-all">
                            {lk.containerDn} · Link order #{lk.order}
                          </p>
                        </div>
                        {canManage && !data?.sysvolOnly ? (
                          <div className="flex flex-wrap items-center gap-2">
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => handleUpdateLink(selectedGpo.id, lk.containerDn, { enforced: !lk.enforced })}
                            >
                              {lk.enforced ? 'Enforced' : 'Not enforced'}
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => handleUpdateLink(selectedGpo.id, lk.containerDn, { enabled: !lk.enabled })}
                            >
                              {lk.enabled ? 'Enabled' : 'Disabled'}
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              className="text-[#B91C1C] hover:bg-[#FEF2F2]"
                              onClick={() => handleUnlink(selectedGpo.id, lk.containerDn)}
                            >
                              <Unlink className="h-3.5 w-3.5" />
                              Unlink
                            </Button>
                          </div>
                        ) : (
                          <div className="text-xs text-[#475569]">
                            {lk.enforced ? 'Enforced' : 'Normal'} · {lk.enabled ? 'Enabled' : 'Disabled'}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-5">
                {canManage && !data?.sysvolOnly ? (
                  <div className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-4 space-y-3">
                    <p className="text-xs font-semibold text-[#0F172A]">Add or Update Principal Permission</p>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <Field label="User or Group">
                        <select
                          value={addPrincipal}
                          onChange={(e) => setAddPrincipal(e.target.value)}
                          className={inputCls}
                        >
                          {sortedPrincipals.map((p) => (
                            <option key={`${p.type}-${p.name}`} value={p.name}>
                              {p.name}
                            </option>
                          ))}
                        </select>
                      </Field>
                      <Field label="Permission">
                        <select
                          value={addPermission}
                          onChange={(e) => setAddPermission(e.target.value as GpoSecurityPermission)}
                          className={inputCls}
                        >
                          {GPO_PERMISSION_OPTIONS.map((opt) => (
                            <option key={opt.value} value={opt.value}>
                              {opt.label}
                            </option>
                          ))}
                        </select>
                      </Field>
                    </div>
                    <div className="flex justify-end">
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={!addPrincipal || Boolean(busyAction?.startsWith('sec-'))}
                        onClick={() => handleSetSecurity(selectedGpo.id, addPrincipal, addPermission)}
                      >
                        Apply Permission
                      </Button>
                    </div>
                  </div>
                ) : null}

                <div className="divide-y divide-[#E2E8F0] rounded-md border border-[#E2E8F0]">
                  {selectedGpo.security.length === 0 ? (
                    <p className="px-4 py-5 text-sm text-[#64748B]">No explicit security entries reported.</p>
                  ) : (
                    selectedGpo.security.map((ace) => (
                      <div key={ace.id} className="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
                        <div className="min-w-0">
                          <p className="text-sm font-medium text-[#0F172A]">
                            {ace.principal}
                            {ace.inherited ? (
                              <span className="ml-2 text-xs font-normal text-[#64748B]">(inherited)</span>
                            ) : null}
                          </p>
                          <p className="text-xs text-[#64748B] capitalize">{ace.principalType.replace('_', ' ')}</p>
                        </div>
                        <div className="flex items-center gap-2">
                          {canManage && !ace.inherited && !data?.sysvolOnly ? (
                            <>
                              <select
                                value={ace.permission}
                                onChange={(e) =>
                                  handleSetSecurity(selectedGpo.id, ace.principal, e.target.value as GpoSecurityPermission)
                                }
                                className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A]"
                              >
                                {GPO_PERMISSION_OPTIONS.map((opt) => (
                                  <option key={opt.value} value={opt.value}>
                                    {opt.label}
                                  </option>
                                ))}
                              </select>
                              <button
                                type="button"
                                aria-label={`Remove ${ace.principal}`}
                                onClick={() => handleRemoveSecurity(selectedGpo.id, ace.principal)}
                                className="p-1.5 text-[#B91C1C] hover:bg-[#FEF2F2] rounded cursor-pointer"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </>
                          ) : (
                            <span className="text-xs font-medium text-[#334155]">
                              {GPO_PERMISSION_OPTIONS.find((o) => o.value === ace.permission)?.label || ace.permission}
                            </span>
                          )}
                        </div>
                      </div>
                    ))
                  )}
                </div>
                <CommandPreview command={`samba-tool dsacl get --objectdn="${selectedGpo.dn}"`} />
              </div>
            )}
          </div>
        ) : null}
      </Drawer>

      {/* Quick Link Modal (from Container Links tab) */}
      {quickLinkContainer ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-[#0F172A]/30" onClick={() => setQuickLinkContainer(null)} aria-hidden="true" />
          <div role="dialog" aria-modal="true" className="relative z-10 w-full max-w-md rounded-lg border border-[#E2E8F0] bg-white shadow-xl overflow-hidden">
            <div className="flex items-center justify-between border-b border-[#E2E8F0] px-5 py-3.5">
              <h3 className="text-sm font-semibold text-[#0F172A]">Link GPO to {quickLinkContainer.containerName}</h3>
              <button
                type="button"
                onClick={() => setQuickLinkContainer(null)}
                className="p-1 text-[#64748B] hover:text-[#0F172A] cursor-pointer"
                aria-label="Close"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="p-5 space-y-4">
              <p className="font-mono text-xs text-[#64748B] break-all">{quickLinkContainer.containerDn}</p>
              <Field label="Group Policy Object">
                <select
                  value={quickLinkGpoId}
                  onChange={(e) => setQuickLinkGpoId(e.target.value)}
                  className={inputCls}
                >
                  {sortedGpoOptions.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.displayName}
                    </option>
                  ))}
                </select>
              </Field>
              <div className="space-y-1">
                <ToggleSwitch checked={quickLinkEnabled} onChange={setQuickLinkEnabled} label="Link enabled" />
                <ToggleSwitch checked={quickLinkEnforced} onChange={setQuickLinkEnforced} label="Enforced (No Override)" />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <Button variant="secondary" onClick={() => setQuickLinkContainer(null)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  disabled={!quickLinkGpoId || busyAction === 'add-link'}
                  onClick={() => handleAddLink(quickLinkGpoId, quickLinkContainer.containerDn, quickLinkEnforced, quickLinkEnabled)}
                >
                  Link GPO
                </Button>
              </div>
            </div>
          </div>
        </div>
      ) : null}

      {/* Delete GPO Confirmation */}
      <ConfirmModal
        open={Boolean(deleteTarget)}
        title={`Delete GPO "${deleteTarget?.displayName || ''}"?`}
        description="This permanently removes the Group Policy Object from Active Directory and SYSVOL, and unlinks it from all containers."
        confirmLabel="Delete GPO"
        expectedText="DELETE"
        busy={busyAction === 'delete'}
        onConfirm={handleDeleteGpo}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
