import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { FolderOpen, Plus, RefreshCw, Trash2 } from 'lucide-react';
import type { AuthUser, FleetShareEntry, FleetShareServerStatus, FleetSharesResponse, SambaRole, SmbShare } from '../types.ts';
import type { PeerWithSession } from './SettingsView.tsx';
import { ApiError, apiFetch, apiFetchForPeer } from '../api.ts';
import { FolderBrowserModal } from './FolderBrowserModal.tsx';
import {
  buildZfsShadowCopyDefaults,
  getExtraOptionValue,
  MANAGED_SHARE_EXTRA_KEYS,
  setExtraOptionValue,
} from '../lib/smbVfsOptions.ts';
import {
  Button,
  CommandPreview,
  ConfirmModal,
  Drawer,
  EmptyState,
  Field,
  inputCls,
  monoInputCls,
  NoticeBanner,
  StatusText,
  ToggleSwitch,
} from './UiPrimitives.tsx';
import { SortableHeader, TableFooter, TableSearchInput, useClientTable } from './TableControls.tsx';

type PermLevel = 'none' | 'read' | 'write' | 'admin' | 'deny';

interface PrincipalLists {
  role?: SambaRole;
  isDomainJoined?: boolean;
  unix: string[];
  adUsers: Array<{ name: string; displayName: string; domainPrincipal: string }>;
  adGroups: Array<{ name: string; displayName: string; domainPrincipal: string }>;
}

const VFS_MODULES = ['acl_xattr', 'recycle', 'shadow_copy2', 'fruit', 'streams_xattr', 'full_audit'];

function emptyShare(): SmbShare {
  return {
    id: '',
    name: '',
    path: '/srv/samba/',
    comment: '',
    browseable: true,
    readOnly: false,
    guestOk: false,
    validUsers: [],
    invalidUsers: [],
    readList: [],
    writeList: [],
    adminUsers: [],
    forceUser: '',
    forceGroup: '',
    createMask: '0664',
    directoryMask: '0775',
    vfsObjects: ['acl_xattr'],
    extraOptions: [],
  };
}

function getLevel(share: SmbShare, principal: string): PermLevel {
  const lower = principal.toLowerCase();
  if (share.invalidUsers.some((p) => p.toLowerCase() === lower)) return 'deny';
  if (share.adminUsers.some((p) => p.toLowerCase() === lower)) return 'admin';
  if (share.writeList.some((p) => p.toLowerCase() === lower)) return 'write';
  if (share.readList.some((p) => p.toLowerCase() === lower)) return 'read';
  if (share.validUsers.some((p) => p.toLowerCase() === lower)) return share.readOnly ? 'read' : 'write';
  return 'none';
}

function setLevel(share: SmbShare, principal: string, level: PermLevel): SmbShare {
  const lower = principal.toLowerCase();
  const strip = (arr: string[]) => arr.filter((p) => p.toLowerCase() !== lower);
  const next: SmbShare = {
    ...share,
    validUsers: strip(share.validUsers),
    invalidUsers: strip(share.invalidUsers),
    readList: strip(share.readList),
    writeList: strip(share.writeList),
    adminUsers: strip(share.adminUsers),
  };
  if (level === 'deny') next.invalidUsers.push(principal);
  if (level === 'read') {
    next.validUsers.push(principal);
    next.readList.push(principal);
  }
  if (level === 'write') {
    next.validUsers.push(principal);
    next.writeList.push(principal);
  }
  if (level === 'admin') {
    next.validUsers.push(principal);
    next.adminUsers.push(principal);
  }
  return next;
}

export function SharesView({
  user,
  serverRole,
  peers = [],
  isRemoteContext = false,
  localHostname = 'local',
  onRequestPeerAuth,
  onNotify,
}: {
  user: AuthUser;
  serverRole?: SambaRole;
  peers?: PeerWithSession[];
  isRemoteContext?: boolean;
  localHostname?: string;
  onRequestPeerAuth?: (peer: PeerWithSession, error?: string | null) => void;
  onNotify: (msg: string) => void;
}) {
  const canEdit = user.role === 'root' || user.capabilities.manageShares;
  const unifiedAvailable = user.accountType === 'ad' && !isRemoteContext && peers.length > 0;
  const localIsDomainJoined = serverRole === 'ad_dc' || serverRole === 'member';

  const [shares, setShares] = useState<Array<FleetShareEntry | SmbShare>>([]);
  const [fleetServers, setFleetServers] = useState<FleetShareServerStatus[]>([]);
  const [serverFilter, setServerFilter] = useState<string>(unifiedAvailable ? 'all' : 'local');
  const [principals, setPrincipals] = useState<PrincipalLists>({ unix: [], adUsers: [], adGroups: [] });
  const [principalsLoading, setPrincipalsLoading] = useState(false);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editing, setEditing] = useState<SmbShare | null>(null);
  const [targetServerId, setTargetServerId] = useState<string>('local');
  const [isNew, setIsNew] = useState(false);
  const [drawerTab, setDrawerTab] = useState<'general' | 'permissions' | 'advanced'>('general');
  const [showAdGroups, setShowAdGroups] = useState<boolean>(localIsDomainJoined);
  const [showUnixGroups, setShowUnixGroups] = useState<boolean>(!localIsDomainJoined);
  const [showAdUsers, setShowAdUsers] = useState<boolean>(false);
  const [customPrincipal, setCustomPrincipal] = useState('');
  const [newExtraKey, setNewExtraKey] = useState('');
  const [newExtraVal, setNewExtraVal] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<{ share: SmbShare; serverId: string; serverName: string } | null>(null);
  const [browseOpen, setBrowseOpen] = useState(false);

  const isTargetDomainJoined = useCallback(
    (srvId: string, loadedPrincipals?: PrincipalLists) => {
      if (loadedPrincipals && typeof loadedPrincipals.isDomainJoined === 'boolean') {
        return loadedPrincipals.isDomainJoined;
      }
      if (srvId === 'local' || !unifiedAvailable) {
        if (typeof serverRole === 'string') return serverRole === 'ad_dc' || serverRole === 'member';
        return user.accountType === 'ad';
      }
      const peer = peers.find((p) => p.id === srvId);
      if (peer?.roleHint) return peer.roleHint === 'ad_dc' || peer.roleHint === 'member';
      return localIsDomainJoined || user.accountType === 'ad';
    },
    [localIsDomainJoined, peers, serverRole, unifiedAvailable, user.accountType]
  );

  const applyPrincipalToggleDefaults = useCallback((domainJoined: boolean) => {
    setShowAdGroups(domainJoined);
    setShowUnixGroups(!domainJoined);
    setShowAdUsers(false);
  }, []);

  const browseFetchFn = useCallback(
    <T,>(url: string, opts?: RequestInit) =>
      unifiedAvailable ? apiFetchForPeer<T>(targetServerId, url, opts) : apiFetch<T>(url, opts),
    [unifiedAvailable, targetServerId]
  );

  const handleBrowsePeerAuth = useCallback(
    (msg: string) => {
      const peer = peers.find((p) => p.id === targetServerId);
      if (peer && onRequestPeerAuth) {
        setBrowseOpen(false);
        onRequestPeerAuth(peer, msg);
      }
    },
    [peers, targetServerId, onRequestPeerAuth]
  );

  const handleBrowseSelect = useCallback((selectedPath: string) => {
    setEditing((prev) => (prev ? { ...prev, path: selectedPath } : prev));
  }, []);

  const handleBrowseClose = useCallback(() => {
    setBrowseOpen(false);
  }, []);

  useEffect(() => {
    if (!unifiedAvailable) {
      setServerFilter('local');
    }
  }, [unifiedAvailable]);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      if (unifiedAvailable) {
        const [fRes, pRes] = await Promise.all([
          apiFetch<FleetSharesResponse>('/api/fleet/shares'),
          apiFetchForPeer<PrincipalLists>('local', '/api/principals'),
        ]);
        setShares(fRes.shares);
        setFleetServers(fRes.servers);
        setPrincipals(pRes);
      } else {
        const [sRes, pRes] = await Promise.all([
          apiFetch<{ shares: SmbShare[] }>('/api/shares'),
          apiFetch<PrincipalLists>('/api/principals'),
        ]);
        setShares(sRes.shares);
        setFleetServers([]);
        setPrincipals(pRes);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load shares.');
    } finally {
      setLoading(false);
    }
  }, [unifiedAvailable]);

  useEffect(() => {
    void load();
  }, [load]);

  const loadPrincipalsForServer = useCallback(
    async (serverId: string, resetToggles = false) => {
      if (!unifiedAvailable) return;
      setPrincipalsLoading(true);
      try {
        const pRes = await apiFetchForPeer<PrincipalLists>(serverId, '/api/principals');
        setPrincipals(pRes);
        if (resetToggles) {
          applyPrincipalToggleDefaults(isTargetDomainJoined(serverId, pRes));
        }
      } catch (err) {
        if (err instanceof ApiError && err.needsPeerAuth && onRequestPeerAuth) {
          const peer = peers.find((p) => p.id === serverId);
          if (peer) onRequestPeerAuth(peer, err.message);
        }
      } finally {
        setPrincipalsLoading(false);
      }
    },
    [applyPrincipalToggleDefaults, isTargetDomainJoined, onRequestPeerAuth, peers, unifiedAvailable]
  );

  const serverLabelById = useMemo(() => {
    const map = new Map<string, string>();
    map.set('local', localHostname);
    for (const s of fleetServers) map.set(s.serverId, s.name);
    for (const p of peers) map.set(p.id, p.name);
    return map;
  }, [fleetServers, localHostname, peers]);

  const degradedServers = useMemo(
    () => fleetServers.filter((s) => s.status !== 'ok'),
    [fleetServers]
  );

  const targetServerOptions = useMemo(() => {
    const opts: Array<{ id: string; name: string; disabled?: boolean; note?: string }> = [
      { id: 'local', name: `Local: ${localHostname}` },
    ];
    for (const peer of peers) {
      const fleetMeta = fleetServers.find((s) => s.serverId === peer.id);
      opts.push({
        id: peer.id,
        name: peer.name,
        disabled: fleetMeta?.status === 'offline',
        note: fleetMeta?.status === 'offline' ? 'offline' : fleetMeta?.status === 'auth_required' ? 'sign in required' : undefined,
      });
    }
    return opts;
  }, [fleetServers, localHostname, peers]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return shares.filter((s) => {
      const entry = s as FleetShareEntry;
      if (unifiedAvailable && serverFilter !== 'all' && entry.serverId && entry.serverId !== serverFilter) {
        return false;
      }
      if (!q) return true;
      return (
        s.name.toLowerCase().includes(q) ||
        s.path.toLowerCase().includes(q) ||
        s.comment.toLowerCase().includes(q) ||
        (entry.serverName || '').toLowerCase().includes(q) ||
        s.validUsers.some((p) => p.toLowerCase().includes(q))
      );
    });
  }, [shares, query, unifiedAvailable, serverFilter]);

  const sharesTable = useClientTable(filtered, {
    defaultSortKey: 'name',
    defaultSortDir: 'asc',
    resetKey: `${query}|${serverFilter}`,
    getValue: (s, key) => {
      const entry = s as FleetShareEntry;
      switch (key) {
        case 'name': return s.name;
        case 'server': return entry.serverName || localHostname;
        case 'path': return s.path;
        case 'access': return s.readOnly ? 'Read-only' : 'Read / write';
        case 'principals': return s.validUsers.join(', ');
        case 'sessions': return s.activeConnections ?? 0;
        default: return s.name;
      }
    },
  });

  const unixGroupsList = useMemo(
    () => principals.unix.filter((p) => p.startsWith('@')),
    [principals.unix]
  );

  const assignedPrincipalSet = useMemo(() => {
    const set = new Set<string>();
    if (!editing) return set;
    for (const p of [
      ...editing.validUsers,
      ...editing.readList,
      ...editing.writeList,
      ...editing.adminUsers,
      ...editing.invalidUsers,
    ]) {
      set.add(p);
    }
    return set;
  }, [editing]);

  const knownPrincipals = useMemo(() => {
    const list = new Set<string>();
    if (showAdGroups) {
      for (const g of principals.adGroups) list.add(g.domainPrincipal);
    }
    if (showUnixGroups) {
      for (const g of unixGroupsList) list.add(g);
    }
    if (showAdUsers) {
      for (const u of principals.adUsers) list.add(u.domainPrincipal);
    }
    // Always keep principals explicitly assigned to this share visible so active ACLs are never hidden.
    for (const p of assignedPrincipalSet) list.add(p);
    return Array.from(list).sort((a, b) =>
      a.replace(/^@/, '').localeCompare(b.replace(/^@/, ''), undefined, { numeric: true, sensitivity: 'base' })
    );
  }, [assignedPrincipalSet, principals.adGroups, principals.adUsers, showAdGroups, showAdUsers, showUnixGroups, unixGroupsList]);

  const openCreate = () => {
    const initialTarget =
      unifiedAvailable && serverFilter !== 'all' ? serverFilter : 'local';
    setEditing(emptyShare());
    setTargetServerId(initialTarget);
    setIsNew(true);
    setDrawerTab('general');
    setCustomPrincipal('');
    setNewExtraKey('');
    setNewExtraVal('');
    applyPrincipalToggleDefaults(
      isTargetDomainJoined(initialTarget, initialTarget === 'local' ? principals : undefined)
    );
    setError(null);
    setDrawerOpen(true);
    if (unifiedAvailable) {
      void loadPrincipalsForServer(initialTarget, true);
    }
  };

  const openEdit = (share: SmbShare | FleetShareEntry) => {
    const srvId = unifiedAvailable && 'serverId' in share && share.serverId ? share.serverId : 'local';
    setEditing(JSON.parse(JSON.stringify(share)) as SmbShare);
    setTargetServerId(srvId);
    setIsNew(false);
    setDrawerTab('general');
    setCustomPrincipal('');
    setNewExtraKey('');
    setNewExtraVal('');
    applyPrincipalToggleDefaults(
      isTargetDomainJoined(srvId, srvId === 'local' ? principals : undefined)
    );
    setError(null);
    setDrawerOpen(true);
    if (unifiedAvailable) {
      void loadPrincipalsForServer(srvId, true);
    }
  };

  const handleSave = async () => {
    if (!editing) return;
    setBusy(true);
    setError(null);
    const serverLabel = serverLabelById.get(targetServerId) || targetServerId;
    try {
      const fetchFn = unifiedAvailable
        ? <T,>(url: string, opts?: RequestInit) => apiFetchForPeer<T>(targetServerId, url, opts)
        : apiFetch;
      if (isNew) {
        await fetchFn('/api/shares', { method: 'POST', body: JSON.stringify(editing) });
        onNotify(`Created SMB share [${editing.name}]${unifiedAvailable ? ` on ${serverLabel}` : ''}`);
      } else {
        await fetchFn(`/api/shares/${encodeURIComponent(editing.name)}`, {
          method: 'PUT',
          body: JSON.stringify(editing),
        });
        onNotify(`Updated SMB share [${editing.name}]${unifiedAvailable ? ` on ${serverLabel}` : ''}`);
      }
      setBrowseOpen(false);
      setDrawerOpen(false);
      await load();
    } catch (err) {
      if (err instanceof ApiError && err.needsPeerAuth && onRequestPeerAuth) {
        const peer = peers.find((p) => p.id === targetServerId);
        if (peer) {
          onRequestPeerAuth(peer, err.message);
          return;
        }
      }
      setError(err instanceof Error ? err.message : 'Unable to save share.');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    setError(null);
    try {
      const fetchFn = unifiedAvailable
        ? <T,>(url: string, opts?: RequestInit) => apiFetchForPeer<T>(deleteTarget.serverId, url, opts)
        : apiFetch;
      await fetchFn(`/api/shares/${encodeURIComponent(deleteTarget.share.name)}`, { method: 'DELETE' });
      onNotify(
        `Deleted SMB share [${deleteTarget.share.name}]${unifiedAvailable ? ` on ${deleteTarget.serverName}` : ''}`
      );
      setDeleteTarget(null);
      await load();
    } catch (err) {
      if (err instanceof ApiError && err.needsPeerAuth && onRequestPeerAuth) {
        const peer = peers.find((p) => p.id === deleteTarget.serverId);
        if (peer) {
          onRequestPeerAuth(peer, err.message);
          return;
        }
      }
      setError(err instanceof Error ? err.message : 'Unable to delete share.');
    } finally {
      setBusy(false);
    }
  };

  const shareIniPreview = useMemo(() => {
    if (!editing) return '';
    const lines = [`[${editing.name || 'share-name'}]`];
    if (editing.comment) lines.push(`    comment = ${editing.comment}`);
    lines.push(`    path = ${editing.path}`);
    lines.push(`    browseable = ${editing.browseable ? 'yes' : 'no'}`);
    lines.push(`    read only = ${editing.readOnly ? 'yes' : 'no'}`);
    lines.push(`    guest ok = ${editing.guestOk ? 'yes' : 'no'}`);
    if (editing.validUsers.length) lines.push(`    valid users = ${editing.validUsers.join(' ')}`);
    if (editing.readList.length) lines.push(`    read list = ${editing.readList.join(' ')}`);
    if (editing.writeList.length) lines.push(`    write list = ${editing.writeList.join(' ')}`);
    if (editing.adminUsers.length) lines.push(`    admin users = ${editing.adminUsers.join(' ')}`);
    if (editing.invalidUsers.length) lines.push(`    invalid users = ${editing.invalidUsers.join(' ')}`);
    if (editing.forceUser) lines.push(`    force user = ${editing.forceUser}`);
    if (editing.forceGroup) lines.push(`    force group = ${editing.forceGroup}`);
    if (editing.createMask) lines.push(`    create mask = ${editing.createMask}`);
    if (editing.directoryMask) lines.push(`    directory mask = ${editing.directoryMask}`);
    if (editing.vfsObjects.length) lines.push(`    vfs objects = ${editing.vfsObjects.join(' ')}`);
    for (const extra of editing.extraOptions) {
      if (extra.key.trim() && extra.value.trim()) {
        lines.push(`    ${extra.key.trim()} = ${extra.value.trim()}`);
      }
    }
    return lines.join('\n');
  }, [editing]);

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A]">Shares &amp; Permissions</h1>
          <p className="mt-0.5 text-sm text-[#64748B]">
            {unifiedAvailable
              ? `Unified SMB share management across ${fleetServers.length || peers.length + 1} domain Samba server(s).`
              : 'Manage SMB shares, Unix/Active Directory ACL lists, masks, and VFS modules.'}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="secondary" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
          {canEdit ? (
            <Button variant="primary" onClick={openCreate}>
              <Plus className="h-4 w-4" />
              New Share
            </Button>
          ) : null}
        </div>
      </div>

      {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}

      {unifiedAvailable && degradedServers.length > 0 ? (
        <div className="rounded-md border border-[#FDE68A] bg-[#FFFBEB] px-4 py-3 text-xs text-[#92400E] space-y-2">
          {degradedServers.map((srv) => {
            const peer = peers.find((p) => p.id === srv.serverId);
            return (
              <div key={srv.serverId} className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  <strong className="text-[#78350F]">{srv.name}</strong> ({srv.host}):{' '}
                  {srv.status === 'auth_required'
                    ? srv.error || 'Credentials were not accepted on this server.'
                    : srv.error || 'Server is currently unreachable.'}
                </span>
                {srv.status === 'auth_required' && peer && onRequestPeerAuth ? (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => onRequestPeerAuth(peer, srv.error)}
                  >
                    Sign In
                  </Button>
                ) : (
                  <Button variant="secondary" size="sm" onClick={() => void load()}>
                    Retry
                  </Button>
                )}
              </div>
            );
          })}
        </div>
      ) : null}

      <div className="flex flex-wrap items-center gap-3">
        <TableSearchInput
          value={query}
          onChange={setQuery}
          placeholder="Filter shares by name, path, server, or principal..."
          className="max-w-sm flex-1 min-w-[220px]"
        />
        {unifiedAvailable ? (
          <select
            aria-label="Filter shares by Samba server"
            value={serverFilter}
            onChange={(e) => setServerFilter(e.target.value)}
            className="rounded-md border border-[#CBD5E1] bg-white px-3 py-2 text-xs text-[#0F172A] min-w-[190px]"
          >
            <option value="all">All Servers ({shares.length})</option>
            {fleetServers.map((srv) => (
              <option key={srv.serverId} value={srv.serverId}>
                {srv.isLocal ? `Local: ${srv.name}` : srv.name} ({srv.shareCount})
              </option>
            ))}
          </select>
        ) : null}
      </div>

      {loading ? (
        <div className="rounded-lg border border-[#E2E8F0] bg-white p-6 space-y-3">
          {[1, 2, 3].map((i) => (
            <div key={i} className="h-10 rounded bg-[#F1F5F9] animate-pulse" />
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No SMB shares match"
          description="Create your first SMB share to start serving files to Unix or Active Directory users."
          action={canEdit ? <Button variant="primary" onClick={openCreate}>Create First Share</Button> : undefined}
        />
      ) : (
        <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                <tr>
                  <SortableHeader label="Share" sortKey="name" activeKey={sharesTable.sortKey} sortDir={sharesTable.sortDir} onSort={sharesTable.toggleSort} />
                  {unifiedAvailable ? (
                    <SortableHeader label="Server" sortKey="server" activeKey={sharesTable.sortKey} sortDir={sharesTable.sortDir} onSort={sharesTable.toggleSort} className="px-4" />
                  ) : null}
                  <SortableHeader label="Path" sortKey="path" activeKey={sharesTable.sortKey} sortDir={sharesTable.sortDir} onSort={sharesTable.toggleSort} className="px-4" />
                  <SortableHeader label="Access" sortKey="access" activeKey={sharesTable.sortKey} sortDir={sharesTable.sortDir} onSort={sharesTable.toggleSort} className="px-4" />
                  <SortableHeader label="Principals" sortKey="principals" activeKey={sharesTable.sortKey} sortDir={sharesTable.sortDir} onSort={sharesTable.toggleSort} className="px-4" />
                  <SortableHeader label="Sessions" sortKey="sessions" activeKey={sharesTable.sortKey} sortDir={sharesTable.sortDir} onSort={sharesTable.toggleSort} align="right" className="px-4" />
                  <th className="px-5 py-3 text-xs font-semibold uppercase tracking-wider text-[#64748B] text-right whitespace-nowrap">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {sharesTable.visibleRows.map((share) => {
                  const entry = share as FleetShareEntry;
                  const rowServerId = entry.serverId || 'local';
                  const rowServerName = entry.serverName || localHostname;
                  const protectedShare = ['sysvol', 'netlogon'].includes(share.name.toLowerCase());
                  return (
                    <tr key={`${rowServerId}:${share.name}`} className="hover:bg-[#F8FAFC]">
                      <td className="px-5 py-3">
                        <p className="font-mono font-medium text-[#0F172A]">{share.name}</p>
                        {share.comment ? <p className="text-xs text-[#64748B]">{share.comment}</p> : null}
                      </td>
                      {unifiedAvailable ? (
                        <td className="px-4 py-3 text-xs whitespace-nowrap">
                          <p className="font-medium text-[#0F172A]">{rowServerName}</p>
                          <p className="font-mono text-[11px] text-[#64748B]">
                            {entry.isLocal ? 'Local host' : entry.serverHost}
                          </p>
                        </td>
                      ) : null}
                      <td className="px-4 py-3 font-mono text-xs text-[#334155]">{share.path}</td>
                      <td className="px-4 py-3 text-xs whitespace-nowrap">
                        <StatusText tone={share.readOnly ? 'warn' : 'ok'}>
                          {share.readOnly ? 'Read-only' : 'Read / write'}
                        </StatusText>
                        <span className="text-[#94A3B8] mx-1.5">·</span>
                        <span className="text-[#64748B]">{share.browseable ? 'Visible' : 'Hidden'}</span>
                        {share.guestOk ? (
                          <>
                            <span className="text-[#94A3B8] mx-1.5">·</span>
                            <span className="text-[#B45309]">Guest</span>
                          </>
                        ) : null}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-[#475569] max-w-[240px] truncate">
                        {share.validUsers.length > 0 ? share.validUsers.join(', ') : 'Default policy'}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs tabular-nums text-[#0F172A]">
                        {share.activeConnections ?? 0}
                      </td>
                      <td className="px-5 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <Button variant="ghost" size="sm" onClick={() => openEdit(share)}>
                            {canEdit ? 'Edit' : 'View'}
                          </Button>
                          {canEdit && !protectedShare ? (
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={() => setDeleteTarget({ share, serverId: rowServerId, serverName: rowServerName })}
                            >
                              <Trash2 className="h-3.5 w-3.5 text-[#B91C1C]" />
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
            startOffset={sharesTable.startOffset}
            visibleCount={sharesTable.visibleRows.length}
            total={sharesTable.total}
            hasMore={sharesTable.hasMore}
            pageSize={sharesTable.pageSize}
            currentPage={sharesTable.currentPage}
            totalPages={sharesTable.totalPages}
            onLoadMore={sharesTable.loadMore}
            onGoToPage={sharesTable.goToPage}
            sentinelRef={sharesTable.sentinelRef}
          />
        </div>
      )}

      <Drawer
        open={drawerOpen}
        title={isNew ? 'Create SMB Share' : `Share: ${editing?.name || ''}`}
        subtitle={
          unifiedAvailable
            ? `${serverLabelById.get(targetServerId) || targetServerId} · ${editing?.path || ''}`
            : editing?.path
        }
        onClose={() => {
          setBrowseOpen(false);
          setDrawerOpen(false);
        }}
        footer={
          <>
            <Button
              variant="secondary"
              onClick={() => {
                setBrowseOpen(false);
                setDrawerOpen(false);
              }}
            >
              Cancel
            </Button>
            {canEdit ? (
              <Button variant="primary" onClick={handleSave} disabled={busy}>
                {busy ? 'Saving...' : isNew ? 'Create Share' : 'Save Changes'}
              </Button>
            ) : null}
          </>
        }
      >
        {editing ? (
          <div className="space-y-5">
            {error ? <NoticeBanner tone="error">{error}</NoticeBanner> : null}

            <div className="flex items-center gap-1 rounded-md bg-[#F1F5F9] p-1">
              {(
                [
                  { id: 'general', label: 'General' },
                  { id: 'permissions', label: 'Permissions Matrix' },
                  { id: 'advanced', label: 'Advanced & Masks' },
                ] as const
              ).map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setDrawerTab(t.id)}
                  className={`flex-1 px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap cursor-pointer ${
                    drawerTab === t.id ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569] hover:text-[#0F172A]'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            {drawerTab === 'general' ? (
              <div className="space-y-4">
                {unifiedAvailable ? (
                  <Field
                    label="Target Samba Server"
                    hint={
                      isNew
                        ? 'Select which API-connected Samba server will host this share.'
                        : 'Target server is fixed for existing shares.'
                    }
                    required
                  >
                    <select
                      value={targetServerId}
                      disabled={!isNew || !canEdit}
                      onChange={(e) => {
                        const nextId = e.target.value;
                        setTargetServerId(nextId);
                        applyPrincipalToggleDefaults(isTargetDomainJoined(nextId));
                        void loadPrincipalsForServer(nextId, true);
                      }}
                      className={inputCls}
                    >
                      {targetServerOptions.map((opt) => (
                        <option key={opt.id} value={opt.id} disabled={opt.disabled}>
                          {opt.name}{opt.note ? ` (${opt.note})` : ''}
                        </option>
                      ))}
                    </select>
                  </Field>
                ) : null}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <Field label="Share Name" required>
                    <input
                      type="text"
                      value={editing.name}
                      onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                      className={monoInputCls}
                      disabled={!isNew || !canEdit}
                      placeholder="finance"
                    />
                  </Field>
                  <Field label="Description / Comment">
                    <input
                      type="text"
                      value={editing.comment}
                      onChange={(e) => setEditing({ ...editing, comment: e.target.value })}
                      className={inputCls}
                      disabled={!canEdit}
                      placeholder="Department shared workspace"
                    />
                  </Field>
                </div>
                <Field label="Filesystem Path" required>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={editing.path}
                      onChange={(e) => setEditing({ ...editing, path: e.target.value })}
                      className={`${monoInputCls} flex-1 min-w-0`}
                      disabled={!canEdit}
                      placeholder="/srv/samba/finance"
                    />
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      disabled={!canEdit}
                      onClick={() => setBrowseOpen(true)}
                      className="shrink-0 whitespace-nowrap"
                    >
                      <FolderOpen className="h-3.5 w-3.5" />
                      Browse...
                    </Button>
                  </div>
                </Field>
                <div className="divide-y divide-[#E2E8F0] border-t border-b border-[#E2E8F0]">
                  <ToggleSwitch
                    checked={editing.browseable}
                    onChange={(v) => setEditing({ ...editing, browseable: v })}
                    label="Browseable"
                    description="List this share when clients browse the server."
                    disabled={!canEdit}
                  />
                  <ToggleSwitch
                    checked={editing.readOnly}
                    onChange={(v) => setEditing({ ...editing, readOnly: v })}
                    label="Read-only by default"
                    description="Restrict write access to users explicitly granted Write or Admin."
                    disabled={!canEdit}
                  />
                  <ToggleSwitch
                    checked={editing.guestOk}
                    onChange={(v) => setEditing({ ...editing, guestOk: v })}
                    label="Allow guest access"
                    description="Permit unauthenticated connections (not recommended for sensitive data)."
                    disabled={!canEdit}
                  />
                </div>
                <div>
                  <p className="text-[13px] font-medium text-[#0F172A] mb-2">VFS Modules</p>
                  <div className="flex flex-wrap gap-2">
                    {VFS_MODULES.map((mod) => {
                      const active = editing.vfsObjects.includes(mod);
                      return (
                        <button
                          key={mod}
                          type="button"
                          disabled={!canEdit}
                          onClick={() => {
                            const next = active
                              ? editing.vfsObjects.filter((m) => m !== mod)
                              : [...editing.vfsObjects, mod];
                            setEditing({ ...editing, vfsObjects: next });
                          }}
                          className={`rounded-md border px-2.5 py-1 text-xs font-mono cursor-pointer transition-colors ${
                            active
                              ? 'border-[#0066CC] bg-[#EBF4FF] text-[#0052A3]'
                              : 'border-[#CBD5E1] bg-white text-[#475569] hover:text-[#0F172A]'
                          }`}
                        >
                          {mod}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>
            ) : null}

            {drawerTab === 'permissions' ? (
              <div className="space-y-4">
                <p className="text-xs text-[#64748B]">
                  Assign Unix or Active Directory users/groups to automatically update{' '}
                  <span className="font-mono text-[#0F172A]">valid users</span>,{' '}
                  <span className="font-mono text-[#0F172A]">read list</span>,{' '}
                  <span className="font-mono text-[#0F172A]">write list</span>,{' '}
                  <span className="font-mono text-[#0F172A]">admin users</span>, and{' '}
                  <span className="font-mono text-[#0F172A]">invalid users</span>.
                  {principalsLoading ? ' Loading principals from target server...' : ''}
                </p>

                <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2">
                  <span className="text-[11px] font-medium uppercase tracking-wider text-[#64748B]">
                    Show in matrix
                  </span>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      aria-pressed={showAdGroups}
                      onClick={() => setShowAdGroups((v) => !v)}
                      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors ${
                        showAdGroups
                          ? 'border-[#0066CC] bg-[#EBF4FF] text-[#0052A3]'
                          : 'border-[#CBD5E1] bg-white text-[#475569] hover:text-[#0F172A]'
                      }`}
                    >
                      <span
                        className={`h-2 w-2 rounded-full ${showAdGroups ? 'bg-[#0066CC]' : 'bg-[#CBD5E1]'}`}
                        aria-hidden="true"
                      />
                      <span>AD Groups ({principals.adGroups.length})</span>
                      <span className={`text-[10px] uppercase font-semibold ${showAdGroups ? 'text-[#0052A3]' : 'text-[#94A3B8]'}`}>
                        {showAdGroups ? 'On' : 'Off'}
                      </span>
                    </button>
                    <button
                      type="button"
                      aria-pressed={showUnixGroups}
                      onClick={() => setShowUnixGroups((v) => !v)}
                      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors ${
                        showUnixGroups
                          ? 'border-[#0066CC] bg-[#EBF4FF] text-[#0052A3]'
                          : 'border-[#CBD5E1] bg-white text-[#475569] hover:text-[#0F172A]'
                      }`}
                    >
                      <span
                        className={`h-2 w-2 rounded-full ${showUnixGroups ? 'bg-[#0066CC]' : 'bg-[#CBD5E1]'}`}
                        aria-hidden="true"
                      />
                      <span>Unix Groups ({unixGroupsList.length})</span>
                      <span className={`text-[10px] uppercase font-semibold ${showUnixGroups ? 'text-[#0052A3]' : 'text-[#94A3B8]'}`}>
                        {showUnixGroups ? 'On' : 'Off'}
                      </span>
                    </button>
                    <button
                      type="button"
                      aria-pressed={showAdUsers}
                      onClick={() => setShowAdUsers((v) => !v)}
                      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors ${
                        showAdUsers
                          ? 'border-[#0066CC] bg-[#EBF4FF] text-[#0052A3]'
                          : 'border-[#CBD5E1] bg-white text-[#475569] hover:text-[#0F172A]'
                      }`}
                    >
                      <span
                        className={`h-2 w-2 rounded-full ${showAdUsers ? 'bg-[#0066CC]' : 'bg-[#CBD5E1]'}`}
                        aria-hidden="true"
                      />
                      <span>AD Users ({principals.adUsers.length})</span>
                      <span className={`text-[10px] uppercase font-semibold ${showAdUsers ? 'text-[#0052A3]' : 'text-[#94A3B8]'}`}>
                        {showAdUsers ? 'On' : 'Off'}
                      </span>
                    </button>
                  </div>
                </div>

                {canEdit ? (
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={customPrincipal}
                      onChange={(e) => setCustomPrincipal(e.target.value)}
                      placeholder="Add principal (e.g. @CORP\\Engineering Staff)"
                      className={`${monoInputCls} flex-1`}
                    />
                    <Button
                      variant="secondary"
                      onClick={() => {
                        const val = customPrincipal.trim();
                        if (!val) return;
                        setEditing(setLevel(editing, val, 'read'));
                        setCustomPrincipal('');
                      }}
                    >
                      Add
                    </Button>
                  </div>
                ) : null}

                <div className="rounded-md border border-[#E2E8F0] divide-y divide-[#E2E8F0] max-h-80 overflow-y-auto">
                  {knownPrincipals.length === 0 ? (
                    <div className="px-3 py-6 text-center text-xs text-[#64748B]">
                      No principals match the active toggles. Turn on AD Groups, Unix Groups, or AD Users above, or add a custom principal.
                    </div>
                  ) : (
                    knownPrincipals.map((principal) => {
                      const level = getLevel(editing, principal);
                      return (
                        <div key={principal} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
                          <span className="font-mono text-[#0F172A] truncate">{principal}</span>
                          <select
                            value={level}
                            disabled={!canEdit}
                            onChange={(e) => setEditing(setLevel(editing, principal, e.target.value as PermLevel))}
                            className="rounded border border-[#CBD5E1] bg-white px-2 py-1 text-xs text-[#0F172A]"
                          >
                            <option value="none">Not listed</option>
                            <option value="read">Read</option>
                            <option value="write">Read / Write</option>
                            <option value="admin">Share Admin</option>
                            <option value="deny">Denied</option>
                          </select>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>
            ) : null}

            {drawerTab === 'advanced' ? (
              <div className="space-y-5">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <Field label="Force User">
                    <input
                      type="text"
                      value={editing.forceUser}
                      onChange={(e) => setEditing({ ...editing, forceUser: e.target.value })}
                      className={monoInputCls}
                      disabled={!canEdit}
                      placeholder="Optional"
                    />
                  </Field>
                  <Field label="Force Group">
                    <input
                      type="text"
                      value={editing.forceGroup}
                      onChange={(e) => setEditing({ ...editing, forceGroup: e.target.value })}
                      className={monoInputCls}
                      disabled={!canEdit}
                      placeholder="Optional"
                    />
                  </Field>
                  <Field label="Create Mask">
                    <input
                      type="text"
                      value={editing.createMask}
                      onChange={(e) => setEditing({ ...editing, createMask: e.target.value })}
                      className={monoInputCls}
                      disabled={!canEdit}
                    />
                  </Field>
                  <Field label="Directory Mask">
                    <input
                      type="text"
                      value={editing.directoryMask}
                      onChange={(e) => setEditing({ ...editing, directoryMask: e.target.value })}
                      className={monoInputCls}
                      disabled={!canEdit}
                    />
                  </Field>
                </div>

                <div className="border-t border-b border-[#E2E8F0]">
                  <ToggleSwitch
                    checked={
                      ['yes', 'true', '1'].includes(
                        getExtraOptionValue(editing.extraOptions, 'hide unreadable').toLowerCase()
                      )
                    }
                    onChange={(v) =>
                      setEditing({
                        ...editing,
                        extraOptions: v
                          ? setExtraOptionValue(editing.extraOptions, 'hide unreadable', 'yes')
                          : setExtraOptionValue(editing.extraOptions, 'hide unreadable', ''),
                      })
                    }
                    label="Hide unreadable files (hide unreadable)"
                    description="Prevent users from seeing files or directories they do not have permission to read."
                    disabled={!canEdit}
                  />
                </div>

                {/* ZFS / Previous Versions (shadow_copy2) */}
                {(() => {
                  const hasShadowModule = editing.vfsObjects.includes('shadow_copy2');
                  const hasAnyShadowOpt = editing.extraOptions.some((o) =>
                    o.key.toLowerCase().startsWith('shadow:')
                  );
                  const showShadowPanel = hasShadowModule || hasAnyShadowOpt;
                  const shadowMount = getExtraOptionValue(editing.extraOptions, 'shadow:mountpoint');
                  const shadowSnapdir = getExtraOptionValue(editing.extraOptions, 'shadow:snapdir');
                  const shadowBasedir = getExtraOptionValue(editing.extraOptions, 'shadow:basedir');
                  const shadowFormat = getExtraOptionValue(editing.extraOptions, 'shadow:format');
                  const shadowSort = getExtraOptionValue(editing.extraOptions, 'shadow:sort');
                  const shadowLocaltime = getExtraOptionValue(editing.extraOptions, 'shadow:localtime');

                  const setShadow = (key: string, val: string) =>
                    setEditing({
                      ...editing,
                      extraOptions: setExtraOptionValue(editing.extraOptions, key, val),
                    });

                  const applyZfsPreset = () => {
                    let nextExtras = [...editing.extraOptions];
                    for (const item of buildZfsShadowCopyDefaults(editing.path)) {
                      nextExtras = setExtraOptionValue(nextExtras, item.key, item.value);
                    }
                    const nextVfs = editing.vfsObjects.includes('shadow_copy2')
                      ? editing.vfsObjects
                      : [...editing.vfsObjects, 'shadow_copy2'];
                    setEditing({
                      ...editing,
                      vfsObjects: nextVfs,
                      extraOptions: nextExtras,
                    });
                  };

                  return (
                    <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-4 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <h4 className="text-xs font-semibold text-[#0F172A]">
                            ZFS / Windows Previous Versions (shadow_copy2)
                          </h4>
                          <p className="mt-0.5 text-[11px] text-[#64748B]">
                            Expose filesystem snapshots to Windows Previous Versions via <span className="font-mono">vfs_shadow_copy2</span>.
                          </p>
                        </div>
                        {canEdit ? (
                          <Button type="button" variant="secondary" size="sm" onClick={applyZfsPreset}>
                            Apply ZFS Defaults
                          </Button>
                        ) : null}
                      </div>

                      {showShadowPanel ? (
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                          <Field label="shadow:mountpoint">
                            <input
                              type="text"
                              value={shadowMount}
                              disabled={!canEdit}
                              onChange={(e) => setShadow('shadow:mountpoint', e.target.value)}
                              className={monoInputCls}
                              placeholder={editing.path || '/mnt/kls-filestore'}
                            />
                          </Field>
                          <Field label="shadow:snapdir">
                            <input
                              type="text"
                              value={shadowSnapdir}
                              disabled={!canEdit}
                              onChange={(e) => setShadow('shadow:snapdir', e.target.value)}
                              className={monoInputCls}
                              placeholder=".zfs/snapshot"
                            />
                          </Field>
                          <Field label="shadow:basedir">
                            <input
                              type="text"
                              value={shadowBasedir}
                              disabled={!canEdit}
                              onChange={(e) => setShadow('shadow:basedir', e.target.value)}
                              className={monoInputCls}
                              placeholder={editing.path || '/mnt/kls-filestore'}
                            />
                          </Field>
                          <Field label="shadow:format">
                            <input
                              type="text"
                              value={shadowFormat}
                              disabled={!canEdit}
                              onChange={(e) => setShadow('shadow:format', e.target.value)}
                              className={monoInputCls}
                              placeholder="backup_%Y-%m-%d_%H.%M.%S"
                            />
                          </Field>
                          <Field label="shadow:sort">
                            <select
                              value={shadowSort || ''}
                              disabled={!canEdit}
                              onChange={(e) => setShadow('shadow:sort', e.target.value)}
                              className={inputCls}
                            >
                              <option value="">Default (desc)</option>
                              <option value="desc">desc (newest first)</option>
                              <option value="asc">asc (oldest first)</option>
                            </select>
                          </Field>
                          <Field label="shadow:localtime">
                            <select
                              value={shadowLocaltime ? shadowLocaltime.toLowerCase() : ''}
                              disabled={!canEdit}
                              onChange={(e) => setShadow('shadow:localtime', e.target.value)}
                              className={inputCls}
                            >
                              <option value="">Default (no / UTC)</option>
                              <option value="yes">yes (local timezone)</option>
                              <option value="no">no (UTC)</option>
                            </select>
                          </Field>
                        </div>
                      ) : (
                        <p className="text-[11px] text-[#64748B]">
                          Enable <span className="font-mono text-[#0F172A]">shadow_copy2</span> in VFS Modules or click{' '}
                          <strong>Apply ZFS Defaults</strong> to configure snapshot parameters.
                        </p>
                      )}
                    </div>
                  );
                })()}

                {/* Additional Custom / VFS Per-Share Options */}
                <div className="space-y-3">
                  <div>
                    <h4 className="text-xs font-semibold text-[#0F172A]">Additional Custom &amp; VFS Options</h4>
                    <p className="mt-0.5 text-[11px] text-[#64748B]">
                      Manage any other per-share <span className="font-mono">smb.conf</span> directives (for example{' '}
                      <span className="font-mono">shadow:snapprefix</span>, <span className="font-mono">fruit:metadata</span>, or{' '}
                      <span className="font-mono">recycle:repository</span>).
                    </p>
                  </div>

                  {(() => {
                    const unmanagedExtras = editing.extraOptions.filter(
                      (o) => !MANAGED_SHARE_EXTRA_KEYS.has(o.key.trim().toLowerCase())
                    );
                    return unmanagedExtras.length > 0 ? (
                      <div className="divide-y divide-[#E2E8F0] rounded-md border border-[#E2E8F0] bg-white">
                        {unmanagedExtras.map((extra) => (
                          <div key={extra.key} className="grid grid-cols-12 gap-2 items-center px-3 py-2">
                            <span className="col-span-5 font-mono text-xs text-[#0F172A] truncate" title={extra.key}>
                              {extra.key}
                            </span>
                            <input
                              type="text"
                              value={extra.value}
                              disabled={!canEdit}
                              onChange={(e) =>
                                setEditing({
                                  ...editing,
                                  extraOptions: setExtraOptionValue(
                                    editing.extraOptions,
                                    extra.key,
                                    e.target.value
                                  ),
                                })
                              }
                              className={`${monoInputCls} col-span-6 py-1 text-xs`}
                              aria-label={`Value for ${extra.key}`}
                            />
                            {canEdit ? (
                              <button
                                type="button"
                                onClick={() =>
                                  setEditing({
                                    ...editing,
                                    extraOptions: setExtraOptionValue(editing.extraOptions, extra.key, ''),
                                  })
                                }
                                className="col-span-1 justify-self-end rounded p-1 text-[#64748B] hover:bg-[#FEE2E2] hover:text-[#B91C1C] cursor-pointer"
                                aria-label={`Remove ${extra.key}`}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            ) : null}
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="text-[11px] text-[#94A3B8]">No additional custom options configured on this share.</p>
                    );
                  })()}

                  {canEdit ? (
                    <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-end">
                      <div className="sm:col-span-5">
                        <input
                          type="text"
                          value={newExtraKey}
                          onChange={(e) => setNewExtraKey(e.target.value)}
                          placeholder="Option key (e.g. shadow:snapprefix)"
                          className={`${monoInputCls} text-xs`}
                        />
                      </div>
                      <div className="sm:col-span-5">
                        <input
                          type="text"
                          value={newExtraVal}
                          onChange={(e) => setNewExtraVal(e.target.value)}
                          placeholder="Value"
                          className={`${monoInputCls} text-xs`}
                        />
                      </div>
                      <div className="sm:col-span-2">
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          className="w-full"
                          disabled={!newExtraKey.trim() || !newExtraVal.trim()}
                          onClick={() => {
                            const key = newExtraKey.trim().toLowerCase();
                            const val = newExtraVal.trim();
                            if (!key || !val) return;
                            if (!/^[a-z0-9 :_-]+$/.test(key)) {
                              setError('Option key may only contain letters, numbers, spaces, colons, underscores, and hyphens.');
                              return;
                            }
                            setError(null);
                            setEditing({
                              ...editing,
                              extraOptions: setExtraOptionValue(editing.extraOptions, key, val),
                            });
                            setNewExtraKey('');
                            setNewExtraVal('');
                          }}
                        >
                          <Plus className="h-3.5 w-3.5" />
                          Add
                        </Button>
                      </div>
                    </div>
                  ) : null}
                </div>
              </div>
            ) : null}

            <CommandPreview command={shareIniPreview} label="Generated smb.conf section" />
          </div>
        ) : null}
      </Drawer>

      <ConfirmModal
        open={deleteTarget !== null}
        title={`Delete share [${deleteTarget?.share.name}]?`}
        description={
          unifiedAvailable && deleteTarget
            ? `This removes [${deleteTarget.share.name}] from smb.conf on ${deleteTarget.serverName}. Files on disk will not be deleted.`
            : 'This removes the share definition from smb.conf. Files on disk will not be deleted.'
        }
        confirmLabel="Delete Share"
        onConfirm={handleDelete}
        onCancel={() => setDeleteTarget(null)}
        busy={busy}
      />

      <FolderBrowserModal
        open={browseOpen && drawerOpen}
        serverLabel={
          unifiedAvailable
            ? serverLabelById.get(targetServerId) || targetServerId
            : localHostname
        }
        initialPath={editing?.path || ''}
        canCreate={canEdit}
        fetchFn={browseFetchFn}
        onPeerAuthRequired={handleBrowsePeerAuth}
        onSelect={handleBrowseSelect}
        onClose={handleBrowseClose}
      />
    </div>
  );
}
