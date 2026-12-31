import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Cloud,
  Download,
  ExternalLink,
  KeyRound,
  LogOut,
  Pencil,
  Plus,
  Radar,
  RefreshCw,
  Server,
  Shield,
  Trash2,
  X,
} from 'lucide-react';
import type {
  AppUpdateChannel,
  AppUpdateSettings,
  AuthUser,
  DiscoveredPeer,
  FleetUpdateResult,
  NetworkAccessStatus,
  NextcloudServer,
  PeerServer,
  PeerSessionStatus,
} from '../types.ts';
import { NextcloudSettingsPanel } from './NextcloudSettingsPanel.tsx';
import { OidcSettingsPanel } from './OidcSettingsPanel.tsx';
import { apiFetch, formatDateTime, formatRelativeTime, formatRoleLabel } from '../api.ts';
import { Button, Field, inputCls, NoticeBanner, StatusText } from './UiPrimitives.tsx';
import {
  SortableHeader,
  TableFooter,
  TableSearchInput,
  useClientTable,
} from './TableControls.tsx';

export type PeerWithSession = PeerServer & { session: PeerSessionStatus; canAutoAuth?: boolean };

type SettingsTab = 'peers' | 'nextcloud' | 'oidc' | 'network' | 'updates';
const VALID_SETTINGS_TABS: ReadonlySet<SettingsTab> = new Set<SettingsTab>([
  'peers',
  'nextcloud',
  'oidc',
  'network',
  'updates',
]);

function readSettingsTabFromUrl(): SettingsTab {
  if (typeof window === 'undefined') return 'peers';
  const raw = new URLSearchParams(window.location.search).get('tab')?.trim().toLowerCase();
  return raw && VALID_SETTINGS_TABS.has(raw as SettingsTab) ? (raw as SettingsTab) : 'peers';
}

function writeSettingsTabToUrl(tab: SettingsTab): void {
  if (typeof window === 'undefined') return;
  const url = new URL(window.location.href);
  if (url.searchParams.get('view') !== 'settings') return;
  if (url.searchParams.get('tab') === tab) return;
  url.searchParams.set('tab', tab);
  window.history.replaceState(null, '', `${url.pathname}${url.search}${url.hash}`);
}

export function SettingsView({
  user,
  activePeerId,
  onPeersUpdated,
  onNextcloudUpdated,
  onOpenNextcloud,
  onSwitchPeer,
  onRequestPeerAuth,
  onNotify,
}: {
  user?: AuthUser;
  activePeerId: string | null;
  onPeersUpdated: (peers: PeerWithSession[]) => void;
  onNextcloudUpdated?: (servers: NextcloudServer[]) => void;
  onOpenNextcloud?: () => void;
  onSwitchPeer: (peer: PeerWithSession | null) => void;
  onRequestPeerAuth: (peer: PeerWithSession) => void;
  onNotify: (msg: string) => void;
}) {
  const [tab, setTabState] = useState<SettingsTab>(() => readSettingsTabFromUrl());
  const setTab = useCallback((next: SettingsTab) => {
    setTabState(next);
    writeSettingsTabToUrl(next);
  }, []);

  useEffect(() => {
    writeSettingsTabToUrl(readSettingsTabFromUrl());
    const onPopState = () => {
      setTabState(readSettingsTabFromUrl());
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const [peers, setPeers] = useState<PeerWithSession[]>([]);
  const [canManage, setCanManage] = useState(false);
  const [discovered, setDiscovered] = useState<DiscoveredPeer[] | null>(null);
  const [discovering, setDiscovering] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [networkStatus, setNetworkStatus] = useState<NetworkAccessStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Add / Edit peer modal
  const [addOpen, setAddOpen] = useState(false);
  const [editingPeerId, setEditingPeerId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [host, setHost] = useState('');
  const [port, setPort] = useState('3000');
  const [protocol, setProtocol] = useState<'https' | 'http'>('http');
  const [verifyTls, setVerifyTls] = useState(true);
  const [saving, setSaving] = useState(false);

  const [search, setSearch] = useState('');

  // Updates state
  const canInstallUpdates =
    !user ||
    user.role === 'root' ||
    user.capabilities.manageDomain ||
    user.capabilities.editConfig;
  const [fleetUpdates, setFleetUpdates] = useState<FleetUpdateResult | null>(null);
  const [updateSettings, setUpdateSettings] = useState<AppUpdateSettings | null>(null);
  const [updateAutoCheck, setUpdateAutoCheck] = useState(true);
  const [updateRepoUrl, setUpdateRepoUrl] = useState('https://github.com/rob-infoglobe/Samba-Manager-Console');
  const [updateBranch, setUpdateBranch] = useState('main');
  const [updateChannel, setUpdateChannel] = useState<AppUpdateChannel>('branch');
  const [savingUpdateSettings, setSavingUpdateSettings] = useState(false);
  const [updateSettingsError, setUpdateSettingsError] = useState<string | null>(null);
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [installingUpdates, setInstallingUpdates] = useState(false);
  const [selectedUpdateIds, setSelectedUpdateIds] = useState<Set<string>>(() => new Set());
  const [updateMessages, setUpdateMessages] = useState<Record<string, { ok: boolean; message: string }>>({});

  const loadPeers = useCallback(async () => {
    try {
      const data = await apiFetch<{ peers: PeerWithSession[]; canManage: boolean }>('/api/peers');
      setPeers(data.peers);
      setCanManage(data.canManage);
      onPeersUpdated(data.peers);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load peer servers.');
    }
  }, [onPeersUpdated]);

  const loadNetwork = useCallback(async () => {
    try {
      const data = await apiFetch<NetworkAccessStatus>('/api/settings/network');
      setNetworkStatus(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load network access configuration.');
    }
  }, []);

  const loadFleetUpdates = useCallback(async (force = false) => {
    setCheckingUpdates(true);
    try {
      const data = await apiFetch<FleetUpdateResult>(
        `/api/system/updates/fleet${force ? '?force=1' : ''}`
      );
      setFleetUpdates(data);
      setSelectedUpdateIds((prev) => {
        if (prev.size > 0 && !force) return prev;
        const next = new Set<string>();
        for (const s of data.servers) {
          if (s.reachable && s.authenticated && s.updateAvailable) {
            next.add(s.serverId);
          }
        }
        return next;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to check for updates on GitHub.');
    } finally {
      setCheckingUpdates(false);
    }
  }, []);

  const loadUpdateSettings = useCallback(async () => {
    try {
      const cfg = await apiFetch<AppUpdateSettings>('/api/system/updates/settings');
      setUpdateSettings(cfg);
      setUpdateAutoCheck(cfg.autoCheck);
      setUpdateRepoUrl(cfg.repoUrl);
      setUpdateBranch(cfg.branch);
      setUpdateChannel(cfg.channel || 'branch');
      setUpdateSettingsError(null);
      return cfg;
    } catch (err) {
      setUpdateSettingsError(err instanceof Error ? err.message : 'Unable to load update preferences.');
      return null;
    }
  }, []);

  const handleSaveUpdateSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setUpdateSettingsError(null);
    setSavingUpdateSettings(true);
    try {
      const prevRepo = updateSettings?.repoUrl;
      const prevBranch = updateSettings?.branch;
      const prevChannel = updateSettings?.channel;
      const saved = await apiFetch<AppUpdateSettings>('/api/system/updates/settings', {
        method: 'PUT',
        body: JSON.stringify({
          autoCheck: updateAutoCheck,
          repoUrl: updateRepoUrl.trim(),
          branch: updateBranch.trim() || 'main',
          channel: updateChannel,
        }),
      });
      setUpdateSettings(saved);
      setUpdateAutoCheck(saved.autoCheck);
      setUpdateRepoUrl(saved.repoUrl);
      setUpdateBranch(saved.branch);
      setUpdateChannel(saved.channel || 'branch');
      onNotify('Saved GitHub update check preferences.');
      if (saved.repoUrl !== prevRepo || saved.branch !== prevBranch || saved.channel !== prevChannel) {
        await loadFleetUpdates(true);
      }
    } catch (err) {
      setUpdateSettingsError(err instanceof Error ? err.message : 'Failed to save update preferences.');
    } finally {
      setSavingUpdateSettings(false);
    }
  };

  useEffect(() => {
    loadPeers();
    loadNetwork();
  }, [loadPeers, loadNetwork]);

  useEffect(() => {
    if (tab !== 'updates') return;
    let cancelled = false;
    if (!updateSettings) {
      void loadUpdateSettings().then((cfg) => {
        if (cancelled) return;
        if (cfg && cfg.autoCheck && !fleetUpdates && !checkingUpdates) {
          void loadFleetUpdates(false);
        }
      });
      return () => {
        cancelled = true;
      };
    }
    if (updateSettings.autoCheck && !fleetUpdates && !checkingUpdates) {
      void loadFleetUpdates(false);
    }
    return () => {
      cancelled = true;
    };
  }, [tab, updateSettings, fleetUpdates, checkingUpdates, loadUpdateSettings, loadFleetUpdates]);

  const anyUpdateRunning = Boolean(
    fleetUpdates?.servers.some((s) => s.installState === 'running')
  );

  useEffect(() => {
    if (tab !== 'updates' || !anyUpdateRunning) return;
    const id = window.setInterval(() => {
      void loadFleetUpdates(false);
    }, 4000);
    return () => window.clearInterval(id);
  }, [tab, anyUpdateRunning, loadFleetUpdates]);

  const handleInstallUpdates = async (serverIds: string[]) => {
    if (serverIds.length === 0) return;
    setError(null);
    setInstallingUpdates(true);
    try {
      const res = await apiFetch<{
        ok: boolean;
        target: string;
        results: Array<{ serverId: string; name: string; ok: boolean; state: string; message: string }>;
      }>('/api/system/updates/fleet/install', {
        method: 'POST',
        body: JSON.stringify({ serverIds }),
      });
      const nextMsgs: Record<string, { ok: boolean; message: string }> = {};
      for (const r of res.results) {
        nextMsgs[r.serverId] = { ok: r.ok, message: r.message };
      }
      setUpdateMessages(nextMsgs);
      const okCount = res.results.filter((r) => r.ok).length;
      onNotify(
        `Dispatched update (${res.target}) to ${okCount}/${res.results.length} server(s).`
      );
      await loadFleetUpdates(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to install updates.');
    } finally {
      setInstallingUpdates(false);
    }
  };

  const filteredPeers = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return peers;
    return peers.filter((p) =>
      `${p.name} ${p.host} ${p.port} ${p.protocol} ${p.source} ${p.roleHint || ''} ${p.realmHint || ''}`
        .toLowerCase()
        .includes(q)
    );
  }, [peers, search]);

  const peerTable = useClientTable<PeerWithSession>(filteredPeers, {
    defaultSortKey: 'name',
    defaultSortDir: 'asc',
    resetKey: search,
    getValue: (p, key) => {
      switch (key) {
        case 'name': return p.name;
        case 'host': return p.host;
        case 'source': return p.source;
        case 'roleHint': return p.roleHint || '';
        case 'session': return p.session.authenticated ? 1 : 0;
        case 'lastSeenAt': return p.lastSeenAt ? new Date(p.lastSeenAt).getTime() : 0;
        default: return p.name;
      }
    },
  });

  const handleDiscover = async () => {
    setError(null);
    setDiscovering(true);
    try {
      const data = await apiFetch<{ discovered: DiscoveredPeer[] }>('/api/peers/discover');
      setDiscovered(data.discovered);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AD/DNS discovery failed.');
    } finally {
      setDiscovering(false);
    }
  };

  const handleRegisterDiscovered = async (item: DiscoveredPeer) => {
    setError(null);
    try {
      await apiFetch('/api/peers', {
        method: 'POST',
        body: JSON.stringify({
          name: item.name,
          host: item.host,
          port: item.port,
          protocol: item.protocol,
          verifyTls: true,
          source: 'ad_dns',
          roleHint: item.roleHint,
          realmHint: item.realmHint,
        }),
      });
      onNotify(`Added peer server ${item.name} (${item.host}).`);
      await loadPeers();
      setDiscovered((prev) =>
        prev ? prev.map((d) => (d.host === item.host ? { ...d, alreadyRegistered: true } : d)) : prev
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register discovered server.');
    }
  };

  const resetPeerModal = () => {
    setEditingPeerId(null);
    setName('');
    setHost('');
    setPort('3000');
    setProtocol('http');
    setVerifyTls(true);
    setAddOpen(false);
  };

  const openAddPeerModal = () => {
    setEditingPeerId(null);
    setName('');
    setHost('');
    setPort('3000');
    setProtocol('http');
    setVerifyTls(true);
    setError(null);
    setAddOpen(true);
  };

  const openEditPeerModal = (peer: PeerWithSession) => {
    setEditingPeerId(peer.id);
    setName(peer.name);
    setHost(peer.host);
    setPort(String(peer.port));
    setProtocol(peer.protocol);
    setVerifyTls(peer.verifyTls);
    setError(null);
    setAddOpen(true);
  };

  const handleSavePeer = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSaving(true);
    try {
      if (editingPeerId) {
        await apiFetch(`/api/peers/${encodeURIComponent(editingPeerId)}`, {
          method: 'PUT',
          body: JSON.stringify({
            name,
            host,
            port: Number(port),
            protocol,
            verifyTls,
          }),
        });
        onNotify(`Updated peer server ${name} (${protocol}://${host}:${port}).`);
      } else {
        await apiFetch('/api/peers', {
          method: 'POST',
          body: JSON.stringify({
            name,
            host,
            port: Number(port),
            protocol,
            verifyTls,
            source: 'manual',
          }),
        });
        onNotify(`Registered peer server ${name} (${protocol}://${host}:${port}).`);
      }
      resetPeerModal();
      await loadPeers();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : editingPeerId
            ? 'Failed to update server.'
            : 'Failed to register server.'
      );
    } finally {
      setSaving(false);
    }
  };

  const handleTest = async (peer: PeerWithSession) => {
    setError(null);
    setTestingId(peer.id);
    try {
      const res = await apiFetch<{ reachable: boolean }>(`/api/peers/${encodeURIComponent(peer.id)}/test`, {
        method: 'POST',
      });
      if (res.reachable) {
        onNotify(`Connected to ${peer.name} (${peer.host}:${peer.port}).`);
      }
      await loadPeers();
    } catch (err) {
      setError(err instanceof Error ? err.message : `Unable to reach ${peer.name}.`);
    } finally {
      setTestingId(null);
    }
  };

  const handlePeerLogout = async (peer: PeerWithSession) => {
    try {
      await apiFetch(`/api/peers/${encodeURIComponent(peer.id)}/logout`, { method: 'POST' });
      if (activePeerId === peer.id) onSwitchPeer(null);
      onNotify(`Signed out of ${peer.name}.`);
      await loadPeers();
    } catch {
      // ignore
    }
  };

  const handleRemove = async (peer: PeerWithSession) => {
    setError(null);
    try {
      await apiFetch(`/api/peers/${encodeURIComponent(peer.id)}`, { method: 'DELETE' });
      if (activePeerId === peer.id) onSwitchPeer(null);
      onNotify(`Removed peer server ${peer.name}.`);
      await loadPeers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove peer server.');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-[#0F172A]">Settings & Peer Servers</h1>
        <p className="mt-1 text-sm text-[#64748B]">
          Discover and register other Samba servers for federated API access, and review CIDR network access rules.
        </p>
      </div>

      <div className="flex items-center gap-1 border-b border-[#E2E8F0] overflow-x-auto">
        <button
          type="button"
          onClick={() => setTab('peers')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
            tab === 'peers'
              ? 'border-[#0066CC] text-[#0052A3]'
              : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
          }`}
        >
          <Server className="h-4 w-4" />
          Peer Samba Servers
        </button>
        <button
          type="button"
          onClick={() => setTab('nextcloud')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
            tab === 'nextcloud'
              ? 'border-[#0066CC] text-[#0052A3]'
              : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
          }`}
        >
          <Cloud className="h-4 w-4" />
          Nextcloud
        </button>
        <button
          type="button"
          onClick={() => setTab('oidc')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
            tab === 'oidc'
              ? 'border-[#0066CC] text-[#0052A3]'
              : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
          }`}
        >
          <KeyRound className="h-4 w-4" />
          SSO (OIDC)
        </button>
        <button
          type="button"
          onClick={() => setTab('network')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
            tab === 'network'
              ? 'border-[#0066CC] text-[#0052A3]'
              : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
          }`}
        >
          <Shield className="h-4 w-4" />
          Network Access Rules
        </button>
        <button
          type="button"
          onClick={() => setTab('updates')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
            tab === 'updates'
              ? 'border-[#0066CC] text-[#0052A3]'
              : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
          }`}
        >
          <Download className="h-4 w-4" />
          Updates
        </button>
      </div>

      {error ? (
        <NoticeBanner tone="error" onDismiss={() => setError(null)}>
          {error}
        </NoticeBanner>
      ) : null}

      {tab === 'peers' ? (
        <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
            <div>
              <h2 className="text-sm font-semibold text-[#0F172A]">Configured Peer Servers</h2>
              <p className="mt-0.5 text-xs text-[#64748B]">
                All signed-in users can connect to registered servers that recognize their credentials via the server-side proxy.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="secondary" size="sm" onClick={handleDiscover} disabled={discovering}>
                <Radar className="h-3.5 w-3.5" />
                {discovering ? 'Discovering...' : 'Discover via AD/DNS'}
              </Button>
              {canManage ? (
                <Button variant="primary" size="sm" onClick={openAddPeerModal}>
                  <Plus className="h-3.5 w-3.5" />
                  Add Server
                </Button>
              ) : null}
            </div>
          </div>

          {discovered ? (
            <div className="mx-5 mt-4 rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <p className="text-xs font-semibold text-[#0F172A]">
                  AD/DNS Discovery Results ({discovered.length})
                </p>
                <button
                  type="button"
                  onClick={() => setDiscovered(null)}
                  className="text-xs text-[#64748B] hover:text-[#0F172A] cursor-pointer"
                >
                  Dismiss
                </button>
              </div>
              {discovered.length === 0 ? (
                <p className="text-xs text-[#64748B]">
                  No additional Samba hosts or Domain Controllers were discovered via AD/DNS. You can register servers manually.
                </p>
              ) : (
                <div className="divide-y divide-[#E2E8F0] border border-[#E2E8F0] rounded bg-white">
                  {discovered.map((d) => (
                    <div key={d.host} className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5 text-xs">
                      <div className="min-w-0">
                        <span className="font-medium text-[#0F172A]">{d.name}</span>
                        <span className="ml-2 font-mono text-[#475569]">{d.host}</span>
                        <span className="ml-2 text-[#64748B]">
                          {d.roleHint ? formatRoleLabel(d.roleHint) : 'Samba Host'}
                        </span>
                      </div>
                      {d.alreadyRegistered ? (
                        <span className="inline-flex items-center gap-1 text-[#15803D] font-medium">
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          Registered
                        </span>
                      ) : canManage ? (
                        <Button variant="secondary" size="sm" onClick={() => handleRegisterDiscovered(d)}>
                          <Plus className="h-3.5 w-3.5" />
                          Register
                        </Button>
                      ) : (
                        <span className="text-[#64748B]">Admin required</span>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : null}

          <div className="px-5 py-3 border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-3">
            <TableSearchInput value={search} onChange={setSearch} placeholder="Search peer servers..." />
            <span className="text-xs text-[#64748B] tabular-nums">{peerTable.total} server(s)</span>
          </div>

          {peers.length === 0 ? (
            <p className="text-sm text-[#64748B] px-5 py-6">
              No peer Samba servers registered yet. Use <strong>Discover via AD/DNS</strong> or <strong>Add Server</strong> to configure one.
            </p>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                    <tr>
                      <SortableHeader label="Name" sortKey="name" activeKey={peerTable.sortKey} sortDir={peerTable.sortDir} onSort={peerTable.toggleSort} />
                      <SortableHeader label="Endpoint" sortKey="host" activeKey={peerTable.sortKey} sortDir={peerTable.sortDir} onSort={peerTable.toggleSort} />
                      <SortableHeader label="Role" sortKey="roleHint" activeKey={peerTable.sortKey} sortDir={peerTable.sortDir} onSort={peerTable.toggleSort} />
                      <SortableHeader label="Source" sortKey="source" activeKey={peerTable.sortKey} sortDir={peerTable.sortDir} onSort={peerTable.toggleSort} />
                      <SortableHeader label="Session" sortKey="session" activeKey={peerTable.sortKey} sortDir={peerTable.sortDir} onSort={peerTable.toggleSort} />
                      <SortableHeader label="Last Seen" sortKey="lastSeenAt" activeKey={peerTable.sortKey} sortDir={peerTable.sortDir} onSort={peerTable.toggleSort} />
                      <th className="px-5 py-3 text-xs font-semibold uppercase tracking-wider text-[#64748B]">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E2E8F0] text-sm">
                    {peerTable.visibleRows.map((p) => {
                      const isActive = activePeerId === p.id;
                      return (
                        <tr key={p.id} className={isActive ? 'bg-[#EBF4FF]/50' : 'hover:bg-[#F9FAFB]'}>
                          <td className="px-5 py-2.5 font-medium text-[#0F172A]">{p.name}</td>
                          <td className="px-5 py-2.5 font-mono text-xs text-[#334155]">
                            {p.protocol}://{p.host}:{p.port}
                            {p.protocol === 'https' && !p.verifyTls ? (
                              <span className="ml-2 text-[#B45309] font-sans">(TLS unverified)</span>
                            ) : null}
                          </td>
                          <td className="px-5 py-2.5 text-xs text-[#475569]">
                            {p.roleHint ? formatRoleLabel(p.roleHint) : 'Unknown'}
                          </td>
                          <td className="px-5 py-2.5 text-xs text-[#64748B]">
                            {p.source === 'ad_dns' ? 'AD/DNS' : 'Manual'}
                          </td>
                          <td className="px-5 py-2.5 text-xs">
                            {p.session.authenticated ? (
                              <span className="text-[#15803D] font-medium">
                                Signed in ({p.session.username})
                                {p.session.autoAuthenticated ? (
                                  <span className="ml-1 font-normal text-[#64748B]">(auto SSO)</span>
                                ) : null}
                              </span>
                            ) : p.canAutoAuth ? (
                              <span className="text-[#475569]">Domain SSO ready</span>
                            ) : (
                              <span className="text-[#64748B]">Not signed in</span>
                            )}
                          </td>
                          <td className="px-5 py-2.5 text-xs text-[#64748B] tabular-nums whitespace-nowrap">
                            {formatRelativeTime(p.lastSeenAt)}
                          </td>
                          <td className="px-5 py-2.5">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Button
                                variant="primary"
                                size="sm"
                                onClick={() => {
                                  if (p.session.authenticated) {
                                    onSwitchPeer(p);
                                  } else {
                                    onRequestPeerAuth(p);
                                  }
                                }}
                              >
                                <ExternalLink className="h-3.5 w-3.5" />
                                {isActive ? 'Active' : 'Open'}
                              </Button>
                              <Button
                                variant="secondary"
                                size="sm"
                                disabled={testingId === p.id}
                                onClick={() => handleTest(p)}
                              >
                                {testingId === p.id ? 'Testing...' : 'Test'}
                              </Button>
                              {p.session.authenticated ? (
                                <Button variant="secondary" size="sm" onClick={() => handlePeerLogout(p)} aria-label={`Sign out of ${p.name}`}>
                                  <LogOut className="h-3.5 w-3.5" />
                                </Button>
                              ) : null}
                              {canManage ? (
                                <Button
                                  variant="secondary"
                                  size="sm"
                                  onClick={() => openEditPeerModal(p)}
                                  aria-label={`Edit ${p.name}`}
                                >
                                  <Pencil className="h-3.5 w-3.5" />
                                  Edit
                                </Button>
                              ) : null}
                              {canManage ? (
                                <Button variant="danger" size="sm" onClick={() => handleRemove(p)} aria-label={`Remove ${p.name}`}>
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
                startOffset={peerTable.startOffset}
                visibleCount={peerTable.visibleRows.length}
                total={peerTable.total}
                hasMore={peerTable.hasMore}
                currentPage={peerTable.currentPage}
                totalPages={peerTable.totalPages}
                onLoadMore={peerTable.loadMore}
                onGoToPage={peerTable.goToPage}
                sentinelRef={peerTable.sentinelRef}
              />
            </>
          )}
        </section>
      ) : tab === 'network' ? (
        <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
            <h2 className="text-sm font-semibold text-[#0F172A]">Active CIDR Network Access Rules</h2>
            <p className="mt-0.5 text-xs text-[#64748B]">
              Configured in /etc/samba-console/samba-console.env. Restart samba-console after editing environment variables.
            </p>
          </div>
          <div className="p-5">
            {!networkStatus ? (
              <p className="text-sm text-[#64748B]">Loading network configuration...</p>
            ) : (
              <div className="space-y-5">
                {networkStatus.invalidEntries.length > 0 ? (
                  <NoticeBanner tone="warning" title="Ignored invalid CIDR entries">
                    {networkStatus.invalidEntries.map((inv) => `${inv.envVar}="${inv.value}"`).join(', ')}
                  </NoticeBanner>
                ) : null}

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 border border-[#E2E8F0] rounded-md bg-[#F9FAFB] p-4 text-xs">
                  <div>
                    <p className="text-[#64748B] font-medium">Resolved Client IP</p>
                    <p className="mt-1 font-mono text-sm text-[#0F172A] tabular-nums">{networkStatus.clientIp}</p>
                  </div>
                  <div>
                    <p className="text-[#64748B] font-medium">Socket Peer IP</p>
                    <p className="mt-1 font-mono text-sm text-[#0F172A] tabular-nums">{networkStatus.remoteAddress}</p>
                  </div>
                  <div>
                    <p className="text-[#64748B] font-medium">Trusted Proxy Header Used</p>
                    <p className="mt-1 text-sm font-medium text-[#0F172A]">
                      {networkStatus.trustedProxyMatched ? 'Yes (verified via TRUSTED_PROXYS)' : 'No (direct socket IP)'}
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  {[
                    {
                      name: 'ALLOWED_HOSTS',
                      desc: 'Controls who can access the web console UI routes.',
                      values: networkStatus.allowedHosts,
                    },
                    {
                      name: 'ALLOWED_API_HOSTS',
                      desc: 'Controls who can send requests to /api/* endpoints.',
                      values: networkStatus.allowedApiHosts,
                    },
                    {
                      name: 'TRUSTED_PROXYS',
                      desc: 'Reverse proxies allowed to supply X-Forwarded-For / X-Real-IP headers.',
                      values: networkStatus.trustedProxys,
                    },
                  ].map((item) => (
                    <div key={item.name} className="rounded-md border border-[#E2E8F0] p-4 space-y-2 bg-white">
                      <p className="font-mono text-xs font-semibold text-[#0F172A]">{item.name}</p>
                      <p className="text-xs text-[#64748B]">{item.desc}</p>
                      {item.values.length === 0 ? (
                        <p className="pt-1 text-xs font-medium text-[#475569]">
                          {item.name === 'TRUSTED_PROXYS' ? 'None configured (headers ignored)' : 'Unrestricted (all hosts allowed)'}
                        </p>
                      ) : (
                        <ul className="pt-1 space-y-1 font-mono text-xs text-[#0F172A]">
                          {item.values.map((cidr) => (
                            <li key={cidr}>{cidr}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </section>
      ) : tab === 'nextcloud' ? (
        <NextcloudSettingsPanel
          onServersChanged={onNextcloudUpdated}
          onOpenNextcloudView={onOpenNextcloud}
          onNotify={onNotify}
        />
      ) : tab === 'oidc' ? (
        <OidcSettingsPanel user={user} onNotify={onNotify} />
      ) : (
        <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
            <div>
              <h2 className="text-sm font-semibold text-[#0F172A]">GitHub Updates &amp; Fleet Rollout</h2>
              <p className="mt-0.5 text-xs text-[#64748B]">
                Checks{' '}
                <span className="font-mono text-[#0F172A]">
                  {fleetUpdates?.latest.repo || 'rob-infoglobe/Samba-Manager-Console'}
                </span>{' '}
                for new releases or commits and updates API-connected Samba servers (peers first, local server last).
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void loadFleetUpdates(true)}
                disabled={checkingUpdates || installingUpdates}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${checkingUpdates ? 'animate-spin' : ''}`} />
                {checkingUpdates ? 'Checking...' : 'Check Now'}
              </Button>
              {canInstallUpdates && fleetUpdates ? (
                <>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={installingUpdates || selectedUpdateIds.size === 0}
                    onClick={() => void handleInstallUpdates(Array.from(selectedUpdateIds))}
                  >
                    <Download className="h-3.5 w-3.5" />
                    Update Selected ({selectedUpdateIds.size})
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={
                      installingUpdates ||
                      !fleetUpdates.servers.some((s) => s.reachable && s.authenticated)
                    }
                    onClick={() =>
                      void handleInstallUpdates(
                        fleetUpdates.servers
                          .filter((s) => s.reachable && s.authenticated)
                          .map((s) => s.serverId)
                      )
                    }
                  >
                    <Download className="h-3.5 w-3.5" />
                    {installingUpdates ? 'Updating...' : 'Install on All Connected'}
                  </Button>
                </>
              ) : null}
            </div>
          </div>

          <div className="p-5 space-y-5">
            <form
              onSubmit={handleSaveUpdateSettings}
              className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-4 space-y-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-[#475569]">
                    Update Check Preferences
                  </h3>
                  <p className="mt-0.5 text-xs text-[#64748B]">
                    Configure automatic GitHub checks and customize the repository URL if you use a fork.
                  </p>
                </div>
                {canInstallUpdates ? (
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      disabled={savingUpdateSettings}
                      onClick={() => {
                        setUpdateRepoUrl(
                          updateSettings?.defaultRepoUrl || 'https://github.com/rob-infoglobe/Samba-Manager-Console'
                        );
                        setUpdateBranch(updateSettings?.defaultBranch || 'main');
                        setUpdateChannel(updateSettings?.defaultChannel || 'branch');
                        setUpdateSettingsError(null);
                      }}
                    >
                      Reset to Default
                    </Button>
                    <Button type="submit" variant="secondary" size="sm" disabled={savingUpdateSettings}>
                      {savingUpdateSettings ? 'Saving...' : 'Save Settings'}
                    </Button>
                  </div>
                ) : null}
              </div>

              {updateSettingsError ? (
                <NoticeBanner tone="error" onDismiss={() => setUpdateSettingsError(null)}>
                  {updateSettingsError}
                </NoticeBanner>
              ) : null}

              <label className="flex items-center gap-2 text-xs text-[#0F172A] cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={updateAutoCheck}
                  disabled={!canInstallUpdates || savingUpdateSettings}
                  onChange={(e) => setUpdateAutoCheck(e.target.checked)}
                  className="rounded border-[#CBD5E1]"
                />
                Automatically check GitHub for a new program version
              </label>

              <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                <div className="md:col-span-2">
                  <Field label="GitHub Repository URL">
                    <input
                      type="url"
                      className={inputCls}
                      value={updateRepoUrl}
                      onChange={(e) => setUpdateRepoUrl(e.target.value)}
                      disabled={!canInstallUpdates || savingUpdateSettings}
                      placeholder="https://github.com/rob-infoglobe/Samba-Manager-Console"
                      required
                    />
                  </Field>
                </div>
                <Field label="Update Channel">
                  <select
                    className={inputCls}
                    value={updateChannel}
                    disabled={!canInstallUpdates || savingUpdateSettings}
                    onChange={(e) => setUpdateChannel(e.target.value === 'release' ? 'release' : 'branch')}
                  >
                    <option value="branch">Branch commits (recommended)</option>
                    <option value="release">GitHub releases only</option>
                  </select>
                </Field>
                <Field label="Branch / Ref">
                  <input
                    type="text"
                    className={inputCls}
                    value={updateBranch}
                    onChange={(e) => setUpdateBranch(e.target.value)}
                    disabled={!canInstallUpdates || savingUpdateSettings}
                    placeholder="main"
                  />
                </Field>
              </div>
            </form>

            {!fleetUpdates ? (
              <p className="text-sm text-[#64748B]">
                {checkingUpdates
                  ? 'Checking GitHub and connected Samba servers...'
                  : updateSettings && !updateSettings.autoCheck
                    ? 'Automatic update checks are disabled. Click "Check Now" to check GitHub manually.'
                    : 'Ready to check GitHub for updates.'}
              </p>
            ) : (
              <>
                {fleetUpdates.latest.error ? (
                  <NoticeBanner tone="warning" title="GitHub check returned a warning">
                    {fleetUpdates.latest.error}
                  </NoticeBanner>
                ) : null}

                {!fleetUpdates.latest.isLiveHost ? (
                  <NoticeBanner tone="info" title="Simulator / preview mode">
                    Running outside a systemd deployment in <code className="font-mono">/opt/samba-console</code>. Update installation runs as a safe dry-run here without modifying files.
                  </NoticeBanner>
                ) : null}

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 border border-[#E2E8F0] rounded-md bg-[#F9FAFB] p-4 text-xs">
                  <div>
                    <p className="text-[#64748B] font-medium">Current Local Version</p>
                    <p className="mt-1 font-mono text-sm text-[#0F172A] tabular-nums">
                      {fleetUpdates.latest.currentVersion && fleetUpdates.latest.currentVersion !== '0.0.0'
                        ? fleetUpdates.latest.currentVersion
                        : fleetUpdates.latest.currentCommit
                          ? fleetUpdates.latest.currentCommit.slice(0, 7)
                          : fleetUpdates.latest.currentVersion}
                    </p>
                    <p className="mt-0.5 font-mono text-[11px] text-[#64748B]">
                      {fleetUpdates.latest.currentCommit
                        ? `Commit ${fleetUpdates.latest.currentCommit.slice(0, 7)}${fleetUpdates.latest.currentRef ? ` · ${fleetUpdates.latest.currentRef}` : ''}`
                        : fleetUpdates.latest.currentRef
                          ? `Ref ${fleetUpdates.latest.currentRef}`
                          : 'No deployed commit metadata'}
                    </p>
                  </div>
                  <div>
                    <p className="text-[#64748B] font-medium">
                      Latest on GitHub ({fleetUpdates.latest.source === 'release' ? 'Release' : `Branch ${fleetUpdates.latest.ref}`})
                    </p>
                    <p className="mt-1 font-mono text-sm text-[#0F172A] tabular-nums">
                      {fleetUpdates.latest.latestVersion ||
                        (fleetUpdates.latest.latestCommit
                          ? fleetUpdates.latest.latestCommit.slice(0, 7)
                          : 'Unavailable')}
                    </p>
                    <p className="mt-0.5 text-[11px] text-[#64748B]">
                      {fleetUpdates.latest.latestCommit
                        ? `Commit ${fleetUpdates.latest.latestCommit.slice(0, 7)} · `
                        : ''}
                      Checked {formatDateTime(fleetUpdates.latest.checkedAt)}
                    </p>
                  </div>
                  <div>
                    <p className="text-[#64748B] font-medium">Availability</p>
                    <p className="mt-1 text-sm font-medium">
                      <StatusText tone={fleetUpdates.latest.updateAvailable ? 'warn' : 'ok'}>
                        {fleetUpdates.latest.updateAvailable ? 'Update available' : 'Up to date'}
                      </StatusText>
                    </p>
                    <a
                      href={fleetUpdates.latest.releaseUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="mt-0.5 inline-flex items-center gap-1 text-[11px] text-[#0052A3] hover:underline"
                    >
                      View on GitHub
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  </div>
                </div>

                {fleetUpdates.latest.releaseNotes ? (
                  <div className="rounded-md border border-[#E2E8F0] bg-white p-4">
                    <p className="text-xs font-semibold text-[#0F172A] mb-1">Latest Release / Commit Notes</p>
                    <p className="text-xs text-[#475569] whitespace-pre-wrap line-clamp-6">
                      {fleetUpdates.latest.releaseNotes}
                    </p>
                  </div>
                ) : null}

                <div className="rounded-md border border-[#E2E8F0] overflow-hidden">
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-sm">
                      <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                        <tr>
                          <th className="px-4 py-3 w-10">
                            <span className="sr-only">Select</span>
                          </th>
                          <th className="px-4 py-3">Server</th>
                          <th className="px-4 py-3">Role</th>
                          <th className="px-4 py-3">Connection</th>
                          <th className="px-4 py-3">Installed</th>
                          <th className="px-4 py-3">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#E2E8F0]">
                        {fleetUpdates.servers.map((srv) => {
                          const selectable = srv.reachable && srv.authenticated && canInstallUpdates;
                          const checked = selectedUpdateIds.has(srv.serverId);
                          const msgObj = updateMessages[srv.serverId];
                          const peerObj = peers.find((p) => p.id === srv.serverId);
                          return (
                            <tr key={srv.serverId} className="hover:bg-[#F9FAFB]">
                              <td className="px-4 py-3">
                                <input
                                  type="checkbox"
                                  aria-label={`Select ${srv.name} for update`}
                                  disabled={!selectable}
                                  checked={checked}
                                  onChange={(e) => {
                                    setSelectedUpdateIds((prev) => {
                                      const next = new Set(prev);
                                      if (e.target.checked) next.add(srv.serverId);
                                      else next.delete(srv.serverId);
                                      return next;
                                    });
                                  }}
                                  className="rounded border-[#CBD5E1]"
                                />
                              </td>
                              <td className="px-4 py-3">
                                <p className="font-medium text-[#0F172A]">
                                  {srv.name}
                                  {srv.isLocal ? (
                                    <span className="ml-2 text-xs font-normal text-[#64748B]">(Local)</span>
                                  ) : null}
                                </p>
                                <p className="font-mono text-[11px] text-[#64748B]">{srv.host}</p>
                              </td>
                              <td className="px-4 py-3 text-xs text-[#475569]">
                                {formatRoleLabel(srv.role)}
                              </td>
                              <td className="px-4 py-3 text-xs">
                                {!srv.reachable ? (
                                  <StatusText tone="danger">Offline</StatusText>
                                ) : !srv.authenticated ? (
                                  <div className="flex items-center gap-2">
                                    <StatusText tone="warn">Sign in needed</StatusText>
                                    {peerObj ? (
                                      <Button
                                        variant="secondary"
                                        size="sm"
                                        onClick={() => onRequestPeerAuth(peerObj)}
                                      >
                                        Sign In
                                      </Button>
                                    ) : null}
                                  </div>
                                ) : (
                                  <StatusText tone="ok">Connected</StatusText>
                                )}
                              </td>
                              <td className="px-4 py-3 font-mono text-xs text-[#334155] tabular-nums">
                                <div>{srv.currentVersion || '—'}</div>
                                {srv.currentCommit ? (
                                  <div className="text-[11px] text-[#64748B]">
                                    {srv.currentCommit.slice(0, 7)}
                                  </div>
                                ) : null}
                              </td>
                              <td className="px-4 py-3 text-xs">
                                {srv.installState === 'running' ? (
                                  <StatusText tone="warn">Updating...</StatusText>
                                ) : srv.installState === 'completed' ? (
                                  <StatusText tone="ok">Updated</StatusText>
                                ) : srv.installState === 'failed' ? (
                                  <StatusText tone="danger">Failed</StatusText>
                                ) : srv.error ? (
                                  <StatusText tone="danger">{srv.error}</StatusText>
                                ) : srv.updateAvailable ? (
                                  <StatusText tone="warn">Update available</StatusText>
                                ) : (
                                  <StatusText tone="ok">Up to date</StatusText>
                                )}
                                {msgObj?.message || srv.installMessage ? (
                                  <p className={`mt-0.5 text-[11px] ${msgObj && !msgObj.ok ? 'text-[#B91C1C]' : 'text-[#64748B]'}`}>
                                    {msgObj?.message || srv.installMessage}
                                  </p>
                                ) : null}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>

                {fleetUpdates.latest.installStatus &&
                (fleetUpdates.latest.installStatus.logTail ||
                  fleetUpdates.latest.installStatus.state === 'failed' ||
                  fleetUpdates.latest.installStatus.state === 'running') ? (
                  <div className="rounded-md border border-[#E2E8F0] bg-white overflow-hidden">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] bg-[#F9FAFB] px-4 py-2.5 text-xs">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-[#0F172A]">Local Update Output</span>
                        <StatusText
                          tone={
                            fleetUpdates.latest.installStatus.state === 'failed'
                              ? 'danger'
                              : fleetUpdates.latest.installStatus.state === 'running'
                                ? 'warn'
                                : 'ok'
                          }
                        >
                          {fleetUpdates.latest.installStatus.state}
                        </StatusText>
                      </div>
                      {fleetUpdates.latest.isLiveHost ? (
                        <span className="font-mono text-[11px] text-[#64748B]">
                          /var/log/samba-console-update.log
                        </span>
                      ) : null}
                    </div>
                    {fleetUpdates.latest.installStatus.message ? (
                      <p className="border-b border-[#E2E8F0] px-4 py-2 text-xs text-[#475569]">
                        {fleetUpdates.latest.installStatus.message}
                      </p>
                    ) : null}
                    {fleetUpdates.latest.installStatus.logTail ? (
                      <pre className="max-h-64 overflow-auto bg-[#F8FAFC] p-4 font-mono text-[11px] leading-relaxed text-[#1E293B] whitespace-pre-wrap">
                        {fleetUpdates.latest.installStatus.logTail}
                      </pre>
                    ) : null}
                  </div>
                ) : null}
              </>
            )}
          </div>
        </section>
      )}

      {addOpen ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-[#0F172A]/30" onClick={resetPeerModal} aria-hidden="true" />
          <div
            role="dialog"
            aria-modal="true"
            aria-label={editingPeerId ? 'Edit Peer Samba Server' : 'Add Peer Samba Server'}
            className="relative z-10 w-full max-w-md rounded-lg border border-[#E2E8F0] bg-white shadow-xl overflow-hidden"
          >
            <div className="flex items-center justify-between gap-4 border-b border-[#E2E8F0] px-6 py-4">
              <h2 className="text-base font-semibold text-[#0F172A]">
                {editingPeerId ? 'Edit Peer Samba Server' : 'Add Peer Samba Server'}
              </h2>
              <button
                type="button"
                onClick={resetPeerModal}
                className="rounded-md p-1 text-[#64748B] hover:bg-[#F1F5F9] hover:text-[#0F172A] cursor-pointer"
                aria-label="Close modal"
              >
                <X className="h-4.5 w-4.5" />
              </button>
            </div>
            <form onSubmit={handleSavePeer} className="p-6 space-y-4">
              <Field label="Display Name" required>
                <input
                  type="text"
                  placeholder="e.g., FS01 File Server"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className={inputCls}
                  required
                />
              </Field>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="sm:col-span-2">
                  <Field label="IP Address or Hostname" required>
                    <input
                      type="text"
                      placeholder="10.20.0.15 or fs01.corp.example.com"
                      value={host}
                      onChange={(e) => setHost(e.target.value)}
                      className={inputCls}
                      required
                    />
                  </Field>
                </div>
                <div>
                  <Field label="Port" required>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={port}
                      onChange={(e) => setPort(e.target.value)}
                      className={inputCls}
                      required
                    />
                  </Field>
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
                <Field label="Protocol">
                  <select
                    value={protocol}
                    onChange={(e) => setProtocol(e.target.value === 'https' ? 'https' : 'http')}
                    className={inputCls}
                  >
                    <option value="http">HTTP (LAN default)</option>
                    <option value="https">HTTPS</option>
                  </select>
                </Field>
                {protocol === 'https' ? (
                  <label className="inline-flex items-center gap-2 pb-2.5 text-xs text-[#334155] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={verifyTls}
                      onChange={(e) => setVerifyTls(e.target.checked)}
                      className="rounded border-[#CBD5E1]"
                    />
                    Verify TLS certificate
                  </label>
                ) : null}
              </div>
              <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#E2E8F0]">
                <Button type="button" variant="secondary" onClick={resetPeerModal}>
                  Cancel
                </Button>
                <Button type="submit" variant="primary" disabled={saving}>
                  {saving ? (editingPeerId ? 'Saving...' : 'Adding...') : editingPeerId ? 'Save Changes' : 'Add Server'}
                </Button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </div>
  );
}
