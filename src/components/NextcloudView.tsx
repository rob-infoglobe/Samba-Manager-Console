import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cloud,
  Loader2,
  Plus,
  RefreshCw,
  Settings,
  SlidersHorizontal,
  Trash2,
  X,
} from 'lucide-react';
import type {
  AdGroup,
  AuthUser,
  NextcloudExternalMount,
  NextcloudMountOptions,
  NextcloudProgressEvent,
  NextcloudReconciledShare,
  NextcloudServer,
  NextcloudShareSyncItemResult,
  NextcloudSharesOverviewResponse,
} from '../types.ts';
import type { PeerWithSession } from './SettingsView.tsx';
import { apiFetch, apiFetchNdjsonStream, formatDateTime } from '../api.ts';
import {
  Button,
  ConfirmModal,
  Drawer,
  EmptyState,
  Field,
  inputCls,
  monoInputCls,
  NoticeBanner,
  StatusText,
} from './UiPrimitives.tsx';
import { TableSearchInput } from './TableControls.tsx';

type SyncStatusFilter = 'all' | 'active' | 'out_of_sync' | 'not_synced';

interface LiveProgressStep {
  id: string;
  timestamp: string;
  message: string;
  detail?: string;
  status: 'info' | 'ok' | 'error';
}

interface LiveOperationProgress {
  kind: 'refresh' | 'sync' | 'delete';
  title: string;
  startedAt: number;
  currentMessage: string;
  currentDetail?: string;
  percent: number;
  completed?: number;
  total?: number;
  steps: LiveProgressStep[];
}

function formatStepClock(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleTimeString('en-US', {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function NextcloudView({
  user,
  nextcloudServers,
  peers,
  onRequestPeerAuth,
  onOpenNextcloudSettings,
  onNotify,
}: {
  user: AuthUser;
  nextcloudServers: NextcloudServer[];
  peers: PeerWithSession[];
  onRequestPeerAuth: (peer: PeerWithSession, err?: string | null) => void;
  onOpenNextcloudSettings: () => void;
  onNotify: (msg: string) => void;
}) {
  const canManageShares = user.role === 'root' || user.capabilities.manageShares;
  const [selectedServerId, setSelectedServerId] = useState<string>(
    () => nextcloudServers[0]?.id || ''
  );
  const [overview, setOverview] = useState<NextcloudSharesOverviewResponse | null>(null);
  const [adGroups, setAdGroups] = useState<AdGroup[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Filters & selection
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<SyncStatusFilter>('all');
  const [sambaServerFilter, setSambaServerFilter] = useState<string>('all');
  const [showSystemShares, setShowSystemShares] = useState(false);
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [showUnmanaged, setShowUnmanaged] = useState(false);

  // Sync / delete states
  const [syncing, setSyncing] = useState(false);
  const [syncingKey, setSyncingKey] = useState<string | null>(null);
  const [lastSyncResults, setLastSyncResults] = useState<NextcloudShareSyncItemResult[] | null>(
    null
  );
  const [deleteTarget, setDeleteTarget] = useState<{
    mountId: number;
    label: string;
  } | null>(null);
  const [deletingMount, setDeletingMount] = useState(false);

  // Configure share drawer (edit existing row OR add a new sub-path mount for a discovered share)
  const [configShare, setConfigShare] = useState<NextcloudReconciledShare | null>(null);
  const [addingSubpath, setAddingSubpath] = useState(false);
  const [cfgRoot, setCfgRoot] = useState('');
  const [cfgMountPoint, setCfgMountPoint] = useState('');
  const [cfgSmbHost, setCfgSmbHost] = useState('');
  const [cfgSmbDomain, setCfgSmbDomain] = useState('');
  const [cfgUseCustomGroups, setCfgUseCustomGroups] = useState(false);
  const [cfgGroups, setCfgGroups] = useState<string[]>([]);
  const [cfgCustomGroupInput, setCfgCustomGroupInput] = useState('');
  const [cfgGroupFilter, setCfgGroupFilter] = useState('');
  const [cfgFormError, setCfgFormError] = useState<string | null>(null);
  const [cfgOptions, setCfgOptions] = useState<NextcloudMountOptions>({
    enableSharing: false,
    filesystemCheckChanges: 1,
    encrypt: false,
    previews: true,
  });
  const [savingConfig, setSavingConfig] = useState(false);

  // Live behind-the-scenes progress state
  const [liveProgress, setLiveProgress] = useState<LiveOperationProgress | null>(null);
  const [elapsedMs, setElapsedMs] = useState(0);
  const progressLogRef = useRef<HTMLDivElement | null>(null);
  const nextcloudServersRef = useRef(nextcloudServers);
  nextcloudServersRef.current = nextcloudServers;

  useEffect(() => {
    if (!liveProgress) {
      setElapsedMs(0);
      return;
    }
    setElapsedMs(Math.max(0, Date.now() - liveProgress.startedAt));
    const timer = window.setInterval(() => {
      setElapsedMs(Math.max(0, Date.now() - liveProgress.startedAt));
    }, 200);
    return () => window.clearInterval(timer);
  }, [liveProgress?.startedAt, Boolean(liveProgress)]);

  useEffect(() => {
    if (progressLogRef.current) {
      progressLogRef.current.scrollTop = progressLogRef.current.scrollHeight;
    }
  }, [liveProgress?.steps.length]);

  useEffect(() => {
    if (nextcloudServers.length === 0) {
      setSelectedServerId('');
      setOverview(null);
      return;
    }
    if (!nextcloudServers.some((s) => s.id === selectedServerId)) {
      setSelectedServerId(nextcloudServers[0].id);
    }
  }, [nextcloudServers, selectedServerId]);

  const loadAdGroups = useCallback(async () => {
    try {
      const data = await apiFetch<{ groups: AdGroup[] }>('/api/ad/groups');
      setAdGroups(Array.isArray(data.groups) ? data.groups : []);
    } catch {
      // Standalone servers may not have AD groups; manual group input still works
      setAdGroups([]);
    }
  }, []);

  const loadOverview = useCallback(async (serverId: string) => {
    if (!serverId) return;
    const serverName =
      nextcloudServersRef.current.find((s) => s.id === serverId)?.name || 'Nextcloud';
    const startedAt = Date.now();
    setLoading(true);
    setError(null);
    setLiveProgress({
      kind: 'refresh',
      title: `Refreshing shares for ${serverName}`,
      startedAt,
      currentMessage: 'Starting share discovery and Nextcloud SSH check...',
      percent: 5,
      steps: [],
    });

    let completedOverview: NextcloudSharesOverviewResponse | null = null;
    let streamError: string | null = null;

    try {
      await apiFetchNdjsonStream<NextcloudProgressEvent>(
        `/api/nextcloud/servers/${encodeURIComponent(serverId)}/shares?stream=1`,
        { method: 'GET' },
        (ev) => {
          if (ev.type === 'progress') {
            setLiveProgress((prev) =>
              prev
                ? {
                    ...prev,
                    currentMessage: ev.message,
                    currentDetail: ev.detail,
                    percent: typeof ev.percent === 'number' ? ev.percent : prev.percent,
                    steps: [
                      ...prev.steps,
                      {
                        id: `${ev.timestamp}-${prev.steps.length}`,
                        timestamp: ev.timestamp,
                        message: ev.message,
                        detail: ev.detail,
                        status: 'info',
                      },
                    ],
                  }
                : prev
            );
          } else if (ev.type === 'complete' && ev.overview) {
            completedOverview = ev.overview;
          } else if (ev.type === 'error') {
            streamError = ev.error || ev.message || 'Unable to load Nextcloud share status.';
          }
        }
      );

      if (streamError) {
        throw new Error(streamError);
      }
      if (!completedOverview) {
        throw new Error('Nextcloud server returned an incomplete response.');
      }

      const finalOverview: NextcloudSharesOverviewResponse = completedOverview;
      setOverview(finalOverview);
      setSelectedKeys((prev) => {
        const valid = new Set(finalOverview.shares.map((s) => s.shareKey));
        const next = new Set<string>();
        for (const k of prev) {
          if (valid.has(k)) next.add(k);
        }
        return next;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Nextcloud share status.');
    } finally {
      setLoading(false);
      setLiveProgress((prev) => (prev?.kind === 'refresh' ? null : prev));
    }
  }, []);

  useEffect(() => {
    void loadAdGroups();
  }, [loadAdGroups]);

  useEffect(() => {
    if (selectedServerId) {
      setLastSyncResults(null);
      void loadOverview(selectedServerId);
    }
  }, [selectedServerId, loadOverview]);

  const uniqueBaseShares = useMemo(() => {
    if (!overview) return [];
    const seen = new Set<string>();
    const list: NextcloudReconciledShare[] = [];
    for (const s of overview.shares) {
      if (!showSystemShares && s.hiddenSystemShare) continue;
      const baseId = `${s.sambaServerId}::${s.shareName.toLowerCase()}`;
      if (seen.has(baseId)) continue;
      seen.add(baseId);
      list.push(s);
    }
    return list;
  }, [overview, showSystemShares]);

  const visibleShares = useMemo(() => {
    if (!overview) return [];
    const q = search.trim().toLowerCase();
    return overview.shares.filter((s) => {
      if (!showSystemShares && s.hiddenSystemShare) return false;
      if (statusFilter !== 'all' && s.status !== statusFilter) return false;
      if (sambaServerFilter !== 'all' && s.sambaServerId !== sambaServerFilter) return false;
      if (!q) return true;
      return `${s.shareName} ${s.targetRoot} ${s.targetMountPoint} ${s.sambaServerName} ${s.targetSmbHost} ${s.desiredGroups.join(' ')} ${s.shareComment}`
        .toLowerCase()
        .includes(q);
    });
  }, [overview, showSystemShares, statusFilter, sambaServerFilter, search]);

  const allVisibleSelected =
    visibleShares.length > 0 && visibleShares.every((s) => selectedKeys.has(s.shareKey));

  const toggleSelectAllVisible = () => {
    if (allVisibleSelected) {
      setSelectedKeys((prev) => {
        const next = new Set(prev);
        for (const s of visibleShares) next.delete(s.shareKey);
        return next;
      });
    } else {
      setSelectedKeys((prev) => {
        const next = new Set(prev);
        for (const s of visibleShares) next.add(s.shareKey);
        return next;
      });
    }
  };

  const toggleSelectRow = (key: string) => {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const handleSync = async (
    mode: 'all' | 'selected',
    explicitKeys?: string[],
    singleKey?: string
  ) => {
    if (!selectedServerId) return;
    const shareKeys = explicitKeys ?? Array.from(selectedKeys);
    const serverName =
      nextcloudServers.find((s) => s.id === selectedServerId)?.name || 'Nextcloud';
    const syncTitle =
      mode === 'all'
        ? `Syncing all Samba shares to ${serverName}`
        : shareKeys.length === 1
          ? `Syncing share to ${serverName}`
          : `Syncing ${shareKeys.length} selected shares to ${serverName}`;

    setError(null);
    setLastSyncResults(null);
    if (singleKey) setSyncingKey(singleKey);
    else setSyncing(true);

    setLiveProgress({
      kind: 'sync',
      title: syncTitle,
      startedAt: Date.now(),
      currentMessage: 'Preparing synchronization and checking current Nextcloud mounts...',
      percent: 4,
      total: mode === 'selected' ? shareKeys.length : undefined,
      completed: 0,
      steps: [],
    });

    let completedPayload: {
      results: NextcloudShareSyncItemResult[];
      overview: NextcloudSharesOverviewResponse;
    } | null = null;
    let streamError: string | null = null;

    try {
      await apiFetchNdjsonStream<NextcloudProgressEvent>(
        `/api/nextcloud/servers/${encodeURIComponent(selectedServerId)}/sync?stream=1`,
        {
          method: 'POST',
          body: JSON.stringify({
            mode,
            shareKeys: mode === 'selected' ? shareKeys : undefined,
            includeSystemShares: showSystemShares,
          }),
        },
        (ev) => {
          if (ev.type === 'progress') {
            setLiveProgress((prev) =>
              prev
                ? {
                    ...prev,
                    currentMessage: ev.message,
                    currentDetail: ev.detail,
                    percent: typeof ev.percent === 'number' ? ev.percent : prev.percent,
                    completed: ev.completed ?? prev.completed,
                    total: ev.total ?? prev.total,
                    steps: [
                      ...prev.steps,
                      {
                        id: `${ev.timestamp}-${prev.steps.length}`,
                        timestamp: ev.timestamp,
                        message: ev.message,
                        detail: ev.detail,
                        status: 'info',
                      },
                    ],
                  }
                : prev
            );
          } else if (ev.type === 'item_result') {
            const ok = ev.itemResult ? ev.itemResult.ok : true;
            setLiveProgress((prev) =>
              prev
                ? {
                    ...prev,
                    currentMessage: ev.message,
                    currentDetail: ev.detail,
                    percent: typeof ev.percent === 'number' ? ev.percent : prev.percent,
                    completed: ev.completed ?? prev.completed,
                    total: ev.total ?? prev.total,
                    steps: [
                      ...prev.steps,
                      {
                        id: `${ev.timestamp}-${prev.steps.length}`,
                        timestamp: ev.timestamp,
                        message: ev.message,
                        detail: ev.detail,
                        status: ok ? 'ok' : 'error',
                      },
                    ],
                  }
                : prev
            );
          } else if (ev.type === 'complete' && ev.overview && ev.results) {
            completedPayload = {
              overview: ev.overview,
              results: ev.results,
            };
          } else if (ev.type === 'error') {
            streamError = ev.error || ev.message || 'Nextcloud synchronization failed.';
          }
        }
      );

      if (streamError) {
        throw new Error(streamError);
      }
      if (!completedPayload) {
        throw new Error('Synchronization stream ended before completing.');
      }

      const finalPayload: {
        results: NextcloudShareSyncItemResult[];
        overview: NextcloudSharesOverviewResponse;
      } = completedPayload;
      setOverview(finalPayload.overview);
      setLastSyncResults(finalPayload.results);
      if (mode === 'selected' && !singleKey) {
        setSelectedKeys(new Set());
      }
      const created = finalPayload.results.filter((r) => r.action === 'created').length;
      const updated = finalPayload.results.filter((r) => r.action === 'updated').length;
      const failed = finalPayload.results.filter((r) => !r.ok).length;
      const parts: string[] = [];
      if (created > 0) parts.push(`${created} created`);
      if (updated > 0) parts.push(`${updated} updated`);
      if (failed > 0) parts.push(`${failed} failed`);
      if (parts.length === 0) parts.push('all selected shares already up to date');
      onNotify(`Nextcloud sync finished: ${parts.join(', ')}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Nextcloud synchronization failed.');
    } finally {
      if (singleKey) setSyncingKey(null);
      else setSyncing(false);
      setLiveProgress((prev) => (prev?.kind === 'sync' ? null : prev));
    }
  };

  const handleConfirmDeleteMount = async () => {
    if (!deleteTarget || !selectedServerId) return;
    const target = deleteTarget;
    const serverName =
      nextcloudServers.find((s) => s.id === selectedServerId)?.name || 'Nextcloud';
    setDeletingMount(true);
    setDeleteTarget(null);
    setError(null);
    setLiveProgress({
      kind: 'delete',
      title: `Removing "${target.label}" (Mount ID ${target.mountId}) from ${serverName}`,
      startedAt: Date.now(),
      currentMessage: `Connecting to ${serverName} over SSH...`,
      percent: 15,
      steps: [],
    });

    let completedOverview: NextcloudSharesOverviewResponse | null = null;
    let streamError: string | null = null;

    try {
      await apiFetchNdjsonStream<NextcloudProgressEvent>(
        `/api/nextcloud/servers/${encodeURIComponent(selectedServerId)}/mounts/${target.mountId}?stream=1`,
        { method: 'DELETE' },
        (ev) => {
          if (ev.type === 'progress') {
            setLiveProgress((prev) =>
              prev
                ? {
                    ...prev,
                    currentMessage: ev.message,
                    currentDetail: ev.detail,
                    percent: typeof ev.percent === 'number' ? ev.percent : prev.percent,
                    steps: [
                      ...prev.steps,
                      {
                        id: `${ev.timestamp}-${prev.steps.length}`,
                        timestamp: ev.timestamp,
                        message: ev.message,
                        detail: ev.detail,
                        status: 'info',
                      },
                    ],
                  }
                : prev
            );
          } else if (ev.type === 'complete' && ev.overview) {
            completedOverview = ev.overview;
          } else if (ev.type === 'error') {
            streamError = ev.error || ev.message || 'Failed to remove mount from Nextcloud.';
          }
        }
      );

      if (streamError) {
        throw new Error(streamError);
      }
      if (!completedOverview) {
        throw new Error('Delete stream ended before completing.');
      }

      setOverview(completedOverview);
      onNotify(`Removed "${target.label}" (Mount ID ${target.mountId}) from Nextcloud.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove mount from Nextcloud.');
    } finally {
      setDeletingMount(false);
      setLiveProgress((prev) => (prev?.kind === 'delete' ? null : prev));
    }
  };

  const openConfigDrawer = (share: NextcloudReconciledShare) => {
    setAddingSubpath(false);
    setConfigShare(share);
    setCfgRoot(share.targetRoot || '');
    setCfgMountPoint(share.targetMountPoint);
    setCfgSmbHost(share.targetSmbHost);
    setCfgSmbDomain(share.targetSmbDomain);
    // Preserve existing Nextcloud groups on auto-discovered sub-path mounts unless user switches to Auto-detect
    const preserveMountGroups = share.groupsSource === 'mount' && share.desiredGroups.length > 0;
    setCfgUseCustomGroups(share.usingCustomGroups || preserveMountGroups);
    setCfgGroups([...share.desiredGroups]);
    setCfgCustomGroupInput('');
    setCfgGroupFilter('');
    setCfgFormError(null);
    setCfgOptions({ ...share.desiredOptions });
  };

  const openAddSubpathDrawer = (initialBase?: NextcloudReconciledShare) => {
    const base = initialBase || uniqueBaseShares[0];
    if (!base) return;
    setAddingSubpath(true);
    setConfigShare(base);
    setCfgRoot('');
    setCfgMountPoint('');
    setCfgSmbHost(base.targetSmbHost);
    setCfgSmbDomain(base.targetSmbDomain);
    setCfgUseCustomGroups(false);
    setCfgGroups([...base.detectedGroups]);
    setCfgCustomGroupInput('');
    setCfgGroupFilter('');
    setCfgFormError(null);
    setCfgOptions({ ...(overview?.server.defaultOptions || base.desiredOptions) });
  };

  const handleSelectBaseShareForSubpath = (baseId: string) => {
    const next = uniqueBaseShares.find(
      (s) => `${s.sambaServerId}::${s.shareName.toLowerCase()}` === baseId
    );
    if (!next) return;
    setConfigShare(next);
    setCfgSmbHost(next.targetSmbHost);
    setCfgSmbDomain(next.targetSmbDomain);
    if (!cfgUseCustomGroups) {
      setCfgGroups([...next.detectedGroups]);
    }
  };

  const groupedAdGroups = useMemo(() => {
    const sorted = [...adGroups].sort((a, b) =>
      a.samAccountName.localeCompare(b.samAccountName, undefined, {
        numeric: true,
        sensitivity: 'base',
      })
    );
    const q = cfgGroupFilter.trim().toLowerCase();
    const filtered = q
      ? sorted.filter(
          (g) =>
            g.samAccountName.toLowerCase().includes(q) ||
            g.description.toLowerCase().includes(q)
        )
      : sorted;

    const custom: AdGroup[] = [];
    const defaultAd: AdGroup[] = [];
    const builtIn: AdGroup[] = [];
    for (const grp of filtered) {
      const cat = grp.category ?? (grp.builtIn ? 'builtin' : 'custom');
      if (cat === 'default') defaultAd.push(grp);
      else if (cat === 'builtin') builtIn.push(grp);
      else custom.push(grp);
    }
    return [
      { key: 'custom', title: 'Created Groups', items: custom },
      { key: 'default', title: 'Default Active Directory Groups', items: defaultAd },
      { key: 'builtin', title: 'Built-in Groups', items: builtIn },
    ].filter((s) => s.items.length > 0);
  }, [adGroups, cfgGroupFilter]);

  const handleSaveConfig = async (andSync: boolean) => {
    if (!configShare || !selectedServerId) return;
    const normalizedRoot = cfgRoot
      .trim()
      .replace(/\\+/g, '/')
      .replace(/\/+/g, '/')
      .replace(/^\/+|\/+$/g, '');
    if (addingSubpath && !normalizedRoot) {
      setCfgFormError('Enter a remote sub-path (for example, Documents or $user/Photos).');
      return;
    }
    setCfgFormError(null);
    setSavingConfig(true);
    setError(null);
    try {
      const res = await apiFetch<{ ok: boolean; shareKey?: string }>(
        `/api/nextcloud/servers/${encodeURIComponent(selectedServerId)}/overrides`,
        {
          method: 'PUT',
          body: JSON.stringify({
            sambaServerId: configShare.sambaServerId,
            shareName: configShare.shareName,
            root: normalizedRoot,
            previousRoot: addingSubpath ? undefined : configShare.targetRoot,
            mountId: addingSubpath ? undefined : (configShare.mountId ?? undefined),
            mountPoint: cfgMountPoint.trim(),
            smbHost: cfgSmbHost.trim(),
            smbDomain: cfgSmbDomain.trim(),
            useCustomGroups: cfgUseCustomGroups,
            groups: cfgUseCustomGroups ? cfgGroups : undefined,
            options: cfgOptions,
          }),
        }
      );
      const targetKey = res.shareKey || configShare.shareKey;
      const shareLabel = normalizedRoot
        ? `${configShare.shareName}/${normalizedRoot}`
        : configShare.shareName;
      setConfigShare(null);
      setAddingSubpath(false);
      if (andSync) {
        await handleSync('selected', [targetKey], targetKey);
      } else {
        onNotify(`Saved Nextcloud sync preferences for "${shareLabel}".`);
        await loadOverview(selectedServerId);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save share sync settings.');
    } finally {
      setSavingConfig(false);
    }
  };

  const handleResetConfig = async () => {
    if (!configShare || !selectedServerId) return;
    setSavingConfig(true);
    setError(null);
    try {
      await apiFetch(`/api/nextcloud/servers/${encodeURIComponent(selectedServerId)}/overrides`, {
        method: 'PUT',
        body: JSON.stringify({
          sambaServerId: configShare.sambaServerId,
          shareName: configShare.shareName,
          root: configShare.targetRoot,
          previousRoot: configShare.targetRoot,
          reset: true,
        }),
      });
      const shareLabel = configShare.targetRoot
        ? `${configShare.shareName}/${configShare.targetRoot}`
        : configShare.shareName;
      setConfigShare(null);
      setAddingSubpath(false);
      onNotify(
        configShare.isSubpathMount && !configShare.liveMount
          ? `Removed unsynced sub-path entry "${shareLabel}".`
          : `Reset sync overrides for "${shareLabel}" back to defaults.`
      );
      await loadOverview(selectedServerId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reset share settings.');
    } finally {
      setSavingConfig(false);
    }
  };

  const addManualGroup = () => {
    const trimmed = cfgCustomGroupInput.trim();
    if (!trimmed) return;
    if (!cfgGroups.some((g) => g.toLowerCase() === trimmed.toLowerCase())) {
      setCfgGroups([...cfgGroups, trimmed]);
    }
    setCfgCustomGroupInput('');
  };

  if (nextcloudServers.length === 0) {
    return (
      <div className="rounded-lg border border-[#E2E8F0] bg-white p-6">
        <EmptyState
          title="No Nextcloud server configured"
          description="Configure a Nextcloud AIO server in Settings first to view network shares and synchronize them with Nextcloud External Storage."
          action={
            <Button variant="primary" size="sm" onClick={onOpenNextcloudSettings}>
              <Settings className="h-3.5 w-3.5" />
              Configure Nextcloud in Settings
            </Button>
          }
        />
      </div>
    );
  }

  const peerIssues = (overview?.fleetServers || []).filter((s) => !s.isLocal && s.status !== 'ok');

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-[#0F172A]">Nextcloud Share Sync</h1>
          <p className="mt-1 text-sm text-[#64748B]">
            Compare Samba shares across the network with Nextcloud External Storage mounts and sync selected or all shares. Existing mounts are never deleted automatically.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {nextcloudServers.length > 1 ? (
            <select
              aria-label="Target Nextcloud server"
              value={selectedServerId}
              onChange={(e) => setSelectedServerId(e.target.value)}
              className="rounded-md border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-medium text-[#0F172A]"
            >
              {nextcloudServers.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.sshHost})
                </option>
              ))}
            </select>
          ) : null}
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void loadOverview(selectedServerId)}
            disabled={loading || syncing || Boolean(syncingKey) || deletingMount}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            {loading ? 'Refreshing...' : 'Refresh'}
          </Button>
          {canManageShares ? (
            <>
              <Button
                variant="secondary"
                size="sm"
                disabled={
                  loading ||
                  syncing ||
                  Boolean(syncingKey) ||
                  deletingMount ||
                  !overview?.reachable ||
                  selectedKeys.size === 0
                }
                onClick={() => void handleSync('selected')}
              >
                Sync Selected ({selectedKeys.size})
              </Button>
              <Button
                variant="primary"
                size="sm"
                disabled={
                  loading ||
                  syncing ||
                  Boolean(syncingKey) ||
                  deletingMount ||
                  !overview?.reachable ||
                  !overview ||
                  overview.shares.length === 0
                }
                onClick={() => void handleSync('all')}
              >
                <Cloud className="h-3.5 w-3.5" />
                {syncing ? 'Syncing...' : 'Sync All Shares'}
              </Button>
            </>
          ) : null}
        </div>
      </div>

      {/* Live Behind-the-Scenes Progress Indicator */}
      {liveProgress ? (
        <section
          aria-live="polite"
          className="rounded-lg border border-[#BFDBFE] bg-white overflow-hidden"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] bg-[#F8FAFC] px-5 py-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <Loader2 className="h-4 w-4 text-[#0066CC] animate-spin shrink-0" />
              <p className="text-xs font-semibold text-[#0F172A] truncate">
                {liveProgress.title}
              </p>
            </div>
            <div className="flex items-center gap-3 font-mono text-xs text-[#475569] tabular-nums shrink-0">
              {typeof liveProgress.total === 'number' && liveProgress.total > 0 ? (
                <span>
                  {liveProgress.completed ?? 0} / {liveProgress.total} shares
                </span>
              ) : null}
              <span className="font-semibold text-[#0066CC]">
                {Math.max(0, Math.min(100, Math.round(liveProgress.percent)))}%
              </span>
              <span className="text-[#64748B]">{(elapsedMs / 1000).toFixed(1)}s</span>
            </div>
          </div>

          <div className="h-1.5 w-full bg-[#E2E8F0] overflow-hidden">
            <div
              className="h-full bg-[#0066CC] transition-all duration-300 ease-out"
              style={{
                width: `${Math.max(5, Math.min(100, Math.round(liveProgress.percent)))}%`,
              }}
            />
          </div>

          <div className="px-5 py-3 bg-white border-b border-[#F1F5F9]">
            <p className="text-xs font-medium text-[#0F172A]">{liveProgress.currentMessage}</p>
            {liveProgress.currentDetail ? (
              <p className="mt-0.5 font-mono text-[11px] text-[#64748B] truncate">
                {liveProgress.currentDetail}
              </p>
            ) : null}
          </div>

          {liveProgress.steps.length > 0 ? (
            <div
              ref={progressLogRef}
              className="max-h-44 overflow-y-auto divide-y divide-[#F1F5F9] bg-[#F9FAFB]/60 text-xs"
            >
              {liveProgress.steps.map((step) => (
                <div key={step.id} className="flex items-start gap-2.5 px-5 py-2">
                  {step.status === 'ok' ? (
                    <CheckCircle2 className="h-3.5 w-3.5 text-[#15803D] mt-0.5 shrink-0" />
                  ) : step.status === 'error' ? (
                    <AlertCircle className="h-3.5 w-3.5 text-[#B91C1C] mt-0.5 shrink-0" />
                  ) : (
                    <span className="mt-1.5 h-1.5 w-1.5 rounded-full bg-[#94A3B8] shrink-0" />
                  )}
                  <div className="min-w-0 flex-1">
                    <p
                      className={
                        step.status === 'error'
                          ? 'text-[#B91C1C]'
                          : step.status === 'ok'
                            ? 'text-[#0F172A]'
                            : 'text-[#475569]'
                      }
                    >
                      {step.message}
                    </p>
                    {step.detail ? (
                      <p className="mt-0.5 font-mono text-[11px] text-[#64748B] break-all">
                        {step.detail}
                      </p>
                    ) : null}
                  </div>
                  <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums shrink-0">
                    {formatStepClock(step.timestamp)}
                  </span>
                </div>
              ))}
            </div>
          ) : null}
        </section>
      ) : null}

      {error ? (
        <NoticeBanner tone="error" onDismiss={() => setError(null)}>
          {error}
        </NoticeBanner>
      ) : null}

      {overview && !overview.reachable ? (
        <NoticeBanner tone="error" title={`Unable to reach ${overview.server.name} over SSH`}>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span>
              {overview.connectionError ||
                'Verify that the host setup commands have been run on the Nextcloud server.'}
            </span>
            <Button variant="secondary" size="sm" onClick={onOpenNextcloudSettings}>
              <Settings className="h-3.5 w-3.5" />
              Open Setup Commands
            </Button>
          </div>
        </NoticeBanner>
      ) : null}

      {peerIssues.length > 0 ? (
        <NoticeBanner tone="warning" title="Some peer Samba servers could not be queried">
          <div className="space-y-1.5">
            {peerIssues.map((srv) => {
              const peerObj = peers.find((p) => p.id === srv.serverId);
              return (
                <div key={srv.serverId} className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span>
                    <strong>{srv.name}</strong> ({srv.host}): {srv.error || srv.status}
                  </span>
                  {srv.status === 'auth_required' && peerObj ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => onRequestPeerAuth(peerObj, srv.error)}
                    >
                      Sign In
                    </Button>
                  ) : null}
                </div>
              );
            })}
          </div>
        </NoticeBanner>
      ) : null}

      {/* Flat summary metrics bar */}
      {overview ? (
        <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#E2E8F0] rounded-lg border border-[#E2E8F0] bg-white">
          <div className="px-5 py-3.5">
            <p className="text-xs text-[#64748B]">Network Shares</p>
            <p className="mt-1 text-xl font-semibold text-[#0F172A] font-mono tabular-nums">
              {overview.summary.total}
            </p>
          </div>
          <div className="px-5 py-3.5">
            <p className="text-xs text-[#64748B]">Active in Nextcloud</p>
            <p className="mt-1 text-xl font-semibold text-[#15803D] font-mono tabular-nums">
              {overview.summary.active}
            </p>
          </div>
          <div className="px-5 py-3.5">
            <p className="text-xs text-[#64748B]">Out of Sync</p>
            <p className="mt-1 text-xl font-semibold text-[#B45309] font-mono tabular-nums">
              {overview.summary.outOfSync}
            </p>
          </div>
          <div className="px-5 py-3.5">
            <p className="text-xs text-[#64748B]">Not Synced</p>
            <p className="mt-1 text-xl font-semibold text-[#475569] font-mono tabular-nums">
              {overview.summary.notSynced}
            </p>
          </div>
        </div>
      ) : null}

      {/* Last Sync Run Activity */}
      {lastSyncResults && lastSyncResults.length > 0 ? (
        <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="flex items-center justify-between gap-2 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3">
            <p className="text-xs font-semibold text-[#0F172A]">
              Last Sync Results ({lastSyncResults.length} share{lastSyncResults.length === 1 ? '' : 's'})
            </p>
            <button
              type="button"
              onClick={() => setLastSyncResults(null)}
              className="text-xs text-[#64748B] hover:text-[#0F172A] cursor-pointer"
            >
              Dismiss
            </button>
          </div>
          <div className="divide-y divide-[#E2E8F0] max-h-56 overflow-y-auto text-xs">
            {lastSyncResults.map((r) => (
              <div key={r.shareKey} className="flex flex-wrap items-start justify-between gap-2 px-5 py-2.5">
                <div className="min-w-0">
                  <span className="font-medium text-[#0F172A]">
                    {r.shareName}
                    {r.targetRoot ? (
                      <span className="font-mono font-normal text-[#0066CC]">/{r.targetRoot}</span>
                    ) : null}
                  </span>
                  {r.targetMountPoint && r.targetMountPoint !== r.shareName ? (
                    <span className="ml-1.5 font-mono text-[#475569]">→ /{r.targetMountPoint}</span>
                  ) : null}
                  <span className="ml-2 text-[#64748B]">· {r.sambaServerName}</span>
                  <p className={`mt-0.5 ${r.ok ? 'text-[#475569]' : 'text-[#B91C1C]'}`}>{r.message}</p>
                  {r.operations.length > 0 ? (
                    <p className="mt-0.5 font-mono text-[11px] text-[#64748B]">
                      {r.operations.join(' · ')}
                    </p>
                  ) : null}
                </div>
                <StatusText
                  tone={!r.ok ? 'danger' : r.action === 'unchanged' ? 'neutral' : 'ok'}
                >
                  {r.action === 'created'
                    ? 'Created'
                    : r.action === 'updated'
                      ? 'Updated'
                      : r.action === 'unchanged'
                        ? 'Up to date'
                        : 'Failed'}
                </StatusText>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      {/* Main Share Table Card */}
      <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3">
          <div className="flex flex-wrap items-center gap-3">
            <TableSearchInput
              value={search}
              onChange={setSearch}
              placeholder="Search share, server, or group..."
            />

            <div className="inline-flex items-center gap-1 rounded-md bg-[#E2E8F0]/70 p-0.5">
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'active', label: 'Active' },
                  { id: 'out_of_sync', label: 'Out of Sync' },
                  { id: 'not_synced', label: 'Not Synced' },
                ] as const
              ).map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setStatusFilter(f.id)}
                  className={`rounded px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                    statusFilter === f.id
                      ? 'bg-white text-[#0F172A] shadow-xs'
                      : 'text-[#64748B] hover:text-[#0F172A]'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>

            {overview && overview.fleetServers.length > 1 ? (
              <select
                aria-label="Filter by Samba server"
                value={sambaServerFilter}
                onChange={(e) => setSambaServerFilter(e.target.value)}
                className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A]"
              >
                <option value="all">All Samba Servers</option>
                {overview.fleetServers.map((srv) => (
                  <option key={srv.serverId} value={srv.serverId}>
                    {srv.name} ({srv.shareCount})
                  </option>
                ))}
              </select>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs text-[#64748B]">
            <label className="inline-flex items-center gap-1.5 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={showSystemShares}
                onChange={(e) => setShowSystemShares(e.target.checked)}
                className="rounded border-[#CBD5E1] accent-[#0066CC]"
              />
              Show system shares
            </label>
            {canManageShares && uniqueBaseShares.length > 0 ? (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => openAddSubpathDrawer()}
                disabled={loading || syncing}
              >
                <Plus className="h-3.5 w-3.5" />
                Add Sub-path Mount
              </Button>
            ) : null}
            {overview ? (
              <span className="hidden xl:inline tabular-nums">
                Checked {formatDateTime(overview.checkedAt)}
              </span>
            ) : null}
          </div>
        </div>

        {loading && !overview ? (
          <div className="p-5 space-y-2.5">
            {[0, 1, 2, 3].map((i) => (
              <div key={i} className="h-10 rounded bg-[#F1F5F9] animate-pulse" />
            ))}
          </div>
        ) : visibleShares.length === 0 ? (
          <div className="px-5 py-10 text-center text-sm text-[#64748B]">
            No Samba shares match your current filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                <tr>
                  <th className="px-4 py-3 w-10">
                    <input
                      type="checkbox"
                      aria-label="Select all visible shares"
                      checked={allVisibleSelected}
                      disabled={!canManageShares || !overview?.reachable}
                      onChange={toggleSelectAllVisible}
                      className="rounded border-[#CBD5E1] accent-[#0066CC]"
                    />
                  </th>
                  <th className="px-4 py-3">Share / Mount Point</th>
                  <th className="px-4 py-3">Samba Server</th>
                  <th className="px-4 py-3">Allowed Groups</th>
                  <th className="px-4 py-3">Nextcloud Status</th>
                  <th className="px-4 py-3">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] text-sm">
                {visibleShares.map((share) => {
                  const isSelected = selectedKeys.has(share.shareKey);
                  const isBusy = syncingKey === share.shareKey;
                  return (
                    <tr
                      key={share.shareKey}
                      className={isSelected ? 'bg-[#EBF4FF]/50' : 'hover:bg-[#F9FAFB]'}
                    >
                      <td className="px-4 py-3 align-top">
                        <input
                          type="checkbox"
                          aria-label={`Select ${share.shareName}`}
                          checked={isSelected}
                          disabled={!canManageShares || !overview?.reachable}
                          onChange={() => toggleSelectRow(share.shareKey)}
                          className="mt-0.5 rounded border-[#CBD5E1] accent-[#0066CC]"
                        />
                      </td>
                      <td className="px-4 py-3 align-top">
                        <p className="font-medium text-[#0F172A]">
                          {share.shareName}
                          {share.targetRoot ? (
                            <span className="font-mono text-xs font-normal text-[#0066CC]">
                              /{share.targetRoot}
                            </span>
                          ) : null}
                          {share.targetMountPoint !== share.shareName ? (
                            <span className="ml-2 font-mono text-xs font-normal text-[#475569]">
                              → /{share.targetMountPoint}
                            </span>
                          ) : null}
                        </p>
                        <p className="mt-0.5 text-xs text-[#64748B] truncate max-w-[280px]">
                          {share.shareComment || share.sharePath}
                        </p>
                      </td>
                      <td className="px-4 py-3 align-top">
                        <p className="text-xs font-medium text-[#0F172A]">
                          {share.sambaServerName}
                          {share.isLocalServer ? (
                            <span className="ml-1.5 font-normal text-[#64748B]">(Local)</span>
                          ) : null}
                        </p>
                        <p className="mt-0.5 font-mono text-[11px] text-[#64748B]">
                          {share.targetSmbHost}
                          {share.targetSmbDomain ? ` · ${share.targetSmbDomain}` : ''}
                        </p>
                      </td>
                      <td className="px-4 py-3 align-top text-xs">
                        {share.desiredGroups.length > 0 ? (
                          <div>
                            <p className="text-[#0F172A]">{share.desiredGroups.join(', ')}</p>
                            <p className="mt-0.5 text-[11px] text-[#64748B]">
                              {share.groupsSource === 'custom' || share.usingCustomGroups
                                ? 'Custom override'
                                : share.groupsSource === 'mount'
                                  ? 'From Nextcloud mount'
                                  : 'Auto-detected from share'}
                            </p>
                          </div>
                        ) : (
                          <div>
                            <p className="text-[#475569]">All Nextcloud users</p>
                            <p className="mt-0.5 text-[11px] text-[#64748B]">
                              {share.groupsSource === 'custom' || share.usingCustomGroups
                                ? 'Custom (unrestricted)'
                                : share.groupsSource === 'mount'
                                  ? 'From Nextcloud mount'
                                  : 'No share group restriction'}
                            </p>
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3 align-top text-xs">
                        {share.status === 'active' ? (
                          <div>
                            <StatusText tone="ok">Active</StatusText>
                            <span className="ml-1.5 font-mono text-[11px] text-[#64748B] tabular-nums">
                              · ID {share.mountId}
                            </span>
                          </div>
                        ) : share.status === 'out_of_sync' ? (
                          <div>
                            <StatusText tone="warn">Out of sync</StatusText>
                            <span className="ml-1.5 font-mono text-[11px] text-[#64748B] tabular-nums">
                              · ID {share.mountId}
                            </span>
                            {share.driftReasons.length > 0 ? (
                              <p className="mt-0.5 text-[11px] text-[#B45309] max-w-[240px]">
                                {share.driftReasons.join(' · ')}
                              </p>
                            ) : null}
                          </div>
                        ) : (
                          <StatusText tone="neutral">Not synced</StatusText>
                        )}
                      </td>
                      <td className="px-4 py-3 align-top">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {canManageShares ? (
                            <Button
                              variant="secondary"
                              size="sm"
                              onClick={() => openConfigDrawer(share)}
                            >
                              <SlidersHorizontal className="h-3.5 w-3.5" />
                              Configure
                            </Button>
                          ) : null}
                          {canManageShares ? (
                            <Button
                              variant={share.status === 'active' ? 'secondary' : 'primary'}
                              size="sm"
                              disabled={
                                isBusy ||
                                loading ||
                                syncing ||
                                Boolean(syncingKey) ||
                                deletingMount ||
                                !overview?.reachable
                              }
                              onClick={() =>
                                void handleSync('selected', [share.shareKey], share.shareKey)
                              }
                            >
                              {isBusy
                                ? 'Syncing...'
                                : share.status === 'not_synced'
                                  ? 'Sync'
                                  : 'Update'}
                            </Button>
                          ) : null}
                          {canManageShares && share.mountId !== null ? (
                            <Button
                              variant="danger"
                              size="sm"
                              disabled={
                                loading ||
                                syncing ||
                                Boolean(syncingKey) ||
                                deletingMount ||
                                !overview?.reachable
                              }
                              onClick={() =>
                                setDeleteTarget({
                                  mountId: share.mountId!,
                                  label: share.targetMountPoint,
                                })
                              }
                              aria-label={`Remove ${share.shareName} from Nextcloud`}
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
        )}
      </section>

      {/* Unmanaged Nextcloud SMB Mounts (never touched by Sync All) */}
      {overview && overview.unmanagedMounts.length > 0 ? (
        <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <button
            type="button"
            onClick={() => setShowUnmanaged((prev) => !prev)}
            className="w-full flex items-center justify-between gap-3 bg-[#F9FAFB] px-5 py-3 text-left cursor-pointer hover:bg-[#F1F5F9]/70"
          >
            <div className="flex items-center gap-2 text-xs">
              {showUnmanaged ? (
                <ChevronDown className="h-4 w-4 text-[#64748B]" />
              ) : (
                <ChevronRight className="h-4 w-4 text-[#64748B]" />
              )}
              <span className="font-semibold text-[#0F172A]">
                Other Nextcloud SMB Mounts ({overview.unmanagedMounts.length})
              </span>
              <span className="text-[#64748B]">
                · Not matched to a discovered Samba share; never removed by Sync All
              </span>
            </div>
          </button>

          {showUnmanaged ? (
            <div className="border-t border-[#E2E8F0] overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] font-semibold uppercase tracking-wider text-[#64748B]">
                  <tr>
                    <th className="px-5 py-2.5">Mount ID</th>
                    <th className="px-5 py-2.5">Mount Point</th>
                    <th className="px-5 py-2.5">SMB Target</th>
                    <th className="px-5 py-2.5">Groups</th>
                    <th className="px-5 py-2.5">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {overview.unmanagedMounts.map((m: NextcloudExternalMount) => (
                    <tr key={m.mountId} className="hover:bg-[#F9FAFB]">
                      <td className="px-5 py-2.5 font-mono text-[#0F172A] tabular-nums">{m.mountId}</td>
                      <td className="px-5 py-2.5 font-medium text-[#0F172A]">/{m.mountPoint}</td>
                      <td className="px-5 py-2.5 font-mono text-[#475569]">
                        //{m.host}/{m.share}
                        {m.root ? `/${m.root.replace(/^\/+/, '')}` : ''}
                        {m.domain ? ` (${m.domain})` : ''}
                      </td>
                      <td className="px-5 py-2.5 text-[#475569]">
                        {m.applicableGroups.length > 0 ? m.applicableGroups.join(', ') : 'All users'}
                      </td>
                      <td className="px-5 py-2.5">
                        {canManageShares ? (
                          <Button
                            variant="danger"
                            size="sm"
                            onClick={() =>
                              setDeleteTarget({
                                mountId: m.mountId,
                                label: m.mountPoint || `Mount ${m.mountId}`,
                              })
                            }
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            Remove
                          </Button>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </section>
      ) : null}

      {/* Per-Share Sync Configuration Drawer */}
      <Drawer
        open={Boolean(configShare)}
        onClose={() => {
          setConfigShare(null);
          setAddingSubpath(false);
          setCfgFormError(null);
        }}
        title={
          addingSubpath
            ? 'Add Sub-path Mount'
            : configShare
              ? `Configure Sync — ${configShare.shareName}${configShare.targetRoot ? `/${configShare.targetRoot}` : ''}`
              : 'Configure Share Sync'
        }
        subtitle={
          configShare
            ? addingSubpath
              ? 'Mount an additional subfolder of a discovered Samba share into Nextcloud.'
              : `${configShare.sambaServerName} · Customize mount point, remote sub-path, allowed Nextcloud groups, and occ options.`
            : undefined
        }
        widthClass="max-w-2xl"
        footer={
          configShare ? (
            <div className="flex flex-wrap items-center justify-between gap-2">
              {!addingSubpath && configShare.hasOverride ? (
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={savingConfig}
                  onClick={() => void handleResetConfig()}
                >
                  {configShare.isSubpathMount && !configShare.liveMount
                    ? 'Remove Entry'
                    : 'Reset to Defaults'}
                </Button>
              ) : (
                <span />
              )}
              <div className="flex items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={savingConfig}
                  onClick={() => void handleSaveConfig(false)}
                >
                  Save Only
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  disabled={savingConfig || !overview?.reachable}
                  onClick={() => void handleSaveConfig(true)}
                >
                  {savingConfig ? 'Saving...' : 'Save & Sync Now'}
                </Button>
              </div>
            </div>
          ) : undefined
        }
      >
        {configShare ? (
          <div className="space-y-5">
            {cfgFormError ? (
              <NoticeBanner tone="error" onDismiss={() => setCfgFormError(null)}>
                {cfgFormError}
              </NoticeBanner>
            ) : null}

            {addingSubpath ? (
              <Field
                label="Samba Share"
                hint="Select the discovered Samba share that hosts this sub-path"
              >
                <select
                  value={`${configShare.sambaServerId}::${configShare.shareName.toLowerCase()}`}
                  onChange={(e) => handleSelectBaseShareForSubpath(e.target.value)}
                  className={inputCls}
                >
                  {uniqueBaseShares.map((s) => (
                    <option
                      key={`${s.sambaServerId}::${s.shareName.toLowerCase()}`}
                      value={`${s.sambaServerId}::${s.shareName.toLowerCase()}`}
                    >
                      {s.shareName} · {s.sambaServerName} ({s.targetSmbHost})
                    </option>
                  ))}
                </select>
              </Field>
            ) : null}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field
                label="Nextcloud Mount Point"
                hint="Folder name shown inside Nextcloud"
              >
                <input
                  type="text"
                  value={cfgMountPoint}
                  onChange={(e) => setCfgMountPoint(e.target.value)}
                  placeholder={
                    cfgRoot.trim()
                      ? cfgRoot.trim().replace(/\\+/g, '/').split('/').filter(Boolean).pop() ||
                        configShare.shareName
                      : configShare.shareName
                  }
                  className={inputCls}
                />
              </Field>
              <Field
                label="Remote Sub-path"
                hint="Optional subfolder inside the share (-c root=...)"
              >
                <input
                  type="text"
                  value={cfgRoot}
                  onChange={(e) => {
                    setCfgRoot(e.target.value);
                    if (cfgFormError) setCfgFormError(null);
                  }}
                  placeholder="e.g. Documents or $user/Photos"
                  className={monoInputCls}
                />
              </Field>
              <Field label="SMB Host" hint="-c host=...">
                <input
                  type="text"
                  value={cfgSmbHost}
                  onChange={(e) => setCfgSmbHost(e.target.value)}
                  className={monoInputCls}
                />
              </Field>
              <Field label="SMB Domain" hint="-c domain=...">
                <input
                  type="text"
                  value={cfgSmbDomain}
                  onChange={(e) => setCfgSmbDomain(e.target.value)}
                  className={monoInputCls}
                />
              </Field>
            </div>

            {/* Group Restrictions */}
            <div className="border-t border-[#E2E8F0] pt-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <p className="text-xs font-semibold text-[#0F172A]">
                    Nextcloud Group Restrictions (`files_external:applicable`)
                  </p>
                  <p className="mt-0.5 text-xs text-[#64748B]">
                    Auto-detected from Samba share:{' '}
                    <span className="font-medium text-[#0F172A]">
                      {configShare.detectedGroups.length > 0
                        ? configShare.detectedGroups.join(', ')
                        : 'None (all users)'}
                    </span>
                  </p>
                </div>
                <div className="inline-flex items-center gap-1 rounded-md bg-[#F1F5F9] p-0.5">
                  <button
                    type="button"
                    onClick={() => {
                      setCfgUseCustomGroups(false);
                      setCfgGroups([...configShare.detectedGroups]);
                    }}
                    className={`rounded px-2.5 py-1 text-xs font-medium cursor-pointer ${
                      !cfgUseCustomGroups
                        ? 'bg-white text-[#0F172A] shadow-xs'
                        : 'text-[#64748B] hover:text-[#0F172A]'
                    }`}
                  >
                    Auto-detect
                  </button>
                  <button
                    type="button"
                    onClick={() => setCfgUseCustomGroups(true)}
                    className={`rounded px-2.5 py-1 text-xs font-medium cursor-pointer ${
                      cfgUseCustomGroups
                        ? 'bg-white text-[#0F172A] shadow-xs'
                        : 'text-[#64748B] hover:text-[#0F172A]'
                    }`}
                  >
                    Custom Groups
                  </button>
                </div>
              </div>

              {cfgUseCustomGroups ? (
                <div className="space-y-3">
                  {/* Selected groups */}
                  <div className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-3">
                    <p className="text-xs font-medium text-[#0F172A] mb-2">
                      Selected Groups ({cfgGroups.length})
                    </p>
                    {cfgGroups.length === 0 ? (
                      <p className="text-xs text-[#64748B]">
                        No groups selected — this mount will be available to all Nextcloud users.
                      </p>
                    ) : (
                      <div className="divide-y divide-[#E2E8F0] rounded border border-[#E2E8F0] bg-white">
                        {cfgGroups.map((g) => (
                          <div key={g} className="flex items-center justify-between gap-2 px-3 py-1.5 text-xs">
                            <span className="font-medium text-[#0F172A]">{g}</span>
                            <button
                              type="button"
                              onClick={() =>
                                setCfgGroups(cfgGroups.filter((x) => x.toLowerCase() !== g.toLowerCase()))
                              }
                              className="inline-flex items-center gap-1 text-[#B91C1C] hover:underline cursor-pointer"
                            >
                              <X className="h-3 w-3" />
                              Remove
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Manual group input */}
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={cfgCustomGroupInput}
                      onChange={(e) => setCfgCustomGroupInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          addManualGroup();
                        }
                      }}
                      placeholder="Add Nextcloud or AD group name..."
                      className={`${inputCls} text-xs`}
                    />
                    <Button type="button" variant="secondary" size="sm" onClick={addManualGroup}>
                      <Plus className="h-3.5 w-3.5" />
                      Add
                    </Button>
                  </div>

                  {/* Categorized AD group picker */}
                  {adGroups.length > 0 ? (
                    <div className="space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <p className="text-xs font-medium text-[#0F172A]">Active Directory Groups</p>
                        <input
                          type="text"
                          value={cfgGroupFilter}
                          onChange={(e) => setCfgGroupFilter(e.target.value)}
                          placeholder="Filter AD groups..."
                          className={`${inputCls} text-xs py-1 max-w-[200px]`}
                        />
                      </div>
                      <div className="rounded-md border border-[#E2E8F0] max-h-56 overflow-y-auto bg-white">
                        {groupedAdGroups.length === 0 ? (
                          <p className="px-3.5 py-3 text-xs text-[#64748B] text-center">
                            No AD groups match your filter.
                          </p>
                        ) : (
                          groupedAdGroups.map((section, idx) => (
                            <div
                              key={section.key}
                              className={idx > 0 ? 'border-t border-[#E2E8F0]' : undefined}
                            >
                              <div className="sticky top-0 z-10 flex items-center justify-between border-b border-[#E2E8F0] bg-[#F9FAFB] px-3.5 py-1.5">
                                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#475569]">
                                  {section.title}
                                </span>
                                <span className="text-[11px] text-[#64748B] tabular-nums">
                                  {section.items.length}
                                </span>
                              </div>
                              <div className="divide-y divide-[#E2E8F0]">
                                {section.items.map((grp) => {
                                  const checked = cfgGroups.some(
                                    (m) => m.toLowerCase() === grp.samAccountName.toLowerCase()
                                  );
                                  return (
                                    <label
                                      key={grp.id}
                                      className={`flex items-center gap-2.5 px-3.5 py-2 text-xs cursor-pointer ${
                                        checked ? 'bg-[#EBF4FF]/60' : 'hover:bg-[#F8FAFC]'
                                      }`}
                                    >
                                      <input
                                        type="checkbox"
                                        checked={checked}
                                        onChange={() => {
                                          setCfgGroups((prev) =>
                                            checked
                                              ? prev.filter(
                                                  (m) =>
                                                    m.toLowerCase() !==
                                                    grp.samAccountName.toLowerCase()
                                                )
                                              : [...prev, grp.samAccountName]
                                          );
                                        }}
                                        className="rounded border-[#CBD5E1] accent-[#0066CC]"
                                      />
                                      <span className="font-medium text-[#0F172A] truncate">
                                        {grp.samAccountName}
                                      </span>
                                    </label>
                                  );
                                })}
                              </div>
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  ) : null}
                </div>
              ) : null}
            </div>

            {/* Mount Options */}
            <div className="border-t border-[#E2E8F0] pt-4 space-y-3">
              <p className="text-xs font-semibold text-[#0F172A]">
                External Mount Options (`files_external:option`)
              </p>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs text-[#334155]">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={cfgOptions.enableSharing}
                    onChange={(e) =>
                      setCfgOptions({ ...cfgOptions, enableSharing: e.target.checked })
                    }
                    className="rounded border-[#CBD5E1] accent-[#0066CC]"
                  />
                  enable_sharing
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={cfgOptions.encrypt}
                    onChange={(e) => setCfgOptions({ ...cfgOptions, encrypt: e.target.checked })}
                    className="rounded border-[#CBD5E1] accent-[#0066CC]"
                  />
                  encrypt
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={cfgOptions.previews}
                    onChange={(e) => setCfgOptions({ ...cfgOptions, previews: e.target.checked })}
                    className="rounded border-[#CBD5E1] accent-[#0066CC]"
                  />
                  previews
                </label>
              </div>
              <Field label="filesystem_check_changes">
                <select
                  value={String(cfgOptions.filesystemCheckChanges)}
                  onChange={(e) => {
                    const val = Number(e.target.value);
                    setCfgOptions({
                      ...cfgOptions,
                      filesystemCheckChanges: val === 0 || val === 2 ? val : 1,
                    });
                  }}
                  className={inputCls}
                >
                  <option value="0">0 — Never</option>
                  <option value="1">1 — Once every direct access</option>
                  <option value="2">2 — Every time the filesystem is used</option>
                </select>
              </Field>
            </div>
          </div>
        ) : null}
      </Drawer>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title={`Remove "${deleteTarget?.label || ''}" from Nextcloud?`}
        description={`This will run "occ files_external:delete --yes ${deleteTarget?.mountId ?? ''}" on Nextcloud. Your Samba share and files on disk are NOT affected.`}
        confirmLabel={deletingMount ? 'Removing...' : 'Remove Mount'}
        busy={deletingMount}
        onConfirm={() => void handleConfirmDeleteMount()}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
