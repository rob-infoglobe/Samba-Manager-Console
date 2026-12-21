import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowLeftRight,
  Download,
  FolderSync,
  History,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import type {
  AdmxBackupRecord,
  AdmxDiffStatus,
  AdmxPreviewItem,
  AdmxPreviewResult,
  AuthUser,
  SystemStatus,
  SysvolDiffAction,
  SysvolDiffItem,
  SysvolDiffStatus,
  SysvolPeerDc,
  SysvolSyncRun,
} from '../types.ts';
import type { PeerWithSession } from './SettingsView.tsx';
import { ApiError, apiFetch, apiFetchForPeer, formatBytes, formatDateTime, formatRelativeTime } from '../api.ts';
import { Button, Field, inputCls, NoticeBanner } from './UiPrimitives.tsx';
import {
  SortableHeader,
  TableFooter,
  TableSearchInput,
  useClientTable,
} from './TableControls.tsx';

interface AdmxHistoryResponse {
  role: string;
  mode: 'live' | 'simulator';
  realm: string | null;
  targetDir: string;
  existingCount: number;
  allowedHosts: string[];
  extractorAvailable: boolean;
  backups: AdmxBackupRecord[];
}

interface SysvolPeersResponse {
  role: string;
  mode: 'live' | 'simulator';
  realm: string | null;
  peers: SysvolPeerDc[];
  runs: SysvolSyncRun[];
}

interface SysvolDiffResponse {
  peerDc: string;
  scannedAt: string;
  command: string;
  counts: {
    localOnly: number;
    peerOnly: number;
    localNewer: number;
    peerNewer: number;
    identical: number;
  };
  items: SysvolDiffItem[];
  localSysvolDir: string;
}

const ADMX_STATUS_LABEL: Record<AdmxDiffStatus, { label: string; className: string }> = {
  new: { label: 'New', className: 'text-[#15803D]' },
  overwrite_older: { label: 'Overwrite older (backup)', className: 'text-[#0052A3]' },
  identical: { label: 'Identical', className: 'text-[#64748B]' },
  skip_newer_local: { label: 'Skip (local newer)', className: 'text-[#B45309]' },
};

const COMMON_ADMX_LANGUAGES: Array<{ code: string; label: string }> = [
  { code: 'en-US', label: 'en-US (English - United States)' },
  { code: 'cs-CZ', label: 'cs-CZ (Czech)' },
  { code: 'de-DE', label: 'de-DE (German)' },
  { code: 'en-GB', label: 'en-GB (English - United Kingdom)' },
  { code: 'es-ES', label: 'es-ES (Spanish)' },
  { code: 'fr-FR', label: 'fr-FR (French)' },
  { code: 'hu-HU', label: 'hu-HU (Hungarian)' },
  { code: 'it-IT', label: 'it-IT (Italian)' },
  { code: 'ja-JP', label: 'ja-JP (Japanese)' },
  { code: 'ko-KR', label: 'ko-KR (Korean)' },
  { code: 'nl-NL', label: 'nl-NL (Dutch)' },
  { code: 'pl-PL', label: 'pl-PL (Polish)' },
  { code: 'pt-BR', label: 'pt-BR (Portuguese - Brazil)' },
  { code: 'pt-PT', label: 'pt-PT (Portuguese - Portugal)' },
  { code: 'ru-RU', label: 'ru-RU (Russian)' },
  { code: 'sv-SE', label: 'sv-SE (Swedish)' },
  { code: 'tr-TR', label: 'tr-TR (Turkish)' },
  { code: 'zh-CN', label: 'zh-CN (Chinese - Simplified)' },
  { code: 'zh-TW', label: 'zh-TW (Chinese - Traditional)' },
];

function getItemLanguage(item: AdmxPreviewItem): string | null {
  if (item.fileType !== 'adml') return null;
  if (item.language) return item.language;
  const parts = item.relativePath.split('/').filter(Boolean);
  return parts.length >= 2 ? parts[0] : null;
}

function itemMatchesLanguage(item: AdmxPreviewItem, lang: string): boolean {
  if (item.fileType === 'admx') return true;
  const itemLang = getItemLanguage(item);
  return Boolean(itemLang && itemLang.toLowerCase() === lang.trim().toLowerCase());
}

const SYSVOL_STATUS_LABEL: Record<SysvolDiffStatus, { label: string; className: string }> = {
  local_only: { label: 'Local only', className: 'text-[#0052A3]' },
  peer_only: { label: 'Peer only', className: 'text-[#7C3AED]' },
  local_newer: { label: 'Local newer', className: 'text-[#15803D]' },
  peer_newer: { label: 'Peer newer', className: 'text-[#B45309]' },
  identical: { label: 'Identical', className: 'text-[#64748B]' },
};

export function PolicySysvolView({
  status,
  user,
  peers = [],
  isRemoteContext = false,
  onRequestPeerAuth,
  onOpenSettings,
  onNotify,
}: {
  status: SystemStatus;
  user: AuthUser;
  peers?: PeerWithSession[];
  isRemoteContext?: boolean;
  onRequestPeerAuth?: (peer: PeerWithSession, error?: string | null) => void;
  onOpenSettings?: () => void;
  onNotify: (msg: string) => void;
}) {
  const dcPeers = useMemo(
    () =>
      peers.filter(
        (p) => p.roleHint === 'ad_dc' && p.apiAvailable === true && p.gpoApiAvailable !== false
      ),
    [peers]
  );
  const [selectedDcPeerId, setSelectedDcPeerId] = useState<string>(() =>
    status.role === 'ad_dc' || isRemoteContext
      ? 'local'
      : peers.find((p) => p.roleHint === 'ad_dc' && p.apiAvailable === true && p.gpoApiAvailable !== false)?.id || ''
  );

  useEffect(() => {
    if (status.role === 'ad_dc' || isRemoteContext) {
      if (!selectedDcPeerId) setSelectedDcPeerId('local');
      return;
    }
    if (!selectedDcPeerId || (selectedDcPeerId !== 'local' && !dcPeers.some((p) => p.id === selectedDcPeerId))) {
      setSelectedDcPeerId(dcPeers[0]?.id || '');
    }
  }, [dcPeers, isRemoteContext, selectedDcPeerId, status.role]);

  const effectiveDcAvailable = status.role === 'ad_dc' || isRemoteContext || Boolean(selectedDcPeerId);
  const activeRemoteDc =
    !isRemoteContext && selectedDcPeerId && selectedDcPeerId !== 'local'
      ? dcPeers.find((p) => p.id === selectedDcPeerId) || null
      : null;

  const policyFetch = useCallback(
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

  const [tab, setTab] = useState<'admx' | 'sysvol'>('admx');
  const canManagePolicy = user.role === 'root' || user.capabilities.manageDomain || user.capabilities.editConfig;
  const canSyncSysvol = user.role === 'root' || user.capabilities.manageDomain;

  // ADMX state
  const [history, setHistory] = useState<AdmxHistoryResponse | null>(null);
  const [sourceUrl, setSourceUrl] = useState('');
  const [selectedLangChoice, setSelectedLangChoice] = useState('en-US');
  const [customLang, setCustomLang] = useState('');
  const [previewLanguage, setPreviewLanguage] = useState('en-US');
  const [fetchingPreview, setFetchingPreview] = useState(false);
  const [importing, setImporting] = useState(false);
  const [restoringId, setRestoringId] = useState<string | null>(null);
  const [runAdmxReset, setRunAdmxReset] = useState(true);
  const [preview, setPreview] = useState<AdmxPreviewResult | null>(null);
  const [admxError, setAdmxError] = useState<string | null>(null);

  const effectiveRequestLang = (selectedLangChoice === '__custom__' ? customLang : selectedLangChoice).trim() || 'en-US';

  // SYSVOL state
  const [sysvolInfo, setSysvolInfo] = useState<SysvolPeersResponse | null>(null);
  const [selectedPeer, setSelectedPeer] = useState('');
  const [customPeer, setCustomPeer] = useState('');
  const [scanningDiff, setScanningDiff] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [diff, setDiff] = useState<SysvolDiffResponse | null>(null);
  const [actionsMap, setActionsMap] = useState<Record<string, SysvolDiffAction>>({});
  const [directionMode, setDirectionMode] = useState<'newest_wins' | 'push_all' | 'pull_all' | 'custom'>('newest_wins');
  const [runSysvolReset, setRunSysvolReset] = useState(true);
  const [sysvolError, setSysvolError] = useState<string | null>(null);

  // Table searches
  const [previewSearch, setPreviewSearch] = useState('');
  const [backupSearch, setBackupSearch] = useState('');
  const [diffSearch, setDiffSearch] = useState('');
  const [runSearch, setRunSearch] = useState('');

  const loadAdmxHistory = useCallback(async () => {
    try {
      const data = await policyFetch<AdmxHistoryResponse>('/api/policy/admx/history');
      setHistory(data);
    } catch (err) {
      setAdmxError(err instanceof Error ? err.message : 'Failed to load ADMX history.');
    }
  }, [policyFetch]);

  const loadSysvolPeers = useCallback(async () => {
    try {
      const data = await policyFetch<SysvolPeersResponse>('/api/policy/sysvol/peers');
      setSysvolInfo(data);
      const firstRemote = data.peers.find((p) => !p.isLocal);
      if (firstRemote) {
        setSelectedPeer((prev) => prev || firstRemote.fqdn);
      }
    } catch (err) {
      setSysvolError(err instanceof Error ? err.message : 'Failed to load peer DCs.');
    }
  }, [policyFetch]);

  useEffect(() => {
    if (!effectiveDcAvailable) return;
    void loadAdmxHistory();
    void loadSysvolPeers();
  }, [effectiveDcAvailable, loadAdmxHistory, loadSysvolPeers]);

  const previewLanguageItems = useMemo(() => {
    const list = preview?.items || [];
    if (!preview) return [];
    return list.filter((item) => itemMatchesLanguage(item, previewLanguage));
  }, [preview, previewLanguage]);

  const previewCounts = useMemo(() => {
    const counts = { added: 0, overwrite: 0, identical: 0, skipped: 0 };
    for (const item of previewLanguageItems) {
      if (item.status === 'new') counts.added++;
      else if (item.status === 'overwrite_older') counts.overwrite++;
      else if (item.status === 'identical') counts.identical++;
      else counts.skipped++;
    }
    return counts;
  }, [previewLanguageItems]);

  const previewHasSelectedLang = useMemo(() => {
    if (!preview) return true;
    if (preview.availableLanguages.length === 0) return false;
    return preview.availableLanguages.some((l) => l.toLowerCase() === previewLanguage.toLowerCase());
  }, [preview, previewLanguage]);

  const excludedAdmlCount = useMemo(() => {
    if (!preview) return 0;
    return Math.max(0, preview.items.length - previewLanguageItems.length);
  }, [preview, previewLanguageItems.length]);

  const filteredPreview = useMemo(() => {
    const q = previewSearch.trim().toLowerCase();
    if (!q) return previewLanguageItems;
    return previewLanguageItems.filter((r) => `${r.relativePath} ${r.fileType} ${r.status} ${r.sourceVersion}`.toLowerCase().includes(q));
  }, [previewLanguageItems, previewSearch]);

  const previewTable = useClientTable<AdmxPreviewItem>(filteredPreview, {
    defaultSortKey: 'status',
    defaultSortDir: 'asc',
    resetKey: `${preview?.previewId || ''}|${previewLanguage}|${previewSearch}`,
    getValue: (r, key) => {
      switch (key) {
        case 'relativePath': return r.relativePath;
        case 'fileType': return r.fileType;
        case 'sourceSize': return r.sourceSize;
        case 'localSize': return r.localSize ?? -1;
        case 'sourceVersion': return r.sourceVersion;
        case 'status': return r.status;
        default: return r.relativePath;
      }
    },
  });

  const filteredBackups = useMemo(() => {
    const q = backupSearch.trim().toLowerCase();
    const list = history?.backups || [];
    if (!q) return list;
    return list.filter((r) => `${r.id} ${r.packageName} ${r.language || ''} ${r.actor} ${r.sourceUrl}`.toLowerCase().includes(q));
  }, [history, backupSearch]);

  const backupTable = useClientTable<AdmxBackupRecord>(filteredBackups, {
    defaultSortKey: 'importedAt',
    defaultSortDir: 'desc',
    resetKey: backupSearch,
    getValue: (r, key) => {
      switch (key) {
        case 'importedAt': return new Date(r.importedAt).getTime();
        case 'packageName': return r.packageName;
        case 'language': return r.language || 'all';
        case 'actor': return r.actor;
        case 'addedCount': return r.addedCount;
        case 'overwrittenCount': return r.overwrittenCount;
        case 'skippedCount': return r.skippedCount;
        default: return new Date(r.importedAt).getTime();
      }
    },
  });

  const filteredDiff = useMemo(() => {
    const q = diffSearch.trim().toLowerCase();
    const list = diff?.items || [];
    if (!q) return list;
    return list.filter((r) => `${r.relativePath} ${r.status}`.toLowerCase().includes(q));
  }, [diff, diffSearch]);

  const diffTable = useClientTable<SysvolDiffItem>(filteredDiff, {
    defaultSortKey: 'status',
    defaultSortDir: 'asc',
    resetKey: `${diff?.peerDc || ''}|${diffSearch}`,
    getValue: (r, key) => {
      switch (key) {
        case 'relativePath': return r.relativePath;
        case 'sizeLocal': return r.sizeLocal ?? -1;
        case 'sizePeer': return r.sizePeer ?? -1;
        case 'mtimeLocal': return r.mtimeLocal ? new Date(r.mtimeLocal).getTime() : 0;
        case 'mtimePeer': return r.mtimePeer ? new Date(r.mtimePeer).getTime() : 0;
        case 'status': return r.status;
        case 'action': return actionsMap[r.relativePath] || r.defaultAction;
        default: return r.relativePath;
      }
    },
  });

  const filteredRuns = useMemo(() => {
    const q = runSearch.trim().toLowerCase();
    const list = sysvolInfo?.runs || [];
    if (!q) return list;
    return list.filter((r) => `${r.peerDc} ${r.actor} ${r.summary} ${r.directionMode}`.toLowerCase().includes(q));
  }, [sysvolInfo, runSearch]);

  const runTable = useClientTable<SysvolSyncRun>(filteredRuns, {
    defaultSortKey: 'completedAt',
    defaultSortDir: 'desc',
    resetKey: runSearch,
    getValue: (r, key) => {
      switch (key) {
        case 'completedAt': return new Date(r.completedAt).getTime();
        case 'peerDc': return r.peerDc;
        case 'actor': return r.actor;
        case 'pushedCount': return r.pushedCount;
        case 'pulledCount': return r.pulledCount;
        case 'status': return r.status;
        default: return new Date(r.completedAt).getTime();
      }
    },
  });

  const handleFetchAdmx = async (e: React.FormEvent) => {
    e.preventDefault();
    setAdmxError(null);
    if (selectedLangChoice === '__custom__' && !customLang.trim()) {
      setAdmxError('Enter a language locale code (for example en-US, fr-FR, or de-DE).');
      return;
    }
    setFetchingPreview(true);
    try {
      const data = await policyFetch<AdmxPreviewResult>('/api/policy/admx/preview', {
        method: 'POST',
        body: JSON.stringify({ sourceUrl, language: effectiveRequestLang }),
      });
      setPreview(data);
      setPreviewLanguage(data.selectedLanguage || effectiveRequestLang);
    } catch (err) {
      setAdmxError(err instanceof Error ? err.message : 'Failed to fetch ADMX package.');
    } finally {
      setFetchingPreview(false);
    }
  };

  const handleImportAdmx = async () => {
    if (!preview) return;
    setAdmxError(null);
    setImporting(true);
    try {
      const res = await policyFetch<{ record: AdmxBackupRecord }>('/api/policy/admx/import', {
        method: 'POST',
        body: JSON.stringify({
          previewId: preview.previewId,
          language: previewLanguage,
          runSysvolReset: runAdmxReset,
        }),
      });
      onNotify(
        `Imported ${res.record.packageName} [${res.record.language || previewLanguage}]: ${res.record.addedCount} added, ${res.record.overwrittenCount} overwritten (backup saved), ${res.record.skippedCount} skipped.`
      );
      setPreview(null);
      await loadAdmxHistory();
    } catch (err) {
      setAdmxError(err instanceof Error ? err.message : 'ADMX import failed.');
    } finally {
      setImporting(false);
    }
  };

  const handleRestoreBackup = async (backupId: string) => {
    setAdmxError(null);
    setRestoringId(backupId);
    try {
      await policyFetch(`/api/policy/admx/restore/${encodeURIComponent(backupId)}`, { method: 'POST' });
      onNotify(`Restored ADMX backup ${backupId}.`);
      await loadAdmxHistory();
    } catch (err) {
      setAdmxError(err instanceof Error ? err.message : 'Restore failed.');
    } finally {
      setRestoringId(null);
    }
  };

  const effectivePeer = customPeer.trim() || selectedPeer.trim();

  const handlePreviewDiff = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!effectivePeer) {
      setSysvolError('Select or enter a peer Domain Controller hostname.');
      return;
    }
    setSysvolError(null);
    setScanningDiff(true);
    try {
      const data = await policyFetch<SysvolDiffResponse>('/api/policy/sysvol/diff', {
        method: 'POST',
        body: JSON.stringify({ peerDc: effectivePeer }),
      });
      setDiff(data);
      const nextMap: Record<string, SysvolDiffAction> = {};
      for (const item of data.items) {
        nextMap[item.relativePath] = item.defaultAction;
      }
      setActionsMap(nextMap);
      setDirectionMode('newest_wins');
    } catch (err) {
      setSysvolError(err instanceof Error ? err.message : 'SYSVOL diff scan failed.');
    } finally {
      setScanningDiff(false);
    }
  };

  const applyBatchMode = (mode: 'newest_wins' | 'push_all' | 'pull_all') => {
    if (!diff) return;
    const next: Record<string, SysvolDiffAction> = {};
    for (const item of diff.items) {
      if (mode === 'newest_wins') next[item.relativePath] = item.defaultAction;
      else if (mode === 'push_all') next[item.relativePath] = item.sizeLocal !== null ? 'push' : 'skip';
      else next[item.relativePath] = item.sizePeer !== null ? 'pull' : 'skip';
    }
    setActionsMap(next);
    setDirectionMode(mode);
  };

  const actionCounts = useMemo(() => {
    let push = 0;
    let pull = 0;
    if (diff) {
      for (const item of diff.items) {
        const a = actionsMap[item.relativePath] || item.defaultAction;
        if (a === 'push') push++;
        else if (a === 'pull') pull++;
      }
    }
    return { push, pull };
  }, [diff, actionsMap]);

  const handleRunSync = async () => {
    if (!diff) return;
    setSysvolError(null);
    setSyncing(true);
    try {
      const items = diff.items.map((item) => ({
        relativePath: item.relativePath,
        action: actionsMap[item.relativePath] || item.defaultAction,
      }));
      const res = await policyFetch<{ run: SysvolSyncRun; errors: string[] }>('/api/policy/sysvol/sync', {
        method: 'POST',
        body: JSON.stringify({
          peerDc: diff.peerDc,
          directionMode,
          runSysvolReset,
          items,
        }),
      });
      onNotify(res.run.summary);
      if (res.errors.length > 0) {
        setSysvolError(`Completed with ${res.errors.length} error(s): ${res.errors[0]}`);
      }
      await loadSysvolPeers();
      await handlePreviewDiff();
    } catch (err) {
      setSysvolError(err instanceof Error ? err.message : 'SYSVOL sync failed.');
    } finally {
      setSyncing(false);
    }
  };

  if (!effectiveDcAvailable) {
    return (
      <div className="space-y-4">
        <div>
          <h1 className="text-xl font-semibold text-[#0F172A]">Group Policy &amp; SYSVOL</h1>
          <p className="mt-1 text-sm text-[#64748B]">Manage ADMX policy definitions and DC-to-DC SYSVOL synchronization.</p>
        </div>
        <NoticeBanner tone="warning" title="Connect a Domain Controller API">
          Register or discover a Samba AD Domain Controller running this console API in Settings to manage ADMX templates and SYSVOL remotely.
        </NoticeBanner>
        {onOpenSettings ? (
          <Button variant="primary" size="sm" onClick={onOpenSettings}>
            Open Settings &amp; Peer Servers
          </Button>
        ) : null}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-[#0F172A]">Group Policy &amp; SYSVOL</h1>
          <p className="mt-1 text-sm text-[#64748B]">
            {activeRemoteDc
              ? `Managing ADMX templates and SYSVOL remotely via ${activeRemoteDc.name} (${activeRemoteDc.host}).`
              : 'Import Microsoft ADMX policy templates and synchronize SYSVOL across Domain Controllers over SMB.'}
          </p>
        </div>
        {!isRemoteContext && dcPeers.length > 0 ? (
          <select
            aria-label="Target Domain Controller for Policy & SYSVOL"
            value={selectedDcPeerId}
            onChange={(e) => setSelectedDcPeerId(e.target.value)}
            className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A]"
          >
            {status.role === 'ad_dc' ? (
              <option value="local">Local DC: {status.hostname}</option>
            ) : null}
            {dcPeers.map((dc) => (
              <option key={dc.id} value={dc.id}>
                DC: {dc.name} ({dc.host})
              </option>
            ))}
          </select>
        ) : null}
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-1 border-b border-[#E2E8F0]">
        <button
          type="button"
          onClick={() => setTab('admx')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors cursor-pointer ${
            tab === 'admx'
              ? 'border-[#0066CC] text-[#0052A3]'
              : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
          }`}
        >
          <Download className="h-4 w-4" />
          ADMX Policy Templates
        </button>
        <button
          type="button"
          onClick={() => setTab('sysvol')}
          className={`inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border-b-2 transition-colors cursor-pointer ${
            tab === 'sysvol'
              ? 'border-[#0066CC] text-[#0052A3]'
              : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
          }`}
        >
          <FolderSync className="h-4 w-4" />
          SYSVOL Sync
        </button>
      </div>

      {tab === 'admx' ? (
        <div className="space-y-6">
          {admxError ? (
            <NoticeBanner tone="error" onDismiss={() => setAdmxError(null)}>
              {admxError}
            </NoticeBanner>
          ) : null}

          {history && !history.extractorAvailable ? (
            <NoticeBanner tone="warning" title="MSI extraction tool missing">
              Install <code className="font-mono">msitools</code> or <code className="font-mono">p7zip-full</code> on this Ubuntu host to extract Microsoft ADMX .msi installers.
            </NoticeBanner>
          ) : null}

          <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
            <div className="border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
              <h2 className="text-sm font-semibold text-[#0F172A]">Import ADMX Templates from Microsoft URL</h2>
              <p className="mt-0.5 text-xs text-[#64748B]">
                {history
                  ? `Target store: ${history.targetDir} · ${history.existingCount} existing template file(s)`
                  : 'Target store: SYSVOL PolicyDefinitions'}
              </p>
            </div>
            <form onSubmit={handleFetchAdmx} className="p-5 space-y-4">
              <div className="flex flex-col lg:flex-row gap-3 items-stretch lg:items-end">
                <div className="flex-1 min-w-0">
                  <Field label="Microsoft Administrative Templates (.msi) HTTPS URL" required>
                    <input
                      type="url"
                      placeholder="https://download.microsoft.com/download/.../Administrative%20Templates.msi"
                      value={sourceUrl}
                      onChange={(e) => setSourceUrl(e.target.value)}
                      disabled={!canManagePolicy || fetchingPreview}
                      className={inputCls}
                      required
                    />
                  </Field>
                </div>
                <div className="w-full lg:w-64 shrink-0">
                  <Field label="Language (ADML)" required>
                    <select
                      value={selectedLangChoice}
                      onChange={(e) => setSelectedLangChoice(e.target.value)}
                      disabled={!canManagePolicy || fetchingPreview}
                      className={inputCls}
                    >
                      {COMMON_ADMX_LANGUAGES.map((opt) => (
                        <option key={opt.code} value={opt.code}>
                          {opt.label}
                        </option>
                      ))}
                      <option value="__custom__">Other locale code...</option>
                    </select>
                  </Field>
                </div>
                {selectedLangChoice === '__custom__' ? (
                  <div className="w-full lg:w-36 shrink-0">
                    <Field label="Locale Code" required>
                      <input
                        type="text"
                        placeholder="en-GB"
                        value={customLang}
                        onChange={(e) => setCustomLang(e.target.value)}
                        disabled={!canManagePolicy || fetchingPreview}
                        className={`${inputCls} font-mono`}
                        required
                      />
                    </Field>
                  </div>
                ) : null}
                <Button type="submit" variant="primary" disabled={!canManagePolicy || fetchingPreview}>
                  <Download className="h-4 w-4" />
                  {fetchingPreview ? 'Fetching...' : 'Fetch & Inspect'}
                </Button>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#64748B]">
                <span>
                  Allowed hosts:{' '}
                  <span className="font-mono">
                    {(history?.allowedHosts || ['download.microsoft.com', 'www.microsoft.com', 'aka.ms']).join(', ')}
                  </span>
                </span>
                <span>Imports root .admx templates and .adml files for the selected language only. Older files are backed up first.</span>
              </div>
            </form>
          </section>

          {preview ? (
            <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
                <div>
                  <h2 className="text-sm font-semibold text-[#0F172A]">Preview: {preview.packageName}</h2>
                  <p className="mt-0.5 text-xs text-[#64748B]">
                    {previewLanguageItems.length} file(s) for <span className="font-mono font-medium text-[#0F172A]">{previewLanguage}</span> · {previewCounts.added} new · {previewCounts.overwrite} overwrite older · {previewCounts.identical} identical · {previewCounts.skipped} skipped
                    {excludedAdmlCount > 0 ? ` · ${excludedAdmlCount} other-language file(s) excluded` : ''}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-3">
                  <label className="inline-flex items-center gap-2 text-xs text-[#334155] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={runAdmxReset}
                      onChange={(e) => setRunAdmxReset(e.target.checked)}
                      className="rounded border-[#CBD5E1]"
                    />
                    Reset SYSVOL ACLs after import
                  </label>
                  <Button variant="secondary" size="sm" onClick={() => setPreview(null)}>
                    Cancel
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={handleImportAdmx}
                    disabled={importing || (previewCounts.added + previewCounts.overwrite === 0)}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    {importing ? 'Importing...' : `Import ${previewCounts.added + previewCounts.overwrite} File(s)`}
                  </Button>
                </div>
              </div>
              {!previewHasSelectedLang ? (
                <div className="px-5 pt-4">
                  <NoticeBanner tone="warning" title={`No ${previewLanguage} language files found in package`}>
                    {preview.availableLanguages.length > 0
                      ? `Select one of the languages detected inside this package: ${preview.availableLanguages.join(', ')}. Only root .admx files are currently included.`
                      : 'This package contains no localized .adml subfolders; only root .admx templates were found.'}
                  </NoticeBanner>
                </div>
              ) : null}
              <div className="px-5 py-3 border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-3">
                  <TableSearchInput value={previewSearch} onChange={setPreviewSearch} placeholder="Filter ADMX/ADML files..." />
                  {preview.availableLanguages.length > 0 ? (
                    <label className="inline-flex items-center gap-2 text-xs text-[#475569]">
                      <span>Language:</span>
                      <select
                        value={previewLanguage}
                        onChange={(e) => setPreviewLanguage(e.target.value)}
                        className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs font-mono text-[#0F172A] focus:outline-none focus:ring-2 focus:ring-[#0066CC]/20 focus:border-[#0066CC]"
                      >
                        {!previewHasSelectedLang ? (
                          <option value={previewLanguage}>{previewLanguage} (not found)</option>
                        ) : null}
                        {preview.availableLanguages.map((lang) => (
                          <option key={lang} value={lang}>
                            {lang}
                          </option>
                        ))}
                      </select>
                    </label>
                  ) : null}
                </div>
                <span className="text-xs text-[#64748B] tabular-nums">{previewTable.total} matching file(s)</span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                    <tr>
                      <SortableHeader label="Template Path" sortKey="relativePath" activeKey={previewTable.sortKey} sortDir={previewTable.sortDir} onSort={previewTable.toggleSort} />
                      <SortableHeader label="Type" sortKey="fileType" activeKey={previewTable.sortKey} sortDir={previewTable.sortDir} onSort={previewTable.toggleSort} />
                      <SortableHeader label="Source Size" sortKey="sourceSize" activeKey={previewTable.sortKey} sortDir={previewTable.sortDir} onSort={previewTable.toggleSort} />
                      <SortableHeader label="Local Size" sortKey="localSize" activeKey={previewTable.sortKey} sortDir={previewTable.sortDir} onSort={previewTable.toggleSort} />
                      <SortableHeader label="Version" sortKey="sourceVersion" activeKey={previewTable.sortKey} sortDir={previewTable.sortDir} onSort={previewTable.toggleSort} />
                      <SortableHeader label="Action" sortKey="status" activeKey={previewTable.sortKey} sortDir={previewTable.sortDir} onSort={previewTable.toggleSort} />
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E2E8F0] text-sm">
                    {previewTable.visibleRows.map((item) => {
                      const meta = ADMX_STATUS_LABEL[item.status];
                      return (
                        <tr key={item.relativePath} className="hover:bg-[#F9FAFB]">
                          <td className="px-5 py-2.5 font-mono text-xs text-[#0F172A]">{item.relativePath}</td>
                          <td className="px-5 py-2.5 text-xs uppercase text-[#475569]">{item.fileType}</td>
                          <td className="px-5 py-2.5 font-mono text-xs text-[#334155] tabular-nums">{formatBytes(item.sourceSize)}</td>
                          <td className="px-5 py-2.5 font-mono text-xs text-[#64748B] tabular-nums">{formatBytes(item.localSize)}</td>
                          <td className="px-5 py-2.5 font-mono text-xs text-[#475569] tabular-nums">{item.sourceVersion}</td>
                          <td className={`px-5 py-2.5 text-xs font-medium ${meta.className}`}>{meta.label}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <TableFooter
                startOffset={previewTable.startOffset}
                visibleCount={previewTable.visibleRows.length}
                total={previewTable.total}
                hasMore={previewTable.hasMore}
                currentPage={previewTable.currentPage}
                totalPages={previewTable.totalPages}
                onLoadMore={previewTable.loadMore}
                onGoToPage={previewTable.goToPage}
                sentinelRef={previewTable.sentinelRef}
              />
            </section>
          ) : null}

          <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
              <div>
                <h2 className="text-sm font-semibold text-[#0F172A]">Import & Backup History</h2>
                <p className="mt-0.5 text-xs text-[#64748B]">
                  Rollback restores overwritten ADMX/ADML files from backup and removes newly added files from that run.
                </p>
              </div>
              <TableSearchInput value={backupSearch} onChange={setBackupSearch} placeholder="Search import history..." />
            </div>
            {(history?.backups.length || 0) === 0 ? (
              <p className="text-sm text-[#64748B] px-5 py-6">No ADMX template imports recorded yet.</p>
            ) : (
              <>
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                      <tr>
                        <SortableHeader label="Imported" sortKey="importedAt" activeKey={backupTable.sortKey} sortDir={backupTable.sortDir} onSort={backupTable.toggleSort} />
                        <SortableHeader label="Package" sortKey="packageName" activeKey={backupTable.sortKey} sortDir={backupTable.sortDir} onSort={backupTable.toggleSort} />
                        <SortableHeader label="Language" sortKey="language" activeKey={backupTable.sortKey} sortDir={backupTable.sortDir} onSort={backupTable.toggleSort} />
                        <SortableHeader label="Actor" sortKey="actor" activeKey={backupTable.sortKey} sortDir={backupTable.sortDir} onSort={backupTable.toggleSort} />
                        <SortableHeader label="Added" sortKey="addedCount" activeKey={backupTable.sortKey} sortDir={backupTable.sortDir} onSort={backupTable.toggleSort} />
                        <SortableHeader label="Overwritten" sortKey="overwrittenCount" activeKey={backupTable.sortKey} sortDir={backupTable.sortDir} onSort={backupTable.toggleSort} />
                        <SortableHeader label="Skipped" sortKey="skippedCount" activeKey={backupTable.sortKey} sortDir={backupTable.sortDir} onSort={backupTable.toggleSort} />
                        <th className="px-5 py-3 text-xs font-semibold uppercase tracking-wider text-[#64748B]">Backup</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#E2E8F0] text-sm">
                      {backupTable.visibleRows.map((b) => (
                        <tr key={b.id} className="hover:bg-[#F9FAFB]">
                          <td className="px-5 py-2.5 text-xs text-[#334155] tabular-nums whitespace-nowrap">{formatDateTime(b.importedAt)}</td>
                          <td className="px-5 py-2.5 font-mono text-xs text-[#0F172A]">{b.packageName}</td>
                          <td className="px-5 py-2.5 font-mono text-xs text-[#475569]">{b.language || 'all'}</td>
                          <td className="px-5 py-2.5 font-mono text-xs text-[#475569]">{b.actor}</td>
                          <td className="px-5 py-2.5 text-xs text-[#15803D] tabular-nums">{b.addedCount}</td>
                          <td className="px-5 py-2.5 text-xs text-[#0052A3] tabular-nums">{b.overwrittenCount}</td>
                          <td className="px-5 py-2.5 text-xs text-[#64748B] tabular-nums">{b.skippedCount}</td>
                          <td className="px-5 py-2.5 text-xs">
                            {b.restoredAt ? (
                              <span className="text-[#64748B]">Restored {formatRelativeTime(b.restoredAt)}</span>
                            ) : (
                              <Button
                                variant="secondary"
                                size="sm"
                                disabled={!canManagePolicy || restoringId === b.id}
                                onClick={() => handleRestoreBackup(b.id)}
                              >
                                <RotateCcw className="h-3.5 w-3.5" />
                                {restoringId === b.id ? 'Restoring...' : 'Restore'}
                              </Button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <TableFooter
                  startOffset={backupTable.startOffset}
                  visibleCount={backupTable.visibleRows.length}
                  total={backupTable.total}
                  hasMore={backupTable.hasMore}
                  currentPage={backupTable.currentPage}
                  totalPages={backupTable.totalPages}
                  onLoadMore={backupTable.loadMore}
                  onGoToPage={backupTable.goToPage}
                  sentinelRef={backupTable.sentinelRef}
                />
              </>
            )}
          </section>
        </div>
      ) : (
        <div className="space-y-6">
          {sysvolError ? (
            <NoticeBanner tone="error" onDismiss={() => setSysvolError(null)}>
              {sysvolError}
            </NoticeBanner>
          ) : null}

          <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
            <div className="border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
              <h2 className="text-sm font-semibold text-[#0F172A]">Compare SYSVOL Over SMB</h2>
              <p className="mt-0.5 text-xs text-[#64748B]">
                Inspects file modification timestamps and sizes over an authenticated SMB connection to choose newest-wins sync actions.
              </p>
            </div>
            <form onSubmit={handlePreviewDiff} className="p-5 grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
              <div className="md:col-span-5">
                <Field label="Discovered Peer Domain Controller">
                  <select
                    value={selectedPeer}
                    onChange={(e) => {
                      setSelectedPeer(e.target.value);
                      setCustomPeer('');
                    }}
                    className={inputCls}
                  >
                    <option value="">Select peer DC...</option>
                    {(sysvolInfo?.peers || [])
                      .filter((p) => !p.isLocal)
                      .sort((a, b) => a.fqdn.localeCompare(b.fqdn, undefined, { sensitivity: 'base' }))
                      .map((p) => (
                        <option key={p.fqdn} value={p.fqdn}>
                          {p.fqdn} ({p.ip} · {p.site})
                        </option>
                      ))}
                  </select>
                </Field>
              </div>
              <div className="md:col-span-4">
                <Field label="Or Custom Hostname / IP">
                  <input
                    type="text"
                    placeholder="e.g., dc04.corp.example.com"
                    value={customPeer}
                    onChange={(e) => setCustomPeer(e.target.value)}
                    className={inputCls}
                  />
                </Field>
              </div>
              <div className="md:col-span-3">
                <Button type="submit" variant="primary" className="w-full" disabled={!canSyncSysvol || scanningDiff}>
                  <ArrowLeftRight className="h-4 w-4" />
                  {scanningDiff ? 'Scanning...' : 'Preview Diff'}
                </Button>
              </div>
            </form>
          </section>

          {diff ? (
            <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
                <div>
                  <h2 className="text-sm font-semibold text-[#0F172A]">SYSVOL Diff vs {diff.peerDc}</h2>
                  <p className="mt-0.5 text-xs text-[#64748B]">
                    Scanned {formatDateTime(diff.scannedAt)} · {diff.counts.localOnly} local only · {diff.counts.peerOnly} peer only · {diff.counts.localNewer} local newer · {diff.counts.peerNewer} peer newer · {diff.counts.identical} identical
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button variant="secondary" size="sm" onClick={() => applyBatchMode('newest_wins')}>
                    Newest Wins
                  </Button>
                  <Button variant="secondary" size="sm" onClick={() => applyBatchMode('push_all')}>
                    Push All
                  </Button>
                  <Button variant="secondary" size="sm" onClick={() => applyBatchMode('pull_all')}>
                    Pull All
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={handleRunSync}
                    disabled={!canSyncSysvol || syncing || (actionCounts.push + actionCounts.pull === 0)}
                  >
                    <FolderSync className="h-3.5 w-3.5" />
                    {syncing ? 'Syncing...' : `Run Sync (${actionCounts.push}↑ / ${actionCounts.pull}↓)`}
                  </Button>
                </div>
              </div>

              <div className="px-5 py-3 border-b border-[#E2E8F0] flex flex-wrap items-center justify-between gap-3">
                <TableSearchInput value={diffSearch} onChange={setDiffSearch} placeholder="Search SYSVOL paths..." />
                <label className="inline-flex items-center gap-2 text-xs text-[#334155] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={runSysvolReset}
                    onChange={(e) => setRunSysvolReset(e.target.checked)}
                    className="rounded border-[#CBD5E1]"
                  />
                  Run <code className="font-mono">samba-tool ntacl sysvolreset</code> after pulling files
                </label>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                    <tr>
                      <SortableHeader label="SYSVOL Path" sortKey="relativePath" activeKey={diffTable.sortKey} sortDir={diffTable.sortDir} onSort={diffTable.toggleSort} />
                      <SortableHeader label="Local" sortKey="mtimeLocal" activeKey={diffTable.sortKey} sortDir={diffTable.sortDir} onSort={diffTable.toggleSort} />
                      <SortableHeader label="Peer" sortKey="mtimePeer" activeKey={diffTable.sortKey} sortDir={diffTable.sortDir} onSort={diffTable.toggleSort} />
                      <SortableHeader label="Status" sortKey="status" activeKey={diffTable.sortKey} sortDir={diffTable.sortDir} onSort={diffTable.toggleSort} />
                      <SortableHeader label="Action" sortKey="action" activeKey={diffTable.sortKey} sortDir={diffTable.sortDir} onSort={diffTable.toggleSort} />
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#E2E8F0] text-sm">
                    {diffTable.visibleRows.map((item) => {
                      const meta = SYSVOL_STATUS_LABEL[item.status];
                      const chosen = actionsMap[item.relativePath] || item.defaultAction;
                      return (
                        <tr key={item.relativePath} className="hover:bg-[#F9FAFB]">
                          <td className="px-5 py-2.5 font-mono text-xs text-[#0F172A] break-all">{item.relativePath}</td>
                          <td className="px-5 py-2.5 text-xs text-[#334155] tabular-nums whitespace-nowrap">
                            {item.mtimeLocal ? (
                              <>
                                <div>{formatRelativeTime(item.mtimeLocal)}</div>
                                <div className="font-mono text-[11px] text-[#64748B]">{formatBytes(item.sizeLocal)}</div>
                              </>
                            ) : (
                              <span className="text-[#94A3B8]">Missing</span>
                            )}
                          </td>
                          <td className="px-5 py-2.5 text-xs text-[#334155] tabular-nums whitespace-nowrap">
                            {item.mtimePeer ? (
                              <>
                                <div>{formatRelativeTime(item.mtimePeer)}</div>
                                <div className="font-mono text-[11px] text-[#64748B]">{formatBytes(item.sizePeer)}</div>
                              </>
                            ) : (
                              <span className="text-[#94A3B8]">Missing</span>
                            )}
                          </td>
                          <td className={`px-5 py-2.5 text-xs font-medium whitespace-nowrap ${meta.className}`}>
                            {meta.label}
                          </td>
                          <td className="px-5 py-2.5">
                            <select
                              value={chosen}
                              aria-label={`Sync action for ${item.relativePath}`}
                              onChange={(e) => {
                                const val = e.target.value as SysvolDiffAction;
                                setActionsMap((prev) => ({ ...prev, [item.relativePath]: val }));
                                setDirectionMode('custom');
                              }}
                              className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A] min-w-[100px]"
                            >
                              {item.sizeLocal !== null ? <option value="push">Push →</option> : null}
                              {item.sizePeer !== null ? <option value="pull">← Pull</option> : null}
                              <option value="skip">Skip</option>
                            </select>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              <TableFooter
                startOffset={diffTable.startOffset}
                visibleCount={diffTable.visibleRows.length}
                total={diffTable.total}
                hasMore={diffTable.hasMore}
                currentPage={diffTable.currentPage}
                totalPages={diffTable.totalPages}
                onLoadMore={diffTable.loadMore}
                onGoToPage={diffTable.goToPage}
                sentinelRef={diffTable.sentinelRef}
              />
            </section>
          ) : null}

          <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
              <div>
                <h2 className="text-sm font-semibold text-[#0F172A]">SYSVOL Sync History</h2>
                <p className="mt-0.5 text-xs text-[#64748B]">
                  Ensure NTP clock synchronization is active across Domain Controllers for accurate newest-wins comparisons.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <History className="h-4 w-4 text-[#64748B]" />
                <TableSearchInput value={runSearch} onChange={setRunSearch} placeholder="Search sync runs..." />
              </div>
            </div>
            {(sysvolInfo?.runs.length || 0) === 0 ? (
              <p className="text-sm text-[#64748B] px-5 py-6">No SYSVOL sync runs recorded yet.</p>
            ) : (
              <>
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                      <tr>
                        <SortableHeader label="Completed" sortKey="completedAt" activeKey={runTable.sortKey} sortDir={runTable.sortDir} onSort={runTable.toggleSort} />
                        <SortableHeader label="Peer DC" sortKey="peerDc" activeKey={runTable.sortKey} sortDir={runTable.sortDir} onSort={runTable.toggleSort} />
                        <SortableHeader label="Actor" sortKey="actor" activeKey={runTable.sortKey} sortDir={runTable.sortDir} onSort={runTable.toggleSort} />
                        <SortableHeader label="Pushed" sortKey="pushedCount" activeKey={runTable.sortKey} sortDir={runTable.sortDir} onSort={runTable.toggleSort} />
                        <SortableHeader label="Pulled" sortKey="pulledCount" activeKey={runTable.sortKey} sortDir={runTable.sortDir} onSort={runTable.toggleSort} />
                        <SortableHeader label="Result" sortKey="status" activeKey={runTable.sortKey} sortDir={runTable.sortDir} onSort={runTable.toggleSort} />
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#E2E8F0] text-sm">
                      {runTable.visibleRows.map((run) => (
                        <tr key={run.id} className="hover:bg-[#F9FAFB]">
                          <td className="px-5 py-2.5 text-xs text-[#334155] tabular-nums whitespace-nowrap">{formatDateTime(run.completedAt)}</td>
                          <td className="px-5 py-2.5 font-mono text-xs text-[#0F172A]">{run.peerDc}</td>
                          <td className="px-5 py-2.5 font-mono text-xs text-[#475569]">{run.actor}</td>
                          <td className="px-5 py-2.5 text-xs text-[#0052A3] tabular-nums">{run.pushedCount}</td>
                          <td className="px-5 py-2.5 text-xs text-[#15803D] tabular-nums">{run.pulledCount}</td>
                          <td className={`px-5 py-2.5 text-xs font-medium ${run.status === 'completed' ? 'text-[#15803D]' : 'text-[#DC2626]'}`}>
                            {run.status === 'completed' ? 'Completed' : 'Errors'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <TableFooter
                  startOffset={runTable.startOffset}
                  visibleCount={runTable.visibleRows.length}
                  total={runTable.total}
                  hasMore={runTable.hasMore}
                  currentPage={runTable.currentPage}
                  totalPages={runTable.totalPages}
                  onLoadMore={runTable.loadMore}
                  onGoToPage={runTable.goToPage}
                  sentinelRef={runTable.sentinelRef}
                />
              </>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
