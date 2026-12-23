import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Folder,
  FolderOpen,
  List,
  Network,
  Pencil,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import type {
  AuthUser,
  DnsRecordEntry,
  DnsRecordType,
  DnsServerOverview,
  DnsZoneInfo,
  DnsZoneRecordsResponse,
  SystemStatus,
} from '../types.ts';
import { apiFetch, formatDateTime } from '../api.ts';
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
} from './UiPrimitives.tsx';
import { TableSearchInput } from './TableControls.tsx';

const RECORD_TYPES: DnsRecordType[] = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'PTR', 'NS'];

const RECORD_TYPE_COLORS: Record<DnsRecordType, string> = {
  A: 'text-[#0052A3]',
  AAAA: 'text-[#0052A3]',
  CNAME: 'text-[#6D28D9]',
  MX: 'text-[#B45309]',
  TXT: 'text-[#334155]',
  SRV: 'text-[#0F766E]',
  PTR: 'text-[#15803D]',
  NS: 'text-[#475569]',
};

function computeReverseZoneFromPrefix(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/\.+$/, '');
  if (!cleaned) return '';
  if (cleaned.endsWith('.in-addr.arpa') || cleaned.endsWith('.ip6.arpa')) {
    return cleaned;
  }
  const parts = cleaned.split('.').filter(Boolean);
  if (parts.length >= 1 && parts.length <= 3 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
    return `${[...parts].reverse().join('.')}.in-addr.arpa`;
  }
  return cleaned;
}

function findMatchingReverseZoneClient(ip: string, zones: DnsZoneInfo[]): { zone: string; recordName: string } | null {
  const octets = ip.trim().split('.');
  if (octets.length !== 4 || !octets.every((o) => /^\d{1,3}$/.test(o) && Number(o) <= 255)) {
    return null;
  }
  const zoneSet = new Set(zones.map((z) => z.name.toLowerCase()));
  const candidates = [
    { zone: `${octets[2]}.${octets[1]}.${octets[0]}.in-addr.arpa`, recordName: octets[3] },
    { zone: `${octets[1]}.${octets[0]}.in-addr.arpa`, recordName: `${octets[3]}.${octets[2]}` },
    { zone: `${octets[0]}.in-addr.arpa`, recordName: `${octets[3]}.${octets[2]}.${octets[1]}` },
  ];
  return candidates.find((c) => zoneSet.has(c.zone)) || null;
}

function formatRecordFqdnPreview(name: string, zone: string): string {
  const z = zone.trim().replace(/\.+$/, '').toLowerCase();
  const n = name.trim().replace(/\.+$/, '');
  if (!n || n === '@') return z;
  if (n.toLowerCase().endsWith(`.${z}`) || n.toLowerCase() === z) return n;
  return `${n}.${z}`;
}

function formatRecordDataSummary(rec: DnsRecordEntry): { primary: string; secondary?: string } {
  if (rec.type === 'MX') {
    return {
      primary: rec.parsed.target || rec.data,
      secondary: rec.parsed.priority !== undefined ? `priority ${rec.parsed.priority}` : undefined,
    };
  }
  if (rec.type === 'SRV') {
    const meta: string[] = [];
    if (rec.parsed.port !== undefined) meta.push(`port ${rec.parsed.port}`);
    if (rec.parsed.priority !== undefined) meta.push(`pri ${rec.parsed.priority}`);
    if (rec.parsed.weight !== undefined) meta.push(`wt ${rec.parsed.weight}`);
    return {
      primary: rec.parsed.target || rec.data,
      secondary: meta.length > 0 ? meta.join(' · ') : undefined,
    };
  }
  return { primary: rec.data };
}

interface DnsTreeFolder {
  path: string;
  label: string;
  depth: number;
  folders: DnsTreeFolder[];
  records: Array<{ rec: DnsRecordEntry; leafName: string }>;
  totalRecords: number;
}

function buildDnsFolderTree(records: DnsRecordEntry[]): {
  rootRecords: Array<{ rec: DnsRecordEntry; leafName: string }>;
  folders: DnsTreeFolder[];
  allFolderPaths: string[];
  topLevelPaths: string[];
} {
  interface MutableFolder {
    path: string;
    label: string;
    depth: number;
    foldersMap: Map<string, MutableFolder>;
    records: Array<{ rec: DnsRecordEntry; leafName: string }>;
  }

  const rootFoldersMap = new Map<string, MutableFolder>();
  const rootRecords: Array<{ rec: DnsRecordEntry; leafName: string }> = [];
  const allFolderPaths: string[] = [];
  const topLevelPaths: string[] = [];

  for (const rec of records) {
    if (rec.name === '@' || !rec.name.includes('.')) {
      rootRecords.push({
        rec,
        leafName: rec.name === '@' ? '(same as parent folder)' : rec.name,
      });
      continue;
    }

    const parts = rec.name.split('.').filter(Boolean);
    const leafName = parts[0];
    const folderSegments = parts.slice(1).reverse();
    let currentMap = rootFoldersMap;
    let currentPath = '';
    let targetFolder: MutableFolder | null = null;

    folderSegments.forEach((seg, idx) => {
      const segKey = seg.toLowerCase();
      currentPath = currentPath ? `${currentPath}/${segKey}` : segKey;
      let next = currentMap.get(segKey);
      if (!next) {
        next = {
          path: currentPath,
          label: seg,
          depth: idx,
          foldersMap: new Map(),
          records: [],
        };
        currentMap.set(segKey, next);
        allFolderPaths.push(currentPath);
        if (idx === 0) topLevelPaths.push(currentPath);
      }
      targetFolder = next;
      currentMap = next.foldersMap;
    });

    if (targetFolder) {
      (targetFolder as MutableFolder).records.push({ rec, leafName });
    } else {
      rootRecords.push({ rec, leafName: rec.name });
    }
  }

  const finalize = (folder: MutableFolder): DnsTreeFolder => {
    const childFolders = Array.from(folder.foldersMap.values())
      .sort((a, b) => a.label.localeCompare(b.label, undefined, { numeric: true, sensitivity: 'base' }))
      .map(finalize);
    const sortedRecords = [...folder.records].sort((a, b) => {
      const cmp = a.leafName.localeCompare(b.leafName, undefined, { numeric: true, sensitivity: 'base' });
      if (cmp !== 0) return cmp;
      return a.rec.type.localeCompare(b.rec.type);
    });
    const totalRecords =
      sortedRecords.length + childFolders.reduce((sum, f) => sum + f.totalRecords, 0);
    return {
      path: folder.path,
      label: folder.label,
      depth: folder.depth,
      folders: childFolders,
      records: sortedRecords,
      totalRecords,
    };
  };

  const folders = Array.from(rootFoldersMap.values())
    .sort((a, b) => a.label.localeCompare(b.label, undefined, { numeric: true, sensitivity: 'base' }))
    .map(finalize);

  const sortedRootRecords = [...rootRecords].sort((a, b) => {
    if (a.rec.name === '@' && b.rec.name !== '@') return -1;
    if (a.rec.name !== '@' && b.rec.name === '@') return 1;
    const cmp = a.leafName.localeCompare(b.leafName, undefined, { numeric: true, sensitivity: 'base' });
    if (cmp !== 0) return cmp;
    return a.rec.type.localeCompare(b.rec.type);
  });

  return {
    rootRecords: sortedRootRecords,
    folders,
    allFolderPaths,
    topLevelPaths,
  };
}

export function DnsView({
  status,
  user,
  onNotify,
}: {
  status: SystemStatus;
  user: AuthUser;
  onNotify: (msg: string, tone?: 'success' | 'error') => void;
}) {
  const canManage = user.role === 'root' || user.capabilities.manageDomain;
  const [overview, setOverview] = useState<DnsServerOverview | null>(null);
  const [selectedZone, setSelectedZone] = useState('');
  const [recordsRes, setRecordsRes] = useState<DnsZoneRecordsResponse | null>(null);
  const [loadingZones, setLoadingZones] = useState(true);
  const [loadingRecords, setLoadingRecords] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Filters & view mode
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState<'all' | DnsRecordType>('all');
  const [showSystemRecords, setShowSystemRecords] = useState(false);
  const [viewMode, setViewMode] = useState<'flat' | 'tree'>('flat');
  const [expandedFolders, setExpandedFolders] = useState<Set<string>>(() => new Set());

  // Add / Edit record drawer
  const [recordDrawerOpen, setRecordDrawerOpen] = useState(false);
  const [editingRecord, setEditingRecord] = useState<DnsRecordEntry | null>(null);
  const [formType, setFormType] = useState<DnsRecordType>('A');
  const [formName, setFormName] = useState('');
  const [formIp, setFormIp] = useState('');
  const [formTarget, setFormTarget] = useState('');
  const [formPriority, setFormPriority] = useState('10');
  const [formWeight, setFormWeight] = useState('100');
  const [formPort, setFormPort] = useState('389');
  const [formText, setFormText] = useState('');
  const [formCreatePtr, setFormCreatePtr] = useState(true);
  const [formError, setFormError] = useState<string | null>(null);
  const [savingRecord, setSavingRecord] = useState(false);

  // Create zone drawer
  const [zoneDrawerOpen, setZoneDrawerOpen] = useState(false);
  const [zoneKind, setZoneKind] = useState<'forward' | 'reverse'>('forward');
  const [zoneInput, setZoneInput] = useState('');
  const [zoneError, setZoneError] = useState<string | null>(null);
  const [savingZone, setSavingZone] = useState(false);

  // Delete confirmations
  const [deleteRecordTarget, setDeleteRecordTarget] = useState<DnsRecordEntry | null>(null);
  const [deletingRecord, setDeletingRecord] = useState(false);
  const [deleteZoneTarget, setDeleteZoneTarget] = useState<DnsZoneInfo | null>(null);
  const [deletingZone, setDeletingZone] = useState(false);

  const loadZones = useCallback(async (preferredZone?: string) => {
    setLoadingZones(true);
    setError(null);
    try {
      const data = await apiFetch<DnsServerOverview>('/api/dns/zones');
      setOverview(data);
      setSelectedZone((prev) => {
        const wanted = preferredZone || prev;
        if (wanted && data.zones.some((z) => z.name === wanted)) return wanted;
        const primaryForward = data.zones.find((z) => !z.isReverse && !z.isMsdcs);
        return primaryForward?.name || data.zones[0]?.name || '';
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load DNS zones from domain controller.');
    } finally {
      setLoadingZones(false);
    }
  }, []);

  const loadRecords = useCallback(async (zone: string) => {
    if (!zone) {
      setRecordsRes(null);
      return;
    }
    setLoadingRecords(true);
    setError(null);
    try {
      const data = await apiFetch<DnsZoneRecordsResponse>(
        `/api/dns/zones/${encodeURIComponent(zone)}/records`
      );
      setRecordsRes(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Unable to query records in zone "${zone}".`);
      setRecordsRes(null);
    } finally {
      setLoadingRecords(false);
    }
  }, []);

  useEffect(() => {
    void loadZones();
  }, [loadZones, status.hostname, status.realm]);

  useEffect(() => {
    if (selectedZone) {
      void loadRecords(selectedZone);
    } else {
      setRecordsRes(null);
    }
  }, [selectedZone, loadRecords]);

  const activeZoneObj = useMemo(
    () => overview?.zones.find((z) => z.name === selectedZone) || null,
    [overview, selectedZone]
  );

  const isCoreZone = useCallback(
    (zoneName: string) => {
      const realmLower = (overview?.realm || status.realm || '').trim().toLowerCase();
      if (!realmLower) return false;
      const z = zoneName.toLowerCase();
      return z === realmLower || z === `_msdcs.${realmLower}`;
    },
    [overview?.realm, status.realm]
  );

  const groupedZones = useMemo(() => {
    const zones = overview?.zones || [];
    const forward = zones.filter((z) => !z.isReverse && !z.isMsdcs);
    const reverse = zones.filter((z) => z.isReverse);
    const msdcs = zones.filter((z) => z.isMsdcs);
    return [
      { key: 'forward', title: 'Forward Lookup Zones', items: forward },
      { key: 'reverse', title: 'Reverse Lookup Zones', items: reverse },
      { key: 'msdcs', title: 'AD Service Zones', items: msdcs },
    ].filter((g) => g.items.length > 0);
  }, [overview]);

  const allRecords = recordsRes?.records || [];

  const visibleRecords = useMemo(() => {
    const q = search.trim().toLowerCase();
    const forceShowSystem = Boolean(activeZoneObj?.isMsdcs);
    return allRecords.filter((rec) => {
      if (!forceShowSystem && !showSystemRecords && rec.isSystemRecord) return false;
      if (typeFilter !== 'all' && rec.type !== typeFilter) return false;
      if (!q) return true;
      return `${rec.name} ${rec.fqdn} ${rec.type} ${rec.data}`.toLowerCase().includes(q);
    });
  }, [allRecords, activeZoneObj?.isMsdcs, showSystemRecords, typeFilter, search]);

  const hostCount = useMemo(
    () => allRecords.filter((r) => r.type === 'A' || r.type === 'AAAA').length,
    [allRecords]
  );
  const serviceCount = useMemo(
    () => allRecords.filter((r) => r.type === 'SRV' || r.type === 'MX').length,
    [allRecords]
  );
  const systemRecordCount = useMemo(
    () => allRecords.filter((r) => r.isSystemRecord).length,
    [allRecords]
  );

  const folderTree = useMemo(() => buildDnsFolderTree(visibleRecords), [visibleRecords]);
  const hasNestedFolders = folderTree.folders.length > 0;
  const effectiveFilterActive = Boolean(search.trim()) || typeFilter !== 'all';

  useEffect(() => {
    if (!activeZoneObj) return;
    setViewMode(activeZoneObj.isMsdcs ? 'tree' : 'flat');
  }, [activeZoneObj?.name, activeZoneObj?.isMsdcs]);

  useEffect(() => {
    if (viewMode !== 'tree') return;
    setExpandedFolders(new Set(folderTree.topLevelPaths));
  }, [selectedZone, viewMode, recordsRes?.checkedAt]); // eslint-disable-line react-hooks/exhaustive-deps

  const toggleFolder = useCallback((folderPath: string) => {
    setExpandedFolders((prev) => {
      const next = new Set(prev);
      if (next.has(folderPath)) next.delete(folderPath);
      else next.add(folderPath);
      return next;
    });
  }, []);

  const openAddRecordDrawer = () => {
    setEditingRecord(null);
    setFormType(activeZoneObj?.isReverse ? 'PTR' : 'A');
    setFormName('');
    setFormIp('');
    setFormTarget('');
    setFormPriority(activeZoneObj?.isMsdcs ? '0' : '10');
    setFormWeight('100');
    setFormPort('389');
    setFormText('');
    setFormCreatePtr(true);
    setFormError(null);
    setRecordDrawerOpen(true);
  };

  const openEditRecordDrawer = (rec: DnsRecordEntry) => {
    setEditingRecord(rec);
    setFormType(rec.type);
    setFormName(rec.name);
    setFormIp(rec.parsed.ip || (rec.type === 'A' || rec.type === 'AAAA' ? rec.data : ''));
    setFormTarget(rec.parsed.target || '');
    setFormPriority(
      rec.parsed.priority !== undefined ? String(rec.parsed.priority) : rec.type === 'MX' ? '10' : '0'
    );
    setFormWeight(rec.parsed.weight !== undefined ? String(rec.parsed.weight) : '100');
    setFormPort(rec.parsed.port !== undefined ? String(rec.parsed.port) : '389');
    setFormText(rec.parsed.text ?? (rec.type === 'TXT' ? rec.data : ''));
    setFormCreatePtr(false);
    setFormError(null);
    setRecordDrawerOpen(true);
  };

  const matchingPtrPreview = useMemo(() => {
    if (editingRecord || formType !== 'A' || !overview?.zones) return null;
    return findMatchingReverseZoneClient(formIp, overview.zones);
  }, [editingRecord, formType, formIp, overview?.zones]);

  const draftDataString = useMemo(() => {
    if (formType === 'A' || formType === 'AAAA') return formIp.trim();
    if (formType === 'CNAME' || formType === 'PTR' || formType === 'NS') {
      return formTarget.trim().replace(/\.+$/, '');
    }
    if (formType === 'MX') {
      const host = formTarget.trim().replace(/\.+$/, '');
      return host ? `${host} ${formPriority.trim() || '10'}` : '';
    }
    if (formType === 'SRV') {
      const host = formTarget.trim().replace(/\.+$/, '');
      return host
        ? `${host} ${formPort.trim() || '389'} ${formPriority.trim() || '0'} ${formWeight.trim() || '100'}`
        : '';
    }
    if (formType === 'TXT') return formText.trim();
    return '';
  }, [formType, formIp, formTarget, formPriority, formWeight, formPort, formText]);

  const recordCommandPreview = useMemo(() => {
    const dc = overview?.serverName || status.hostname || 'dc1';
    const zone = selectedZone || '<zone>';
    const name = formName.trim() || '@';
    if (editingRecord) {
      return `samba-tool dns update ${dc} ${zone} ${editingRecord.name} ${editingRecord.type} "${editingRecord.data}" "${draftDataString || '<new-data>'}"`;
    }
    return `samba-tool dns add ${dc} ${zone} ${name} ${formType} "${draftDataString || '<data>'}"`;
  }, [overview?.serverName, status.hostname, selectedZone, editingRecord, formName, formType, draftDataString]);

  const handleSaveRecord = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedZone) return;
    setFormError(null);
    const trimmedName = formName.trim();
    if (!editingRecord && !trimmedName) {
      setFormError('Enter a record name (use @ for the zone apex).');
      return;
    }

    const payload: Record<string, unknown> = {
      name: editingRecord ? editingRecord.name : trimmedName,
      type: editingRecord ? editingRecord.type : formType,
    };

    if (formType === 'A' || formType === 'AAAA') {
      payload.ip = formIp.trim();
      if (!editingRecord && formType === 'A' && formCreatePtr && matchingPtrPreview) {
        payload.createPtr = true;
      }
    } else if (formType === 'CNAME' || formType === 'PTR' || formType === 'NS') {
      payload.target = formTarget.trim();
    } else if (formType === 'MX') {
      payload.target = formTarget.trim();
      payload.priority = Number(formPriority);
    } else if (formType === 'SRV') {
      payload.target = formTarget.trim();
      payload.port = Number(formPort);
      payload.priority = Number(formPriority);
      payload.weight = Number(formWeight);
    } else if (formType === 'TXT') {
      payload.text = formText.trim();
    }

    if (editingRecord) {
      payload.oldData = editingRecord.data;
    }

    setSavingRecord(true);
    try {
      const res = await apiFetch<{
        ok: boolean;
        ptrCreated?: { zone: string; name: string; target: string } | null;
        ptrWarning?: string | null;
      }>(`/api/dns/zones/${encodeURIComponent(selectedZone)}/records`, {
        method: editingRecord ? 'PUT' : 'POST',
        body: JSON.stringify(payload),
      });
      setRecordDrawerOpen(false);
      if (editingRecord) {
        onNotify(`Updated ${editingRecord.type} record "${editingRecord.name}" in ${selectedZone}.`);
      } else if (res.ptrCreated) {
        onNotify(
          `Added ${formType} record "${trimmedName}" and PTR "${res.ptrCreated.name}" in ${res.ptrCreated.zone}.`
        );
      } else if (res.ptrWarning) {
        onNotify(`Added ${formType} record "${trimmedName}". ${res.ptrWarning}`, 'error');
      } else {
        onNotify(`Added ${formType} record "${trimmedName}" to ${selectedZone}.`);
      }
      await Promise.all([loadRecords(selectedZone), loadZones(selectedZone)]);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to save DNS record.');
    } finally {
      setSavingRecord(false);
    }
  };

  const handleConfirmDeleteRecord = async () => {
    if (!deleteRecordTarget) return;
    const target = deleteRecordTarget;
    setDeletingRecord(true);
    try {
      await apiFetch(`/api/dns/zones/${encodeURIComponent(target.zone)}/records`, {
        method: 'DELETE',
        body: JSON.stringify({
          name: target.name,
          type: target.type,
          data: target.data,
        }),
      });
      setDeleteRecordTarget(null);
      onNotify(`Deleted ${target.type} record "${target.name}" from ${target.zone}.`);
      await Promise.all([loadRecords(target.zone), loadZones(target.zone)]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete DNS record.');
      setDeleteRecordTarget(null);
    } finally {
      setDeletingRecord(false);
    }
  };

  const resolvedNewZoneName =
    zoneKind === 'reverse' ? computeReverseZoneFromPrefix(zoneInput) : zoneInput.trim().toLowerCase().replace(/\.+$/, '');

  const handleCreateZone = async (e: React.FormEvent) => {
    e.preventDefault();
    setZoneError(null);
    if (!resolvedNewZoneName) {
      setZoneError(
        zoneKind === 'reverse'
          ? 'Enter an IPv4 network prefix (e.g. 192.168.44) or reverse zone name.'
          : 'Enter a forward lookup zone name (e.g. lab.example.com).'
      );
      return;
    }
    setSavingZone(true);
    try {
      await apiFetch('/api/dns/zones', {
        method: 'POST',
        body: JSON.stringify({ name: resolvedNewZoneName }),
      });
      setZoneDrawerOpen(false);
      setZoneInput('');
      onNotify(`Created DNS zone "${resolvedNewZoneName}".`);
      await loadZones(resolvedNewZoneName);
    } catch (err) {
      setZoneError(err instanceof Error ? err.message : 'Unable to create DNS zone.');
    } finally {
      setSavingZone(false);
    }
  };

  const handleConfirmDeleteZone = async () => {
    if (!deleteZoneTarget) return;
    const target = deleteZoneTarget;
    setDeletingZone(true);
    try {
      await apiFetch(`/api/dns/zones/${encodeURIComponent(target.name)}`, {
        method: 'DELETE',
      });
      setDeleteZoneTarget(null);
      onNotify(`Deleted DNS zone "${target.name}".`);
      await loadZones();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete DNS zone.');
      setDeleteZoneTarget(null);
    } finally {
      setDeletingZone(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-[#0F172A]">Domain DNS</h1>
          <p className="mt-1 text-sm text-[#64748B]">
            Manage forward, reverse, and Active Directory DNS records on{' '}
            <span className="font-mono text-[#0F172A]">
              {overview?.serverName || status.targetDc || status.hostname}
            </span>
            {overview?.dnsBackend ? ` · ${overview.dnsBackend}` : ''}
            {overview?.dnsForwarder ? ` · Forwarder ${overview.dnsForwarder}` : ''}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {canManage ? (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setZoneKind('forward');
                setZoneInput('');
                setZoneError(null);
                setZoneDrawerOpen(true);
              }}
            >
              <Plus className="h-3.5 w-3.5" />
              New Zone
            </Button>
          ) : null}
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              void loadZones(selectedZone);
              if (selectedZone) void loadRecords(selectedZone);
            }}
            disabled={loadingZones || loadingRecords}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingZones || loadingRecords ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
          {canManage ? (
            <Button
              variant="primary"
              size="sm"
              onClick={openAddRecordDrawer}
              disabled={!selectedZone}
            >
              <Plus className="h-3.5 w-3.5" />
              Add Record
            </Button>
          ) : null}
        </div>
      </div>

      {error ? (
        <NoticeBanner tone="error" onDismiss={() => setError(null)}>
          {error}
        </NoticeBanner>
      ) : null}

      {overview && overview.mode === 'live' && overview.usingMachineAuth ? (
        <NoticeBanner tone="info">
          Querying Samba DNS using the host machine account (<span className="font-mono">-P</span>). If creating or editing records returns access denied, sign in with an Active Directory account in <span className="font-medium">Domain Admins</span> or <span className="font-medium">DnsAdmins</span>.
        </NoticeBanner>
      ) : null}

      {/* Flat Summary Bar */}
      {overview ? (
        <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#E2E8F0] rounded-lg border border-[#E2E8F0] bg-white">
          <div className="px-5 py-3.5">
            <p className="text-xs text-[#64748B]">DNS Zones</p>
            <p className="mt-1 text-xl font-semibold text-[#0F172A] font-mono tabular-nums">
              {overview.zones.length}
            </p>
          </div>
          <div className="px-5 py-3.5">
            <p className="text-xs text-[#64748B]">Records in Zone</p>
            <p className="mt-1 text-xl font-semibold text-[#0F172A] font-mono tabular-nums">
              {allRecords.length}
            </p>
          </div>
          <div className="px-5 py-3.5">
            <p className="text-xs text-[#64748B]">Host (A / AAAA)</p>
            <p className="mt-1 text-xl font-semibold text-[#0052A3] font-mono tabular-nums">
              {hostCount}
            </p>
          </div>
          <div className="px-5 py-3.5">
            <p className="text-xs text-[#64748B]">Mail &amp; Service (MX / SRV)</p>
            <p className="mt-1 text-xl font-semibold text-[#0F766E] font-mono tabular-nums">
              {serviceCount}
            </p>
          </div>
        </div>
      ) : null}

      {/* Main Split View: Zones Sidebar + Records Table */}
      <div className="grid grid-cols-1 lg:grid-cols-[270px_minmax(0,1fr)] gap-5 items-start">
        {/* Zones List */}
        <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="flex items-center justify-between gap-2 border-b border-[#E2E8F0] bg-[#F9FAFB] px-4 py-3">
            <p className="text-xs font-semibold text-[#0F172A]">Zones</p>
            {canManage ? (
              <button
                type="button"
                onClick={() => {
                  setZoneKind('forward');
                  setZoneInput('');
                  setZoneError(null);
                  setZoneDrawerOpen(true);
                }}
                className="text-xs font-medium text-[#0066CC] hover:text-[#0052A3] cursor-pointer"
              >
                + New
              </button>
            ) : null}
          </div>

          {loadingZones && !overview ? (
            <div className="p-4 space-y-2">
              {[0, 1, 2].map((i) => (
                <div key={i} className="h-8 rounded bg-[#F1F5F9] animate-pulse" />
              ))}
            </div>
          ) : groupedZones.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-[#64748B]">
              No DNS zones returned by this domain controller.
            </div>
          ) : (
            <div className="divide-y divide-[#E2E8F0]">
              {groupedZones.map((group) => (
                <div key={group.key} className="py-2">
                  <p className="px-4 pb-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                    {group.title}
                  </p>
                  <div className="space-y-0.5 px-2">
                    {group.items.map((zone) => {
                      const active = zone.name === selectedZone;
                      const protectedZone = isCoreZone(zone.name);
                      return (
                        <div
                          key={zone.name}
                          className={`group flex items-center justify-between gap-2 rounded-md px-2.5 py-2 text-xs transition-colors ${
                            active
                              ? 'bg-[#EBF4FF] text-[#0052A3]'
                              : 'text-[#334155] hover:bg-[#F8FAFC]'
                          }`}
                        >
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedZone(zone.name);
                              setTypeFilter('all');
                            }}
                            className="flex-1 min-w-0 text-left cursor-pointer"
                          >
                            <p className="font-mono font-medium truncate">{zone.name}</p>
                          </button>
                          <div className="flex items-center gap-1.5 shrink-0">
                            {typeof zone.recordCount === 'number' ? (
                              <span
                                className={`font-mono text-[11px] tabular-nums ${
                                  active ? 'text-[#0052A3]' : 'text-[#94A3B8]'
                                }`}
                              >
                                {zone.recordCount}
                              </span>
                            ) : null}
                            {canManage && !protectedZone ? (
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setDeleteZoneTarget(zone);
                                }}
                                aria-label={`Delete zone ${zone.name}`}
                                className="opacity-60 hover:opacity-100 text-[#B91C1C] cursor-pointer p-0.5"
                              >
                                <Trash2 className="h-3 w-3" />
                              </button>
                            ) : null}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Records Table */}
        <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <TableSearchInput
                value={search}
                onChange={setSearch}
                placeholder="Search name, IP, or target..."
              />
              <select
                aria-label="Filter by DNS record type"
                value={typeFilter}
                onChange={(e) => setTypeFilter(e.target.value as 'all' | DnsRecordType)}
                className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A]"
              >
                <option value="all">All types</option>
                {RECORD_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex flex-wrap items-center gap-3 text-xs text-[#64748B]">
              {!activeZoneObj?.isMsdcs && systemRecordCount > 0 ? (
                <label className="inline-flex items-center gap-1.5 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={showSystemRecords}
                    onChange={(e) => setShowSystemRecords(e.target.checked)}
                    className="rounded border-[#CBD5E1] accent-[#0066CC]"
                  />
                  Show AD system records ({systemRecordCount})
                </label>
              ) : null}
              {hasNestedFolders ? (
                <div className="inline-flex items-center rounded-md border border-[#CBD5E1] bg-white p-0.5">
                  <button
                    type="button"
                    onClick={() => setViewMode('tree')}
                    className={`inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium cursor-pointer transition-colors ${
                      viewMode === 'tree'
                        ? 'bg-[#EBF4FF] text-[#0052A3]'
                        : 'text-[#64748B] hover:text-[#0F172A]'
                    }`}
                  >
                    <Folder className="h-3 w-3" />
                    Folders
                  </button>
                  <button
                    type="button"
                    onClick={() => setViewMode('flat')}
                    className={`inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium cursor-pointer transition-colors ${
                      viewMode === 'flat'
                        ? 'bg-[#EBF4FF] text-[#0052A3]'
                        : 'text-[#64748B] hover:text-[#0F172A]'
                    }`}
                  >
                    <List className="h-3 w-3" />
                    Flat
                  </button>
                </div>
              ) : null}
              {viewMode === 'tree' && hasNestedFolders && !effectiveFilterActive ? (
                <div className="inline-flex items-center gap-2 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setExpandedFolders(new Set(folderTree.allFolderPaths))}
                    className="font-medium text-[#0066CC] hover:text-[#0052A3] cursor-pointer"
                  >
                    Expand all
                  </button>
                  <span className="text-[#CBD5E1]">|</span>
                  <button
                    type="button"
                    onClick={() => setExpandedFolders(new Set())}
                    className="font-medium text-[#64748B] hover:text-[#0F172A] cursor-pointer"
                  >
                    Collapse
                  </button>
                </div>
              ) : null}
              {recordsRes ? (
                <span className="hidden xl:inline tabular-nums">
                  {recordsRes.nodeCount && recordsRes.nodeCount > 1
                    ? `${recordsRes.nodeCount} nodes · `
                    : ''}
                  Checked {formatDateTime(recordsRes.checkedAt)}
                </span>
              ) : null}
            </div>
          </div>

          {recordsRes?.truncated ? (
            <div className="border-b border-[#E2E8F0] px-5 py-2.5 bg-[#FFFBEB] text-xs text-[#92400E]">
              Zone contains more nested sub-nodes than the automatic scan limit. Showing the first{' '}
              <span className="font-mono font-medium tabular-nums">{recordsRes.nodeCount}</span>{' '}
              nodes ({recordsRes.records.length} records).
            </div>
          ) : null}

          {!selectedZone ? (
            <div className="p-8">
              <EmptyState
                title="No DNS zone selected"
                description="Select a lookup zone on the left or create a new zone to manage records."
              />
            </div>
          ) : loadingRecords && !recordsRes ? (
            <div className="p-5 space-y-2.5">
              {[0, 1, 2, 3, 4].map((i) => (
                <div key={i} className="h-9 rounded bg-[#F1F5F9] animate-pulse" />
              ))}
            </div>
          ) : visibleRecords.length === 0 ? (
            <div className="px-5 py-12 text-center">
              <Network className="h-6 w-6 text-[#94A3B8] mx-auto mb-2" />
              <p className="text-sm font-medium text-[#0F172A]">
                {allRecords.length === 0 ? `No records in ${selectedZone}` : 'No matching records'}
              </p>
              <p className="mt-1 text-xs text-[#64748B]">
                {allRecords.length === 0
                  ? 'Add an A, CNAME, MX, TXT, SRV, or PTR record to this zone.'
                  : !activeZoneObj?.isMsdcs && !showSystemRecords && systemRecordCount > 0
                    ? 'Try clearing your search filter or enabling "Show AD system records".'
                    : 'Try adjusting your search or record type filter.'}
              </p>
            </div>
          ) : viewMode === 'tree' && hasNestedFolders ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                  <tr>
                    <th className="px-5 py-2.5">Name / Folder</th>
                    <th className="px-4 py-2.5 w-20">Type</th>
                    <th className="px-4 py-2.5">Data / Target</th>
                    <th className="px-4 py-2.5 text-right w-20">TTL</th>
                    {canManage ? <th className="px-5 py-2.5 text-right w-32">Actions</th> : null}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0] text-xs">
                  {folderTree.rootRecords.map(({ rec, leafName }) => {
                    const summary = formatRecordDataSummary(rec);
                    return (
                      <tr key={rec.id} className="hover:bg-[#F9FAFB]">
                        <td className="px-5 py-2.5 align-top">
                          <p className="font-mono font-medium text-[#0F172A]">{leafName}</p>
                        </td>
                        <td className="px-4 py-2.5 align-top">
                          <span className={`font-mono font-semibold ${RECORD_TYPE_COLORS[rec.type]}`}>
                            {rec.type}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 align-top">
                          <p className="font-mono text-[#0F172A] break-all">{summary.primary}</p>
                          {summary.secondary ? (
                            <p className="mt-0.5 font-mono text-[11px] text-[#64748B] tabular-nums">
                              {summary.secondary}
                            </p>
                          ) : null}
                        </td>
                        <td className="px-4 py-2.5 align-top text-right font-mono text-[#475569] tabular-nums whitespace-nowrap">
                          {rec.ttl}s
                        </td>
                        {canManage ? (
                          <td className="px-5 py-2.5 align-top text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <Button
                                variant="secondary"
                                size="sm"
                                onClick={() => openEditRecordDrawer(rec)}
                                aria-label={`Edit ${rec.name} ${rec.type}`}
                              >
                                <Pencil className="h-3 w-3" />
                                Edit
                              </Button>
                              <Button
                                variant="danger"
                                size="sm"
                                onClick={() => setDeleteRecordTarget(rec)}
                                aria-label={`Delete ${rec.name} ${rec.type}`}
                              >
                                <Trash2 className="h-3 w-3" />
                              </Button>
                            </div>
                          </td>
                        ) : null}
                      </tr>
                    );
                  })}
                  {(() => {
                    const colSpan = canManage ? 5 : 4;
                    const renderFolder = (folder: DnsTreeFolder): React.ReactNode => {
                      const isExpanded = effectiveFilterActive || expandedFolders.has(folder.path);
                      const folderIndent = 20 + folder.depth * 20;
                      const recordIndent = 20 + (folder.depth + 1) * 20;
                      return (
                        <React.Fragment key={`folder:${folder.path}`}>
                          <tr
                            onClick={() => toggleFolder(folder.path)}
                            className="bg-[#F8FAFC] hover:bg-[#F1F5F9] cursor-pointer select-none"
                          >
                            <td colSpan={colSpan} className="py-2 pr-5" style={{ paddingLeft: `${folderIndent}px` }}>
                              <div className="flex items-center justify-between gap-2">
                                <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-[#0F172A]">
                                  {isExpanded ? (
                                    <ChevronDown className="h-3.5 w-3.5 text-[#64748B]" />
                                  ) : (
                                    <ChevronRight className="h-3.5 w-3.5 text-[#64748B]" />
                                  )}
                                  {isExpanded ? (
                                    <FolderOpen className="h-3.5 w-3.5 text-[#D97706]" />
                                  ) : (
                                    <Folder className="h-3.5 w-3.5 text-[#D97706]" />
                                  )}
                                  {folder.label}
                                </span>
                                <span className="font-mono text-[11px] text-[#64748B] tabular-nums">
                                  {folder.totalRecords} {folder.totalRecords === 1 ? 'record' : 'records'}
                                </span>
                              </div>
                            </td>
                          </tr>
                          {isExpanded
                            ? folder.records.map(({ rec, leafName }) => {
                                const summary = formatRecordDataSummary(rec);
                                return (
                                  <tr key={rec.id} className="hover:bg-[#F9FAFB]">
                                    <td
                                      className="py-2.5 pr-4 align-top"
                                      style={{ paddingLeft: `${recordIndent}px` }}
                                    >
                                      <p className="font-mono font-medium text-[#0F172A]">{leafName}</p>
                                      <p className="mt-0.5 font-mono text-[11px] text-[#94A3B8] truncate max-w-[260px]">
                                        {rec.fqdn}
                                      </p>
                                    </td>
                                    <td className="px-4 py-2.5 align-top">
                                      <span className={`font-mono font-semibold ${RECORD_TYPE_COLORS[rec.type]}`}>
                                        {rec.type}
                                      </span>
                                    </td>
                                    <td className="px-4 py-2.5 align-top">
                                      <p className="font-mono text-[#0F172A] break-all">{summary.primary}</p>
                                      {summary.secondary ? (
                                        <p className="mt-0.5 font-mono text-[11px] text-[#64748B] tabular-nums">
                                          {summary.secondary}
                                        </p>
                                      ) : null}
                                    </td>
                                    <td className="px-4 py-2.5 align-top text-right font-mono text-[#475569] tabular-nums whitespace-nowrap">
                                      {rec.ttl}s
                                    </td>
                                    {canManage ? (
                                      <td className="px-5 py-2.5 align-top text-right whitespace-nowrap">
                                        <div className="inline-flex items-center gap-1.5">
                                          <Button
                                            variant="secondary"
                                            size="sm"
                                            onClick={() => openEditRecordDrawer(rec)}
                                            aria-label={`Edit ${rec.name} ${rec.type}`}
                                          >
                                            <Pencil className="h-3 w-3" />
                                            Edit
                                          </Button>
                                          <Button
                                            variant="danger"
                                            size="sm"
                                            onClick={() => setDeleteRecordTarget(rec)}
                                            aria-label={`Delete ${rec.name} ${rec.type}`}
                                          >
                                            <Trash2 className="h-3 w-3" />
                                          </Button>
                                        </div>
                                      </td>
                                    ) : null}
                                  </tr>
                                );
                              })
                            : null}
                          {isExpanded ? folder.folders.map((sub) => renderFolder(sub)) : null}
                        </React.Fragment>
                      );
                    };
                    return folderTree.folders.map((folder) => renderFolder(folder));
                  })()}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                  <tr>
                    <th className="px-5 py-2.5">Name</th>
                    <th className="px-4 py-2.5 w-20">Type</th>
                    <th className="px-4 py-2.5">Data / Target</th>
                    <th className="px-4 py-2.5 text-right w-20">TTL</th>
                    {canManage ? <th className="px-5 py-2.5 text-right w-32">Actions</th> : null}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0] text-xs">
                  {visibleRecords.map((rec) => {
                    const summary = formatRecordDataSummary(rec);
                    return (
                      <tr key={rec.id} className="hover:bg-[#F9FAFB]">
                        <td className="px-5 py-2.5 align-top">
                          <p className="font-mono font-medium text-[#0F172A]">
                            {rec.name === '@' ? `@ (${rec.zone})` : rec.name}
                          </p>
                          {rec.name !== '@' ? (
                            <p className="mt-0.5 font-mono text-[11px] text-[#64748B] truncate max-w-[260px]">
                              {rec.fqdn}
                            </p>
                          ) : null}
                        </td>
                        <td className="px-4 py-2.5 align-top">
                          <span className={`font-mono font-semibold ${RECORD_TYPE_COLORS[rec.type]}`}>
                            {rec.type}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 align-top">
                          <p className="font-mono text-[#0F172A] break-all">{summary.primary}</p>
                          {summary.secondary ? (
                            <p className="mt-0.5 font-mono text-[11px] text-[#64748B] tabular-nums">
                              {summary.secondary}
                            </p>
                          ) : null}
                        </td>
                        <td className="px-4 py-2.5 align-top text-right font-mono text-[#475569] tabular-nums whitespace-nowrap">
                          {rec.ttl}s
                        </td>
                        {canManage ? (
                          <td className="px-5 py-2.5 align-top text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <Button
                                variant="secondary"
                                size="sm"
                                onClick={() => openEditRecordDrawer(rec)}
                                aria-label={`Edit ${rec.name} ${rec.type}`}
                              >
                                <Pencil className="h-3 w-3" />
                                Edit
                              </Button>
                              <Button
                                variant="danger"
                                size="sm"
                                onClick={() => setDeleteRecordTarget(rec)}
                                aria-label={`Delete ${rec.name} ${rec.type}`}
                              >
                                <Trash2 className="h-3 w-3" />
                              </Button>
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
        </section>
      </div>

      {/* Add / Edit Record Drawer */}
      <Drawer
        open={recordDrawerOpen}
        onClose={() => setRecordDrawerOpen(false)}
        title={
          editingRecord
            ? `Edit ${editingRecord.type} Record — ${editingRecord.name}`
            : `Add DNS Record — ${selectedZone}`
        }
        subtitle="Changes are applied directly to the Samba AD DNS database via samba-tool dns."
        widthClass="max-w-lg"
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={() => setRecordDrawerOpen(false)} disabled={savingRecord}>
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              type="submit"
              form="dns-record-form"
              disabled={savingRecord}
            >
              {savingRecord ? 'Saving...' : editingRecord ? 'Update Record' : 'Create Record'}
            </Button>
          </div>
        }
      >
        <form id="dns-record-form" onSubmit={(e) => void handleSaveRecord(e)} className="space-y-4">
          {formError ? (
            <NoticeBanner tone="error" onDismiss={() => setFormError(null)}>
              {formError}
            </NoticeBanner>
          ) : null}

          <div className="grid grid-cols-1 sm:grid-cols-[140px_minmax(0,1fr)] gap-3">
            <Field label="Record Type">
              <select
                value={formType}
                disabled={Boolean(editingRecord)}
                onChange={(e) => setFormType(e.target.value as DnsRecordType)}
                className={monoInputCls}
              >
                {RECORD_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </Field>
            <Field
              label="Host / Name"
              hint={
                selectedZone
                  ? `FQDN: ${formatRecordFqdnPreview(formName || '@', selectedZone)}`
                  : 'Use @ for zone apex'
              }
            >
              <input
                type="text"
                value={formName}
                disabled={Boolean(editingRecord)}
                onChange={(e) => setFormName(e.target.value)}
                placeholder={formType === 'PTR' ? 'e.g. 25' : formType === 'SRV' ? 'e.g. _ldap._tcp' : 'e.g. files or @'}
                className={monoInputCls}
              />
            </Field>
          </div>

          {(formType === 'A' || formType === 'AAAA') && (
            <Field label={formType === 'A' ? 'IPv4 Address' : 'IPv6 Address'}>
              <input
                type="text"
                value={formIp}
                onChange={(e) => setFormIp(e.target.value)}
                placeholder={formType === 'A' ? '192.168.44.50' : 'fd00::50'}
                className={monoInputCls}
              />
            </Field>
          )}

          {!editingRecord && formType === 'A' && matchingPtrPreview ? (
            <label className="flex items-start gap-2 rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-2.5 text-xs text-[#334155] cursor-pointer">
              <input
                type="checkbox"
                checked={formCreatePtr}
                onChange={(e) => setFormCreatePtr(e.target.checked)}
                className="mt-0.5 rounded border-[#CBD5E1] accent-[#0066CC]"
              />
              <span>
                Also create matching PTR record{' '}
                <span className="font-mono font-medium text-[#0F172A]">
                  {matchingPtrPreview.recordName}
                </span>{' '}
                in{' '}
                <span className="font-mono font-medium text-[#0F172A]">
                  {matchingPtrPreview.zone}
                </span>
              </span>
            </label>
          ) : null}

          {(formType === 'CNAME' || formType === 'PTR' || formType === 'NS') && (
            <Field
              label={
                formType === 'CNAME'
                  ? 'Target Hostname (FQDN)'
                  : formType === 'PTR'
                    ? 'Canonical Hostname (FQDN)'
                    : 'Name Server (FQDN)'
              }
            >
              <input
                type="text"
                value={formTarget}
                onChange={(e) => setFormTarget(e.target.value)}
                placeholder={`host.${overview?.realm || 'corp.example.com'}`}
                className={monoInputCls}
              />
            </Field>
          )}

          {formType === 'MX' && (
            <div className="grid grid-cols-1 sm:grid-cols-[minmax(0,1fr)_120px] gap-3">
              <Field label="Mail Server (FQDN)">
                <input
                  type="text"
                  value={formTarget}
                  onChange={(e) => setFormTarget(e.target.value)}
                  placeholder={`mail.${overview?.realm || 'corp.example.com'}`}
                  className={monoInputCls}
                />
              </Field>
              <Field label="Priority" hint="Lower = preferred">
                <input
                  type="number"
                  min={0}
                  max={65535}
                  value={formPriority}
                  onChange={(e) => setFormPriority(e.target.value)}
                  className={monoInputCls}
                />
              </Field>
            </div>
          )}

          {formType === 'SRV' && (
            <div className="space-y-3">
              <Field label="Target Hostname (FQDN)">
                <input
                  type="text"
                  value={formTarget}
                  onChange={(e) => setFormTarget(e.target.value)}
                  placeholder={`dc1.${overview?.realm || 'corp.example.com'}`}
                  className={monoInputCls}
                />
              </Field>
              <div className="grid grid-cols-3 gap-3">
                <Field label="Port">
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={formPort}
                    onChange={(e) => setFormPort(e.target.value)}
                    className={monoInputCls}
                  />
                </Field>
                <Field label="Priority">
                  <input
                    type="number"
                    min={0}
                    max={65535}
                    value={formPriority}
                    onChange={(e) => setFormPriority(e.target.value)}
                    className={monoInputCls}
                  />
                </Field>
                <Field label="Weight">
                  <input
                    type="number"
                    min={0}
                    max={65535}
                    value={formWeight}
                    onChange={(e) => setFormWeight(e.target.value)}
                    className={monoInputCls}
                  />
                </Field>
              </div>
            </div>
          )}

          {formType === 'TXT' && (
            <Field label="TXT Value" hint="Single-line string (for example, SPF or verification tokens)">
              <input
                type="text"
                value={formText}
                onChange={(e) => setFormText(e.target.value)}
                placeholder="v=spf1 mx -all"
                className={monoInputCls}
              />
            </Field>
          )}

          <div className="pt-2 border-t border-[#E2E8F0]">
            <p className="text-[11px] font-medium text-[#64748B] mb-1.5">Command Preview</p>
            <CommandPreview command={recordCommandPreview} />
          </div>
        </form>
      </Drawer>

      {/* New Zone Drawer */}
      <Drawer
        open={zoneDrawerOpen}
        onClose={() => setZoneDrawerOpen(false)}
        title="Create DNS Zone"
        subtitle="Add a new Active Directory-integrated forward or reverse lookup zone."
        widthClass="max-w-md"
        footer={
          <div className="flex items-center justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={() => setZoneDrawerOpen(false)} disabled={savingZone}>
              Cancel
            </Button>
            <Button
              variant="primary"
              size="sm"
              type="submit"
              form="dns-zone-form"
              disabled={savingZone}
            >
              {savingZone ? 'Creating...' : 'Create Zone'}
            </Button>
          </div>
        }
      >
        <form id="dns-zone-form" onSubmit={(e) => void handleCreateZone(e)} className="space-y-4">
          {zoneError ? (
            <NoticeBanner tone="error" onDismiss={() => setZoneError(null)}>
              {zoneError}
            </NoticeBanner>
          ) : null}

          <div className="inline-flex items-center gap-1 rounded-md bg-[#F1F5F9] p-0.5">
            <button
              type="button"
              onClick={() => {
                setZoneKind('forward');
                setZoneInput('');
                setZoneError(null);
              }}
              className={`rounded px-3 py-1.5 text-xs font-medium cursor-pointer ${
                zoneKind === 'forward'
                  ? 'bg-white text-[#0F172A] shadow-xs'
                  : 'text-[#64748B] hover:text-[#0F172A]'
              }`}
            >
              Forward Lookup Zone
            </button>
            <button
              type="button"
              onClick={() => {
                setZoneKind('reverse');
                setZoneInput('');
                setZoneError(null);
              }}
              className={`rounded px-3 py-1.5 text-xs font-medium cursor-pointer ${
                zoneKind === 'reverse'
                  ? 'bg-white text-[#0F172A] shadow-xs'
                  : 'text-[#64748B] hover:text-[#0F172A]'
              }`}
            >
              Reverse Lookup Zone
            </button>
          </div>

          <Field
            label={zoneKind === 'reverse' ? 'IPv4 Subnet Prefix or ARPA Zone' : 'Zone Name'}
            hint={
              zoneKind === 'reverse'
                ? resolvedNewZoneName
                  ? `Will create: ${resolvedNewZoneName}`
                  : 'Example: 192.168.50 or 50.168.192.in-addr.arpa'
                : 'Example: lab.madison.local'
            }
          >
            <input
              type="text"
              value={zoneInput}
              onChange={(e) => setZoneInput(e.target.value)}
              placeholder={zoneKind === 'reverse' ? '192.168.50' : 'lab.example.com'}
              className={zoneKind === 'reverse' ? monoInputCls : inputCls}
            />
          </Field>

          <div className="pt-2 border-t border-[#E2E8F0]">
            <p className="text-[11px] font-medium text-[#64748B] mb-1.5">Command Preview</p>
            <CommandPreview
              command={`samba-tool dns zonecreate ${overview?.serverName || status.hostname || 'dc1'} ${resolvedNewZoneName || '<zone>'}`}
            />
          </div>
        </form>
      </Drawer>

      {/* Delete Record Confirm Modal */}
      <ConfirmModal
        open={Boolean(deleteRecordTarget)}
        title={`Delete ${deleteRecordTarget?.type || ''} record "${deleteRecordTarget?.name || ''}"?`}
        description={`This removes "${deleteRecordTarget?.data || ''}" from zone "${deleteRecordTarget?.zone || ''}". Removing Active Directory service records can break domain authentication or replication.`}
        confirmLabel={deletingRecord ? 'Deleting...' : 'Delete Record'}
        busy={deletingRecord}
        onConfirm={() => void handleConfirmDeleteRecord()}
        onCancel={() => setDeleteRecordTarget(null)}
      />

      {/* Delete Zone Confirm Modal */}
      <ConfirmModal
        open={Boolean(deleteZoneTarget)}
        title={`Delete DNS zone "${deleteZoneTarget?.name || ''}"?`}
        description="This permanently removes the zone and all records inside it from Samba AD DNS."
        confirmLabel={deletingZone ? 'Deleting...' : 'Delete Zone'}
        busy={deletingZone}
        onConfirm={() => void handleConfirmDeleteZone()}
        onCancel={() => setDeleteZoneTarget(null)}
      />
    </div>
  );
}
