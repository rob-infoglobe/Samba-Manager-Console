import React, { useCallback, useEffect, useState } from 'react';
import { Archive, CheckCircle2, Clock, Database, MapPin, Plus, RefreshCw, RotateCcw, ShieldAlert, Trash2 } from 'lucide-react';
import type {
  AuthUser,
  CommandReportResponse,
  DomainBackupRecord,
  DrsStatusResponse,
  FsmoRoleEntry,
  FsmoStatusResponse,
  PlatformHealthReport,
  SitesStatusResponse,
  SmbConfRevision,
  SystemStatus,
} from '../types.ts';
import { apiFetch, formatDateTime } from '../api.ts';
import { Button, ConfirmModal, Field, inputCls, monoInputCls, NoticeBanner } from './UiPrimitives.tsx';

type HealthTab = 'replication' | 'fsmo' | 'checks' | 'sites' | 'backups';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function DcHealthView({
  status,
  user,
  onNotify,
}: {
  status: SystemStatus;
  user: AuthUser;
  onNotify: (msg: string, tone?: 'success' | 'error') => void;
}) {
  const canManage = user.role === 'root' || user.capabilities.manageDomain;
  const canConfig = user.role === 'root' || user.capabilities.editConfig;
  const [tab, setTab] = useState<HealthTab>('replication');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [drs, setDrs] = useState<DrsStatusResponse | null>(null);
  const [fsmo, setFsmo] = useState<FsmoStatusResponse | null>(null);
  const [platform, setPlatform] = useState<PlatformHealthReport | null>(null);
  const [sitesData, setSitesData] = useState<SitesStatusResponse | null>(null);
  const [backups, setBackups] = useState<DomainBackupRecord[]>([]);
  const [backupDir, setBackupDir] = useState('');
  const [revisions, setRevisions] = useState<SmbConfRevision[]>([]);

  const [lastReport, setLastReport] = useState<CommandReportResponse | null>(null);
  const [runningAction, setRunningAction] = useState(false);

  // Sites form
  const [newSite, setNewSite] = useState('');
  const [newCidr, setNewCidr] = useState('');
  const [newSubnetSite, setNewSubnetSite] = useState('Default-First-Site-Name');

  // Confirmations
  const [fsmoAction, setFsmoAction] = useState<{ role: FsmoRoleEntry; mode: 'transfer' | 'seize' } | null>(null);
  const [confirmFixDb, setConfirmFixDb] = useState(false);
  const [confirmResetSysvol, setConfirmResetSysvol] = useState(false);

  const loadActiveTab = useCallback(async (target: HealthTab) => {
    setLoading(true);
    setError(null);
    try {
      if (target === 'replication') {
        const res = await apiFetch<DrsStatusResponse>('/api/health/drs');
        setDrs(res);
      } else if (target === 'fsmo') {
        const res = await apiFetch<FsmoStatusResponse>('/api/health/fsmo');
        setFsmo(res);
      } else if (target === 'checks') {
        const res = await apiFetch<PlatformHealthReport>('/api/health/platform');
        setPlatform(res);
      } else if (target === 'sites') {
        const res = await apiFetch<SitesStatusResponse>('/api/health/sites');
        setSitesData(res);
        if (res.sites.length > 0) setNewSubnetSite((p) => p || res.sites[0].name);
      } else if (target === 'backups') {
        const [bRes, rRes] = await Promise.all([
          canManage ? apiFetch<{ backups: DomainBackupRecord[]; backupDir: string }>('/api/backups') : Promise.resolve({ backups: [], backupDir: '' }),
          canConfig ? apiFetch<{ revisions: SmbConfRevision[] }>('/api/config/history') : Promise.resolve({ revisions: [] }),
        ]);
        setBackups(bRes.backups || []);
        setBackupDir(bRes.backupDir || '');
        setRevisions(rRes.revisions || []);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load diagnostics data.');
    } finally {
      setLoading(false);
    }
  }, [canManage, canConfig]);

  useEffect(() => {
    void loadActiveTab(tab);
  }, [tab, loadActiveTab, status.hostname]);

  const runCommand = async (path: string, body: Record<string, unknown> = {}) => {
    setRunningAction(true);
    setError(null);
    try {
      const report = await apiFetch<CommandReportResponse>(path, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setLastReport(report);
      onNotify(report.summary, report.ok ? 'success' : 'error');
      await loadActiveTab(tab);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action failed.');
    } finally {
      setRunningAction(false);
    }
  };

  const handleCreateSite = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newSite.trim()) return;
    try {
      await apiFetch('/api/health/sites', { method: 'POST', body: JSON.stringify({ name: newSite.trim() }) });
      setNewSite('');
      onNotify(`Created AD site "${newSite.trim()}".`);
      await loadActiveTab('sites');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create site.');
    }
  };

  const handleCreateSubnet = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newCidr.trim() || !newSubnetSite.trim()) return;
    try {
      await apiFetch('/api/health/subnets', {
        method: 'POST',
        body: JSON.stringify({ cidr: newCidr.trim(), site: newSubnetSite.trim() }),
      });
      setNewCidr('');
      onNotify(`Created subnet "${newCidr.trim()}".`);
      await loadActiveTab('sites');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create subnet.');
    }
  };

  const handleRunBackup = async (type: 'online' | 'offline') => {
    setRunningAction(true);
    setError(null);
    try {
      await apiFetch('/api/backups/run', { method: 'POST', body: JSON.stringify({ type }) });
      onNotify(`Completed ${type} AD domain backup.`);
      await loadActiveTab('backups');
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to run ${type} backup.`);
    } finally {
      setRunningAction(false);
    }
  };

  const tabs: Array<{ id: HealthTab; label: string }> = [
    { id: 'replication', label: 'Replication (DRS)' },
    { id: 'fsmo', label: 'FSMO Roles' },
    { id: 'checks', label: 'DB, SYSVOL & TLS' },
    { id: 'sites', label: 'Sites & Subnets' },
    { id: 'backups', label: 'Backups & Rollback' },
  ];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-[#0F172A]">DC Health &amp; Backups</h1>
          <p className="mt-1 text-sm text-[#64748B]">
            Monitor AD replication, FSMO roles, database integrity, SYSVOL ACLs, time sync, LDAPS certificates, and backups.
          </p>
        </div>
        <Button variant="secondary" size="sm" onClick={() => void loadActiveTab(tab)} disabled={loading}>
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </Button>
      </div>

      {error ? (
        <NoticeBanner tone="error" onDismiss={() => setError(null)}>
          {error}
        </NoticeBanner>
      ) : null}

      <div className="flex flex-wrap items-center gap-1 border-b border-[#E2E8F0]">
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => {
              setTab(t.id);
              setLastReport(null);
            }}
            className={`px-3.5 py-2 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
              tab === t.id
                ? 'border-[#0066CC] text-[#0052A3]'
                : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {tab === 'replication' && (
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-xs text-[#64748B]">
              {drs ? (
                <span>
                  Status:{' '}
                  <span className={drs.healthy ? 'font-medium text-[#15803D]' : 'font-medium text-[#B91C1C]'}>
                    {drs.healthy ? 'Healthy' : 'Replication errors detected'}
                  </span>{' '}
                  · {drs.links.length} link(s)
                </span>
              ) : null}
            </div>
            {canManage ? (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void runCommand('/api/health/drs/kcc')}
                disabled={runningAction}
              >
                Run KCC Check
              </Button>
            ) : null}
          </div>
          <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] font-semibold uppercase tracking-wider text-[#64748B]">
                <tr>
                  <th className="px-4 py-2.5">Direction</th>
                  <th className="px-4 py-2.5">Partner DC</th>
                  <th className="px-4 py-2.5">Naming Context</th>
                  <th className="px-4 py-2.5 text-right">Failures</th>
                  <th className="px-4 py-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {(drs?.links || []).map((link, idx) => (
                  <tr key={`${link.direction}-${link.partner}-${idx}`} className="hover:bg-[#F9FAFB]">
                    <td className="px-4 py-2.5 capitalize text-[#334155]">{link.direction}</td>
                    <td className="px-4 py-2.5 font-mono text-[#0F172A]">{link.partner}</td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-[#475569]">{link.namingContext}</td>
                    <td className="px-4 py-2.5 text-right font-mono tabular-nums">{link.consecutiveFailures}</td>
                    <td className={`px-4 py-2.5 font-medium ${link.status === 'ok' ? 'text-[#15803D]' : 'text-[#B91C1C]'}`}>
                      {link.status === 'ok' ? 'OK' : link.lastError || 'Error'}
                    </td>
                  </tr>
                ))}
                {!loading && (!drs || drs.links.length === 0) ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-[#64748B]">
                      Single DC topology or no replication partners reported.
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {tab === 'fsmo' && (
        <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] font-semibold uppercase tracking-wider text-[#64748B]">
              <tr>
                <th className="px-5 py-2.5">FSMO Role</th>
                <th className="px-4 py-2.5">Current Holder</th>
                {canManage ? <th className="px-5 py-2.5 text-right">Actions</th> : null}
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0]">
              {(fsmo?.roles || []).map((role) => (
                <tr key={role.key} className="hover:bg-[#F9FAFB]">
                  <td className="px-5 py-2.5 font-medium text-[#0F172A]">{role.label}</td>
                  <td className="px-4 py-2.5 font-mono text-[#334155]">
                    {role.ownerHost}{' '}
                    {role.isLocal ? <span className="text-[#15803D] font-sans">(this DC)</span> : null}
                  </td>
                  {canManage ? (
                    <td className="px-5 py-2.5 text-right whitespace-nowrap">
                      <div className="inline-flex gap-1.5">
                        <Button variant="secondary" size="sm" onClick={() => setFsmoAction({ role, mode: 'transfer' })}>
                          Transfer Here
                        </Button>
                        <Button variant="danger" size="sm" onClick={() => setFsmoAction({ role, mode: 'seize' })}>
                          Seize
                        </Button>
                      </div>
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {tab === 'checks' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="rounded-lg border border-[#E2E8F0] bg-white p-4 space-y-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-[#0F172A]">
                <Clock className="h-4 w-4 text-[#0066CC]" />
                Clock Sync / NTP
              </div>
              <p className={`text-xs font-medium ${platform?.clock.synchronized ? 'text-[#15803D]' : 'text-[#B91C1C]'}`}>
                {platform?.clock.summary || 'Checking...'}
              </p>
              {platform?.clock.rawOutput ? (
                <pre className="rounded bg-[#F8FAFC] border border-[#E2E8F0] p-2.5 font-mono text-[11px] text-[#334155] whitespace-pre-wrap">
                  {platform.clock.rawOutput}
                </pre>
              ) : null}
            </div>

            <div className="rounded-lg border border-[#E2E8F0] bg-white p-4 space-y-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-[#0F172A]">
                <ShieldAlert className="h-4 w-4 text-[#0066CC]" />
                LDAPS Certificate (Port 636)
              </div>
              {platform?.ldaps.reachable ? (
                <div className="text-xs space-y-1 text-[#334155]">
                  <p>
                    Subject: <span className="font-mono text-[#0F172A]">{platform.ldaps.subject || '—'}</span>
                  </p>
                  <p>
                    Issuer: <span className="font-mono">{platform.ldaps.issuer || '—'}</span>
                  </p>
                  <p
                    className={`font-medium tabular-nums ${
                      (platform.ldaps.daysRemaining ?? 0) < 30 ? 'text-[#B45309]' : 'text-[#15803D]'
                    }`}
                  >
                    {platform.ldaps.daysRemaining !== null
                      ? `Expires in ${platform.ldaps.daysRemaining} days (${formatDateTime(platform.ldaps.validTo || '')})`
                      : 'Expiry unavailable'}
                  </p>
                </div>
              ) : (
                <p className="text-xs text-[#B91C1C]">{platform?.ldaps.error || 'Unreachable'}</p>
              )}
            </div>
          </div>

          {canManage ? (
            <div className="rounded-lg border border-[#E2E8F0] bg-white p-4 flex flex-wrap items-center justify-between gap-3">
              <div className="space-y-0.5">
                <p className="text-sm font-semibold text-[#0F172A] flex items-center gap-1.5">
                  <Database className="h-4 w-4 text-[#0066CC]" />
                  AD Database &amp; SYSVOL Integrity
                </p>
                <p className="text-xs text-[#64748B]">
                  Run read-only checks first before applying automated fixes or ACL resets.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button variant="secondary" size="sm" onClick={() => void runCommand('/api/health/dbcheck', { fix: false })} disabled={runningAction}>
                  Run dbcheck
                </Button>
                <Button variant="danger" size="sm" onClick={() => setConfirmFixDb(true)} disabled={runningAction}>
                  dbcheck --fix
                </Button>
                <Button variant="secondary" size="sm" onClick={() => void runCommand('/api/health/sysvolcheck', { reset: false })} disabled={runningAction}>
                  sysvolcheck
                </Button>
                <Button variant="danger" size="sm" onClick={() => setConfirmResetSysvol(true)} disabled={runningAction}>
                  sysvolreset
                </Button>
              </div>
            </div>
          ) : null}
        </div>
      )}

      {tab === 'sites' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <section className="rounded-lg border border-[#E2E8F0] bg-white p-4 space-y-3">
            <p className="text-sm font-semibold text-[#0F172A] flex items-center gap-1.5">
              <MapPin className="h-4 w-4 text-[#0066CC]" />
              AD Sites
            </p>
            {canManage ? (
              <form onSubmit={(e) => void handleCreateSite(e)} className="flex gap-2">
                <input
                  type="text"
                  value={newSite}
                  onChange={(e) => setNewSite(e.target.value)}
                  placeholder="Branch-East"
                  className={inputCls}
                />
                <Button variant="primary" size="sm" type="submit">
                  <Plus className="h-3.5 w-3.5" />
                  Add
                </Button>
              </form>
            ) : null}
            <ul className="divide-y divide-[#E2E8F0] text-xs">
              {(sitesData?.sites || []).map((site) => (
                <li key={site.name} className="flex items-center justify-between py-2">
                  <div>
                    <p className="font-mono font-medium text-[#0F172A]">{site.name}</p>
                    <p className="text-[#64748B]">{site.subnets.length} subnet(s)</p>
                  </div>
                  {canManage && site.name.toLowerCase() !== 'default-first-site-name' ? (
                    <button
                      type="button"
                      onClick={() => {
                        void apiFetch(`/api/health/sites/${encodeURIComponent(site.name)}`, { method: 'DELETE' }).then(() => {
                          onNotify(`Removed site "${site.name}".`);
                          void loadActiveTab('sites');
                        });
                      }}
                      className="text-[#B91C1C] cursor-pointer p-1"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  ) : null}
                </li>
              ))}
            </ul>
          </section>

          <section className="rounded-lg border border-[#E2E8F0] bg-white p-4 space-y-3">
            <p className="text-sm font-semibold text-[#0F172A]">IP Subnets</p>
            {canManage ? (
              <form onSubmit={(e) => void handleCreateSubnet(e)} className="grid grid-cols-[1fr_1fr_auto] gap-2">
                <input
                  type="text"
                  value={newCidr}
                  onChange={(e) => setNewCidr(e.target.value)}
                  placeholder="10.30.0.0/24"
                  className={monoInputCls}
                />
                <select value={newSubnetSite} onChange={(e) => setNewSubnetSite(e.target.value)} className={inputCls}>
                  {(sitesData?.sites || []).map((s) => (
                    <option key={s.name} value={s.name}>
                      {s.name}
                    </option>
                  ))}
                </select>
                <Button variant="primary" size="sm" type="submit">
                  Add
                </Button>
              </form>
            ) : null}
            <ul className="divide-y divide-[#E2E8F0] text-xs">
              {(sitesData?.subnets || []).map((sub) => (
                <li key={sub.cidr} className="flex items-center justify-between py-2">
                  <div>
                    <p className="font-mono font-medium text-[#0F172A]">{sub.cidr}</p>
                    <p className="text-[#64748B]">{sub.site}</p>
                  </div>
                  {canManage ? (
                    <button
                      type="button"
                      onClick={() => {
                        void apiFetch('/api/health/subnets', {
                          method: 'DELETE',
                          body: JSON.stringify({ cidr: sub.cidr }),
                        }).then(() => {
                          onNotify(`Removed subnet "${sub.cidr}".`);
                          void loadActiveTab('sites');
                        });
                      }}
                      className="text-[#B91C1C] cursor-pointer p-1"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  ) : null}
                </li>
              ))}
            </ul>
          </section>
        </div>
      )}

      {tab === 'backups' && (
        <div className="space-y-4">
          {canManage ? (
            <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3">
                <div>
                  <p className="text-sm font-semibold text-[#0F172A] flex items-center gap-1.5">
                    <Archive className="h-4 w-4 text-[#0066CC]" />
                    Domain Backups
                  </p>
                  {backupDir ? <p className="text-[11px] font-mono text-[#64748B]">{backupDir}</p> : null}
                </div>
                <div className="flex gap-2">
                  <Button variant="primary" size="sm" onClick={() => void handleRunBackup('online')} disabled={runningAction}>
                    Online Backup
                  </Button>
                  <Button variant="secondary" size="sm" onClick={() => void handleRunBackup('offline')} disabled={runningAction}>
                    Offline Backup
                  </Button>
                </div>
              </div>
              <table className="w-full text-left border-collapse text-xs">
                <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] font-semibold uppercase tracking-wider text-[#64748B]">
                  <tr>
                    <th className="px-5 py-2.5">Archive</th>
                    <th className="px-4 py-2.5">Type</th>
                    <th className="px-4 py-2.5 text-right">Size</th>
                    <th className="px-4 py-2.5">Created</th>
                    <th className="px-5 py-2.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {backups.map((b) => (
                    <tr key={b.id}>
                      <td className="px-5 py-2.5 font-mono text-[#0F172A]">{b.filename}</td>
                      <td className="px-4 py-2.5 capitalize">{b.type}</td>
                      <td className="px-4 py-2.5 text-right font-mono tabular-nums">{formatBytes(b.sizeBytes)}</td>
                      <td className="px-4 py-2.5 tabular-nums text-[#64748B]">{formatDateTime(b.createdAt)}</td>
                      <td className="px-5 py-2.5 text-right">
                        <button
                          type="button"
                          onClick={() => {
                            void apiFetch(`/api/backups/${encodeURIComponent(b.filename)}`, { method: 'DELETE' }).then(() => {
                              onNotify(`Deleted backup "${b.filename}".`);
                              void loadActiveTab('backups');
                            });
                          }}
                          className="text-[#B91C1C] cursor-pointer"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                  {backups.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-5 py-6 text-center text-[#64748B]">
                        No backups stored yet.
                      </td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
            </section>
          ) : null}

          {canConfig ? (
            <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
              <div className="border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3">
                <p className="text-sm font-semibold text-[#0F172A] flex items-center gap-1.5">
                  <RotateCcw className="h-4 w-4 text-[#0066CC]" />
                  smb.conf Revision History
                </p>
              </div>
              <ul className="divide-y divide-[#E2E8F0] text-xs">
                {revisions.map((rev, idx) => (
                  <li key={rev.id} className="flex flex-wrap items-center justify-between gap-2 px-5 py-2.5">
                    <div>
                      <p className="font-mono text-[#0F172A]">
                        {rev.id} {idx === 0 ? <span className="font-sans text-[#15803D]">(current)</span> : null}
                      </p>
                      <p className="text-[#64748B]">
                        {rev.reason} · {formatBytes(rev.bytes)} · {formatDateTime(rev.savedAt)}
                      </p>
                    </div>
                    {idx > 0 ? (
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => {
                          void apiFetch(`/api/config/history/${encodeURIComponent(rev.id)}/restore`, {
                            method: 'POST',
                          }).then(() => {
                            onNotify(`Restored smb.conf revision ${rev.id}.`);
                            void loadActiveTab('backups');
                          });
                        }}
                      >
                        Restore
                      </Button>
                    ) : null}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}
        </div>
      )}

      {lastReport ? (
        <div className="rounded-lg border border-[#E2E8F0] bg-white p-4 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-[#0F172A] flex items-center gap-1.5">
              <CheckCircle2 className={`h-4 w-4 ${lastReport.ok ? 'text-[#15803D]' : 'text-[#B91C1C]'}`} />
              {lastReport.summary}
            </span>
            <span className="font-mono text-[#64748B] tabular-nums">{lastReport.durationMs}ms</span>
          </div>
          {lastReport.stdout || lastReport.stderr ? (
            <pre className="max-h-56 overflow-auto rounded bg-[#0F172A] p-3 font-mono text-[11px] text-[#E2E8F0] whitespace-pre-wrap">
              {[lastReport.stdout, lastReport.stderr].filter(Boolean).join('\n\n')}
            </pre>
          ) : null}
        </div>
      ) : null}

      <ConfirmModal
        open={Boolean(fsmoAction)}
        title={`${fsmoAction?.mode === 'seize' ? 'Seize' : 'Transfer'} ${fsmoAction?.role.label || ''} role?`}
        description={
          fsmoAction?.mode === 'seize'
            ? 'Seizing forcibly takes ownership when the previous holder is permanently offline. Do not bring the old role holder back online.'
            : 'Transfers this FSMO role gracefully to the local Domain Controller.'
        }
        confirmLabel={fsmoAction?.mode === 'seize' ? 'Seize Role' : 'Transfer Role'}
        onConfirm={() => {
          if (!fsmoAction) return;
          const act = fsmoAction;
          setFsmoAction(null);
          void runCommand(`/api/health/fsmo/${act.mode}`, { role: act.role.key });
        }}
        onCancel={() => setFsmoAction(null)}
      />

      <ConfirmModal
        open={confirmFixDb}
        title="Run samba-tool dbcheck --cross-ncs --fix --yes?"
        description="Make sure you have a recent domain backup before repairing AD database entries."
        confirmLabel="Run Fix"
        onConfirm={() => {
          setConfirmFixDb(false);
          void runCommand('/api/health/dbcheck', { fix: true });
        }}
        onCancel={() => setConfirmFixDb(false)}
      />

      <ConfirmModal
        open={confirmResetSysvol}
        title="Reset SYSVOL NT ACLs?"
        description="Re-applies default Windows NT ACLs across the SYSVOL share using samba-tool ntacl sysvolreset."
        confirmLabel="Reset SYSVOL ACLs"
        onConfirm={() => {
          setConfirmResetSysvol(false);
          void runCommand('/api/health/sysvolcheck', { reset: true });
        }}
        onCancel={() => setConfirmResetSysvol(false)}
      />
    </div>
  );
}
