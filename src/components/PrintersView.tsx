import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  FolderPlus,
  Plus,
  RefreshCw,
  Search,
  Shield,
  Trash2,
  Upload,
  Wrench,
} from 'lucide-react';
import type {
  AuthUser,
  PrintJob,
  PrintQueue,
  PrintReadinessReport,
  StagedDriverPackage,
  SystemStatus,
  WindowsPrintDriver,
} from '../types.ts';
import { apiFetch } from '../api.ts';
import {
  DriverInstallHelperModal,
  QueueDetailDrawer,
  TcpPrinterWizardModal,
} from './PrinterWizards.tsx';
import {
  Button,
  CommandPreview,
  ConfirmModal,
  EmptyState,
  Field,
  inputCls,
  monoInputCls,
  NoticeBanner,
  StatusText,
} from './UiPrimitives.tsx';

type PrinterTab = 'queues' | 'drivers' | 'setup' | 'policy';

export function PrintersView({
  status,
  user,
  onNotify,
}: {
  status: SystemStatus;
  user: AuthUser;
  onNotify: (msg: string, tone?: 'success' | 'error') => void;
}) {
  const canManage =
    user.role === 'root' ||
    user.capabilities.managePrinters === true ||
    (user.capabilities.managePrinters === undefined &&
      (user.capabilities.editConfig || user.capabilities.manageDomain));
  const canEditConfig = user.role === 'root' || user.capabilities.editConfig;

  const [tab, setTab] = useState<PrinterTab>('queues');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [readiness, setReadiness] = useState<PrintReadinessReport | null>(null);
  const [printers, setPrinters] = useState<PrintQueue[]>([]);
  const [jobs, setJobs] = useState<PrintJob[]>([]);
  const [drivers, setDrivers] = useState<WindowsPrintDriver[]>([]);
  const [stagedPackages, setStagedPackages] = useState<StagedDriverPackage[]>([]);

  // Filters
  const [queueSearch, setQueueSearch] = useState('');
  const [queueFilter, setQueueFilter] = useState<'all' | 'idle' | 'stopped'>('all');
  const [driverFilter, setDriverFilter] = useState<'all' | 'x64' | 'v3' | 'v4'>('all');

  // Modals & Drawers
  const [wizardOpen, setWizardOpen] = useState(false);
  const [driverHelperOpen, setDriverHelperOpen] = useState(false);
  const [selectedQueueName, setSelectedQueueName] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<PrintQueue | null>(null);

  // Setup & Privileges actions
  const [confirmInstallCups, setConfirmInstallCups] = useState(false);
  const [cupsInstalling, setCupsInstalling] = useState(false);
  const [cupsOutput, setCupsOutput] = useState<string | null>(null);
  const [smbPreview, setSmbPreview] = useState<{ before: string; after: string; snippet: string; changed: boolean } | null>(null);
  const [applyingSmb, setApplyingSmb] = useState(false);
  const [newPrivAccount, setNewPrivAccount] = useState('');
  const [privBusy, setPrivBusy] = useState(false);

  // Driver quick-assign
  const [assignQueueByDriver, setAssignQueueByDriver] = useState<Record<string, string>>({});

  // Windows Policy tab
  const [posture, setPosture] = useState<'hardened' | 'seamless'>('hardened');
  const [policyServerFqdn, setPolicyServerFqdn] = useState('');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const serverFqdn = useMemo(() => {
    if (policyServerFqdn.trim()) return policyServerFqdn.trim();
    if (status.realm) {
      return status.hostname.includes('.') ? status.hostname : `${status.hostname}.${status.realm.toLowerCase()}`;
    }
    return status.hostname || 'printserver';
  }, [policyServerFqdn, status.hostname, status.realm]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [readyRes, prnRes, drvRes] = await Promise.all([
        apiFetch<PrintReadinessReport>('/api/printing/readiness'),
        apiFetch<{ printers: PrintQueue[]; jobs: PrintJob[] }>('/api/printing/printers'),
        apiFetch<{ drivers: WindowsPrintDriver[]; stagedPackages: StagedDriverPackage[] }>('/api/printing/drivers'),
      ]);
      setReadiness(readyRes);
      setPrinters(prnRes.printers || []);
      setJobs(prnRes.jobs || []);
      setDrivers(drvRes.drivers || []);
      setStagedPackages(drvRes.stagedPackages || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load printing status.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll, status.hostname]);

  const filteredPrinters = useMemo(() => {
    const q = queueSearch.trim().toLowerCase();
    return printers.filter((p) => {
      if (queueFilter === 'idle' && p.state === 'stopped') return false;
      if (queueFilter === 'stopped' && p.state !== 'stopped') return false;
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.description.toLowerCase().includes(q) ||
        p.location.toLowerCase().includes(q) ||
        p.deviceUri.toLowerCase().includes(q) ||
        (p.boundDriver || '').toLowerCase().includes(q)
      );
    });
  }, [printers, queueSearch, queueFilter]);

  const filteredDrivers = useMemo(() => {
    return drivers.filter((d) => {
      if (driverFilter === 'x64') return d.architecture === 'Windows x64';
      if (driverFilter === 'v3') return d.version === 'v3';
      if (driverFilter === 'v4') return d.version === 'v4';
      return true;
    });
  }, [drivers, driverFilter]);

  const selectedQueue = useMemo(
    () => (selectedQueueName ? printers.find((p) => p.name === selectedQueueName) || null : null),
    [selectedQueueName, printers]
  );

  const copyText = async (id: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
  };

  const handleInstallCups = async () => {
    setConfirmInstallCups(false);
    setCupsInstalling(true);
    setError(null);
    setCupsOutput('Running CUPS installation...');
    try {
      const res = await apiFetch<{ output: string }>('/api/printing/cups/install', { method: 'POST' });
      setCupsOutput(res.output);
      onNotify('CUPS installed, enabled, and spool/[print$] directories initialized.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'CUPS installation failed.');
      setCupsOutput(null);
    } finally {
      setCupsInstalling(false);
    }
  };

  const handleInitDirs = async () => {
    setError(null);
    try {
      await apiFetch('/api/printing/dirs/init', { method: 'POST' });
      onNotify('Initialized spool and [print$]/x64/{3,4} directories.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to initialize directories.');
    }
  };

  const handlePreviewSmbConf = async () => {
    setError(null);
    try {
      const res = await apiFetch<{ before: string; after: string; snippet: string; changed: boolean }>(
        '/api/printing/smbconf/preview',
        { method: 'POST' }
      );
      setSmbPreview(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to preview smb.conf updates.');
    }
  };

  const handleApplySmbConf = async () => {
    setApplyingSmb(true);
    setError(null);
    try {
      await apiFetch('/api/printing/smbconf/apply', { method: 'POST' });
      setSmbPreview(null);
      onNotify('Applied CUPS and [print$] stanzas to smb.conf (validated with testparm).');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to apply smb.conf printing configuration.');
    } finally {
      setApplyingSmb(false);
    }
  };

  const handleGrantPrivilege = async () => {
    if (!newPrivAccount.trim()) return;
    setPrivBusy(true);
    setError(null);
    try {
      await apiFetch('/api/printing/privileges/grant', {
        method: 'POST',
        body: JSON.stringify({ account: newPrivAccount.trim() }),
      });
      setNewPrivAccount('');
      onNotify('Granted SePrintOperatorPrivilege.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to grant privilege.');
    } finally {
      setPrivBusy(false);
    }
  };

  const handleRevokePrivilege = async (account: string) => {
    setPrivBusy(true);
    setError(null);
    try {
      await apiFetch('/api/printing/privileges/revoke', {
        method: 'POST',
        body: JSON.stringify({ account }),
      });
      onNotify(`Revoked SePrintOperatorPrivilege from ${account}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke privilege.');
    } finally {
      setPrivBusy(false);
    }
  };

  const handleDeleteQueue = async () => {
    if (!deleteTarget) return;
    const name = deleteTarget.name;
    setDeleteTarget(null);
    try {
      await apiFetch(`/api/printing/printers/${encodeURIComponent(name)}`, { method: 'DELETE' });
      if (selectedQueueName === name) setSelectedQueueName(null);
      onNotify(`Removed print queue ${name}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove print queue.');
    }
  };

  const handleAssignDriver = async (driverName: string) => {
    const queueName = assignQueueByDriver[driverName];
    if (!queueName) return;
    try {
      await apiFetch(`/api/printing/printers/${encodeURIComponent(queueName)}/bind-driver`, {
        method: 'POST',
        body: JSON.stringify({ driverName }),
      });
      onNotify(`Bound "${driverName}" to ${queueName}.`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to bind driver.');
    }
  };

  const handleDeleteStaged = async (id: string) => {
    try {
      await apiFetch(`/api/printing/drivers/staged/${encodeURIComponent(id)}`, { method: 'DELETE' });
      onNotify('Removed staged driver package.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete staged package.');
    }
  };

  const cupsMissing = Boolean(readiness && !readiness.cups.installed);
  const samplePrinter = printers[0]?.name || 'HP-Floor2-Laser';
  const mapSnippet = `# Map shared printer on Windows 10/11 (PowerShell)
Add-Printer -ConnectionName "\\\\${serverFqdn}\\${samplePrinter}"

# Check Windows PrintService Operational log if mapping fails
Get-WinEvent -LogName "Microsoft-Windows-PrintService/Operational" -MaxEvents 15 |
  Select-Object TimeCreated, Id, Message | Format-List`;

  const regSnippet =
    posture === 'seamless'
      ? `# Deploy via GPO Registry (restores silent non-admin Point-and-Print; CVE-2021-34481 trade-off)
New-Item -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint" -Name "RestrictDriverInstallationToAdministrators" -Type DWord -Value 0`
      : `# Keep Windows hardened default (RestrictDriverInstallationToAdministrators = 1)
Set-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint" -Name "RestrictDriverInstallationToAdministrators" -Type DWord -Value 1`;

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A]">Printers &amp; Drivers</h1>
          <p className="mt-0.5 text-sm text-[#64748B]">
            CUPS queues, <span className="font-mono">[print$]</span> Windows x64 drivers, Point-and-Print privileges, and Windows 10/11 policy.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" size="sm" onClick={() => void loadAll()} disabled={loading}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
          {canManage ? (
            <>
              <Button variant="secondary" size="sm" onClick={() => setDriverHelperOpen(true)}>
                <Upload className="h-3.5 w-3.5" />
                Install Driver
              </Button>
              <Button variant="primary" size="sm" onClick={() => setWizardOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                Add TCP Printer
              </Button>
            </>
          ) : null}
        </div>
      </div>

      {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}

      {cupsMissing ? (
        <NoticeBanner
          tone="warning"
          title="CUPS print spooler is not installed yet"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span>
              Install CUPS and initialize <span className="font-mono">[print$]</span> directories to enable Windows printer sharing.
            </span>
            <Button variant="primary" size="sm" onClick={() => setTab('setup')}>
              <Wrench className="h-3.5 w-3.5" />
              Open Setup Helper
            </Button>
          </div>
        </NoticeBanner>
      ) : null}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex items-center gap-1 rounded-md bg-[#E2E8F0]/60 p-1">
          {(
            [
              { id: 'queues', label: `Printers & Queues (${printers.length})` },
              { id: 'drivers', label: `Drivers [print$] (${drivers.length})` },
              { id: 'setup', label: 'Setup & Privileges' },
              { id: 'policy', label: 'Windows Policy' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap cursor-pointer ${
                tab === item.id ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569] hover:text-[#0F172A]'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
        {readiness ? (
          <div className="text-xs text-[#64748B] tabular-nums">
            Server <span className="font-mono text-[#0F172A]">\\{serverFqdn}</span> · {jobs.length} active {jobs.length === 1 ? 'job' : 'jobs'}
          </div>
        ) : null}
      </div>

      {/* ---------------- TAB 1: Printers & Queues ---------------- */}
      {tab === 'queues' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="relative flex-1 min-w-[220px] max-w-md">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-[#94A3B8]" />
              <input
                type="text"
                value={queueSearch}
                onChange={(e) => setQueueSearch(e.target.value)}
                placeholder="Search queue name, IP, location, or driver..."
                className={`${inputCls} pl-8`}
              />
            </div>
            <div className="inline-flex items-center gap-1 rounded-md border border-[#E2E8F0] bg-white p-0.5 text-xs">
              {(['all', 'idle', 'stopped'] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setQueueFilter(f)}
                  className={`px-2.5 py-1 rounded font-medium cursor-pointer ${
                    queueFilter === f ? 'bg-[#EFF6FF] text-[#1D4ED8]' : 'text-[#475569] hover:text-[#0F172A]'
                  }`}
                >
                  {f === 'all' ? 'All' : f === 'idle' ? 'Active' : 'Paused'}
                </button>
              ))}
            </div>
          </div>

          <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-x-auto">
            {loading && printers.length === 0 ? (
              <div className="p-8 text-center text-sm text-[#64748B]">Loading CUPS print queues...</div>
            ) : filteredPrinters.length === 0 ? (
              <EmptyState
                title={queueSearch ? 'No matching print queues' : 'No shared printers configured'}
                description={
                  queueSearch
                    ? 'Try clearing your search filter.'
                    : 'Discover TCP/IP printers on your network and publish them as raw CUPS queues for Windows clients.'
                }
                action={
                  canManage && !queueSearch ? (
                    <Button variant="primary" size="sm" onClick={() => setWizardOpen(true)}>
                      <Plus className="h-3.5 w-3.5" />
                      Add TCP Printer
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[#475569]">
                    <th className="px-4 py-2.5 font-semibold">Queue / Share</th>
                    <th className="px-4 py-2.5 font-semibold">Device URI</th>
                    <th className="px-4 py-2.5 font-semibold">Windows Driver</th>
                    <th className="px-4 py-2.5 font-semibold">Location</th>
                    <th className="px-4 py-2.5 font-semibold text-right">Jobs</th>
                    <th className="px-4 py-2.5 font-semibold">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F1F5F9]">
                  {filteredPrinters.map((p) => (
                    <tr
                      key={p.name}
                      onClick={() => setSelectedQueueName(p.name)}
                      className="hover:bg-[#F8FAFC] transition-colors cursor-pointer"
                    >
                      <td className="px-4 py-3">
                        <p className="font-mono font-semibold text-[#0F172A]">{p.name}</p>
                        {p.description ? <p className="text-[11px] text-[#64748B] truncate max-w-[240px]">{p.description}</p> : null}
                      </td>
                      <td className="px-4 py-3 font-mono text-[#334155] whitespace-nowrap">
                        {p.deviceUri || '—'}
                      </td>
                      <td className="px-4 py-3 text-[#334155]">
                        {p.boundDriver ? (
                          <span className="font-medium">{p.boundDriver}</span>
                        ) : (
                          <span className="text-[#D97706]">Unassigned</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-[#64748B]">{p.location || '—'}</td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-[#0F172A]">
                        {p.activeJobs}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <StatusText tone={p.state === 'stopped' ? 'danger' : 'ok'}>
                          {p.state === 'stopped' ? 'Paused' : p.state === 'printing' ? 'Printing' : 'Idle'}
                        </StatusText>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}

      {/* ---------------- TAB 2: Drivers [print$] ---------------- */}
      {tab === 'drivers' && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="inline-flex items-center gap-1 rounded-md border border-[#E2E8F0] bg-white p-0.5 text-xs">
              {(['all', 'x64', 'v3', 'v4'] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  onClick={() => setDriverFilter(f)}
                  className={`px-2.5 py-1 rounded font-medium cursor-pointer ${
                    driverFilter === f ? 'bg-[#EFF6FF] text-[#1D4ED8]' : 'text-[#475569] hover:text-[#0F172A]'
                  }`}
                >
                  {f === 'all' ? 'All Drivers' : f === 'x64' ? 'Windows x64' : f}
                </button>
              ))}
            </div>
            {canManage ? (
              <Button variant="primary" size="sm" onClick={() => setDriverHelperOpen(true)}>
                <Upload className="h-3.5 w-3.5" />
                Install Windows Driver
              </Button>
            ) : null}
          </div>

          <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-x-auto">
            {filteredDrivers.length === 0 ? (
              <EmptyState
                title="No Windows print drivers registered"
                description="Upload a driver package (.zip / .inf) or use the Windows Print Management helper to populate [print$]."
                action={
                  canManage ? (
                    <Button variant="primary" size="sm" onClick={() => setDriverHelperOpen(true)}>
                      <Upload className="h-3.5 w-3.5" />
                      Open Driver Helper
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[#475569]">
                    <th className="px-4 py-2.5 font-semibold">Driver Name</th>
                    <th className="px-4 py-2.5 font-semibold">Arch / Version</th>
                    <th className="px-4 py-2.5 font-semibold">Core Files</th>
                    <th className="px-4 py-2.5 font-semibold">Assigned Queues</th>
                    {canManage ? <th className="px-4 py-2.5 font-semibold text-right">Bind to Queue</th> : null}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F1F5F9]">
                  {filteredDrivers.map((d) => (
                    <tr key={`${d.name}-${d.architecture}`} className="hover:bg-[#F8FAFC]">
                      <td className="px-4 py-3 font-medium text-[#0F172A]">{d.name}</td>
                      <td className="px-4 py-3 text-[#475569] whitespace-nowrap">
                        {d.architecture} · <span className="font-mono">{d.version}</span>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-[#64748B]">
                        {[d.driverFile, d.dataFile].filter(Boolean).join(', ') || '—'}
                      </td>
                      <td className="px-4 py-3 text-[#334155]">
                        {d.assignedQueues.length > 0 ? d.assignedQueues.join(', ') : 'None'}
                      </td>
                      {canManage ? (
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <select
                              value={assignQueueByDriver[d.name] || ''}
                              onChange={(e) => setAssignQueueByDriver((prev) => ({ ...prev, [d.name]: e.target.value }))}
                              className="rounded border border-[#CBD5E1] bg-white px-2 py-1 text-xs text-[#0F172A]"
                            >
                              <option value="">Choose queue...</option>
                              {printers.map((q) => (
                                <option key={q.name} value={q.name}>
                                  {q.name}
                                </option>
                              ))}
                            </select>
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={!assignQueueByDriver[d.name]}
                              onClick={() => void handleAssignDriver(d.name)}
                            >
                              Bind
                            </Button>
                          </div>
                        </td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          {stagedPackages.length > 0 ? (
            <section className="rounded-lg border border-[#E2E8F0] bg-white p-4 space-y-3">
              <h2 className="text-sm font-semibold text-[#0F172A]">Staged Driver Packages</h2>
              <div className="divide-y divide-[#F1F5F9] text-xs">
                {stagedPackages.map((pkg) => (
                  <div key={pkg.id} className="flex flex-wrap items-center justify-between gap-3 py-2.5">
                    <div>
                      <p className="font-mono font-semibold text-[#0F172A]">{pkg.infFile || pkg.id}</p>
                      <p className="text-[11px] text-[#64748B] tabular-nums">
                        {pkg.manufacturer} · {pkg.architecture} · {pkg.version} · {pkg.fileCount} files · {pkg.registeredModels.length} registered
                      </p>
                    </div>
                    {canManage ? (
                      <button
                        type="button"
                        onClick={() => void handleDeleteStaged(pkg.id)}
                        className="inline-flex items-center gap-1 text-[11px] font-medium text-[#B91C1C] hover:underline cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        Remove
                      </button>
                    ) : null}
                  </div>
                ))}
              </div>
            </section>
          ) : null}
        </div>
      )}

      {/* ---------------- TAB 3: Setup & Privileges ---------------- */}
      {tab === 'setup' && readiness && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
          <div className="lg:col-span-7 space-y-5">
            <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
              <div className="border-b border-[#E2E8F0] px-4 py-3 flex items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-[#0F172A]">CUPS &amp; Samba Print Readiness</h2>
                <span className="text-xs text-[#64748B] font-mono">
                  {readiness.cups.packageManager}
                </span>
              </div>
              <div className="divide-y divide-[#F1F5F9]">
                {readiness.checks.map((c) => (
                  <div key={c.id} className="px-4 py-3 flex items-start justify-between gap-4 text-xs">
                    <div className="space-y-0.5 min-w-0">
                      <p className="font-semibold text-[#0F172A]">{c.label}</p>
                      <p className="text-[#64748B]">{c.detail}</p>
                      {c.fixHint ? <p className="text-[#475569] font-mono text-[11px] pt-0.5">{c.fixHint}</p> : null}
                    </div>
                    <StatusText tone={c.status === 'ok' ? 'ok' : c.status === 'warning' ? 'warn' : 'danger'}>
                      {c.status === 'ok' ? 'Ready' : c.status === 'warning' ? 'Needs setup' : 'Missing'}
                    </StatusText>
                  </div>
                ))}
              </div>
            </section>

            {/* CUPS Installer Helper */}
            <section className="rounded-lg border border-[#E2E8F0] bg-white p-4 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-[#0F172A]">Install CUPS &amp; Initialize Folders</h2>
                  <p className="text-[#64748B]">
                    Installs CUPS packages, enables <code>cups.service</code>, and prepares spool and <code>[print$]/x64/&#123;3,4&#125;</code> folders.
                  </p>
                </div>
                {canManage ? (
                  <div className="flex items-center gap-2">
                    <Button variant="secondary" size="sm" onClick={() => void handleInitDirs()}>
                      <FolderPlus className="h-3.5 w-3.5" />
                      Init Folders
                    </Button>
                    <Button
                      variant={readiness.cups.installed ? 'secondary' : 'primary'}
                      size="sm"
                      onClick={() => setConfirmInstallCups(true)}
                      disabled={cupsInstalling}
                    >
                      <Wrench className="h-3.5 w-3.5" />
                      {cupsInstalling ? 'Installing...' : readiness.cups.installed ? 'Repair / Re-run' : 'Install CUPS'}
                    </Button>
                  </div>
                ) : null}
              </div>

              <CommandPreview command={readiness.cups.installCommand} label="CUPS package install command" />

              {cupsOutput ? (
                <pre className="rounded-md border border-[#E2E8F0] bg-[#0F172A] text-[#E2E8F0] p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap max-h-56 overflow-y-auto">
                  {cupsOutput}
                </pre>
              ) : null}
            </section>

            {/* smb.conf printing stanzas */}
            <section className="rounded-lg border border-[#E2E8F0] bg-white p-4 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-[#0F172A]">smb.conf Printing Configuration</h2>
                  <p className="text-[#64748B]">
                    Merges <code>printing = cups</code>, <code>[printers]</code>, and <code>[print$]</code> safely through <code>testparm</code> validation.
                  </p>
                </div>
                {canManage ? (
                  <Button variant="secondary" size="sm" onClick={() => void handlePreviewSmbConf()}>
                    Preview Stanzas
                  </Button>
                ) : null}
              </div>

              <pre className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3 font-mono text-[11px] text-[#0F172A] overflow-x-auto">
                {smbPreview ? smbPreview.snippet : readiness.recommendedSmbConfSnippet}
              </pre>

              {smbPreview ? (
                <div className="flex items-center justify-between gap-2 pt-1">
                  <span className="text-[#475569]">
                    {smbPreview.changed ? 'Ready to merge missing printing stanzas into smb.conf.' : 'All recommended printing stanzas are already present.'}
                  </span>
                  <div className="flex items-center gap-2">
                    <Button variant="secondary" size="sm" onClick={() => setSmbPreview(null)}>
                      Cancel
                    </Button>
                    {canEditConfig && smbPreview.changed ? (
                      <Button variant="primary" size="sm" onClick={() => void handleApplySmbConf()} disabled={applyingSmb}>
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        {applyingSmb ? 'Applying...' : 'Validate & Apply'}
                      </Button>
                    ) : null}
                  </div>
                </div>
              ) : null}
            </section>
          </div>

          <div className="lg:col-span-5 space-y-5">
            <section className="rounded-lg border border-[#E2E8F0] bg-white p-4 space-y-4 text-xs">
              <div className="flex items-start gap-2.5">
                <Shield className="h-4 w-4 text-[#1D4ED8] mt-0.5 shrink-0" />
                <div>
                  <h2 className="text-sm font-semibold text-[#0F172A]">SePrintOperatorPrivilege</h2>
                  <p className="text-[#64748B] mt-0.5">
                    Accounts with this Windows privilege can upload x64 drivers to <span className="font-mono">\\{serverFqdn}\print$</span> and manage queues from Print Management.
                  </p>
                </div>
              </div>

              {canManage ? (
                <div className="flex items-end gap-2">
                  <div className="flex-1">
                    <Field label="AD User or Group">
                      <input
                        type="text"
                        value={newPrivAccount}
                        onChange={(e) => setNewPrivAccount(e.target.value)}
                        placeholder={status.realm ? `${status.realm.split('.')[0].toUpperCase()}\\Domain Admins` : 'CORP\\Domain Admins'}
                        className={monoInputCls}
                      />
                    </Field>
                  </div>
                  <Button variant="primary" size="sm" onClick={() => void handleGrantPrivilege()} disabled={privBusy || !newPrivAccount.trim()}>
                    Grant
                  </Button>
                </div>
              ) : null}

              <div className="divide-y divide-[#F1F5F9] rounded-md border border-[#E2E8F0]">
                {readiness.privileges.length === 0 ? (
                  <p className="p-3 text-[#64748B]">No accounts currently hold SePrintOperatorPrivilege.</p>
                ) : (
                  readiness.privileges.map((entry) => (
                    <div key={entry.account} className="flex items-center justify-between gap-2 px-3 py-2">
                      <span className="font-mono text-[#0F172A] break-all">{entry.account}</span>
                      {canManage ? (
                        <button
                          type="button"
                          onClick={() => void handleRevokePrivilege(entry.account)}
                          disabled={privBusy}
                          className="text-[11px] font-medium text-[#B91C1C] hover:underline cursor-pointer shrink-0"
                        >
                          Revoke
                        </button>
                      ) : null}
                    </div>
                  ))
                )}
              </div>
            </section>
          </div>
        </div>
      )}

      {/* ---------------- TAB 4: Windows Policy ---------------- */}
      {tab === 'policy' && (
        <div className="space-y-5 text-xs">
          <section className="rounded-lg border border-[#E2E8F0] bg-white p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
              <div className="space-y-1">
                <h2 className="text-sm font-semibold text-[#0F172A]">Windows 10/11 Point-and-Print Posture</h2>
                <p className="text-[#64748B]">
                  Patched Windows 10/11 clients block non-admin driver installs by default (PrintNightmare / CVE-2021-34481). Choose the posture that matches your policy.
                </p>
              </div>
              <div className="w-full sm:w-64">
                <Field label="Print Server FQDN">
                  <input
                    type="text"
                    value={policyServerFqdn}
                    onChange={(e) => setPolicyServerFqdn(e.target.value)}
                    placeholder={serverFqdn}
                    className={monoInputCls}
                  />
                </Field>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <button
                type="button"
                onClick={() => setPosture('hardened')}
                className={`text-left rounded-md border p-4 transition-colors cursor-pointer ${
                  posture === 'hardened'
                    ? 'border-[#1D4ED8] bg-[#EFF6FF]/60'
                    : 'border-[#E2E8F0] bg-white hover:bg-[#F8FAFC]'
                }`}
              >
                <p className="font-semibold text-[#0F172A]">Hardened Package-Aware (Recommended)</p>
                <p className="mt-1 text-[#475569] leading-relaxed">
                  Keeps <code>RestrictDriverInstallationToAdministrators = 1</code>. Pair Samba <code>[print$]</code> with signed v4/package-aware drivers and Approved Servers GPO. Pre-stage drivers via Intune/script if standard users should never see a UAC prompt.
                </p>
              </button>
              <button
                type="button"
                onClick={() => setPosture('seamless')}
                className={`text-left rounded-md border p-4 transition-colors cursor-pointer ${
                  posture === 'seamless'
                    ? 'border-[#D97706] bg-[#FFFBEB]'
                    : 'border-[#E2E8F0] bg-white hover:bg-[#F8FAFC]'
                }`}
              >
                <p className="font-semibold text-[#0F172A]">Seamless Non-Admin Auto-Install</p>
                <p className="mt-1 text-[#475569] leading-relaxed">
                  Sets <code>RestrictDriverInstallationToAdministrators = 0</code> restricted strictly to <span className="font-mono">{serverFqdn}</span>. Restores silent one-click driver install for standard users, with the documented Microsoft CVE-2021-34481 trade-off.
                </p>
              </button>
            </div>

            {posture === 'seamless' ? (
              <NoticeBanner tone="warning">
                Only use <code>RestrictDriverInstallationToAdministrators = 0</code> when <strong>Package Point and Print - Approved Servers</strong> and <strong>Point and Print Restrictions</strong> are locked strictly to <span className="font-mono font-semibold">{serverFqdn}</span>.
              </NoticeBanner>
            ) : null}

            <div className="space-y-3 border-t border-[#E2E8F0] pt-4">
              <h3 className="font-semibold text-[#0F172A]">Required Group Policy Settings</h3>
              <ol className="list-decimal pl-5 space-y-2 text-[#334155] leading-relaxed">
                <li>
                  <strong>Computer Configuration &rarr; Policies &rarr; Administrative Templates &rarr; Printers &rarr; Package Point and Print - Approved Servers</strong>: Enable and add <span className="font-mono font-semibold">{serverFqdn}</span>.
                </li>
                <li>
                  <strong>Point and Print Restrictions</strong>: Enable, check <em>Users can only point and print to these servers</em>, enter <span className="font-mono font-semibold">{serverFqdn}</span>, and set driver install prompts per your posture.
                </li>
                <li>
                  Deploy printers to users/computers via <strong>Group Policy Preferences</strong> (<code>\\{serverFqdn}\&lt;queue&gt;</code>) or the PowerShell snippet below.
                </li>
              </ol>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
              <div className="rounded-md border border-[#E2E8F0] bg-[#0F172A] text-[#E2E8F0] overflow-hidden">
                <div className="flex items-center justify-between border-b border-[#1E293B] px-3 py-2 text-[11px]">
                  <span className="font-mono text-[#94A3B8]">Registry Policy ({posture})</span>
                  <button
                    type="button"
                    onClick={() => void copyText('reg', regSnippet)}
                    className="inline-flex items-center gap-1 text-[#CBD5E1] hover:text-white cursor-pointer"
                  >
                    {copiedId === 'reg' ? <Check className="h-3.5 w-3.5 text-[#4ADE80]" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedId === 'reg' ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="p-3 font-mono text-[11px] leading-relaxed overflow-x-auto">{regSnippet}</pre>
              </div>

              <div className="rounded-md border border-[#E2E8F0] bg-[#0F172A] text-[#E2E8F0] overflow-hidden">
                <div className="flex items-center justify-between border-b border-[#1E293B] px-3 py-2 text-[11px]">
                  <span className="font-mono text-[#94A3B8]">Client Mapping &amp; Event Log Check</span>
                  <button
                    type="button"
                    onClick={() => void copyText('map', mapSnippet)}
                    className="inline-flex items-center gap-1 text-[#CBD5E1] hover:text-white cursor-pointer"
                  >
                    {copiedId === 'map' ? <Check className="h-3.5 w-3.5 text-[#4ADE80]" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedId === 'map' ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="p-3 font-mono text-[11px] leading-relaxed overflow-x-auto">{mapSnippet}</pre>
              </div>
            </div>
          </section>
        </div>
      )}

      {/* Modals & Drawers */}
      <TcpPrinterWizardModal
        open={wizardOpen}
        drivers={drivers}
        onClose={() => setWizardOpen(false)}
        onCreated={(name) => {
          onNotify(`Created shared print queue "${name}".`);
          void loadAll();
        }}
      />

      <DriverInstallHelperModal
        open={driverHelperOpen}
        queues={printers}
        serverHostname={serverFqdn}
        stagedPackages={stagedPackages}
        onClose={() => setDriverHelperOpen(false)}
        onChanged={() => void loadAll()}
        onNotify={(msg) => onNotify(msg)}
      />

      <QueueDetailDrawer
        queue={selectedQueue}
        jobs={jobs}
        drivers={drivers}
        canManage={canManage}
        serverHostname={serverFqdn}
        onClose={() => setSelectedQueueName(null)}
        onRefresh={() => void loadAll()}
        onNotify={(msg) => onNotify(msg)}
        onRequestDelete={(q) => setDeleteTarget(q)}
      />

      <ConfirmModal
        open={confirmInstallCups}
        title="Install and enable CUPS print server?"
        description={`Runs "${readiness?.cups.installCommand || 'package install'}" on this host, enables cups.service, and creates spool and [print$]/x64/{3,4} directories.`}
        confirmLabel="Install CUPS"
        onConfirm={() => void handleInstallCups()}
        onCancel={() => setConfirmInstallCups(false)}
      />

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title={`Delete print queue "${deleteTarget?.name || ''}"?`}
        description="Removes the CUPS queue and cancels any pending print jobs. Driver packages in [print$] are kept."
        confirmLabel="Delete Queue"
        onConfirm={() => void handleDeleteQueue()}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
