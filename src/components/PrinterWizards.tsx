import { useEffect, useState } from 'react';
import { Check, Copy, Download, Network, Plus, Radar, Trash2, Upload } from 'lucide-react';
import type {
  DiscoveredTcpPrinter,
  PrintJob,
  PrintQueue,
  StagedDriverPackage,
  WindowsPrintDriver,
} from '../types.ts';
import { apiFetch } from '../api.ts';
import {
  Button,
  CommandPreview,
  Drawer,
  Field,
  inputCls,
  monoInputCls,
  NoticeBanner,
  StatusText,
  ToggleSwitch,
} from './UiPrimitives.tsx';

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result || '');
      const comma = result.indexOf(',');
      resolve(comma >= 0 ? result.slice(comma + 1) : result);
    };
    reader.onerror = () => reject(new Error(`Unable to read "${file.name}".`));
    reader.readAsDataURL(file);
  });
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function TcpPrinterWizardModal({
  open,
  drivers,
  onClose,
  onCreated,
}: {
  open: boolean;
  drivers: WindowsPrintDriver[];
  onClose: () => void;
  onCreated: (name: string) => void;
}) {
  const [discoverMode, setDiscoverMode] = useState<'probe' | 'scan'>('probe');
  const [hostInput, setHostInput] = useState('192.168.1.50');
  const [cidrInput, setCidrInput] = useState('192.168.1.0/24');
  const [discovering, setDiscovering] = useState(false);
  const [discovered, setDiscovered] = useState<DiscoveredTcpPrinter[]>([]);
  const [discoverNote, setDiscoverNote] = useState<string | null>(null);

  const [queueName, setQueueName] = useState('');
  const [deviceUri, setDeviceUri] = useState('');
  const [description, setDescription] = useState('');
  const [location, setLocation] = useState('');
  const [mode, setMode] = useState<'raw' | 'ppd'>('raw');
  const [shared, setShared] = useState(true);
  const [publishInAd, setPublishInAd] = useState(true);
  const [boundDriver, setBoundDriver] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setDiscoverNote(null);
    setDiscovered([]);
  }, [open]);

  if (!open) return null;

  const runProbe = async () => {
    setDiscovering(true);
    setError(null);
    setDiscoverNote(null);
    try {
      const res = await apiFetch<{ results: DiscoveredTcpPrinter[] }>('/api/printing/discover/probe', {
        method: 'POST',
        body: JSON.stringify({ host: hostInput.trim() }),
      });
      setDiscovered(res.results || []);
      if (res.results.length === 0) {
        setDiscoverNote('No open printer ports (9100, 631, 515) responded on that host. You can still enter a URI manually below.');
      } else {
        setDeviceUri(res.results[0].suggestedUri);
        if (!queueName.trim()) {
          setQueueName(`Printer-${hostInput.trim().replace(/[^A-Za-z0-9]/g, '-')}`);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'TCP probe failed.');
    } finally {
      setDiscovering(false);
    }
  };

  const runScan = async () => {
    setDiscovering(true);
    setError(null);
    setDiscoverNote(null);
    try {
      const res = await apiFetch<{ results: DiscoveredTcpPrinter[] }>('/api/printing/discover/scan', {
        method: 'POST',
        body: JSON.stringify({ cidr: cidrInput.trim() }),
      });
      setDiscovered(res.results || []);
      setDiscoverNote(
        res.results.length > 0
          ? `Found ${res.results.length} reachable printer endpoint(s). Select one to populate the queue form.`
          : 'No TCP printers responded on ports 9100, 631, or 515 in that subnet.'
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Subnet scan failed.');
    } finally {
      setDiscovering(false);
    }
  };

  const handleSubmit = async () => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/printing/printers', {
        method: 'POST',
        body: JSON.stringify({
          name: queueName.trim(),
          deviceUri: deviceUri.trim(),
          description: description.trim(),
          location: location.trim(),
          mode,
          shared,
          publishInAd,
          boundDriver: boundDriver || undefined,
        }),
      });
      onCreated(queueName.trim());
      setQueueName('');
      setDeviceUri('');
      setDescription('');
      setLocation('');
      setBoundDriver('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create print queue.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#0F172A]/40 p-4" role="dialog" aria-modal="true" aria-label="Add TCP Network Printer">
      <div className="flex w-full max-w-3xl max-h-[90vh] flex-col rounded-lg border border-[#CBD5E1] bg-white shadow-xl overflow-hidden">
        <div className="flex items-center justify-between border-b border-[#E2E8F0] px-5 py-3.5">
          <div>
            <h2 className="text-base font-semibold text-[#0F172A]">Add TCP Network Printer</h2>
            <p className="text-xs text-[#64748B]">
              Probe a printer IP or scan a local subnet (max /24), then create a shared CUPS queue.
            </p>
          </div>
          <Button variant="secondary" size="sm" onClick={onClose}>
            Close
          </Button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}

          <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-semibold text-[#0F172A]">1. Discover TCP Printer (ports 9100 / 631 / 515)</h3>
              <div className="inline-flex items-center gap-1 rounded-md bg-[#E2E8F0]/70 p-0.5">
                <button
                  type="button"
                  onClick={() => setDiscoverMode('probe')}
                  className={`px-2.5 py-1 text-xs font-medium rounded cursor-pointer ${
                    discoverMode === 'probe' ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569]'
                  }`}
                >
                  Single IP / Host
                </button>
                <button
                  type="button"
                  onClick={() => setDiscoverMode('scan')}
                  className={`px-2.5 py-1 text-xs font-medium rounded cursor-pointer ${
                    discoverMode === 'scan' ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569]'
                  }`}
                >
                  Scan Subnet
                </button>
              </div>
            </div>

            {discoverMode === 'probe' ? (
              <div className="flex flex-wrap items-end gap-2">
                <div className="flex-1 min-w-[200px]">
                  <Field label="Printer IP or Hostname">
                    <input
                      type="text"
                      value={hostInput}
                      onChange={(e) => setHostInput(e.target.value)}
                      placeholder="192.168.1.50"
                      className={monoInputCls}
                    />
                  </Field>
                </div>
                <Button variant="secondary" size="sm" onClick={runProbe} disabled={discovering || !hostInput.trim()}>
                  <Network className="h-3.5 w-3.5" />
                  {discovering ? 'Probing...' : 'Test Connection'}
                </Button>
              </div>
            ) : (
              <div className="flex flex-wrap items-end gap-2">
                <div className="flex-1 min-w-[200px]">
                  <Field label="IPv4 Subnet CIDR (max /24)">
                    <input
                      type="text"
                      value={cidrInput}
                      onChange={(e) => setCidrInput(e.target.value)}
                      placeholder="192.168.1.0/24"
                      className={monoInputCls}
                    />
                  </Field>
                </div>
                <Button variant="secondary" size="sm" onClick={runScan} disabled={discovering || !cidrInput.trim()}>
                  <Radar className="h-3.5 w-3.5" />
                  {discovering ? 'Scanning...' : 'Scan Network'}
                </Button>
              </div>
            )}

            {discoverNote ? <p className="text-xs text-[#475569]">{discoverNote}</p> : null}

            {discovered.length > 0 ? (
              <div className="overflow-hidden rounded border border-[#E2E8F0] bg-white divide-y divide-[#F1F5F9]">
                {discovered.map((item) => (
                  <div key={`${item.host}-${item.port}`} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
                    <div className="min-w-0">
                      <span className="font-mono font-semibold text-[#0F172A]">{item.suggestedUri}</span>
                      <span className="ml-2 text-[#64748B] tabular-nums">
                        {item.protocol.toUpperCase()} · port {item.port} · {item.latencyMs} ms
                      </span>
                    </div>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setDeviceUri(item.suggestedUri);
                        if (!queueName.trim()) {
                          setQueueName(`Printer-${item.host.replace(/[^A-Za-z0-9]/g, '-')}`);
                        }
                      }}
                    >
                      Select
                    </Button>
                  </div>
                ))}
              </div>
            ) : null}
          </div>

          <div className="space-y-4">
            <h3 className="text-xs font-semibold text-[#0F172A]">2. Queue Details &amp; Windows Driver</h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <Field label="Share / Queue Name" hint="No spaces recommended (e.g. HP-Floor2-Laser)">
                <input
                  type="text"
                  value={queueName}
                  onChange={(e) => setQueueName(e.target.value)}
                  placeholder="HP-Floor2-Laser"
                  className={monoInputCls}
                />
              </Field>
              <Field label="Device URI" hint="socket://, ipp://, ipps://, or lpd://">
                <input
                  type="text"
                  value={deviceUri}
                  onChange={(e) => setDeviceUri(e.target.value)}
                  placeholder="socket://192.168.1.50:9100"
                  className={monoInputCls}
                />
              </Field>
              <Field label="Description">
                <input
                  type="text"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="HP LaserJet Enterprise M507"
                  className={inputCls}
                />
              </Field>
              <Field label="Location">
                <input
                  type="text"
                  value={location}
                  onChange={(e) => setLocation(e.target.value)}
                  placeholder="Building A - Floor 2"
                  className={inputCls}
                />
              </Field>
              <Field label="Queue Mode" hint="Use Raw when Windows x64 drivers render jobs">
                <select value={mode} onChange={(e) => setMode(e.target.value as 'raw' | 'ppd')} className={inputCls}>
                  <option value="raw">Raw pass-through (Recommended for Windows)</option>
                  <option value="ppd">CUPS PPD / IPP filtering</option>
                </select>
              </Field>
              <Field label="Bind Windows x64 Driver (optional)">
                <select value={boundDriver} onChange={(e) => setBoundDriver(e.target.value)} className={inputCls}>
                  <option value="">Bind later in Drivers tab</option>
                  {drivers.map((d) => (
                    <option key={d.name} value={d.name}>
                      {d.name} ({d.version})
                    </option>
                  ))}
                </select>
              </Field>
            </div>

            <div className="flex flex-wrap items-center gap-6 pt-1">
              <ToggleSwitch checked={shared} onChange={setShared} label="Share via Samba / CUPS" />
              <ToggleSwitch checked={publishInAd} onChange={setPublishInAd} label="Publish in Active Directory" />
            </div>
          </div>
        </div>

        <div className="flex items-center justify-end gap-2 border-t border-[#E2E8F0] bg-[#F8FAFC] px-5 py-3">
          <Button variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </Button>
          <Button
            variant="primary"
            size="sm"
            onClick={handleSubmit}
            disabled={busy || !queueName.trim() || !deviceUri.trim()}
          >
            <Plus className="h-3.5 w-3.5" />
            {busy ? 'Creating...' : 'Create Print Queue'}
          </Button>
        </div>
      </div>
    </div>
  );
}

export function QueueDetailDrawer({
  queue,
  jobs,
  drivers,
  canManage,
  serverHostname,
  onClose,
  onRefresh,
  onNotify,
  onRequestDelete,
}: {
  queue: PrintQueue | null;
  jobs: PrintJob[];
  drivers: WindowsPrintDriver[];
  canManage: boolean;
  serverHostname: string;
  onClose: () => void;
  onRefresh: () => void;
  onNotify: (msg: string) => void;
  onRequestDelete: (q: PrintQueue) => void;
}) {
  const [description, setDescription] = useState('');
  const [location, setLocation] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [acceptingJobs, setAcceptingJobs] = useState(true);
  const [shared, setShared] = useState(true);
  const [publishInAd, setPublishInAd] = useState(true);
  const [driverChoice, setDriverChoice] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!queue) return;
    setDescription(queue.description);
    setLocation(queue.location);
    setEnabled(queue.enabled);
    setAcceptingJobs(queue.acceptingJobs);
    setShared(queue.shared);
    setPublishInAd(queue.publishInAd);
    setDriverChoice(queue.boundDriver || '');
    setError(null);
  }, [queue]);

  if (!queue) return null;

  const queueJobs = jobs.filter((j) => j.printer === queue.name);
  const uncPath = `\\\\${serverHostname}\\${queue.name}`;

  const saveChanges = async () => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/printing/printers/${encodeURIComponent(queue.name)}`, {
        method: 'PUT',
        body: JSON.stringify({ description, location, enabled, acceptingJobs, shared, publishInAd }),
      });
      if (driverChoice && driverChoice !== queue.boundDriver) {
        await apiFetch(`/api/printing/printers/${encodeURIComponent(queue.name)}/bind-driver`, {
          method: 'POST',
          body: JSON.stringify({ driverName: driverChoice }),
        });
      }
      onNotify(`Updated queue ${queue.name}.`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update queue.');
    } finally {
      setBusy(false);
    }
  };

  const sendTestPage = async () => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/printing/printers/${encodeURIComponent(queue.name)}/test-page`, { method: 'POST' });
      onNotify(`Queued test page on ${queue.name}.`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to queue test page.');
    } finally {
      setBusy(false);
    }
  };

  const cancelJob = async (jobId: string) => {
    try {
      await apiFetch(`/api/printing/jobs/${encodeURIComponent(jobId)}`, { method: 'DELETE' });
      onNotify(`Cancelled print job #${jobId}.`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to cancel print job.');
    }
  };

  return (
    <Drawer
      open={Boolean(queue)}
      title={queue.name}
      subtitle={uncPath}
      onClose={onClose}
      footer={
        canManage ? (
          <div className="flex items-center justify-between gap-2 w-full">
            <Button variant="danger" size="sm" onClick={() => onRequestDelete(queue)} disabled={busy}>
              <Trash2 className="h-3.5 w-3.5" />
              Delete Queue
            </Button>
            <div className="flex items-center gap-2">
              <Button variant="secondary" size="sm" onClick={sendTestPage} disabled={busy}>
                Send Test Page
              </Button>
              <Button variant="primary" size="sm" onClick={saveChanges} disabled={busy}>
                {busy ? 'Saving...' : 'Save Changes'}
              </Button>
            </div>
          </div>
        ) : undefined
      }
    >
      <div className="space-y-5 text-xs">
        {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}

        <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3 space-y-1.5">
          <div className="flex justify-between gap-2">
            <span className="text-[#64748B]">Windows UNC Path</span>
            <span className="font-mono font-medium text-[#0F172A]">{uncPath}</span>
          </div>
          <div className="flex justify-between gap-2">
            <span className="text-[#64748B]">Device URI</span>
            <span className="font-mono text-[#0F172A] break-all">{queue.deviceUri || '—'}</span>
          </div>
          <div className="flex justify-between gap-2">
            <span className="text-[#64748B]">State</span>
            <StatusText tone={queue.state === 'stopped' ? 'danger' : 'ok'}>
              {queue.state === 'stopped' ? 'Paused' : queue.state === 'printing' ? 'Printing' : 'Idle'}
            </StatusText>
          </div>
        </div>

        <div className="space-y-3">
          <Field label="Description">
            <input type="text" value={description} disabled={!canManage} onChange={(e) => setDescription(e.target.value)} className={inputCls} />
          </Field>
          <Field label="Location">
            <input type="text" value={location} disabled={!canManage} onChange={(e) => setLocation(e.target.value)} className={inputCls} />
          </Field>
          <Field label="Bound Windows x64 Driver">
            <select value={driverChoice} disabled={!canManage} onChange={(e) => setDriverChoice(e.target.value)} className={inputCls}>
              <option value="">None (unassigned)</option>
              {drivers.map((d) => (
                <option key={d.name} value={d.name}>
                  {d.name} ({d.version})
                </option>
              ))}
            </select>
          </Field>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 border-t border-[#E2E8F0] pt-3">
          <ToggleSwitch checked={enabled} disabled={!canManage} onChange={setEnabled} label="Queue enabled" />
          <ToggleSwitch checked={acceptingJobs} disabled={!canManage} onChange={setAcceptingJobs} label="Accepting jobs" />
          <ToggleSwitch checked={shared} disabled={!canManage} onChange={setShared} label="Shared over SMB" />
          <ToggleSwitch checked={publishInAd} disabled={!canManage} onChange={setPublishInAd} label="Published in AD" />
        </div>

        <div className="border-t border-[#E2E8F0] pt-4 space-y-2.5">
          <h3 className="text-xs font-semibold text-[#0F172A]">Active Print Jobs ({queueJobs.length})</h3>
          {queueJobs.length === 0 ? (
            <p className="text-[#64748B]">No pending print jobs in this queue.</p>
          ) : (
            <div className="rounded-md border border-[#E2E8F0] divide-y divide-[#F1F5F9]">
              {queueJobs.map((job) => (
                <div key={job.id} className="flex items-center justify-between gap-2 px-3 py-2">
                  <div className="min-w-0">
                    <p className="font-medium text-[#0F172A] truncate">
                      #{job.id} · {job.title}
                    </p>
                    <p className="text-[11px] text-[#64748B] tabular-nums">
                      {job.owner} · {formatBytes(job.sizeBytes)} · {job.status}
                    </p>
                  </div>
                  {canManage ? (
                    <button
                      type="button"
                      onClick={() => void cancelJob(job.id)}
                      className="text-[11px] font-medium text-[#B91C1C] hover:underline cursor-pointer"
                    >
                      Cancel
                    </button>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </Drawer>
  );
}

export function DriverInstallHelperModal({
  open,
  queues,
  serverHostname,
  stagedPackages,
  onClose,
  onChanged,
  onNotify,
}: {
  open: boolean;
  queues: PrintQueue[];
  serverHostname: string;
  stagedPackages: StagedDriverPackage[];
  onClose: () => void;
  onChanged: () => void;
  onNotify: (msg: string) => void;
}) {
  const [helperTab, setHelperTab] = useState<'upload' | 'windows'>('upload');
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [extraFiles, setExtraFiles] = useState<File[]>([]);
  const [uploading, setUploading] = useState(false);
  const [staged, setStaged] = useState<StagedDriverPackage | null>(null);
  const [selectedModelIdx, setSelectedModelIdx] = useState(0);
  const [manualModelName, setManualModelName] = useState('');
  const [bindQueue, setBindQueue] = useState('');
  const [registering, setRegistering] = useState(false);
  const [lastCmd, setLastCmd] = useState<string | null>(null);
  const [copiedPs, setCopiedPs] = useState(false);
  const [targetQueueForPs, setTargetQueueForPs] = useState('');
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setLastCmd(null);
    if (!staged && stagedPackages.length > 0) {
      setStaged(stagedPackages[0]);
    }
    if (!targetQueueForPs && queues.length > 0) {
      setTargetQueueForPs(queues[0].name);
    }
  }, [open, stagedPackages, queues]);

  if (!open) return null;

  const psScript = `# Run on a Windows 10/11 admin workstation with SePrintOperatorPrivilege
$PrintServer = "${serverHostname}"
$QueueName   = "${targetQueueForPs || 'HP-Floor2-Laser'}"

# 1. Verify connectivity to the Samba [print$] share
Test-Path "\\\\$PrintServer\\print$"

# 2. Launch Windows Print Management console to upload signed x64 drivers
#    Right-click Drivers -> Add Driver -> select x64 -> choose your vendor .inf
Start-Process printmanagement.msc

# 3. After uploading the driver, attach it to your CUPS queue:
# Set-Printer -ComputerName $PrintServer -Name $QueueName -DriverName "<Exact Driver Name>"

# 4. Or list installed drivers via PowerShell:
Get-PrinterDriver -ComputerName $PrintServer | Format-Table Name, PrinterEnvironment, MajorVersion`;

  const handleStageUpload = async () => {
    setUploading(true);
    setError(null);
    try {
      const payload: {
        zipBase64?: string;
        zipFilename?: string;
        files?: Array<{ filename: string; contentBase64: string }>;
      } = {};
      if (zipFile) {
        payload.zipBase64 = await fileToBase64(zipFile);
        payload.zipFilename = zipFile.name;
      }
      if (extraFiles.length > 0) {
        payload.files = await Promise.all(
          extraFiles.map(async (f) => ({ filename: f.name, contentBase64: await fileToBase64(f) }))
        );
      }
      const res = await apiFetch<{ package: StagedDriverPackage }>('/api/printing/drivers/stage', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setStaged(res.package);
      setSelectedModelIdx(0);
      setManualModelName(res.package.models[0]?.name || '');
      setZipFile(null);
      setExtraFiles([]);
      onNotify(`Staged ${res.package.fileCount} driver file(s) from ${res.package.infFile || 'upload'}.`);
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Driver package staging failed.');
    } finally {
      setUploading(false);
    }
  };

  const handleRegister = async () => {
    const model = staged?.models[selectedModelIdx];
    const modelName = (model?.name || manualModelName).trim();
    if (!modelName) {
      setError('Select a parsed driver model or enter the exact driver name.');
      return;
    }
    setRegistering(true);
    setError(null);
    try {
      const res = await apiFetch<{ command?: string }>('/api/printing/drivers/register', {
        method: 'POST',
        body: JSON.stringify({
          packageId: staged?.id || '',
          modelName,
          bindQueue: bindQueue || undefined,
          driverFile: model?.driverFile || '',
          configFile: model?.configFile || '',
          dataFile: model?.dataFile || '',
          helpFile: model?.helpFile || '',
          version: staged?.version || 'v3',
        }),
      });
      if (res.command) setLastCmd(res.command);
      onNotify(`Registered Windows driver "${modelName}" in [print$].`);
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Driver registration failed.');
    } finally {
      setRegistering(false);
    }
  };

  const copyScript = async () => {
    await navigator.clipboard.writeText(psScript);
    setCopiedPs(true);
    setTimeout(() => setCopiedPs(false), 1800);
  };

  const downloadPs1 = () => {
    const blob = new Blob([psScript], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `upload-samba-driver-${serverHostname}.ps1`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#0F172A]/40 p-4" role="dialog" aria-modal="true" aria-label="Install Windows Print Driver Helper">
      <div className="flex w-full max-w-4xl max-h-[90vh] flex-col rounded-lg border border-[#CBD5E1] bg-white shadow-xl overflow-hidden">
        <div className="flex items-center justify-between border-b border-[#E2E8F0] px-5 py-3.5">
          <div>
            <h2 className="text-base font-semibold text-[#0F172A]">Install Windows x64 Driver Helper</h2>
            <p className="text-xs text-[#64748B]">
              Stage driver files directly to [print$] or generate a native Windows Print Management helper.
            </p>
          </div>
          <Button variant="secondary" size="sm" onClick={onClose}>
            Close
          </Button>
        </div>

        <div className="flex items-center gap-1 border-b border-[#E2E8F0] bg-[#F8FAFC] px-5 py-2">
          <button
            type="button"
            onClick={() => setHelperTab('upload')}
            className={`px-3 py-1.5 text-xs font-medium rounded cursor-pointer ${
              helperTab === 'upload' ? 'bg-white text-[#0F172A] shadow-sm border border-[#E2E8F0]' : 'text-[#475569] hover:text-[#0F172A]'
            }`}
          >
            Upload &amp; Stage Package (.zip / .inf)
          </button>
          <button
            type="button"
            onClick={() => setHelperTab('windows')}
            className={`px-3 py-1.5 text-xs font-medium rounded cursor-pointer ${
              helperTab === 'windows' ? 'bg-white text-[#0F172A] shadow-sm border border-[#E2E8F0]' : 'text-[#475569] hover:text-[#0F172A]'
            }`}
          >
            Windows Print Management Helper (.ps1)
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
          {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}

          {helperTab === 'upload' ? (
            <>
              <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-4 space-y-3">
                <p className="text-[#334155]">
                  Upload an unpacked Windows x64 driver archive (<strong>.zip</strong>) or individual files (<strong>.inf</strong>, <strong>.cat</strong>, <strong>.dll</strong>, <strong>.gpd</strong>, <strong>.ppd</strong>). Executable installers (<code>.exe</code>) are safely skipped—extract them on Windows first.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <Field label="Driver ZIP Archive (max 30 MB)">
                    <input
                      type="file"
                      accept=".zip"
                      onChange={(e) => setZipFile(e.target.files?.[0] || null)}
                      className="block w-full text-xs text-[#334155] file:mr-3 file:rounded file:border file:border-[#CBD5E1] file:bg-white file:px-2.5 file:py-1 file:text-xs file:font-medium file:text-[#0F172A] hover:file:bg-[#F1F5F9]"
                    />
                  </Field>
                  <Field label="Or Individual Driver Files (.inf, .dll, .gpd)">
                    <input
                      type="file"
                      multiple
                      accept=".inf,.cat,.dll,.gpd,.ppd,.ini,.dat,.icm,.icc,.xml,.chm,.hlp,.bud,.bin,.cfg,.drv"
                      onChange={(e) => setExtraFiles(Array.from(e.target.files || []))}
                      className="block w-full text-xs text-[#334155] file:mr-3 file:rounded file:border file:border-[#CBD5E1] file:bg-white file:px-2.5 file:py-1 file:text-xs file:font-medium file:text-[#0F172A] hover:file:bg-[#F1F5F9]"
                    />
                  </Field>
                </div>
                <div className="flex items-center justify-end">
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={handleStageUpload}
                    disabled={uploading || (!zipFile && extraFiles.length === 0)}
                  >
                    <Upload className="h-3.5 w-3.5" />
                    {uploading ? 'Parsing & Staging...' : 'Upload & Parse Driver'}
                  </Button>
                </div>
              </div>

              {staged ? (
                <div className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] pb-2.5">
                    <div>
                      <p className="font-semibold text-[#0F172A]">
                        Staged Package: <span className="font-mono">{staged.infFile || staged.id}</span>
                      </p>
                      <p className="text-[11px] text-[#64748B] tabular-nums">
                        {staged.manufacturer} · {staged.architecture} · {staged.version} · {staged.fileCount} files ({formatBytes(staged.totalBytes)})
                      </p>
                    </div>
                  </div>

                  {staged.warnings.length > 0 ? (
                    <NoticeBanner tone="warning">{staged.warnings.join(' ')}</NoticeBanner>
                  ) : null}

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    {staged.models.length > 0 ? (
                      <Field label="Parsed Driver Model from .inf">
                        <select
                          value={selectedModelIdx}
                          onChange={(e) => {
                            const idx = Number(e.target.value);
                            setSelectedModelIdx(idx);
                            setManualModelName(staged.models[idx]?.name || '');
                          }}
                          className={inputCls}
                        >
                          {staged.models.map((m, i) => (
                            <option key={`${m.name}-${i}`} value={i}>
                              {m.name}
                            </option>
                          ))}
                        </select>
                      </Field>
                    ) : (
                      <Field label="Driver Model Name">
                        <input
                          type="text"
                          value={manualModelName}
                          onChange={(e) => setManualModelName(e.target.value)}
                          placeholder="HP Universal Printing PCL 6"
                          className={inputCls}
                        />
                      </Field>
                    )}

                    <Field label="Automatically Bind to Queue (optional)">
                      <select value={bindQueue} onChange={(e) => setBindQueue(e.target.value)} className={inputCls}>
                        <option value="">Register driver only</option>
                        {queues.map((q) => (
                          <option key={q.name} value={q.name}>
                            {q.name}
                          </option>
                        ))}
                      </select>
                    </Field>
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-1">
                    <span className="text-[11px] text-[#64748B]">
                      Copies files to <code>[print$]/x64/{staged.version === 'v4' ? '4' : '3'}</code> and runs <code>rpcclient adddriver</code>.
                    </span>
                    <Button variant="primary" size="sm" onClick={handleRegister} disabled={registering}>
                      {registering ? 'Registering...' : 'Register in Samba [print$]'}
                    </Button>
                  </div>
                </div>
              ) : null}

              {lastCmd ? <CommandPreview command={lastCmd} label="Executed registration command" /> : null}
            </>
          ) : (
            <div className="space-y-4">
              <NoticeBanner tone="info">
                Use Windows <strong>Print Management</strong> (<code>printmanagement.msc</code>) whenever uploading signed <strong>v4</strong>, package-aware, or complex vendor drivers. Windows natively writes all driver registry metadata into Samba&apos;s <code>[print$]</code> share while preserving digital signatures.
              </NoticeBanner>

              <Field label="Target Queue Name (pre-fills script)">
                <select value={targetQueueForPs} onChange={(e) => setTargetQueueForPs(e.target.value)} className={`${inputCls} max-w-xs`}>
                  {queues.map((q) => (
                    <option key={q.name} value={q.name}>
                      {q.name}
                    </option>
                  ))}
                  {queues.length === 0 ? <option value="Printer-Name">Printer-Name</option> : null}
                </select>
              </Field>

              <div className="rounded-md border border-[#E2E8F0] bg-[#0F172A] text-[#E2E8F0] overflow-hidden">
                <div className="flex items-center justify-between border-b border-[#1E293B] px-3 py-2 text-[11px]">
                  <span className="font-mono text-[#94A3B8]">upload-samba-driver-{serverHostname}.ps1</span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void copyScript()}
                      className="inline-flex items-center gap-1 text-[#CBD5E1] hover:text-white cursor-pointer"
                    >
                      {copiedPs ? <Check className="h-3.5 w-3.5 text-[#4ADE80]" /> : <Copy className="h-3.5 w-3.5" />}
                      {copiedPs ? 'Copied' : 'Copy'}
                    </button>
                    <button
                      type="button"
                      onClick={downloadPs1}
                      className="inline-flex items-center gap-1 text-[#CBD5E1] hover:text-white cursor-pointer"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Download .ps1
                    </button>
                  </div>
                </div>
                <pre className="p-3.5 font-mono text-[11px] leading-relaxed overflow-x-auto">{psScript}</pre>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
