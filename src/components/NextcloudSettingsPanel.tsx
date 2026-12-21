import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import type {
  NextcloudMountOptions,
  NextcloudServer,
  NextcloudSetupBundle,
} from '../types.ts';
import { apiFetch, formatRelativeTime } from '../api.ts';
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

const DEFAULT_OPTIONS: NextcloudMountOptions = {
  enableSharing: false,
  filesystemCheckChanges: 1,
  encrypt: false,
  previews: true,
};

export function NextcloudSettingsPanel({
  onServersChanged,
  onOpenNextcloudView,
  onNotify,
}: {
  onServersChanged?: (servers: NextcloudServer[]) => void;
  onOpenNextcloudView?: () => void;
  onNotify: (msg: string) => void;
}) {
  const [servers, setServers] = useState<NextcloudServer[]>([]);
  const [canManage, setCanManage] = useState(false);
  const [defaultDomainHint, setDefaultDomainHint] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Add / Edit modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [sshHost, setSshHost] = useState('');
  const [sshPort, setSshPort] = useState('22');
  const [sshUser, setSshUser] = useState('samba-nc-sync');
  const [containerName, setContainerName] = useState('nextcloud-aio-nextcloud');
  const [defaultDomain, setDefaultDomain] = useState('');
  const [defaultOptions, setDefaultOptions] = useState<NextcloudMountOptions>({ ...DEFAULT_OPTIONS });
  const [saving, setSaving] = useState(false);

  // Setup Commands drawer state
  const [setupOpen, setSetupOpen] = useState(false);
  const [setupLoading, setSetupLoading] = useState(false);
  const [setupBundle, setSetupBundle] = useState<NextcloudSetupBundle | null>(null);
  const [setupViewMode, setSetupViewMode] = useState<'all' | 'steps'>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [rotatingKey, setRotatingKey] = useState(false);
  const [confirmRotateOpen, setConfirmRotateOpen] = useState(false);

  // Test & delete states
  const [testingId, setTestingId] = useState<string | null>(null);
  const [setupTestResult, setSetupTestResult] = useState<{ ok: boolean; message: string } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<NextcloudServer | null>(null);

  const onServersChangedRef = useRef(onServersChanged);
  useEffect(() => {
    onServersChangedRef.current = onServersChanged;
  }, [onServersChanged]);

  const mountedRef = useRef(true);
  const hasLoadedOnceRef = useRef(false);
  const inFlightRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadServers = useCallback(async (showSkeleton = false) => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    if (showSkeleton && !hasLoadedOnceRef.current) {
      setLoading(true);
    }
    try {
      const data = await apiFetch<{
        servers: NextcloudServer[];
        canManage: boolean;
        defaultDomain: string;
      }>('/api/nextcloud/servers');
      if (!mountedRef.current) return;
      hasLoadedOnceRef.current = true;
      setServers(data.servers);
      setCanManage(data.canManage);
      setDefaultDomainHint(data.defaultDomain || '');
      onServersChangedRef.current?.(data.servers);
    } catch (err) {
      if (!mountedRef.current) return;
      setError(err instanceof Error ? err.message : 'Unable to load Nextcloud servers.');
    } finally {
      inFlightRef.current = false;
      if (mountedRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadServers(true);
  }, [loadServers]);

  const copyText = async (text: string, id: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => {
        setCopiedId((prev) => (prev === id ? null : prev));
      }, 2000);
    } catch {
      setError('Clipboard copy was blocked by the browser. Select the command text manually to copy.');
    }
  };

  const downloadSetupScript = (bundle: NextcloudSetupBundle) => {
    const blob = new Blob([bundle.allInOneScript], { type: 'text/x-shellscript;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = bundle.scriptFilename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    onNotify(`Downloaded ${bundle.scriptFilename}.`);
  };

  const openAddModal = () => {
    setEditingId(null);
    setName('');
    setSshHost('');
    setSshPort('22');
    setSshUser('samba-nc-sync');
    setContainerName('nextcloud-aio-nextcloud');
    setDefaultDomain(defaultDomainHint);
    setDefaultOptions({ ...DEFAULT_OPTIONS });
    setError(null);
    setModalOpen(true);
  };

  const openEditModal = (srv: NextcloudServer) => {
    setEditingId(srv.id);
    setName(srv.name);
    setSshHost(srv.sshHost);
    setSshPort(String(srv.sshPort));
    setSshUser(srv.sshUser);
    setContainerName(srv.containerName);
    setDefaultDomain(srv.defaultDomain);
    setDefaultOptions({ ...srv.defaultOptions });
    setError(null);
    setModalOpen(true);
  };

  const openSetupDrawer = async (srv: NextcloudServer, preloaded?: NextcloudSetupBundle) => {
    setSetupOpen(true);
    setSetupTestResult(null);
    setSetupViewMode('all');
    if (preloaded) {
      setSetupBundle(preloaded);
      setSetupLoading(false);
      return;
    }
    setSetupLoading(true);
    setSetupBundle(null);
    try {
      const bundle = await apiFetch<NextcloudSetupBundle>(
        `/api/nextcloud/servers/${encodeURIComponent(srv.id)}/setup`
      );
      setSetupBundle(bundle);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate Nextcloud host setup commands.');
      setSetupOpen(false);
    } finally {
      setSetupLoading(false);
    }
  };

  const handleSaveServer = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSaving(true);
    try {
      const payload = {
        name: name.trim(),
        sshHost: sshHost.trim(),
        sshPort: Number(sshPort),
        sshUser: sshUser.trim() || 'samba-nc-sync',
        containerName: containerName.trim() || 'nextcloud-aio-nextcloud',
        defaultDomain: defaultDomain.trim(),
        defaultOptions,
      };
      if (editingId) {
        const res = await apiFetch<{ server: NextcloudServer; setup: NextcloudSetupBundle }>(
          `/api/nextcloud/servers/${encodeURIComponent(editingId)}`,
          {
            method: 'PUT',
            body: JSON.stringify(payload),
          }
        );
        setModalOpen(false);
        onNotify(`Updated Nextcloud server ${res.server.name}.`);
        await loadServers();
        await openSetupDrawer(res.server, res.setup);
      } else {
        const res = await apiFetch<{ server: NextcloudServer; setup: NextcloudSetupBundle }>(
          '/api/nextcloud/servers',
          {
            method: 'POST',
            body: JSON.stringify(payload),
          }
        );
        setModalOpen(false);
        onNotify(`Added Nextcloud server ${res.server.name} and generated SSH setup commands.`);
        await loadServers();
        await openSetupDrawer(res.server, res.setup);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save Nextcloud server.');
    } finally {
      setSaving(false);
    }
  };

  const handleTestConnection = async (serverId: string, showInSetupDrawer = false) => {
    setError(null);
    if (showInSetupDrawer) setSetupTestResult(null);
    setTestingId(serverId);
    try {
      const res = await apiFetch<{
        ok: boolean;
        message: string;
        mountCount: number | null;
        server: NextcloudServer;
      }>(`/api/nextcloud/servers/${encodeURIComponent(serverId)}/test`, {
        method: 'POST',
      });
      if (showInSetupDrawer) {
        setSetupTestResult({ ok: res.ok, message: res.message });
      }
      if (res.ok) {
        onNotify(`${res.server.name}: ${res.message}`);
      } else if (!showInSetupDrawer) {
        setError(`${res.server.name}: ${res.message}`);
      }
      await loadServers();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'SSH connection test failed.';
      if (showInSetupDrawer) {
        setSetupTestResult({ ok: false, message: msg });
      } else {
        setError(msg);
      }
    } finally {
      setTestingId(null);
    }
  };

  const handleRotateKey = async () => {
    if (!setupBundle) return;
    setConfirmRotateOpen(false);
    setRotatingKey(true);
    setSetupTestResult(null);
    try {
      const res = await apiFetch<{ server: NextcloudServer; setup: NextcloudSetupBundle }>(
        `/api/nextcloud/servers/${encodeURIComponent(setupBundle.serverId)}/rotate-key`,
        { method: 'POST' }
      );
      setSetupBundle(res.setup);
      onNotify(`Rotated SSH key for ${res.server.name}. Re-run the updated commands on the Nextcloud host.`);
      await loadServers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to rotate SSH key.');
    } finally {
      setRotatingKey(false);
    }
  };

  const handleDeleteServer = async () => {
    if (!deleteTarget) return;
    const target = deleteTarget;
    setDeleteTarget(null);
    setError(null);
    try {
      await apiFetch(`/api/nextcloud/servers/${encodeURIComponent(target.id)}`, {
        method: 'DELETE',
      });
      if (setupBundle?.serverId === target.id) {
        setSetupOpen(false);
        setSetupBundle(null);
      }
      onNotify(`Removed Nextcloud server ${target.name}.`);
      await loadServers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove Nextcloud server.');
    }
  };

  return (
    <div className="space-y-4">
      {error ? (
        <NoticeBanner tone="error" onDismiss={() => setError(null)}>
          {error}
        </NoticeBanner>
      ) : null}

      <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
          <div>
            <h2 className="text-sm font-semibold text-[#0F172A]">Nextcloud AIO Servers</h2>
            <p className="mt-0.5 text-xs text-[#64748B]">
              Connect remote Nextcloud AIO Docker hosts over restricted key-only SSH to synchronize Samba shares into Nextcloud External Storage.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {servers.length > 0 && onOpenNextcloudView ? (
              <Button variant="secondary" size="sm" onClick={onOpenNextcloudView}>
                <ExternalLink className="h-3.5 w-3.5" />
                Open Nextcloud Sync
              </Button>
            ) : null}
            {canManage ? (
              <Button variant="primary" size="sm" onClick={openAddModal}>
                <Plus className="h-3.5 w-3.5" />
                Add Nextcloud Server
              </Button>
            ) : null}
          </div>
        </div>

        {loading ? (
          <div className="p-6 space-y-3">
            {[0, 1].map((i) => (
              <div key={i} className="h-10 rounded bg-[#F1F5F9] animate-pulse" />
            ))}
          </div>
        ) : servers.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No Nextcloud servers configured"
              description="Add a Nextcloud AIO host to automatically generate the SSH user, restricted occ wrapper, sudoers rule, and authorized_keys commands, and unlock the Nextcloud share sync page."
              action={
                canManage ? (
                  <Button variant="primary" size="sm" onClick={openAddModal}>
                    <Plus className="h-3.5 w-3.5" />
                    Add Nextcloud Server
                  </Button>
                ) : undefined
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                <tr>
                  <th className="px-5 py-3">Server</th>
                  <th className="px-5 py-3">SSH Endpoint</th>
                  <th className="px-5 py-3">Docker Container</th>
                  <th className="px-5 py-3">SMB Domain</th>
                  <th className="px-5 py-3">Status</th>
                  <th className="px-5 py-3">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] text-sm">
                {servers.map((srv) => (
                  <tr key={srv.id} className="hover:bg-[#F9FAFB]">
                    <td className="px-5 py-3">
                      <p className="font-medium text-[#0F172A]">{srv.name}</p>
                      <p className="mt-0.5 font-mono text-[11px] text-[#64748B] truncate max-w-[240px]" title={srv.sshKeyFingerprint}>
                        {srv.sshKeyFingerprint}
                      </p>
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-[#334155] whitespace-nowrap">
                      {srv.sshUser}@{srv.sshHost}:{srv.sshPort}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-[#475569] whitespace-nowrap">
                      {srv.containerName}
                    </td>
                    <td className="px-5 py-3 font-mono text-xs text-[#475569] whitespace-nowrap">
                      {srv.defaultDomain || '—'}
                    </td>
                    <td className="px-5 py-3 text-xs">
                      {srv.lastTestOk === true ? (
                        <div>
                          <StatusText tone="ok">Connected</StatusText>
                          <p className="mt-0.5 text-[11px] text-[#64748B] tabular-nums">
                            {srv.lastMountCount ?? 0} mount{srv.lastMountCount === 1 ? '' : 's'} · {formatRelativeTime(srv.lastTestedAt)}
                          </p>
                        </div>
                      ) : srv.lastTestOk === false ? (
                        <div>
                          <StatusText tone="danger">Connection failed</StatusText>
                          {srv.lastTestMessage ? (
                            <p className="mt-0.5 text-[11px] text-[#B91C1C] max-w-[220px] truncate" title={srv.lastTestMessage}>
                              {srv.lastTestMessage}
                            </p>
                          ) : null}
                        </div>
                      ) : (
                        <div>
                          <StatusText tone="neutral">Setup pending</StatusText>
                          <p className="mt-0.5 text-[11px] text-[#64748B]">Run setup commands &amp; test</p>
                        </div>
                      )}
                    </td>
                    <td className="px-5 py-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {canManage ? (
                          <Button
                            variant="primary"
                            size="sm"
                            onClick={() => void openSetupDrawer(srv)}
                          >
                            <Terminal className="h-3.5 w-3.5" />
                            Setup Commands
                          </Button>
                        ) : null}
                        {canManage ? (
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={testingId === srv.id}
                            onClick={() => void handleTestConnection(srv.id, false)}
                          >
                            <RefreshCw className={`h-3.5 w-3.5 ${testingId === srv.id ? 'animate-spin' : ''}`} />
                            {testingId === srv.id ? 'Testing...' : 'Test'}
                          </Button>
                        ) : null}
                        {canManage ? (
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => openEditModal(srv)}
                            aria-label={`Edit ${srv.name}`}
                          >
                            <Pencil className="h-3.5 w-3.5" />
                            Edit
                          </Button>
                        ) : null}
                        {canManage ? (
                          <Button
                            variant="danger"
                            size="sm"
                            onClick={() => setDeleteTarget(srv)}
                            aria-label={`Remove ${srv.name}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Add / Edit Nextcloud Server Modal */}
      {modalOpen ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-[#0F172A]/30" onClick={() => setModalOpen(false)} aria-hidden="true" />
          <div
            role="dialog"
            aria-modal="true"
            aria-label={editingId ? 'Edit Nextcloud Server' : 'Add Nextcloud Server'}
            className="relative z-10 w-full max-w-lg rounded-lg border border-[#E2E8F0] bg-white shadow-xl overflow-hidden max-h-[90vh] flex flex-col"
          >
            <div className="flex items-center justify-between gap-4 border-b border-[#E2E8F0] px-6 py-4">
              <div>
                <h2 className="text-base font-semibold text-[#0F172A]">
                  {editingId ? 'Edit Nextcloud Server' : 'Add Nextcloud AIO Server'}
                </h2>
                <p className="mt-0.5 text-xs text-[#64748B]">
                  After saving, the console generates the complete SSH setup commands to run on the Nextcloud host.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="rounded-md p-1 text-[#64748B] hover:bg-[#F1F5F9] hover:text-[#0F172A] cursor-pointer"
                aria-label="Close modal"
              >
                <X className="h-4.5 w-4.5" />
              </button>
            </div>

            <form onSubmit={handleSaveServer} className="overflow-y-auto p-6 space-y-4">
              <Field label="Display Name" required>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g., Nextcloud Production"
                  className={inputCls}
                  required
                />
              </Field>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="sm:col-span-2">
                  <Field label="Nextcloud Host IP or Hostname" required>
                    <input
                      type="text"
                      value={sshHost}
                      onChange={(e) => setSshHost(e.target.value)}
                      placeholder="10.20.0.25 or cloud.madison.local"
                      className={monoInputCls}
                      required
                    />
                  </Field>
                </div>
                <div>
                  <Field label="SSH Port" required>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      value={sshPort}
                      onChange={(e) => setSshPort(e.target.value)}
                      className={monoInputCls}
                      required
                    />
                  </Field>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Field
                  label="Dedicated SSH Username"
                  hint="Created by the generated setup commands (lowercase, no spaces)"
                  required
                >
                  <input
                    type="text"
                    value={sshUser}
                    onChange={(e) => setSshUser(e.target.value)}
                    placeholder="samba-nc-sync"
                    className={monoInputCls}
                    required
                  />
                </Field>
                <Field
                  label="Nextcloud Docker Container"
                  hint="Standard AIO container is nextcloud-aio-nextcloud"
                  required
                >
                  <input
                    type="text"
                    value={containerName}
                    onChange={(e) => setContainerName(e.target.value)}
                    placeholder="nextcloud-aio-nextcloud"
                    className={monoInputCls}
                    required
                  />
                </Field>
              </div>

              <Field
                label="Default SMB Domain / Workgroup"
                hint="Passed to occ files_external:create -c domain=..."
              >
                <input
                  type="text"
                  value={defaultDomain}
                  onChange={(e) => setDefaultDomain(e.target.value)}
                  placeholder="e.g., madison"
                  className={monoInputCls}
                />
              </Field>

              <div className="border-t border-[#E2E8F0] pt-4 space-y-3">
                <p className="text-xs font-semibold text-[#0F172A]">Default External Mount Options</p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs text-[#334155]">
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={defaultOptions.enableSharing}
                      onChange={(e) =>
                        setDefaultOptions({ ...defaultOptions, enableSharing: e.target.checked })
                      }
                      className="rounded border-[#CBD5E1] accent-[#0066CC]"
                    />
                    Enable sharing (`enable_sharing`)
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={defaultOptions.encrypt}
                      onChange={(e) =>
                        setDefaultOptions({ ...defaultOptions, encrypt: e.target.checked })
                      }
                      className="rounded border-[#CBD5E1] accent-[#0066CC]"
                    />
                    Encrypt (`encrypt`)
                  </label>
                  <label className="flex items-center gap-2 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={defaultOptions.previews}
                      onChange={(e) =>
                        setDefaultOptions({ ...defaultOptions, previews: e.target.checked })
                      }
                      className="rounded border-[#CBD5E1] accent-[#0066CC]"
                    />
                    Enable previews (`previews`)
                  </label>
                </div>
                <Field label="Check for Changes (`filesystem_check_changes`)">
                  <select
                    value={String(defaultOptions.filesystemCheckChanges)}
                    onChange={(e) => {
                      const val = Number(e.target.value);
                      setDefaultOptions({
                        ...defaultOptions,
                        filesystemCheckChanges: val === 0 || val === 2 ? val : 1,
                      });
                    }}
                    className={inputCls}
                  >
                    <option value="0">0 — Never</option>
                    <option value="1">1 — Once every direct access (Recommended)</option>
                    <option value="2">2 — Every time the filesystem is used</option>
                  </select>
                </Field>
              </div>

              <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#E2E8F0]">
                <Button type="button" variant="secondary" onClick={() => setModalOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" variant="primary" disabled={saving}>
                  {saving
                    ? 'Saving...'
                    : editingId
                      ? 'Save & View Setup Commands'
                      : 'Add Server & Generate Setup Commands'}
                </Button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {/* Nextcloud Host Setup Commands Drawer */}
      <Drawer
        open={setupOpen}
        onClose={() => setSetupOpen(false)}
        title={setupBundle ? `Nextcloud Host Setup — ${setupBundle.serverName}` : 'Nextcloud Host Setup Commands'}
        subtitle={
          setupBundle
            ? `Run these commands on ${setupBundle.sshHost} to create the SSH user, restricted occ wrapper, permissions, and key restrictions.`
            : undefined
        }
        widthClass="max-w-3xl"
        footer={
          setupBundle ? (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Button
                variant="secondary"
                size="sm"
                disabled={rotatingKey}
                onClick={() => setConfirmRotateOpen(true)}
              >
                <KeyRound className="h-3.5 w-3.5" />
                {rotatingKey ? 'Rotating...' : 'Rotate SSH Key'}
              </Button>
              <div className="flex items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={testingId === setupBundle.serverId}
                  onClick={() => void handleTestConnection(setupBundle.serverId, true)}
                >
                  <RefreshCw
                    className={`h-3.5 w-3.5 ${testingId === setupBundle.serverId ? 'animate-spin' : ''}`}
                  />
                  {testingId === setupBundle.serverId ? 'Testing SSH...' : 'Test Connection'}
                </Button>
                <Button variant="primary" size="sm" onClick={() => setSetupOpen(false)}>
                  Done
                </Button>
              </div>
            </div>
          ) : undefined
        }
      >
        {setupLoading ? (
          <div className="space-y-3">
            <div className="h-14 rounded bg-[#F1F5F9] animate-pulse" />
            <div className="h-64 rounded bg-[#F1F5F9] animate-pulse" />
          </div>
        ) : setupBundle ? (
          <div className="space-y-5">
            {setupTestResult ? (
              <NoticeBanner
                tone={setupTestResult.ok ? 'success' : 'error'}
                title={setupTestResult.ok ? 'SSH connection verified' : 'SSH connection failed'}
                onDismiss={() => setSetupTestResult(null)}
              >
                {setupTestResult.message}
              </NoticeBanner>
            ) : null}

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-3.5 text-xs">
              <div>
                <p className="text-[#64748B]">SSH Target</p>
                <p className="mt-0.5 font-mono text-[#0F172A] break-all">
                  {setupBundle.sshUser}@{setupBundle.sshHost}:{setupBundle.sshPort}
                </p>
              </div>
              <div>
                <p className="text-[#64748B]">Docker Container</p>
                <p className="mt-0.5 font-mono text-[#0F172A] break-all">{setupBundle.containerName}</p>
              </div>
              <div>
                <p className="text-[#64748B]">SSH Key Fingerprint</p>
                <p className="mt-0.5 font-mono text-[#0F172A] truncate" title={setupBundle.sshKeyFingerprint}>
                  {setupBundle.sshKeyFingerprint}
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex items-center gap-1 rounded-md bg-[#F1F5F9] p-1">
                <button
                  type="button"
                  onClick={() => setSetupViewMode('all')}
                  className={`rounded px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                    setupViewMode === 'all'
                      ? 'bg-white text-[#0F172A] shadow-xs'
                      : 'text-[#64748B] hover:text-[#0F172A]'
                  }`}
                >
                  All-in-One Script
                </button>
                <button
                  type="button"
                  onClick={() => setSetupViewMode('steps')}
                  className={`rounded px-3 py-1.5 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                    setupViewMode === 'steps'
                      ? 'bg-white text-[#0F172A] shadow-xs'
                      : 'text-[#64748B] hover:text-[#0F172A]'
                  }`}
                >
                  Step-by-Step ({setupBundle.steps.length})
                </button>
              </div>

              <div className="flex items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void copyText(setupBundle.allInOneScript, 'all-script')}
                >
                  {copiedId === 'all-script' ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-[#15803D]" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      Copy All Commands
                    </>
                  )}
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => downloadSetupScript(setupBundle)}
                >
                  <Download className="h-3.5 w-3.5" />
                  Download .sh
                </Button>
              </div>
            </div>

            {setupViewMode === 'all' ? (
              <div className="space-y-2">
                <p className="text-xs text-[#64748B]">
                  Paste this script into a root or sudo-enabled terminal on{' '}
                  <span className="font-mono text-[#0F172A]">{setupBundle.sshHost}</span> (or download and run{' '}
                  <span className="font-mono text-[#0F172A]">sudo bash {setupBundle.scriptFilename}</span>). Safe to re-run anytime.
                </p>
                <pre className="max-h-[420px] overflow-auto rounded-md border border-[#E2E8F0] bg-[#0F172A] p-4 font-mono text-[11px] leading-relaxed text-[#E2E8F0] whitespace-pre">
                  {setupBundle.allInOneScript}
                </pre>
              </div>
            ) : (
              <div className="space-y-4">
                {setupBundle.steps.map((step) => (
                  <div key={step.id} className="rounded-md border border-[#E2E8F0] bg-white overflow-hidden">
                    <div className="flex items-start justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-4 py-2.5">
                      <div className="min-w-0">
                        <p className="text-xs font-semibold text-[#0F172A]">{step.title}</p>
                        <p className="mt-0.5 text-[11px] text-[#64748B]">{step.description}</p>
                      </div>
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => void copyText(step.command, step.id)}
                      >
                        {copiedId === step.id ? (
                          <>
                            <Check className="h-3.5 w-3.5 text-[#15803D]" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3.5 w-3.5" />
                            Copy
                          </>
                        )}
                      </Button>
                    </div>
                    <pre className="max-h-60 overflow-auto bg-[#0F172A] p-3.5 font-mono text-[11px] leading-relaxed text-[#E2E8F0] whitespace-pre">
                      {step.command}
                    </pre>
                  </div>
                ))}
              </div>
            )}
          </div>
        ) : null}
      </Drawer>

      <ConfirmModal
        open={confirmRotateOpen}
        title="Rotate SSH Key Pair?"
        description="Generating a new Ed25519 key pair will invalidate the previous key. You will need to re-run the updated setup commands on the Nextcloud host before syncing again."
        confirmLabel="Rotate Key"
        onConfirm={() => void handleRotateKey()}
        onCancel={() => setConfirmRotateOpen(false)}
      />

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title={`Remove Nextcloud server "${deleteTarget?.name || ''}"?`}
        description="This removes the server connection, saved share sync overrides, and local SSH keys from this console. Existing external mounts inside Nextcloud will NOT be deleted."
        confirmLabel="Remove Server"
        onConfirm={() => void handleDeleteServer()}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
