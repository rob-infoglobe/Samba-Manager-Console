import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Eye,
  KeyRound,
  Pencil,
  Play,
  Plus,
  Radio,
  RefreshCw,
  RotateCw,
  ShieldCheck,
  Square,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import type {
  AuthUser,
  RadiusClient,
  RadiusConfigPreview,
  RadiusReadinessCheck,
  RadiusSettings,
  RadiusStatusReport,
  RadiusTestResult,
  SystemStatus,
} from '../types.ts';
import { apiFetch } from '../api.ts';
import { RadiusClientModal } from './RadiusClientModal.tsx';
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
  ToggleSwitch,
} from './UiPrimitives.tsx';

type RadiusTab = 'setup' | 'clients' | 'policy' | 'test';

const VENDOR_LABELS: Record<RadiusClient['vendor'], string> = {
  mikrotik: 'MikroTik RouterOS',
  ubiquiti: 'Ubiquiti UniFi',
  cisco: 'Cisco / Meraki',
  pfsense: 'pfSense / OPNsense',
  generic: 'Generic RADIUS',
};

const PURPOSE_LABELS: Record<RadiusClient['purpose'], string> = {
  both: 'VPN & Wi-Fi',
  vpn: 'VPN',
  wifi: 'Wi-Fi (802.1X)',
};

export function RadiusView({
  status,
  user,
  onNotify,
}: {
  status: SystemStatus;
  user: AuthUser;
  onNotify: (msg: string) => void;
}) {
  const canManage = user.role === 'root' || user.capabilities.manageDomain || user.capabilities.editConfig;
  const [tab, setTab] = useState<RadiusTab>('setup');
  const [report, setReport] = useState<RadiusStatusReport | null>(null);
  const [clients, setClients] = useState<RadiusClient[]>([]);
  const [preview, setPreview] = useState<RadiusConfigPreview | null>(null);
  const [settingsDraft, setSettingsDraft] = useState<RadiusSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Client modals
  const [clientModalOpen, setClientModalOpen] = useState(false);
  const [editingClient, setEditingClient] = useState<RadiusClient | null>(null);
  const [deletingClient, setDeletingClient] = useState<RadiusClient | null>(null);

  // MikroTik RouterOS snippet modal
  const [snippetClient, setSnippetClient] = useState<RadiusClient | null>(null);
  const [snippetDcIp, setSnippetDcIp] = useState(status.targetDc || '10.20.0.10');
  const [snippetIncludeSecret, setSnippetIncludeSecret] = useState(false);
  const [snippetText, setSnippetText] = useState('');
  const [snippetBusy, setSnippetBusy] = useState(false);

  // Test auth form
  const [testUser, setTestUser] = useState('');
  const [testPassword, setTestPassword] = useState('');
  const [testMethod, setTestMethod] = useState<'mschapv2' | 'pap'>('mschapv2');
  const [testResult, setTestResult] = useState<RadiusTestResult | null>(null);
  const [testingAuth, setTestingAuth] = useState(false);

  const loadAll = useCallback(async () => {
    setError(null);
    try {
      const [statusRes, clientsRes] = await Promise.all([
        apiFetch<RadiusStatusReport>('/api/radius/status'),
        apiFetch<{ clients: RadiusClient[] }>('/api/radius/clients'),
      ]);
      setReport(statusRes);
      setSettingsDraft((prev) => prev || statusRes.settings);
      setClients(clientsRes.clients);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load RADIUS server status.');
    } finally {
      setLoading(false);
    }
  }, []);

  const loadPreview = useCallback(async () => {
    try {
      const data = await apiFetch<RadiusConfigPreview>('/api/radius/config/preview');
      setPreview(data);
    } catch {
      // ignore preview fetch errors when tab inactive
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (tab === 'test') {
      void loadPreview();
    }
  }, [tab, loadPreview]);

  const runFixAction = async (action: NonNullable<RadiusReadinessCheck['fixAction']>) => {
    setBusyAction(action);
    setError(null);
    try {
      if (action === 'install_packages') {
        const res = await apiFetch<{ report: RadiusStatusReport }>('/api/radius/packages/install', {
          method: 'POST',
        });
        setReport(res.report);
        onNotify('FreeRADIUS and winbind packages installed.');
      } else if (action === 'fix_group') {
        const res = await apiFetch<{ report: RadiusStatusReport }>('/api/radius/fix-group', {
          method: 'POST',
        });
        setReport(res.report);
        onNotify(`Added ${res.report.freeradUser} to winbindd_priv group.`);
      } else if (action === 'update_smb_conf') {
        const res = await apiFetch<{ report: RadiusStatusReport }>('/api/radius/update-smb-conf', {
          method: 'POST',
          body: JSON.stringify({ ntlmAuthPolicy: settingsDraft?.ntlmAuthPolicy || 'mschapv2-and-ntlmv2-only' }),
        });
        setReport(res.report);
        onNotify('Updated smb.conf ntlm auth policy and reloaded Samba.');
      } else if (action === 'generate_cert') {
        const res = await apiFetch<{ report: RadiusStatusReport }>('/api/radius/certs/generate', {
          method: 'POST',
          body: JSON.stringify({
            commonName: settingsDraft?.certCommonName,
            org: settingsDraft?.certOrg,
            validDays: settingsDraft?.certValidDays,
          }),
        });
        setReport(res.report);
        onNotify('Generated EAP-PEAP TLS certificate for Wi-Fi 802.1X.');
      } else if (action === 'apply_config') {
        const res = await apiFetch<{ report: RadiusStatusReport }>('/api/radius/config/apply', {
          method: 'POST',
        });
        setReport(res.report);
        onNotify('Applied, validated, and restarted FreeRADIUS.');
      } else if (action === 'start_service') {
        const res = await apiFetch<{ report: RadiusStatusReport }>('/api/radius/service/start', {
          method: 'POST',
        });
        setReport(res.report);
        onNotify('FreeRADIUS service started.');
      }
      if (tab === 'test') await loadPreview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action failed.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleServiceAction = async (action: 'start' | 'stop' | 'restart' | 'validate') => {
    setBusyAction(`svc-${action}`);
    setError(null);
    try {
      const res = await apiFetch<{ report: RadiusStatusReport; output: string }>(`/api/radius/service/${action}`, {
        method: 'POST',
      });
      setReport(res.report);
      onNotify(
        action === 'validate'
          ? 'FreeRADIUS configuration validation passed.'
          : `FreeRADIUS service ${action} completed.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to ${action} FreeRADIUS.`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!settingsDraft) return;
    setBusyAction('save-settings');
    setError(null);
    try {
      const res = await apiFetch<{ settings: RadiusSettings }>('/api/radius/settings', {
        method: 'PUT',
        body: JSON.stringify(settingsDraft),
      });
      setSettingsDraft(res.settings);
      await loadAll();
      onNotify('Saved RADIUS policy settings. Apply config to activate changes.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save settings.');
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeleteClient = async () => {
    if (!deletingClient) return;
    setBusyAction('delete-client');
    setError(null);
    try {
      await apiFetch(`/api/radius/clients/${encodeURIComponent(deletingClient.id)}`, { method: 'DELETE' });
      onNotify(`Removed RADIUS client ${deletingClient.name}. Apply config to update FreeRADIUS.`);
      setDeletingClient(null);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete client.');
    } finally {
      setBusyAction(null);
    }
  };

  const loadMikrotikSnippet = useCallback(
    async (client: RadiusClient, dcIp: string, includeSecret: boolean) => {
      setSnippetBusy(true);
      try {
        const res = await apiFetch<{ snippet: string }>(
          `/api/radius/clients/${encodeURIComponent(client.id)}/mikrotik`,
          {
            method: 'POST',
            body: JSON.stringify({ dcIp, includeSecret }),
          }
        );
        setSnippetText(res.snippet);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to generate RouterOS commands.');
      } finally {
        setSnippetBusy(false);
      }
    },
    []
  );

  const openSnippetModal = (client: RadiusClient) => {
    setSnippetClient(client);
    setSnippetIncludeSecret(false);
    setSnippetText('');
    void loadMikrotikSnippet(client, snippetDcIp, false);
  };

  const handleTestAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    setTestingAuth(true);
    setTestResult(null);
    setError(null);
    try {
      const res = await apiFetch<RadiusTestResult>('/api/radius/test-auth', {
        method: 'POST',
        body: JSON.stringify({ username: testUser.trim(), password: testPassword, method: testMethod }),
      });
      setTestResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication test failed.');
    } finally {
      setTestingAuth(false);
    }
  };

  const actionLabels: Record<NonNullable<RadiusReadinessCheck['fixAction']>, string> = {
    install_packages: 'Install Packages',
    fix_group: 'Add to Group',
    update_smb_conf: 'Update smb.conf',
    generate_cert: 'Generate Cert',
    apply_config: 'Apply & Validate',
    start_service: 'Start Service',
  };

  if (loading && !report) {
    return (
      <div className="rounded-lg border border-[#E2E8F0] bg-white p-8 text-sm text-[#64748B]">
        Inspecting FreeRADIUS and Samba winbind status...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-[#0F172A] flex items-center gap-2">
            <Radio className="h-5 w-5 text-[#0066CC]" />
            RADIUS Server (VPN &amp; Wi-Fi)
          </h1>
          <p className="mt-1 text-sm text-[#64748B]">
            Domain Controller FreeRADIUS integration for MikroTik RouterOS and 802.1X devices using{' '}
            <span className="font-mono text-[#0F172A]">{status.workgroup}</span> AD credentials.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" size="sm" onClick={() => void loadAll()} disabled={Boolean(busyAction)}>
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </Button>
          {canManage ? (
            <Button
              variant="primary"
              size="sm"
              onClick={() => void runFixAction('apply_config')}
              disabled={Boolean(busyAction)}
            >
              <ShieldCheck className="h-4 w-4" />
              {busyAction === 'apply_config' ? 'Applying...' : 'Apply & Restart'}
            </Button>
          ) : null}
        </div>
      </div>

      {error ? (
        <NoticeBanner tone="error" onDismiss={() => setError(null)}>
          {error}
        </NoticeBanner>
      ) : null}

      {/* Summary strip */}
      {report ? (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="rounded-lg border border-[#E2E8F0] bg-white p-4">
            <p className="text-xs font-medium text-[#64748B]">Daemon Status</p>
            <p className="mt-1.5 text-sm font-semibold">
              <StatusText tone={report.serviceActive ? 'ok' : report.packagesInstalled ? 'danger' : 'neutral'}>
                {report.serviceActive ? 'Active (UDP 1812/1813)' : report.packagesInstalled ? 'Stopped' : 'Not Installed'}
              </StatusText>
            </p>
            <p className="mt-1 text-xs text-[#64748B] font-mono tabular-nums">
              Auth {report.settings.authPort} · Acct {report.settings.acctPort}
            </p>
          </div>
          <div className="rounded-lg border border-[#E2E8F0] bg-white p-4">
            <p className="text-xs font-medium text-[#64748B]">Packages</p>
            <p className="mt-1.5 text-sm font-semibold">
              <StatusText tone={report.packagesInstalled ? 'ok' : 'warn'}>
                {report.packagesInstalled ? 'Ready' : `${report.missingPackages.length} Missing`}
              </StatusText>
            </p>
            <p className="mt-1 text-xs text-[#64748B] truncate font-mono">
              {report.packageManager === 'unknown' ? 'manual install' : `${report.packageManager} managed`}
            </p>
          </div>
          <div className="rounded-lg border border-[#E2E8F0] bg-white p-4">
            <p className="text-xs font-medium text-[#64748B]">smb.conf NTLM Auth</p>
            <p className="mt-1.5 text-sm font-semibold font-mono truncate text-[#0F172A]">
              {report.smbConfNtlmAuth || 'default (off)'}
            </p>
            <p className="mt-1 text-xs text-[#64748B]">MS-CHAPv2 backend</p>
          </div>
          <div className="rounded-lg border border-[#E2E8F0] bg-white p-4">
            <p className="text-xs font-medium text-[#64748B]">RADIUS Clients</p>
            <p className="mt-1.5 text-sm font-semibold text-[#0F172A] tabular-nums">
              {clients.filter((c) => c.enabled).length} enabled / {clients.length} total
            </p>
            <p className="mt-1 text-xs text-[#64748B] truncate">
              {clients.filter((c) => c.vendor === 'mikrotik').length} MikroTik configured
            </p>
          </div>
        </div>
      ) : null}

      {/* Tabs */}
      <div className="flex items-center gap-1 border-b border-[#E2E8F0] overflow-x-auto">
        {(
          [
            { id: 'setup', label: 'Setup & Readiness' },
            { id: 'clients', label: `RADIUS Clients (${clients.length})` },
            { id: 'policy', label: 'Auth Policy & Certs' },
            { id: 'test', label: 'Test & Config Preview' },
          ] as const
        ).map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setTab(item.id)}
            className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              tab === item.id
                ? 'border-[#0066CC] text-[#0052A3]'
                : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      {/* Tab 1: Setup & Readiness */}
      {tab === 'setup' && report ? (
        <div className="space-y-5">
          <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
              <div>
                <h2 className="text-sm font-semibold text-[#0F172A]">Domain Controller Readiness Checklist</h2>
                <p className="mt-0.5 text-xs text-[#64748B]">
                  Complete each item below to enable AD-backed RADIUS authentication for VPN and Wi-Fi clients.
                </p>
              </div>
              {canManage && !report.packagesInstalled ? (
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => void runFixAction('install_packages')}
                  disabled={Boolean(busyAction)}
                >
                  {busyAction === 'install_packages' ? 'Installing...' : 'Install Missing Packages'}
                </Button>
              ) : null}
            </div>
            <div className="divide-y divide-[#E2E8F0]">
              {report.checks.map((chk) => (
                <div key={chk.id} className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-5 py-3.5">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 text-sm font-medium text-[#0F172A]">
                      <span>{chk.label}</span>
                      <span className="text-[#CBD5E1]" aria-hidden="true">·</span>
                      <StatusText tone={chk.status === 'ok' ? 'ok' : chk.status === 'warning' ? 'warn' : 'danger'}>
                        {chk.status === 'ok' ? 'Ready' : chk.status === 'warning' ? 'Attention' : 'Action needed'}
                      </StatusText>
                    </div>
                    <p className="mt-0.5 text-xs text-[#64748B]">{chk.detail}</p>
                  </div>
                  {canManage && chk.fixAction ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => void runFixAction(chk.fixAction!)}
                      disabled={Boolean(busyAction)}
                    >
                      {busyAction === chk.fixAction ? 'Working...' : actionLabels[chk.fixAction]}
                    </Button>
                  ) : null}
                </div>
              ))}
            </div>
          </section>

          {canManage ? (
            <section className="rounded-lg border border-[#E2E8F0] bg-white px-5 py-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-[#0F172A]">Service Controls</h3>
                <p className="text-xs text-[#64748B] mt-0.5">
                  Validate FreeRADIUS syntax (<span className="font-mono">-CX</span>) or control the daemon.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void handleServiceAction('validate')}
                  disabled={Boolean(busyAction)}
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  Validate Config
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void handleServiceAction('start')}
                  disabled={Boolean(busyAction) || report.serviceActive}
                >
                  <Play className="h-3.5 w-3.5" />
                  Start
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void handleServiceAction('restart')}
                  disabled={Boolean(busyAction)}
                >
                  <RotateCw className="h-3.5 w-3.5" />
                  Restart
                </Button>
                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => void handleServiceAction('stop')}
                  disabled={Boolean(busyAction) || !report.serviceActive}
                >
                  <Square className="h-3.5 w-3.5" />
                  Stop
                </Button>
              </div>
            </section>
          ) : null}

          {report.configValidationOutput ? (
            <CommandPreview label="Last FreeRADIUS validation output" command={report.configValidationOutput} />
          ) : null}
        </div>
      ) : null}

      {/* Tab 2: RADIUS Clients */}
      {tab === 'clients' ? (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold text-[#0F172A]">Authorized Network Access Servers (NAS)</h2>
              <p className="text-xs text-[#64748B] mt-0.5">
                Define MikroTik routers, VPN concentrators, or wireless controllers allowed to send RADIUS requests.
              </p>
            </div>
            {canManage ? (
              <Button
                variant="primary"
                size="sm"
                onClick={() => {
                  setEditingClient(null);
                  setClientModalOpen(true);
                }}
              >
                <Plus className="h-4 w-4" />
                Add Client
              </Button>
            ) : null}
          </div>

          {clients.length === 0 ? (
            <EmptyState
              title="No RADIUS clients configured"
              description="Add your MikroTik router or wireless controller so VPN and Wi-Fi users can sign in with their Samba AD credentials."
              action={
                canManage ? (
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={() => {
                      setEditingClient(null);
                      setClientModalOpen(true);
                    }}
                  >
                    <Plus className="h-4 w-4" />
                    Add MikroTik Client
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-x-auto">
              <table className="w-full text-sm">
                <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] text-xs font-semibold text-[#475569]">
                  <tr>
                    <th className="px-4 py-2.5 text-left">Client</th>
                    <th className="px-4 py-2.5 text-left">IP / Subnet</th>
                    <th className="px-4 py-2.5 text-left">Vendor &amp; Purpose</th>
                    <th className="px-4 py-2.5 text-left">Shared Secret</th>
                    <th className="px-4 py-2.5 text-left">Status</th>
                    <th className="px-4 py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0] text-xs">
                  {clients.map((client) => (
                    <tr key={client.id} className="hover:bg-[#F8FAFC]">
                      <td className="px-4 py-3">
                        <p className="font-mono font-semibold text-[#0F172A]">{client.name}</p>
                        {client.notes ? <p className="text-[#64748B] truncate max-w-[220px]">{client.notes}</p> : null}
                      </td>
                      <td className="px-4 py-3 font-mono text-[#0F172A] tabular-nums">{client.ipaddr}</td>
                      <td className="px-4 py-3 text-[#334155]">
                        <span>{VENDOR_LABELS[client.vendor]}</span>
                        <span className="mx-1.5 text-[#CBD5E1]" aria-hidden="true">·</span>
                        <span className="text-[#64748B]">{PURPOSE_LABELS[client.purpose]}</span>
                      </td>
                      <td className="px-4 py-3 font-mono text-[#64748B]">{client.secretMasked}</td>
                      <td className="px-4 py-3">
                        <StatusText tone={client.enabled ? 'ok' : 'neutral'}>
                          {client.enabled ? 'Enabled' : 'Disabled'}
                        </StatusText>
                        {client.requireMessageAuthenticator ? (
                          <span className="ml-2 text-[#64748B]">· MsgAuth</span>
                        ) : null}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center justify-end gap-1.5">
                          {canManage ? (
                            <>
                              <Button variant="secondary" size="sm" onClick={() => openSnippetModal(client)}>
                                <Terminal className="h-3.5 w-3.5" />
                                {client.vendor === 'mikrotik' ? 'RouterOS' : 'Setup'}
                              </Button>
                              <button
                                type="button"
                                onClick={() => {
                                  setEditingClient(client);
                                  setClientModalOpen(true);
                                }}
                                className="rounded p-1.5 text-[#64748B] hover:bg-[#F1F5F9] hover:text-[#0F172A] cursor-pointer"
                                title="Edit client"
                                aria-label={`Edit ${client.name}`}
                              >
                                <Pencil className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => setDeletingClient(client)}
                                className="rounded p-1.5 text-[#64748B] hover:bg-[#FEF2F2] hover:text-[#B91C1C] cursor-pointer"
                                title="Delete client"
                                aria-label={`Delete ${client.name}`}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}

      {/* Tab 3: Auth Policy & Certs */}
      {tab === 'policy' && settingsDraft ? (
        <form onSubmit={handleSaveSettings} className="space-y-5">
          <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
            <div className="border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
              <h2 className="text-sm font-semibold text-[#0F172A]">Authentication Defaults &amp; AD Access</h2>
              <p className="mt-0.5 text-xs text-[#64748B]">
                Pre-configured defaults work out of the box for MikroTik L2TP/SSTP/IKEv2 VPN and WPA2/WPA3-Enterprise Wi-Fi.
              </p>
            </div>
            <div className="p-5 space-y-5">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <Field label="Auth Port (UDP)">
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={settingsDraft.authPort}
                    onChange={(e) => setSettingsDraft({ ...settingsDraft, authPort: Number(e.target.value) })}
                    className={monoInputCls}
                    disabled={!canManage}
                  />
                </Field>
                <Field label="Accounting Port (UDP)">
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={settingsDraft.acctPort}
                    onChange={(e) => setSettingsDraft({ ...settingsDraft, acctPort: Number(e.target.value) })}
                    className={monoInputCls}
                    disabled={!canManage}
                  />
                </Field>
                <Field label="Listen Address" hint="* binds all interfaces">
                  <input
                    type="text"
                    value={settingsDraft.listenAddress}
                    onChange={(e) => setSettingsDraft({ ...settingsDraft, listenAddress: e.target.value })}
                    className={monoInputCls}
                    disabled={!canManage}
                  />
                </Field>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <Field
                  label="Restrict to AD Group (optional)"
                  hint="Example: VPN-Users or Wireless-Staff. Leave blank to allow all enabled domain users."
                >
                  <input
                    type="text"
                    value={settingsDraft.allowedAdGroup}
                    onChange={(e) => setSettingsDraft({ ...settingsDraft, allowedAdGroup: e.target.value })}
                    placeholder="VPN-Users"
                    className={monoInputCls}
                    disabled={!canManage}
                  />
                </Field>
                <Field label="smb.conf ntlm auth Policy" hint="mschapv2-and-ntlmv2-only is recommended">
                  <select
                    value={settingsDraft.ntlmAuthPolicy}
                    onChange={(e) =>
                      setSettingsDraft({
                        ...settingsDraft,
                        ntlmAuthPolicy: e.target.value as RadiusSettings['ntlmAuthPolicy'],
                      })
                    }
                    className={inputCls}
                    disabled={!canManage}
                  >
                    <option value="mschapv2-and-ntlmv2-only">mschapv2-and-ntlmv2-only (Recommended)</option>
                    <option value="yes">yes (Legacy NTLM + MS-CHAPv2)</option>
                    <option value="disabled">disabled</option>
                  </select>
                </Field>
              </div>

              <div className="border-t border-[#E2E8F0] pt-3 divide-y divide-[#F1F5F9]">
                <ToggleSwitch
                  checked={settingsDraft.enableMschapv2}
                  onChange={(v) => setSettingsDraft({ ...settingsDraft, enableMschapv2: v })}
                  label="MS-CHAPv2 via Samba ntlm_auth"
                  description="Required for MikroTik L2TP/SSTP VPN and EAP-PEAP Wi-Fi authentication."
                  disabled={!canManage}
                />
                <ToggleSwitch
                  checked={settingsDraft.enableEapPeap}
                  onChange={(v) => setSettingsDraft({ ...settingsDraft, enableEapPeap: v })}
                  label="EAP-PEAP (802.1X Enterprise Wi-Fi)"
                  description="Enables username/password Wi-Fi authentication using the DC TLS certificate."
                  disabled={!canManage}
                />
                <ToggleSwitch
                  checked={settingsDraft.enablePap}
                  onChange={(v) => setSettingsDraft({ ...settingsDraft, enablePap: v })}
                  label="PAP fallback via ntlm_auth"
                  description="Enable only if a VPN client requires PAP authentication over an encrypted tunnel."
                  disabled={!canManage}
                />
                <ToggleSwitch
                  checked={settingsDraft.enableAccounting}
                  onChange={(v) => setSettingsDraft({ ...settingsDraft, enableAccounting: v })}
                  label="RADIUS Accounting (UDP 1813)"
                  description="Accept session start, interim update, and stop records from MikroTik."
                  disabled={!canManage}
                />
              </div>

              {canManage ? (
                <div className="flex justify-end pt-3 border-t border-[#E2E8F0]">
                  <Button type="submit" variant="primary" disabled={busyAction === 'save-settings'}>
                    {busyAction === 'save-settings' ? 'Saving...' : 'Save Auth Policy'}
                  </Button>
                </div>
              ) : null}
            </div>
          </section>

          <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
              <div>
                <h2 className="text-sm font-semibold text-[#0F172A] flex items-center gap-2">
                  <KeyRound className="h-4 w-4 text-[#475569]" />
                  EAP-PEAP TLS Certificate
                </h2>
                <p className="mt-0.5 text-xs text-[#64748B]">
                  {report?.eapCertExists
                    ? `${report.eapCertSubject || 'Certificate installed'} · Expires ${report.eapCertExpiresAt || 'unknown'}`
                    : 'No managed TLS certificate generated yet.'}
                </p>
              </div>
              {canManage ? (
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void runFixAction('generate_cert')}
                  disabled={Boolean(busyAction)}
                >
                  {busyAction === 'generate_cert'
                    ? 'Generating...'
                    : report?.eapCertExists
                      ? 'Regenerate Certificate'
                      : 'Generate Certificate'}
                </Button>
              ) : null}
            </div>
            <div className="p-5 grid grid-cols-1 sm:grid-cols-3 gap-4">
              <Field label="Common Name (FQDN)">
                <input
                  type="text"
                  value={settingsDraft.certCommonName}
                  onChange={(e) => setSettingsDraft({ ...settingsDraft, certCommonName: e.target.value })}
                  className={monoInputCls}
                  disabled={!canManage}
                />
              </Field>
              <Field label="Organization">
                <input
                  type="text"
                  value={settingsDraft.certOrg}
                  onChange={(e) => setSettingsDraft({ ...settingsDraft, certOrg: e.target.value })}
                  className={inputCls}
                  disabled={!canManage}
                />
              </Field>
              <Field label="Validity (Days)" hint="Max 825 recommended for macOS/iOS">
                <input
                  type="number"
                  min={30}
                  max={3650}
                  value={settingsDraft.certValidDays}
                  onChange={(e) => setSettingsDraft({ ...settingsDraft, certValidDays: Number(e.target.value) })}
                  className={monoInputCls}
                  disabled={!canManage}
                />
              </Field>
            </div>
          </section>
        </form>
      ) : null}

      {/* Tab 4: Test & Config Preview */}
      {tab === 'test' ? (
        <div className="space-y-5">
          <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
            <div className="border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
              <h2 className="text-sm font-semibold text-[#0F172A]">Test Domain Authentication</h2>
              <p className="mt-0.5 text-xs text-[#64748B]">
                Verify a Samba AD account via <span className="font-mono">ntlm_auth</span> before connecting MikroTik clients. Passwords are sent over stdin and never logged.
              </p>
            </div>
            <form onSubmit={handleTestAuth} className="p-5 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <Field label="AD Username (sAMAccountName)" required>
                  <input
                    type="text"
                    value={testUser}
                    onChange={(e) => setTestUser(e.target.value)}
                    placeholder="Administrator"
                    className={monoInputCls}
                    required
                  />
                </Field>
                <Field label="Password" required>
                  <input
                    type="password"
                    value={testPassword}
                    onChange={(e) => setTestPassword(e.target.value)}
                    placeholder="Enter password"
                    className={inputCls}
                    autoComplete="off"
                    required
                  />
                </Field>
                <Field label="Protocol">
                  <select
                    value={testMethod}
                    onChange={(e) => setTestMethod(e.target.value as 'mschapv2' | 'pap')}
                    className={inputCls}
                  >
                    <option value="mschapv2">MS-CHAPv2 (VPN / Wi-Fi)</option>
                    <option value="pap">PAP</option>
                  </select>
                </Field>
              </div>
              <div className="flex items-center justify-end">
                <Button type="submit" variant="primary" size="sm" disabled={testingAuth || !canManage}>
                  {testingAuth ? 'Testing...' : 'Run Auth Test'}
                </Button>
              </div>
              {testResult ? (
                <div className="space-y-3">
                  <NoticeBanner tone={testResult.ok ? 'success' : 'error'}>
                    {testResult.summary} ({testResult.durationMs} ms)
                  </NoticeBanner>
                  <CommandPreview label={testResult.command} command={testResult.output} />
                </div>
              ) : null}
            </form>
          </section>

          {preview ? (
            <div className="space-y-4">
              <CommandPreview label={`${preview.clientsConfPath} (secrets masked)`} command={preview.clientsConf} />
              <CommandPreview label={preview.mschapModPath} command={preview.mschapMod} />
              <CommandPreview label="smb.conf [global] snippet" command={preview.smbConfSnippet} />
            </div>
          ) : null}
        </div>
      ) : null}

      {/* Add / Edit Client Modal */}
      <RadiusClientModal
        open={clientModalOpen}
        editing={editingClient}
        onClose={() => setClientModalOpen(false)}
        onSaved={(msg) => {
          onNotify(msg);
          void loadAll();
        }}
      />

      {/* Delete Client Confirm */}
      <ConfirmModal
        open={Boolean(deletingClient)}
        title={`Delete RADIUS client ${deletingClient?.name || ''}?`}
        description="This removes the client from managed FreeRADIUS configuration. Click Apply & Restart afterward to revoke access on the daemon."
        confirmLabel="Delete Client"
        busy={busyAction === 'delete-client'}
        onCancel={() => setDeletingClient(null)}
        onConfirm={() => void handleDeleteClient()}
      />

      {/* MikroTik RouterOS Snippet Modal */}
      {snippetClient ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-[#0F172A]/30" onClick={() => setSnippetClient(null)} aria-hidden="true" />
          <div
            role="dialog"
            aria-modal="true"
            aria-label="MikroTik RouterOS RADIUS Setup"
            className="relative z-10 w-full max-w-2xl rounded-lg border border-[#E2E8F0] bg-white shadow-xl overflow-hidden max-h-[90vh] flex flex-col"
          >
            <div className="flex items-center justify-between gap-4 border-b border-[#E2E8F0] px-6 py-4">
              <div>
                <h2 className="text-base font-semibold text-[#0F172A]">
                  MikroTik RouterOS Setup — {snippetClient.name}
                </h2>
                <p className="text-xs text-[#64748B] mt-0.5">
                  Paste these commands into the RouterOS Terminal (Winbox or SSH) to connect VPN and Wi-Fi.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setSnippetClient(null)}
                className="rounded-md p-1.5 text-[#64748B] hover:bg-[#F1F5F9] cursor-pointer"
                aria-label="Close modal"
              >
                <X className="h-4.5 w-4.5" />
              </button>
            </div>
            <div className="p-6 space-y-4 overflow-y-auto">
              <div className="flex flex-col sm:flex-row sm:items-end gap-3">
                <div className="flex-1">
                  <Field label="Samba DC IP Address" hint="Address the MikroTik router uses to reach UDP 1812/1813">
                    <input
                      type="text"
                      value={snippetDcIp}
                      onChange={(e) => setSnippetDcIp(e.target.value)}
                      className={monoInputCls}
                    />
                  </Field>
                </div>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void loadMikrotikSnippet(snippetClient, snippetDcIp, snippetIncludeSecret)}
                  disabled={snippetBusy}
                >
                  Update
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    const next = !snippetIncludeSecret;
                    setSnippetIncludeSecret(next);
                    void loadMikrotikSnippet(snippetClient, snippetDcIp, next);
                  }}
                  disabled={snippetBusy}
                >
                  <Eye className="h-3.5 w-3.5" />
                  {snippetIncludeSecret ? 'Hide Secret' : 'Reveal Secret'}
                </Button>
              </div>
              <CommandPreview
                label={snippetIncludeSecret ? 'RouterOS CLI (contains shared secret — audited)' : 'RouterOS CLI (secret masked)'}
                command={snippetText || 'Loading snippet...'}
              />
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
