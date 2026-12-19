import React, { useMemo, useState } from 'react';
import { Globe, ServerCrash } from 'lucide-react';
import type { DnsBackend, SystemStatus } from '../types.ts';
import { apiFetch, formatRoleLabel } from '../api.ts';
import {
  Button,
  CommandPreview,
  ConfirmModal,
  Field,
  inputCls,
  monoInputCls,
  NoticeBanner,
  ToggleSwitch,
} from './UiPrimitives.tsx';

type WizardTab = 'provision' | 'member' | 'additional_dc';

export function DomainSetupView({
  status,
  onStatusChange,
  onSuccessMessage,
}: {
  status: SystemStatus;
  onStatusChange: (next: SystemStatus) => void;
  onSuccessMessage: (msg: string) => void;
}) {
  const [tab, setTab] = useState<WizardTab>('provision');
  const [realm, setRealm] = useState('CORP.EXAMPLE.COM');
  const [workgroup, setWorkgroup] = useState('CORP');
  const [dnsBackend, setDnsBackend] = useState<DnsBackend>('SAMBA_INTERNAL');
  const [dnsForwarder, setDnsForwarder] = useState('1.1.1.1');
  const [useRfc2307, setUseRfc2307] = useState(true);
  const [adminPassword, setAdminPassword] = useState('');
  const [targetDc, setTargetDc] = useState('dc01.corp.example.com');
  const [site, setSite] = useState('Default-First-Site-Name');
  const [joinUser, setJoinUser] = useState('Administrator');
  const [joinPassword, setJoinPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [output, setOutput] = useState<string | null>(null);
  const [leaveOpen, setLeaveOpen] = useState(false);

  const previewCommand = useMemo(() => {
    const r = realm.trim().toUpperCase() || 'CORP.EXAMPLE.COM';
    const w = workgroup.trim().toUpperCase() || 'CORP';
    if (tab === 'provision') {
      return [
        'samba-tool domain provision',
        useRfc2307 ? '--use-rfc2307' : '',
        `--realm=${r}`,
        `--domain=${w}`,
        '--server-role=dc',
        `--dns-backend=${dnsBackend}`,
        dnsBackend === 'SAMBA_INTERNAL' && dnsForwarder.trim()
          ? `--option='dns forwarder = ${dnsForwarder.trim()}'`
          : '',
        `--adminpass='********'`,
      ]
        .filter(Boolean)
        .join(' ');
    }
    if (tab === 'member') {
      return `net ads join -S ${targetDc.trim() || 'dc01.corp.example.com'} -U '${joinUser.trim() || 'Administrator'}%********'`;
    }
    return [
      'samba-tool domain join',
      r.toLowerCase(),
      'DC',
      `--server=${targetDc.trim() || 'dc01.corp.example.com'}`,
      `--site=${site.trim() || 'Default-First-Site-Name'}`,
      `--dns-backend=${dnsBackend}`,
      `--username='${w}\\${joinUser.trim() || 'Administrator'}'`,
      `--password='********'`,
      useRfc2307 ? `--option='idmap_ldb:use rfc2307 = yes'` : '',
    ]
      .filter(Boolean)
      .join(' ');
  }, [tab, realm, workgroup, dnsBackend, dnsForwarder, useRfc2307, targetDc, site, joinUser]);

  const isStandalone = status.role === 'standalone';
  const isDc = status.role === 'ad_dc';

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!isStandalone) return;
    setError(null);
    setOutput(null);
    setBusy(true);
    try {
      const endpoint =
        tab === 'provision'
          ? '/api/domain/provision'
          : tab === 'member'
            ? '/api/domain/join-member'
            : '/api/domain/join-dc';
      const body =
        tab === 'provision'
          ? { realm, workgroup, dnsBackend, dnsForwarder, useRfc2307, adminPassword, site }
          : tab === 'member'
            ? { realm, workgroup, targetDc, joinUser, joinPassword, site }
            : { realm, workgroup, targetDc, dnsBackend, site, joinUser, joinPassword, useRfc2307 };

      const res = await apiFetch<{ status: SystemStatus; audit: { stdout: string; summary: string } }>(endpoint, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      onStatusChange(res.status);
      setOutput(res.audit.stdout);
      setAdminPassword('');
      setJoinPassword('');
      onSuccessMessage(res.audit.summary);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Domain operation failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleLeave = async () => {
    setBusy(true);
    setError(null);
    try {
      const confirmName = (status.realm || status.workgroup || 'STANDALONE').toUpperCase();
      const res = await apiFetch<{ status: SystemStatus; audit: { summary: string; stdout: string } }>(
        '/api/domain/leave',
        {
          method: 'POST',
          body: JSON.stringify({ confirmName }),
        }
      );
      setLeaveOpen(false);
      onStatusChange(res.status);
      setOutput(res.audit.stdout);
      onSuccessMessage(res.audit.summary);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to leave/demote domain.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A]">Domain &amp; Role Setup</h1>
          <p className="mt-1 text-sm text-[#475569]">
            Current role: <span className="font-medium text-[#0F172A]">{formatRoleLabel(status.role)}</span>
            {status.realm ? (
              <>
                {' '}· Realm <span className="font-mono text-[#0F172A]">{status.realm}</span>
              </>
            ) : null}
          </p>
        </div>
        {!isStandalone ? (
          <Button variant="danger" size="sm" onClick={() => setLeaveOpen(true)}>
            <ServerCrash className="h-4 w-4" />
            {isDc ? 'Demote DC / Delete Domain' : 'Leave Domain'}
          </Button>
        ) : null}
      </div>

      {!isStandalone ? (
        <NoticeBanner
          tone="warning"
          title={
            isDc
              ? 'Domain provisioning and joining are locked on an Active Directory Domain Controller'
              : 'Domain provisioning and joining are locked while joined to a domain'
          }
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mt-1">
            <span>
              {isDc
                ? `This server is currently acting as an Active Directory Domain Controller for ${status.realm || status.workgroup}. To provision a new domain or join another domain, you must first demote this server or delete the existing domain.`
                : `This server is currently joined to ${status.realm || status.workgroup} as a member server. To provision a new domain or join another domain, you must first leave (disjoin) the current domain.`}
            </span>
            <Button variant="danger" size="sm" onClick={() => setLeaveOpen(true)} className="shrink-0">
              {isDc ? 'Demote / Delete Domain' : 'Leave Domain'}
            </Button>
          </div>
        </NoticeBanner>
      ) : null}

      {/* Mode Switcher Tabs */}
      <div className="inline-flex flex-wrap items-center gap-1 rounded-md bg-[#E2E8F0]/60 p-1">
        {(
          [
            { id: 'provision', label: 'Provision New AD Domain' },
            { id: 'member', label: 'Join as Member Server' },
            { id: 'additional_dc', label: 'Join as Additional DC' },
          ] as Array<{ id: WizardTab; label: string }>
        ).map((item) => (
          <button
            key={item.id}
            type="button"
            disabled={!isStandalone}
            onClick={() => {
              setTab(item.id);
              setError(null);
            }}
            className={`px-3.5 py-2 text-xs font-medium rounded whitespace-nowrap transition-colors ${
              !isStandalone
                ? 'cursor-not-allowed opacity-50 text-[#64748B]'
                : 'cursor-pointer'
            } ${
              tab === item.id ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569] hover:text-[#0F172A]'
            }`}
          >
            {item.label}
          </button>
        ))}
      </div>

      {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}
      {output ? (
        <NoticeBanner tone="success" title="Operation completed" onDismiss={() => setOutput(null)}>
          <pre className="mt-1 font-mono text-xs whitespace-pre-wrap leading-relaxed">{output}</pre>
        </NoticeBanner>
      ) : null}

      <form onSubmit={handleSubmit} className={`rounded-lg border border-[#E2E8F0] bg-white p-6 space-y-6 ${!isStandalone ? 'opacity-70' : ''}`}>
        <div className="flex items-start gap-3 border-b border-[#E2E8F0] pb-4">
          <Globe className="h-5 w-5 text-[#0066CC] shrink-0 mt-0.5" />
          <div>
            <h2 className="text-base font-semibold text-[#0F172A]">
              {tab === 'provision'
                ? 'Provision a new Active Directory Domain Controller'
                : tab === 'member'
                  ? 'Join an existing Active Directory domain as a Member Server'
                  : 'Join an existing Active Directory domain as an Additional DC'}
            </h2>
            <p className="text-sm text-[#64748B] mt-0.5">
              {tab === 'provision'
                ? 'Creates a new AD forest, Kerberos realm, LDAP directory, SYSVOL/NETLOGON shares, and Administrator account.'
                : tab === 'member'
                  ? 'Configures Winbind and ADS security so this host serves files with existing AD user and group ACLs.'
                  : 'Replicates the directory partitions from an existing domain controller for redundancy.'}
            </p>
          </div>
        </div>

        <fieldset disabled={!isStandalone || busy} className="space-y-6">

        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <Field label="DNS Realm" hint="Uppercase DNS domain name, e.g. CORP.EXAMPLE.COM" required>
            <input
              type="text"
              value={realm}
              onChange={(e) => setRealm(e.target.value)}
              className={monoInputCls}
              placeholder="CORP.EXAMPLE.COM"
              required
            />
          </Field>
          <Field label="NetBIOS Domain (Workgroup)" hint="Up to 15 uppercase characters" required>
            <input
              type="text"
              value={workgroup}
              onChange={(e) => setWorkgroup(e.target.value.toUpperCase())}
              className={monoInputCls}
              maxLength={15}
              placeholder="CORP"
              required
            />
          </Field>

          {tab !== 'provision' ? (
            <Field label="Target Domain Controller" hint="FQDN or IPv4 address of an existing DC" required>
              <input
                type="text"
                value={targetDc}
                onChange={(e) => setTargetDc(e.target.value)}
                className={monoInputCls}
                placeholder="dc01.corp.example.com"
                required
              />
            </Field>
          ) : null}

          {tab !== 'member' ? (
            <Field label="DNS Backend" required>
              <select
                value={dnsBackend}
                onChange={(e) => setDnsBackend(e.target.value as DnsBackend)}
                className={inputCls}
              >
                <option value="SAMBA_INTERNAL">SAMBA_INTERNAL (built-in DNS server)</option>
                <option value="BIND9_DLZ">BIND9_DLZ (external BIND9 integration)</option>
              </select>
            </Field>
          ) : null}

          {tab === 'provision' && dnsBackend === 'SAMBA_INTERNAL' ? (
            <Field label="DNS Forwarder IP" hint="Upstream resolver for non-domain queries">
              <input
                type="text"
                value={dnsForwarder}
                onChange={(e) => setDnsForwarder(e.target.value)}
                className={monoInputCls}
                placeholder="1.1.1.1"
              />
            </Field>
          ) : null}

          <Field label="Active Directory Site">
            <input
              type="text"
              value={site}
              onChange={(e) => setSite(e.target.value)}
              className={monoInputCls}
            />
          </Field>

          {tab === 'provision' ? (
            <Field
              label="Administrator Password"
              hint="8+ chars with at least 3 of: upper, lower, number, symbol"
              required
            >
              <input
                type="password"
                value={adminPassword}
                onChange={(e) => setAdminPassword(e.target.value)}
                className={inputCls}
                autoComplete="new-password"
                placeholder="Set AD Administrator password"
                required
              />
            </Field>
          ) : (
            <>
              <Field label="Joining Admin Username" required>
                <input
                  type="text"
                  value={joinUser}
                  onChange={(e) => setJoinUser(e.target.value)}
                  className={monoInputCls}
                  placeholder="Administrator"
                  required
                />
              </Field>
              <Field label="Joining Admin Password" required>
                <input
                  type="password"
                  value={joinPassword}
                  onChange={(e) => setJoinPassword(e.target.value)}
                  className={inputCls}
                  autoComplete="current-password"
                  placeholder="Enter domain admin password"
                  required
                />
              </Field>
            </>
          )}
        </div>

        {tab !== 'member' ? (
          <div className="border-t border-[#E2E8F0] pt-4">
            <ToggleSwitch
              checked={useRfc2307}
              onChange={setUseRfc2307}
              label="Enable RFC2307 POSIX attributes"
              description="Stores Unix uidNumber, gidNumber, loginShell, and home directory attributes inside AD."
            />
          </div>
        ) : null}

        <CommandPreview
          command={previewCommand}
          label={status.mode === 'live' ? 'Command to execute on host' : 'Generated CLI command (simulator)'}
        />

        <div className="flex items-center justify-end gap-3 pt-2">
          <Button type="submit" variant="primary" disabled={!isStandalone || busy}>
            {!isStandalone
              ? isDc
                ? 'Demote / Delete Domain First'
                : 'Leave Domain First'
              : busy
                ? 'Applying...'
                : tab === 'provision'
                  ? 'Provision AD Domain'
                  : tab === 'member'
                    ? 'Join as Member Server'
                    : 'Join as Additional DC'}
          </Button>
        </div>
        </fieldset>
      </form>

      <ConfirmModal
        open={leaveOpen}
        title={isDc ? 'Demote Domain Controller / Delete Domain?' : 'Leave Active Directory domain?'}
        description={
          isDc
            ? `This demotes the Domain Controller / removes AD DC services for ${status.realm || status.workgroup} and reverts the server back to standalone mode so you can provision or join another domain.`
            : `This disconnects the member server from ${status.realm || status.workgroup} and disables domain authentication so you can provision or join another domain.`
        }
        confirmLabel={isDc ? 'Demote / Delete Domain' : 'Leave Domain'}
        expectedText={(status.realm || status.workgroup || 'STANDALONE').toUpperCase()}
        onConfirm={handleLeave}
        onCancel={() => setLeaveOpen(false)}
        busy={busy}
      />
    </div>
  );
}
