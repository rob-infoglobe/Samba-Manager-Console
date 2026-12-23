import React, { useCallback, useEffect, useState } from 'react';
import { Download, KeyRound, Plus, RefreshCw, Shield, Trash2 } from 'lucide-react';
import type {
  AuthUser,
  DelegationAccountInfo,
  DomainLifecycleInfo,
  DomainPasswordSettings,
  PsoEntry,
  SystemStatus,
} from '../types.ts';
import { apiFetch } from '../api.ts';
import { Button, ConfirmModal, Field, inputCls, monoInputCls, NoticeBanner } from './UiPrimitives.tsx';

type SecurityTab = 'password' | 'pso' | 'delegation' | 'lifecycle';

export function DomainSecurityView({
  status,
  user,
  onNotify,
}: {
  status: SystemStatus;
  user: AuthUser;
  onNotify: (msg: string, tone?: 'success' | 'error') => void;
}) {
  const canManage = user.role === 'root' || user.capabilities.manageDomain;
  const [tab, setTab] = useState<SecurityTab>('password');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [pwd, setPwd] = useState<DomainPasswordSettings | null>(null);
  const [psos, setPsos] = useState<PsoEntry[]>([]);
  const [lifecycle, setLifecycle] = useState<DomainLifecycleInfo | null>(null);

  // PSO creation
  const [newPsoName, setNewPsoName] = useState('');
  const [newPsoLen, setNewPsoLen] = useState('14');
  const [newPsoPrec, setNewPsoPrec] = useState('10');
  const [applyTargets, setApplyTargets] = useState<Record<string, string>>({});

  // Delegation & keytab
  const [delegAccount, setDelegAccount] = useState('');
  const [delegInfo, setDelegInfo] = useState<DelegationAccountInfo | null>(null);
  const [delegSpn, setDelegSpn] = useState('');
  const [keytabPrincipal, setKeytabPrincipal] = useState('');

  // Lifecycle raise/leave confirms
  const [targetLevel, setTargetLevel] = useState('2012_R2');
  const [confirmRaise, setConfirmRaise] = useState(false);
  const [confirmLeave, setConfirmLeave] = useState(false);

  const loadTab = useCallback(async (active: SecurityTab) => {
    setLoading(true);
    setError(null);
    try {
      if (active === 'password') {
        const res = await apiFetch<{ settings: DomainPasswordSettings }>('/api/security/password-policy');
        setPwd(res.settings);
      } else if (active === 'pso') {
        const res = await apiFetch<{ psos: PsoEntry[] }>('/api/security/psos');
        setPsos(res.psos || []);
      } else if (active === 'lifecycle') {
        const res = await apiFetch<DomainLifecycleInfo>('/api/security/lifecycle');
        setLifecycle(res);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load security settings.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadTab(tab);
  }, [tab, loadTab, status.hostname]);

  const handleSavePasswordPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pwd) return;
    try {
      await apiFetch('/api/security/password-policy', {
        method: 'PUT',
        body: JSON.stringify(pwd),
      });
      onNotify('Updated domain password & lockout policy.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save password policy.');
    }
  };

  const handleCreatePso = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newPsoName.trim()) return;
    try {
      await apiFetch('/api/security/psos', {
        method: 'POST',
        body: JSON.stringify({
          name: newPsoName.trim(),
          precedence: Number(newPsoPrec),
          minPwdLength: Number(newPsoLen),
        }),
      });
      setNewPsoName('');
      onNotify(`Created PSO "${newPsoName.trim()}".`);
      await loadTab('pso');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create PSO.');
    }
  };

  const handleLookupDelegation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!delegAccount.trim()) return;
    setError(null);
    try {
      const res = await apiFetch<{ info: DelegationAccountInfo }>(
        `/api/security/delegation/${encodeURIComponent(delegAccount.trim())}`
      );
      setDelegInfo(res.info);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load delegation info.');
    }
  };

  const handleDelegationAction = async (action: string, spn?: string) => {
    if (!delegInfo) return;
    try {
      await apiFetch(`/api/security/delegation/${encodeURIComponent(delegInfo.account)}`, {
        method: 'POST',
        body: JSON.stringify({ action, spn }),
      });
      const res = await apiFetch<{ info: DelegationAccountInfo }>(
        `/api/security/delegation/${encodeURIComponent(delegInfo.account)}`
      );
      setDelegInfo(res.info);
      setDelegSpn('');
      onNotify('Updated Kerberos delegation.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update delegation.');
    }
  };

  const handleExportKeytab = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!keytabPrincipal.trim()) return;
    setError(null);
    try {
      const res = await apiFetch<{ filename: string; contentBase64: string; note?: string }>(
        '/api/security/keytab/export',
        { method: 'POST', body: JSON.stringify({ principal: keytabPrincipal.trim() }) }
      );
      const bin = atob(res.contentBase64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const blob = new Blob([bytes], { type: 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = res.filename;
      a.click();
      URL.revokeObjectURL(url);
      onNotify(res.note || `Exported keytab "${res.filename}".`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to export keytab.');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-[#0F172A]">Security &amp; Domain Policy</h1>
          <p className="mt-1 text-sm text-[#64748B]">
            Configure password &amp; lockout policies, Fine-Grained PSOs, Kerberos delegation, keytabs, and functional levels.
          </p>
        </div>
        <Button variant="secondary" size="sm" onClick={() => void loadTab(tab)} disabled={loading}>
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
        {[
          { id: 'password', label: 'Password Policy' },
          { id: 'pso', label: 'Fine-Grained PSOs' },
          { id: 'delegation', label: 'Delegation & Keytabs' },
          { id: 'lifecycle', label: 'Domain Lifecycle' },
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id as SecurityTab)}
            className={`px-3.5 py-2 text-xs font-medium border-b-2 cursor-pointer ${
              tab === t.id
                ? 'border-[#0066CC] text-[#0052A3]'
                : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {tab === 'password' && pwd && (
        <form onSubmit={(e) => void handleSavePasswordPolicy(e)} className="rounded-lg border border-[#E2E8F0] bg-white p-5 space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <Field label="Complexity">
              <select
                value={pwd.complexity}
                disabled={!canManage}
                onChange={(e) => setPwd({ ...pwd, complexity: e.target.value as 'on' | 'off' })}
                className={inputCls}
              >
                <option value="on">Enabled</option>
                <option value="off">Disabled</option>
              </select>
            </Field>
            <Field label="Min Password Length">
              <input
                type="number"
                min={0}
                max={14}
                disabled={!canManage}
                value={pwd.minPwdLength}
                onChange={(e) => setPwd({ ...pwd, minPwdLength: Number(e.target.value) })}
                className={monoInputCls}
              />
            </Field>
            <Field label="History Length">
              <input
                type="number"
                min={0}
                max={24}
                disabled={!canManage}
                value={pwd.historyLength}
                onChange={(e) => setPwd({ ...pwd, historyLength: Number(e.target.value) })}
                className={monoInputCls}
              />
            </Field>
            <Field label="Min Password Age (days)">
              <input
                type="number"
                disabled={!canManage}
                value={pwd.minPwdAgeDays}
                onChange={(e) => setPwd({ ...pwd, minPwdAgeDays: Number(e.target.value) })}
                className={monoInputCls}
              />
            </Field>
            <Field label="Max Password Age (days)">
              <input
                type="number"
                disabled={!canManage}
                value={pwd.maxPwdAgeDays}
                onChange={(e) => setPwd({ ...pwd, maxPwdAgeDays: Number(e.target.value) })}
                className={monoInputCls}
              />
            </Field>
            <Field label="Lockout Threshold (attempts)">
              <input
                type="number"
                disabled={!canManage}
                value={pwd.accountLockoutThreshold}
                onChange={(e) => setPwd({ ...pwd, accountLockoutThreshold: Number(e.target.value) })}
                className={monoInputCls}
              />
            </Field>
            <Field label="Lockout Duration (mins)">
              <input
                type="number"
                disabled={!canManage}
                value={pwd.accountLockoutDurationMins}
                onChange={(e) => setPwd({ ...pwd, accountLockoutDurationMins: Number(e.target.value) })}
                className={monoInputCls}
              />
            </Field>
            <Field label="Reset Lockout Counter (mins)">
              <input
                type="number"
                disabled={!canManage}
                value={pwd.resetAccountLockoutMins}
                onChange={(e) => setPwd({ ...pwd, resetAccountLockoutMins: Number(e.target.value) })}
                className={monoInputCls}
              />
            </Field>
          </div>
          {canManage ? (
            <div className="flex justify-end border-t border-[#E2E8F0] pt-4">
              <Button variant="primary" size="sm" type="submit">
                Save Policy
              </Button>
            </div>
          ) : null}
        </form>
      )}

      {tab === 'pso' && (
        <div className="space-y-4">
          {canManage ? (
            <form onSubmit={(e) => void handleCreatePso(e)} className="rounded-lg border border-[#E2E8F0] bg-white p-4 grid grid-cols-1 sm:grid-cols-[1fr_110px_110px_auto] gap-3 items-end">
              <Field label="PSO Name">
                <input value={newPsoName} onChange={(e) => setNewPsoName(e.target.value)} placeholder="Admins-Strong-Policy" className={inputCls} />
              </Field>
              <Field label="Precedence">
                <input type="number" value={newPsoPrec} onChange={(e) => setNewPsoPrec(e.target.value)} className={monoInputCls} />
              </Field>
              <Field label="Min Length">
                <input type="number" value={newPsoLen} onChange={(e) => setNewPsoLen(e.target.value)} className={monoInputCls} />
              </Field>
              <Button variant="primary" size="sm" type="submit">
                <Plus className="h-3.5 w-3.5" />
                Create PSO
              </Button>
            </form>
          ) : null}
          <div className="rounded-lg border border-[#E2E8F0] bg-white divide-y divide-[#E2E8F0]">
            {psos.map((pso) => (
              <div key={pso.name} className="p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div>
                  <p className="font-medium text-[#0F172A]">{pso.name}</p>
                  <p className="text-[#64748B] tabular-nums">
                    Precedence {pso.precedence} · Min {pso.minPwdLength} chars · Applied to:{' '}
                    {pso.appliesTo.length > 0 ? pso.appliesTo.join(', ') : 'none'}
                  </p>
                </div>
                {canManage ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      type="text"
                      value={applyTargets[pso.name] || ''}
                      onChange={(e) => setApplyTargets((p) => ({ ...p, [pso.name]: e.target.value }))}
                      placeholder="User or group"
                      className="rounded-md border border-[#CBD5E1] px-2.5 py-1 text-xs w-36"
                    />
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        const target = (applyTargets[pso.name] || '').trim();
                        if (!target) return;
                        void apiFetch(`/api/security/psos/${encodeURIComponent(pso.name)}/apply`, {
                          method: 'POST',
                          body: JSON.stringify({ target, action: 'apply' }),
                        }).then(() => {
                          setApplyTargets((p) => ({ ...p, [pso.name]: '' }));
                          onNotify(`Applied "${pso.name}" to ${target}.`);
                          void loadTab('pso');
                        });
                      }}
                    >
                      Apply
                    </Button>
                    <button
                      type="button"
                      onClick={() => {
                        void apiFetch(`/api/security/psos/${encodeURIComponent(pso.name)}`, { method: 'DELETE' }).then(() => {
                          onNotify(`Deleted PSO "${pso.name}".`);
                          void loadTab('pso');
                        });
                      }}
                      className="text-[#B91C1C] cursor-pointer p-1"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ) : null}
              </div>
            ))}
            {psos.length === 0 ? (
              <p className="p-6 text-center text-xs text-[#64748B]">No Fine-Grained Password Settings Objects defined.</p>
            ) : null}
          </div>
        </div>
      )}

      {tab === 'delegation' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <section className="rounded-lg border border-[#E2E8F0] bg-white p-4 space-y-3">
            <p className="text-sm font-semibold text-[#0F172A] flex items-center gap-1.5">
              <Shield className="h-4 w-4 text-[#0066CC]" />
              Kerberos Delegation
            </p>
            <form onSubmit={(e) => void handleLookupDelegation(e)} className="flex gap-2">
              <input value={delegAccount} onChange={(e) => setDelegAccount(e.target.value)} placeholder="Account (e.g. FILES01$)" className={monoInputCls} />
              <Button variant="secondary" size="sm" type="submit">
                Inspect
              </Button>
            </form>
            {delegInfo ? (
              <div className="space-y-3 pt-2 border-t border-[#E2E8F0] text-xs">
                <div className="flex items-center justify-between">
                  <span>Trusted for any service: <strong>{delegInfo.anyService ? 'Yes' : 'No'}</strong></span>
                  <Button variant="secondary" size="sm" onClick={() => void handleDelegationAction(delegInfo.anyService ? 'any-off' : 'any-on')}>
                    {delegInfo.anyService ? 'Turn Off' : 'Turn On'}
                  </Button>
                </div>
                <div className="flex gap-2">
                  <input value={delegSpn} onChange={(e) => setDelegSpn(e.target.value)} placeholder="cifs/files02.corp.local" className={monoInputCls} />
                  <Button variant="primary" size="sm" onClick={() => void handleDelegationAction('add-service', delegSpn.trim())}>
                    Add
                  </Button>
                </div>
                {delegInfo.services.map((spn) => (
                  <div key={spn} className="flex items-center justify-between rounded border border-[#E2E8F0] px-2.5 py-1.5 font-mono">
                    <span>{spn}</span>
                    <button type="button" onClick={() => void handleDelegationAction('del-service', spn)} className="text-[#B91C1C] cursor-pointer">
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            ) : null}
          </section>

          <section className="rounded-lg border border-[#E2E8F0] bg-white p-4 space-y-3">
            <p className="text-sm font-semibold text-[#0F172A] flex items-center gap-1.5">
              <KeyRound className="h-4 w-4 text-[#0066CC]" />
              Export Kerberos Keytab
            </p>
            <p className="text-xs text-[#64748B]">
              Generates a temporary keytab via <span className="font-mono">samba-tool domain exportkeytab</span>, downloads it immediately, and deletes the temporary server file.
            </p>
            <form onSubmit={(e) => void handleExportKeytab(e)} className="flex gap-2">
              <input value={keytabPrincipal} onChange={(e) => setKeytabPrincipal(e.target.value)} placeholder="HTTP/app.corp.example.com" className={monoInputCls} />
              <Button variant="primary" size="sm" type="submit" disabled={!canManage}>
                <Download className="h-3.5 w-3.5" />
                Export
              </Button>
            </form>
          </section>
        </div>
      )}

      {tab === 'lifecycle' && lifecycle && (
        <div className="rounded-lg border border-[#E2E8F0] bg-white p-5 space-y-4 text-xs">
          <div className={`grid grid-cols-1 gap-4 ${lifecycle.lowestDcLevel ? 'sm:grid-cols-3' : 'sm:grid-cols-2'}`}>
            <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
              <p className="text-[#64748B]">Domain Functional Level</p>
              <p className="mt-1 font-mono text-base font-semibold text-[#0F172A] tabular-nums">{lifecycle.domainLevel}</p>
            </div>
            <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
              <p className="text-[#64748B]">Forest Functional Level</p>
              <p className="mt-1 font-mono text-base font-semibold text-[#0F172A] tabular-nums">{lifecycle.forestLevel}</p>
            </div>
            {lifecycle.lowestDcLevel ? (
              <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
                <p className="text-[#64748B]">Lowest DC Functional Level</p>
                <p className="mt-1 font-mono text-base font-semibold text-[#0F172A] tabular-nums">{lifecycle.lowestDcLevel}</p>
              </div>
            ) : null}
          </div>

          {canManage && lifecycle.role === 'ad_dc' ? (() => {
            const rank: Record<string, number> = { '2008_R2': 4, '2012': 5, '2012_R2': 6, '2016': 7 };
            const lowestRank = lifecycle.lowestDcLevel ? rank[lifecycle.lowestDcLevel] : undefined;
            const targetRank = rank[targetLevel];
            const blockedByDc = lowestRank !== undefined && targetRank !== undefined && targetRank > lowestRank;
            return (
              <div className="space-y-3 border-t border-[#E2E8F0] pt-4">
                {blockedByDc ? (
                  <NoticeBanner tone="warning">
                    Lowest DC level is currently <span className="font-mono font-semibold">{lifecycle.lowestDcLevel}</span>. Before raising to{' '}
                    <span className="font-mono font-semibold">{targetLevel}</span>, set{' '}
                    <span className="font-mono">ad dc functional level = {targetLevel}</span> in <span className="font-mono">smb.conf</span> and restart Samba on every Domain Controller (and ensure schema upgrade and functionalprep are complete on the FSMO holder).
                  </NoticeBanner>
                ) : null}
                <div className="flex flex-wrap items-end gap-3">
                  <Field label="Raise Functional Level To">
                    <select value={targetLevel} onChange={(e) => setTargetLevel(e.target.value)} className={inputCls}>
                      {lifecycle.availableLevels.map((lvl) => (
                        <option key={lvl} value={lvl}>
                          {lvl}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Button variant="danger" size="sm" onClick={() => setConfirmRaise(true)}>
                    Raise Level
                  </Button>
                </div>
              </div>
            );
          })() : null}

          {canManage && lifecycle.role === 'member' ? (
            <div className="flex items-center justify-between gap-3 border-t border-[#E2E8F0] pt-4">
              <p className="text-[#64748B]">Remove this member server from Active Directory and return to standalone mode.</p>
              <Button variant="danger" size="sm" onClick={() => setConfirmLeave(true)}>
                Leave Domain
              </Button>
            </div>
          ) : null}
        </div>
      )}

      <ConfirmModal
        open={confirmRaise}
        title={`Raise domain & forest functional level to ${targetLevel}?`}
        description="Raising AD functional levels is irreversible. Make sure all Domain Controllers support this level first."
        confirmLabel="Raise Level"
        onConfirm={() => {
          setConfirmRaise(false);
          void apiFetch('/api/security/lifecycle/raise-level', {
            method: 'POST',
            body: JSON.stringify({ domainLevel: targetLevel, forestLevel: targetLevel }),
          })
            .then(() => {
              onNotify(`Raised functional level to ${targetLevel}.`);
              void loadTab('lifecycle');
            })
            .catch((err) => setError(err instanceof Error ? err.message : 'Failed to raise level.'));
        }}
        onCancel={() => setConfirmRaise(false)}
      />

      <ConfirmModal
        open={confirmLeave}
        title="Leave Active Directory domain?"
        description="Runs net ads leave -P and reverts this server to standalone mode."
        confirmLabel="Leave Domain"
        onConfirm={() => {
          setConfirmLeave(false);
          void apiFetch('/api/security/lifecycle/leave', { method: 'POST' })
            .then(() => onNotify('Left Active Directory domain.'))
            .catch((err) => setError(err instanceof Error ? err.message : 'Failed to leave domain.'));
        }}
        onCancel={() => setConfirmLeave(false)}
      />
    </div>
  );
}
