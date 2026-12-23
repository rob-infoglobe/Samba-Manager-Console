import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Monitor, Plus, RefreshCw, Shield, Trash2 } from 'lucide-react';
import type { AdComputer, AuthUser, OrganizationalUnit, SystemStatus } from '../types.ts';
import { apiFetch, formatDateTime } from '../api.ts';
import {
  Button,
  ConfirmModal,
  Drawer,
  EmptyState,
  Field,
  inputCls,
  monoInputCls,
  NoticeBanner,
} from './UiPrimitives.tsx';
import { TableSearchInput } from './TableControls.tsx';

export function ComputersView({
  status,
  user,
  onNotify,
}: {
  status: SystemStatus;
  user: AuthUser;
  onNotify: (msg: string, tone?: 'success' | 'error') => void;
}) {
  const canManage = user.role === 'root' || user.capabilities.manageDomain;
  const [computers, setComputers] = useState<AdComputer[]>([]);
  const [ous, setOus] = useState<OrganizationalUnit[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [stateFilter, setStateFilter] = useState<'all' | 'enabled' | 'disabled'>('all');

  // Create computer drawer
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newOu, setNewOu] = useState('');
  const [creating, setCreating] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  // SPN & move drawer
  const [activeComp, setActiveComp] = useState<AdComputer | null>(null);
  const [spnInput, setSpnInput] = useState('');
  const [moveOu, setMoveOu] = useState('');
  const [savingDetail, setSavingDetail] = useState(false);

  // Delete modal
  const [deleteTarget, setDeleteTarget] = useState<AdComputer | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [compRes, ouRes] = await Promise.all([
        apiFetch<{ computers: AdComputer[] }>('/api/computers'),
        apiFetch<{ ous: OrganizationalUnit[] }>('/api/ous').catch(() => ({ ous: [] })),
      ]);
      setComputers(compRes.computers || []);
      setOus(ouRes.ous || []);
      setActiveComp((prev) =>
        prev ? (compRes.computers || []).find((c) => c.name === prev.name) || null : null
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load AD computers.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData, status.hostname, status.realm]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return computers.filter((c) => {
      if (stateFilter === 'enabled' && !c.enabled) return false;
      if (stateFilter === 'disabled' && c.enabled) return false;
      if (!q) return true;
      return `${c.name} ${c.dnsHostName} ${c.operatingSystem} ${c.description} ${c.ouDn}`
        .toLowerCase()
        .includes(q);
    });
  }, [computers, search, stateFilter]);

  const enabledCount = useMemo(() => computers.filter((c) => c.enabled).length, [computers]);
  const disabledCount = computers.length - enabledCount;
  const totalSpns = useMemo(() => computers.reduce((s, c) => s + c.spns.length, 0), [computers]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setCreating(true);
    try {
      await apiFetch('/api/computers', {
        method: 'POST',
        body: JSON.stringify({ name: newName.trim(), description: newDesc.trim(), ouDn: newOu.trim() }),
      });
      setCreateOpen(false);
      setNewName('');
      setNewDesc('');
      setNewOu('');
      onNotify(`Created computer account "${newName.trim().toUpperCase()}$".`);
      await loadData();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Unable to create computer.');
    } finally {
      setCreating(false);
    }
  };

  const handleToggleEnabled = async (comp: AdComputer) => {
    try {
      await apiFetch(`/api/computers/${encodeURIComponent(comp.name)}`, {
        method: 'PUT',
        body: JSON.stringify({ action: comp.enabled ? 'disable' : 'enable' }),
      });
      onNotify(`${comp.enabled ? 'Disabled' : 'Enabled'} computer "${comp.name}$".`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update computer state.');
    }
  };

  const handleMoveOu = async () => {
    if (!activeComp || !moveOu.trim()) return;
    setSavingDetail(true);
    try {
      await apiFetch(`/api/computers/${encodeURIComponent(activeComp.name)}`, {
        method: 'PUT',
        body: JSON.stringify({ action: 'move', ouDn: moveOu.trim() }),
      });
      onNotify(`Moved "${activeComp.name}$" to ${moveOu.trim()}.`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to move computer.');
    } finally {
      setSavingDetail(false);
    }
  };

  const handleAddSpn = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeComp || !spnInput.trim()) return;
    setSavingDetail(true);
    try {
      await apiFetch(`/api/computers/${encodeURIComponent(activeComp.name)}/spns`, {
        method: 'POST',
        body: JSON.stringify({ spn: spnInput.trim() }),
      });
      setSpnInput('');
      onNotify(`Added SPN to "${activeComp.name}$".`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add SPN.');
    } finally {
      setSavingDetail(false);
    }
  };

  const handleDeleteSpn = async (spn: string) => {
    if (!activeComp) return;
    setSavingDetail(true);
    try {
      await apiFetch(`/api/computers/${encodeURIComponent(activeComp.name)}/spns`, {
        method: 'DELETE',
        body: JSON.stringify({ spn }),
      });
      onNotify(`Removed SPN "${spn}".`);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove SPN.');
    } finally {
      setSavingDetail(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await apiFetch(`/api/computers/${encodeURIComponent(deleteTarget.name)}`, {
        method: 'DELETE',
      });
      onNotify(`Deleted computer "${deleteTarget.name}$".`);
      setDeleteTarget(null);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete computer.');
      setDeleteTarget(null);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-[#0F172A]">AD Computers</h1>
          <p className="mt-1 text-sm text-[#64748B]">
            Manage domain-joined workstations, member servers, OU placement, and Service Principal Names (SPNs).
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Button variant="secondary" size="sm" onClick={() => void loadData()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
          {canManage ? (
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setFormError(null);
                setCreateOpen(true);
              }}
            >
              <Plus className="h-3.5 w-3.5" />
              New Computer
            </Button>
          ) : null}
        </div>
      </div>

      {error ? (
        <NoticeBanner tone="error" onDismiss={() => setError(null)}>
          {error}
        </NoticeBanner>
      ) : null}

      <div className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#E2E8F0] rounded-lg border border-[#E2E8F0] bg-white">
        <div className="px-5 py-3.5">
          <p className="text-xs text-[#64748B]">Total Computers</p>
          <p className="mt-1 text-xl font-semibold font-mono text-[#0F172A] tabular-nums">{computers.length}</p>
        </div>
        <div className="px-5 py-3.5">
          <p className="text-xs text-[#64748B]">Enabled</p>
          <p className="mt-1 text-xl font-semibold font-mono text-[#15803D] tabular-nums">{enabledCount}</p>
        </div>
        <div className="px-5 py-3.5">
          <p className="text-xs text-[#64748B]">Disabled</p>
          <p className="mt-1 text-xl font-semibold font-mono text-[#64748B] tabular-nums">{disabledCount}</p>
        </div>
        <div className="px-5 py-3.5">
          <p className="text-xs text-[#64748B]">Registered SPNs</p>
          <p className="mt-1 text-xl font-semibold font-mono text-[#0052A3] tabular-nums">{totalSpns}</p>
        </div>
      </div>

      <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <TableSearchInput value={search} onChange={setSearch} placeholder="Search name, DNS, OS, or OU..." />
            <select
              value={stateFilter}
              onChange={(e) => setStateFilter(e.target.value as 'all' | 'enabled' | 'disabled')}
              className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A]"
            >
              <option value="all">All states</option>
              <option value="enabled">Enabled</option>
              <option value="disabled">Disabled</option>
            </select>
          </div>
          <span className="text-xs text-[#64748B] tabular-nums">{filtered.length} shown</span>
        </div>

        {loading && computers.length === 0 ? (
          <div className="p-6 space-y-2.5">
            {[0, 1, 2].map((i) => (
              <div key={i} className="h-9 rounded bg-[#F1F5F9] animate-pulse" />
            ))}
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-8">
            <EmptyState
              title="No matching computer accounts"
              description="Join machines to the domain or create a pre-staged computer account."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                <tr>
                  <th className="px-5 py-2.5">Computer</th>
                  <th className="px-4 py-2.5">Operating System</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5 text-right">SPNs</th>
                  <th className="px-4 py-2.5">Last Logon</th>
                  {canManage ? <th className="px-5 py-2.5 text-right">Actions</th> : null}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] text-xs">
                {filtered.map((comp) => (
                  <tr key={comp.dn} className="hover:bg-[#F9FAFB]">
                    <td className="px-5 py-2.5 align-top">
                      <p className="font-mono font-medium text-[#0F172A] flex items-center gap-1.5">
                        <Monitor className="h-3.5 w-3.5 text-[#64748B]" />
                        {comp.name}
                      </p>
                      <p className="mt-0.5 font-mono text-[11px] text-[#64748B] truncate max-w-[260px]">
                        {comp.dnsHostName || comp.ouDn}
                      </p>
                    </td>
                    <td className="px-4 py-2.5 align-top text-[#334155]">
                      <p>{comp.operatingSystem}</p>
                      {comp.operatingSystemVersion ? (
                        <p className="text-[11px] text-[#64748B]">{comp.operatingSystemVersion}</p>
                      ) : null}
                    </td>
                    <td className="px-4 py-2.5 align-top">
                      <span className={`font-medium ${comp.enabled ? 'text-[#15803D]' : 'text-[#64748B]'}`}>
                        {comp.enabled ? 'Enabled' : 'Disabled'}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 align-top text-right font-mono tabular-nums text-[#334155]">
                      {comp.spns.length}
                    </td>
                    <td className="px-4 py-2.5 align-top text-[#64748B] tabular-nums whitespace-nowrap">
                      {comp.lastLogon ? formatDateTime(comp.lastLogon) : '—'}
                    </td>
                    {canManage ? (
                      <td className="px-5 py-2.5 align-top text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => {
                              setActiveComp(comp);
                              setMoveOu(comp.ouDn);
                              setSpnInput('');
                            }}
                          >
                            <Shield className="h-3 w-3" />
                            SPNs / OU
                          </Button>
                          <Button
                            variant="secondary"
                            size="sm"
                            onClick={() => void handleToggleEnabled(comp)}
                          >
                            {comp.enabled ? 'Disable' : 'Enable'}
                          </Button>
                          <Button variant="danger" size="sm" onClick={() => setDeleteTarget(comp)}>
                            <Trash2 className="h-3 w-3" />
                          </Button>
                        </div>
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <Drawer
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="New AD Computer Account"
        subtitle="Pre-stages a machine account via samba-tool computer create."
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button variant="primary" size="sm" type="submit" form="create-computer-form" disabled={creating}>
              {creating ? 'Creating...' : 'Create Computer'}
            </Button>
          </div>
        }
      >
        <form id="create-computer-form" onSubmit={(e) => void handleCreate(e)} className="space-y-4">
          {formError ? <NoticeBanner tone="error">{formError}</NoticeBanner> : null}
          <Field label="Computer Name (max 15 chars)">
            <input
              type="text"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="WS-FIN-05"
              className={monoInputCls}
            />
          </Field>
          <Field label="Description">
            <input
              type="text"
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              placeholder="Finance workstation"
              className={inputCls}
            />
          </Field>
          <Field label="Organizational Unit (optional)">
            <select value={newOu} onChange={(e) => setNewOu(e.target.value)} className={inputCls}>
              <option value="">Default (CN=Computers)</option>
              {ous.map((o) => (
                <option key={o.dn} value={o.dn}>
                  {o.dn}
                </option>
              ))}
            </select>
          </Field>
        </form>
      </Drawer>

      <Drawer
        open={Boolean(activeComp)}
        onClose={() => setActiveComp(null)}
        title={activeComp ? `${activeComp.name}$ — SPNs & Placement` : ''}
        subtitle={activeComp?.dn}
        widthClass="max-w-lg"
        footer={
          <div className="flex justify-end">
            <Button variant="secondary" size="sm" onClick={() => setActiveComp(null)}>
              Close
            </Button>
          </div>
        }
      >
        {activeComp ? (
          <div className="space-y-5">
            <div className="space-y-2">
              <p className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">Move Container / OU</p>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={moveOu}
                  onChange={(e) => setMoveOu(e.target.value)}
                  className={monoInputCls}
                  list="ou-options"
                />
                <datalist id="ou-options">
                  {ous.map((o) => (
                    <option key={o.dn} value={o.dn} />
                  ))}
                </datalist>
                <Button variant="secondary" size="sm" onClick={() => void handleMoveOu()} disabled={savingDetail}>
                  Move
                </Button>
              </div>
            </div>

            <div className="space-y-3 border-t border-[#E2E8F0] pt-4">
              <p className="text-xs font-semibold uppercase tracking-wider text-[#64748B]">
                Service Principal Names (SPNs)
              </p>
              <form onSubmit={(e) => void handleAddSpn(e)} className="flex gap-2">
                <input
                  type="text"
                  value={spnInput}
                  onChange={(e) => setSpnInput(e.target.value)}
                  placeholder="HTTP/files01.corp.example.com"
                  className={monoInputCls}
                />
                <Button variant="primary" size="sm" type="submit" disabled={savingDetail || !spnInput.trim()}>
                  Add SPN
                </Button>
              </form>
              {activeComp.spns.length === 0 ? (
                <p className="text-xs text-[#64748B]">No SPNs registered on this computer account.</p>
              ) : (
                <ul className="divide-y divide-[#E2E8F0] rounded-md border border-[#E2E8F0]">
                  {activeComp.spns.map((spn) => (
                    <li key={spn} className="flex items-center justify-between gap-2 px-3 py-2 text-xs">
                      <span className="font-mono text-[#0F172A] break-all">{spn}</span>
                      <button
                        type="button"
                        onClick={() => void handleDeleteSpn(spn)}
                        className="text-[#B91C1C] hover:text-[#991B1B] cursor-pointer p-1"
                        aria-label={`Remove ${spn}`}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        ) : null}
      </Drawer>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title={`Delete computer account "${deleteTarget?.name || ''}$"?`}
        description="Deleting a computer account immediately breaks domain authentication for that machine."
        confirmLabel={deleting ? 'Deleting...' : 'Delete Computer'}
        busy={deleting}
        onConfirm={() => void handleConfirmDelete()}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
