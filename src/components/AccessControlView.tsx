import { useEffect, useMemo, useState } from 'react';
import { Plus, Shield, Trash2 } from 'lucide-react';
import type { AdGroup, CapabilitySet, UiAccessRule } from '../types.ts';
import { apiFetch } from '../api.ts';
import {
  Button,
  ConfirmModal,
  Drawer,
  EmptyState,
  Field,
  inputCls,
  NoticeBanner,
  StatusText,
  ToggleSwitch,
} from './UiPrimitives.tsx';
import { SortableHeader, TableFooter, TableSearchInput, useClientTable } from './TableControls.tsx';

function fullCaps(): CapabilitySet {
  return {
    manageShares: true,
    manageUsers: true,
    manageGroups: true,
    manageOus: true,
    editConfig: true,
    manageDomain: true,
    manageSessions: true,
    viewAudit: true,
    manageAccessControl: true,
  };
}

function presetCaps(role: 'admin' | 'operator' | 'readonly'): CapabilitySet {
  if (role === 'admin') {
    return {
      manageShares: true,
      manageUsers: true,
      manageGroups: true,
      manageOus: true,
      editConfig: true,
      manageDomain: false,
      manageSessions: true,
      viewAudit: true,
      manageAccessControl: false,
    };
  }
  if (role === 'operator') {
    return {
      manageShares: true,
      manageUsers: true,
      manageGroups: true,
      manageOus: false,
      editConfig: false,
      manageDomain: false,
      manageSessions: true,
      viewAudit: true,
      manageAccessControl: false,
    };
  }
  return {
    manageShares: false,
    manageUsers: false,
    manageGroups: false,
    manageOus: false,
    editConfig: false,
    manageDomain: false,
    manageSessions: false,
    viewAudit: true,
    manageAccessControl: false,
  };
}

export function AccessControlView({ onNotify }: { onNotify: (msg: string) => void }) {
  const [rules, setRules] = useState<UiAccessRule[]>([]);
  const [groups, setGroups] = useState<AdGroup[]>([]);
  const [query, setQuery] = useState('');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [isNew, setIsNew] = useState(false);
  const [editing, setEditing] = useState<UiAccessRule | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<UiAccessRule | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    try {
      const [rRes, gRes] = await Promise.all([
        apiFetch<{ rules: UiAccessRule[] }>('/api/access-rules'),
        apiFetch<{ groups: AdGroup[] }>('/api/ad/groups'),
      ]);
      setRules(rRes.rules);
      setGroups(gRes.groups);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load access control rules.');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const sortedGroups = useMemo(
    () =>
      [...groups].sort((a, b) =>
        a.samAccountName.localeCompare(b.samAccountName, undefined, { numeric: true, sensitivity: 'base' })
      ),
    [groups]
  );

  const openCreate = () => {
    const first = sortedGroups[0];
    const isDa = first?.samAccountName.toLowerCase() === 'domain admins';
    setEditing({
      id: '',
      groupName: first?.samAccountName || '',
      groupDn: first?.dn || null,
      role: isDa ? 'admin' : 'operator',
      capabilities: isDa ? fullCaps() : presetCaps('operator'),
      description: '',
      enabled: true,
      createdBy: 'root',
      updatedAt: '',
    });
    setIsNew(true);
    setError(null);
    setDrawerOpen(true);
  };

  const openEdit = (rule: UiAccessRule) => {
    setEditing(JSON.parse(JSON.stringify(rule)) as UiAccessRule);
    setIsNew(false);
    setError(null);
    setDrawerOpen(true);
  };

  const handleSave = async () => {
    if (!editing) return;
    setBusy(true);
    setError(null);
    try {
      if (isNew) {
        await apiFetch('/api/access-rules', { method: 'POST', body: JSON.stringify(editing) });
        onNotify(`Granted UI access to AD group "${editing.groupName}"`);
      } else {
        await apiFetch(`/api/access-rules/${encodeURIComponent(editing.id)}`, {
          method: 'PUT',
          body: JSON.stringify(editing),
        });
        onNotify(`Updated access policy for "${editing.groupName}"`);
      }
      setDrawerOpen(false);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save access rule.');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/access-rules/${encodeURIComponent(deleteTarget.id)}`, { method: 'DELETE' });
      onNotify(`Revoked UI access from "${deleteTarget.groupName}"`);
      setDeleteTarget(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed removing access rule.');
    } finally {
      setBusy(false);
    }
  };

  const capLabels: Array<{ key: keyof CapabilitySet; label: string; desc: string }> = [
    { key: 'manageShares', label: 'Manage SMB shares & ACLs', desc: 'Create, edit, and delete shares.' },
    { key: 'managePrinters', label: 'Manage printers & drivers', desc: 'Configure CUPS queues, install drivers in [print$], and set print privileges.' },
    { key: 'manageUsers', label: 'Manage AD users', desc: 'Create/edit users, reset passwords, move OUs.' },
    { key: 'manageGroups', label: 'Manage AD groups', desc: 'Edit group scopes and member rosters.' },
    { key: 'manageOus', label: 'Manage OU tree', desc: 'Create and remove organizational units.' },
    { key: 'editConfig', label: 'Edit smb.conf & reload', desc: 'Modify raw config and trigger service reloads.' },
    { key: 'manageDomain', label: 'Manage domain & role setup', desc: 'Provision, join, leave, or demote Active Directory roles.' },
    { key: 'manageSessions', label: 'Disconnect SMB sessions & locks', desc: 'Close client sessions or open locks.' },
    { key: 'viewAudit', label: 'View audit log', desc: 'Inspect generated commands and activity history.' },
    { key: 'manageAccessControl', label: 'Manage Web UI access control', desc: 'Authorize or revoke AD groups for this console.' },
  ];

  const filteredRules = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return rules;
    return rules.filter(
      (r) =>
        r.groupName.toLowerCase().includes(q) ||
        r.role.toLowerCase().includes(q) ||
        r.description.toLowerCase().includes(q)
    );
  }, [rules, query]);

  const rulesTable = useClientTable(filteredRules, {
    defaultSortKey: 'groupName',
    defaultSortDir: 'asc',
    resetKey: query,
    getValue: (rule, key) => {
      switch (key) {
        case 'groupName': return rule.groupName;
        case 'role': return rule.role;
        case 'status': return rule.enabled ? 'Enabled' : 'Disabled';
        case 'capabilities': return capLabels.filter((c) => rule.capabilities[c.key]).length;
        default: return rule.groupName;
      }
    },
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A]">Web UI Access Control</h1>
          <p className="mt-0.5 text-sm text-[#64748B]">
            Authorize Active Directory groups to sign into this console and scope what they can change.
            Members of <span className="font-medium text-[#0F172A]">Domain Admins</span> receive full access by default when domain-joined.
          </p>
        </div>
        <Button variant="primary" onClick={openCreate}>
          <Plus className="h-4 w-4" />
          Allow AD Group
        </Button>
      </div>

      {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}

      <NoticeBanner tone="info" title="Security boundary">
        Unix <span className="font-mono">root</span> always retains full console access. When this server is
        domain-joined or an AD Domain Controller, <span className="font-medium">Domain Admins</span> defaults to full
        access unless customized or disabled here.
      </NoticeBanner>

      <TableSearchInput
        value={query}
        onChange={setQuery}
        placeholder="Filter access rules by AD group, role, or description..."
        className="max-w-sm"
      />

      {rules.length === 0 ? (
        <EmptyState
          title="No Active Directory groups authorized yet"
          description="Only Unix root can currently sign into this management UI. Add an AD group such as Domain Admins or Server Operators to delegate access."
          action={<Button variant="primary" onClick={openCreate}>Allow First AD Group</Button>}
        />
      ) : filteredRules.length === 0 ? (
        <EmptyState
          title="No matching access rules"
          description="Try clearing your search filter."
        />
      ) : (
        <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                <tr>
                  <SortableHeader label="AD Group" sortKey="groupName" activeKey={rulesTable.sortKey} sortDir={rulesTable.sortDir} onSort={rulesTable.toggleSort} />
                  <SortableHeader label="Role Preset" sortKey="role" activeKey={rulesTable.sortKey} sortDir={rulesTable.sortDir} onSort={rulesTable.toggleSort} className="px-4" />
                  <SortableHeader label="Status" sortKey="status" activeKey={rulesTable.sortKey} sortDir={rulesTable.sortDir} onSort={rulesTable.toggleSort} className="px-4" />
                  <SortableHeader label="Allowed Actions" sortKey="capabilities" activeKey={rulesTable.sortKey} sortDir={rulesTable.sortDir} onSort={rulesTable.toggleSort} className="px-4" />
                  <th className="px-5 py-3 text-xs font-semibold uppercase tracking-wider text-[#64748B] text-right whitespace-nowrap">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {rulesTable.visibleRows.map((rule) => {
                  const enabledCount = capLabels.filter((c) => rule.capabilities[c.key]).length;
                  return (
                    <tr key={rule.id} className="hover:bg-[#F8FAFC]">
                      <td className="px-5 py-3">
                        <div className="flex items-center gap-2">
                          <Shield className="h-4 w-4 text-[#0066CC] shrink-0" />
                          <span className="font-medium text-[#0F172A]">{rule.groupName}</span>
                        </div>
                        {rule.description ? <p className="text-xs text-[#64748B] mt-0.5 ml-6">{rule.description}</p> : null}
                      </td>
                      <td className="px-4 py-3 text-xs capitalize font-medium text-[#334155]">{rule.role}</td>
                      <td className="px-4 py-3 text-xs">
                        <StatusText tone={rule.enabled ? 'ok' : 'neutral'}>
                          {rule.enabled ? 'Enabled' : 'Disabled'}
                        </StatusText>
                      </td>
                      <td className="px-4 py-3 text-xs text-[#475569] tabular-nums">
                        {enabledCount} of {capLabels.length} capabilities
                      </td>
                      <td className="px-5 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <Button variant="ghost" size="sm" onClick={() => openEdit(rule)}>
                            Edit
                          </Button>
                          <Button variant="ghost" size="sm" onClick={() => setDeleteTarget(rule)}>
                            <Trash2 className="h-3.5 w-3.5 text-[#B91C1C]" />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <TableFooter
            startOffset={rulesTable.startOffset}
            visibleCount={rulesTable.visibleRows.length}
            total={rulesTable.total}
            hasMore={rulesTable.hasMore}
            pageSize={rulesTable.pageSize}
            currentPage={rulesTable.currentPage}
            totalPages={rulesTable.totalPages}
            onLoadMore={rulesTable.loadMore}
            onGoToPage={rulesTable.goToPage}
            sentinelRef={rulesTable.sentinelRef}
          />
        </div>
      )}

      <Drawer
        open={drawerOpen}
        title={isNew ? 'Authorize AD Group' : `Policy: ${editing?.groupName || ''}`}
        onClose={() => setDrawerOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDrawerOpen(false)}>
              Cancel
            </Button>
            <Button variant="primary" onClick={handleSave} disabled={busy}>
              {busy ? 'Saving...' : 'Save Policy'}
            </Button>
          </>
        }
      >
        {editing ? (
          <div className="space-y-5">
            {error ? <NoticeBanner tone="error">{error}</NoticeBanner> : null}

            <Field label="Active Directory Group" required>
              {isNew ? (
                <div className="space-y-2">
                  <select
                    value={sortedGroups.some((g) => g.samAccountName === editing.groupName) ? editing.groupName : ''}
                    onChange={(e) => {
                      const picked = sortedGroups.find((g) => g.samAccountName === e.target.value);
                      if (picked) {
                        const isDa = picked.samAccountName.toLowerCase() === 'domain admins';
                        setEditing({
                          ...editing,
                          groupName: picked.samAccountName,
                          groupDn: picked.dn,
                          ...(isDa ? { role: 'admin', capabilities: fullCaps() } : {}),
                        });
                      }
                    }}
                    className={inputCls}
                  >
                    <option value="">Select an AD group or type below</option>
                    {sortedGroups.map((g) => (
                      <option key={g.id} value={g.samAccountName}>
                        {g.samAccountName} ({g.members.length} members)
                      </option>
                    ))}
                  </select>
                  <input
                    type="text"
                    value={editing.groupName}
                    onChange={(e) => setEditing({ ...editing, groupName: e.target.value })}
                    className={inputCls}
                    placeholder="Or enter group name manually"
                  />
                </div>
              ) : (
                <input type="text" value={editing.groupName} readOnly className={`${inputCls} bg-[#F8FAFC]`} />
              )}
            </Field>

            <Field label="Role Preset">
              <select
                value={editing.role}
                onChange={(e) => {
                  const role = e.target.value as 'admin' | 'operator' | 'readonly';
                  const isDa = editing.groupName.trim().toLowerCase() === 'domain admins';
                  setEditing({
                    ...editing,
                    role,
                    capabilities: role === 'admin' && isDa ? fullCaps() : presetCaps(role),
                  });
                }}
                className={inputCls}
              >
                <option value="admin">Admin (full console; Domain Admins includes domain &amp; RBAC)</option>
                <option value="operator">Operator (shares, users, groups, sessions)</option>
                <option value="readonly">Read-Only Auditor (view only)</option>
              </select>
            </Field>

            <Field label="Description">
              <input
                type="text"
                value={editing.description}
                onChange={(e) => setEditing({ ...editing, description: e.target.value })}
                className={inputCls}
                placeholder="Explain why this AD group has UI access"
              />
            </Field>

            <ToggleSwitch
              checked={editing.enabled}
              onChange={(v) => setEditing({ ...editing, enabled: v })}
              label="Policy active"
              description="Disable to temporarily block sign-ins without deleting the rule."
            />

            <div className="border-t border-[#E2E8F0] pt-4 divide-y divide-[#E2E8F0]">
              {capLabels.map((cap) => (
                <ToggleSwitch
                  key={cap.key}
                  checked={Boolean(editing.capabilities[cap.key])}
                  onChange={(v) =>
                    setEditing({
                      ...editing,
                      capabilities: { ...editing.capabilities, [cap.key]: v },
                    })
                  }
                  label={cap.label}
                  description={cap.desc}
                />
              ))}
            </div>
          </div>
        ) : null}
      </Drawer>

      <ConfirmModal
        open={deleteTarget !== null}
        title={`Revoke access for "${deleteTarget?.groupName}"?`}
        description="Members of this group will no longer be able to sign into the management console unless authorized by another group rule."
        confirmLabel="Revoke Access"
        onConfirm={handleDelete}
        onCancel={() => setDeleteTarget(null)}
        busy={busy}
      />
    </div>
  );
}
