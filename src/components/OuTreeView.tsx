import React, { useEffect, useMemo, useState } from 'react';
import { Box, ChevronDown, ChevronRight, Folder, FolderPlus, Trash2 } from 'lucide-react';
import type { AdGroup, AdUser, AuthUser, OrganizationalUnit } from '../types.ts';
import { apiFetch } from '../api.ts';
import { Button, ConfirmModal, Field, inputCls, monoInputCls, NoticeBanner } from './UiPrimitives.tsx';
import { SortableHeader, TableFooter, TableSearchInput, useClientTable } from './TableControls.tsx';

export function OuTreeView({
  user,
  onNotify,
}: {
  user: AuthUser;
  onNotify: (msg: string) => void;
}) {
  const canEdit = user.role === 'root' || user.capabilities.manageOus;
  const [baseDn, setBaseDn] = useState<string>('');
  const [ous, setOus] = useState<OrganizationalUnit[]>([]);
  const [users, setUsers] = useState<AdUser[]>([]);
  const [groups, setGroups] = useState<AdGroup[]>([]);
  const [source, setSource] = useState<string>('');
  const [selectedDn, setSelectedDn] = useState<string>('');
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [treeQuery, setTreeQuery] = useState('');
  const [usersQuery, setUsersQuery] = useState('');
  const [groupsQuery, setGroupsQuery] = useState('');
  const [createParent, setCreateParent] = useState<string | null>(null);
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<OrganizationalUnit | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = async () => {
    try {
      const [oRes, uRes, gRes] = await Promise.all([
        apiFetch<{ baseDn: string | null; ous: OrganizationalUnit[]; source?: string }>('/api/ad/ous'),
        apiFetch<{ users: AdUser[] }>('/api/ad/users'),
        apiFetch<{ groups: AdGroup[] }>('/api/ad/groups'),
      ]);
      setBaseDn(oRes.baseDn || '');
      setOus(oRes.ous);
      setUsers(uRes.users);
      setGroups(gRes.groups);
      setSource(oRes.source || '');
      if (!selectedDn && oRes.baseDn) {
        setSelectedDn(oRes.baseDn);
      }
      setExpanded((prev) => {
        const next = new Set(prev);
        if (oRes.baseDn) next.add(oRes.baseDn.toLowerCase());
        oRes.ous.forEach((o) => next.add(o.parentDn.toLowerCase()));
        return next;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load OU tree.');
    }
  };

  useEffect(() => {
    load();
  }, []);

  const hasUsersContainerInList = useMemo(() => {
    if (!baseDn) return false;
    const target = `CN=Users,${baseDn}`.toLowerCase();
    return ous.some((o) => o.dn.toLowerCase() === target);
  }, [ous, baseDn]);

  const fallbackUsersCount = useMemo(() => {
    if (!baseDn) return 0;
    const target = `CN=Users,${baseDn}`.toLowerCase();
    return (
      users.filter((u) => u.ouDn.toLowerCase() === target).length +
      groups.filter((g) => g.ouDn.toLowerCase() === target).length
    );
  }, [users, groups, baseDn]);

  const visibleOuSet = useMemo(() => {
    const q = treeQuery.trim().toLowerCase();
    if (!q) return null;
    const byDn = new Map<string, OrganizationalUnit>();
    for (const ou of ous) byDn.set(ou.dn.toLowerCase(), ou);
    const keep = new Set<string>();
    for (const ou of ous) {
      const match =
        ou.name.toLowerCase().includes(q) ||
        ou.dn.toLowerCase().includes(q) ||
        ou.description.toLowerCase().includes(q);
      if (match) {
        let cur: OrganizationalUnit | undefined = ou;
        while (cur) {
          const k = cur.dn.toLowerCase();
          if (keep.has(k)) break;
          keep.add(k);
          cur = byDn.get(cur.parentDn.toLowerCase());
        }
      }
    }
    return keep;
  }, [ous, treeQuery]);

  const selectedOu = useMemo(
    () => ous.find((o) => o.dn.toLowerCase() === selectedDn.toLowerCase()) || null,
    [ous, selectedDn]
  );

  const containedUsers = useMemo(() => {
    const q = usersQuery.trim().toLowerCase();
    return users.filter((u) => {
      if (u.ouDn.toLowerCase() !== selectedDn.toLowerCase()) return false;
      if (!q) return true;
      return (
        u.displayName.toLowerCase().includes(q) ||
        u.samAccountName.toLowerCase().includes(q) ||
        u.email.toLowerCase().includes(q) ||
        u.department.toLowerCase().includes(q)
      );
    });
  }, [users, selectedDn, usersQuery]);

  const containedGroups = useMemo(() => {
    const q = groupsQuery.trim().toLowerCase();
    return groups.filter((g) => {
      if (g.ouDn.toLowerCase() !== selectedDn.toLowerCase()) return false;
      if (!q) return true;
      return (
        g.samAccountName.toLowerCase().includes(q) ||
        g.description.toLowerCase().includes(q) ||
        g.groupType.toLowerCase().includes(q)
      );
    });
  }, [groups, selectedDn, groupsQuery]);

  const usersTable = useClientTable(containedUsers, {
    defaultSortKey: 'displayName',
    defaultSortDir: 'asc',
    resetKey: `${selectedDn}:${usersQuery}`,
    getValue: (u, key) => {
      switch (key) {
        case 'displayName': return u.displayName;
        case 'samAccountName': return u.samAccountName;
        case 'department': return u.department;
        case 'status': return u.lockedOut ? 'Locked' : !u.enabled ? 'Disabled' : 'Active';
        default: return u.displayName;
      }
    },
  });

  const groupsTable = useClientTable(containedGroups, {
    defaultSortKey: 'samAccountName',
    defaultSortDir: 'asc',
    resetKey: `${selectedDn}:${groupsQuery}`,
    getValue: (g, key) => {
      switch (key) {
        case 'samAccountName': return g.samAccountName;
        case 'groupType': return `${g.groupType} ${g.groupScope}`;
        case 'members': return g.members.length;
        default: return g.samAccountName;
      }
    },
  });

  const renderBranch = (parentDn: string, depth: number): React.ReactNode => {
    const children = ous
      .filter((o) => o.parentDn.toLowerCase() === parentDn.toLowerCase())
      .filter((o) => (visibleOuSet ? visibleOuSet.has(o.dn.toLowerCase()) : true))
      .sort((a, b) => {
        if (Boolean(a.isContainer) !== Boolean(b.isContainer)) {
          return a.isContainer ? 1 : -1;
        }
        return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
      });

    return children.map((ou) => {
      const key = ou.dn.toLowerCase();
      const hasKids = ous.some(
        (o) =>
          o.parentDn.toLowerCase() === key &&
          (!visibleOuSet || visibleOuSet.has(o.dn.toLowerCase()))
      );
      const isOpen = visibleOuSet ? true : expanded.has(key);
      const isSelected = selectedDn.toLowerCase() === key;
      const Icon = ou.isContainer ? Box : Folder;
      return (
        <div key={ou.id}>
          <button
            type="button"
            onClick={() => setSelectedDn(ou.dn)}
            className={`w-full flex items-center gap-1.5 rounded-md px-2 py-1.5 text-left text-sm cursor-pointer ${
              isSelected ? 'bg-[#EBF4FF] text-[#0052A3] font-medium' : 'text-[#334155] hover:bg-[#F1F5F9]'
            }`}
            style={{ paddingLeft: `${12 + depth * 18}px` }}
          >
            {hasKids ? (
              <span
                onClick={(e) => {
                  e.stopPropagation();
                  setExpanded((prev) => {
                    const next = new Set(prev);
                    if (next.has(key)) next.delete(key);
                    else next.add(key);
                    return next;
                  });
                }}
                className="p-0.5 text-[#64748B]"
              >
                {isOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
              </span>
            ) : (
              <span className="w-4.5 shrink-0" />
            )}
            <Icon className={`h-4 w-4 shrink-0 ${isSelected ? 'text-[#0066CC]' : 'text-[#64748B]'}`} />
            <span className="truncate flex-1">{ou.name}</span>
            <span className="text-xs font-mono text-[#64748B] tabular-nums shrink-0">{ou.objectCount ?? 0}</span>
          </button>
          {hasKids && isOpen ? renderBranch(ou.dn, depth + 1) : null}
        </div>
      );
    });
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!createParent) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/ad/ous', {
        method: 'POST',
        body: JSON.stringify({ name: newName, parentDn: createParent, description: newDesc }),
      });
      onNotify(`Created OU "${newName}" under ${createParent}`);
      setCreateParent(null);
      setNewName('');
      setNewDesc('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create OU.');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/ad/ous/${encodeURIComponent(deleteTarget.id)}`, { method: 'DELETE' });
      onNotify(`Deleted OU "${deleteTarget.name}"`);
      setDeleteTarget(null);
      setSelectedDn(baseDn);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Cannot delete OU.');
    } finally {
      setBusy(false);
    }
  };

  const sourceHint =
    source === 'net-ads'
      ? 'Live AD tree via net ads / LDAP'
      : source === 'ldbsearch'
        ? 'Live AD DC tree via sam.ldb'
        : null;

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A]">Organizational Unit Tree</h1>
          <p className="mt-0.5 text-sm text-[#64748B]">
            Browse OUs and AD containers, create child OUs, and inspect contained users and groups.
            {sourceHint ? ` · ${sourceHint}` : ''}
          </p>
        </div>
        {canEdit && selectedDn ? (
          <Button
            variant="primary"
            onClick={() => {
              setCreateParent(selectedDn);
              setNewName('');
              setNewDesc('');
            }}
          >
            <FolderPlus className="h-4 w-4" />
            New Child OU
          </Button>
        ) : null}
      </div>

      {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-4 rounded-lg border border-[#E2E8F0] bg-white p-3 space-y-2">
          <TableSearchInput
            value={treeQuery}
            onChange={setTreeQuery}
            placeholder="Search OUs & containers..."
            className="w-full"
          />
          <div className="space-y-1 max-h-[65vh] overflow-y-auto pr-1">
            {baseDn ? (
              <>
                <button
                  type="button"
                  onClick={() => setSelectedDn(baseDn)}
                  className={`w-full flex items-center gap-2 rounded-md px-2.5 py-2 text-left text-sm cursor-pointer ${
                    selectedDn.toLowerCase() === baseDn.toLowerCase()
                      ? 'bg-[#EBF4FF] text-[#0052A3] font-semibold'
                      : 'text-[#0F172A] font-medium hover:bg-[#F1F5F9]'
                  }`}
                >
                  <span className="font-mono text-xs truncate flex-1">{baseDn}</span>
                  <span className="text-xs font-mono text-[#64748B] tabular-nums shrink-0">{ous.length}</span>
                </button>
                {renderBranch(baseDn, 1)}
                {!hasUsersContainerInList && (!treeQuery.trim() || 'users default container'.includes(treeQuery.trim().toLowerCase())) ? (
                  <button
                    type="button"
                    onClick={() => setSelectedDn(`CN=Users,${baseDn}`)}
                    className={`w-full flex items-center gap-2 rounded-md px-2 py-1.5 pl-7 text-left text-sm cursor-pointer ${
                      selectedDn.toLowerCase() === `CN=Users,${baseDn}`.toLowerCase()
                        ? 'bg-[#EBF4FF] text-[#0052A3] font-medium'
                        : 'text-[#334155] hover:bg-[#F1F5F9]'
                    }`}
                  >
                    <Box className="h-4 w-4 shrink-0 text-[#64748B]" />
                    <span className="truncate flex-1">Users (default container)</span>
                    <span className="text-xs font-mono text-[#64748B] tabular-nums shrink-0">{fallbackUsersCount}</span>
                  </button>
                ) : null}
                {visibleOuSet && visibleOuSet.size === 0 ? (
                  <p className="px-3 py-4 text-xs text-[#64748B] text-center">No matching OUs or containers.</p>
                ) : null}
              </>
            ) : (
              <p className="p-4 text-sm text-[#64748B]">No directory base DN detected.</p>
            )}
          </div>
        </div>

        <div className="lg:col-span-8 space-y-5">
          <div className="rounded-lg border border-[#E2E8F0] bg-white px-5 py-4 flex items-start justify-between gap-4">
            <div className="min-w-0">
              <h2 className="text-base font-semibold text-[#0F172A] truncate">
                {selectedOu ? selectedOu.name : selectedDn || 'Select a container'}
                {selectedOu?.isContainer ? (
                  <span className="ml-2 text-xs font-normal text-[#64748B]">· Built-in container</span>
                ) : null}
              </h2>
              <p className="font-mono text-xs text-[#64748B] mt-0.5 truncate">{selectedDn}</p>
              {selectedOu?.description ? (
                <p className="text-xs text-[#475569] mt-1">{selectedOu.description}</p>
              ) : null}
            </div>
            {canEdit && selectedOu && !selectedOu.builtIn && !selectedOu.isContainer ? (
              <Button variant="ghost" size="sm" onClick={() => setDeleteTarget(selectedOu)}>
                <Trash2 className="h-4 w-4 text-[#B91C1C]" />
              </Button>
            ) : null}
          </div>

          {/* Contained Users Table */}
          <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#E2E8F0] px-5 py-3.5">
              <h3 className="text-sm font-semibold text-[#0F172A]">
                Users <span className="text-[#64748B] font-mono text-xs font-normal tabular-nums">({containedUsers.length})</span>
              </h3>
              <TableSearchInput
                value={usersQuery}
                onChange={setUsersQuery}
                placeholder="Search users in container..."
                className="w-full sm:w-64"
              />
            </div>
            {usersTable.visibleRows.length === 0 ? (
              <p className="px-5 py-6 text-xs text-[#64748B]">No user accounts match in this container.</p>
            ) : (
              <>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                      <tr>
                        <SortableHeader label="Display Name" sortKey="displayName" activeKey={usersTable.sortKey} sortDir={usersTable.sortDir} onSort={usersTable.toggleSort} />
                        <SortableHeader label="Username" sortKey="samAccountName" activeKey={usersTable.sortKey} sortDir={usersTable.sortDir} onSort={usersTable.toggleSort} className="px-4" />
                        <SortableHeader label="Department" sortKey="department" activeKey={usersTable.sortKey} sortDir={usersTable.sortDir} onSort={usersTable.toggleSort} className="px-4" />
                        <SortableHeader label="Status" sortKey="status" activeKey={usersTable.sortKey} sortDir={usersTable.sortDir} onSort={usersTable.toggleSort} align="right" className="px-5" />
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#E2E8F0]">
                      {usersTable.visibleRows.map((u) => (
                        <tr key={u.id} className="hover:bg-[#F8FAFC]">
                          <td className="px-5 py-2.5 font-medium text-[#0F172A]">{u.displayName}</td>
                          <td className="px-4 py-2.5 font-mono text-xs text-[#334155]">{u.samAccountName}</td>
                          <td className="px-4 py-2.5 text-xs text-[#64748B]">{u.department || '—'}</td>
                          <td className="px-5 py-2.5 text-right text-xs text-[#475569] whitespace-nowrap">
                            {u.lockedOut ? 'Locked' : u.enabled ? 'Enabled' : 'Disabled'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <TableFooter
                  startOffset={usersTable.startOffset}
                  visibleCount={usersTable.visibleRows.length}
                  total={usersTable.total}
                  hasMore={usersTable.hasMore}
                  pageSize={usersTable.pageSize}
                  currentPage={usersTable.currentPage}
                  totalPages={usersTable.totalPages}
                  onLoadMore={usersTable.loadMore}
                  onGoToPage={usersTable.goToPage}
                  sentinelRef={usersTable.sentinelRef}
                />
              </>
            )}
          </section>

          {/* Contained Groups Table */}
          <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#E2E8F0] px-5 py-3.5">
              <h3 className="text-sm font-semibold text-[#0F172A]">
                Groups <span className="text-[#64748B] font-mono text-xs font-normal tabular-nums">({containedGroups.length})</span>
              </h3>
              <TableSearchInput
                value={groupsQuery}
                onChange={setGroupsQuery}
                placeholder="Search groups in container..."
                className="w-full sm:w-64"
              />
            </div>
            {groupsTable.visibleRows.length === 0 ? (
              <p className="px-5 py-6 text-xs text-[#64748B]">No groups match in this container.</p>
            ) : (
              <>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                      <tr>
                        <SortableHeader label="Group Name" sortKey="samAccountName" activeKey={groupsTable.sortKey} sortDir={groupsTable.sortDir} onSort={groupsTable.toggleSort} />
                        <SortableHeader label="Type & Scope" sortKey="groupType" activeKey={groupsTable.sortKey} sortDir={groupsTable.sortDir} onSort={groupsTable.toggleSort} className="px-4" />
                        <SortableHeader label="Members" sortKey="members" activeKey={groupsTable.sortKey} sortDir={groupsTable.sortDir} onSort={groupsTable.toggleSort} align="right" className="px-5" />
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#E2E8F0]">
                      {groupsTable.visibleRows.map((g) => (
                        <tr key={g.id} className="hover:bg-[#F8FAFC]">
                          <td className="px-5 py-2.5">
                            <p className="font-medium text-[#0F172A]">{g.samAccountName}</p>
                            {g.description ? <p className="text-xs text-[#64748B]">{g.description}</p> : null}
                          </td>
                          <td className="px-4 py-2.5 text-xs text-[#475569] capitalize whitespace-nowrap">
                            {g.groupType} · {g.groupScope.replace('_', ' ')}
                          </td>
                          <td className="px-5 py-2.5 text-right font-mono text-xs text-[#0F172A] tabular-nums">
                            {g.members.length}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <TableFooter
                  startOffset={groupsTable.startOffset}
                  visibleCount={groupsTable.visibleRows.length}
                  total={groupsTable.total}
                  hasMore={groupsTable.hasMore}
                  pageSize={groupsTable.pageSize}
                  currentPage={groupsTable.currentPage}
                  totalPages={groupsTable.totalPages}
                  onLoadMore={groupsTable.loadMore}
                  onGoToPage={groupsTable.goToPage}
                  sentinelRef={groupsTable.sentinelRef}
                />
              </>
            )}
          </section>
        </div>
      </div>

      {createParent ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-[#0F172A]/30" onClick={() => setCreateParent(null)} />
          <form
            onSubmit={handleCreate}
            className="relative z-10 w-full max-w-md rounded-lg border border-[#E2E8F0] bg-white p-6 shadow-xl space-y-4"
          >
            <h3 className="text-base font-semibold text-[#0F172A]">Create Organizational Unit</h3>
            <Field label="Parent DN">
              <input type="text" value={createParent} readOnly className={`${monoInputCls} bg-[#F8FAFC]`} />
            </Field>
            <Field label="OU Name" required>
              <input
                type="text"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                className={inputCls}
                placeholder="Finance"
                autoFocus
                required
              />
            </Field>
            <Field label="Description">
              <input
                type="text"
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                className={inputCls}
                placeholder="Optional description"
              />
            </Field>
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="secondary" onClick={() => setCreateParent(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? 'Creating...' : 'Create OU'}
              </Button>
            </div>
          </form>
        </div>
      ) : null}

      <ConfirmModal
        open={deleteTarget !== null}
        title={`Delete OU "${deleteTarget?.name}"?`}
        description="Only empty Organizational Units without child OUs, users, or groups can be deleted."
        confirmLabel="Delete OU"
        onConfirm={handleDelete}
        onCancel={() => setDeleteTarget(null)}
        busy={busy}
      />
    </div>
  );
}
