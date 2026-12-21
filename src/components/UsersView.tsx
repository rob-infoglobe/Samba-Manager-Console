import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { FolderInput, KeyRound, Plus, Trash2, Unlock, X } from 'lucide-react';
import type { AdGroup, AdUser, AuthUser, OrganizationalUnit } from '../types.ts';
import { apiFetch, formatOuPath, formatRelativeTime } from '../api.ts';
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
  ToggleSwitch,
} from './UiPrimitives.tsx';
import {
  PAGE_SIZE,
  SortableHeader,
  TableFooter,
  TableSearchInput,
  useScrollSentinel,
  useSortState,
} from './TableControls.tsx';

type UserTab = 'identity' | 'org' | 'account' | 'profile' | 'groups';

function makeEmptyUser(baseDn: string | null): AdUser & { password: string } {
  return {
    id: '',
    dn: '',
    samAccountName: '',
    userPrincipalName: '',
    firstName: '',
    lastName: '',
    displayName: '',
    email: '',
    description: '',
    title: '',
    department: '',
    company: '',
    office: '',
    telephoneNumber: '',
    mobile: '',
    streetAddress: '',
    city: '',
    state: '',
    postalCode: '',
    country: 'US',
    profilePath: '',
    scriptPath: '',
    homeDrive: 'H:',
    homeDirectory: '',
    uidNumber: '',
    gidNumber: '',
    loginShell: '/bin/bash',
    unixHomeDirectory: '',
    enabled: true,
    lockedOut: false,
    mustChangePassword: false,
    cannotChangePassword: false,
    passwordNeverExpires: false,
    accountExpires: '',
    ouDn: baseDn ? `CN=Users,${baseDn}` : '',
    primaryGroup: 'Domain Users',
    memberOf: ['Domain Users'],
    lastLogon: null,
    createdAt: '',
    password: '',
  };
}

export function UsersView({
  user,
  baseDn,
  onNotify,
}: {
  user: AuthUser;
  baseDn: string | null;
  onNotify: (msg: string) => void;
}) {
  const canEdit = user.role === 'root' || user.capabilities.manageUsers;
  const [users, setUsers] = useState<AdUser[]>([]);
  const [groups, setGroups] = useState<AdGroup[]>([]);
  const [ous, setOus] = useState<OrganizationalUnit[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'enabled' | 'disabled'>('all');
  const [totalUsers, setTotalUsers] = useState(0);
  const [startOffset, setStartOffset] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const { sortKey, sortDir, toggleSort } = useSortState('displayName', 'asc');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [isNew, setIsNew] = useState(false);
  const [tab, setTab] = useState<UserTab>('identity');
  const [groupFilter, setGroupFilter] = useState('');
  const [editing, setEditing] = useState<(AdUser & { password?: string }) | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Action modals
  const [deleteTarget, setDeleteTarget] = useState<AdUser | null>(null);
  const [pwTarget, setPwTarget] = useState<AdUser | null>(null);
  const [newPassword, setNewPassword] = useState('');
  const [pwMustChange, setPwMustChange] = useState(true);
  const [moveTarget, setMoveTarget] = useState<AdUser | null>(null);
  const [moveOuDn, setMoveOuDn] = useState('');

  const fetchUsersPage = useCallback(
    async (offset: number, append: boolean) => {
      if (append) setLoadingMore(true);
      else setLoading(true);
      try {
        const params = new URLSearchParams({
          offset: String(offset),
          limit: String(PAGE_SIZE),
          search: query.trim(),
          status: statusFilter,
          sortKey,
          sortDir,
        });
        const uRes = await apiFetch<{
          users: AdUser[];
          total: number;
          offset: number;
          hasMore: boolean;
        }>(`/api/ad/users?${params.toString()}`);
        setUsers((prev) => (append ? [...prev, ...uRes.users] : uRes.users));
        setTotalUsers(uRes.total);
        if (!append) setStartOffset(uRes.offset);
        setHasMore(uRes.hasMore);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load AD users.');
      } finally {
        if (append) setLoadingMore(false);
        else setLoading(false);
      }
    },
    [query, statusFilter, sortKey, sortDir]
  );

  const loadMeta = useCallback(async () => {
    try {
      const [gRes, oRes] = await Promise.all([
        apiFetch<{ groups: AdGroup[] }>('/api/ad/groups'),
        apiFetch<{ ous: OrganizationalUnit[] }>('/api/ad/ous'),
      ]);
      setGroups(gRes.groups);
      setOus(oRes.ous);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load AD metadata.');
    }
  }, []);

  const load = useCallback(async () => {
    await Promise.all([fetchUsersPage(0, false), loadMeta()]);
  }, [fetchUsersPage, loadMeta]);

  useEffect(() => {
    loadMeta();
  }, [loadMeta]);

  useEffect(() => {
    const handle = window.setTimeout(() => {
      fetchUsersPage(0, false);
    }, query ? 180 : 0);
    return () => window.clearTimeout(handle);
  }, [fetchUsersPage, query]);

  const handleLoadMore = useCallback(() => {
    if (loadingMore || loading || !hasMore) return;
    fetchUsersPage(startOffset + users.length, true);
  }, [loadingMore, loading, hasMore, fetchUsersPage, startOffset, users.length]);

  const handleGoToPage = useCallback(
    (page: number) => {
      const nextOffset = Math.max(0, (page - 1) * PAGE_SIZE);
      fetchUsersPage(nextOffset, false);
    },
    [fetchUsersPage]
  );

  const sentinelRef = useScrollSentinel(handleLoadMore, hasMore && !loadingMore && !loading);

  const currentPage = Math.floor(startOffset / PAGE_SIZE) + 1;
  const totalPages = Math.max(1, Math.ceil(totalUsers / PAGE_SIZE));

  const ouOptions = useMemo(() => {
    const seen = new Set<string>();
    const opts: Array<{ dn: string; label: string }> = [];
    const add = (dn: string) => {
      const key = dn.toLowerCase();
      if (!dn || seen.has(key)) return;
      seen.add(key);
      opts.push({ dn, label: formatOuPath(dn) });
    };
    if (baseDn) add(`CN=Users,${baseDn}`);
    for (const ou of ous) add(ou.dn);
    if (moveTarget?.ouDn) add(moveTarget.ouDn);
    if (editing?.ouDn) add(editing.ouDn);
    return opts.sort((a, b) => a.label.localeCompare(b.label, undefined, { numeric: true, sensitivity: 'base' }));
  }, [ous, baseDn, moveTarget, editing]);

  const sortedGroups = useMemo(
    () =>
      [...groups].sort((a, b) =>
        a.samAccountName.localeCompare(b.samAccountName, undefined, { numeric: true, sensitivity: 'base' })
      ),
    [groups]
  );

  const groupsBySamLower = useMemo(() => {
    const map = new Map<string, AdGroup>();
    for (const g of groups) map.set(g.samAccountName.toLowerCase(), g);
    return map;
  }, [groups]);

  const filteredGroups = useMemo(() => {
    const q = groupFilter.trim().toLowerCase();
    if (!q) return sortedGroups;
    return sortedGroups.filter(
      (g) =>
        g.samAccountName.toLowerCase().includes(q) ||
        g.description.toLowerCase().includes(q) ||
        g.ouDn.toLowerCase().includes(q)
    );
  }, [sortedGroups, groupFilter]);

  const groupedFilteredGroups = useMemo(() => {
    const custom: AdGroup[] = [];
    const defaultAd: AdGroup[] = [];
    const builtIn: AdGroup[] = [];
    for (const grp of filteredGroups) {
      const cat = grp.category ?? (grp.builtIn ? 'builtin' : 'custom');
      if (cat === 'default') defaultAd.push(grp);
      else if (cat === 'builtin') builtIn.push(grp);
      else custom.push(grp);
    }
    return [
      { key: 'custom', title: 'Created Groups', items: custom },
      { key: 'default', title: 'Default Active Directory Groups', items: defaultAd },
      { key: 'builtin', title: 'Built-in Groups', items: builtIn },
    ].filter((section) => section.items.length > 0);
  }, [filteredGroups]);

  const formatGroupCategoryLabel = (grp: AdGroup | undefined): string => {
    if (!grp) return '';
    if (grp.category === 'default') return 'Default AD';
    if (grp.category === 'builtin') return 'Built-in';
    if (grp.category === 'custom') return 'Created';
    return grp.builtIn ? 'Built-in' : 'Created';
  };

  const filtered = users;

  const openCreate = () => {
    setEditing(makeEmptyUser(baseDn));
    setGroupFilter('');
    setIsNew(true);
    setTab('identity');
    setError(null);
    setDrawerOpen(true);
  };

  const openEdit = (target: AdUser) => {
    setEditing(JSON.parse(JSON.stringify(target)) as AdUser);
    setGroupFilter('');
    setIsNew(false);
    setTab('identity');
    setError(null);
    setDrawerOpen(true);
  };

  const handleSave = async () => {
    if (!editing) return;
    setBusy(true);
    setError(null);
    try {
      if (isNew) {
        await apiFetch('/api/ad/users', { method: 'POST', body: JSON.stringify(editing) });
        onNotify(`Created AD user ${editing.samAccountName}`);
      } else {
        await apiFetch(`/api/ad/users/${encodeURIComponent(editing.id)}`, {
          method: 'PUT',
          body: JSON.stringify(editing),
        });
        onNotify(`Updated AD user ${editing.samAccountName}`);
      }
      setDrawerOpen(false);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save AD user.');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/ad/users/${encodeURIComponent(deleteTarget.id)}`, { method: 'DELETE' });
      onNotify(`Deleted AD user ${deleteTarget.samAccountName}`);
      setDeleteTarget(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete AD user.');
    } finally {
      setBusy(false);
    }
  };

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pwTarget) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/ad/users/${encodeURIComponent(pwTarget.id)}/password`, {
        method: 'POST',
        body: JSON.stringify({ password: newPassword, mustChangePassword: pwMustChange }),
      });
      onNotify(`Reset password for ${pwTarget.samAccountName}`);
      setPwTarget(null);
      setNewPassword('');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Password reset failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleUnlock = async (target: AdUser) => {
    try {
      await apiFetch(`/api/ad/users/${encodeURIComponent(target.id)}/unlock`, { method: 'POST' });
      onNotify(`Unlocked ${target.samAccountName}`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to unlock account.');
    }
  };

  const handleMove = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!moveTarget || !moveOuDn) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/ad/users/${encodeURIComponent(moveTarget.id)}/move`, {
        method: 'POST',
        body: JSON.stringify({ targetOuDn: moveOuDn }),
      });
      const targetLabel = moveTarget.displayName
        ? `${moveTarget.displayName} (${moveTarget.samAccountName})`
        : moveTarget.samAccountName;
      onNotify(`Moved ${targetLabel} to ${formatOuPath(moveOuDn)}`);
      setMoveTarget(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed moving user.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A]">Active Directory Users</h1>
          <p className="mt-0.5 text-sm text-[#64748B]">
            Create, edit, move, and manage passwords, profiles, RFC2307 attributes, and group memberships.
          </p>
        </div>
        {canEdit ? (
          <Button variant="primary" onClick={openCreate}>
            <Plus className="h-4 w-4" />
            New AD User
          </Button>
        ) : null}
      </div>

      {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}

      <div className="flex flex-col sm:flex-row sm:items-center gap-3 justify-between">
        <TableSearchInput
          value={query}
          onChange={setQuery}
          placeholder="Search username, display name, email, OU..."
          className="flex-1 max-w-sm"
        />
        <div className="inline-flex items-center gap-1 rounded-md bg-[#E2E8F0]/60 p-1">
          {(['all', 'enabled', 'disabled'] as const).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setStatusFilter(f)}
              className={`px-3 py-1.5 text-xs font-medium rounded capitalize cursor-pointer whitespace-nowrap ${
                statusFilter === f ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569] hover:text-[#0F172A]'
              }`}
            >
              {f}
            </button>
          ))}
        </div>
      </div>

      {loading ? (
        <div className="rounded-lg border border-[#E2E8F0] bg-white p-6 space-y-3">
          {[1, 2, 3].map((i) => (
            <div key={i} className="h-10 rounded bg-[#F1F5F9] animate-pulse" />
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No AD users found"
          description="Try clearing your search filter or create a new Active Directory user account."
          action={canEdit ? <Button variant="primary" onClick={openCreate}>New AD User</Button> : undefined}
        />
      ) : (
        <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                <tr>
                  <SortableHeader label="User" sortKey="displayName" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} />
                  <SortableHeader label="Username / UPN" sortKey="samAccountName" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} className="px-4" />
                  <SortableHeader label="Department" sortKey="department" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} className="px-4" />
                  <SortableHeader label="Status" sortKey="status" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} className="px-4" />
                  <SortableHeader label="Last Logon" sortKey="lastLogon" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} className="px-4" />
                  <th className="px-5 py-3 text-xs font-semibold uppercase tracking-wider text-[#64748B] text-right whitespace-nowrap">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {filtered.map((u) => (
                  <tr key={u.id} className="hover:bg-[#F8FAFC]">
                    <td className="px-5 py-3">
                      <p className="font-medium text-[#0F172A]">{u.displayName}</p>
                      <p className="text-xs text-[#64748B] truncate max-w-[260px]" title={u.ouDn}>
                        {formatOuPath(u.ouDn)}
                      </p>
                    </td>
                    <td className="px-4 py-3">
                      <p className="font-mono text-xs text-[#0F172A]">{u.samAccountName}</p>
                      <p className="font-mono text-xs text-[#64748B]">{u.userPrincipalName}</p>
                    </td>
                    <td className="px-4 py-3 text-xs text-[#334155]">
                      {u.department || '—'}
                      {u.title ? <span className="text-[#64748B]"> · {u.title}</span> : null}
                    </td>
                    <td className="px-4 py-3 text-xs whitespace-nowrap">
                      {u.lockedOut ? (
                        <StatusText tone="warn">Locked out</StatusText>
                      ) : u.enabled ? (
                        <StatusText tone="ok">Enabled</StatusText>
                      ) : (
                        <StatusText tone="danger">Disabled</StatusText>
                      )}
                      {u.mustChangePassword ? (
                        <>
                          <span className="text-[#94A3B8] mx-1.5">·</span>
                          <span className="text-[#B45309]">Pwd reset req</span>
                        </>
                      ) : null}
                    </td>
                    <td className="px-4 py-3 text-xs font-mono text-[#64748B] whitespace-nowrap">
                      {formatRelativeTime(u.lastLogon)}
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <Button variant="ghost" size="sm" onClick={() => openEdit(u)}>
                          {canEdit ? 'Edit' : 'View'}
                        </Button>
                        {canEdit ? (
                          <>
                            <Button
                              variant="ghost"
                              size="sm"
                              title="Reset password"
                              onClick={() => {
                                setPwTarget(u);
                                setNewPassword('');
                                setPwMustChange(true);
                              }}
                            >
                              <KeyRound className="h-3.5 w-3.5" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              title="Move to OU"
                              onClick={() => {
                                setMoveTarget(u);
                                setMoveOuDn(u.ouDn);
                              }}
                            >
                              <FolderInput className="h-3.5 w-3.5" />
                            </Button>
                            {u.lockedOut ? (
                              <Button variant="ghost" size="sm" title="Unlock account" onClick={() => handleUnlock(u)}>
                                <Unlock className="h-3.5 w-3.5 text-[#B45309]" />
                              </Button>
                            ) : null}
                            {u.samAccountName.toLowerCase() !== 'administrator' ? (
                              <Button variant="ghost" size="sm" title="Delete user" onClick={() => setDeleteTarget(u)}>
                                <Trash2 className="h-3.5 w-3.5 text-[#B91C1C]" />
                              </Button>
                            ) : null}
                          </>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <TableFooter
            startOffset={startOffset}
            visibleCount={users.length}
            total={totalUsers}
            hasMore={hasMore}
            loadingMore={loadingMore}
            pageSize={PAGE_SIZE}
            currentPage={currentPage}
            totalPages={totalPages}
            onLoadMore={handleLoadMore}
            onGoToPage={handleGoToPage}
            sentinelRef={sentinelRef}
          />
        </div>
      )}

      {/* User Editor Drawer */}
      <Drawer
        open={drawerOpen}
        title={isNew ? 'Create Active Directory User' : `Edit User: ${editing?.displayName || ''}`}
        subtitle={editing?.dn || undefined}
        onClose={() => setDrawerOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDrawerOpen(false)}>
              Cancel
            </Button>
            {canEdit ? (
              <Button variant="primary" onClick={handleSave} disabled={busy}>
                {busy ? 'Saving...' : isNew ? 'Create User' : 'Save Attributes'}
              </Button>
            ) : null}
          </>
        }
      >
        {editing ? (
          <div className="space-y-5">
            {error ? <NoticeBanner tone="error">{error}</NoticeBanner> : null}

            <div className="flex flex-wrap items-center gap-1 rounded-md bg-[#F1F5F9] p-1">
              {(
                [
                  { id: 'identity', label: 'Identity' },
                  { id: 'org', label: 'Organization' },
                  { id: 'account', label: 'Account' },
                  { id: 'profile', label: 'Profile & POSIX' },
                  { id: 'groups', label: `Groups (${editing.memberOf.length})` },
                ] as Array<{ id: UserTab; label: string }>
              ).map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setTab(t.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap cursor-pointer ${
                    tab === t.id ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569] hover:text-[#0F172A]'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            {tab === 'identity' ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <Field label="First Name">
                  <input
                    type="text"
                    value={editing.firstName}
                    onChange={(e) => setEditing({ ...editing, firstName: e.target.value })}
                    className={inputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <Field label="Last Name">
                  <input
                    type="text"
                    value={editing.lastName}
                    onChange={(e) => setEditing({ ...editing, lastName: e.target.value })}
                    className={inputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <Field label="Display Name">
                  <input
                    type="text"
                    value={editing.displayName}
                    onChange={(e) => setEditing({ ...editing, displayName: e.target.value })}
                    className={inputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <Field label="Username (sAMAccountName)" required>
                  <input
                    type="text"
                    value={editing.samAccountName}
                    onChange={(e) => setEditing({ ...editing, samAccountName: e.target.value })}
                    className={monoInputCls}
                    disabled={!isNew || !canEdit}
                  />
                </Field>
                <Field label="User Principal Name (UPN)">
                  <input
                    type="text"
                    value={editing.userPrincipalName}
                    onChange={(e) => setEditing({ ...editing, userPrincipalName: e.target.value })}
                    className={monoInputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <Field label="Email Address">
                  <input
                    type="email"
                    value={editing.email}
                    onChange={(e) => setEditing({ ...editing, email: e.target.value })}
                    className={inputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <div className="sm:col-span-2">
                  <Field label="Organizational Unit (OU)">
                    <select
                      value={editing.ouDn}
                      onChange={(e) => setEditing({ ...editing, ouDn: e.target.value })}
                      className={inputCls}
                      disabled={!isNew || !canEdit}
                    >
                      {ouOptions.map((o) => (
                        <option key={o.dn} value={o.dn} title={o.dn}>
                          {o.label}
                        </option>
                      ))}
                    </select>
                  </Field>
                </div>
                <div className="sm:col-span-2">
                  <Field label="Description">
                    <input
                      type="text"
                      value={editing.description}
                      onChange={(e) => setEditing({ ...editing, description: e.target.value })}
                      className={inputCls}
                      disabled={!canEdit}
                    />
                  </Field>
                </div>
              </div>
            ) : null}

            {tab === 'org' ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <Field label="Job Title">
                  <input
                    type="text"
                    value={editing.title}
                    onChange={(e) => setEditing({ ...editing, title: e.target.value })}
                    className={inputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <Field label="Department">
                  <input
                    type="text"
                    value={editing.department}
                    onChange={(e) => setEditing({ ...editing, department: e.target.value })}
                    className={inputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <Field label="Company">
                  <input
                    type="text"
                    value={editing.company}
                    onChange={(e) => setEditing({ ...editing, company: e.target.value })}
                    className={inputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <Field label="Office">
                  <input
                    type="text"
                    value={editing.office}
                    onChange={(e) => setEditing({ ...editing, office: e.target.value })}
                    className={inputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <Field label="Telephone">
                  <input
                    type="text"
                    value={editing.telephoneNumber}
                    onChange={(e) => setEditing({ ...editing, telephoneNumber: e.target.value })}
                    className={monoInputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <Field label="Mobile">
                  <input
                    type="text"
                    value={editing.mobile}
                    onChange={(e) => setEditing({ ...editing, mobile: e.target.value })}
                    className={monoInputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <div className="sm:col-span-2">
                  <Field label="Street Address">
                    <input
                      type="text"
                      value={editing.streetAddress}
                      onChange={(e) => setEditing({ ...editing, streetAddress: e.target.value })}
                      className={inputCls}
                      disabled={!canEdit}
                    />
                  </Field>
                </div>
                <Field label="City">
                  <input
                    type="text"
                    value={editing.city}
                    onChange={(e) => setEditing({ ...editing, city: e.target.value })}
                    className={inputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <Field label="State / Province">
                  <input
                    type="text"
                    value={editing.state}
                    onChange={(e) => setEditing({ ...editing, state: e.target.value })}
                    className={inputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <Field label="Postal Code">
                  <input
                    type="text"
                    value={editing.postalCode}
                    onChange={(e) => setEditing({ ...editing, postalCode: e.target.value })}
                    className={monoInputCls}
                    disabled={!canEdit}
                  />
                </Field>
                <Field label="Country Code (ISO)">
                  <input
                    type="text"
                    maxLength={2}
                    value={editing.country}
                    onChange={(e) => setEditing({ ...editing, country: e.target.value.toUpperCase() })}
                    className={monoInputCls}
                    disabled={!canEdit}
                  />
                </Field>
              </div>
            ) : null}

            {tab === 'account' ? (
              <div className="space-y-4">
                {isNew ? (
                  <Field
                    label="Initial Password"
                    hint="8+ chars with at least 3 of: upper, lower, number, symbol"
                    required
                  >
                    <input
                      type="password"
                      value={editing.password || ''}
                      onChange={(e) => setEditing({ ...editing, password: e.target.value })}
                      className={inputCls}
                      autoComplete="new-password"
                    />
                  </Field>
                ) : null}

                <div className="divide-y divide-[#E2E8F0] border-t border-b border-[#E2E8F0]">
                  <ToggleSwitch
                    checked={editing.enabled}
                    onChange={(v) => setEditing({ ...editing, enabled: v })}
                    label="Account enabled"
                    description="Disabled accounts cannot sign in to domain workstations or SMB shares."
                    disabled={!canEdit}
                  />
                  <ToggleSwitch
                    checked={editing.mustChangePassword}
                    onChange={(v) => setEditing({ ...editing, mustChangePassword: v })}
                    label="User must change password at next logon"
                    disabled={!canEdit}
                  />
                  <ToggleSwitch
                    checked={editing.cannotChangePassword}
                    onChange={(v) => setEditing({ ...editing, cannotChangePassword: v })}
                    label="User cannot change password"
                    disabled={!canEdit}
                  />
                  <ToggleSwitch
                    checked={editing.passwordNeverExpires}
                    onChange={(v) => setEditing({ ...editing, passwordNeverExpires: v })}
                    label="Password never expires"
                    disabled={!canEdit}
                  />
                </div>

                <Field label="Account Expires Date" hint="Leave empty for never">
                  <input
                    type="date"
                    value={editing.accountExpires}
                    onChange={(e) => setEditing({ ...editing, accountExpires: e.target.value })}
                    className={monoInputCls}
                    disabled={!canEdit}
                  />
                </Field>
              </div>
            ) : null}

            {tab === 'profile' ? (
              <div className="space-y-5">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <Field label="Profile Path">
                    <input
                      type="text"
                      value={editing.profilePath}
                      onChange={(e) => setEditing({ ...editing, profilePath: e.target.value })}
                      className={monoInputCls}
                      placeholder="\\dc01\profiles\user"
                      disabled={!canEdit}
                    />
                  </Field>
                  <Field label="Logon Script">
                    <input
                      type="text"
                      value={editing.scriptPath}
                      onChange={(e) => setEditing({ ...editing, scriptPath: e.target.value })}
                      className={monoInputCls}
                      placeholder="logon.bat"
                      disabled={!canEdit}
                    />
                  </Field>
                  <Field label="Home Drive">
                    <input
                      type="text"
                      value={editing.homeDrive}
                      onChange={(e) => setEditing({ ...editing, homeDrive: e.target.value })}
                      className={monoInputCls}
                      placeholder="H:"
                      disabled={!canEdit}
                    />
                  </Field>
                  <Field label="Home Directory (SMB)">
                    <input
                      type="text"
                      value={editing.homeDirectory}
                      onChange={(e) => setEditing({ ...editing, homeDirectory: e.target.value })}
                      className={monoInputCls}
                      placeholder="\\fs01\homes\user"
                      disabled={!canEdit}
                    />
                  </Field>
                </div>
                <div className="border-t border-[#E2E8F0] pt-4">
                  <p className="text-sm font-semibold text-[#0F172A] mb-3">RFC2307 Unix / POSIX Attributes</p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <Field label="UID Number">
                      <input
                        type="text"
                        value={editing.uidNumber}
                        onChange={(e) => setEditing({ ...editing, uidNumber: e.target.value })}
                        className={monoInputCls}
                        placeholder="10520"
                        disabled={!canEdit}
                      />
                    </Field>
                    <Field label="Primary GID Number">
                      <input
                        type="text"
                        value={editing.gidNumber}
                        onChange={(e) => setEditing({ ...editing, gidNumber: e.target.value })}
                        className={monoInputCls}
                        placeholder="10513"
                        disabled={!canEdit}
                      />
                    </Field>
                    <Field label="Login Shell">
                      <input
                        type="text"
                        value={editing.loginShell}
                        onChange={(e) => setEditing({ ...editing, loginShell: e.target.value })}
                        className={monoInputCls}
                        placeholder="/bin/bash"
                        disabled={!canEdit}
                      />
                    </Field>
                    <Field label="Unix Home Directory">
                      <input
                        type="text"
                        value={editing.unixHomeDirectory}
                        onChange={(e) => setEditing({ ...editing, unixHomeDirectory: e.target.value })}
                        className={monoInputCls}
                        placeholder="/home/user"
                        disabled={!canEdit}
                      />
                    </Field>
                  </div>
                </div>
              </div>
            ) : null}

            {tab === 'groups' ? (
              <div className="space-y-4">
                <p className="text-xs text-[#64748B]">
                  Select Active Directory groups this user belongs to. Primary group:{' '}
                  <span className="font-mono text-[#0F172A]">{editing.primaryGroup}</span>
                </p>

                <div className="space-y-2">
                  <p className="text-[13px] font-medium text-[#0F172A]">
                    Current Memberships ({editing.memberOf.length})
                  </p>
                  {editing.memberOf.length === 0 ? (
                    <p className="rounded-md border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-3.5 py-2.5 text-xs text-[#64748B]">
                      This user is not listed as a member of any groups.
                    </p>
                  ) : (
                    <div className="rounded-md border border-[#E2E8F0] divide-y divide-[#E2E8F0] max-h-48 overflow-y-auto bg-[#F8FAFC]">
                      {[...editing.memberOf]
                        .sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }))
                        .map((groupName) => {
                          const grp = groupsBySamLower.get(groupName.toLowerCase());
                          const isPrimary = groupName.toLowerCase() === editing.primaryGroup.toLowerCase();
                          const catLabel = formatGroupCategoryLabel(grp);
                          return (
                            <div
                              key={groupName}
                              className="flex items-center justify-between gap-3 px-3.5 py-2 text-sm"
                            >
                              <div className="min-w-0">
                                <span className="font-medium text-[#0F172A]">{groupName}</span>
                                {isPrimary ? (
                                  <span className="ml-2 text-xs text-[#64748B]">(primary)</span>
                                ) : null}
                                {catLabel ? (
                                  <span className="ml-2 text-xs text-[#64748B]">· {catLabel}</span>
                                ) : null}
                              </div>
                              {canEdit && !isPrimary ? (
                                <button
                                  type="button"
                                  onClick={() =>
                                    setEditing({
                                      ...editing,
                                      memberOf: editing.memberOf.filter(
                                        (m) => m.toLowerCase() !== groupName.toLowerCase()
                                      ),
                                    })
                                  }
                                  className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs text-[#B91C1C] hover:bg-[#FEE2E2]/60 cursor-pointer shrink-0"
                                  aria-label={`Remove from ${groupName}`}
                                >
                                  <X className="h-3 w-3" />
                                  Remove
                                </button>
                              ) : null}
                            </div>
                          );
                        })}
                    </div>
                  )}
                </div>

                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-[13px] font-medium text-[#0F172A]">All Available Groups</p>
                    <input
                      type="text"
                      value={groupFilter}
                      onChange={(e) => setGroupFilter(e.target.value)}
                      placeholder="Filter groups..."
                      className={`${inputCls} text-xs py-1 max-w-[200px]`}
                    />
                  </div>
                  <div className="rounded-md border border-[#E2E8F0] max-h-80 overflow-y-auto bg-white">
                    {groupedFilteredGroups.length === 0 ? (
                      <p className="px-3.5 py-4 text-xs text-[#64748B] text-center">
                        No groups match your filter.
                      </p>
                    ) : (
                      groupedFilteredGroups.map((section, sectionIdx) => (
                        <div
                          key={section.key}
                          className={sectionIdx > 0 ? 'border-t border-[#E2E8F0]' : undefined}
                        >
                          <div className="sticky top-0 z-10 flex items-center justify-between gap-2 border-b border-[#E2E8F0] bg-[#F9FAFB] px-3.5 py-2">
                            <span className="text-[11px] font-semibold uppercase tracking-wider text-[#475569]">
                              {section.title}
                            </span>
                            <span className="text-[11px] font-medium text-[#64748B] tabular-nums">
                              {section.items.length}
                            </span>
                          </div>
                          <div className="divide-y divide-[#E2E8F0]">
                            {section.items.map((grp) => {
                              const checked = editing.memberOf.some(
                                (m) => m.toLowerCase() === grp.samAccountName.toLowerCase()
                              );
                              const isPrimary = grp.samAccountName.toLowerCase() === editing.primaryGroup.toLowerCase();
                              return (
                                <label
                                  key={grp.id}
                                  className={`flex items-start gap-3 px-3.5 py-2.5 text-sm cursor-pointer ${
                                    checked ? 'bg-[#EBF4FF]/60 hover:bg-[#EBF4FF]' : 'hover:bg-[#F8FAFC]'
                                  }`}
                                >
                                  <input
                                    type="checkbox"
                                    checked={checked}
                                    disabled={!canEdit || isPrimary}
                                    onChange={() => {
                                      const next = checked
                                        ? editing.memberOf.filter(
                                            (m) => m.toLowerCase() !== grp.samAccountName.toLowerCase()
                                          )
                                        : [...editing.memberOf, grp.samAccountName];
                                      setEditing({ ...editing, memberOf: next });
                                    }}
                                    className="mt-1 h-4 w-4 rounded border-[#CBD5E1] accent-[#0066CC]"
                                  />
                                  <div className="min-w-0 flex-1">
                                    <p className="font-medium text-[#0F172A] truncate">
                                      {grp.samAccountName}
                                      {isPrimary ? <span className="ml-2 text-xs text-[#64748B]">(primary)</span> : null}
                                    </p>
                                    <p className="text-xs text-[#64748B] truncate" title={grp.description ? undefined : grp.ouDn}>
                                      {grp.description || formatOuPath(grp.ouDn)}
                                    </p>
                                  </div>
                                </label>
                              );
                            })}
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            ) : null}
          </div>
        ) : null}
      </Drawer>

      {/* Password Reset Modal */}
      {pwTarget ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-[#0F172A]/30" onClick={() => setPwTarget(null)} />
          <form
            onSubmit={handleResetPassword}
            className="relative z-10 w-full max-w-md rounded-lg border border-[#E2E8F0] bg-white p-6 shadow-xl space-y-4"
          >
            <h3 className="text-base font-semibold text-[#0F172A]">Reset password for {pwTarget.samAccountName}</h3>
            <Field label="New Password" hint="8+ chars, 3 of: upper, lower, number, symbol" required>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className={inputCls}
                autoComplete="new-password"
                autoFocus
                required
              />
            </Field>
            <ToggleSwitch
              checked={pwMustChange}
              onChange={setPwMustChange}
              label="Require password change at next logon"
            />
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="secondary" onClick={() => setPwTarget(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? 'Updating...' : 'Set Password'}
              </Button>
            </div>
          </form>
        </div>
      ) : null}

      {/* Move OU Modal */}
      {moveTarget ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-[#0F172A]/30" onClick={() => setMoveTarget(null)} />
          <form
            onSubmit={handleMove}
            className="relative z-10 w-full max-w-md rounded-lg border border-[#E2E8F0] bg-white p-6 shadow-xl space-y-4"
          >
            <h3 className="text-base font-semibold text-[#0F172A]">
              Move {moveTarget.displayName ? `${moveTarget.displayName} (${moveTarget.samAccountName})` : moveTarget.samAccountName}
            </h3>
            <Field label="Destination Container / OU" required>
              <select
                value={moveOuDn}
                onChange={(e) => setMoveOuDn(e.target.value)}
                className={inputCls}
                required
              >
                {ouOptions.map((o) => (
                  <option key={o.dn} value={o.dn} title={o.dn}>
                    {o.label}
                  </option>
                ))}
              </select>
            </Field>
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="secondary" onClick={() => setMoveTarget(null)}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? 'Moving...' : 'Move User'}
              </Button>
            </div>
          </form>
        </div>
      ) : null}

      <ConfirmModal
        open={deleteTarget !== null}
        title={`Delete AD user ${deleteTarget?.samAccountName}?`}
        description="This permanently deletes the account from Active Directory and removes it from all group memberships."
        confirmLabel="Delete User"
        onConfirm={handleDelete}
        onCancel={() => setDeleteTarget(null)}
        busy={busy}
      />
    </div>
  );
}
