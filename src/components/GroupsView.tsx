import { useCallback, useEffect, useMemo, useState, type RefObject } from 'react';
import { Plus, Trash2, X } from 'lucide-react';
import type { AdGroup, AdGroupCategory, AdGroupScope, AdGroupType, AdUser, AuthUser, OrganizationalUnit } from '../types.ts';
import { apiFetch } from '../api.ts';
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
import {
  PAGE_SIZE,
  SortableHeader,
  TableFooter,
  TableSearchInput,
  useScrollSentinel,
  useSortState,
} from './TableControls.tsx';

export function GroupsView({
  user,
  baseDn,
  onNotify,
}: {
  user: AuthUser;
  baseDn: string | null;
  onNotify: (msg: string) => void;
}) {
  const canEdit = user.role === 'root' || user.capabilities.manageGroups;
  const [users, setUsers] = useState<AdUser[]>([]);
  const [ous, setOus] = useState<OrganizationalUnit[]>([]);
  const [query, setQuery] = useState('');
  const [memberFilter, setMemberFilter] = useState('');
  const { sortKey, sortDir, toggleSort } = useSortState('samAccountName', 'asc');

  // Created (custom) groups state
  const [customGroups, setCustomGroups] = useState<AdGroup[]>([]);
  const [customTotal, setCustomTotal] = useState(0);
  const [customOffset, setCustomOffset] = useState(0);
  const [customHasMore, setCustomHasMore] = useState(false);
  const [customLoading, setCustomLoading] = useState(true);
  const [customLoadingMore, setCustomLoadingMore] = useState(false);

  // Default Active Directory groups state
  const [defaultGroups, setDefaultGroups] = useState<AdGroup[]>([]);
  const [defaultTotal, setDefaultTotal] = useState(0);
  const [defaultOffset, setDefaultOffset] = useState(0);
  const [defaultHasMore, setDefaultHasMore] = useState(false);
  const [defaultLoading, setDefaultLoading] = useState(true);
  const [defaultLoadingMore, setDefaultLoadingMore] = useState(false);

  // Built-in groups state
  const [builtinGroups, setBuiltinGroups] = useState<AdGroup[]>([]);
  const [builtinTotal, setBuiltinTotal] = useState(0);
  const [builtinOffset, setBuiltinOffset] = useState(0);
  const [builtinHasMore, setBuiltinHasMore] = useState(false);
  const [builtinLoading, setBuiltinLoading] = useState(true);
  const [builtinLoadingMore, setBuiltinLoadingMore] = useState(false);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [isNew, setIsNew] = useState(false);
  const [editing, setEditing] = useState<AdGroup | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<AdGroup | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const fetchCategoryPage = useCallback(
    async (category: AdGroupCategory, offset: number, append: boolean) => {
      if (category === 'custom') {
        if (append) setCustomLoadingMore(true);
        else setCustomLoading(true);
      } else if (category === 'default') {
        if (append) setDefaultLoadingMore(true);
        else setDefaultLoading(true);
      } else {
        if (append) setBuiltinLoadingMore(true);
        else setBuiltinLoading(true);
      }
      try {
        const params = new URLSearchParams({
          category,
          offset: String(offset),
          limit: String(PAGE_SIZE),
          search: query.trim(),
          sortKey,
          sortDir,
        });
        const gRes = await apiFetch<{
          groups: AdGroup[];
          total: number;
          offset: number;
          hasMore: boolean;
        }>(`/api/ad/groups?${params.toString()}`);
        if (category === 'custom') {
          setCustomGroups((prev) => (append ? [...prev, ...gRes.groups] : gRes.groups));
          setCustomTotal(gRes.total);
          if (!append) setCustomOffset(gRes.offset);
          setCustomHasMore(gRes.hasMore);
        } else if (category === 'default') {
          setDefaultGroups((prev) => (append ? [...prev, ...gRes.groups] : gRes.groups));
          setDefaultTotal(gRes.total);
          if (!append) setDefaultOffset(gRes.offset);
          setDefaultHasMore(gRes.hasMore);
        } else {
          setBuiltinGroups((prev) => (append ? [...prev, ...gRes.groups] : gRes.groups));
          setBuiltinTotal(gRes.total);
          if (!append) setBuiltinOffset(gRes.offset);
          setBuiltinHasMore(gRes.hasMore);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load AD groups.');
      } finally {
        if (category === 'custom') {
          if (append) setCustomLoadingMore(false);
          else setCustomLoading(false);
        } else if (category === 'default') {
          if (append) setDefaultLoadingMore(false);
          else setDefaultLoading(false);
        } else {
          if (append) setBuiltinLoadingMore(false);
          else setBuiltinLoading(false);
        }
      }
    },
    [query, sortKey, sortDir]
  );

  const loadMeta = useCallback(async () => {
    try {
      const [uRes, oRes] = await Promise.all([
        apiFetch<{ users: AdUser[] }>('/api/ad/users'),
        apiFetch<{ ous: OrganizationalUnit[] }>('/api/ad/ous'),
      ]);
      setUsers(uRes.users);
      setOus(oRes.ous);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load AD metadata.');
    }
  }, []);

  const load = useCallback(async () => {
    await Promise.all([
      fetchCategoryPage('custom', 0, false),
      fetchCategoryPage('default', 0, false),
      fetchCategoryPage('builtin', 0, false),
      loadMeta(),
    ]);
  }, [fetchCategoryPage, loadMeta]);

  useEffect(() => {
    loadMeta();
  }, [loadMeta]);

  useEffect(() => {
    const handle = window.setTimeout(() => {
      void Promise.all([
        fetchCategoryPage('custom', 0, false),
        fetchCategoryPage('default', 0, false),
        fetchCategoryPage('builtin', 0, false),
      ]);
    }, query ? 180 : 0);
    return () => window.clearTimeout(handle);
  }, [fetchCategoryPage, query]);

  const handleLoadMoreCustom = useCallback(() => {
    if (customLoadingMore || customLoading || !customHasMore) return;
    void fetchCategoryPage('custom', customOffset + customGroups.length, true);
  }, [customLoadingMore, customLoading, customHasMore, fetchCategoryPage, customOffset, customGroups.length]);

  const handleLoadMoreDefault = useCallback(() => {
    if (defaultLoadingMore || defaultLoading || !defaultHasMore) return;
    void fetchCategoryPage('default', defaultOffset + defaultGroups.length, true);
  }, [defaultLoadingMore, defaultLoading, defaultHasMore, fetchCategoryPage, defaultOffset, defaultGroups.length]);

  const handleLoadMoreBuiltin = useCallback(() => {
    if (builtinLoadingMore || builtinLoading || !builtinHasMore) return;
    void fetchCategoryPage('builtin', builtinOffset + builtinGroups.length, true);
  }, [builtinLoadingMore, builtinLoading, builtinHasMore, fetchCategoryPage, builtinOffset, builtinGroups.length]);

  const customSentinelRef = useScrollSentinel(handleLoadMoreCustom, customHasMore && !customLoadingMore && !customLoading);
  const defaultSentinelRef = useScrollSentinel(handleLoadMoreDefault, defaultHasMore && !defaultLoadingMore && !defaultLoading);
  const builtinSentinelRef = useScrollSentinel(handleLoadMoreBuiltin, builtinHasMore && !builtinLoadingMore && !builtinLoading);

  const ouOptions = useMemo(() => {
    const seen = new Set<string>();
    const list: string[] = [];
    const add = (dn: string) => {
      const key = dn.toLowerCase();
      if (!dn || seen.has(key)) return;
      seen.add(key);
      list.push(dn);
    };
    if (baseDn) add(`CN=Users,${baseDn}`);
    for (const ou of ous) add(ou.dn);
    return list.sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }));
  }, [ous, baseDn]);

  const sortedUsers = useMemo(
    () =>
      [...users].sort((a, b) => {
        const nameCmp = (a.displayName || a.samAccountName).localeCompare(b.displayName || b.samAccountName, undefined, {
          numeric: true,
          sensitivity: 'base',
        });
        if (nameCmp !== 0) return nameCmp;
        return a.samAccountName.localeCompare(b.samAccountName, undefined, { numeric: true, sensitivity: 'base' });
      }),
    [users]
  );

  const openCreate = () => {
    setEditing({
      id: '',
      dn: '',
      samAccountName: '',
      displayName: '',
      description: '',
      groupType: 'security',
      groupScope: 'global',
      gidNumber: '',
      ouDn: baseDn ? `CN=Users,${baseDn}` : '',
      members: [],
      builtIn: false,
      category: 'custom',
      createdAt: '',
    });
    setMemberFilter('');
    setIsNew(true);
    setError(null);
    setDrawerOpen(true);
  };

  const openEdit = (grp: AdGroup) => {
    setEditing(JSON.parse(JSON.stringify(grp)) as AdGroup);
    setMemberFilter('');
    setIsNew(false);
    setError(null);
    setDrawerOpen(true);
  };

  const usersBySamLower = useMemo(() => {
    const map = new Map<string, AdUser>();
    for (const u of users) map.set(u.samAccountName.toLowerCase(), u);
    return map;
  }, [users]);

  const filteredMemberUsers = useMemo(() => {
    const q = memberFilter.trim().toLowerCase();
    if (!q) return sortedUsers;
    return sortedUsers.filter(
      (u) =>
        u.displayName.toLowerCase().includes(q) ||
        u.samAccountName.toLowerCase().includes(q) ||
        u.userPrincipalName.toLowerCase().includes(q)
    );
  }, [sortedUsers, memberFilter]);

  const handleSave = async () => {
    if (!editing) return;
    setBusy(true);
    setError(null);
    try {
      if (isNew) {
        await apiFetch('/api/ad/groups', { method: 'POST', body: JSON.stringify(editing) });
        onNotify(`Created AD group ${editing.samAccountName}`);
      } else {
        await apiFetch(`/api/ad/groups/${encodeURIComponent(editing.id)}`, {
          method: 'PUT',
          body: JSON.stringify(editing),
        });
        onNotify(`Updated AD group ${editing.samAccountName}`);
      }
      setDrawerOpen(false);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save group.');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/ad/groups/${encodeURIComponent(deleteTarget.id)}`, { method: 'DELETE' });
      onNotify(`Deleted AD group ${deleteTarget.samAccountName}`);
      setDeleteTarget(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete group.');
    } finally {
      setBusy(false);
    }
  };

  const renderGroupSection = ({
    title,
    description,
    items,
    total,
    offset,
    hasMore,
    isLoading,
    isLoadingMore,
    emptyTitle,
    emptyDescription,
    onLoadMore,
    onGoToPage,
    sentinelRef,
    showCreateAction,
  }: {
    title: string;
    description: string;
    items: AdGroup[];
    total: number;
    offset: number;
    hasMore: boolean;
    isLoading: boolean;
    isLoadingMore: boolean;
    emptyTitle: string;
    emptyDescription: string;
    onLoadMore: () => void;
    onGoToPage: (page: number) => void;
    sentinelRef: RefObject<HTMLDivElement | null>;
    showCreateAction?: boolean;
  }) => {
    const currentPage = Math.floor(offset / PAGE_SIZE) + 1;
    const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    return (
      <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
          <div>
            <h2 className="text-sm font-semibold text-[#0F172A]">{title}</h2>
            <p className="mt-0.5 text-xs text-[#64748B]">{description}</p>
          </div>
          <span className="text-xs font-mono text-[#64748B] tabular-nums">{total}</span>
        </div>

        {isLoading ? (
          <div className="p-6 space-y-3">
            {[1, 2].map((i) => (
              <div key={i} className="h-10 rounded bg-[#F1F5F9] animate-pulse" />
            ))}
          </div>
        ) : items.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title={emptyTitle}
              description={emptyDescription}
              action={
                showCreateAction && canEdit ? (
                  <Button variant="primary" size="sm" onClick={openCreate}>
                    Create Group
                  </Button>
                ) : undefined
              }
            />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                  <tr>
                    <SortableHeader label="Group Name" sortKey="samAccountName" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} />
                    <SortableHeader label="Type & Scope" sortKey="groupType" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} className="px-4" />
                    <SortableHeader label="POSIX GID" sortKey="gidNumber" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} className="px-4" />
                    <SortableHeader label="Members" sortKey="members" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} align="right" className="px-4" />
                    <th className="px-5 py-3 text-xs font-semibold uppercase tracking-wider text-[#64748B] text-right whitespace-nowrap">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {items.map((grp) => (
                    <tr key={grp.id} className="hover:bg-[#F8FAFC]">
                      <td className="px-5 py-3">
                        <p className="font-medium text-[#0F172A]">{grp.samAccountName}</p>
                        <p className="text-xs text-[#64748B]">{grp.description || grp.dn}</p>
                      </td>
                      <td className="px-4 py-3 text-xs text-[#334155] whitespace-nowrap capitalize">
                        {grp.groupType} · {grp.groupScope.replace('_', ' ')}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-[#475569] tabular-nums">
                        {grp.gidNumber || '—'}
                      </td>
                      <td className="px-4 py-3 text-right font-mono text-xs text-[#0F172A] tabular-nums">
                        {grp.members.length}
                      </td>
                      <td className="px-5 py-3 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <Button variant="ghost" size="sm" onClick={() => openEdit(grp)}>
                            {canEdit ? 'Edit' : 'View'}
                          </Button>
                          {canEdit && !grp.builtIn ? (
                            <Button variant="ghost" size="sm" onClick={() => setDeleteTarget(grp)}>
                              <Trash2 className="h-3.5 w-3.5 text-[#B91C1C]" />
                            </Button>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <TableFooter
              startOffset={offset}
              visibleCount={items.length}
              total={total}
              hasMore={hasMore}
              loadingMore={isLoadingMore}
              pageSize={PAGE_SIZE}
              currentPage={currentPage}
              totalPages={totalPages}
              onLoadMore={onLoadMore}
              onGoToPage={onGoToPage}
              sentinelRef={sentinelRef}
            />
          </>
        )}
      </section>
    );
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A]">Active Directory Groups</h1>
          <p className="mt-0.5 text-sm text-[#64748B]">
            Manage security and distribution groups, scopes, POSIX GIDs, and member rosters.
          </p>
        </div>
        {canEdit ? (
          <Button variant="primary" onClick={openCreate}>
            <Plus className="h-4 w-4" />
            New AD Group
          </Button>
        ) : null}
      </div>

      {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}

      <TableSearchInput
        value={query}
        onChange={setQuery}
        placeholder="Search groups by name, description, or DN..."
        className="max-w-sm"
      />

      <div className="space-y-6">
        {renderGroupSection({
          title: 'Created Groups',
          description: 'Custom security and distribution groups created for shares, departments, and delegated access.',
          items: customGroups,
          total: customTotal,
          offset: customOffset,
          hasMore: customHasMore,
          isLoading: customLoading,
          isLoadingMore: customLoadingMore,
          emptyTitle: query.trim() ? 'No matching created groups' : 'No created groups yet',
          emptyDescription: query.trim()
            ? 'Clear or adjust your search filter to view custom groups.'
            : 'Create a security or distribution group to organize share and console permissions.',
          onLoadMore: handleLoadMoreCustom,
          onGoToPage: (page) => void fetchCategoryPage('custom', Math.max(0, (page - 1) * PAGE_SIZE), false),
          sentinelRef: customSentinelRef,
          showCreateAction: !query.trim(),
        })}

        {renderGroupSection({
          title: 'Default Active Directory Groups',
          description: 'Standard domain-level groups created when Active Directory is provisioned (Domain Admins, Domain Users, Domain Computers, etc.).',
          items: defaultGroups,
          total: defaultTotal,
          offset: defaultOffset,
          hasMore: defaultHasMore,
          isLoading: defaultLoading,
          isLoadingMore: defaultLoadingMore,
          emptyTitle: 'No matching default AD groups',
          emptyDescription: 'Clear or adjust your search filter to view default Active Directory groups.',
          onLoadMore: handleLoadMoreDefault,
          onGoToPage: (page) => void fetchCategoryPage('default', Math.max(0, (page - 1) * PAGE_SIZE), false),
          sentinelRef: defaultSentinelRef,
        })}

        {renderGroupSection({
          title: 'Built-in Groups',
          description: 'Domain-local system privilege groups inside the Builtin container (Administrators, Server Operators, Backup Operators, etc.).',
          items: builtinGroups,
          total: builtinTotal,
          offset: builtinOffset,
          hasMore: builtinHasMore,
          isLoading: builtinLoading,
          isLoadingMore: builtinLoadingMore,
          emptyTitle: 'No matching built-in groups',
          emptyDescription: 'Clear or adjust your search filter to view built-in Active Directory groups.',
          onLoadMore: handleLoadMoreBuiltin,
          onGoToPage: (page) => void fetchCategoryPage('builtin', Math.max(0, (page - 1) * PAGE_SIZE), false),
          sentinelRef: builtinSentinelRef,
        })}
      </div>

      <Drawer
        open={drawerOpen}
        title={isNew ? 'Create AD Group' : `Group: ${editing?.samAccountName || ''}`}
        subtitle={editing?.dn || undefined}
        onClose={() => setDrawerOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDrawerOpen(false)}>
              Cancel
            </Button>
            {canEdit ? (
              <Button variant="primary" onClick={handleSave} disabled={busy}>
                {busy ? 'Saving...' : isNew ? 'Create Group' : 'Save Changes'}
              </Button>
            ) : null}
          </>
        }
      >
        {editing ? (
          <div className="space-y-4">
            {error ? <NoticeBanner tone="error">{error}</NoticeBanner> : null}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <Field label="Group Name" required>
                <input
                  type="text"
                  value={editing.samAccountName}
                  onChange={(e) => setEditing({ ...editing, samAccountName: e.target.value })}
                  className={inputCls}
                  disabled={!isNew || !canEdit}
                />
              </Field>
              <Field label="POSIX GID (optional)">
                <input
                  type="text"
                  value={editing.gidNumber}
                  onChange={(e) => setEditing({ ...editing, gidNumber: e.target.value })}
                  className={monoInputCls}
                  placeholder="11010"
                  disabled={!canEdit}
                />
              </Field>
              <Field label="Group Type">
                <select
                  value={editing.groupType}
                  onChange={(e) => setEditing({ ...editing, groupType: e.target.value as AdGroupType })}
                  className={inputCls}
                  disabled={!isNew || !canEdit}
                >
                  <option value="security">Security</option>
                  <option value="distribution">Distribution</option>
                </select>
              </Field>
              <Field label="Group Scope">
                <select
                  value={editing.groupScope}
                  onChange={(e) => setEditing({ ...editing, groupScope: e.target.value as AdGroupScope })}
                  className={inputCls}
                  disabled={!isNew || !canEdit}
                >
                  <option value="global">Global</option>
                  <option value="domain_local">Domain Local</option>
                  <option value="universal">Universal</option>
                </select>
              </Field>
            </div>
            <Field label="Container / OU">
              <select
                value={editing.ouDn}
                onChange={(e) => setEditing({ ...editing, ouDn: e.target.value })}
                className={monoInputCls}
                disabled={!isNew || !canEdit}
              >
                {ouOptions.map((dn) => (
                  <option key={dn} value={dn}>
                    {dn}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Description">
              <input
                type="text"
                value={editing.description}
                onChange={(e) => setEditing({ ...editing, description: e.target.value })}
                className={inputCls}
                disabled={!canEdit}
              />
            </Field>
            <div className="pt-2 space-y-3">
              <p className="text-[13px] font-medium text-[#0F172A]">
                Current Members ({editing.members.length})
              </p>
              {editing.members.length === 0 ? (
                <p className="rounded-md border border-dashed border-[#CBD5E1] bg-[#F8FAFC] px-3.5 py-2.5 text-xs text-[#64748B]">
                  No members currently assigned to this group.
                </p>
              ) : (
                <div className="rounded-md border border-[#E2E8F0] divide-y divide-[#E2E8F0] max-h-48 overflow-y-auto bg-[#F8FAFC]">
                  {[...editing.members]
                    .sort((a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' }))
                    .map((memberName) => {
                      const matchedUser = usersBySamLower.get(memberName.toLowerCase());
                      return (
                        <div
                          key={memberName}
                          className="flex items-center justify-between gap-3 px-3.5 py-2 text-sm"
                        >
                          <div className="min-w-0">
                            <span className="font-medium text-[#0F172A]">
                              {matchedUser?.displayName || memberName}
                            </span>
                            {matchedUser ? (
                              <span className="ml-2 font-mono text-xs text-[#64748B]">
                                {matchedUser.samAccountName}
                              </span>
                            ) : (
                              <span className="ml-2 text-xs text-[#64748B]">
                                (group / computer / system account)
                              </span>
                            )}
                          </div>
                          {canEdit ? (
                            <button
                              type="button"
                              onClick={() =>
                                setEditing({
                                  ...editing,
                                  members: editing.members.filter(
                                    (m) => m.toLowerCase() !== memberName.toLowerCase()
                                  ),
                                })
                              }
                              className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs text-[#B91C1C] hover:bg-[#FEE2E2]/60 cursor-pointer shrink-0"
                              aria-label={`Remove ${memberName}`}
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

              <div className="space-y-2 pt-1">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-[13px] font-medium text-[#0F172A]">
                    Add or Remove Users
                  </p>
                  <input
                    type="text"
                    value={memberFilter}
                    onChange={(e) => setMemberFilter(e.target.value)}
                    placeholder="Filter users..."
                    className={`${inputCls} text-xs py-1 max-w-[200px]`}
                  />
                </div>
                <div className="rounded-md border border-[#E2E8F0] divide-y divide-[#E2E8F0] max-h-60 overflow-y-auto">
                  {filteredMemberUsers.length === 0 ? (
                    <p className="px-3.5 py-4 text-xs text-[#64748B] text-center">
                      No users match your filter.
                    </p>
                  ) : (
                    filteredMemberUsers.map((u) => {
                      const checked = editing.members.some(
                        (m) => m.toLowerCase() === u.samAccountName.toLowerCase()
                      );
                      return (
                        <label
                          key={u.id}
                          className={`flex items-center gap-3 px-3.5 py-2 text-sm cursor-pointer ${
                            checked ? 'bg-[#EBF4FF]/60 hover:bg-[#EBF4FF]' : 'hover:bg-[#F8FAFC]'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={!canEdit}
                            onChange={() => {
                              const next = checked
                                ? editing.members.filter((m) => m.toLowerCase() !== u.samAccountName.toLowerCase())
                                : [...editing.members, u.samAccountName];
                              setEditing({ ...editing, members: next });
                            }}
                            className="h-4 w-4 accent-[#0066CC]"
                          />
                          <span className="font-medium text-[#0F172A]">{u.displayName}</span>
                          <span className="font-mono text-xs text-[#64748B]">{u.samAccountName}</span>
                        </label>
                      );
                    })
                  )}
                </div>
              </div>
            </div>
          </div>
        ) : null}
      </Drawer>

      <ConfirmModal
        open={deleteTarget !== null}
        title={`Delete AD group "${deleteTarget?.samAccountName}"?`}
        description="Removes this group from Active Directory and revokes any linked web UI access policies."
        confirmLabel="Delete Group"
        onConfirm={handleDelete}
        onCancel={() => setDeleteTarget(null)}
        busy={busy}
      />
    </div>
  );
}
