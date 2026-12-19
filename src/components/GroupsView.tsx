import { useCallback, useEffect, useMemo, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import type { AdGroup, AdGroupScope, AdGroupType, AdUser, AuthUser, OrganizationalUnit } from '../types.ts';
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
  const [groups, setGroups] = useState<AdGroup[]>([]);
  const [users, setUsers] = useState<AdUser[]>([]);
  const [ous, setOus] = useState<OrganizationalUnit[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [query, setQuery] = useState('');
  const [totalGroups, setTotalGroups] = useState(0);
  const [startOffset, setStartOffset] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const { sortKey, sortDir, toggleSort } = useSortState('samAccountName', 'asc');
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [isNew, setIsNew] = useState(false);
  const [editing, setEditing] = useState<AdGroup | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<AdGroup | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const fetchGroupsPage = useCallback(
    async (offset: number, append: boolean) => {
      if (append) setLoadingMore(true);
      else setLoading(true);
      try {
        const params = new URLSearchParams({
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
        setGroups((prev) => (append ? [...prev, ...gRes.groups] : gRes.groups));
        setTotalGroups(gRes.total);
        if (!append) setStartOffset(gRes.offset);
        setHasMore(gRes.hasMore);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load AD groups.');
      } finally {
        if (append) setLoadingMore(false);
        else setLoading(false);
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
    await Promise.all([fetchGroupsPage(0, false), loadMeta()]);
  }, [fetchGroupsPage, loadMeta]);

  useEffect(() => {
    loadMeta();
  }, [loadMeta]);

  useEffect(() => {
    const handle = window.setTimeout(() => {
      fetchGroupsPage(0, false);
    }, query ? 180 : 0);
    return () => window.clearTimeout(handle);
  }, [fetchGroupsPage, query]);

  const handleLoadMore = useCallback(() => {
    if (loadingMore || loading || !hasMore) return;
    fetchGroupsPage(startOffset + groups.length, true);
  }, [loadingMore, loading, hasMore, fetchGroupsPage, startOffset, groups.length]);

  const handleGoToPage = useCallback(
    (page: number) => {
      fetchGroupsPage(Math.max(0, (page - 1) * PAGE_SIZE), false);
    },
    [fetchGroupsPage]
  );

  const sentinelRef = useScrollSentinel(handleLoadMore, hasMore && !loadingMore && !loading);

  const currentPage = Math.floor(startOffset / PAGE_SIZE) + 1;
  const totalPages = Math.max(1, Math.ceil(totalGroups / PAGE_SIZE));

  const filtered = groups;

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
      createdAt: '',
    });
    setIsNew(true);
    setError(null);
    setDrawerOpen(true);
  };

  const openEdit = (grp: AdGroup) => {
    setEditing(JSON.parse(JSON.stringify(grp)) as AdGroup);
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

      {loading ? (
        <div className="rounded-lg border border-[#E2E8F0] bg-white p-6 space-y-3">
          {[1, 2, 3].map((i) => (
            <div key={i} className="h-10 rounded bg-[#F1F5F9] animate-pulse" />
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No AD groups found"
          description="Create a security or distribution group to organize share and console permissions."
          action={canEdit ? <Button variant="primary" onClick={openCreate}>Create Group</Button> : undefined}
        />
      ) : (
        <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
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
                {filtered.map((grp) => (
                  <tr key={grp.id} className="hover:bg-[#F8FAFC]">
                    <td className="px-5 py-3">
                      <p className="font-medium text-[#0F172A]">
                        {grp.samAccountName}
                        {grp.builtIn ? <span className="ml-2 text-xs font-normal text-[#64748B]">Built-in</span> : null}
                      </p>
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
            startOffset={startOffset}
            visibleCount={groups.length}
            total={totalGroups}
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
            <div className="pt-2">
              <p className="text-[13px] font-medium text-[#0F172A] mb-2">
                Members ({editing.members.length})
              </p>
              <div className="rounded-md border border-[#E2E8F0] divide-y divide-[#E2E8F0] max-h-64 overflow-y-auto">
                {sortedUsers.map((u) => {
                  const checked = editing.members.some(
                    (m) => m.toLowerCase() === u.samAccountName.toLowerCase()
                  );
                  return (
                    <label
                      key={u.id}
                      className="flex items-center gap-3 px-3.5 py-2 text-sm hover:bg-[#F8FAFC] cursor-pointer"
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
                })}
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
