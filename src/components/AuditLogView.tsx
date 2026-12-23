import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import type { AuditCategory, AuditEntry } from '../types.ts';
import { apiFetch, formatDateTime } from '../api.ts';
import { Button, CommandPreview, Drawer, EmptyState, inputCls, NoticeBanner, StatusText } from './UiPrimitives.tsx';
import {
  PAGE_SIZE,
  SortableHeader,
  TableFooter,
  TableSearchInput,
  useScrollSentinel,
  useSortState,
} from './TableControls.tsx';

export function AuditLogView() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<'all' | AuditCategory>('all');
  const [totalEntries, setTotalEntries] = useState(0);
  const [startOffset, setStartOffset] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const { sortKey, sortDir, toggleSort } = useSortState('timestamp', 'desc');
  const [selected, setSelected] = useState<AuditEntry | null>(null);
  const [error, setError] = useState<string | null>(null);

  const fetchAuditPage = useCallback(
    async (offset: number, append: boolean) => {
      if (append) setLoadingMore(true);
      else setLoading(true);
      try {
        const params = new URLSearchParams({
          offset: String(offset),
          limit: String(PAGE_SIZE),
          search: query.trim(),
          category,
          sortKey,
          sortDir,
        });
        const res = await apiFetch<{
          entries: AuditEntry[];
          total: number;
          offset: number;
          hasMore: boolean;
        }>(`/api/audit?${params.toString()}`);
        setEntries((prev) => (append ? [...prev, ...res.entries] : res.entries));
        setTotalEntries(res.total);
        if (!append) setStartOffset(res.offset);
        setHasMore(res.hasMore);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load audit log.');
      } finally {
        if (append) setLoadingMore(false);
        else setLoading(false);
      }
    },
    [query, category, sortKey, sortDir]
  );

  const load = useCallback(() => {
    fetchAuditPage(0, false);
  }, [fetchAuditPage]);

  useEffect(() => {
    const handle = window.setTimeout(() => {
      fetchAuditPage(0, false);
    }, query ? 180 : 0);
    return () => window.clearTimeout(handle);
  }, [fetchAuditPage, query]);

  const handleLoadMore = useCallback(() => {
    if (loadingMore || loading || !hasMore) return;
    fetchAuditPage(startOffset + entries.length, true);
  }, [loadingMore, loading, hasMore, fetchAuditPage, startOffset, entries.length]);

  const handleGoToPage = useCallback(
    (page: number) => {
      fetchAuditPage(Math.max(0, (page - 1) * PAGE_SIZE), false);
    },
    [fetchAuditPage]
  );

  const sentinelRef = useScrollSentinel(handleLoadMore, hasMore && !loadingMore && !loading);

  const currentPage = Math.floor(startOffset / PAGE_SIZE) + 1;
  const totalPages = Math.max(1, Math.ceil(totalEntries / PAGE_SIZE));
  const filtered = entries;

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A]">Audit Log &amp; Generated Commands</h1>
          <p className="mt-0.5 text-sm text-[#64748B]">
            Complete chronological trail of sign-ins and administrative changes with redacted CLI commands.
          </p>
        </div>
        <Button variant="secondary" size="sm" onClick={load} disabled={loading}>
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </Button>
      </div>

      {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}

      <div className="flex flex-col sm:flex-row gap-3">
        <TableSearchInput
          value={query}
          onChange={setQuery}
          placeholder="Filter by actor, action, or samba-tool command..."
          className="flex-1 max-w-md"
        />
        <select
          value={category}
          onChange={(e) => setCategory(e.target.value as 'all' | AuditCategory)}
          className={`${inputCls} sm:w-48`}
        >
          <option value="all">All categories</option>
          <option value="auth">Authentication</option>
          <option value="domain">Domain &amp; Roles</option>
          <option value="share">Shares</option>
          <option value="user">AD Users</option>
          <option value="group">AD Groups</option>
          <option value="ou">OU Tree</option>
          <option value="dns">Domain DNS</option>
          <option value="nextcloud">Nextcloud</option>
          <option value="rbac">UI Access Control</option>
          <option value="config">smb.conf</option>
          <option value="session">Sessions &amp; Locks</option>
          <option value="system">System</option>
        </select>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          title="No matching audit entries"
          description="Try clearing filters to inspect all recorded console actions."
        />
      ) : (
        <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                <tr>
                  <SortableHeader label="Timestamp" sortKey="timestamp" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} />
                  <SortableHeader label="Actor" sortKey="actor" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} className="px-4" />
                  <SortableHeader label="Category" sortKey="category" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} className="px-4" />
                  <SortableHeader label="Summary" sortKey="summary" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} className="px-4" />
                  <SortableHeader label="Mode" sortKey="mode" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} className="px-4" />
                  <SortableHeader label="Exit" sortKey="exitCode" activeKey={sortKey} sortDir={sortDir} onSort={toggleSort} align="right" className="px-5" />
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {filtered.map((entry) => (
                  <tr
                    key={entry.id}
                    onClick={() => setSelected(entry)}
                    className="hover:bg-[#F8FAFC] cursor-pointer"
                  >
                    <td className="px-5 py-3 text-xs font-mono text-[#64748B] whitespace-nowrap tabular-nums">
                      {formatDateTime(entry.timestamp)}
                    </td>
                    <td className="px-4 py-3 text-xs font-mono text-[#0F172A] whitespace-nowrap">
                      {entry.actor}
                    </td>
                    <td className="px-4 py-3 text-xs text-[#475569] capitalize whitespace-nowrap">
                      {entry.category}
                    </td>
                    <td className="px-4 py-3 text-[#0F172A]">{entry.summary}</td>
                    <td className="px-4 py-3 text-xs text-[#64748B] capitalize whitespace-nowrap">
                      {entry.mode}
                    </td>
                    <td className="px-5 py-3 text-right text-xs font-mono tabular-nums whitespace-nowrap">
                      <StatusText tone={entry.exitCode === 0 ? 'ok' : 'danger'}>
                        {entry.exitCode === 0 ? '0 (OK)' : entry.exitCode}
                      </StatusText>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <TableFooter
            startOffset={startOffset}
            visibleCount={entries.length}
            total={totalEntries}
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
        open={selected !== null}
        title={selected?.summary || 'Audit Detail'}
        subtitle={selected ? `${formatDateTime(selected.timestamp)} · ${selected.actor}` : undefined}
        onClose={() => setSelected(null)}
      >
        {selected ? (
          <div className="space-y-5">
            <dl className="grid grid-cols-2 gap-4 text-xs border-b border-[#E2E8F0] pb-4">
              <div>
                <dt className="text-[#64748B]">Actor</dt>
                <dd className="font-mono text-[#0F172A] mt-0.5">{selected.actor} ({selected.actorType})</dd>
              </div>
              <div>
                <dt className="text-[#64748B]">Execution Mode</dt>
                <dd className="capitalize text-[#0F172A] mt-0.5">{selected.mode}</dd>
              </div>
              <div>
                <dt className="text-[#64748B]">Exit Code</dt>
                <dd className="mt-0.5">
                  <StatusText tone={selected.exitCode === 0 ? 'ok' : 'danger'}>
                    {selected.exitCode === 0 ? '0 (Success)' : `${selected.exitCode} (Failed)`}
                  </StatusText>
                </dd>
              </div>
              <div>
                <dt className="text-[#64748B]">Duration</dt>
                <dd className="font-mono tabular-nums text-[#0F172A] mt-0.5">{selected.durationMs} ms</dd>
              </div>
            </dl>

            <CommandPreview command={selected.command} label="Generated CLI command (passwords redacted)" />

            {selected.stdout ? (
              <div>
                <p className="text-xs font-medium text-[#475569] mb-1.5">Standard Output</p>
                <pre className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-xs font-mono text-[#0F172A] whitespace-pre-wrap overflow-x-auto leading-relaxed">
                  {selected.stdout}
                </pre>
              </div>
            ) : null}

            {selected.stderr ? (
              <div>
                <p className="text-xs font-medium text-[#B91C1C] mb-1.5">Standard Error</p>
                <pre className="rounded-md border border-[#FECACA] bg-[#FEF2F2] p-3 text-xs font-mono text-[#7F1D1D] whitespace-pre-wrap overflow-x-auto leading-relaxed">
                  {selected.stderr}
                </pre>
              </div>
            ) : null}
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
