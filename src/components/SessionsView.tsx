import { useEffect, useMemo, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import type { AuthUser, SmbLock, SmbSession } from '../types.ts';
import { apiFetch, formatRelativeTime } from '../api.ts';
import { Button, ConfirmModal, EmptyState, NoticeBanner, StatusText } from './UiPrimitives.tsx';
import { SortableHeader, TableFooter, TableSearchInput, useClientTable } from './TableControls.tsx';

export function SessionsView({ user, onNotify }: { user: AuthUser; onNotify: (msg: string) => void }) {
  const canManage = user.role === 'root' || user.capabilities.manageSessions;
  const [sessions, setSessions] = useState<SmbSession[]>([]);
  const [locks, setLocks] = useState<SmbLock[]>([]);
  const [command, setCommand] = useState('smbstatus -b --numeric && smbstatus -L');
  const [tab, setTab] = useState<'sessions' | 'locks'>('sessions');
  const [query, setQuery] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [disconnectPid, setDisconnectPid] = useState<SmbSession | null>(null);
  const [releaseLock, setReleaseLock] = useState<SmbLock | null>(null);

  const load = async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const res = await apiFetch<{ sessions: SmbSession[]; locks: SmbLock[]; command: string }>('/api/sessions');
      setSessions(res.sessions);
      setLocks(res.locks);
      if (res.command) setCommand(res.command);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch SMB status.');
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = window.setInterval(() => load(true), 5000);
    return () => window.clearInterval(id);
  }, [autoRefresh]);

  const filteredSessions = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter(
      (s) =>
        s.username.toLowerCase().includes(q) ||
        s.clientIp.toLowerCase().includes(q) ||
        s.machine.toLowerCase().includes(q) ||
        s.shareNames.some((n) => n.toLowerCase().includes(q))
    );
  }, [sessions, query]);

  const filteredLocks = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return locks;
    return locks.filter(
      (l) =>
        l.filePath.toLowerCase().includes(q) ||
        l.share.toLowerCase().includes(q) ||
        l.username.toLowerCase().includes(q) ||
        String(l.pid).includes(q)
    );
  }, [locks, query]);

  const sessionsTable = useClientTable(filteredSessions, {
    defaultSortKey: 'connectedAt',
    defaultSortDir: 'desc',
    resetKey: `${tab}:${query}`,
    getValue: (s, key) => {
      switch (key) {
        case 'pid': return s.pid;
        case 'user': return s.username;
        case 'client': return s.machine || s.clientIp;
        case 'protocol': return `${s.protocol} ${s.encryption}`;
        case 'shares': return s.shareNames.join(', ');
        case 'connectedAt': return new Date(s.connectedAt).getTime();
        default: return s.pid;
      }
    },
  });

  const locksTable = useClientTable(filteredLocks, {
    defaultSortKey: 'filePath',
    defaultSortDir: 'asc',
    resetKey: `${tab}:${query}`,
    getValue: (l, key) => {
      switch (key) {
        case 'filePath': return `${l.share} ${l.filePath}`;
        case 'user': return l.username;
        case 'mode': return `${l.rwMode} ${l.denyMode}`;
        case 'oplock': return l.oplock;
        default: return l.filePath;
      }
    },
  });

  const handleDisconnect = async () => {
    if (!disconnectPid) return;
    setBusy(true);
    try {
      await apiFetch(`/api/sessions/${disconnectPid.pid}`, { method: 'DELETE' });
      onNotify(`Disconnected session PID ${disconnectPid.pid}`);
      setDisconnectPid(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed closing session.');
    } finally {
      setBusy(false);
    }
  };

  const handleReleaseLock = async () => {
    if (!releaseLock) return;
    setBusy(true);
    try {
      await apiFetch(`/api/locks/${encodeURIComponent(releaseLock.id)}`, { method: 'DELETE' });
      onNotify(`Released file lock on ${releaseLock.filePath}`);
      setReleaseLock(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed releasing lock.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A]">Active SMB Sessions &amp; Open File Locks</h1>
          <p className="mt-0.5 text-xs font-mono text-[#64748B]">{command}</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setAutoRefresh((v) => !v)}
            className={`rounded-md border px-3 py-1.5 text-xs font-medium min-h-[34px] whitespace-nowrap cursor-pointer ${
              autoRefresh
                ? 'border-[#0066CC] bg-[#EBF4FF] text-[#0052A3]'
                : 'border-[#CBD5E1] bg-white text-[#475569]'
            }`}
          >
            {autoRefresh ? 'Auto-refresh: 5s' : 'Auto-refresh: Off'}
          </button>
          <Button variant="secondary" size="sm" onClick={() => load()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        </div>
      </div>

      {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="inline-flex items-center gap-1 rounded-md bg-[#E2E8F0]/60 p-1">
          <button
            type="button"
            onClick={() => setTab('sessions')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded whitespace-nowrap cursor-pointer ${
              tab === 'sessions' ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569] hover:text-[#0F172A]'
            }`}
          >
            Connected Sessions ({sessions.length})
          </button>
          <button
            type="button"
            onClick={() => setTab('locks')}
            className={`px-3.5 py-1.5 text-xs font-medium rounded whitespace-nowrap cursor-pointer ${
              tab === 'locks' ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569] hover:text-[#0F172A]'
            }`}
          >
            Open File Locks ({locks.length})
          </button>
        </div>

        <TableSearchInput
          value={query}
          onChange={setQuery}
          placeholder={tab === 'sessions' ? 'Filter user, IP, machine...' : 'Filter file path, share, user...'}
          className="flex-1 max-w-xs"
        />
      </div>

      {tab === 'sessions' ? (
        filteredSessions.length === 0 ? (
          <EmptyState
            title="No active SMB sessions"
            description="When clients mount a share over SMB2/SMB3, their connection details will appear here."
          />
        ) : (
          <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                  <tr>
                    <SortableHeader label="PID" sortKey="pid" activeKey={sessionsTable.sortKey} sortDir={sessionsTable.sortDir} onSort={sessionsTable.toggleSort} />
                    <SortableHeader label="User / Group" sortKey="user" activeKey={sessionsTable.sortKey} sortDir={sessionsTable.sortDir} onSort={sessionsTable.toggleSort} className="px-4" />
                    <SortableHeader label="Client" sortKey="client" activeKey={sessionsTable.sortKey} sortDir={sessionsTable.sortDir} onSort={sessionsTable.toggleSort} className="px-4" />
                    <SortableHeader label="Dialect & Security" sortKey="protocol" activeKey={sessionsTable.sortKey} sortDir={sessionsTable.sortDir} onSort={sessionsTable.toggleSort} className="px-4" />
                    <SortableHeader label="Shares" sortKey="shares" activeKey={sessionsTable.sortKey} sortDir={sessionsTable.sortDir} onSort={sessionsTable.toggleSort} className="px-4" />
                    <SortableHeader label="Connected" sortKey="connectedAt" activeKey={sessionsTable.sortKey} sortDir={sessionsTable.sortDir} onSort={sessionsTable.toggleSort} className="px-4" />
                    <th className="px-5 py-3 text-xs font-semibold uppercase tracking-wider text-[#64748B] text-right whitespace-nowrap">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2E8F0]">
                  {sessionsTable.visibleRows.map((s) => (
                    <tr key={s.pid} className="hover:bg-[#F8FAFC]">
                      <td className="px-5 py-3 font-mono text-xs tabular-nums text-[#0F172A]">{s.pid}</td>
                      <td className="px-4 py-3 text-xs">
                        <p className="font-mono text-[#0F172A]">{s.username}</p>
                        <p className="font-mono text-[#64748B]">{s.group}</p>
                      </td>
                      <td className="px-4 py-3 text-xs">
                        <p className="text-[#0F172A]">{s.machine}</p>
                        <p className="font-mono text-[#64748B] tabular-nums">{s.clientIp}</p>
                      </td>
                      <td className="px-4 py-3 text-xs font-mono text-[#334155]">
                        {s.protocol} · {s.encryption}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-[#475569]">
                        {s.shareNames.join(', ') || '—'}
                      </td>
                      <td className="px-4 py-3 text-xs text-[#64748B] whitespace-nowrap">
                        {formatRelativeTime(s.connectedAt)}
                      </td>
                      <td className="px-5 py-3 text-right whitespace-nowrap">
                        {canManage ? (
                          <Button variant="ghost" size="sm" onClick={() => setDisconnectPid(s)}>
                            <StatusText tone="danger">Disconnect</StatusText>
                          </Button>
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <TableFooter
              startOffset={sessionsTable.startOffset}
              visibleCount={sessionsTable.visibleRows.length}
              total={sessionsTable.total}
              hasMore={sessionsTable.hasMore}
              pageSize={sessionsTable.pageSize}
              currentPage={sessionsTable.currentPage}
              totalPages={sessionsTable.totalPages}
              onLoadMore={sessionsTable.loadMore}
              onGoToPage={sessionsTable.goToPage}
              sentinelRef={sessionsTable.sentinelRef}
            />
          </div>
        )
      ) : filteredLocks.length === 0 ? (
        <EmptyState
          title="No open file locks"
          description="Active byte-range locks and oplocks held by SMB clients will be listed here."
        />
      ) : (
        <div className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
                <tr>
                  <SortableHeader label="Share & File Path" sortKey="filePath" activeKey={locksTable.sortKey} sortDir={locksTable.sortDir} onSort={locksTable.toggleSort} />
                  <SortableHeader label="User (PID)" sortKey="user" activeKey={locksTable.sortKey} sortDir={locksTable.sortDir} onSort={locksTable.toggleSort} className="px-4" />
                  <SortableHeader label="Mode / Deny" sortKey="mode" activeKey={locksTable.sortKey} sortDir={locksTable.sortDir} onSort={locksTable.toggleSort} className="px-4" />
                  <SortableHeader label="Oplock" sortKey="oplock" activeKey={locksTable.sortKey} sortDir={locksTable.sortDir} onSort={locksTable.toggleSort} className="px-4" />
                  <th className="px-5 py-3 text-xs font-semibold uppercase tracking-wider text-[#64748B] text-right whitespace-nowrap">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {locksTable.visibleRows.map((lock) => (
                  <tr key={lock.id} className="hover:bg-[#F8FAFC]">
                    <td className="px-5 py-3 text-xs">
                      <p className="font-mono font-medium text-[#0F172A]">[{lock.share}]</p>
                      <p className="font-mono text-[#475569]">{lock.filePath}</p>
                    </td>
                    <td className="px-4 py-3 text-xs font-mono text-[#0F172A] tabular-nums">
                      {lock.username} ({lock.pid})
                    </td>
                    <td className="px-4 py-3 text-xs font-mono text-[#334155]">
                      {lock.rwMode} · {lock.denyMode}
                    </td>
                    <td className="px-4 py-3 text-xs font-mono text-[#475569]">{lock.oplock}</td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      {canManage ? (
                        <Button variant="ghost" size="sm" onClick={() => setReleaseLock(lock)}>
                          <StatusText tone="danger">Force unlock</StatusText>
                        </Button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <TableFooter
            startOffset={locksTable.startOffset}
            visibleCount={locksTable.visibleRows.length}
            total={locksTable.total}
            hasMore={locksTable.hasMore}
            pageSize={locksTable.pageSize}
            currentPage={locksTable.currentPage}
            totalPages={locksTable.totalPages}
            onLoadMore={locksTable.loadMore}
            onGoToPage={locksTable.goToPage}
            sentinelRef={locksTable.sentinelRef}
          />
        </div>
      )}

      <ConfirmModal
        open={disconnectPid !== null}
        title={`Disconnect PID ${disconnectPid?.pid}?`}
        description={`Closes the SMB connection from ${disconnectPid?.username} (${disconnectPid?.clientIp}) and releases any open file locks held by that process.`}
        confirmLabel="Disconnect"
        onConfirm={handleDisconnect}
        onCancel={() => setDisconnectPid(null)}
        busy={busy}
      />

      <ConfirmModal
        open={releaseLock !== null}
        title="Force-release file lock?"
        description={`Releases the lock on [${releaseLock?.share}] ${releaseLock?.filePath} held by ${releaseLock?.username}. Clients with unsaved writes may encounter errors.`}
        confirmLabel="Release Lock"
        onConfirm={handleReleaseLock}
        onCancel={() => setReleaseLock(null)}
        busy={busy}
      />
    </div>
  );
}
