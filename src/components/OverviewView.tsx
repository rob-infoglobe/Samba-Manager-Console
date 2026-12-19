import { useMemo, useState } from 'react';
import { ArrowRight, Globe, HardDrive, Shield, Users } from 'lucide-react';
import type { AuthUser, OverviewPayload, ViewId } from '../types.ts';
import { formatRelativeTime, formatRoleLabel } from '../api.ts';
import { Button, StatusText } from './UiPrimitives.tsx';
import { SortableHeader, TableFooter, TableSearchInput, useClientTable } from './TableControls.tsx';

export function OverviewView({
  data,
  user,
  onNavigate,
}: {
  data: OverviewPayload;
  user: AuthUser;
  onNavigate: (view: ViewId) => void;
}) {
  const { system, counts, recentAudit } = data;
  const isStandalone = system.role === 'standalone';
  const isRoot = user.role === 'root';
  const canManageDomain = isRoot || user.capabilities.manageDomain;
  const canManageAccess = isRoot || user.capabilities.manageAccessControl;
  const [activityQuery, setActivityQuery] = useState('');

  const filteredActivity = useMemo(() => {
    const q = activityQuery.trim().toLowerCase();
    if (!q) return recentAudit;
    return recentAudit.filter(
      (entry) =>
        entry.actor.toLowerCase().includes(q) ||
        entry.summary.toLowerCase().includes(q) ||
        entry.command.toLowerCase().includes(q) ||
        entry.category.toLowerCase().includes(q)
    );
  }, [recentAudit, activityQuery]);

  const activityTable = useClientTable(filteredActivity, {
    defaultSortKey: 'timestamp',
    defaultSortDir: 'desc',
    resetKey: activityQuery,
    getValue: (entry, key) => {
      switch (key) {
        case 'timestamp': return new Date(entry.timestamp).getTime();
        case 'actor': return entry.actor;
        case 'summary': return entry.summary;
        case 'status': return entry.exitCode;
        default: return new Date(entry.timestamp).getTime();
      }
    },
  });

  return (
    <div className="space-y-6">
      {/* Page Title & Role Summary */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <p className="text-xs text-[#64748B]">
            {system.osLabel} · {system.smbConfPath} · {system.mode === 'live' ? 'Live CLI adapter' : 'In-app simulator'}
          </p>
          <h1 className="mt-1 text-2xl font-semibold text-[#0F172A] tracking-tight">
            {formatRoleLabel(system.role)}
          </h1>
        </div>
        <div className="flex items-center gap-2">
          {canManageDomain && isStandalone ? (
            <Button variant="primary" onClick={() => onNavigate('domain')}>
              <Globe className="h-4 w-4" />
              Configure Active Directory
            </Button>
          ) : (
            <Button variant="primary" onClick={() => onNavigate('shares')}>
              <HardDrive className="h-4 w-4" />
              Manage Shares
            </Button>
          )}
        </div>
      </div>

      {/* Standalone Onboarding Panel */}
      {isStandalone ? (
        <section className="rounded-lg border border-[#E2E8F0] bg-white p-6">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
            <div className="max-w-2xl">
              <h2 className="text-base font-semibold text-[#0F172A]">
                Ready to configure Active Directory
              </h2>
              <p className="mt-1.5 text-sm text-[#475569] leading-relaxed">
                This host is currently detected as a standalone Samba server with workgroup{' '}
                <span className="font-mono text-[#0F172A]">{system.workgroup}</span>. Choose whether to provision a
                new Active Directory domain, join an existing domain as a member server, or join as an additional
                domain controller.
              </p>
            </div>
            {canManageDomain ? (
              <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                <Button variant="primary" onClick={() => onNavigate('domain')}>
                  Open Domain Wizard
                  <ArrowRight className="h-4 w-4" />
                </Button>
              </div>
            ) : null}
          </div>
        </section>
      ) : null}

      {/* Full-width 4-Column Metric Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 border border-[#E2E8F0] rounded-lg bg-white divide-y sm:divide-y-0 sm:divide-x divide-[#E2E8F0]">
        <button
          type="button"
          onClick={() => onNavigate('shares')}
          className="p-5 text-left hover:bg-[#F8FAFC] transition-colors cursor-pointer"
        >
          <p className="text-xs font-medium text-[#64748B]">SMB Shares</p>
          <p className="mt-2 text-2xl font-semibold text-[#0F172A] font-mono tabular-nums">{counts.shares}</p>
          <p className="mt-1 text-xs text-[#64748B]">Configured in smb.conf</p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate(isStandalone ? 'domain' : 'users')}
          className="p-5 text-left hover:bg-[#F8FAFC] transition-colors cursor-pointer"
        >
          <p className="text-xs font-medium text-[#64748B]">Directory Users</p>
          <p className="mt-2 text-2xl font-semibold text-[#0F172A] font-mono tabular-nums">{counts.users}</p>
          <p className="mt-1 text-xs text-[#64748B]">
            {isStandalone ? 'Provision or join AD' : `${counts.enabledUsers} enabled · ${counts.groups} groups`}
          </p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('sessions')}
          className="p-5 text-left hover:bg-[#F8FAFC] transition-colors cursor-pointer"
        >
          <p className="text-xs font-medium text-[#64748B]">Active SMB Sessions</p>
          <p className="mt-2 text-2xl font-semibold text-[#0F172A] font-mono tabular-nums">{counts.sessions}</p>
          <p className="mt-1 text-xs text-[#64748B]">{counts.locks} open file locks</p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate(!isStandalone && canManageAccess ? 'access' : 'audit')}
          className="p-5 text-left hover:bg-[#F8FAFC] transition-colors cursor-pointer"
        >
          <p className="text-xs font-medium text-[#64748B]">UI Access Groups</p>
          <p className="mt-2 text-2xl font-semibold text-[#0F172A] font-mono tabular-nums">{counts.accessRules}</p>
          <p className="mt-1 text-xs text-[#64748B]">
            {isStandalone ? 'Available after AD setup' : `${counts.ous} organizational units`}
          </p>
        </button>
      </div>

      {/* Main Split: Domain Identity & Services */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-7 rounded-lg border border-[#E2E8F0] bg-white">
          <div className="flex items-center justify-between border-b border-[#E2E8F0] px-5 py-3.5">
            <h2 className="text-sm font-semibold text-[#0F172A]">Detected Samba Services</h2>
            <span className="text-xs text-[#64748B]">Last checked {formatRelativeTime(system.detectedAt)}</span>
          </div>
          <div className="divide-y divide-[#E2E8F0]">
            {system.services.map((svc) => (
              <div key={svc.name} className="flex items-center justify-between gap-4 px-5 py-3.5">
                <div className="min-w-0">
                  <p className="text-sm font-medium text-[#0F172A]">{svc.label}</p>
                  <p className="text-xs text-[#64748B] truncate">{svc.description}</p>
                </div>
                <div className="text-right shrink-0 text-xs">
                  <StatusText tone={svc.active ? 'ok' : 'neutral'}>
                    {svc.active ? 'Running' : 'Inactive'}
                  </StatusText>
                  <p className="text-[#64748B] mt-0.5">{svc.enabled ? 'Enabled at boot' : 'Disabled'}</p>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="lg:col-span-5 rounded-lg border border-[#E2E8F0] bg-white">
          <div className="border-b border-[#E2E8F0] px-5 py-3.5">
            <h2 className="text-sm font-semibold text-[#0F172A]">Domain &amp; Host Identity</h2>
          </div>
          <dl className="divide-y divide-[#E2E8F0] text-sm">
            <div className="flex justify-between gap-3 px-5 py-3">
              <dt className="text-[#64748B]">Hostname</dt>
              <dd className="font-mono text-[#0F172A] truncate">{system.hostname}</dd>
            </div>
            <div className="flex justify-between gap-3 px-5 py-3">
              <dt className="text-[#64748B]">Workgroup / NetBIOS</dt>
              <dd className="font-mono text-[#0F172A]">{system.workgroup}</dd>
            </div>
            <div className="flex justify-between gap-3 px-5 py-3">
              <dt className="text-[#64748B]">AD Realm</dt>
              <dd className="font-mono text-[#0F172A] truncate">{system.realm || 'Not configured'}</dd>
            </div>
            <div className="flex justify-between gap-3 px-5 py-3">
              <dt className="text-[#64748B]">Base DN</dt>
              <dd className="font-mono text-xs text-[#0F172A] truncate">{system.baseDn || '—'}</dd>
            </div>
            {system.dnsBackend && system.dnsBackend !== 'NONE' ? (
              <div className="flex justify-between gap-3 px-5 py-3">
                <dt className="text-[#64748B]">DNS Backend</dt>
                <dd className="font-mono text-xs text-[#0F172A]">{system.dnsBackend}</dd>
              </div>
            ) : null}
            {system.domainSid ? (
              <div className="flex justify-between gap-3 px-5 py-3">
                <dt className="text-[#64748B]">Domain SID</dt>
                <dd className="font-mono text-xs text-[#0F172A] truncate">{system.domainSid}</dd>
              </div>
            ) : null}
            {system.targetDc ? (
              <div className="flex justify-between gap-3 px-5 py-3">
                <dt className="text-[#64748B]">Peer DC</dt>
                <dd className="font-mono text-xs text-[#0F172A] truncate">{system.targetDc}</dd>
              </div>
            ) : null}
          </dl>
        </section>
      </div>

      {/* Quick Shortcuts when AD is Active */}
      {!isStandalone ? (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <button
            type="button"
            onClick={() => onNavigate('users')}
            className="flex items-start gap-3 rounded-lg border border-[#E2E8F0] bg-white p-4 text-left hover:bg-[#F8FAFC] transition-colors cursor-pointer"
          >
            <Users className="h-5 w-5 text-[#0066CC] shrink-0 mt-0.5" />
            <div>
              <p className="text-sm font-semibold text-[#0F172A]">Manage AD Users</p>
              <p className="text-xs text-[#64748B] mt-0.5">Passwords, profiles, POSIX attributes, and groups</p>
            </div>
          </button>
          <button
            type="button"
            onClick={() => onNavigate('shares')}
            className="flex items-start gap-3 rounded-lg border border-[#E2E8F0] bg-white p-4 text-left hover:bg-[#F8FAFC] transition-colors cursor-pointer"
          >
            <HardDrive className="h-5 w-5 text-[#0066CC] shrink-0 mt-0.5" />
            <div>
              <p className="text-sm font-semibold text-[#0F172A]">Share Permissions</p>
              <p className="text-xs text-[#64748B] mt-0.5">Configure SMB ACLs for Unix and AD principals</p>
            </div>
          </button>
          {canManageAccess ? (
            <button
              type="button"
              onClick={() => onNavigate('access')}
              className="flex items-start gap-3 rounded-lg border border-[#E2E8F0] bg-white p-4 text-left hover:bg-[#F8FAFC] transition-colors cursor-pointer"
            >
              <Shield className="h-5 w-5 text-[#0066CC] shrink-0 mt-0.5" />
              <div>
                <p className="text-sm font-semibold text-[#0F172A]">Delegate UI Access</p>
                <p className="text-xs text-[#64748B] mt-0.5">Choose AD groups allowed to sign in and edit</p>
              </div>
            </button>
          ) : null}
        </div>
      ) : null}

      {/* Recent Audit Activity */}
      <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-[#E2E8F0] px-5 py-3.5">
          <h2 className="text-sm font-semibold text-[#0F172A]">Recent Activity</h2>
          <div className="flex items-center gap-2">
            <TableSearchInput
              value={activityQuery}
              onChange={setActivityQuery}
              placeholder="Search activity..."
              className="w-48 sm:w-64"
            />
            <Button variant="ghost" size="sm" onClick={() => onNavigate('audit')} className="whitespace-nowrap shrink-0">
              View all
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0]">
              <tr>
                <SortableHeader label="When" sortKey="timestamp" activeKey={activityTable.sortKey} sortDir={activityTable.sortDir} onSort={activityTable.toggleSort} />
                <SortableHeader label="Actor" sortKey="actor" activeKey={activityTable.sortKey} sortDir={activityTable.sortDir} onSort={activityTable.toggleSort} className="px-4" />
                <SortableHeader label="Summary" sortKey="summary" activeKey={activityTable.sortKey} sortDir={activityTable.sortDir} onSort={activityTable.toggleSort} className="px-4" />
                <SortableHeader label="Status" sortKey="status" activeKey={activityTable.sortKey} sortDir={activityTable.sortDir} onSort={activityTable.toggleSort} align="right" className="px-5" />
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0]">
              {activityTable.visibleRows.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-5 py-6 text-center text-xs text-[#64748B]">
                    No matching activity entries.
                  </td>
                </tr>
              ) : (
                activityTable.visibleRows.map((entry) => (
                  <tr key={entry.id} className="hover:bg-[#F8FAFC]">
                    <td className="px-5 py-2.5 text-xs text-[#64748B] font-mono tabular-nums whitespace-nowrap">
                      {formatRelativeTime(entry.timestamp)}
                    </td>
                    <td className="px-4 py-2.5 text-xs font-mono text-[#0F172A] whitespace-nowrap">{entry.actor}</td>
                    <td className="px-4 py-2.5 text-[#0F172A]">{entry.summary}</td>
                    <td className="px-5 py-2.5 text-right text-xs whitespace-nowrap">
                      <StatusText tone={entry.exitCode === 0 ? 'ok' : 'danger'}>
                        {entry.exitCode === 0 ? 'OK' : `Exit ${entry.exitCode}`}
                      </StatusText>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        <TableFooter
          startOffset={activityTable.startOffset}
          visibleCount={activityTable.visibleRows.length}
          total={activityTable.total}
          hasMore={activityTable.hasMore}
          pageSize={activityTable.pageSize}
          currentPage={activityTable.currentPage}
          totalPages={activityTable.totalPages}
          onLoadMore={activityTable.loadMore}
          onGoToPage={activityTable.goToPage}
          sentinelRef={activityTable.sentinelRef}
        />
      </section>
    </div>
  );
}
