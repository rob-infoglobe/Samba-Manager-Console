import React from 'react';
import {
  Activity,
  Cloud,
  FileCode2,
  FileSliders,
  FolderGit2,
  FolderSync,
  FolderTree,
  Globe,
  HardDrive,
  HeartPulse,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Monitor,
  Network,
  Printer,
  Radio,
  RefreshCw,
  ScrollText,
  Server,
  Settings,
  Shield,
  Users,
  X,
} from 'lucide-react';
import type { AuthUser, PeerServer, SystemStatus, ViewId } from '../types.ts';
import { formatRoleLabel } from '../api.ts';
import { Button } from './UiPrimitives.tsx';

interface NavItem {
  id: ViewId;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  section: 'core' | 'directory' | 'ops';
  visible: boolean;
}

const VIEW_TITLES: Record<ViewId, string> = {
  overview: 'Overview',
  domain: 'Domain & Role Setup',
  shares: 'Shares & Permissions',
  printers: 'Printers & Drivers',
  nextcloud: 'Nextcloud Share Sync',
  users: 'AD Users',
  local_users: 'Local Samba Users',
  groups: 'AD Groups',
  ous: 'Organizational Units',
  computers: 'AD Computers',
  dns: 'Domain DNS',
  radius: 'RADIUS Server',
  health: 'DC Health & Backups',
  security: 'Security & Domain Policy',
  gpo: 'Group Policy',
  policy: 'Policy & SYSVOL',
  access: 'UI Access Control',
  config: 'smb.conf & Validator',
  sessions: 'SMB Sessions & Locks',
  audit: 'Audit Log',
  settings: 'Settings & Peer Servers',
};

export function AppShell({
  status,
  localHostname,
  user,
  activeView,
  peers,
  activePeer,
  nextcloudCount,
  onSelectPeer,
  onSelectView,
  onRedetect,
  redetecting,
  onOpenUserSettings,
  onLogout,
  children,
}: {
  status: SystemStatus;
  localHostname: string;
  user: AuthUser;
  activeView: ViewId;
  peers: PeerServer[];
  activePeer: PeerServer | null;
  nextcloudCount: number;
  onSelectPeer: (peerId: string | null) => void;
  onSelectView: (view: ViewId) => void;
  onRedetect: () => void;
  redetecting: boolean;
  onOpenUserSettings: () => void;
  onLogout: () => void;
  children: React.ReactNode;
}) {
  const [mobileOpen, setMobileOpen] = React.useState(false);
  const isDomainActive = status.role === 'ad_dc' || status.role === 'member';
  const canAccessRemoteGpo =
    status.role === 'ad_dc' ||
    (isDomainActive &&
      (user.accountType === 'ad' ||
        peers.some((p) => p.roleHint === 'ad_dc' && p.apiAvailable === true && p.gpoApiAvailable !== false)));
  const isRoot = user.role === 'root';

  const rawNavItems: NavItem[] = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard, section: 'core', visible: true },
    { id: 'domain', label: 'Domain Setup', icon: Globe, section: 'core', visible: isRoot || user.capabilities.manageDomain },
    { id: 'shares', label: 'Shares', icon: HardDrive, section: 'core', visible: true },
    { id: 'printers', label: 'Printers', icon: Printer, section: 'core', visible: true },
    { id: 'nextcloud', label: 'Nextcloud', icon: Cloud, section: 'core', visible: nextcloudCount > 0 },
    { id: 'users', label: 'AD Users', icon: Users, section: 'directory', visible: isDomainActive },
    {
      id: 'local_users',
      label: 'Local Users',
      icon: Users,
      section: 'core',
      visible: status.role === 'standalone' && (isRoot || user.capabilities.manageUsers),
    },
    { id: 'groups', label: 'AD Groups', icon: FolderGit2, section: 'directory', visible: isDomainActive },
    { id: 'ous', label: 'OU Tree', icon: FolderTree, section: 'directory', visible: isDomainActive },
    { id: 'computers', label: 'Computers', icon: Monitor, section: 'directory', visible: isDomainActive },
    {
      id: 'dns',
      label: 'Domain DNS',
      icon: Network,
      section: 'directory',
      visible: status.role === 'ad_dc' || (isDomainActive && user.accountType === 'ad'),
    },
    {
      id: 'radius',
      label: 'RADIUS Server',
      icon: Radio,
      section: 'directory',
      visible: status.role === 'ad_dc',
    },
    {
      id: 'health',
      label: 'DC Health & Backups',
      icon: HeartPulse,
      section: 'directory',
      visible: isDomainActive,
    },
    {
      id: 'security',
      label: 'Security & Policy',
      icon: Lock,
      section: 'directory',
      visible: isDomainActive,
    },
    {
      id: 'gpo',
      label: 'Group Policy',
      icon: FileSliders,
      section: 'directory',
      visible: canAccessRemoteGpo,
    },
    {
      id: 'policy',
      label: 'Policy & SYSVOL',
      icon: FolderSync,
      section: 'directory',
      visible: canAccessRemoteGpo,
    },
    {
      id: 'access',
      label: 'UI Access Control',
      icon: Shield,
      section: 'directory',
      visible: isDomainActive && (isRoot || user.capabilities.manageAccessControl),
    },
    { id: 'config', label: 'smb.conf Editor', icon: FileCode2, section: 'ops', visible: true },
    { id: 'sessions', label: 'Sessions & Locks', icon: Activity, section: 'ops', visible: true },
    {
      id: 'audit',
      label: 'Audit Log',
      icon: ScrollText,
      section: 'ops',
      visible: isRoot || user.capabilities.viewAudit,
    },
    { id: 'settings', label: 'Settings', icon: Settings, section: 'ops', visible: true },
  ];
  const navItems = rawNavItems.filter((item) => item.visible);

  const sections: Array<{ key: NavItem['section']; title: string }> = [
    { key: 'core', title: 'Server & Storage' },
    { key: 'directory', title: 'Active Directory' },
    { key: 'ops', title: 'Configuration & Monitoring' },
  ];

  const handleSelect = (view: ViewId) => {
    onSelectView(view);
    setMobileOpen(false);
  };

  const sidebarContent = (
    <div className="flex h-full flex-col bg-[#F9FAFB] border-r border-[#E2E8F0]">
      <div className="flex items-center justify-between gap-2 px-5 h-14 border-b border-[#E2E8F0]">
        <button
          type="button"
          onClick={() => handleSelect('overview')}
          className="flex items-center gap-2 text-left whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Server className="h-4.5 w-4.5 text-[#0066CC]" />
          <span className="font-semibold text-[15px] text-[#0F172A] tracking-tight" style={{ fontFamily: 'var(--font-display)' }}>
            Samba Console
          </span>
        </button>
        <button
          type="button"
          onClick={() => setMobileOpen(false)}
          className="lg:hidden rounded p-1 text-[#64748B] hover:text-[#0F172A]"
          aria-label="Close navigation"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {sections.map((section) => {
          const items = navItems.filter((item) => item.section === section.key);
          if (items.length === 0) return null;
          return (
            <div key={section.key}>
              <p className="px-2.5 mb-1.5 text-[11px] font-semibold text-[#64748B] tracking-wide">
                {section.title}
              </p>
              <div className="space-y-0.5">
                {items.map((item) => {
                  const Icon = item.icon;
                  const active = activeView === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => handleSelect(item.id)}
                      className={`w-full flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] font-medium whitespace-nowrap transition-colors duration-150 cursor-pointer ${
                        active
                          ? 'bg-[#EBF4FF] text-[#0052A3]'
                          : 'text-[#334155] hover:bg-[#F1F5F9] hover:text-[#0F172A]'
                      }`}
                    >
                      <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-[#0066CC]' : 'text-[#64748B]'}`} />
                      <span className="truncate">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          );
        })}
      </nav>

      <div className="border-t border-[#E2E8F0] p-4 space-y-3">
        <div className="text-xs space-y-0.5">
          <p className="font-mono text-[#0F172A] truncate">{user.username}</p>
          <p className="text-[#64748B] truncate">
            {user.accountType === 'unix'
              ? 'Unix user'
              : user.accountType === 'oidc'
                ? `SSO · ${user.domain}`
                : user.domain}{' '}
            · {user.role}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {user.accountType !== 'oidc' ? (
            <Button
              variant="secondary"
              size="sm"
              className="flex-1"
              onClick={onOpenUserSettings}
              title="User Settings & Password"
            >
              <KeyRound className="h-3.5 w-3.5" />
              Password
            </Button>
          ) : null}
          <Button
            variant="secondary"
            size="sm"
            className="flex-1"
            onClick={onLogout}
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </Button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#F4F6F8]">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-60 shrink-0 sticky top-0 h-screen">{sidebarContent}</aside>

      {/* Mobile Drawer Sidebar */}
      {mobileOpen ? (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-[#0F172A]/25" onClick={() => setMobileOpen(false)} />
          <div className="relative z-10 w-64 h-full">{sidebarContent}</div>
        </div>
      ) : null}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 flex items-center justify-between gap-4 h-14 px-4 sm:px-6 bg-white border-b border-[#E2E8F0]">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden rounded-md p-1.5 text-[#475569] hover:bg-[#F1F5F9]"
              aria-label="Open navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="hidden sm:inline font-mono text-xs text-[#64748B] truncate">{status.hostname}</span>
              <span className="hidden sm:inline text-[#CBD5E1]">/</span>
              <span className="font-semibold text-[#0F172A] truncate">{VIEW_TITLES[activeView]}</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {peers.length > 0 ? (
              <select
                aria-label="Target Samba server"
                value={activePeer?.id || ''}
                onChange={(e) => onSelectPeer(e.target.value || null)}
                className="hidden sm:block rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A] max-w-[180px]"
              >
                <option value="">Local: {localHostname}</option>
                {[...peers]
                  .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }))
                  .map((p) => (
                    <option key={p.id} value={p.id}>
                      Peer: {p.name}
                    </option>
                  ))}
              </select>
            ) : null}
            <span className="hidden md:inline text-xs text-[#475569] whitespace-nowrap">
              {formatRoleLabel(status.role)} · {status.mode === 'live' ? 'Live Host' : 'Simulator'}
            </span>
            <Button variant="secondary" size="sm" onClick={onRedetect} disabled={redetecting}>
              <RefreshCw className={`h-3.5 w-3.5 ${redetecting ? 'animate-spin' : ''}`} />
              Re-detect
            </Button>
          </div>
        </header>

        {activePeer ? (
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 sm:px-6 lg:px-8 py-2 bg-[#EBF4FF] border-b border-[#BFDBFE] text-xs text-[#0052A3]">
            <span>
              Viewing remote peer server <strong>{activePeer.name}</strong> (
              <span className="font-mono">{activePeer.protocol}://{activePeer.host}:{activePeer.port}</span>
              ) via server-side proxy.
            </span>
            <Button variant="secondary" size="sm" onClick={() => onSelectPeer(null)}>
              Return to {localHostname}
            </Button>
          </div>
        ) : null}

        <main className="flex-1 w-full max-w-[1360px] mx-auto px-4 sm:px-6 lg:px-8 py-6">
          {children}
        </main>
      </div>
    </div>
  );
}
