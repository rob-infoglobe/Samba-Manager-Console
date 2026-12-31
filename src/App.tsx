/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import type {
  AppUpdateCheckResult,
  AppUpdateSettings,
  AuthUser,
  NextcloudServer,
  OverviewPayload,
  PeerSessionStatus,
  SambaRole,
  SystemStatus,
  ViewId,
} from './types.ts';
import {
  ApiError,
  apiFetch,
  getAuthToken,
  setActivePeer,
  setAuthToken,
  setPeerAuthRequiredHandler,
  setUnauthorizedHandler,
} from './api.ts';
import { AppShell } from './components/AppShell.tsx';
import { LoginView } from './components/LoginView.tsx';
import { OverviewView } from './components/OverviewView.tsx';
import type { PeerWithSession } from './components/SettingsView.tsx';
import { ChangePasswordModal } from './components/ChangePasswordModal.tsx';
import { PeerAuthModal } from './components/PeerAuthModal.tsx';
import { NoticeBanner } from './components/UiPrimitives.tsx';

const DomainSetupView = lazy(() => import('./components/DomainSetupView.tsx').then((m) => ({ default: m.DomainSetupView })));
const SharesView = lazy(() => import('./components/SharesView.tsx').then((m) => ({ default: m.SharesView })));
const NextcloudView = lazy(() => import('./components/NextcloudView.tsx').then((m) => ({ default: m.NextcloudView })));
const UsersView = lazy(() => import('./components/UsersView.tsx').then((m) => ({ default: m.UsersView })));
const LocalUsersView = lazy(() => import('./components/LocalUsersView.tsx').then((m) => ({ default: m.LocalUsersView })));
const GroupsView = lazy(() => import('./components/GroupsView.tsx').then((m) => ({ default: m.GroupsView })));
const PrintersView = lazy(() => import('./components/PrintersView.tsx').then((m) => ({ default: m.PrintersView })));
const OuTreeView = lazy(() => import('./components/OuTreeView.tsx').then((m) => ({ default: m.OuTreeView })));
const ComputersView = lazy(() => import('./components/ComputersView.tsx').then((m) => ({ default: m.ComputersView })));
const DnsView = lazy(() => import('./components/DnsView.tsx').then((m) => ({ default: m.DnsView })));
const RadiusView = lazy(() => import('./components/RadiusView.tsx').then((m) => ({ default: m.RadiusView })));
const DcHealthView = lazy(() => import('./components/DcHealthView.tsx').then((m) => ({ default: m.DcHealthView })));
const DomainSecurityView = lazy(() => import('./components/DomainSecurityView.tsx').then((m) => ({ default: m.DomainSecurityView })));
const GroupPolicyView = lazy(() => import('./components/GroupPolicyView.tsx').then((m) => ({ default: m.GroupPolicyView })));
const PolicySysvolView = lazy(() => import('./components/PolicySysvolView.tsx').then((m) => ({ default: m.PolicySysvolView })));
const AccessControlView = lazy(() => import('./components/AccessControlView.tsx').then((m) => ({ default: m.AccessControlView })));
const ConfigView = lazy(() => import('./components/ConfigView.tsx').then((m) => ({ default: m.ConfigView })));
const SessionsView = lazy(() => import('./components/SessionsView.tsx').then((m) => ({ default: m.SessionsView })));
const AuditLogView = lazy(() => import('./components/AuditLogView.tsx').then((m) => ({ default: m.AuditLogView })));
const SettingsView = lazy(() => import('./components/SettingsView.tsx').then((m) => ({ default: m.SettingsView })));

const APP_TITLE_BASE = 'Samba & AD Console';

const VALID_VIEWS: ReadonlySet<ViewId> = new Set<ViewId>([
  'overview',
  'domain',
  'shares',
  'printers',
  'nextcloud',
  'users',
  'local_users',
  'groups',
  'ous',
  'computers',
  'dns',
  'radius',
  'health',
  'security',
  'gpo',
  'policy',
  'access',
  'config',
  'sessions',
  'audit',
  'settings',
]);

function readViewFromUrl(): ViewId {
  if (typeof window === 'undefined') return 'overview';
  const raw = new URLSearchParams(window.location.search).get('view')?.trim().toLowerCase();
  if (raw && VALID_VIEWS.has(raw as ViewId)) {
    return raw as ViewId;
  }
  return 'overview';
}

function writeViewToUrl(view: ViewId, replace = false): void {
  if (typeof window === 'undefined') return;
  const url = new URL(window.location.href);
  const currentView = url.searchParams.get('view');
  const hasStaleTab = view !== 'settings' && url.searchParams.has('tab');
  if (currentView === view && !hasStaleTab) return;
  url.searchParams.set('view', view);
  if (view !== 'settings') {
    url.searchParams.delete('tab');
  }
  const nextUrl = `${url.pathname}${url.search}${url.hash}`;
  if (replace) {
    window.history.replaceState(null, '', nextUrl);
  } else {
    window.history.pushState(null, '', nextUrl);
  }
}

export default function App() {
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [localHostname, setLocalHostname] = useState('');
  const [user, setUser] = useState<AuthUser | null>(null);
  const [checkingSession, setCheckingSession] = useState(() => Boolean(getAuthToken()));
  const [overview, setOverview] = useState<OverviewPayload | null>(null);
  const [activeView, setActiveView] = useState<ViewId>(() => readViewFromUrl());
  const [bootError, setBootError] = useState<string | null>(null);
  const [redetecting, setRedetecting] = useState(false);
  const [toast, setToast] = useState<{ tone: 'success' | 'error'; message: string } | null>(null);

  // User Settings (change password) & multi-server state
  const [passwordModalOpen, setPasswordModalOpen] = useState(false);
  const [peers, setPeers] = useState<PeerWithSession[]>([]);
  const [nextcloudServers, setNextcloudServers] = useState<NextcloudServer[]>([]);
  const peersRef = useRef<PeerWithSession[]>([]);
  useEffect(() => {
    peersRef.current = peers;
  }, [peers]);
  const [activePeerState, setActivePeerState] = useState<PeerWithSession | null>(null);
  const activePeerRef = useRef<PeerWithSession | null>(null);
  useEffect(() => {
    activePeerRef.current = activePeerState;
  }, [activePeerState]);
  const [peerAuthPrompt, setPeerAuthPrompt] = useState<{
    open: boolean;
    peerId: string | null;
    peerName: string;
    peerRoleHint?: SambaRole | null;
    error: string | null;
    switchOnSuccess: boolean;
  }>({ open: false, peerId: null, peerName: '', peerRoleHint: null, error: null, switchOnSuccess: false });

  const showToast = useCallback((message: string, tone: 'success' | 'error' = 'success') => {
    setToast({ tone, message });
  }, []);

  const navigateView = useCallback((next: ViewId, options?: { replace?: boolean }) => {
    setActiveView(next);
    writeViewToUrl(next, Boolean(options?.replace));
  }, []);

  useEffect(() => {
    writeViewToUrl(readViewFromUrl(), true);
    const onPopState = () => {
      setActiveView(readViewFromUrl());
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    const serverLabel = activePeerState
      ? activePeerState.name || status?.hostname || ''
      : status?.hostname || localHostname || '';
    document.title = serverLabel ? `${APP_TITLE_BASE} — ${serverLabel}` : APP_TITLE_BASE;
  }, [activePeerState, status?.hostname, localHostname]);

  useEffect(() => {
    if (!toast) return;
    const t = window.setTimeout(() => setToast(null), 5000);
    return () => window.clearTimeout(t);
  }, [toast]);

  const loadLocalStatus = useCallback(async () => {
    try {
      const data = await apiFetch<SystemStatus>('/api/system/status');
      setStatus(data);
      setLocalHostname(data.hostname);
      setBootError(null);
    } catch (err) {
      setBootError(err instanceof Error ? err.message : 'Unable to reach Samba console backend.');
    }
  }, []);

  const loadOverview = useCallback(async () => {
    try {
      const data = await apiFetch<OverviewPayload>('/api/overview');
      setOverview(data);
      setStatus(data.system);
      if (!activePeerRef.current) {
        setLocalHostname(data.system.hostname);
      }
    } catch (err) {
      const failedPeer = activePeerRef.current;
      if (failedPeer) {
        if (err instanceof ApiError && (err.needsPeerAuth || err.status === 401)) {
          return;
        }
        setActivePeer(null);
        setActivePeerState(null);
        const msg = err instanceof Error ? err.message : 'Unable to reach peer server.';
        showToast(`Could not switch to ${failedPeer.name}: ${msg}. Returned to local server.`, 'error');
      }
    }
  }, [showToast]);

  const updatePeers = useCallback((next: PeerWithSession[]) => {
    setPeers((prev) =>
      prev.length === next.length && JSON.stringify(prev) === JSON.stringify(next) ? prev : next
    );
  }, []);

  const updateNextcloudServers = useCallback((next: NextcloudServer[]) => {
    setNextcloudServers((prev) =>
      prev.length === next.length && JSON.stringify(prev) === JSON.stringify(next) ? prev : next
    );
  }, []);

  const loadPeers = useCallback(async () => {
    try {
      const data = await apiFetch<{ peers: PeerWithSession[] }>('/api/peers');
      updatePeers(data.peers);
    } catch {
      // ignore if unauthenticated
    }
  }, [updatePeers]);

  const loadNextcloudServers = useCallback(async () => {
    try {
      const data = await apiFetch<{ servers: NextcloudServer[] }>('/api/nextcloud/servers');
      updateNextcloudServers(data.servers);
    } catch {
      // ignore if unauthenticated
    }
  }, [updateNextcloudServers]);

  const openNextcloudSettings = useCallback(() => {
    if (typeof window !== 'undefined') {
      const url = new URL(window.location.href);
      url.searchParams.set('view', 'settings');
      url.searchParams.set('tab', 'nextcloud');
      window.history.pushState(null, '', `${url.pathname}${url.search}${url.hash}`);
    }
    setActiveView('settings');
  }, []);

  const openNextcloudView = useCallback(() => {
    navigateView('nextcloud');
  }, [navigateView]);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setActivePeer(null);
      setActivePeerState(null);
      setNextcloudServers([]);
      setUser(null);
      setOverview(null);
      loadLocalStatus();
    });
    setPeerAuthRequiredHandler(({ peerId, peerName, error }) => {
      const match = peersRef.current.find((p) => p.id === peerId);
      setPeerAuthPrompt({
        open: true,
        peerId,
        peerName,
        peerRoleHint: match?.roleHint || null,
        error,
        switchOnSuccess: true,
      });
    });
    loadLocalStatus();
    return () => {
      setUnauthorizedHandler(null);
      setPeerAuthRequiredHandler(null);
    };
  }, [loadLocalStatus]);

  useEffect(() => {
    let cancelled = false;
    const url = typeof window !== 'undefined' ? new URL(window.location.href) : null;
    const oidcComplete = url?.searchParams.get('oidc') === 'complete';

    if (oidcComplete && url) {
      url.searchParams.delete('oidc');
      window.history.replaceState(null, '', `${url.pathname}${url.search}${url.hash}`);
      setCheckingSession(true);
      fetch('/api/auth/oidc/session', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
      })
        .then(async (resp) => {
          if (!resp.ok) return null;
          return (await resp.json()) as { token?: string; user?: AuthUser };
        })
        .then((data) => {
          if (!cancelled && data?.token && data?.user) {
            setAuthToken(data.token);
            setUser(data.user);
          }
        })
        .catch(() => {
          // fall through to unauthenticated state
        })
        .finally(() => {
          if (!cancelled) {
            setCheckingSession(false);
          }
        });
      return () => {
        cancelled = true;
      };
    }

    const token = getAuthToken();
    if (!token) {
      setCheckingSession(false);
      return;
    }
    apiFetch<{ user: AuthUser }>('/api/auth/me')
      .then((res) => {
        if (!cancelled) {
          setUser(res.user);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setAuthToken(null);
          setUser(null);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setCheckingSession(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (user) {
      loadOverview();
      loadPeers();
    }
  }, [user, activeView, activePeerState, loadOverview, loadPeers]);

  useEffect(() => {
    if (user) {
      loadNextcloudServers();
    }
  }, [user, loadNextcloudServers]);

  const autoUpdateCheckedRef = useRef(false);
  useEffect(() => {
    if (!user) {
      autoUpdateCheckedRef.current = false;
      return;
    }
    if (activePeerState || autoUpdateCheckedRef.current) return;
    autoUpdateCheckedRef.current = true;
    let cancelled = false;
    apiFetch<AppUpdateSettings>('/api/system/updates/settings')
      .then((cfg) => {
        if (cancelled || !cfg.autoCheck) return null;
        return apiFetch<AppUpdateCheckResult>('/api/system/updates/check');
      })
      .then((chk) => {
        if (cancelled || !chk || !chk.updateAvailable) return;
        const label = chk.latestVersion || chk.latestCommit?.slice(0, 7) || 'latest';
        showToast(`New console version available on GitHub (${label}). Open Settings → Updates to review.`);
      })
      .catch(() => {
        // quiet background check
      });
    return () => {
      cancelled = true;
    };
  }, [user, activePeerState, showToast]);

  const handleAuthenticated = (token: string, authedUser: AuthUser) => {
    setAuthToken(token);
    setActivePeer(null);
    setActivePeerState(null);
    setUser(authedUser);
    navigateView(readViewFromUrl(), { replace: true });
  };

  const handleLogout = async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore logout error
    }
    setActivePeer(null);
    setActivePeerState(null);
    setPeers([]);
    setNextcloudServers([]);
    setAuthToken(null);
    setUser(null);
    setOverview(null);
    navigateView('overview', { replace: true });
    await loadLocalStatus();
  };

  const handleRedetect = async () => {
    setRedetecting(true);
    try {
      const next = await apiFetch<SystemStatus>('/api/system/redetect', { method: 'POST' });
      setStatus(next);
      await loadOverview();
      showToast(`Re-detected Samba role: ${next.role === 'ad_dc' ? 'AD Domain Controller' : next.role === 'member' ? 'AD Member Server' : 'Standalone Server'}`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Detection failed.', 'error');
    } finally {
      setRedetecting(false);
    }
  };

  const handleStatusChange = (next: SystemStatus) => {
    setStatus(next);
    loadOverview();
    if (next.role === 'standalone' && ['users', 'groups', 'ous', 'computers', 'dns', 'health', 'security', 'gpo', 'policy', 'access'].includes(activeView)) {
      navigateView('overview', { replace: true });
    } else if (next.role !== 'ad_dc' && (activeView === 'gpo' || activeView === 'policy' || activeView === 'radius')) {
      navigateView('overview', { replace: true });
    }
  };

  const switchToPeer = useCallback((peer: PeerWithSession | null) => {
    setActivePeer(peer);
    setActivePeerState(peer);
    setOverview(null);
    if (peer) {
      navigateView('overview');
      showToast(`Switched console context to ${peer.name}.`);
    } else {
      showToast(`Returned to local server ${localHostname || 'console'}.`);
    }
  }, [localHostname, navigateView, showToast]);

  const requestPeerAuth = useCallback(
    async (
      peer: PeerWithSession,
      options?: { switchOnSuccess?: boolean; initialError?: string | null; skipAutoAuth?: boolean }
    ) => {
      const switchOnSuccess = options?.switchOnSuccess ?? true;
      if (!options?.skipAutoAuth && !peer.session.authenticated && peer.canAutoAuth) {
        try {
          const res = await apiFetch<{
            authenticated: boolean;
            offline?: boolean;
            error?: string;
            session?: PeerSessionStatus;
          }>(`/api/peers/${encodeURIComponent(peer.id)}/auto-auth`, {
            method: 'POST',
            body: JSON.stringify({ force: Boolean(options?.initialError) }),
          });
          if (res.authenticated && res.session) {
            const updated: PeerWithSession = { ...peer, session: res.session };
            setPeers((prev) => prev.map((p) => (p.id === peer.id ? updated : p)));
            showToast(`Connected to ${peer.name} using your domain credentials.`);
            if (switchOnSuccess) {
              switchToPeer(updated);
            } else {
              await loadPeers();
            }
            return true;
          }
          if (res.offline) {
            showToast(res.error || `Unable to reach ${peer.name}.`);
            return false;
          }
          setPeerAuthPrompt({
            open: true,
            peerId: peer.id,
            peerName: peer.name,
            peerRoleHint: peer.roleHint || null,
            error: res.error || options?.initialError || null,
            switchOnSuccess,
          });
          return false;
        } catch {
          // Fall through to interactive prompt
        }
      }

      setPeerAuthPrompt({
        open: true,
        peerId: peer.id,
        peerName: peer.name,
        peerRoleHint: peer.roleHint || null,
        error: options?.initialError || null,
        switchOnSuccess,
      });
      return false;
    },
    [loadPeers, showToast, switchToPeer]
  );

  const handleRequestPeerAuthAndSwitch = useCallback(
    (peer: PeerWithSession) => {
      void requestPeerAuth(peer, { switchOnSuccess: true });
    },
    [requestPeerAuth]
  );

  const handleSelectPeerById = (peerId: string | null) => {
    if (!peerId) {
      switchToPeer(null);
      return;
    }
    const found = peers.find((p) => p.id === peerId);
    if (!found) return;
    if (found.session.authenticated) {
      switchToPeer(found);
    } else {
      void requestPeerAuth(found, { switchOnSuccess: true });
    }
  };

  const handlePeerAuthenticated = (peerId: string, session: PeerSessionStatus) => {
    let targetPeer: PeerWithSession | null = null;
    setPeers((prev) =>
      prev.map((p) => {
        if (p.id === peerId) {
          targetPeer = { ...p, session };
          return targetPeer;
        }
        return p;
      })
    );
    showToast(`Authenticated with peer server.`);
    if (peerAuthPrompt.switchOnSuccess && targetPeer) {
      switchToPeer(targetPeer);
    } else {
      loadPeers();
      loadOverview();
    }
  };

  if (bootError) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6 bg-[#F4F6F8]">
        <div className="max-w-md w-full">
          <NoticeBanner tone="error" title="Console unavailable">
            {bootError}
          </NoticeBanner>
        </div>
      </div>
    );
  }

  if (!status || checkingSession) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#F4F6F8]">
        <p className="text-sm text-[#475569]">
          {!status ? 'Inspecting Samba configuration...' : 'Restoring session...'}
        </p>
      </div>
    );
  }

  if (!user) {
    return <LoginView status={status} onAuthenticated={handleAuthenticated} />;
  }

  const isDomainActive = status.role === 'ad_dc' || status.role === 'member';
  const canAccessRemoteGpo =
    status.role === 'ad_dc' ||
    (isDomainActive &&
      (user.accountType === 'ad' ||
        peers.some((p) => p.roleHint === 'ad_dc' && p.apiAvailable === true && p.gpoApiAvailable !== false)));

  return (
    <>
      <AppShell
        status={status}
        localHostname={localHostname || status.hostname}
        user={user}
        activeView={activeView}
        peers={peers}
        activePeer={activePeerState}
        nextcloudCount={nextcloudServers.length}
        onSelectPeer={handleSelectPeerById}
        onSelectView={navigateView}
        onRedetect={handleRedetect}
        redetecting={redetecting}
        onOpenUserSettings={() => setPasswordModalOpen(true)}
        onLogout={handleLogout}
      >
        {toast ? (
          <div className="mb-5">
            <NoticeBanner tone={toast.tone} onDismiss={() => setToast(null)}>
              {toast.message}
            </NoticeBanner>
          </div>
        ) : null}

        <Suspense
          fallback={
            <div className="rounded-lg border border-[#E2E8F0] bg-white p-8 text-sm text-[#64748B]">
              Loading view...
            </div>
          }
        >
        {activeView === 'overview' && overview ? (
          <OverviewView data={overview} user={user} onNavigate={navigateView} />
        ) : activeView === 'domain' && (user.role === 'root' || user.capabilities.manageDomain) ? (
          <DomainSetupView
            status={status}
            onStatusChange={handleStatusChange}
            onSuccessMessage={showToast}
          />
        ) : activeView === 'shares' ? (
          <SharesView
            user={user}
            serverRole={status.role}
            peers={peers}
            isRemoteContext={Boolean(activePeerState)}
            localHostname={localHostname || status.hostname}
            onRequestPeerAuth={(peer, err) =>
              void requestPeerAuth(peer, { switchOnSuccess: false, initialError: err || null })
            }
            onNotify={showToast}
          />
        ) : activeView === 'nextcloud' ? (
          <NextcloudView
            user={user}
            nextcloudServers={nextcloudServers}
            peers={peers}
            onRequestPeerAuth={(peer, err) =>
              void requestPeerAuth(peer, { switchOnSuccess: false, initialError: err || null })
            }
            onOpenNextcloudSettings={openNextcloudSettings}
            onNotify={showToast}
          />
        ) : activeView === 'printers' ? (
          <PrintersView status={status} user={user} onNotify={showToast} />
        ) : activeView === 'users' && isDomainActive ? (
          <UsersView user={user} baseDn={status.baseDn} onNotify={showToast} />
        ) : activeView === 'local_users' && status.role === 'standalone' ? (
          <LocalUsersView onNotify={showToast} />
        ) : activeView === 'groups' && isDomainActive ? (
          <GroupsView user={user} baseDn={status.baseDn} onNotify={showToast} />
        ) : activeView === 'ous' && isDomainActive ? (
          <OuTreeView user={user} onNotify={showToast} />
        ) : activeView === 'computers' && isDomainActive ? (
          <ComputersView status={status} user={user} onNotify={showToast} />
        ) : activeView === 'dns' && isDomainActive ? (
          <DnsView status={status} user={user} onNotify={showToast} />
        ) : activeView === 'radius' && status.role === 'ad_dc' ? (
          <RadiusView status={status} user={user} onNotify={showToast} />
        ) : activeView === 'health' && isDomainActive ? (
          <DcHealthView status={status} user={user} onNotify={showToast} />
        ) : activeView === 'security' && isDomainActive ? (
          <DomainSecurityView status={status} user={user} onNotify={showToast} />
        ) : activeView === 'gpo' && canAccessRemoteGpo ? (
          <GroupPolicyView
            status={status}
            user={user}
            peers={peers}
            isRemoteContext={Boolean(activePeerState)}
            onRequestPeerAuth={(peer, err) =>
              void requestPeerAuth(peer, { switchOnSuccess: false, initialError: err || null })
            }
            onOpenSettings={() => navigateView('settings')}
            onNotify={showToast}
            onOpenPolicyDefs={() => navigateView('policy')}
          />
        ) : activeView === 'policy' && canAccessRemoteGpo ? (
          <PolicySysvolView
            status={status}
            user={user}
            peers={peers}
            isRemoteContext={Boolean(activePeerState)}
            onRequestPeerAuth={(peer, err) =>
              void requestPeerAuth(peer, { switchOnSuccess: false, initialError: err || null })
            }
            onOpenSettings={() => navigateView('settings')}
            onNotify={showToast}
          />
        ) : activeView === 'access' && isDomainActive && (user.role === 'root' || user.capabilities.manageAccessControl) ? (
          <AccessControlView onNotify={showToast} />
        ) : activeView === 'config' ? (
          <ConfigView user={user} onStatusRefresh={handleStatusChange} onNotify={showToast} />
        ) : activeView === 'sessions' ? (
          <SessionsView user={user} onNotify={showToast} />
        ) : activeView === 'audit' ? (
          <AuditLogView />
        ) : activeView === 'settings' ? (
          <SettingsView
            user={user}
            activePeerId={activePeerState?.id || null}
            onPeersUpdated={updatePeers}
            onNextcloudUpdated={updateNextcloudServers}
            onOpenNextcloud={openNextcloudView}
            onSwitchPeer={switchToPeer}
            onRequestPeerAuth={handleRequestPeerAuthAndSwitch}
            onNotify={showToast}
          />
        ) : overview ? (
          <OverviewView data={overview} user={user} onNavigate={navigateView} />
        ) : (
          <div className="rounded-lg border border-[#E2E8F0] bg-white p-8 text-sm text-[#64748B]">
            Loading workspace...
          </div>
        )}
        </Suspense>
      </AppShell>

      <ChangePasswordModal
        open={passwordModalOpen}
        user={user}
        onClose={() => setPasswordModalOpen(false)}
        onSuccess={showToast}
      />

      <PeerAuthModal
        open={peerAuthPrompt.open}
        peerId={peerAuthPrompt.peerId}
        peerName={peerAuthPrompt.peerName}
        peerRoleHint={peerAuthPrompt.peerRoleHint}
        initialError={peerAuthPrompt.error}
        localUser={user}
        onClose={() => setPeerAuthPrompt((prev) => ({ ...prev, open: false }))}
        onAuthenticated={handlePeerAuthenticated}
      />
    </>
  );
}
