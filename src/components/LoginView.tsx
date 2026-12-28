import React, { useEffect, useRef, useState } from 'react';
import { KeyRound, LogIn, Server, ShieldCheck } from 'lucide-react';
import type { AuthUser, SystemStatus } from '../types.ts';
import { apiFetch, formatRoleLabel } from '../api.ts';
import { Button, Field, inputCls, monoInputCls, NoticeBanner } from './UiPrimitives.tsx';

export function LoginView({
  status,
  onAuthenticated,
}: {
  status: SystemStatus;
  onAuthenticated: (token: string, user: AuthUser) => void;
}) {
  const isDomainServer = status.role === 'ad_dc' || status.role === 'member';
  const defaultAd = status.adLoginAvailable && isDomainServer;
  const userTouchedRef = useRef(false);
  const popupRef = useRef<Window | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const [accountType, setAccountType] = useState<'unix' | 'ad'>(defaultAd ? 'ad' : 'unix');
  const [username, setUsername] = useState(defaultAd ? '' : 'root');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [oidcBusy, setOidcBusy] = useState(false);

  const oidcEnabled = Boolean(status.oidc?.enabled && status.oidc?.configured);
  const localLoginDisabled = Boolean(oidcEnabled && status.oidc?.localLoginDisabled);
  const oidcProviderName = status.oidc?.providerName || 'SSO (OIDC)';

  const onAuthenticatedRef = useRef(onAuthenticated);
  useEffect(() => {
    onAuthenticatedRef.current = onAuthenticated;
  }, [onAuthenticated]);

  const stopOidcPolling = () => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  };

  const completeOidcSession = async () => {
    try {
      const resp = await fetch('/api/auth/oidc/session', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
      });
      const data = (await resp.json().catch(() => null)) as { token?: string; user?: AuthUser; error?: string } | null;
      if (!resp.ok || !data?.token || !data?.user) {
        if (resp.status !== 401) {
          setError(data?.error || 'Unable to complete SSO sign-in.');
        }
        return false;
      }
      onAuthenticatedRef.current(data.token, data.user);
      return true;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to complete SSO sign-in.');
      return false;
    }
  };

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const url = new URL(window.location.href);
    const oidcError = url.searchParams.get('oidc_error');
    if (oidcError) {
      setError(oidcError);
      url.searchParams.delete('oidc_error');
      window.history.replaceState(null, '', `${url.pathname}${url.search}${url.hash}`);
    }
  }, []);

  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      if (!popupRef.current || event.source !== popupRef.current) return;
      if (event.data?.type === 'OAUTH_AUTH_SUCCESS') {
        stopOidcPolling();
        popupRef.current = null;
        setError(null);
        void completeOidcSession().finally(() => setOidcBusy(false));
      } else if (event.data?.type === 'OAUTH_AUTH_ERROR') {
        stopOidcPolling();
        popupRef.current = null;
        setOidcBusy(false);
        setError(typeof event.data.error === 'string' ? event.data.error : 'SSO authentication failed.');
      }
    };
    window.addEventListener('message', handleMessage);
    return () => {
      window.removeEventListener('message', handleMessage);
      stopOidcPolling();
    };
  }, []);

  useEffect(() => {
    if (userTouchedRef.current) return;
    const shouldUseAd = status.adLoginAvailable && (status.role === 'ad_dc' || status.role === 'member');
    setAccountType(shouldUseAd ? 'ad' : 'unix');
    setUsername(shouldUseAd ? '' : 'root');
  }, [status.adLoginAvailable, status.role]);

  const showBootstrap = status.rootSetupRequired && !status.envAdminConfigured && !localLoginDisabled;

  const handleOidcLogin = async () => {
    setError(null);
    setOidcBusy(true);
    try {
      const resp = await fetch('/api/auth/oidc/url', { credentials: 'include' });
      const data = (await resp.json().catch(() => null)) as { url?: string; error?: string } | null;
      if (!resp.ok || !data?.url) {
        throw new Error(data?.error || 'Failed to initialize SSO login.');
      }

      const popup = window.open(data.url, 'oidc_popup', 'width=600,height=720');
      if (!popup) {
        setOidcBusy(false);
        setError('Popups were blocked by your browser. Please allow popups for this site and try again.');
        return;
      }

      popupRef.current = popup;
      stopOidcPolling();
      pollTimerRef.current = window.setInterval(() => {
        if (!popup.closed) return;
        stopOidcPolling();
        popupRef.current = null;
        // Re-check handoff cookie in case a COOP policy severed window.opener
        void completeOidcSession().finally(() => setOidcBusy(false));
      }, 500);
    } catch (err) {
      setOidcBusy(false);
      setError(err instanceof Error ? err.message : 'Unable to start SSO login.');
    }
  };

  const handleBootstrap = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiFetch<{ token: string; user: AuthUser }>('/api/auth/setup-root', {
        method: 'POST',
        body: JSON.stringify({ password, confirmPassword }),
      });
      onAuthenticated(res.token, res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to initialize root password.');
    } finally {
      setBusy(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiFetch<{ token: string; user: AuthUser }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password, accountType }),
      });
      onAuthenticated(res.token, res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#F4F6F8] flex items-center justify-center p-6">
      <div className="w-full max-w-4xl grid grid-cols-1 lg:grid-cols-12 rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        {/* Left Server Identity Panel */}
        <div className="lg:col-span-5 bg-[#F9FAFB] border-b lg:border-b-0 lg:border-r border-[#E2E8F0] p-8 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2.5 text-[#0F172A]">
              <Server className="h-5 w-5 text-[#0066CC]" />
              <span className="font-semibold tracking-tight text-base" style={{ fontFamily: 'var(--font-display)' }}>
                Samba &amp; AD Console
              </span>
            </div>
            <h1 className="mt-8 text-2xl font-semibold text-[#0F172A] leading-tight">
              Directory &amp; File Server Administration
            </h1>
            <p className="mt-3 text-sm text-[#475569] leading-relaxed">
              {localLoginDisabled ? (
                <>
                  Sign in with your <span className="font-medium text-[#0F172A]">{oidcProviderName}</span> Single
                  Sign-On account to manage Samba roles, Active Directory domains, shares, and policies.
                </>
              ) : defaultAd ? (
                <>
                  Sign in with your <span className="font-mono text-[#0F172A]">{status.workgroup}</span> Active
                  Directory account for unified share and Group Policy management, or use Unix{' '}
                  <span className="font-mono text-[#0F172A]">root</span> /{' '}
                  <span className="font-mono text-[#0F172A]">samba-console</span> access.
                </>
              ) : (
                <>
                  Sign in with <span className="font-mono text-[#0F172A]">root</span> or a Unix user in the{' '}
                  <span className="font-mono text-[#0F172A]">samba-console</span> group to configure Samba roles,
                  Active Directory domains, shares, and delegated web access policies.
                </>
              )}
            </p>
          </div>

          <dl className="mt-10 space-y-3 border-t border-[#E2E8F0] pt-5 text-xs">
            <div className="flex items-center justify-between gap-3">
              <dt className="text-[#64748B]">Hostname</dt>
              <dd className="font-mono text-[#0F172A] truncate">{status.hostname}</dd>
            </div>
            <div className="flex items-center justify-between gap-3">
              <dt className="text-[#64748B]">Detected role</dt>
              <dd className="font-medium text-[#0F172A]">{formatRoleLabel(status.role)}</dd>
            </div>
            {status.realm ? (
              <div className="flex items-center justify-between gap-3">
                <dt className="text-[#64748B]">Realm</dt>
                <dd className="font-mono text-[#0F172A] truncate">{status.realm}</dd>
              </div>
            ) : null}
            <div className="flex items-center justify-between gap-3">
              <dt className="text-[#64748B]">Adapter mode</dt>
              <dd className="font-medium text-[#0F172A]">
                {status.mode === 'live' ? 'Live Samba CLI' : 'Simulator'}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-3">
              <dt className="text-[#64748B]">Config path</dt>
              <dd className="font-mono text-[#475569] truncate">{status.smbConfPath}</dd>
            </div>
          </dl>
        </div>

        {/* Right Sign-In Form */}
        <div className="lg:col-span-7 p-8 sm:p-10 flex flex-col justify-center">
          {showBootstrap ? (
            <form onSubmit={handleBootstrap} className="space-y-5">
              <div>
                <div className="flex items-center gap-2 text-[#0066CC] text-xs font-medium mb-1">
                  <KeyRound className="h-3.5 w-3.5" />
                  <span>First-run setup</span>
                </div>
                <h2 className="text-xl font-semibold text-[#0F172A]">Set root console password</h2>
                <p className="mt-1 text-sm text-[#64748B]">
                  Claim the local <span className="font-mono text-[#0F172A]">root</span> password to secure this
                  console. It is stored as a salted scrypt hash and locks once saved.
                </p>
              </div>

              {error ? <NoticeBanner tone="error">{error}</NoticeBanner> : null}

              <Field label="Unix user">
                <input type="text" value="root" readOnly className={`${monoInputCls} bg-[#F8FAFC] text-[#475569]`} />
              </Field>
              <Field label="New password" hint="Minimum 8 characters" required>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className={inputCls}
                  placeholder="Enter a strong console password"
                  autoComplete="new-password"
                  autoFocus
                  required
                />
              </Field>
              <Field label="Confirm password" required>
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className={inputCls}
                  placeholder="Repeat password"
                  autoComplete="new-password"
                  required
                />
              </Field>
              <Button type="submit" variant="primary" className="w-full" disabled={busy}>
                {busy ? 'Saving...' : 'Save Password and Sign In'}
              </Button>

              {oidcEnabled ? (
                <div className="pt-2 space-y-3 border-t border-[#E2E8F0]">
                  <Button
                    type="button"
                    variant="secondary"
                    className="w-full"
                    onClick={() => void handleOidcLogin()}
                    disabled={oidcBusy || busy}
                  >
                    <LogIn className="h-4 w-4" />
                    {oidcBusy ? 'Waiting for SSO...' : `Sign in with ${oidcProviderName}`}
                  </Button>
                </div>
              ) : null}
            </form>
          ) : localLoginDisabled ? (
            <div className="space-y-5">
              <div>
                <h2 className="text-xl font-semibold text-[#0F172A]">Sign in to {status.hostname}</h2>
                <p className="mt-1 text-sm text-[#64748B]">
                  Single Sign-On via {oidcProviderName} is required for this console.
                </p>
              </div>

              {error ? <NoticeBanner tone="error">{error}</NoticeBanner> : null}

              <Button
                type="button"
                variant="primary"
                className="w-full"
                onClick={() => void handleOidcLogin()}
                disabled={oidcBusy}
              >
                <LogIn className="h-4 w-4" />
                {oidcBusy ? 'Waiting for SSO...' : `Sign in with ${oidcProviderName}`}
              </Button>

              <div className="flex items-center gap-2 pt-2 text-xs text-[#64748B]">
                <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[#475569]" />
                <span>Local password login is disabled by server policy (OIDC_DISABLE_LOCAL_LOGIN=true).</span>
              </div>
            </div>
          ) : (
            <form onSubmit={handleLogin} className="space-y-5">
              <div>
                <h2 className="text-xl font-semibold text-[#0F172A]">Sign in to {status.hostname}</h2>
                <p className="mt-1 text-sm text-[#64748B]">
                  {status.adLoginAvailable
                    ? `Authenticate as an authorized Unix user (root or samba-console) or a ${status.workgroup} domain user.`
                    : 'Authenticate as Unix root or a member of the samba-console group.'}
                </p>
              </div>

              {oidcEnabled ? (
                <div className="space-y-4">
                  <Button
                    type="button"
                    variant="secondary"
                    className="w-full"
                    onClick={() => void handleOidcLogin()}
                    disabled={oidcBusy || busy}
                  >
                    <LogIn className="h-4 w-4 text-[#0066CC]" />
                    {oidcBusy ? 'Waiting for SSO...' : `Sign in with ${oidcProviderName}`}
                  </Button>
                  <div className="flex items-center gap-3 text-[11px] uppercase tracking-wider text-[#94A3B8]">
                    <span className="h-px flex-1 bg-[#E2E8F0]" />
                    <span>or use password</span>
                    <span className="h-px flex-1 bg-[#E2E8F0]" />
                  </div>
                </div>
              ) : null}

              {status.adLoginAvailable ? (
                <div className="flex items-center gap-1 rounded-md bg-[#F1F5F9] p-1">
                  {(isDomainServer ? (['ad', 'unix'] as const) : (['unix', 'ad'] as const)).map((type) => (
                    <button
                      key={type}
                      type="button"
                      onClick={() => {
                        userTouchedRef.current = true;
                        setAccountType(type);
                        setUsername(type === 'unix' ? 'root' : '');
                        setError(null);
                      }}
                      className={`flex-1 rounded px-3 py-1.5 text-xs font-medium whitespace-nowrap transition-colors cursor-pointer ${
                        accountType === type
                          ? 'bg-white text-[#0F172A] shadow-sm'
                          : 'text-[#475569] hover:text-[#0F172A]'
                      }`}
                    >
                      {type === 'ad' ? 'Active Directory User' : 'Unix System User'}
                    </button>
                  ))}
                </div>
              ) : null}

              {error ? <NoticeBanner tone="error">{error}</NoticeBanner> : null}

              <Field
                label={accountType === 'ad' ? 'Domain username' : 'Unix username'}
                hint={
                  accountType === 'ad'
                    ? `Accepts user, ${status.workgroup}\\user, or user@${(status.realm || 'example.com').toLowerCase()}`
                    : undefined
                }
                required
              >
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className={monoInputCls}
                  placeholder={accountType === 'ad' ? `Administrator` : 'root'}
                  autoComplete="username"
                  autoFocus
                  required
                />
              </Field>

              <Field label="Password" required>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className={inputCls}
                  placeholder="Enter password"
                  autoComplete="current-password"
                  required
                />
              </Field>

              <Button type="submit" variant="primary" className="w-full" disabled={busy || oidcBusy}>
                {busy ? 'Signing in...' : 'Sign In'}
              </Button>

              <div className="flex items-center gap-2 pt-2 text-xs text-[#64748B]">
                <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[#475569]" />
                <span>
                  {status.envAdminConfigured
                    ? 'Root password is enforced via SAMBA_UI_ADMIN_PASSWORD.'
                    : 'Session tokens stay strictly in memory and are cleared on reload.'}
                </span>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
