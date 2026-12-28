import { useCallback, useEffect, useState } from 'react';
import { Check, Copy, ExternalLink, KeyRound, RefreshCw, ShieldCheck, Terminal } from 'lucide-react';
import type { OidcPublicStatus } from '../types.ts';
import { apiFetch } from '../api.ts';
import { Button, NoticeBanner, StatusText } from './UiPrimitives.tsx';

export function OidcSettingsPanel({ onNotify }: { onNotify: (msg: string) => void }) {
  const [oidc, setOidc] = useState<OidcPublicStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiFetch<OidcPublicStatus>('/api/auth/oidc/status');
      setOidc(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load OIDC configuration status.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const copyText = async (key: string, value: string, label: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      onNotify(`Copied ${label} to clipboard.`);
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 2000);
    } catch {
      setError(`Unable to copy ${label}. Please select and copy it manually.`);
    }
  };

  const browserCallbackUrl =
    typeof window !== 'undefined' ? `${window.location.origin}/auth/callback` : oidc?.redirectUri || '/auth/callback';

  const setupSnippet = `OIDC_ISSUER="https://auth.example.com/application/o/samba/" \\
OIDC_CLIENT_ID="your-client-id" \\
OIDC_CLIENT_SECRET="your-client-secret" \\
OIDC_PROVIDER_NAME="Authentik" \\
OIDC_ADMIN_GROUPS="Domain Admins,samba-admins" \\
APP_URL="${typeof window !== 'undefined' ? window.location.origin : 'https://samba-admin.example.com'}" \\
sudo -E bash /opt/samba-console/deploy/setup-oidc.sh`;

  const isActive = Boolean(oidc?.enabled && oidc?.configured);
  const hasMismatch = Boolean(
    oidc?.redirectUri &&
      typeof window !== 'undefined' &&
      oidc.redirectUri !== browserCallbackUrl &&
      !oidc.redirectUri.startsWith('http://localhost:')
  );

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <KeyRound className="h-4.5 w-4.5 text-[#0066CC]" />
            <div>
              <h2 className="text-sm font-semibold text-[#0F172A]">OpenID Connect (OIDC) Single Sign-On</h2>
              <p className="mt-0.5 text-xs text-[#64748B]">
                Server-side Authorization Code + PKCE flow with JWKS signature validation and group-to-role mapping.
              </p>
            </div>
          </div>
          <Button variant="secondary" size="sm" onClick={() => void loadStatus()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
        </div>

        <div className="p-5 space-y-5">
          {error ? (
            <NoticeBanner tone="error" onDismiss={() => setError(null)}>
              {error}
            </NoticeBanner>
          ) : null}

          {hasMismatch ? (
            <NoticeBanner tone="warning" title="Callback URL mismatch detected">
              This browser origin uses <span className="font-mono">{browserCallbackUrl}</span>, while the server{' '}
              <span className="font-mono">APP_URL</span> produces <span className="font-mono">{oidc?.redirectUri}</span>.
              Ensure your Identity Provider and <span className="font-mono">APP_URL</span> match the URL administrators open.
            </NoticeBanner>
          ) : null}

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-4">
              <p className="text-xs font-medium text-[#64748B]">SSO Status</p>
              <div className="mt-1.5 text-sm font-semibold">
                <StatusText tone={isActive ? 'ok' : oidc?.configured ? 'warn' : 'neutral'}>
                  {isActive ? 'Enabled & Configured' : oidc?.configured ? 'Configured (Disabled)' : 'Not Configured'}
                </StatusText>
              </div>
              <p className="mt-1 text-xs text-[#64748B]">
                {oidc?.localLoginDisabled
                  ? 'Local password login is disabled.'
                  : 'Local Unix / AD login remains available.'}
              </p>
            </div>

            <div className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-4">
              <p className="text-xs font-medium text-[#64748B]">Provider Label</p>
              <p className="mt-1.5 text-sm font-semibold text-[#0F172A] truncate">
                {oidc?.providerName || 'SSO (OIDC)'}
              </p>
              <p className="mt-1 text-xs text-[#64748B] truncate font-mono">
                {oidc?.issuer || 'OIDC_ISSUER not set'}
              </p>
            </div>

            <div className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-4">
              <p className="text-xs font-medium text-[#64748B]">Client Authentication</p>
              <p className="mt-1.5 text-sm font-semibold text-[#0F172A] font-mono">
                {oidc?.tokenAuthMethod || 'client_secret_post'}
              </p>
              <p className="mt-1 text-xs text-[#64748B]">
                {oidc?.usesClientSecret ? 'Client secret configured on server' : 'Public PKCE (no secret)'}
              </p>
            </div>
          </div>

          {/* Exact Redirect URI */}
          <div className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wide text-[#475569]">
                  Authorized Redirect URI (Callback URL)
                </h3>
                <p className="mt-0.5 text-xs text-[#64748B]">
                  Register this exact URL in your Identity Provider application settings.
                </p>
              </div>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void copyText('callback', browserCallbackUrl, 'callback URL')}
              >
                {copiedKey === 'callback' ? <Check className="h-3.5 w-3.5 text-[#15803D]" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedKey === 'callback' ? 'Copied' : 'Copy URI'}
              </Button>
            </div>
            <div className="rounded border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-2 font-mono text-xs text-[#0F172A] break-all">
              {browserCallbackUrl}
            </div>
          </div>

          {/* Active Mapping Details */}
          <div className="overflow-x-auto border border-[#E2E8F0] rounded-md">
            <table className="w-full text-sm">
              <thead className="bg-[#F9FAFB] text-xs font-semibold text-[#475569] border-b border-[#E2E8F0]">
                <tr>
                  <th className="px-4 py-2.5 text-left">Setting</th>
                  <th className="px-4 py-2.5 text-left">Environment Variable</th>
                  <th className="px-4 py-2.5 text-left">Active Value</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0] text-xs">
                <tr>
                  <td className="px-4 py-2.5 text-[#0F172A] font-medium">Client ID</td>
                  <td className="px-4 py-2.5 font-mono text-[#475569]">OIDC_CLIENT_ID</td>
                  <td className="px-4 py-2.5 font-mono text-[#0F172A]">{oidc?.clientId || '—'}</td>
                </tr>
                <tr>
                  <td className="px-4 py-2.5 text-[#0F172A] font-medium">Scopes</td>
                  <td className="px-4 py-2.5 font-mono text-[#475569]">OIDC_SCOPES</td>
                  <td className="px-4 py-2.5 font-mono text-[#0F172A]">{oidc?.scopes || 'openid profile email groups'}</td>
                </tr>
                <tr>
                  <td className="px-4 py-2.5 text-[#0F172A] font-medium">Username Claim</td>
                  <td className="px-4 py-2.5 font-mono text-[#475569]">OIDC_USERNAME_CLAIM</td>
                  <td className="px-4 py-2.5 font-mono text-[#0F172A]">{oidc?.usernameClaim || 'preferred_username'}</td>
                </tr>
                <tr>
                  <td className="px-4 py-2.5 text-[#0F172A] font-medium">Groups Claim Path</td>
                  <td className="px-4 py-2.5 font-mono text-[#475569]">OIDC_GROUPS_CLAIM</td>
                  <td className="px-4 py-2.5 font-mono text-[#0F172A]">{oidc?.groupsClaim || 'groups'}</td>
                </tr>
                <tr>
                  <td className="px-4 py-2.5 text-[#0F172A] font-medium">Admin Groups</td>
                  <td className="px-4 py-2.5 font-mono text-[#475569]">OIDC_ADMIN_GROUPS</td>
                  <td className="px-4 py-2.5 font-mono text-[#0F172A]">
                    {oidc?.adminGroups.length ? oidc.adminGroups.join(', ') : 'None (uses UI Access Control rules)'}
                  </td>
                </tr>
                <tr>
                  <td className="px-4 py-2.5 text-[#0F172A] font-medium">Allowed Groups Gate</td>
                  <td className="px-4 py-2.5 font-mono text-[#475569]">OIDC_ALLOWED_GROUPS</td>
                  <td className="px-4 py-2.5 font-mono text-[#0F172A]">
                    {oidc?.allowedGroups.length ? oidc.allowedGroups.join(', ') : 'Unrestricted (rule match required)'}
                  </td>
                </tr>
                <tr>
                  <td className="px-4 py-2.5 text-[#0F172A] font-medium">Default Fallback Role</td>
                  <td className="px-4 py-2.5 font-mono text-[#475569]">OIDC_DEFAULT_ROLE</td>
                  <td className="px-4 py-2.5 font-mono text-[#0F172A]">{oidc?.defaultRole || 'none'}</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div className="flex items-start gap-2.5 rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 text-xs text-[#475569]">
            <ShieldCheck className="h-4 w-4 text-[#0066CC] shrink-0 mt-0.5" />
            <p className="leading-relaxed">
              OIDC credentials are read strictly from server environment variables (
              <span className="font-mono text-[#0F172A]">/etc/samba-console/samba-console.env</span> on Ubuntu or{' '}
              <strong>Settings &gt; Secrets</strong> in AI Studio) and are never stored in browser storage or the JSON
              state file. Groups matching rules in <strong>UI Access Control</strong> automatically grant the configured
              capabilities.
            </p>
          </div>
        </div>
      </section>

      <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-[#475569]" />
            <h3 className="text-sm font-semibold text-[#0F172A]">Automated App Server Setup</h3>
          </div>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => void copyText('script', setupSnippet, 'setup command')}
          >
            {copiedKey === 'script' ? <Check className="h-3.5 w-3.5 text-[#15803D]" /> : <Copy className="h-3.5 w-3.5" />}
            {copiedKey === 'script' ? 'Copied' : 'Copy Command'}
          </Button>
        </div>
        <div className="p-5 space-y-3">
          <p className="text-xs text-[#64748B] leading-relaxed">
            On Ubuntu app servers, run <span className="font-mono text-[#0F172A]">deploy/setup-oidc.sh</span> to verify
            your provider discovery endpoint, back up and update{' '}
            <span className="font-mono text-[#0F172A]">samba-console.env</span> (mode <span className="font-mono">600</span>
            ), restart the service, and verify <span className="font-mono">/api/auth/oidc/status</span>. Add{' '}
            <span className="font-mono">SSH_TARGETS=&quot;dc01.example.com fs01.example.com&quot;</span> to configure
            multiple servers in one pass.
          </p>
          <pre className="overflow-x-auto rounded-md border border-[#1E293B] bg-[#0F172A] p-4 font-mono text-xs text-[#E2E8F0] leading-relaxed">
            {setupSnippet}
          </pre>
          <div className="flex items-center gap-2 text-xs text-[#64748B]">
            <ExternalLink className="h-3.5 w-3.5 shrink-0" />
            <span>
              Full step-by-step instructions for Authentik, Keycloak, Microsoft Entra ID, Okta, and Google are in{' '}
              <span className="font-mono text-[#0F172A]">deploy/OIDC_SETUP.md</span>.
            </span>
          </div>
        </div>
      </section>
    </div>
  );
}
