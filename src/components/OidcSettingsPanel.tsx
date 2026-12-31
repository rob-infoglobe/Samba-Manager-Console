import React, { useCallback, useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  PlugZap,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { AuthUser, OidcDiscoveryTestResult, OidcPublicStatus } from '../types.ts';
import { apiFetch, formatDateTime } from '../api.ts';
import { Button, Field, inputCls, NoticeBanner, StatusText } from './UiPrimitives.tsx';

interface OidcFormState {
  enabled: boolean;
  providerName: string;
  issuer: string;
  clientId: string;
  clientSecret: string;
  clearClientSecret: boolean;
  scopes: string;
  groupsClaim: string;
  usernameClaim: string;
  adminGroups: string;
  allowedGroups: string;
  defaultRole: 'none' | 'readonly' | 'operator' | 'admin';
  tokenAuthMethod: 'client_secret_post' | 'client_secret_basic' | 'none';
  fetchUserInfo: boolean;
  disableLocalLogin: boolean;
  allowInsecureHttp: boolean;
  publicAppUrl: string;
}

function statusToForm(data: OidcPublicStatus): OidcFormState {
  return {
    enabled: data.enabled,
    providerName: data.providerName || 'SSO (OIDC)',
    issuer: data.issuer || '',
    clientId: data.clientId || '',
    clientSecret: '',
    clearClientSecret: false,
    scopes: data.scopes || 'openid profile email groups',
    groupsClaim: data.groupsClaim || 'groups',
    usernameClaim: data.usernameClaim || 'preferred_username',
    adminGroups: data.adminGroups.join(', '),
    allowedGroups: data.allowedGroups.join(', '),
    defaultRole: data.defaultRole || 'none',
    tokenAuthMethod: data.tokenAuthMethod || 'client_secret_post',
    fetchUserInfo: data.fetchUserInfo !== false,
    disableLocalLogin: Boolean(data.disableLocalLogin),
    allowInsecureHttp: Boolean(data.allowInsecureHttp),
    publicAppUrl: data.publicAppUrl || '',
  };
}

const DEFAULT_FORM: OidcFormState = {
  enabled: false,
  providerName: 'SSO (OIDC)',
  issuer: '',
  clientId: '',
  clientSecret: '',
  clearClientSecret: false,
  scopes: 'openid profile email groups',
  groupsClaim: 'groups',
  usernameClaim: 'preferred_username',
  adminGroups: '',
  allowedGroups: '',
  defaultRole: 'none',
  tokenAuthMethod: 'client_secret_post',
  fetchUserInfo: true,
  disableLocalLogin: false,
  allowInsecureHttp: false,
  publicAppUrl: '',
};

export function OidcSettingsPanel({
  user,
  onNotify,
}: {
  user?: AuthUser;
  onNotify: (msg: string) => void;
}) {
  const canEdit =
    !user ||
    user.role === 'root' ||
    user.role === 'admin' ||
    user.capabilities.manageDomain ||
    user.capabilities.editConfig;

  const [oidc, setOidc] = useState<OidcPublicStatus | null>(null);
  const [form, setForm] = useState<OidcFormState>(DEFAULT_FORM);
  const [dirty, setDirty] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  const [showSecret, setShowSecret] = useState(false);
  const [showCliSection, setShowCliSection] = useState(false);
  const [testResult, setTestResult] = useState<OidcDiscoveryTestResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiFetch<OidcPublicStatus>('/api/auth/oidc/status');
      setOidc(data);
      setForm(statusToForm(data));
      setDirty(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load OIDC configuration.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const updateField = <K extends keyof OidcFormState>(key: K, value: OidcFormState[K]) => {
    setForm((prev) => ({ ...prev, [key]: value }));
    setDirty(true);
  };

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

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSaving(true);
    try {
      const saved = await apiFetch<OidcPublicStatus>('/api/auth/oidc/config', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: form.enabled,
          providerName: form.providerName,
          issuer: form.issuer,
          clientId: form.clientId,
          clientSecret: form.clientSecret,
          clearClientSecret: form.clearClientSecret,
          scopes: form.scopes,
          groupsClaim: form.groupsClaim,
          usernameClaim: form.usernameClaim,
          adminGroups: form.adminGroups,
          allowedGroups: form.allowedGroups,
          defaultRole: form.defaultRole,
          tokenAuthMethod: form.tokenAuthMethod,
          fetchUserInfo: form.fetchUserInfo,
          disableLocalLogin: form.disableLocalLogin,
          allowInsecureHttp: form.allowInsecureHttp,
          publicAppUrl: form.publicAppUrl,
        }),
      });
      setOidc(saved);
      setForm(statusToForm(saved));
      setDirty(false);
      setShowSecret(false);
      onNotify(
        saved.enabled
          ? `Saved and enabled OIDC SSO (${saved.providerName}).`
          : 'Saved OIDC SSO configuration (currently disabled).'
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save OIDC configuration.');
    } finally {
      setSaving(false);
    }
  };

  const handleTestDiscovery = async () => {
    setError(null);
    setTestResult(null);
    if (!form.issuer.trim()) {
      setError('Enter an Issuer URL before testing discovery.');
      return;
    }
    setTesting(true);
    try {
      const res = await apiFetch<OidcDiscoveryTestResult>('/api/auth/oidc/test', {
        method: 'POST',
        body: JSON.stringify({
          issuer: form.issuer.trim(),
          allowInsecureHttp: form.allowInsecureHttp,
          scopes: form.scopes.trim(),
        }),
      });
      setTestResult(res);
      onNotify(`OIDC discovery succeeded (${res.keyCount} signing key(s), ${res.latencyMs}ms).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'OIDC discovery test failed.');
    } finally {
      setTesting(false);
    }
  };

  const handleReset = async () => {
    setError(null);
    setResetting(true);
    try {
      const updated = await apiFetch<OidcPublicStatus>('/api/auth/oidc/config', {
        method: 'DELETE',
      });
      setOidc(updated);
      setForm(statusToForm(updated));
      setDirty(false);
      setConfirmReset(false);
      setTestResult(null);
      onNotify('Cleared in-app OIDC settings.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reset OIDC settings.');
    } finally {
      setResetting(false);
    }
  };

  const browserCallbackUrl =
    typeof window !== 'undefined'
      ? `${window.location.origin}/auth/callback`
      : oidc?.redirectUri || '/auth/callback';

  const setupSnippet = `OIDC_ISSUER="${form.issuer || 'https://auth.example.com/application/o/samba/'}" \\
OIDC_CLIENT_ID="${form.clientId || 'your-client-id'}" \\
OIDC_CLIENT_SECRET="your-client-secret" \\
OIDC_PROVIDER_NAME="${form.providerName || 'Authentik'}" \\
OIDC_ADMIN_GROUPS="${form.adminGroups || 'Domain Admins,samba-admins'}" \\
APP_URL="${typeof window !== 'undefined' ? window.location.origin : 'https://samba-admin.example.com'}" \\
sudo -E bash /opt/samba-console/deploy/setup-oidc.sh`;

  const isActive = Boolean(oidc?.enabled && oidc?.configured);
  const hasMismatch = Boolean(
    oidc?.redirectUri &&
      typeof window !== 'undefined' &&
      oidc.redirectUri !== browserCallbackUrl &&
      !oidc.redirectUri.startsWith('http://localhost:')
  );

  const sourceLabel =
    oidc?.source === 'app'
      ? 'In-App Settings'
      : oidc?.source === 'env'
        ? 'Environment Variables'
        : 'Not Configured';

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <KeyRound className="h-4.5 w-4.5 text-[#0066CC]" />
            <div>
              <h2 className="text-sm font-semibold text-[#0F172A]">OpenID Connect (OIDC) Single Sign-On</h2>
              <p className="mt-0.5 text-xs text-[#64748B]">
                Configure Authentik, Keycloak, Microsoft Entra ID, Okta, or any standards-compliant OIDC provider with PKCE and JWKS verification.
              </p>
            </div>
          </div>
          <Button variant="secondary" size="sm" onClick={() => void loadStatus()} disabled={loading || saving}>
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
              This browser origin uses <span className="font-mono">{browserCallbackUrl}</span>, while the server
              currently builds <span className="font-mono">{oidc?.redirectUri}</span>. Update{' '}
              <strong>Public App URL</strong> below (or <span className="font-mono">APP_URL</span> in server env) and
              register the matching callback URI in your Identity Provider.
            </NoticeBanner>
          ) : null}

          {!canEdit ? (
            <NoticeBanner tone="info">
              Viewing OIDC settings in read-only mode. Administrator or configuration privileges are required to edit SSO settings.
            </NoticeBanner>
          ) : null}

          {/* Summary Strip */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-4">
              <p className="text-xs font-medium text-[#64748B]">SSO Status</p>
              <div className="mt-1.5 text-sm font-semibold">
                <StatusText tone={isActive ? 'ok' : oidc?.configured ? 'warn' : 'neutral'}>
                  {isActive ? 'Enabled & Active' : oidc?.configured ? 'Configured (Disabled)' : 'Not Configured'}
                </StatusText>
              </div>
              <p className="mt-1 text-xs text-[#64748B]">
                {oidc?.localLoginDisabled
                  ? 'Local password login is disabled.'
                  : 'Local Unix / AD login remains available.'}
              </p>
            </div>

            <div className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-4">
              <p className="text-xs font-medium text-[#64748B]">Configuration Source</p>
              <p className="mt-1.5 text-sm font-semibold text-[#0F172A]">{sourceLabel}</p>
              <p className="mt-1 text-xs text-[#64748B]">
                {oidc?.updatedAt
                  ? `Updated ${formatDateTime(oidc.updatedAt)}${oidc.updatedBy ? ` by ${oidc.updatedBy}` : ''}`
                  : oidc?.envConfigured
                    ? 'Loaded from server environment variables.'
                    : 'Save settings below to enable SSO.'}
              </p>
            </div>

            <div className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-4">
              <p className="text-xs font-medium text-[#64748B]">Client Authentication</p>
              <p className="mt-1.5 text-sm font-semibold text-[#0F172A] font-mono">
                {oidc?.tokenAuthMethod || 'client_secret_post'}
              </p>
              <p className="mt-1 text-xs text-[#64748B]">
                {oidc?.usesClientSecret
                  ? `Secret stored (${oidc.clientSecretSource === 'app' ? 'encrypted in app' : 'server env'})`
                  : 'No client secret (public PKCE)'}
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
                  Copy and register this exact callback URL in your Identity Provider application settings.
                </p>
              </div>
              <Button
                variant="secondary"
                size="sm"
                type="button"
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

          {/* In-App Configuration Form */}
          <form onSubmit={handleSave} className="space-y-5">
            <div className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] p-4 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <label className="inline-flex items-center gap-2.5 text-sm font-medium text-[#0F172A] cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={form.enabled}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('enabled', e.target.checked)}
                    className="h-4 w-4 rounded border-[#CBD5E1] text-[#0066CC]"
                  />
                  Enable OIDC Single Sign-On
                </label>
                {dirty ? (
                  <span className="text-xs font-medium text-[#B45309]">Unsaved changes</span>
                ) : null}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <Field label="Provider Display Name" hint="Shown on the Sign-In button">
                  <input
                    type="text"
                    className={inputCls}
                    value={form.providerName}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('providerName', e.target.value)}
                    placeholder="e.g., Authentik, Keycloak, Microsoft Entra ID"
                    maxLength={80}
                  />
                </Field>

                <Field label="Issuer URL" hint="Must serve /.well-known/openid-configuration">
                  <input
                    type="url"
                    className={`${inputCls} font-mono`}
                    value={form.issuer}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('issuer', e.target.value)}
                    placeholder="https://auth.example.com/application/o/samba/"
                    required={form.enabled}
                  />
                </Field>

                <Field label="Client ID">
                  <input
                    type="text"
                    className={`${inputCls} font-mono`}
                    value={form.clientId}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('clientId', e.target.value)}
                    placeholder="your-oidc-client-id"
                    required={form.enabled}
                    autoComplete="off"
                  />
                </Field>

                <Field label="Token Authentication Method">
                  <select
                    className={inputCls}
                    value={form.tokenAuthMethod}
                    disabled={!canEdit || saving}
                    onChange={(e) =>
                      updateField('tokenAuthMethod', e.target.value as OidcFormState['tokenAuthMethod'])
                    }
                  >
                    <option value="client_secret_post">client_secret_post (standard)</option>
                    <option value="client_secret_basic">client_secret_basic (HTTP Basic)</option>
                    <option value="none">none (public PKCE, no secret)</option>
                  </select>
                </Field>

                <div className="md:col-span-2">
                  <Field
                    label="Client Secret"
                    hint={
                      form.tokenAuthMethod === 'none'
                        ? 'Not used for public PKCE clients.'
                        : oidc?.usesClientSecret
                          ? `A secret is currently stored (${oidc.clientSecretSource === 'app' ? 'encrypted in app settings' : 'environment variable'}). Leave blank to keep it.`
                          : 'Stored encrypted on the server and never sent back to the browser.'
                    }
                  >
                    <div className="flex items-center gap-2">
                      <input
                        type={showSecret ? 'text' : 'password'}
                        className={`${inputCls} font-mono`}
                        value={form.clientSecret}
                        disabled={!canEdit || saving || form.tokenAuthMethod === 'none' || form.clearClientSecret}
                        onChange={(e) => updateField('clientSecret', e.target.value)}
                        placeholder={
                          form.clearClientSecret
                            ? 'Saved secret will be cleared on save'
                            : oidc?.usesClientSecret
                              ? '•••••••••••••••• (leave blank to keep current secret)'
                              : 'Enter OIDC client secret'
                        }
                        autoComplete="new-password"
                      />
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        disabled={!canEdit || form.tokenAuthMethod === 'none'}
                        onClick={() => setShowSecret((v) => !v)}
                        aria-label={showSecret ? 'Hide client secret' : 'Show client secret'}
                      >
                        {showSecret ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                      </Button>
                    </div>
                  </Field>
                  {canEdit && oidc?.clientSecretSource === 'app' ? (
                    <label className="mt-2 inline-flex items-center gap-2 text-xs text-[#475569] cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={form.clearClientSecret}
                        disabled={saving}
                        onChange={(e) => {
                          updateField('clearClientSecret', e.target.checked);
                          if (e.target.checked) updateField('clientSecret', '');
                        }}
                        className="rounded border-[#CBD5E1]"
                      />
                      Clear stored client secret on save
                    </label>
                  ) : null}
                </div>
              </div>
            </div>

            {/* Claims & Role Mapping */}
            <div className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-4">
              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wide text-[#475569]">
                  Claims &amp; Role Mapping
                </h3>
                <p className="mt-0.5 text-xs text-[#64748B]">
                  Map Identity Provider groups to console permissions. Groups also match rules configured in <strong>UI Access Control</strong>.
                </p>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <Field label="Scopes" hint="Space-separated (openid required)">
                  <input
                    type="text"
                    className={`${inputCls} font-mono`}
                    value={form.scopes}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('scopes', e.target.value)}
                    placeholder="openid profile email groups"
                  />
                </Field>

                <Field label="Username Claim" hint="e.g., preferred_username, email, sub">
                  <input
                    type="text"
                    className={`${inputCls} font-mono`}
                    value={form.usernameClaim}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('usernameClaim', e.target.value)}
                    placeholder="preferred_username"
                  />
                </Field>

                <Field label="Groups Claim Path" hint="Supports dot notation, e.g., realm_access.roles">
                  <input
                    type="text"
                    className={`${inputCls} font-mono`}
                    value={form.groupsClaim}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('groupsClaim', e.target.value)}
                    placeholder="groups"
                  />
                </Field>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <Field label="Admin Groups" hint="Comma-separated; grants full admin access">
                  <input
                    type="text"
                    className={inputCls}
                    value={form.adminGroups}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('adminGroups', e.target.value)}
                    placeholder="Domain Admins, samba-admins"
                  />
                </Field>

                <Field label="Allowed Groups Gate" hint="Optional comma-separated allowlist">
                  <input
                    type="text"
                    className={inputCls}
                    value={form.allowedGroups}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('allowedGroups', e.target.value)}
                    placeholder="Leave blank for any rule match"
                  />
                </Field>

                <Field label="Default Fallback Role" hint="When no group rule matches">
                  <select
                    className={inputCls}
                    value={form.defaultRole}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('defaultRole', e.target.value as OidcFormState['defaultRole'])}
                  >
                    <option value="none">none (deny access)</option>
                    <option value="readonly">readonly (view only)</option>
                    <option value="operator">operator</option>
                    <option value="admin">admin (full access)</option>
                  </select>
                </Field>
              </div>
            </div>

            {/* Security & Policy Options */}
            <div className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-[#475569]">
                Sign-In Policy &amp; Advanced Options
              </h3>

              <div className="space-y-2.5 text-xs text-[#0F172A]">
                <label className="flex items-center gap-2.5 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={form.fetchUserInfo}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('fetchUserInfo', e.target.checked)}
                    className="rounded border-[#CBD5E1]"
                  />
                  <span>Fetch the UserInfo endpoint to enrich profile and group claims</span>
                </label>

                <label className="flex items-center gap-2.5 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={form.disableLocalLogin}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('disableLocalLogin', e.target.checked)}
                    className="rounded border-[#CBD5E1]"
                  />
                  <span>Disable local Unix / AD password login (require SSO only)</span>
                </label>

                {form.disableLocalLogin ? (
                  <NoticeBanner tone="warning" title="Confirm SSO access before locking out local login">
                    Make sure you have successfully signed in with an SSO administrator account in another tab or browser
                    before disabling local password sign-in.
                  </NoticeBanner>
                ) : null}

                <label className="flex items-center gap-2.5 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={form.allowInsecureHttp}
                    disabled={!canEdit || saving}
                    onChange={(e) => updateField('allowInsecureHttp', e.target.checked)}
                    className="rounded border-[#CBD5E1]"
                  />
                  <span>Allow plain HTTP issuer URLs (isolated lab networks only; always use HTTPS in production)</span>
                </label>

                <div className="pt-2">
                  <Field
                    label="Public App URL (Optional Redirect Base URL)"
                    hint={
                      oidc?.appUrlSource === 'env'
                        ? 'Overridden by server APP_URL environment variable.'
                        : 'Leave blank to auto-detect from the IP address or hostname used to open this console.'
                    }
                  >
                    <input
                      type="url"
                      className={`${inputCls} font-mono`}
                      value={form.publicAppUrl}
                      disabled={!canEdit || saving || oidc?.appUrlSource === 'env'}
                      onChange={(e) => updateField('publicAppUrl', e.target.value)}
                      placeholder={typeof window !== 'undefined' ? window.location.origin : 'https://10.20.0.5:3000'}
                    />
                  </Field>
                </div>
              </div>
            </div>

            {/* Test Discovery Result */}
            {testResult ? (
              <div className="rounded-md border border-[#BBF7D0] bg-[#F0FDF4] p-4 space-y-2.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-semibold text-[#166534]">
                    <CheckCircle2 className="h-4 w-4 shrink-0" />
                    Discovery &amp; JWKS check succeeded ({testResult.keyCount} signing key(s), {testResult.latencyMs}ms)
                  </div>
                  <button
                    type="button"
                    onClick={() => setTestResult(null)}
                    className="text-[#166534] hover:underline cursor-pointer"
                  >
                    Dismiss
                  </button>
                </div>
                <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-4 gap-y-1.5 font-mono text-[11px] text-[#1E293B]">
                  <div className="truncate">
                    <dt className="inline font-sans font-semibold text-[#475569]">Issuer: </dt>
                    <dd className="inline">{testResult.issuer}</dd>
                  </div>
                  <div className="truncate">
                    <dt className="inline font-sans font-semibold text-[#475569]">JWKS: </dt>
                    <dd className="inline">{testResult.jwksUri}</dd>
                  </div>
                  <div className="truncate">
                    <dt className="inline font-sans font-semibold text-[#475569]">Authorize: </dt>
                    <dd className="inline">{testResult.authorizationEndpoint}</dd>
                  </div>
                  <div className="truncate">
                    <dt className="inline font-sans font-semibold text-[#475569]">Token: </dt>
                    <dd className="inline">{testResult.tokenEndpoint}</dd>
                  </div>
                </dl>
                {testResult.warnings.length > 0 ? (
                  <ul className="list-disc pl-4 space-y-1 text-[#92400E]">
                    {testResult.warnings.map((w) => (
                      <li key={w}>{w}</li>
                    ))}
                  </ul>
                ) : null}
              </div>
            ) : null}

            {/* Action Bar */}
            {canEdit ? (
              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <div className="flex flex-wrap items-center gap-2">
                  <Button type="submit" variant="primary" disabled={saving || loading}>
                    <Save className="h-3.5 w-3.5" />
                    {saving ? 'Saving...' : 'Save Configuration'}
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    disabled={testing || saving || !form.issuer.trim()}
                    onClick={() => void handleTestDiscovery()}
                  >
                    <PlugZap className="h-3.5 w-3.5" />
                    {testing ? 'Testing...' : 'Test Discovery'}
                  </Button>
                </div>

                {oidc?.source === 'app' ? (
                  confirmReset ? (
                    <div className="flex items-center gap-2">
                      <span className="text-xs text-[#B91C1C]">Clear saved in-app SSO settings?</span>
                      <Button
                        type="button"
                        variant="danger"
                        size="sm"
                        disabled={resetting}
                        onClick={() => void handleReset()}
                      >
                        {resetting ? 'Clearing...' : 'Confirm Clear'}
                      </Button>
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        disabled={resetting}
                        onClick={() => setConfirmReset(false)}
                      >
                        Cancel
                      </Button>
                    </div>
                  ) : (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      disabled={saving || resetting}
                      onClick={() => setConfirmReset(true)}
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      Clear In-App Config
                    </Button>
                  )
                ) : null}
              </div>
            ) : null}
          </form>

          <div className="flex items-start gap-2.5 rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 text-xs text-[#475569]">
            <ShieldCheck className="h-4 w-4 text-[#0066CC] shrink-0 mt-0.5" />
            <p className="leading-relaxed">
              Changes take effect immediately without restarting the server. Client secrets entered here are encrypted on
              the server (AES-256-GCM) and never returned to the browser. You can also configure OIDC using server
              environment variables (<span className="font-mono text-[#0F172A]">OIDC_ISSUER</span>,{' '}
              <span className="font-mono text-[#0F172A]">OIDC_CLIENT_ID</span>,{' '}
              <span className="font-mono text-[#0F172A]">OIDC_CLIENT_SECRET</span>) as defaults when no in-app settings
              are saved.
            </p>
          </div>
        </div>
      </section>

      {/* Collapsible CLI / Fleet Deployment Helper */}
      <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        <button
          type="button"
          onClick={() => setShowCliSection((v) => !v)}
          className="w-full flex items-center justify-between gap-3 bg-[#F9FAFB] px-5 py-3 text-left cursor-pointer hover:bg-[#F1F5F9] transition-colors"
        >
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-[#475569]" />
            <span className="text-sm font-semibold text-[#0F172A]">Optional: Automated Environment Setup Script</span>
          </div>
          {showCliSection ? (
            <ChevronUp className="h-4 w-4 text-[#64748B]" />
          ) : (
            <ChevronDown className="h-4 w-4 text-[#64748B]" />
          )}
        </button>
        {showCliSection ? (
          <div className="border-t border-[#E2E8F0] p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="text-xs text-[#64748B] leading-relaxed">
                For automated multi-server rollouts on Ubuntu hosts, run{' '}
                <span className="font-mono text-[#0F172A]">deploy/setup-oidc.sh</span> to write{' '}
                <span className="font-mono text-[#0F172A]">samba-console.env</span> (mode <span className="font-mono">600</span>).
              </p>
              <Button
                variant="secondary"
                size="sm"
                type="button"
                onClick={() => void copyText('script', setupSnippet, 'setup command')}
              >
                {copiedKey === 'script' ? <Check className="h-3.5 w-3.5 text-[#15803D]" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedKey === 'script' ? 'Copied' : 'Copy Command'}
              </Button>
            </div>
            <pre className="overflow-x-auto rounded-md border border-[#1E293B] bg-[#0F172A] p-4 font-mono text-xs text-[#E2E8F0] leading-relaxed">
              {setupSnippet}
            </pre>
            <div className="flex items-center gap-2 text-xs text-[#64748B]">
              <ExternalLink className="h-3.5 w-3.5 shrink-0" />
              <span>
                Step-by-step provider guides for Authentik, Keycloak, Microsoft Entra ID, Okta, and Google are in{' '}
                <span className="font-mono text-[#0F172A]">deploy/OIDC_SETUP.md</span>.
              </span>
            </div>
          </div>
        ) : null}
      </section>
    </div>
  );
}
