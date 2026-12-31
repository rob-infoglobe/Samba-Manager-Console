import React, { useEffect, useState } from 'react';
import { Eye, EyeOff, RefreshCw, X } from 'lucide-react';
import type { RadiusClient, RadiusClientPurpose, RadiusClientVendor } from '../types.ts';
import { apiFetch } from '../api.ts';
import { Button, Field, inputCls, monoInputCls, NoticeBanner, ToggleSwitch } from './UiPrimitives.tsx';

export function RadiusClientModal({
  open,
  editing,
  onClose,
  onSaved,
}: {
  open: boolean;
  editing: RadiusClient | null;
  onClose: () => void;
  onSaved: (message: string) => void;
}) {
  const [name, setName] = useState('');
  const [shortName, setShortName] = useState('');
  const [ipaddr, setIpaddr] = useState('');
  const [secret, setSecret] = useState('');
  const [showSecret, setShowSecret] = useState(false);
  const [vendor, setVendor] = useState<RadiusClientVendor>('mikrotik');
  const [purpose, setPurpose] = useState<RadiusClientPurpose>('both');
  const [requireMsgAuth, setRequireMsgAuth] = useState(true);
  const [limitProxyState, setLimitProxyState] = useState(true);
  const [enabled, setEnabled] = useState(true);
  const [notes, setNotes] = useState('');
  const [busy, setBusy] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setShowSecret(false);
    if (editing) {
      setName(editing.name);
      setShortName(editing.shortName);
      setIpaddr(editing.ipaddr);
      setSecret('');
      setVendor(editing.vendor);
      setPurpose(editing.purpose);
      setRequireMsgAuth(editing.requireMessageAuthenticator);
      setLimitProxyState(editing.limitProxyState);
      setEnabled(editing.enabled);
      setNotes(editing.notes);
    } else {
      setName('');
      setShortName('');
      setIpaddr('');
      setSecret('');
      setVendor('mikrotik');
      setPurpose('both');
      setRequireMsgAuth(true);
      setLimitProxyState(true);
      setEnabled(true);
      setNotes('');
    }
  }, [open, editing]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const handleGenerateSecret = async () => {
    setGenerating(true);
    setError(null);
    try {
      const res = await apiFetch<{ secret: string }>('/api/radius/clients/generate-secret', {
        method: 'POST',
      });
      setSecret(res.secret);
      setShowSecret(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate shared secret.');
    } finally {
      setGenerating(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const payload = {
        name: name.trim(),
        shortName: shortName.trim() || name.trim(),
        ipaddr: ipaddr.trim(),
        ...(secret.trim() ? { secret: secret.trim() } : {}),
        vendor,
        purpose,
        requireMessageAuthenticator: requireMsgAuth,
        limitProxyState,
        enabled,
        notes: notes.trim(),
      };
      if (editing) {
        await apiFetch(`/api/radius/clients/${encodeURIComponent(editing.id)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        onSaved(`Updated RADIUS client ${payload.name}. Apply config to activate changes.`);
      } else {
        await apiFetch('/api/radius/clients', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        onSaved(`Added RADIUS client ${payload.name}. Apply config to activate changes.`);
      }
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save RADIUS client.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-[#0F172A]/30" onClick={onClose} aria-hidden="true" />
      <div
        role="dialog"
        aria-modal="true"
        aria-label={editing ? 'Edit RADIUS Client' : 'Add RADIUS Client'}
        className="relative z-10 w-full max-w-xl rounded-lg border border-[#E2E8F0] bg-white shadow-xl overflow-hidden max-h-[90vh] flex flex-col"
      >
        <div className="flex items-center justify-between gap-4 border-b border-[#E2E8F0] px-6 py-4">
          <div>
            <h2 className="text-base font-semibold text-[#0F172A]">
              {editing ? `Edit RADIUS Client — ${editing.name}` : 'Add RADIUS Client (NAS)'}
            </h2>
            <p className="text-xs text-[#64748B] mt-0.5">
              Authorize a router, VPN gateway, or wireless controller to authenticate users against Samba AD.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-[#64748B] hover:bg-[#F1F5F9] hover:text-[#0F172A] cursor-pointer"
            aria-label="Close modal"
          >
            <X className="h-4.5 w-4.5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="flex-1 overflow-y-auto p-6 space-y-4">
          {error ? <NoticeBanner tone="error">{error}</NoticeBanner> : null}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <Field label="Client Name" hint="Letters, digits, dot, dash, underscore" required>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="mikrotik-branch-01"
                className={monoInputCls}
                required
              />
            </Field>
            <Field label="IP Address or CIDR" hint="e.g. 10.20.0.1 or 10.20.0.0/24" required>
              <input
                type="text"
                value={ipaddr}
                onChange={(e) => setIpaddr(e.target.value)}
                placeholder="10.20.0.1"
                className={monoInputCls}
                required
              />
            </Field>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <Field label="Device Profile">
              <select
                value={vendor}
                onChange={(e) => setVendor(e.target.value as RadiusClientVendor)}
                className={inputCls}
              >
                <option value="mikrotik">MikroTik RouterOS</option>
                <option value="ubiquiti">Ubiquiti UniFi / EdgeOS</option>
                <option value="cisco">Cisco / Meraki</option>
                <option value="pfsense">pfSense / OPNsense</option>
                <option value="generic">Generic RADIUS Client</option>
              </select>
            </Field>
            <Field label="Usage Purpose">
              <select
                value={purpose}
                onChange={(e) => setPurpose(e.target.value as RadiusClientPurpose)}
                className={inputCls}
              >
                <option value="both">VPN &amp; Wi-Fi</option>
                <option value="vpn">VPN Only (L2TP / SSTP / PPP)</option>
                <option value="wifi">Wi-Fi Only (802.1X EAP)</option>
              </select>
            </Field>
          </div>

          <Field
            label={editing ? 'Shared Secret (leave blank to keep current)' : 'Shared Secret'}
            hint="12–128 characters. Leave blank on create to auto-generate a strong 32-character secret."
          >
            <div className="flex items-center gap-2">
              <div className="relative flex-1">
                <input
                  type={showSecret ? 'text' : 'password'}
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  placeholder={editing ? 'Unchanged (hidden)' : 'Auto-generated if left blank'}
                  className={`${monoInputCls} pr-10`}
                  autoComplete="new-password"
                />
                <button
                  type="button"
                  onClick={() => setShowSecret((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#64748B] hover:text-[#0F172A] cursor-pointer p-1"
                  aria-label={showSecret ? 'Hide secret' : 'Show secret'}
                >
                  {showSecret ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              <Button variant="secondary" size="sm" onClick={() => void handleGenerateSecret()} disabled={generating}>
                <RefreshCw className={`h-3.5 w-3.5 ${generating ? 'animate-spin' : ''}`} />
                Generate
              </Button>
            </div>
          </Field>

          <Field label="Notes (optional)">
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Location, RouterOS version, or SSID notes"
              className={inputCls}
            />
          </Field>

          <div className="border-t border-[#E2E8F0] pt-3 divide-y divide-[#F1F5F9]">
            <ToggleSwitch
              checked={enabled}
              onChange={setEnabled}
              label="Client enabled"
              description="Include this device in the active FreeRADIUS clients list."
            />
            <ToggleSwitch
              checked={requireMsgAuth}
              onChange={setRequireMsgAuth}
              label="Require Message-Authenticator"
              description="Recommended protection against BlastRADIUS spoofing (disable only for legacy NAS hardware)."
            />
            <ToggleSwitch
              checked={limitProxyState}
              onChange={setLimitProxyState}
              label="Limit Proxy-State"
              description="Additional BlastRADIUS hardening for FreeRADIUS 3.0.27+."
            />
          </div>

          <div className="flex items-center justify-end gap-2.5 pt-4 border-t border-[#E2E8F0]">
            <Button variant="secondary" onClick={onClose} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? 'Saving...' : editing ? 'Save Client' : 'Add Client'}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}
