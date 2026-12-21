import React, { useEffect, useState } from 'react';
import { Lock, X } from 'lucide-react';
import type { AuthUser, PeerSessionStatus, SambaRole } from '../types.ts';
import { apiFetch } from '../api.ts';
import { Button, Field, inputCls, NoticeBanner } from './UiPrimitives.tsx';

export function PeerAuthModal({
  open,
  peerId,
  peerName,
  peerRoleHint,
  initialError,
  localUser,
  onClose,
  onAuthenticated,
}: {
  open: boolean;
  peerId: string | null;
  peerName: string;
  peerRoleHint?: SambaRole | null;
  initialError?: string | null;
  localUser: AuthUser;
  onClose: () => void;
  onAuthenticated: (peerId: string, session: PeerSessionStatus) => void;
}) {
  const defaultAccountType: 'unix' | 'ad' =
    localUser.accountType === 'ad' || peerRoleHint === 'ad_dc' || peerRoleHint === 'member'
      ? 'ad'
      : 'unix';
  const [accountType, setAccountType] = useState<'unix' | 'ad'>(defaultAccountType);
  const [username, setUsername] = useState(
    defaultAccountType === localUser.accountType ? localUser.username : ''
  );
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(initialError || null);

  useEffect(() => {
    if (open) {
      const nextType: 'unix' | 'ad' =
        localUser.accountType === 'ad' || peerRoleHint === 'ad_dc' || peerRoleHint === 'member'
          ? 'ad'
          : 'unix';
      setAccountType(nextType);
      setUsername(nextType === localUser.accountType ? localUser.username : '');
      setPassword('');
      setError(initialError || null);
    }
  }, [open, peerId, peerRoleHint, initialError, localUser.accountType, localUser.username]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!peerId) return;
    setError(null);
    setSubmitting(true);
    try {
      const data = await apiFetch<{ ok: boolean; session: PeerSessionStatus }>(`/api/peers/${encodeURIComponent(peerId)}/auth`, {
        method: 'POST',
        body: JSON.stringify({ username, password, accountType }),
      });
      onAuthenticated(peerId, data.session);
      setPassword('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed on peer server.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-[#0F172A]/30" onClick={onClose} aria-hidden="true" />
      <div
        role="dialog"
        aria-modal="true"
        aria-label={`Sign in to ${peerName}`}
        className="relative z-10 w-full max-w-md rounded-lg border border-[#E2E8F0] bg-white shadow-xl overflow-hidden"
      >
        <div className="flex items-center justify-between gap-4 border-b border-[#E2E8F0] px-6 py-4">
          <h2 className="text-base font-semibold text-[#0F172A] truncate">Sign in to {peerName}</h2>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1 text-[#64748B] hover:bg-[#F1F5F9] hover:text-[#0F172A] cursor-pointer"
            aria-label="Close modal"
          >
            <X className="h-4.5 w-4.5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          <div className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] px-3.5 py-2.5 text-xs text-[#475569] flex items-start gap-2.5">
            <Lock className="h-4 w-4 text-[#0066CC] shrink-0 mt-0.5" />
            <span>
              Credentials are forwarded once through this server to authenticate your session with{' '}
              <strong className="text-[#0F172A]">{peerName}</strong>. Passwords are never saved to disk.
            </span>
          </div>

          {error ? <NoticeBanner tone="error">{error}</NoticeBanner> : null}

          <Field label="Account Type">
            <select
              value={accountType}
              onChange={(e) => setAccountType(e.target.value === 'ad' ? 'ad' : 'unix')}
              className={inputCls}
            >
              <option value="ad">Active Directory Account</option>
              <option value="unix">Unix Account (root / local)</option>
            </select>
          </Field>

          <Field label="Username" required>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className={inputCls}
              required
            />
          </Field>

          <Field label="Password" required>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className={inputCls}
              required
              autoFocus
            />
          </Field>

          <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#E2E8F0]">
            <Button type="button" variant="secondary" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={submitting}>
              {submitting ? 'Authenticating...' : 'Sign In to Server'}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}
