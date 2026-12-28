import React, { useEffect, useState } from 'react';
import { KeyRound, X } from 'lucide-react';
import type { AuthUser } from '../types.ts';
import { apiFetch } from '../api.ts';
import { Button, Field, inputCls, NoticeBanner } from './UiPrimitives.tsx';

export function ChangePasswordModal({
  open,
  user,
  onClose,
  onSuccess,
}: {
  open: boolean;
  user: AuthUser;
  onClose: () => void;
  onSuccess: (message: string) => void;
}) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const resetAndClose = () => {
    setCurrentPassword('');
    setNewPassword('');
    setConfirmPassword('');
    setError(null);
    onClose();
  };

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') resetAndClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

  if (!open) return null;

  const hasMinLen = newPassword.length >= 8;
  const classCount = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(newPassword)).length;
  const adOk = hasMinLen && classCount >= 3;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (newPassword !== confirmPassword) {
      setError('New password and confirmation do not match.');
      return;
    }
    setSubmitting(true);
    try {
      await apiFetch('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword, confirmPassword }),
      });
      onSuccess(`Password updated for ${user.username}.`);
      resetAndClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update password.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-[#0F172A]/30" onClick={resetAndClose} aria-hidden="true" />
      <div
        role="dialog"
        aria-modal="true"
        aria-label="User Settings — Change Password"
        className="relative z-10 w-full max-w-md rounded-lg border border-[#E2E8F0] bg-white shadow-xl overflow-hidden"
      >
        <div className="flex items-center justify-between gap-4 border-b border-[#E2E8F0] px-6 py-4">
          <h2 className="text-base font-semibold text-[#0F172A]">User Settings — Change Password</h2>
          <button
            type="button"
            onClick={resetAndClose}
            className="rounded-md p-1 text-[#64748B] hover:bg-[#F1F5F9] hover:text-[#0F172A] cursor-pointer"
            aria-label="Close modal"
          >
            <X className="h-4.5 w-4.5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          <div className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] px-3.5 py-2.5 text-xs text-[#475569] flex items-center gap-2.5">
            <KeyRound className="h-4 w-4 text-[#0066CC] shrink-0" />
            <span>
              {user.accountType === 'oidc' ? (
                <>
                  Account <strong className="font-mono text-[#0F172A]">{user.username}</strong> is authenticated via
                  SSO ({user.domain}). Manage your password in your identity provider.
                </>
              ) : (
                <>
                  Updating password for <strong className="font-mono text-[#0F172A]">{user.username}</strong>{' '}
                  ({user.accountType === 'unix' ? 'Unix system account' : `Active Directory · ${user.domain}`}).
                </>
              )}
            </span>
          </div>

          {error ? <NoticeBanner tone="error">{error}</NoticeBanner> : null}

          <Field label="Current Password" required>
            <input
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className={inputCls}
              required
            />
          </Field>

          <Field
            label="New Password"
            required
            hint={
              user.accountType === 'ad'
                ? 'Minimum 8 characters and at least 3 of: uppercase, lowercase, numbers, symbols.'
                : 'Minimum 8 characters.'
            }
          >
            <input
              type="password"
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className={inputCls}
              required
            />
            {newPassword.length > 0 ? (
              <p className={`mt-1 text-[11px] font-medium ${user.accountType === 'ad' ? (adOk ? 'text-[#15803D]' : 'text-[#B45309]') : (hasMinLen ? 'text-[#15803D]' : 'text-[#B45309]')}`}>
                {user.accountType === 'ad'
                  ? adOk
                    ? 'Meets AD complexity requirements'
                    : `${classCount}/3 character classes used`
                  : hasMinLen
                    ? 'Length OK'
                    : 'Too short'}
              </p>
            ) : null}
          </Field>

          <Field label="Confirm New Password" required>
            <input
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className={inputCls}
              required
            />
          </Field>

          <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#E2E8F0]">
            <Button type="button" variant="secondary" onClick={resetAndClose}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" disabled={submitting}>
              {submitting ? 'Updating...' : 'Update Password'}
            </Button>
          </div>
        </form>
      </div>
    </div>
  );
}
