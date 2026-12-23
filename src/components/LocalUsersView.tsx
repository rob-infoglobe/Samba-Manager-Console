import React, { useCallback, useEffect, useState } from 'react';
import { KeyRound, Plus, RefreshCw, Trash2, Users } from 'lucide-react';
import type { LocalSambaUser } from '../types.ts';
import { apiFetch, formatDateTime } from '../api.ts';
import { Button, ConfirmModal, Drawer, EmptyState, Field, inputCls, monoInputCls, NoticeBanner } from './UiPrimitives.tsx';

export function LocalUsersView({ onNotify }: { onNotify: (msg: string, tone?: 'success' | 'error') => void }) {
  const [users, setUsers] = useState<LocalSambaUser[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [addOpen, setAddOpen] = useState(false);
  const [newUsername, setNewUsername] = useState('');
  const [newFullName, setNewFullName] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [saving, setSaving] = useState(false);

  const [resetUser, setResetUser] = useState<LocalSambaUser | null>(null);
  const [resetPassword, setResetPassword] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<LocalSambaUser | null>(null);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ users: LocalSambaUser[] }>('/api/local-users');
      setUsers(res.users || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load local Samba users.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await apiFetch('/api/local-users', {
        method: 'POST',
        body: JSON.stringify({ username: newUsername.trim(), fullName: newFullName.trim(), password: newPassword }),
      });
      setAddOpen(false);
      setNewUsername('');
      setNewFullName('');
      setNewPassword('');
      onNotify(`Added local Samba user "${newUsername.trim()}".`);
      await loadUsers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to create local Samba user.');
    } finally {
      setSaving(false);
    }
  };

  const handleReset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!resetUser) return;
    setSaving(true);
    try {
      await apiFetch(`/api/local-users/${encodeURIComponent(resetUser.username)}`, {
        method: 'PUT',
        body: JSON.stringify({ action: 'password', password: resetPassword }),
      });
      onNotify(`Updated Samba password for "${resetUser.username}".`);
      setResetUser(null);
      setResetPassword('');
      await loadUsers();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reset password.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-[#0F172A]">Local Samba Users</h1>
          <p className="mt-1 text-sm text-[#64748B]">
            Manage standalone SMB accounts stored in the local <span className="font-mono">tdbsam</span> database via <span className="font-mono">pdbedit</span> and <span className="font-mono">smbpasswd</span>.
          </p>
        </div>
        <div className="flex gap-2 shrink-0">
          <Button variant="secondary" size="sm" onClick={() => void loadUsers()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </Button>
          <Button variant="primary" size="sm" onClick={() => setAddOpen(true)}>
            <Plus className="h-3.5 w-3.5" />
            Add User
          </Button>
        </div>
      </div>

      {error ? (
        <NoticeBanner tone="error" onDismiss={() => setError(null)}>
          {error}
        </NoticeBanner>
      ) : null}

      <section className="rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
        {users.length === 0 && !loading ? (
          <div className="p-8">
            <EmptyState
              title="No local Samba users found"
              description="Add a local Unix account to the Samba password database to enable SMB access."
            />
          </div>
        ) : (
          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-[#F9FAFB] border-b border-[#E2E8F0] font-semibold uppercase tracking-wider text-[#64748B]">
              <tr>
                <th className="px-5 py-2.5">Username</th>
                <th className="px-4 py-2.5">UID</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Password Changed</th>
                <th className="px-5 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#E2E8F0]">
              {users.map((u) => (
                <tr key={u.username} className="hover:bg-[#F9FAFB]">
                  <td className="px-5 py-2.5">
                    <p className="font-mono font-medium text-[#0F172A] flex items-center gap-1.5">
                      <Users className="h-3.5 w-3.5 text-[#64748B]" />
                      {u.username}
                    </p>
                    {u.fullName ? <p className="text-[11px] text-[#64748B]">{u.fullName}</p> : null}
                  </td>
                  <td className="px-4 py-2.5 font-mono tabular-nums text-[#334155]">{u.uid ?? '—'}</td>
                  <td className={`px-4 py-2.5 font-medium ${u.enabled ? 'text-[#15803D]' : 'text-[#64748B]'}`}>
                    {u.enabled ? 'Enabled' : 'Disabled'}
                  </td>
                  <td className="px-4 py-2.5 text-[#64748B] tabular-nums">
                    {u.passwordLastSet ? formatDateTime(u.passwordLastSet) : '—'}
                  </td>
                  <td className="px-5 py-2.5 text-right whitespace-nowrap">
                    <div className="inline-flex gap-1.5">
                      <Button variant="secondary" size="sm" onClick={() => setResetUser(u)}>
                        <KeyRound className="h-3 w-3" />
                        Password
                      </Button>
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => {
                          void apiFetch(`/api/local-users/${encodeURIComponent(u.username)}`, {
                            method: 'PUT',
                            body: JSON.stringify({ action: u.enabled ? 'disable' : 'enable' }),
                          }).then(() => {
                            onNotify(`${u.enabled ? 'Disabled' : 'Enabled'} "${u.username}".`);
                            void loadUsers();
                          });
                        }}
                      >
                        {u.enabled ? 'Disable' : 'Enable'}
                      </Button>
                      <Button variant="danger" size="sm" onClick={() => setDeleteTarget(u)}>
                        <Trash2 className="h-3 w-3" />
                      </Button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <Drawer
        open={addOpen}
        onClose={() => setAddOpen(false)}
        title="Add Local Samba User"
        subtitle="Adds an existing Unix account to the Samba password database via smbpasswd."
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={() => setAddOpen(false)}>Cancel</Button>
            <Button variant="primary" size="sm" type="submit" form="local-user-form" disabled={saving}>
              {saving ? 'Adding...' : 'Add User'}
            </Button>
          </div>
        }
      >
        <form id="local-user-form" onSubmit={(e) => void handleAdd(e)} className="space-y-4">
          <Field label="Username">
            <input value={newUsername} onChange={(e) => setNewUsername(e.target.value)} placeholder="shareuser" className={monoInputCls} />
          </Field>
          <Field label="Full Name (optional)">
            <input value={newFullName} onChange={(e) => setNewFullName(e.target.value)} className={inputCls} />
          </Field>
          <Field label="SMB Password">
            <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} className={inputCls} />
          </Field>
        </form>
      </Drawer>

      <Drawer
        open={Boolean(resetUser)}
        onClose={() => setResetUser(null)}
        title={`Reset SMB Password — ${resetUser?.username || ''}`}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={() => setResetUser(null)}>Cancel</Button>
            <Button variant="primary" size="sm" type="submit" form="local-reset-form" disabled={saving}>
              Update Password
            </Button>
          </div>
        }
      >
        <form id="local-reset-form" onSubmit={(e) => void handleReset(e)} className="space-y-4">
          <Field label="New SMB Password">
            <input type="password" value={resetPassword} onChange={(e) => setResetPassword(e.target.value)} className={inputCls} />
          </Field>
        </form>
      </Drawer>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title={`Remove "${deleteTarget?.username || ''}" from Samba?`}
        description="Removes the SMB password entry via smbpasswd -x (does not delete the Unix home directory)."
        confirmLabel="Remove User"
        onConfirm={() => {
          if (!deleteTarget) return;
          const u = deleteTarget;
          setDeleteTarget(null);
          void apiFetch(`/api/local-users/${encodeURIComponent(u.username)}`, { method: 'DELETE' }).then(() => {
            onNotify(`Removed "${u.username}".`);
            void loadUsers();
          });
        }}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
