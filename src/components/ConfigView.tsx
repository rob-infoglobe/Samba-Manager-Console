import { useEffect, useMemo, useState } from 'react';
import { CheckCircle2, RefreshCw, Save, ShieldCheck } from 'lucide-react';
import type { AuthUser, ConfigValidationResult, SystemStatus } from '../types.ts';
import { apiFetch } from '../api.ts';
import { Button, NoticeBanner, StatusText } from './UiPrimitives.tsx';

function computeSimpleDiff(before: string, after: string) {
  const oldLines = before.split(/\r?\n/);
  const newLines = after.split(/\r?\n/);
  const max = Math.max(oldLines.length, newLines.length);
  const rows: Array<{ type: 'same' | 'add' | 'del'; line: string; num: number }> = [];
  for (let i = 0; i < max; i++) {
    const a = oldLines[i];
    const b = newLines[i];
    if (a === b) {
      if (a !== undefined) rows.push({ type: 'same', line: a, num: i + 1 });
    } else {
      if (a !== undefined) rows.push({ type: 'del', line: a, num: i + 1 });
      if (b !== undefined) rows.push({ type: 'add', line: b, num: i + 1 });
    }
  }
  return rows;
}

export function ConfigView({
  user,
  onStatusRefresh,
  onNotify,
}: {
  user: AuthUser;
  onStatusRefresh: (next: SystemStatus) => void;
  onNotify: (msg: string) => void;
}) {
  const canEdit = user.role === 'root' || user.capabilities.editConfig;
  const [configPath, setConfigPath] = useState('/etc/samba/smb.conf');
  const [original, setOriginal] = useState('');
  const [draft, setDraft] = useState('');
  const [validation, setValidation] = useState<ConfigValidationResult | null>(null);
  const [viewMode, setViewMode] = useState<'editor' | 'diff' | 'normalized'>('editor');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch<{ path: string; raw: string; validation: ConfigValidationResult }>('/api/config');
      setConfigPath(res.path);
      setOriginal(res.raw);
      setDraft(res.raw);
      setValidation(res.validation);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load smb.conf.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const dirty = draft !== original;
  const diffRows = useMemo(() => computeSimpleDiff(original, draft), [original, draft]);

  const handleValidate = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<ConfigValidationResult>('/api/config/validate', {
        method: 'POST',
        body: JSON.stringify({ raw: draft }),
      });
      setValidation(res);
      onNotify(res.valid ? 'testparm validation passed' : 'testparm found configuration errors');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Validation failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleSave = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ validation: ConfigValidationResult }>('/api/config', {
        method: 'PUT',
        body: JSON.stringify({ raw: draft }),
      });
      setOriginal(draft.endsWith('\n') ? draft : `${draft}\n`);
      setValidation(res.validation);
      const status = await apiFetch<SystemStatus>('/api/system/status');
      onStatusRefresh(status);
      onNotify(`Saved and validated ${configPath}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save smb.conf.');
    } finally {
      setBusy(false);
    }
  };

  const handleReload = async () => {
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/config/reload', { method: 'POST' });
      onNotify('Dispatched configuration reload to Samba services');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Service reload failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A]">smb.conf &amp; Syntax Validator</h1>
          <p className="mt-0.5 text-sm text-[#64748B] font-mono">{configPath}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" size="sm" onClick={handleValidate} disabled={busy || loading}>
            <ShieldCheck className="h-4 w-4" />
            Validate (testparm)
          </Button>
          {canEdit ? (
            <>
              <Button variant="secondary" size="sm" onClick={handleReload} disabled={busy || loading}>
                <RefreshCw className="h-3.5 w-3.5" />
                Reload Services
              </Button>
              <Button variant="primary" size="sm" onClick={handleSave} disabled={busy || !dirty}>
                <Save className="h-3.5 w-3.5" />
                Save Config
              </Button>
            </>
          ) : null}
        </div>
      </div>

      {error ? <NoticeBanner tone="error" onDismiss={() => setError(null)}>{error}</NoticeBanner> : null}

      <div className="flex items-center justify-between gap-4 flex-wrap">
        <div className="inline-flex items-center gap-1 rounded-md bg-[#E2E8F0]/60 p-1">
          {(
            [
              { id: 'editor', label: 'Raw Editor' },
              { id: 'diff', label: dirty ? 'Pending Diff *' : 'Pending Diff' },
              { id: 'normalized', label: 'testparm Output' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setViewMode(item.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap cursor-pointer ${
                viewMode === item.id ? 'bg-white text-[#0F172A] shadow-sm' : 'text-[#475569] hover:text-[#0F172A]'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        {validation ? (
          <div className="flex items-center gap-2 text-xs">
            <CheckCircle2
              className={`h-4 w-4 ${validation.valid ? 'text-[#15803D]' : 'text-[#B91C1C]'}`}
            />
            <StatusText tone={validation.valid ? 'ok' : 'danger'}>
              {validation.valid ? 'Valid syntax' : 'Syntax errors detected'}
            </StatusText>
            <span className="text-[#94A3B8]">·</span>
            <span className="text-[#475569]">
              {validation.issues.length} {validation.issues.length === 1 ? 'diagnostic' : 'diagnostics'}
            </span>
          </div>
        ) : null}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-8 rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          {viewMode === 'editor' ? (
            <textarea
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              readOnly={!canEdit}
              spellCheck={false}
              className="w-full min-h-[500px] p-4 font-mono text-[13px] leading-relaxed text-[#0F172A] bg-white focus:outline-none resize-y"
              aria-label="smb.conf raw editor"
            />
          ) : viewMode === 'diff' ? (
            <div className="min-h-[500px] max-h-[640px] overflow-auto font-mono text-xs divide-y divide-[#F1F5F9]">
              {diffRows.map((row, idx) => (
                <div
                  key={idx}
                  className={`flex gap-3 px-4 py-0.5 ${
                    row.type === 'add'
                      ? 'bg-[#F0FDF4] text-[#14532D]'
                      : row.type === 'del'
                        ? 'bg-[#FEF2F2] text-[#7F1D1D]'
                        : 'text-[#334155]'
                  }`}
                >
                  <span className="w-8 shrink-0 text-right text-[#94A3B8] select-none tabular-nums">{row.num}</span>
                  <span className="w-3 shrink-0 select-none">
                    {row.type === 'add' ? '+' : row.type === 'del' ? '-' : ' '}
                  </span>
                  <span className="whitespace-pre">{row.line}</span>
                </div>
              ))}
            </div>
          ) : (
            <pre className="min-h-[500px] max-h-[640px] overflow-auto p-4 font-mono text-xs leading-relaxed text-[#0F172A] bg-[#F8FAFC]">
              {validation?.normalized || 'Run testparm to inspect normalized output.'}
            </pre>
          )}
        </div>

        <aside className="lg:col-span-4 rounded-lg border border-[#E2E8F0] bg-white">
          <div className="border-b border-[#E2E8F0] px-4 py-3">
            <h2 className="text-sm font-semibold text-[#0F172A]">Diagnostics</h2>
            <p className="text-xs text-[#64748B] font-mono mt-0.5">{validation?.command || 'testparm -s'}</p>
          </div>
          <div className="p-4 space-y-2.5">
            {!validation || validation.issues.length === 0 ? (
              <p className="text-sm text-[#15803D]">No warnings or syntax errors reported.</p>
            ) : (
              validation.issues.map((issue, idx) => (
                <div
                  key={idx}
                  className="rounded-md border border-[#E2E8F0] bg-[#F9FAFB] px-3 py-2 text-xs space-y-0.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <StatusText tone={issue.level === 'error' ? 'danger' : 'warn'}>
                      {issue.level === 'error' ? 'Error' : 'Warning'}
                    </StatusText>
                    {issue.line ? <span className="font-mono text-[#64748B]">Line {issue.line}</span> : null}
                  </div>
                  <p className="text-[#334155] leading-relaxed">{issue.message}</p>
                </div>
              ))
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
