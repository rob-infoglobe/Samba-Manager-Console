import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowUp,
  ChevronRight,
  Folder,
  FolderPlus,
  HardDrive,
  RefreshCw,
  X,
} from 'lucide-react';
import type { FsBrowseResponse } from '../types.ts';
import { ApiError, apiFetch } from '../api.ts';
import { Button, inputCls, NoticeBanner } from './UiPrimitives.tsx';

function buildBreadcrumbs(dirPath: string): Array<{ label: string; path: string }> {
  const normalized = (dirPath || '/').replace(/\/+/g, '/');
  if (normalized === '/') return [{ label: '/', path: '/' }];
  const parts = normalized.split('/').filter(Boolean);
  const crumbs: Array<{ label: string; path: string }> = [{ label: '/', path: '/' }];
  let acc = '';
  for (const part of parts) {
    acc += `/${part}`;
    crumbs.push({ label: part, path: acc });
  }
  return crumbs;
}

export function FolderBrowserModal({
  open,
  serverLabel,
  initialPath,
  canCreate,
  fetchFn = apiFetch,
  onPeerAuthRequired,
  onSelect,
  onClose,
}: {
  open: boolean;
  serverLabel: string;
  initialPath: string;
  canCreate: boolean;
  fetchFn?: <T>(url: string, options?: RequestInit) => Promise<T>;
  onPeerAuthRequired?: (errorMessage: string) => void;
  onSelect: (selectedPath: string) => void;
  onClose: () => void;
}) {
  const [data, setData] = useState<FsBrowseResponse | null>(null);
  const [selectedPath, setSelectedPath] = useState<string>('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState('');

  // New folder inline form
  const [creatingOpen, setCreatingOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [creatingBusy, setCreatingBusy] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  const loadDirectory = useCallback(
    async (targetPath?: string) => {
      setLoading(true);
      setError(null);
      try {
        const qs = targetPath ? `?path=${encodeURIComponent(targetPath)}` : '';
        const res = await fetchFn<FsBrowseResponse>(`/api/filesystem/browse${qs}`);
        setData(res);
        setSelectedPath(res.currentPath);
        setFilter('');
      } catch (err) {
        if (err instanceof ApiError && err.needsPeerAuth && onPeerAuthRequired) {
          onPeerAuthRequired(err.message);
          return;
        }
        setError(err instanceof Error ? err.message : 'Unable to browse directories on this server.');
      } finally {
        setLoading(false);
      }
    },
    [fetchFn, onPeerAuthRequired]
  );

  useEffect(() => {
    if (!open) return;
    setCreatingOpen(false);
    setNewFolderName('');
    setCreateError(null);
    const cleaned = initialPath.trim().replace(/\/+$/, '') || '';
    void loadDirectory(cleaned || undefined);
  }, [open, initialPath, loadDirectory]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (creatingOpen) setCreatingOpen(false);
        else onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, creatingOpen, onClose]);

  const filteredEntries = useMemo(() => {
    const entries = data?.entries || [];
    const q = filter.trim().toLowerCase();
    if (!q) return entries;
    return entries.filter((e) => e.name.toLowerCase().includes(q));
  }, [data, filter]);

  const breadcrumbs = useMemo(
    () => buildBreadcrumbs(data?.currentPath || '/'),
    [data?.currentPath]
  );

  const handleCreateFolder = async (e: React.FormEvent, selectAfter = false) => {
    e.preventDefault();
    if (!data) return;
    const trimmed = newFolderName.trim();
    if (!trimmed) {
      setCreateError('Enter a folder name.');
      return;
    }
    setCreatingBusy(true);
    setCreateError(null);
    try {
      const res = await fetchFn<{ path: string; name: string; created: boolean }>(
        '/api/filesystem/mkdir',
        {
          method: 'POST',
          body: JSON.stringify({ parentPath: data.currentPath, name: trimmed }),
        }
      );
      setNewFolderName('');
      setCreatingOpen(false);
      if (selectAfter) {
        onSelect(res.path);
        onClose();
        return;
      }
      await loadDirectory(data.currentPath);
      setSelectedPath(res.path);
    } catch (err) {
      if (err instanceof ApiError && err.needsPeerAuth && onPeerAuthRequired) {
        onPeerAuthRequired(err.message);
        return;
      }
      setCreateError(err instanceof Error ? err.message : 'Unable to create directory.');
    } finally {
      setCreatingBusy(false);
    }
  };

  if (!open) return null;

  const allowCreate = canCreate && (data?.canCreate ?? true);

  return (
    <div className="fixed inset-0 z-[60] flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-[#0F172A]/35" onClick={onClose} aria-hidden="true" />
      <div
        role="dialog"
        aria-modal="true"
        aria-label={`Browse directories on ${serverLabel}`}
        className="relative z-10 w-full max-w-3xl max-h-[85vh] flex flex-col rounded-lg border border-[#E2E8F0] bg-white shadow-xl overflow-hidden"
      >
        {/* Header */}
        <div className="flex items-center justify-between gap-4 border-b border-[#E2E8F0] px-5 py-3.5 bg-[#F9FAFB]">
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-[#0F172A] truncate">Browse Server Directories</h2>
            <p className="text-xs text-[#64748B] flex items-center gap-1.5 mt-0.5 truncate">
              <HardDrive className="h-3.5 w-3.5 shrink-0" />
              <span className="truncate">{serverLabel}</span>
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md p-1.5 text-[#64748B] hover:bg-[#E2E8F0]/60 hover:text-[#0F172A] cursor-pointer"
            aria-label="Close directory browser"
          >
            <X className="h-4.5 w-4.5" />
          </button>
        </div>

        {/* Quick roots + Breadcrumb toolbar */}
        <div className="border-b border-[#E2E8F0] px-5 py-3 space-y-2.5 bg-white">
          {data && data.allowedRoots.length > 0 ? (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-medium text-[#64748B] mr-1">Locations:</span>
              {data.allowedRoots.map((root) => {
                const active = data.currentPath === root;
                return (
                  <button
                    key={root}
                    type="button"
                    onClick={() => void loadDirectory(root)}
                    className={`rounded border px-2 py-0.5 font-mono text-[11px] transition-colors cursor-pointer ${
                      active
                        ? 'border-[#0066CC] bg-[#EBF4FF] text-[#0052A3]'
                        : 'border-[#E2E8F0] bg-[#F8FAFC] text-[#334155] hover:border-[#CBD5E1] hover:text-[#0F172A]'
                    }`}
                  >
                    {root}
                  </button>
                );
              })}
            </div>
          ) : null}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1 min-w-0 flex-1 rounded-md border border-[#E2E8F0] bg-[#F9FAFB] px-2.5 py-1.5 overflow-x-auto">
              {breadcrumbs.map((crumb, idx) => (
                <React.Fragment key={crumb.path}>
                  {idx > 0 ? <ChevronRight className="h-3.5 w-3.5 text-[#94A3B8] shrink-0" /> : null}
                  <button
                    type="button"
                    onClick={() => void loadDirectory(crumb.path)}
                    className="font-mono text-xs text-[#0052A3] hover:underline whitespace-nowrap cursor-pointer"
                  >
                    {crumb.label}
                  </button>
                </React.Fragment>
              ))}
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <Button
                variant="secondary"
                size="sm"
                disabled={loading || !data?.parentPath}
                onClick={() => data?.parentPath && void loadDirectory(data.parentPath)}
                title="Go to parent directory"
              >
                <ArrowUp className="h-3.5 w-3.5" />
                Up
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={loading}
                onClick={() => void loadDirectory(data?.currentPath)}
                title="Refresh directory listing"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              </Button>
              {allowCreate ? (
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={loading || !data || data.currentPath === '/'}
                  onClick={() => {
                    setCreatingOpen((prev) => !prev);
                    setCreateError(null);
                  }}
                >
                  <FolderPlus className="h-3.5 w-3.5" />
                  New Folder
                </Button>
              ) : null}
            </div>
          </div>

          {creatingOpen ? (
            <form
              onSubmit={(e) => void handleCreateFolder(e, false)}
              className="rounded-md border border-[#BFDBFE] bg-[#F0F7FF] p-3 space-y-2"
            >
              <p className="text-xs font-medium text-[#0F172A]">
                Create new folder inside <span className="font-mono">{data?.currentPath}</span>
              </p>
              {createError ? <NoticeBanner tone="error">{createError}</NoticeBanner> : null}
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={newFolderName}
                  onChange={(e) => setNewFolderName(e.target.value)}
                  placeholder="e.g., finance-reports"
                  className={`${inputCls} font-mono flex-1 min-w-[180px]`}
                  autoFocus
                  disabled={creatingBusy}
                />
                <Button type="submit" variant="secondary" size="sm" disabled={creatingBusy}>
                  {creatingBusy ? 'Creating...' : 'Create'}
                </Button>
                <Button
                  type="button"
                  variant="primary"
                  size="sm"
                  disabled={creatingBusy}
                  onClick={(e) => void handleCreateFolder(e, true)}
                >
                  Create &amp; Select
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setCreatingOpen(false);
                    setCreateError(null);
                  }}
                >
                  Cancel
                </Button>
              </div>
            </form>
          ) : null}

          <input
            type="text"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter folders in current directory..."
            className={`${inputCls} text-xs py-1.5`}
          />
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto min-h-[240px]">
          {error ? (
            <div className="p-5">
              <NoticeBanner tone="error">{error}</NoticeBanner>
            </div>
          ) : loading && !data ? (
            <div className="p-6 space-y-2.5">
              {[1, 2, 3, 4].map((i) => (
                <div key={i} className="h-9 rounded bg-[#F1F5F9] animate-pulse" />
              ))}
            </div>
          ) : filteredEntries.length === 0 ? (
            <div className="p-8 text-center text-xs text-[#64748B]">
              {filter.trim()
                ? 'No folders match your filter.'
                : 'No subdirectories in this folder. You can select this folder or create a new one.'}
            </div>
          ) : (
            <ul className="divide-y divide-[#E2E8F0]" role="listbox" aria-label="Directories">
              {filteredEntries.map((entry) => {
                const isSelected = selectedPath === entry.path;
                return (
                  <li
                    key={entry.path}
                    role="option"
                    aria-selected={isSelected}
                    className={`flex items-center justify-between gap-3 px-5 py-2.5 text-sm cursor-pointer transition-colors ${
                      isSelected ? 'bg-[#EBF4FF]' : 'hover:bg-[#F8FAFC]'
                    }`}
                    onClick={() => setSelectedPath(entry.path)}
                    onDoubleClick={() => {
                      if (entry.readable) void loadDirectory(entry.path);
                    }}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <Folder
                        className={`h-4 w-4 shrink-0 ${
                          isSelected ? 'text-[#0066CC]' : 'text-[#64748B]'
                        }`}
                      />
                      <span className="font-mono text-xs text-[#0F172A] truncate">
                        {entry.name}
                      </span>
                      {entry.isSymlink ? (
                        <span className="text-[11px] text-[#64748B]">(link)</span>
                      ) : null}
                      {!entry.readable ? (
                        <span className="text-[11px] text-[#B45309]">(restricted)</span>
                      ) : null}
                    </div>
                    <button
                      type="button"
                      disabled={!entry.readable}
                      onClick={(e) => {
                        e.stopPropagation();
                        void loadDirectory(entry.path);
                      }}
                      className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] text-[#475569] hover:bg-[#E2E8F0]/60 hover:text-[#0F172A] disabled:opacity-40 cursor-pointer"
                    >
                      Open
                      <ChevronRight className="h-3.5 w-3.5" />
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        {/* Footer */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#E2E8F0] bg-[#F9FAFB] px-5 py-3">
          <div className="min-w-0 flex-1 text-xs text-[#475569] truncate">
            Selected:{' '}
            <span className="font-mono font-medium text-[#0F172A]">
              {selectedPath || data?.currentPath || '—'}
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <Button type="button" variant="secondary" size="sm" onClick={onClose}>
              Cancel
            </Button>
            <Button
              type="button"
              variant="primary"
              size="sm"
              disabled={!selectedPath && !data?.currentPath}
              onClick={() => {
                onSelect(selectedPath || data!.currentPath);
                onClose();
              }}
            >
              Select Directory
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
