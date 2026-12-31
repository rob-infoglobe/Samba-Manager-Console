import { useEffect, useMemo, useState } from 'react';
import { BookOpen, CheckCircle2, FolderPlus, Plus, RefreshCw, Save, Search, ShieldCheck, Trash2 } from 'lucide-react';
import type {
  AuthUser,
  ConfigValidationResult,
  SmbConfManpageCatalog,
  SmbConfOptionDoc,
  SystemStatus,
} from '../types.ts';
import { apiFetch } from '../api.ts';
import {
  addSmbConfSection,
  normalizeOptionKey,
  parseSmbConfSections,
  removeSmbConfOption,
  upsertSmbConfOption,
} from '../lib/smbConfEditor.ts';
import {
  ManpageHelpPanel,
  SmbConfOptionBrowserModal,
  SmartOptionValueInput,
} from './SmbConfOptionDrawer.tsx';
import { VFS_OPTION_DOCS } from '../lib/smbVfsOptions.ts';
import { Button, Field, inputCls, NoticeBanner, StatusText } from './UiPrimitives.tsx';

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

let cachedManpageCatalog: SmbConfManpageCatalog | null = null;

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
  const [viewMode, setViewMode] = useState<'guided' | 'editor' | 'diff' | 'normalized'>('guided');
  const [asideTab, setAsideTab] = useState<'help' | 'diagnostics'>('help');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Manpage catalog state
  const [manpage, setManpage] = useState<SmbConfManpageCatalog | null>(() => cachedManpageCatalog);
  const [manpageBusy, setManpageBusy] = useState(false);
  const [selectedSection, setSelectedSection] = useState('global');
  const [selectedOptionKey, setSelectedOptionKey] = useState<string | null>(null);
  const [entryFilter, setEntryFilter] = useState('');
  const [browserOpen, setBrowserOpen] = useState(false);
  const [addingSection, setAddingSection] = useState(false);
  const [newSectionName, setNewSectionName] = useState('');

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, cat] = await Promise.all([
        apiFetch<{ path: string; raw: string; validation: ConfigValidationResult }>('/api/config'),
        cachedManpageCatalog
          ? Promise.resolve(cachedManpageCatalog)
          : apiFetch<SmbConfManpageCatalog>('/api/config/manpage').catch(() => null),
      ]);
      setConfigPath(res.path);
      setOriginal(res.raw);
      setDraft(res.raw);
      setValidation(res.validation);
      if (cat) {
        cachedManpageCatalog = cat;
        setManpage(cat);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load smb.conf.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const mergedOptions = useMemo(() => {
    const base = manpage?.options || [];
    const seen = new Set(base.map((o) => o.normalizedName));
    const extras = VFS_OPTION_DOCS.filter((o) => !seen.has(o.normalizedName));
    return [...base, ...extras].sort((a, b) => a.normalizedName.localeCompare(b.normalizedName));
  }, [manpage]);

  const optionMap = useMemo(() => {
    const map = new Map<string, SmbConfOptionDoc>();
    for (const opt of mergedOptions) {
      map.set(opt.normalizedName, opt);
    }
    return map;
  }, [mergedOptions]);

  const sections = useMemo(() => parseSmbConfSections(draft), [draft]);

  useEffect(() => {
    if (sections.length === 0) return;
    if (!sections.some((s) => s.name.toLowerCase() === selectedSection.toLowerCase())) {
      setSelectedSection(sections[0].name);
    }
  }, [sections, selectedSection]);

  const activeSection = useMemo(
    () => sections.find((s) => s.name.toLowerCase() === selectedSection.toLowerCase()) || sections[0] || null,
    [sections, selectedSection]
  );

  const existingKeys = useMemo(() => {
    const set = new Set<string>();
    for (const entry of activeSection?.entries || []) {
      set.add(entry.normalizedKey);
    }
    return set;
  }, [activeSection]);

  const filteredEntries = useMemo(() => {
    const list = activeSection?.entries || [];
    const q = entryFilter.trim().toLowerCase();
    if (!q) return list;
    return list.filter((e) => {
      const doc = optionMap.get(e.normalizedKey);
      return (
        e.normalizedKey.includes(q) ||
        e.value.toLowerCase().includes(q) ||
        (doc?.description.toLowerCase().includes(q) ?? false)
      );
    });
  }, [activeSection, entryFilter, optionMap]);

  const selectedDoc = useMemo(() => {
    if (selectedOptionKey) {
      return optionMap.get(normalizeOptionKey(selectedOptionKey)) || null;
    }
    const first = activeSection?.entries[0];
    return first ? optionMap.get(first.normalizedKey) || null : null;
  }, [selectedOptionKey, activeSection, optionMap]);

  const dirty = draft !== original;
  const diffRows = useMemo(
    () => (viewMode === 'diff' ? computeSimpleDiff(original, draft) : []),
    [original, draft, viewMode]
  );

  const handleValidate = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<ConfigValidationResult>('/api/config/validate', {
        method: 'POST',
        body: JSON.stringify({ raw: draft }),
      });
      setValidation(res);
      setAsideTab('diagnostics');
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

  const handleRefreshManpage = async () => {
    setManpageBusy(true);
    setError(null);
    try {
      const cat = await apiFetch<SmbConfManpageCatalog>('/api/config/manpage/refresh', { method: 'POST' });
      cachedManpageCatalog = cat;
      setManpage(cat);
      onNotify(`Updated manpage catalog (${cat.count} options from samba.org)`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to refresh Samba manpage.');
    } finally {
      setManpageBusy(false);
    }
  };

  const handleUpsertOption = (sectionName: string, key: string, value: string) => {
    setDraft((prev) => upsertSmbConfOption(prev, sectionName, key, value));
    setSelectedOptionKey(normalizeOptionKey(key));
    setAsideTab('help');
  };

  const handleRemoveOption = (sectionName: string, key: string) => {
    setDraft((prev) => removeSmbConfOption(prev, sectionName, key));
  };

  const handleAddSection = () => {
    const clean = newSectionName.trim().replace(/[\[\]]/g, '');
    if (!clean) return;
    setDraft((prev) => addSmbConfSection(prev, clean));
    setSelectedSection(clean);
    setNewSectionName('');
    setAddingSection(false);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-[#0F172A]">smb.conf &amp; Syntax Validator</h1>
          <p className="mt-0.5 text-sm text-[#64748B]">
            <span className="font-mono">{configPath}</span>
            {manpage ? (
              <span className="ml-2 text-xs text-[#64748B]">
                · <span className="tabular-nums font-medium text-[#334155]">{manpage.count}</span> manpage options loaded
              </span>
            ) : null}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {canEdit ? (
            <Button variant="secondary" size="sm" onClick={handleRefreshManpage} disabled={manpageBusy || loading}>
              <BookOpen className="h-3.5 w-3.5" />
              {manpageBusy ? 'Updating Docs...' : 'Refresh Manpage'}
            </Button>
          ) : null}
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
              { id: 'guided', label: 'Guided Editor' },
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
            <CheckCircle2 className={`h-4 w-4 ${validation.valid ? 'text-[#15803D]' : 'text-[#B91C1C]'}`} />
            <StatusText tone={validation.valid ? 'ok' : 'danger'}>
              {validation.valid ? 'Valid syntax' : 'Syntax errors detected'}
            </StatusText>
            <span className="text-[#94A3B8]">·</span>
            <span className="text-[#475569] tabular-nums">
              {validation.issues.length} {validation.issues.length === 1 ? 'diagnostic' : 'diagnostics'}
            </span>
          </div>
        ) : null}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-8 rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          {viewMode === 'guided' ? (
            <div className="flex flex-col">
              {/* Section switcher & actions */}
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-[#F8FAFC] px-4 py-3">
                <div className="flex flex-wrap items-center gap-2">
                  <label htmlFor="smb-section-select" className="text-xs font-medium text-[#475569]">
                    Section
                  </label>
                  <select
                    id="smb-section-select"
                    value={activeSection?.name || 'global'}
                    onChange={(e) => {
                      setSelectedSection(e.target.value);
                      setSelectedOptionKey(null);
                    }}
                    className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 font-mono text-xs font-semibold text-[#0F172A] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20"
                  >
                    {sections.map((s) => (
                      <option key={s.name} value={s.name}>
                        [{s.name}] ({s.entries.length})
                      </option>
                    ))}
                  </select>
                  {canEdit ? (
                    <Button variant="secondary" size="sm" onClick={() => setAddingSection((v) => !v)}>
                      <FolderPlus className="h-3.5 w-3.5" />
                      New Section
                    </Button>
                  ) : null}
                </div>

                {canEdit && activeSection ? (
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={() => setBrowserOpen(true)}
                    disabled={!manpage}
                  >
                    <Plus className="h-3.5 w-3.5" />
                    Add Option
                  </Button>
                ) : null}
              </div>

              {addingSection ? (
                <div className="flex flex-wrap items-end gap-2 border-b border-[#E2E8F0] bg-[#EFF6FF]/60 px-4 py-3">
                  <div className="w-64">
                    <Field label="New section name (e.g. projects)">
                      <input
                        type="text"
                        value={newSectionName}
                        onChange={(e) => setNewSectionName(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') handleAddSection();
                        }}
                        placeholder="share-name"
                        className={inputCls}
                      />
                    </Field>
                  </div>
                  <Button variant="primary" size="sm" onClick={handleAddSection} disabled={!newSectionName.trim()}>
                    Create
                  </Button>
                  <Button variant="secondary" size="sm" onClick={() => setAddingSection(false)}>
                    Cancel
                  </Button>
                </div>
              ) : null}

              <div className="flex items-center gap-2 border-b border-[#E2E8F0] px-4 py-2.5">
                <Search className="h-3.5 w-3.5 text-[#94A3B8]" />
                <input
                  type="text"
                  value={entryFilter}
                  onChange={(e) => setEntryFilter(e.target.value)}
                  placeholder="Filter configured options in this section..."
                  className="w-full bg-transparent text-xs text-[#0F172A] placeholder:text-[#94A3B8] focus:outline-none"
                />
                {entryFilter ? (
                  <button
                    type="button"
                    onClick={() => setEntryFilter('')}
                    className="text-[11px] font-medium text-[#64748B] hover:text-[#0F172A] cursor-pointer"
                  >
                    Clear
                  </button>
                ) : null}
              </div>

              <div className="divide-y divide-[#F1F5F9] max-h-[580px] overflow-y-auto">
                {!activeSection ? (
                  <p className="p-6 text-sm text-[#64748B]">No sections found in smb.conf. Switch to Raw Editor or create a new section.</p>
                ) : filteredEntries.length === 0 ? (
                  <div className="p-6 text-center space-y-2">
                    <p className="text-sm text-[#475569]">
                      {entryFilter
                        ? 'No configured options match your filter.'
                        : `No options configured in [${activeSection.name}] yet.`}
                    </p>
                    {canEdit && manpage && !entryFilter ? (
                      <Button variant="secondary" size="sm" onClick={() => setBrowserOpen(true)}>
                        <Plus className="h-3.5 w-3.5" />
                        Browse {manpage.count} Manpage Options
                      </Button>
                    ) : null}
                  </div>
                ) : (
                  filteredEntries.map((entry) => {
                    const doc = optionMap.get(entry.normalizedKey) || null;
                    const isFocused = selectedOptionKey === entry.normalizedKey;
                    return (
                      <div
                        key={`${activeSection.name}-${entry.lineIndex}-${entry.normalizedKey}`}
                        onClick={() => {
                          setSelectedOptionKey(entry.normalizedKey);
                          setAsideTab('help');
                        }}
                        className={`px-4 py-3 transition-colors ${
                          isFocused ? 'bg-[#EFF6FF]/70' : 'hover:bg-[#F8FAFC]'
                        }`}
                      >
                        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-start">
                          <div className="md:col-span-5 min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-xs font-semibold text-[#0F172A] break-all">
                                {entry.key}
                              </span>
                              {doc ? (
                                <span className="shrink-0 rounded border border-[#CBD5E1] bg-white px-1 py-0 text-[10px] font-mono text-[#475569]">
                                  {doc.scope}
                                </span>
                              ) : null}
                              {doc?.deprecated ? (
                                <span className="shrink-0 rounded border border-[#FECACA] bg-[#FEF2F2] px-1 py-0 text-[10px] font-medium text-[#B91C1C]">
                                  Deprecated
                                </span>
                              ) : null}
                            </div>
                            {doc ? (
                              <p className="mt-0.5 text-[11px] text-[#64748B] line-clamp-1">
                                {doc.description.replace(/\s+/g, ' ')}
                              </p>
                            ) : (
                              <p className="mt-0.5 text-[11px] text-[#94A3B8]">
                                Custom or parameterized option
                              </p>
                            )}
                          </div>

                          <div className="md:col-span-6">
                            <SmartOptionValueInput
                              doc={doc}
                              value={entry.value}
                              disabled={!canEdit}
                              onChange={(nextVal) => handleUpsertOption(activeSection.name, entry.key, nextVal)}
                            />
                          </div>

                          <div className="md:col-span-1 flex items-center justify-end gap-1 pt-1">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedOptionKey(entry.normalizedKey);
                                setAsideTab('help');
                              }}
                              className="rounded p-1.5 text-[#64748B] hover:bg-[#E2E8F0]/70 hover:text-[#1D4ED8] cursor-pointer"
                              title="Show manpage help"
                              aria-label={`Show help for ${entry.key}`}
                            >
                              <BookOpen className="h-3.5 w-3.5" />
                            </button>
                            {canEdit ? (
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  handleRemoveOption(activeSection.name, entry.key);
                                }}
                                className="rounded p-1.5 text-[#64748B] hover:bg-[#FEF2F2] hover:text-[#B91C1C] cursor-pointer"
                                title="Remove option"
                                aria-label={`Remove ${entry.key}`}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            ) : null}
                          </div>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          ) : viewMode === 'editor' ? (
            <textarea
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              readOnly={!canEdit}
              spellCheck={false}
              className="w-full min-h-[520px] p-4 font-mono text-[13px] leading-relaxed text-[#0F172A] bg-white focus:outline-none resize-y"
              aria-label="smb.conf raw editor"
            />
          ) : viewMode === 'diff' ? (
            <div className="min-h-[520px] max-h-[640px] overflow-auto font-mono text-xs divide-y divide-[#F1F5F9]">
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
            <pre className="min-h-[520px] max-h-[640px] overflow-auto p-4 font-mono text-xs leading-relaxed text-[#0F172A] bg-[#F8FAFC]">
              {validation?.normalized || 'Run testparm to inspect normalized output.'}
            </pre>
          )}
        </div>

        <aside className="lg:col-span-4 rounded-lg border border-[#E2E8F0] bg-white overflow-hidden">
          <div className="flex border-b border-[#E2E8F0] bg-[#F8FAFC]">
            <button
              type="button"
              onClick={() => setAsideTab('help')}
              className={`flex-1 px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
                asideTab === 'help'
                  ? 'border-[#1D4ED8] text-[#1D4ED8] bg-white'
                  : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
              }`}
            >
              Manpage Help
            </button>
            <button
              type="button"
              onClick={() => setAsideTab('diagnostics')}
              className={`flex-1 px-4 py-2.5 text-xs font-semibold border-b-2 transition-colors cursor-pointer ${
                asideTab === 'diagnostics'
                  ? 'border-[#1D4ED8] text-[#1D4ED8] bg-white'
                  : 'border-transparent text-[#64748B] hover:text-[#0F172A]'
              }`}
            >
              Diagnostics ({validation?.issues.length || 0})
            </button>
          </div>

          {asideTab === 'help' ? (
            <div className="p-4 max-h-[600px] overflow-y-auto">
              <ManpageHelpPanel
                doc={selectedDoc}
                compact
                canEdit={canEdit && Boolean(activeSection)}
                onUseValue={(val) => {
                  if (activeSection && selectedDoc) {
                    handleUpsertOption(activeSection.name, selectedDoc.name, val);
                  }
                }}
              />
            </div>
          ) : (
            <div className="p-4 space-y-2.5 max-h-[600px] overflow-y-auto">
              <p className="text-[11px] font-mono text-[#64748B] pb-1">
                {validation?.command || 'testparm -s'}
              </p>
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
          )}
        </aside>
      </div>

      {activeSection && manpage ? (
        <SmbConfOptionBrowserModal
          open={browserOpen}
          sectionName={activeSection.name}
          options={mergedOptions}
          existingKeys={existingKeys}
          onClose={() => setBrowserOpen(false)}
          onApply={(optionName, optionValue) => handleUpsertOption(activeSection.name, optionName, optionValue)}
        />
      ) : null}
    </div>
  );
}
