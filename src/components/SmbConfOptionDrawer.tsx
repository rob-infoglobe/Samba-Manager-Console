import { useEffect, useMemo, useState } from 'react';
import { BookOpen, ExternalLink, Search } from 'lucide-react';
import type { SmbConfOptionDoc } from '../types.ts';
import { isOptionApplicableToSection, normalizeOptionKey } from '../lib/smbConfEditor.ts';
import { Button, Field, inputCls, monoInputCls } from './UiPrimitives.tsx';

export function ManpageHelpPanel({
  doc,
  onUseValue,
  canEdit = false,
  compact = false,
}: {
  doc: SmbConfOptionDoc | null;
  onUseValue?: (val: string) => void;
  canEdit?: boolean;
  compact?: boolean;
}) {
  if (!doc) {
    return (
      <div className="flex flex-col items-center justify-center py-10 px-4 text-center text-xs text-[#64748B]">
        <BookOpen className="h-6 w-6 text-[#94A3B8] mb-2" />
        <p className="font-medium text-[#334155]">Select an option to view its manpage documentation</p>
        <p className="mt-1">Every parameter description, default value, and example from smb.conf(5) appears here.</p>
      </div>
    );
  }

  const scopeLabel =
    doc.scope === 'G' ? 'Global (G)' : doc.scope === 'S' ? 'Share / Service (S)' : 'Global or Share (G/S)';

  const cleanDefaultForInput =
    doc.defaultValue && doc.defaultValue !== 'No default'
      ? doc.defaultValue.replace(/^"(.*)"$/, '$1')
      : null;

  return (
    <div className={compact ? 'space-y-3 text-xs' : 'space-y-3.5 text-xs'}>
      <div className="space-y-1.5 border-b border-[#E2E8F0] pb-3">
        <div className="flex items-start justify-between gap-2">
          <h3 className="font-mono text-sm font-semibold text-[#0F172A] break-words">{doc.name}</h3>
          <a
            href={doc.url}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex shrink-0 items-center gap-1 text-[11px] font-medium text-[#1D4ED8] hover:underline"
          >
            Manpage
            <ExternalLink className="h-3 w-3" />
          </a>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          <span className="inline-flex items-center rounded border border-[#CBD5E1] bg-[#F8FAFC] px-1.5 py-0.5 font-mono text-[#334155]">
            {scopeLabel}
          </span>
          <span className="inline-flex items-center rounded border border-[#E2E8F0] bg-white px-1.5 py-0.5 font-mono text-[#475569]">
            {doc.valueType}
          </span>
          {doc.deprecated ? (
            <span className="inline-flex items-center rounded border border-[#FECACA] bg-[#FEF2F2] px-1.5 py-0.5 font-medium text-[#B91C1C]">
              Deprecated
            </span>
          ) : null}
        </div>
      </div>

      <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-2.5 space-y-2">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[#64748B]">Default value</span>
          <div className="flex items-center gap-2 min-w-0">
            <span className="font-mono text-[#0F172A] truncate max-w-[180px]" title={doc.defaultValue || 'None'}>
              {doc.defaultValue || 'None specified'}
            </span>
            {canEdit && onUseValue && cleanDefaultForInput !== null ? (
              <button
                type="button"
                onClick={() => onUseValue(cleanDefaultForInput)}
                className="shrink-0 text-[11px] font-medium text-[#1D4ED8] hover:underline cursor-pointer"
              >
                Use
              </button>
            ) : null}
          </div>
        </div>

        {doc.examples.length > 0 ? (
          <div className="border-t border-[#E2E8F0] pt-2 space-y-1.5">
            <p className="text-[#64748B]">Examples</p>
            {doc.examples.slice(0, 3).map((ex, idx) => {
              const eqIdx = ex.indexOf('=');
              const exVal = eqIdx >= 0 ? ex.slice(eqIdx + 1).trim() : '';
              return (
                <div key={idx} className="flex items-center justify-between gap-2 rounded border border-[#E2E8F0] bg-white px-2 py-1">
                  <code className="font-mono text-[11px] text-[#0F172A] break-all">{ex}</code>
                  {canEdit && onUseValue && exVal ? (
                    <button
                      type="button"
                      onClick={() => onUseValue(exVal)}
                      className="shrink-0 text-[11px] font-medium text-[#1D4ED8] hover:underline cursor-pointer"
                    >
                      Use
                    </button>
                  ) : null}
                </div>
              );
            })}
          </div>
        ) : null}
      </div>

      <div className="space-y-2 text-[#334155] leading-relaxed">
        {(doc.paragraphs.length > 0 ? doc.paragraphs : [doc.description]).map((para, idx) => (
          <p key={idx} className="whitespace-pre-wrap break-words">
            {para}
          </p>
        ))}
      </div>
    </div>
  );
}

export function SmartOptionValueInput({
  doc,
  value,
  onChange,
  disabled,
  placeholder,
}: {
  doc: SmbConfOptionDoc | null;
  value: string;
  onChange: (next: string) => void;
  disabled?: boolean;
  placeholder?: string;
}) {
  if (doc?.valueType === 'boolean') {
    const norm = value.trim().toLowerCase();
    const isStandardBool = norm === '' || norm === 'yes' || norm === 'no' || norm === 'true' || norm === 'false';
    if (isStandardBool) {
      const normalizedVal = norm === 'true' ? 'yes' : norm === 'false' ? 'no' : norm;
      return (
        <select
          value={normalizedVal}
          disabled={disabled}
          onChange={(e) => onChange(e.target.value)}
          className={inputCls}
        >
          <option value="yes">yes</option>
          <option value="no">no</option>
        </select>
      );
    }
  }

  if (doc?.valueType === 'enum' && doc.enumValues && doc.enumValues.length > 0) {
    return (
      <div className="space-y-1.5">
        <input
          type="text"
          value={value}
          disabled={disabled}
          onChange={(e) => onChange(e.target.value)}
          list={`smb-enum-${doc.anchorId}`}
          placeholder={placeholder || doc.defaultValue || 'Enter value'}
          className={monoInputCls}
        />
        <datalist id={`smb-enum-${doc.anchorId}`}>
          {doc.enumValues.map((opt) => (
            <option key={opt} value={opt} />
          ))}
        </datalist>
      </div>
    );
  }

  return (
    <input
      type={doc?.valueType === 'integer' && (value === '' || /^-?\d+$/.test(value)) ? 'number' : 'text'}
      value={value}
      disabled={disabled}
      onChange={(e) => onChange(e.target.value)}
      placeholder={placeholder || (doc?.defaultValue && doc.defaultValue !== 'No default' ? doc.defaultValue : 'Enter value')}
      className={monoInputCls}
    />
  );
}

export function SmbConfOptionBrowserModal({
  open,
  sectionName,
  options,
  existingKeys,
  onClose,
  onApply,
}: {
  open: boolean;
  sectionName: string;
  options: SmbConfOptionDoc[];
  existingKeys: Set<string>;
  onClose: () => void;
  onApply: (optionName: string, optionValue: string) => void;
}) {
  const [query, setQuery] = useState('');
  const [scopeFilter, setScopeFilter] = useState<'applicable' | 'all' | 'G' | 'S'>('applicable');
  const [hideConfigured, setHideConfigured] = useState(false);
  const [selectedName, setSelectedName] = useState<string | null>(null);
  const [valueDraft, setValueDraft] = useState('');
  const [customMode, setCustomMode] = useState(false);
  const [customKey, setCustomKey] = useState('');
  const [customValue, setCustomValue] = useState('');

  useEffect(() => {
    if (!open) return;
    setScopeFilter('applicable');
    setHideConfigured(false);
    setQuery('');
    setSelectedName(null);
    setValueDraft('');
    setCustomMode(false);
    setCustomKey('');
    setCustomValue('');
  }, [open, sectionName]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return options.filter((opt) => {
      if (scopeFilter === 'applicable' && !isOptionApplicableToSection(opt.scope, sectionName)) return false;
      if (scopeFilter === 'G' && opt.scope !== 'G' && opt.scope !== 'G/S') return false;
      if (scopeFilter === 'S' && opt.scope !== 'S' && opt.scope !== 'G/S') return false;
      if (hideConfigured && existingKeys.has(opt.normalizedName)) return false;
      if (!q) return true;
      return (
        opt.normalizedName.includes(q) ||
        opt.description.toLowerCase().includes(q) ||
        (opt.defaultValue || '').toLowerCase().includes(q)
      );
    });
  }, [options, query, scopeFilter, hideConfigured, existingKeys, sectionName]);

  const selectedDoc = useMemo(() => {
    if (selectedName) {
      const match = options.find((o) => o.normalizedName === normalizeOptionKey(selectedName));
      if (match) return match;
    }
    return filtered[0] || null;
  }, [selectedName, options, filtered]);

  useEffect(() => {
    if (!selectedDoc) {
      setValueDraft('');
      return;
    }
    if (selectedDoc.valueType === 'boolean') {
      const def = (selectedDoc.defaultValue || 'yes').replace(/^"|"$/g, '').toLowerCase();
      setValueDraft(def === 'no' || def === 'false' ? 'no' : 'yes');
    } else if (selectedDoc.defaultValue && selectedDoc.defaultValue !== 'No default') {
      setValueDraft(selectedDoc.defaultValue.replace(/^"(.*)"$/, '$1'));
    } else {
      setValueDraft('');
    }
  }, [selectedDoc?.normalizedName]);

  if (!open) return null;

  const isAlreadyConfigured = selectedDoc ? existingKeys.has(selectedDoc.normalizedName) : false;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#0F172A]/40 p-4" role="dialog" aria-modal="true" aria-label={`Add option to [${sectionName}]`}>
      <div className="flex w-full max-w-5xl max-h-[88vh] flex-col rounded-lg border border-[#CBD5E1] bg-white shadow-xl overflow-hidden">
        <div className="flex items-center justify-between gap-4 border-b border-[#E2E8F0] px-5 py-3.5">
          <div>
            <h2 className="text-base font-semibold text-[#0F172A]">
              Add Option to <span className="font-mono">[{sectionName}]</span>
            </h2>
            <p className="text-xs text-[#64748B]">
              Browse {options.length} parameters from smb.conf(5) &amp; VFS modules, or enter a custom key.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Button
              variant={customMode ? 'primary' : 'secondary'}
              size="sm"
              onClick={() => {
                setCustomMode((v) => !v);
                if (!customMode && query.trim() && !customKey.trim()) {
                  setCustomKey(query.trim());
                }
              }}
            >
              {customMode ? 'Browse Catalog' : 'Custom / VFS Option'}
            </Button>
            <Button variant="secondary" size="sm" onClick={onClose}>
              Close
            </Button>
          </div>
        </div>

        {customMode ? (
          <form
            className="p-6 space-y-4 bg-white"
            onSubmit={(e) => {
              e.preventDefault();
              const k = customKey.trim().toLowerCase();
              const v = customValue.trim();
              if (!k || !v) return;
              onApply(k, v);
              onClose();
            }}
          >
            <p className="text-xs text-[#64748B]">
              Add any custom or VFS module parameter (for example <span className="font-mono text-[#0F172A]">shadow:mountpoint</span>,{' '}
              <span className="font-mono text-[#0F172A]">fruit:metadata</span>,{' '}
              <span className="font-mono text-[#0F172A]">recycle:repository</span>, or{' '}
              <span className="font-mono text-[#0F172A]">idmap config CORP : range</span>).
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <Field label="Option Key" required>
                <input
                  type="text"
                  value={customKey}
                  onChange={(e) => setCustomKey(e.target.value)}
                  placeholder="shadow:mountpoint"
                  className={monoInputCls}
                  autoFocus
                  required
                />
              </Field>
              <Field label="Value" required>
                <input
                  type="text"
                  value={customValue}
                  onChange={(e) => setCustomValue(e.target.value)}
                  placeholder="/mnt/kls-filestore"
                  className={monoInputCls}
                  required
                />
              </Field>
            </div>
            <div className="flex items-center justify-end gap-2 pt-2">
              <Button type="button" variant="secondary" size="sm" onClick={() => setCustomMode(false)}>
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={!customKey.trim() || !customValue.trim()}
              >
                Add to [{sectionName}]
              </Button>
            </div>
          </form>
        ) : (
        <>
        <div className="flex flex-wrap items-center gap-3 border-b border-[#E2E8F0] bg-[#F8FAFC] px-5 py-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-[#94A3B8]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search option name or description (e.g. shadow, hide unreadable, vfs, tls)..."
              className={`${inputCls} pl-8`}
              autoFocus
            />
          </div>
          <select
            value={scopeFilter}
            onChange={(e) => setScopeFilter(e.target.value as 'applicable' | 'all' | 'G' | 'S')}
            className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-2 text-xs text-[#0F172A] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20"
            aria-label="Filter option scope"
          >
            <option value="applicable">Applicable to [{sectionName}]</option>
            <option value="all">All options ({options.length})</option>
            <option value="G">Global (G) only</option>
            <option value="S">Share (S) only</option>
          </select>
          <label className="inline-flex items-center gap-1.5 text-xs text-[#334155] cursor-pointer select-none">
            <input
              type="checkbox"
              checked={hideConfigured}
              onChange={(e) => setHideConfigured(e.target.checked)}
              className="rounded border-[#CBD5E1]"
            />
            Hide configured
          </label>
        </div>

        <div className="grid flex-1 min-h-0 grid-cols-1 md:grid-cols-12">
          <div className="md:col-span-5 border-r border-[#E2E8F0] overflow-y-auto divide-y divide-[#F1F5F9]">
            {filtered.length === 0 ? (
              <div className="p-5 space-y-3 text-xs text-[#64748B]">
                <p>No catalog options match your search filter.</p>
                {query.trim() ? (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      setCustomKey(query.trim());
                      setCustomMode(true);
                    }}
                  >
                    Add &ldquo;{query.trim()}&rdquo; as custom option
                  </Button>
                ) : null}
              </div>
            ) : (
              filtered.map((opt) => {
                const isSelected = selectedDoc?.normalizedName === opt.normalizedName;
                const configured = existingKeys.has(opt.normalizedName);
                return (
                  <button
                    key={opt.normalizedName}
                    type="button"
                    onClick={() => setSelectedName(opt.normalizedName)}
                    className={`w-full text-left px-4 py-2.5 transition-colors cursor-pointer ${
                      isSelected ? 'bg-[#EFF6FF]' : 'hover:bg-[#F8FAFC]'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className={`font-mono text-xs font-semibold truncate ${isSelected ? 'text-[#1D4ED8]' : 'text-[#0F172A]'}`}>
                        {opt.name}
                      </span>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {configured ? (
                          <span className="text-[10px] font-medium text-[#15803D]">Set</span>
                        ) : null}
                        <span className="rounded border border-[#CBD5E1] bg-white px-1 py-0 text-[10px] font-mono text-[#475569]">
                          {opt.scope}
                        </span>
                      </div>
                    </div>
                    <p className="mt-0.5 text-[11px] text-[#64748B] line-clamp-1">
                      {opt.description.replace(/\s+/g, ' ')}
                    </p>
                  </button>
                );
              })
            )}
          </div>

          <div className="md:col-span-7 flex flex-col min-h-0">
            <div className="flex-1 overflow-y-auto p-5">
              <ManpageHelpPanel
                doc={selectedDoc}
                canEdit={true}
                onUseValue={(val) => setValueDraft(val)}
              />
            </div>

            {selectedDoc ? (
              <div className="border-t border-[#E2E8F0] bg-[#F8FAFC] px-5 py-3.5 flex flex-col sm:flex-row sm:items-end gap-3">
                <div className="flex-1">
                  <Field
                    label={isAlreadyConfigured ? `Update value for ${selectedDoc.name}` : `Value for ${selectedDoc.name}`}
                  >
                    <SmartOptionValueInput
                      doc={selectedDoc}
                      value={valueDraft}
                      onChange={setValueDraft}
                    />
                  </Field>
                </div>
                <Button
                  variant="primary"
                  size="sm"
                  onClick={() => {
                    onApply(selectedDoc.name, valueDraft);
                    onClose();
                  }}
                >
                  {isAlreadyConfigured ? 'Update Option' : `Add to [${sectionName}]`}
                </Button>
              </div>
            ) : null}
          </div>
        </div>
        </>
        )}
      </div>
    </div>
  );
}
